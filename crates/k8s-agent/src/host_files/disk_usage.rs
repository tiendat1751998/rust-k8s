//! Bounded iterative single-filesystem disk usage analyzer (`AnalyzeDiskUsage`) confined by [`HostFileJail`].
//!
//! Security & resource invariants:
//! - Strictly iterative explicit stack (zero recursion -> zero stack overflow on pathological depth).
//! - Unix uses `openat` + `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` + `fstat` `st_dev` check (`one_file_system`).
//! - Hardlinks (`st_nlink > 1`) deduplicated by `(st_dev, st_ino)` so shared extents are not double-counted.
//! - Hard cap of `MAX_DU_VISITED_ENTRIES` (`25,000`) entries and `HOST_DU_SCAN_DEADLINE` (`3s`) wall-clock budget.

#[cfg(unix)]
use std::collections::HashSet;
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    DiskUsageNode, DiskUsageRequest, DiskUsageResponse, MAX_DU_DEPTH, MAX_DU_ROOT_PATH_LEN,
    MAX_DU_TREE_NODES, MAX_DU_VISITED_ENTRIES,
};
use tokio::sync::Semaphore;

use crate::config::host_files::HOST_DU_SCAN_DEADLINE;

use super::jail::{HostFileError, HostFileJail, TEMP_FILE_PREFIX};

#[cfg(unix)]
use rustix::fs::{Dir, FileType, Mode, OFlags, fstat, openat};
#[cfg(unix)]
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[cfg(not(unix))]
use super::jail::is_symlink_or_reparse;

const MAX_ARENA_DIRS: usize = 4_096;
const MAX_DU_WALK_DEPTH: u8 = 64;

#[derive(Debug, Clone)]
struct LeafFileEntry {
    path: String,
    size_bytes: u64,
}

#[derive(Debug)]
struct ArenaDirNode {
    path: String,
    parent: Option<usize>,
    depth: u8,
    size_bytes: u64,
    file_count: u64,
    dir_count: u64,
    child_dirs: Vec<usize>,
    top_files: Vec<LeafFileEntry>,
}

impl ArenaDirNode {
    fn new(path: String, parent: Option<usize>, depth: u8) -> Self {
        Self {
            path,
            parent,
            depth,
            size_bytes: 0,
            file_count: 0,
            dir_count: 0,
            child_dirs: Vec::new(),
            top_files: Vec::new(),
        }
    }

    fn record_top_file(&mut self, path: String, size_bytes: u64, top_n: usize) {
        if top_n == 0 {
            return;
        }
        self.top_files.push(LeafFileEntry { path, size_bytes });
        if self.top_files.len() > top_n.saturating_mul(2) {
            trim_leaf_files(&mut self.top_files, top_n);
        }
    }
}

fn trim_leaf_files(files: &mut Vec<LeafFileEntry>, top_n: usize) {
    files.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    files.truncate(top_n);
}

/// Executes a bounded disk usage analysis for `req` inside [`HostFileJail`], capped at 2 concurrent scans.
pub(crate) async fn analyze_disk_usage(
    jail: HostFileJail,
    du_sem: &Arc<Semaphore>,
    req: DiskUsageRequest,
) -> Result<DiskUsageResponse, HostFileError> {
    req.validate()
        .map_err(|err| HostFileError::InvalidInput(err.to_string()))?;

    let Ok(_permit) = Arc::clone(du_sem).try_acquire_owned() else {
        return Err(HostFileError::RateLimited(
            "disk usage scan concurrency limit reached (max 2 concurrent scans)".to_owned(),
        ));
    };

    tokio::task::spawn_blocking(move || {
        analyze_disk_usage_blocking(
            &jail,
            &req.root_path,
            req.max_depth,
            req.top_n,
            req.one_file_system,
            MAX_DU_VISITED_ENTRIES,
            HOST_DU_SCAN_DEADLINE,
        )
    })
    .await
    .map_err(|err| {
        HostFileError::Io(io::Error::other(format!(
            "analyze_disk_usage join failed: {err}"
        )))
    })?
}

/// Test-only entrypoint permitting custom entry/time budgets and host temp paths across Unix & Windows.
#[cfg(any(test, feature = "test-support"))]
pub async fn analyze_disk_usage_with_budget_for_test(
    jail: HostFileJail,
    root_path: String,
    max_depth: u8,
    top_n: u16,
    one_file_system: bool,
    max_entries: usize,
    deadline: Duration,
) -> Result<DiskUsageResponse, HostFileError> {
    if !(1..=common::MAX_DU_DEPTH).contains(&max_depth) {
        return Err(HostFileError::InvalidInput(format!(
            "disk usage max_depth must be between 1 and {}",
            common::MAX_DU_DEPTH
        )));
    }
    if !(1..=common::MAX_DU_TOP_N).contains(&top_n) {
        return Err(HostFileError::InvalidInput(format!(
            "disk usage top_n must be between 1 and {}",
            common::MAX_DU_TOP_N
        )));
    }
    tokio::task::spawn_blocking(move || {
        analyze_disk_usage_blocking(
            &jail,
            &root_path,
            max_depth,
            top_n,
            one_file_system,
            max_entries,
            deadline,
        )
    })
    .await
    .map_err(|err| {
        HostFileError::Io(io::Error::other(format!(
            "analyze_disk_usage_for_test join failed: {err}"
        )))
    })?
}

fn analyze_disk_usage_blocking(
    jail: &HostFileJail,
    raw_root: &str,
    requested_depth: u8,
    requested_top_n: u16,
    one_file_system: bool,
    max_entries: usize,
    budget_duration: Duration,
) -> Result<DiskUsageResponse, HostFileError> {
    let started = Instant::now();
    let deadline = started + budget_duration;
    let effective_max_depth = requested_depth.clamp(1, MAX_DU_DEPTH);
    let top_n = usize::from(requested_top_n.max(1));

    let mut visited_entries: usize = 0;
    let mut truncated = false;
    let mut truncated_reason: Option<String> = None;

    #[cfg(unix)]
    let (root_display, arena) = walk_unix(
        jail,
        raw_root,
        effective_max_depth,
        top_n,
        one_file_system,
        max_entries,
        deadline,
        &mut visited_entries,
        &mut truncated,
        &mut truncated_reason,
    )?;

    #[cfg(not(unix))]
    let (root_display, arena) = {
        let _ = one_file_system;
        walk_non_unix(
            jail,
            raw_root,
            effective_max_depth,
            top_n,
            max_entries,
            deadline,
            &mut visited_entries,
            &mut truncated,
            &mut truncated_reason,
        )?
    };

    let total_bytes = arena.first().map_or(0, |n| n.size_bytes);
    let root_node = build_bounded_tree_iterative(arena, effective_max_depth, top_n);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let resp = DiskUsageResponse {
        root_path: root_display,
        total_bytes,
        visited_entries: visited_entries as u64,
        truncated,
        truncated_reason,
        root: root_node,
        elapsed_ms,
        collected_at: Utc::now(),
    };
    resp.validate()
        .map_err(|err| HostFileError::InvalidInput(err.to_string()))?;
    Ok(resp)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn walk_unix(
    jail: &HostFileJail,
    raw_root: &str,
    effective_max_depth: u8,
    top_n: usize,
    one_file_system: bool,
    max_entries: usize,
    deadline: Instant,
    visited_entries: &mut usize,
    truncated: &mut bool,
    truncated_reason: &mut Option<String>,
) -> Result<(String, Vec<ArenaDirNode>), HostFileError> {
    struct UnixFrame {
        dir_fd: OwnedFd,
        host_path: PathBuf,
        owner_idx: usize,
        actual_depth: u8,
        pending_subdirs: Vec<OsString>,
        scanned: bool,
    }

    let (canon_root, root_fd) = jail.open_dir_jailed(raw_root)?;
    let root_st = fstat(&root_fd).map_err(|err| super::jail::map_errno(err, &canon_root))?;
    let root_dev = root_st.st_dev;
    let root_display = to_posix_display_path(&canon_root);

    let mut arena = vec![ArenaDirNode::new(root_display.clone(), None, 0)];
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut stack = vec![UnixFrame {
        dir_fd: root_fd,
        host_path: canon_root,
        owner_idx: 0,
        actual_depth: 0,
        pending_subdirs: Vec::new(),
        scanned: false,
    }];

    // Active DFS stack holds at most O(depth <= MAX_DU_WALK_DEPTH + 1) open directory FDs,
    // preventing EMFILE exhaustion on wide directories with thousands of subdirectories.
    while !stack.is_empty() {
        if *truncated {
            break;
        }
        if Instant::now() >= deadline {
            *truncated = true;
            *truncated_reason = Some("time_budget_exceeded: scan deadline reached".to_owned());
            break;
        }

        let Some(frame) = stack.last_mut() else {
            break;
        };

        if !frame.scanned {
            frame.scanned = true;
            if let Ok(mut dir) = Dir::read_from(&frame.dir_fd) {
                while let Some(item_res) = dir.read() {
                    if *visited_entries >= max_entries {
                        *truncated = true;
                        *truncated_reason = Some(format!(
                            "entry_budget_exceeded: reached {max_entries} entries"
                        ));
                        break;
                    }
                    if (*visited_entries & 0x3f) == 0 && Instant::now() >= deadline {
                        *truncated = true;
                        *truncated_reason =
                            Some("time_budget_exceeded: scan deadline reached".to_owned());
                        break;
                    }

                    let Ok(item) = item_res else {
                        continue;
                    };
                    let raw_name = item.file_name().to_bytes();
                    if raw_name == b"." || raw_name == b".." {
                        continue;
                    }
                    let name = String::from_utf8_lossy(raw_name).into_owned();
                    if name.starts_with(TEMP_FILE_PREFIX) {
                        continue;
                    }

                    let child_host_path = frame.host_path.join(&name);
                    if jail.check_child_allowed_for_read(&child_host_path).is_err() {
                        continue;
                    }

                    let name_os = OsStr::from_bytes(raw_name);
                    let Ok(Some(st)) =
                        super::jail::statat_nofollow(&frame.dir_fd, name_os, &child_host_path)
                    else {
                        continue;
                    };

                    *visited_entries = visited_entries.saturating_add(1);
                    let ft = FileType::from_raw_mode(st.st_mode);
                    if ft == FileType::Symlink {
                        continue;
                    }
                    if one_file_system && st.st_dev != root_dev {
                        continue;
                    }

                    let child_depth = frame.actual_depth.saturating_add(1);
                    match ft {
                        FileType::RegularFile => {
                            if st.st_nlink > 1 && !seen_hardlinks.insert((st.st_dev, st.st_ino)) {
                                continue;
                            }
                            let size = u64::try_from(st.st_size).unwrap_or(0);
                            accumulate_file_upward(&mut arena, frame.owner_idx, size);
                            if child_depth <= effective_max_depth {
                                let display = to_posix_display_path(&child_host_path);
                                arena[frame.owner_idx].record_top_file(display, size, top_n);
                            }
                        }
                        FileType::Directory => {
                            if frame.actual_depth < MAX_DU_WALK_DEPTH {
                                frame.pending_subdirs.push(name_os.to_os_string());
                            }
                        }
                        _ => {}
                    }
                }
                frame.pending_subdirs.reverse();
            }
            if *truncated {
                break;
            }
        }

        let next_child = frame.pending_subdirs.pop().map(|name_os| {
            let child_host_path = frame.host_path.join(&name_os);
            let child_depth = frame.actual_depth.saturating_add(1);
            let parent_owner = frame.owner_idx;
            (name_os, child_host_path, child_depth, parent_owner)
        });

        let Some((name_os, child_host_path, child_depth, parent_owner)) = next_child else {
            stack.pop();
            continue;
        };

        let Some(parent_frame) = stack.last() else {
            break;
        };
        let Ok(child_fd) = openat(
            &parent_frame.dir_fd,
            name_os.as_os_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let Ok(child_fstat) = fstat(&child_fd) else {
            continue;
        };
        if one_file_system && child_fstat.st_dev != root_dev {
            continue;
        }

        accumulate_dir_upward(&mut arena, parent_owner);
        let child_owner = if child_depth <= effective_max_depth && arena.len() < MAX_ARENA_DIRS {
            let idx = arena.len();
            let display = to_posix_display_path(&child_host_path);
            arena.push(ArenaDirNode::new(display, Some(parent_owner), child_depth));
            arena[parent_owner].child_dirs.push(idx);
            idx
        } else {
            parent_owner
        };

        stack.push(UnixFrame {
            dir_fd: child_fd,
            host_path: child_host_path,
            owner_idx: child_owner,
            actual_depth: child_depth,
            pending_subdirs: Vec::new(),
            scanned: false,
        });
    }

    Ok((root_display, arena))
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn walk_non_unix(
    jail: &HostFileJail,
    raw_root: &str,
    effective_max_depth: u8,
    top_n: usize,
    max_entries: usize,
    deadline: Instant,
    visited_entries: &mut usize,
    truncated: &mut bool,
    truncated_reason: &mut Option<String>,
) -> Result<(String, Vec<ArenaDirNode>), HostFileError> {
    struct WinFrame {
        host_path: PathBuf,
        owner_idx: usize,
        actual_depth: u8,
    }

    let canon_root = jail.open_dir_jailed_path(raw_root)?;
    let root_display = to_posix_display_path(&canon_root);

    let mut arena = vec![ArenaDirNode::new(root_display.clone(), None, 0)];
    let mut stack = vec![WinFrame {
        host_path: canon_root,
        owner_idx: 0,
        actual_depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        if Instant::now() >= deadline {
            *truncated = true;
            *truncated_reason = Some("time_budget_exceeded: scan deadline reached".to_owned());
            break;
        }

        let Ok(read_dir) = std::fs::read_dir(&frame.host_path) else {
            continue;
        };

        for entry_res in read_dir {
            if *visited_entries >= max_entries {
                *truncated = true;
                *truncated_reason = Some(format!(
                    "entry_budget_exceeded: reached {max_entries} entries"
                ));
                break;
            }
            if (*visited_entries & 0x3f) == 0 && Instant::now() >= deadline {
                *truncated = true;
                *truncated_reason = Some("time_budget_exceeded: scan deadline reached".to_owned());
                break;
            }

            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            let child_host_path = entry.path();
            if jail.check_child_allowed_for_read(&child_host_path).is_err() {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&child_host_path) else {
                continue;
            };

            *visited_entries = visited_entries.saturating_add(1);
            if is_symlink_or_reparse(&meta) {
                continue;
            }

            let child_depth = frame.actual_depth.saturating_add(1);
            if meta.is_file() {
                let size = meta.len();
                accumulate_file_upward(&mut arena, frame.owner_idx, size);
                if child_depth <= effective_max_depth {
                    let display = to_posix_display_path(&child_host_path);
                    arena[frame.owner_idx].record_top_file(display, size, top_n);
                }
            } else if meta.is_dir() {
                accumulate_dir_upward(&mut arena, frame.owner_idx);
                let child_owner =
                    if child_depth <= effective_max_depth && arena.len() < MAX_ARENA_DIRS {
                        let idx = arena.len();
                        let display = to_posix_display_path(&child_host_path);
                        arena.push(ArenaDirNode::new(
                            display,
                            Some(frame.owner_idx),
                            child_depth,
                        ));
                        arena[frame.owner_idx].child_dirs.push(idx);
                        idx
                    } else {
                        frame.owner_idx
                    };

                if frame.actual_depth < MAX_DU_WALK_DEPTH {
                    stack.push(WinFrame {
                        host_path: child_host_path,
                        owner_idx: child_owner,
                        actual_depth: child_depth,
                    });
                }
            }
        }

        if *truncated {
            break;
        }
    }

    Ok((root_display, arena))
}

fn accumulate_file_upward(arena: &mut [ArenaDirNode], start_idx: usize, size_bytes: u64) {
    let mut cur = Some(start_idx);
    while let Some(idx) = cur {
        arena[idx].size_bytes = arena[idx].size_bytes.saturating_add(size_bytes);
        arena[idx].file_count = arena[idx].file_count.saturating_add(1);
        cur = arena[idx].parent;
    }
}

fn accumulate_dir_upward(arena: &mut [ArenaDirNode], start_idx: usize) {
    let mut cur = Some(start_idx);
    while let Some(idx) = cur {
        arena[idx].dir_count = arena[idx].dir_count.saturating_add(1);
        cur = arena[idx].parent;
    }
}

/// Builds the bounded `DiskUsageNode` hierarchy iteratively (bottom-up by depth, zero recursion)
/// enforcing both per-directory `top_n` and the global `MAX_DU_TREE_NODES` (`512`) ceiling.
fn build_bounded_tree_iterative(
    mut arena: Vec<ArenaDirNode>,
    effective_max_depth: u8,
    top_n: usize,
) -> DiskUsageNode {
    let mut built: Vec<Option<DiskUsageNode>> = (0..arena.len()).map(|_| None).collect();

    for depth in (0..=effective_max_depth).rev() {
        for idx in 0..arena.len() {
            if arena[idx].depth != depth {
                continue;
            }
            let child_dir_indices = std::mem::take(&mut arena[idx].child_dirs);
            let mut top_files = std::mem::take(&mut arena[idx].top_files);
            trim_leaf_files(&mut top_files, top_n);

            let mut children: Vec<DiskUsageNode> =
                Vec::with_capacity(child_dir_indices.len() + top_files.len());
            for child_idx in child_dir_indices {
                if let Some(node) = built[child_idx].take() {
                    children.push(node);
                }
            }
            for file in top_files {
                children.push(DiskUsageNode {
                    path: file.path,
                    size_bytes: file.size_bytes,
                    file_count: 1,
                    dir_count: 0,
                    is_dir: false,
                    children: Vec::new(),
                });
            }
            children.sort_by(|a, b| {
                b.size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.path.cmp(&b.path))
            });
            children.truncate(top_n);

            built[idx] = Some(DiskUsageNode {
                path: arena[idx].path.clone(),
                size_bytes: arena[idx].size_bytes,
                file_count: arena[idx].file_count,
                dir_count: arena[idx].dir_count,
                is_dir: true,
                children,
            });
        }
    }

    let mut root = built
        .first_mut()
        .and_then(Option::take)
        .unwrap_or_else(|| DiskUsageNode {
            path: "/".to_owned(),
            size_bytes: 0,
            file_count: 0,
            dir_count: 0,
            is_dir: true,
            children: Vec::new(),
        });

    enforce_total_tree_node_cap(&mut root, MAX_DU_TREE_NODES);
    root
}

/// Enforces the global `MAX_DU_TREE_NODES` cap iteratively via BFS across all depths `1..=MAX_DU_DEPTH`.
fn enforce_total_tree_node_cap(root: &mut DiskUsageNode, max_nodes: usize) {
    let mut budget = max_nodes.saturating_sub(1);
    let mut queue: VecDeque<Vec<usize>> = VecDeque::new();
    queue.push_back(Vec::new());

    while let Some(path) = queue.pop_front() {
        let mut node = &mut *root;
        for &idx in &path {
            node = &mut node.children[idx];
        }
        if node.children.len() > budget {
            node.children.truncate(budget);
        }
        budget = budget.saturating_sub(node.children.len());
        for idx in 0..node.children.len() {
            let mut next_path = Vec::with_capacity(path.len() + 1);
            next_path.extend_from_slice(&path);
            next_path.push(idx);
            queue.push_back(next_path);
        }
    }
}

fn to_posix_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let posix = if stripped.starts_with('/') {
        stripped.to_owned()
    } else {
        format!("/{stripped}")
    };
    if posix.len() <= MAX_DU_ROOT_PATH_LEN {
        posix
    } else {
        let mut end = MAX_DU_ROOT_PATH_LEN;
        while end > 0 && !posix.is_char_boundary(end) {
            end -= 1;
        }
        posix[..end].to_owned()
    }
}
