//! Pure-Rust `:6443`-independent static-pod manifest & crash-log diagnostics (zero `crictl` dependency).

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use common::{InStreamRedactor, K8sPortProbe, MAX_K8S_RESCUE_STATIC_PODS, StaticPodDiagnostic};

use super::{MAX_DETAIL_BYTES, sanitize_single_line_bytes, sanitize_text_block_bytes};

/// Control-plane static pods inspected directly from `/etc/kubernetes/manifests/*.yaml` and `/var/log/pods`.
pub const CONTROL_PLANE_STATIC_POD_NAMES: [&str; 4] = [
    "etcd",
    "kube-apiserver",
    "kube-controller-manager",
    "kube-scheduler",
];

/// Hard cap (`64 KiB`) on tail bytes read from any single static-pod log file.
pub const MAX_STATIC_POD_LOG_TAIL_BYTES: u64 = 64 * 1024;
const MAX_DIR_ENTRIES: usize = 256;

/// Returns `true` when a scrubbed etcd log line contains an explicit `bbolt` corruption panic
/// (`freepages:`, `multiple references`, or `bbolt` paired with `panic`/`corrupt`/`checksum`).
pub fn is_explicit_etcd_corruption_panic(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("freepages:")
        || lower.contains("multiple references")
        || (lower.contains("bbolt")
            && (lower.contains("panic") || lower.contains("corrupt") || lower.contains("checksum")))
}

/// Returns `true` when a scrubbed etcd log line indicates `bbolt` freepage/reference corruption or fatal error
/// (never matching benign startup/info lines containing bare `"bbolt"`).
pub fn is_etcd_bbolt_corruption_line(line: &str) -> bool {
    if is_explicit_etcd_corruption_panic(line) {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    lower.contains("bbolt")
        && (lower.contains("fatal")
            || lower.contains("error")
            || lower.contains("failed")
            || lower.contains("invalid page"))
}

/// Inspects control-plane static pod manifests and latest pod crash logs without requiring `crictl` or `:6443`.
pub fn inspect_static_pods_and_logs(
    manifests_dir: &Path,
    pod_logs_dir: &Path,
    ports: &[K8sPortProbe],
) -> (Vec<StaticPodDiagnostic>, Option<String>) {
    let mut diagnostics = Vec::with_capacity(CONTROL_PLANE_STATIC_POD_NAMES.len());
    let mut etcd_corruption_detail = None;

    let port_listening = |port: u16| ports.iter().any(|p| p.port == port && p.listening);

    for &pod_name in &CONTROL_PLANE_STATIC_POD_NAMES {
        if diagnostics.len() >= MAX_K8S_RESCUE_STATIC_PODS {
            break;
        }
        let manifest_path = manifests_dir.join(format!("{pod_name}.yaml"));
        let manifest_present = is_regular_non_symlink(&manifest_path);

        let latest_log = find_latest_static_pod_log(pod_logs_dir, pod_name);
        let tail_text = latest_log
            .as_ref()
            .and_then(|(path, _)| read_tail_nofollow_scrubbed(path, MAX_STATIC_POD_LOG_TAIL_BYTES));

        let mut last_error: Option<String> = None;
        let mut corrupt_hit: Option<String> = None;
        let mut explicit_panic_hit: Option<String> = None;

        if let Some(ref text) = tail_text {
            for line in text.lines().rev() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if pod_name == "etcd" {
                    if explicit_panic_hit.is_none() && is_explicit_etcd_corruption_panic(trimmed) {
                        explicit_panic_hit =
                            Some(sanitize_text_block_bytes(trimmed, MAX_DETAIL_BYTES));
                    }
                    if corrupt_hit.is_none() && is_etcd_bbolt_corruption_line(trimmed) {
                        corrupt_hit = Some(sanitize_text_block_bytes(trimmed, MAX_DETAIL_BYTES));
                    }
                }
                if last_error.is_none() && is_error_or_panic_line(trimmed) {
                    last_error = Some(sanitize_text_block_bytes(trimmed, MAX_DETAIL_BYTES));
                }
                if (pod_name != "etcd" || explicit_panic_hit.is_some()) && last_error.is_some() {
                    break;
                }
            }
        }

        // Only emit ETCD_BBOLT_CORRUPTION when :2379 is unhealthy/not listening OR an explicit
        // bbolt corruption panic appears in the latest log (prevents false positives on healthy etcd).
        let active_etcd_corrupt = if pod_name == "etcd" {
            if !port_listening(2379) {
                explicit_panic_hit.clone().or_else(|| corrupt_hit.clone())
            } else {
                explicit_panic_hit.clone()
            }
        } else {
            None
        };

        if let Some(ref detail) = active_etcd_corrupt {
            if etcd_corruption_detail.is_none() {
                etcd_corruption_detail = Some(detail.clone());
            }
            if last_error.is_none() {
                last_error = Some(detail.clone());
            }
        }

        let status = if !manifest_present {
            "manifest_missing"
        } else if active_etcd_corrupt.is_some() {
            "crashloop_corrupt"
        } else if (pod_name == "etcd" && port_listening(2379))
            || (pod_name == "kube-apiserver" && port_listening(6443))
        {
            "running"
        } else if last_error.is_some() {
            "unhealthy"
        } else if tail_text.is_some() {
            "present"
        } else {
            "no_logs"
        };

        diagnostics.push(StaticPodDiagnostic {
            name: sanitize_single_line_bytes(pod_name, 128),
            manifest_present,
            status: status.to_owned(),
            last_error,
        });
    }

    (diagnostics, etcd_corruption_detail)
}

/// Scans `/var/log/pods/kube-system_etcd-*/*/*.log` (`O_NOFOLLOW`, `<= 64 KiB`) for bbolt corruption panic lines.
pub fn detect_etcd_bbolt_corruption_in_logs(pod_logs_dir: &Path) -> Option<String> {
    detect_etcd_bbolt_corruption_since(pod_logs_dir, None)
}

/// Scans `/var/log/pods/kube-system_etcd-*/*/*.log` (`O_NOFOLLOW`, `<= 64 KiB`), optionally requiring
/// file mtime `>= min_mtime` so pre-repair crash logs do not trigger false positives after recovery.
pub fn detect_etcd_bbolt_corruption_since(
    pod_logs_dir: &Path,
    min_mtime: Option<SystemTime>,
) -> Option<String> {
    let (latest_path, mtime) = find_latest_static_pod_log(pod_logs_dir, "etcd")?;
    if let Some(floor) = min_mtime
        && mtime < floor
    {
        return None;
    }
    let tail = read_tail_nofollow_scrubbed(&latest_path, MAX_STATIC_POD_LOG_TAIL_BYTES)?;
    for line in tail.lines().rev() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && is_etcd_bbolt_corruption_line(trimmed) {
            return Some(sanitize_text_block_bytes(trimmed, MAX_DETAIL_BYTES));
        }
    }
    None
}

fn is_error_or_panic_line(line: &str) -> bool {
    if is_etcd_bbolt_corruption_line(line) {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    lower.contains("panic:")
        || lower.contains("fatal")
        || lower.contains("connection refused")
        || lower.contains("failed to ")
        || lower.contains("level\":\"error\"")
        || lower.contains(" error ")
        || lower.starts_with("e0")
        || lower.starts_with("e1")
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn find_latest_static_pod_log(
    pod_logs_dir: &Path,
    pod_name: &str,
) -> Option<(PathBuf, SystemTime)> {
    let meta = fs::symlink_metadata(pod_logs_dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let prefix = format!("kube-system_{pod_name}-");
    let mut best: Option<(PathBuf, SystemTime)> = None;

    let pod_entries = fs::read_dir(pod_logs_dir).ok()?;
    for pod_entry in pod_entries.take(MAX_DIR_ENTRIES).flatten() {
        let dir_name = pod_entry.file_name().to_string_lossy().into_owned();
        if !dir_name.starts_with(&prefix) {
            continue;
        }
        let pod_path = pod_entry.path();
        let Ok(pod_meta) = fs::symlink_metadata(&pod_path) else {
            continue;
        };
        if pod_meta.file_type().is_symlink() || !pod_meta.is_dir() {
            continue;
        }
        let Ok(ctr_entries) = fs::read_dir(&pod_path) else {
            continue;
        };
        for ctr_entry in ctr_entries.take(MAX_DIR_ENTRIES).flatten() {
            let ctr_path = ctr_entry.path();
            let Ok(ctr_meta) = fs::symlink_metadata(&ctr_path) else {
                continue;
            };
            if ctr_meta.file_type().is_symlink() || !ctr_meta.is_dir() {
                continue;
            }
            let Ok(log_entries) = fs::read_dir(&ctr_path) else {
                continue;
            };
            for log_entry in log_entries.take(MAX_DIR_ENTRIES).flatten() {
                let log_name = log_entry.file_name().to_string_lossy().into_owned();
                if !log_name.ends_with(".log") {
                    continue;
                }
                let log_path = log_entry.path();
                let Ok(log_meta) = fs::symlink_metadata(&log_path) else {
                    continue;
                };
                if log_meta.file_type().is_symlink() || !log_meta.is_file() {
                    continue;
                }
                let mtime = log_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                let is_newer = match best {
                    Some((ref best_path, best_time)) => {
                        mtime > best_time || (mtime == best_time && log_path > *best_path)
                    }
                    None => true,
                };
                if is_newer {
                    best = Some((log_path, mtime));
                }
            }
        }
    }
    best
}

fn read_tail_nofollow_scrubbed(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = open_regular_readonly_nofollow(path)?;
    let len = file.metadata().ok()?.len();
    if len > max_bytes {
        file.seek(SeekFrom::Start(len - max_bytes)).ok()?;
    }
    let mut buf = Vec::with_capacity(usize::try_from(len.min(max_bytes)).unwrap_or(65_536));
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    let raw = String::from_utf8_lossy(&buf);
    Some(InStreamRedactor::redact_str(&raw))
}

#[cfg(unix)]
fn open_regular_readonly_nofollow(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    Some(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular_readonly_nofollow(path: &Path) -> Option<File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    File::open(path).ok()
}
