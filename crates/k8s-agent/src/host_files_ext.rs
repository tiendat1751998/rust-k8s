//! Stage 6 Track 3B Host File Manager operations: move, bounded copy, strict chmod, and bounded redacted search.
//!
//! Enforces `HostFileJail` confinement, canonical-alias self-overwrite guards, Unix `openat`/`O_NOFOLLOW`/
//! `fstat`/`fchmod`/`renameat` parity, atomic copy-via-temp, and stateful multi-line `InStreamRedactor` search.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use common::{
    ChmodHostPathRequest, ChmodHostPathResult, CopyHostPathRequest, CopyHostPathResult,
    HostFileEntryKind, HostFileSearchHit, HostFileSearchResult, InStreamRedactor,
    MAX_HOST_COPY_BYTES, MAX_HOST_COPY_ENTRIES, MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES,
    MAX_HOST_SEARCH_CONTENT_FILE_BYTES, MAX_HOST_SEARCH_RESULTS, MAX_HOST_SEARCH_SNIPPET_BYTES,
    MAX_HOST_SEARCH_VISITED, MoveHostPathRequest, MoveHostPathResult, SearchHostFilesRequest,
    validate_chmod_host_mode,
};
use uuid::Uuid;

use crate::config::host_files::HOST_SEARCH_DEADLINE;
use crate::docker_ops::truncate_utf8_bytes;
use crate::host_files::jail::{
    HostFileError, HostFileJail, TEMP_FILE_PREFIX, is_symlink_or_reparse, paths_equal,
};

const COPY_BUF_BYTES: usize = 64 * 1024;
const BINARY_PROBE_BYTES: usize = 8 * 1024;
const MAX_CONTENT_HITS_PER_FILE: usize = 3;

pub(crate) async fn move_path(
    jail: HostFileJail,
    req: MoveHostPathRequest,
) -> Result<MoveHostPathResult, HostFileError> {
    tokio::task::spawn_blocking(move || move_path_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("move_path join failed: {err}")))
        })?
}

pub(crate) async fn copy_path(
    jail: HostFileJail,
    req: CopyHostPathRequest,
) -> Result<CopyHostPathResult, HostFileError> {
    tokio::task::spawn_blocking(move || copy_path_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("copy_path join failed: {err}")))
        })?
}

pub(crate) async fn chmod_path(
    jail: HostFileJail,
    req: ChmodHostPathRequest,
) -> Result<ChmodHostPathResult, HostFileError> {
    tokio::task::spawn_blocking(move || chmod_path_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("chmod_path join failed: {err}")))
        })?
}

pub(crate) async fn search_files(
    jail: HostFileJail,
    req: SearchHostFilesRequest,
) -> Result<HostFileSearchResult, HostFileError> {
    tokio::task::spawn_blocking(move || search_files_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("search_files join failed: {err}")))
        })?
}

struct CopyTempUnlinkGuard {
    path: Option<PathBuf>,
}

impl CopyTempUnlinkGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for CopyTempUnlinkGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn move_path_blocking(
    jail: &HostFileJail,
    req: &MoveHostPathRequest,
) -> Result<MoveHostPathResult, HostFileError> {
    req.validate()
        .map_err(|e| HostFileError::InvalidInput(e.to_string()))?;

    let src_resolved = jail.resolve_path(&req.src_path, true)?;
    let dst_resolved = jail.resolve_path(&req.dst_path, false)?;
    if paths_equal(&src_resolved.canon_path, &dst_resolved.canon_path) {
        return Err(HostFileError::InvalidInput(
            "source and destination resolve to the same path".to_owned(),
        ));
    }

    #[cfg(unix)]
    {
        use crate::host_files::jail::{map_errno, statat_nofollow};
        use rustix::fs::{AtFlags, FileType, renameat, unlinkat};

        let (src_canon, src_name, src_parent_fd) =
            jail.open_parent_dir_jailed(&req.src_path, true)?;
        let (dst_canon, dst_name, dst_parent_fd) =
            jail.open_parent_dir_jailed(&req.dst_path, false)?;

        let Some(src_st) = statat_nofollow(&src_parent_fd, &src_name, &src_canon)? else {
            return Err(HostFileError::NotFound(format!(
                "source path `{}` not found",
                req.src_path
            )));
        };
        let src_ft = FileType::from_raw_mode(src_st.st_mode);
        let entry_kind = match src_ft {
            FileType::Directory => HostFileEntryKind::Dir,
            FileType::RegularFile => HostFileEntryKind::File,
            FileType::Symlink => {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to move symlink `{}`",
                    req.src_path
                )));
            }
            _ => {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to move special file `{}`",
                    req.src_path
                )));
            }
        };

        if entry_kind == HostFileEntryKind::Dir && dst_canon.starts_with(&src_canon) {
            return Err(HostFileError::InvalidInput(
                "cannot move a directory inside itself".to_owned(),
            ));
        }

        if let Some(dst_st) = statat_nofollow(&dst_parent_fd, &dst_name, &dst_canon)? {
            if !req.overwrite {
                return Err(HostFileError::Conflict(format!(
                    "destination `{}` already exists (pass overwrite=true to replace)",
                    req.dst_path
                )));
            }
            let _ = jail.resolve_path(&req.dst_path, true)?;
            let dst_ft = FileType::from_raw_mode(dst_st.st_mode);
            if dst_ft == FileType::Symlink {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite symlink `{}`",
                    req.dst_path
                )));
            }
            if (dst_ft == FileType::Directory) != (src_ft == FileType::Directory) {
                return Err(HostFileError::Conflict(
                    "cannot overwrite file with directory or directory with file".to_owned(),
                ));
            }
            if dst_ft != FileType::RegularFile && dst_ft != FileType::Directory {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite special file `{}`",
                    req.dst_path
                )));
            }
            if dst_ft == FileType::Directory {
                // Only permit overwriting an empty directory so move never destroys a subtree silently.
                unlinkat(&dst_parent_fd, &dst_name, AtFlags::REMOVEDIR)
                    .map_err(|errno| map_errno(errno, &dst_canon))?;
            }
        }

        renameat(&src_parent_fd, &src_name, &dst_parent_fd, &dst_name)
            .map_err(|errno| map_errno(errno, &dst_canon))?;

        Ok(MoveHostPathResult {
            src_path: src_canon.to_string_lossy().into_owned(),
            dst_path: dst_canon.to_string_lossy().into_owned(),
            entry_kind,
        })
    }

    #[cfg(not(unix))]
    {
        let src_meta = fs::symlink_metadata(&src_resolved.canon_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!("source path `{}` not found", req.src_path))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if is_symlink_or_reparse(&src_meta) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to move symlink `{}`",
                req.src_path
            )));
        }
        let entry_kind = if src_meta.is_dir() {
            HostFileEntryKind::Dir
        } else if src_meta.is_file() {
            HostFileEntryKind::File
        } else {
            return Err(HostFileError::Forbidden(format!(
                "refusing to move special file `{}`",
                req.src_path
            )));
        };

        if entry_kind == HostFileEntryKind::Dir
            && dst_resolved
                .canon_path
                .starts_with(&src_resolved.canon_path)
        {
            return Err(HostFileError::InvalidInput(
                "cannot move a directory inside itself".to_owned(),
            ));
        }

        ensure_dst_parent_dir(&dst_resolved.canon_path)?;

        match fs::symlink_metadata(&dst_resolved.canon_path) {
            Ok(dst_meta) => {
                if !req.overwrite {
                    return Err(HostFileError::Conflict(format!(
                        "destination `{}` already exists (pass overwrite=true to replace)",
                        req.dst_path
                    )));
                }
                let _ = jail.resolve_path(&req.dst_path, true)?;
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to overwrite symlink `{}`",
                        req.dst_path
                    )));
                }
                if dst_meta.is_dir() != src_meta.is_dir() {
                    return Err(HostFileError::Conflict(
                        "cannot overwrite file with directory or directory with file".to_owned(),
                    ));
                }
                if dst_meta.is_file() {
                    fs::remove_file(&dst_resolved.canon_path)?;
                } else if dst_meta.is_dir() {
                    // Only permit overwriting an empty directory so move never destroys a subtree silently.
                    fs::remove_dir(&dst_resolved.canon_path)?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(HostFileError::Io(err)),
        }

        fs::rename(&src_resolved.canon_path, &dst_resolved.canon_path)?;

        Ok(MoveHostPathResult {
            src_path: src_resolved.canon_path.to_string_lossy().into_owned(),
            dst_path: dst_resolved.canon_path.to_string_lossy().into_owned(),
            entry_kind,
        })
    }
}

fn copy_path_blocking(
    jail: &HostFileJail,
    req: &CopyHostPathRequest,
) -> Result<CopyHostPathResult, HostFileError> {
    req.validate()
        .map_err(|e| HostFileError::InvalidInput(e.to_string()))?;

    let src_resolved = jail.resolve_path(&req.src_path, false)?;
    let dst_resolved = jail.resolve_path(&req.dst_path, false)?;
    if paths_equal(&src_resolved.canon_path, &dst_resolved.canon_path) {
        return Err(HostFileError::InvalidInput(
            "source and destination resolve to the same path".to_owned(),
        ));
    }

    let src_meta = fs::symlink_metadata(&src_resolved.canon_path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            HostFileError::NotFound(format!("source path `{}` not found", req.src_path))
        } else {
            HostFileError::Io(err)
        }
    })?;
    if is_symlink_or_reparse(&src_meta) {
        return Err(HostFileError::Forbidden(format!(
            "refusing to copy symlink `{}`",
            req.src_path
        )));
    }
    if src_meta.is_dir() && !req.recursive {
        return Err(HostFileError::InvalidInput(
            "copying a directory requires recursive=true".to_owned(),
        ));
    }
    if !src_meta.is_file() && !src_meta.is_dir() {
        return Err(HostFileError::Forbidden(format!(
            "refusing to copy special file `{}`",
            req.src_path
        )));
    }
    if src_meta.is_dir()
        && dst_resolved
            .canon_path
            .starts_with(&src_resolved.canon_path)
    {
        return Err(HostFileError::InvalidInput(
            "cannot copy a directory inside itself".to_owned(),
        ));
    }

    ensure_dst_parent_dir(&dst_resolved.canon_path)?;

    if let Ok(dst_meta) = fs::symlink_metadata(&dst_resolved.canon_path) {
        if !req.overwrite {
            return Err(HostFileError::Conflict(format!(
                "destination `{}` already exists (pass overwrite=true to replace)",
                req.dst_path
            )));
        }
        if is_symlink_or_reparse(&dst_meta) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to overwrite symlink `{}`",
                req.dst_path
            )));
        }
        if dst_meta.is_dir() != src_meta.is_dir() {
            return Err(HostFileError::Conflict(
                "cannot overwrite file with directory or directory with file".to_owned(),
            ));
        }
    }

    let mut state = CopyState {
        entries_copied: 0,
        bytes_copied: 0,
    };

    if src_meta.is_file() {
        copy_single_file(
            jail,
            &src_resolved.canon_path,
            &dst_resolved.canon_path,
            req.overwrite,
            &mut state,
        )?;
    } else {
        copy_dir_tree(
            jail,
            &src_resolved.canon_path,
            &dst_resolved.canon_path,
            req.overwrite,
            &mut state,
        )?;
    }

    Ok(CopyHostPathResult {
        src_path: src_resolved.canon_path.to_string_lossy().into_owned(),
        dst_path: dst_resolved.canon_path.to_string_lossy().into_owned(),
        entries_copied: state.entries_copied,
        bytes_copied: state.bytes_copied,
    })
}

struct CopyState {
    entries_copied: u64,
    bytes_copied: u64,
}

fn copy_dir_tree(
    jail: &HostFileJail,
    src_root: &Path,
    dst_root: &Path,
    overwrite: bool,
    state: &mut CopyState,
) -> Result<(), HostFileError> {
    let mut queue = VecDeque::new();
    queue.push_back((src_root.to_path_buf(), dst_root.to_path_buf()));

    while let Some((src_dir, dst_dir)) = queue.pop_front() {
        if state.entries_copied >= MAX_HOST_COPY_ENTRIES as u64 {
            return Err(HostFileError::InvalidInput(format!(
                "copy exceeds maximum {MAX_HOST_COPY_ENTRIES} entries"
            )));
        }
        let src_meta = fs::symlink_metadata(&src_dir)?;
        if is_symlink_or_reparse(&src_meta) || !src_meta.is_dir() {
            return Err(HostFileError::Forbidden(format!(
                "refusing to traverse non-directory or symlink `{}`",
                src_dir.display()
            )));
        }
        ensure_copied_dir(jail, &dst_dir, &src_meta)?;
        state.entries_copied = state.entries_copied.saturating_add(1);

        for item_res in fs::read_dir(&src_dir)? {
            let item = item_res?;
            let name = item.file_name();
            if name.to_string_lossy().starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            let src_child = src_dir.join(&name);
            let dst_child = dst_dir.join(&name);

            jail.check_child_allowed_for_read(&src_child)?;
            jail.check_child_allowed_for_read(&dst_child)?;

            let meta = fs::symlink_metadata(&src_child)?;
            if is_symlink_or_reparse(&meta) {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to copy symlink `{}`",
                    src_child.display()
                )));
            }
            if meta.is_dir() {
                queue.push_back((src_child, dst_child));
            } else if meta.is_file() {
                copy_single_file(jail, &src_child, &dst_child, overwrite, state)?;
            } else {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to copy special file `{}`",
                    src_child.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_copied_dir(
    jail: &HostFileJail,
    dst_dir: &Path,
    src_meta: &fs::Metadata,
) -> Result<(), HostFileError> {
    #[cfg(unix)]
    {
        use crate::host_files::jail::{map_errno, statat_nofollow};
        use rustix::fs::{FileType, Mode, OFlags, fchmod, mkdirat, openat};
        use std::os::unix::fs::MetadataExt;

        let dst_str = dst_dir.to_string_lossy();
        let (dst_canon, dst_name, parent_fd) = jail.open_parent_dir_jailed(&dst_str, false)?;
        match statat_nofollow(&parent_fd, &dst_name, &dst_canon)? {
            None => {
                let safe_mode = (src_meta.mode() & 0o0775) | 0o0700;
                mkdirat(
                    &parent_fd,
                    &dst_name,
                    Mode::from_raw_mode(safe_mode as rustix::fs::RawMode),
                )
                .map_err(|errno| map_errno(errno, &dst_canon))?;
                let dir_fd = openat(
                    &parent_fd,
                    &dst_name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|errno| map_errno(errno, &dst_canon))?;
                fchmod(
                    &dir_fd,
                    Mode::from_raw_mode(safe_mode as rustix::fs::RawMode),
                )
                .map_err(|errno| map_errno(errno, &dst_canon))?;
            }
            Some(st) => {
                if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                    return Err(HostFileError::Forbidden(format!(
                        "destination `{}` is a symlink or non-directory",
                        dst_dir.display()
                    )));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (jail, src_meta);
        match fs::symlink_metadata(dst_dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(dst_dir)?;
            }
            Ok(dmeta) => {
                if is_symlink_or_reparse(&dmeta) || !dmeta.is_dir() {
                    return Err(HostFileError::Forbidden(format!(
                        "destination `{}` is a symlink or non-directory",
                        dst_dir.display()
                    )));
                }
            }
            Err(err) => return Err(HostFileError::Io(err)),
        }
        Ok(())
    }
}

fn copy_single_file(
    jail: &HostFileJail,
    src: &Path,
    dst: &Path,
    overwrite: bool,
    state: &mut CopyState,
) -> Result<(), HostFileError> {
    if state.entries_copied >= MAX_HOST_COPY_ENTRIES as u64 {
        return Err(HostFileError::InvalidInput(format!(
            "copy exceeds maximum {MAX_HOST_COPY_ENTRIES} entries"
        )));
    }

    let src_str = src.to_string_lossy();
    let dst_str = dst.to_string_lossy();

    #[cfg(unix)]
    {
        use crate::host_files::jail::{map_errno, statat_nofollow};
        use rustix::fs::{FileType, Mode, OFlags, fchmod, openat, renameat};

        let (_src_canon, mut reader, src_st) = jail.open_regular_file_read(&src_str)?;
        let src_len = u64::try_from(src_st.st_size).unwrap_or(0);
        if state.bytes_copied.saturating_add(src_len) > MAX_HOST_COPY_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "copy exceeds maximum {MAX_HOST_COPY_BYTES} bytes"
            )));
        }

        let (dst_canon, dst_name, parent_fd) = jail.open_parent_dir_jailed(&dst_str, false)?;
        if let Some(d_st) = statat_nofollow(&parent_fd, &dst_name, &dst_canon)? {
            let d_ft = FileType::from_raw_mode(d_st.st_mode);
            if d_ft == FileType::Symlink {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite symlink `{}`",
                    dst.display()
                )));
            }
            if !overwrite {
                return Err(HostFileError::Conflict(format!(
                    "destination `{}` already exists",
                    dst.display()
                )));
            }
            if d_ft == FileType::Directory {
                return Err(HostFileError::Conflict(format!(
                    "destination `{}` is a directory",
                    dst.display()
                )));
            }
            if d_ft != FileType::RegularFile {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite special file `{}`",
                    dst.display()
                )));
            }
        }

        let Some(parent_dir) = dst_canon.parent() else {
            return Err(HostFileError::Forbidden(
                "destination path has no parent directory".to_owned(),
            ));
        };
        let tmp_name = format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4());
        let tmp_path = parent_dir.join(&tmp_name);
        let mut tmp_guard = CopyTempUnlinkGuard::new(tmp_path);

        let tmp_fd = openat(
            &parent_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|errno| map_errno(errno, &dst_canon))?;
        let mut writer = File::from(tmp_fd);

        stream_bounded_copy(&mut reader, &mut writer, state)?;
        writer.sync_all()?;
        // Strip SUID (04000), SGID (02000), sticky (01000) and world-write (00002) bits via fd.
        let safe_mode = ((u32::from(src_st.st_mode as u16)) & 0o0775) | 0o0600;
        fchmod(
            &writer,
            Mode::from_raw_mode(safe_mode as rustix::fs::RawMode),
        )
        .map_err(|errno| map_errno(errno, &dst_canon))?;
        drop(writer);

        if !overwrite && statat_nofollow(&parent_fd, &dst_name, &dst_canon)?.is_some() {
            return Err(HostFileError::Conflict(format!(
                "destination `{}` already exists",
                dst.display()
            )));
        }
        renameat(&parent_fd, &tmp_name, &parent_fd, &dst_name)
            .map_err(|errno| map_errno(errno, &dst_canon))?;
        tmp_guard.disarm();
        state.entries_copied = state.entries_copied.saturating_add(1);
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let (_src_canon, mut reader, src_meta) = jail.open_regular_file_read(&src_str)?;
        if state.bytes_copied.saturating_add(src_meta.len()) > MAX_HOST_COPY_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "copy exceeds maximum {MAX_HOST_COPY_BYTES} bytes"
            )));
        }
        let (dst_canon, parent_dir, _dst_name) =
            jail.open_parent_dir_jailed_path(&dst_str, false)?;

        let mut existing_file = false;
        if let Ok(dmeta) = fs::symlink_metadata(&dst_canon) {
            if is_symlink_or_reparse(&dmeta) {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite symlink `{}`",
                    dst.display()
                )));
            }
            if !overwrite {
                return Err(HostFileError::Conflict(format!(
                    "destination `{}` already exists",
                    dst.display()
                )));
            }
            if dmeta.is_dir() {
                return Err(HostFileError::Conflict(format!(
                    "destination `{}` is a directory",
                    dst.display()
                )));
            }
            existing_file = true;
        }

        let tmp_path = parent_dir.join(format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4()));
        let mut tmp_guard = CopyTempUnlinkGuard::new(tmp_path.clone());
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        stream_bounded_copy(&mut reader, &mut writer, state)?;
        writer.sync_all()?;
        drop(writer);

        if existing_file {
            fs::remove_file(&dst_canon)?;
        }
        fs::rename(&tmp_path, &dst_canon)?;
        tmp_guard.disarm();
        state.entries_copied = state.entries_copied.saturating_add(1);
        Ok(())
    }
}

fn stream_bounded_copy(
    reader: &mut File,
    writer: &mut File,
    state: &mut CopyState,
) -> Result<(), HostFileError> {
    let mut buf = [0u8; COPY_BUF_BYTES];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        state.bytes_copied = state.bytes_copied.saturating_add(n as u64);
        if state.bytes_copied > MAX_HOST_COPY_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "copy exceeded maximum {MAX_HOST_COPY_BYTES} bytes during transfer"
            )));
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

fn chmod_path_blocking(
    jail: &HostFileJail,
    req: &ChmodHostPathRequest,
) -> Result<ChmodHostPathResult, HostFileError> {
    req.validate().map_err(|err| match err.error_code() {
        common::ErrorCode::Forbidden => HostFileError::Forbidden(err.to_string()),
        _ => HostFileError::InvalidInput(err.to_string()),
    })?;
    validate_chmod_host_mode(req.mode).map_err(|err| match err.error_code() {
        common::ErrorCode::Forbidden => HostFileError::Forbidden(err.to_string()),
        _ => HostFileError::InvalidInput(err.to_string()),
    })?;

    let resolved = jail.resolve_path(&req.path, false)?;

    #[cfg(unix)]
    {
        use crate::host_files::jail::map_errno;
        use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, openat};

        let fd = if resolved.rel_path.as_os_str().is_empty() {
            let (_canon, dir_fd) = jail.open_dir_jailed(&req.path)?;
            dir_fd
        } else {
            let (canon, target_name, parent_fd) = jail.open_parent_dir_jailed(&req.path, false)?;
            openat(
                &parent_fd,
                &target_name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|errno| map_errno(errno, &canon))?
        };
        let st = fstat(&fd).map_err(|errno| map_errno(errno, &resolved.canon_path))?;
        let ft = FileType::from_raw_mode(st.st_mode);
        if !matches!(ft, FileType::RegularFile | FileType::Directory) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to chmod symlink or special file `{}`",
                req.path
            )));
        }
        fchmod(&fd, Mode::from_raw_mode(req.mode as rustix::fs::RawMode))
            .map_err(|errno| map_errno(errno, &resolved.canon_path))?;
    }

    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(&resolved.canon_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!("path `{}` not found", req.path))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if is_symlink_or_reparse(&meta) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to chmod symlink `{}`",
                req.path
            )));
        }
        if !meta.is_file() && !meta.is_dir() {
            return Err(HostFileError::Forbidden(format!(
                "refusing to chmod special file `{}`",
                req.path
            )));
        }
    }

    Ok(ChmodHostPathResult {
        path: resolved.canon_path.to_string_lossy().into_owned(),
        mode: req.mode,
        mode_octal: format!("{:04o}", req.mode),
    })
}

fn search_files_blocking(
    jail: &HostFileJail,
    req: &SearchHostFilesRequest,
) -> Result<HostFileSearchResult, HostFileError> {
    req.validate()
        .map_err(|e| HostFileError::InvalidInput(e.to_string()))?;

    let started = Instant::now();
    let deadline = started + HOST_SEARCH_DEADLINE;
    #[cfg(unix)]
    let root_canon = {
        let (canon, _dir_fd) = jail.open_dir_jailed(&req.root_path)?;
        canon
    };
    #[cfg(not(unix))]
    let root_canon = jail.open_dir_jailed_path(&req.root_path)?;

    let max_results = usize::from(req.max_results.min(MAX_HOST_SEARCH_RESULTS));
    let name_needle = req.name_query.as_deref().map(|q| {
        if req.case_sensitive {
            q.to_owned()
        } else {
            q.to_ascii_lowercase()
        }
    });
    let content_needle = req.content_query.as_deref().map(|q| {
        if req.case_sensitive {
            q.to_owned()
        } else {
            q.to_ascii_lowercase()
        }
    });

    let mut queue: VecDeque<(PathBuf, u8)> = VecDeque::new();
    queue.push_back((root_canon.clone(), 0));

    let mut hits: Vec<HostFileSearchHit> = Vec::new();
    let mut visited_entries: u64 = 0;
    let mut truncated = false;
    let mut timed_out = false;
    let mut approx_json_bytes: usize = 512;

    'walk: while let Some((dir, depth)) = queue.pop_front() {
        if Instant::now() >= deadline {
            timed_out = true;
            truncated = true;
            break;
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = read_dir.flatten().map(|e| e.path()).collect();
        children.sort();

        for child in children {
            if Instant::now() >= deadline {
                timed_out = true;
                truncated = true;
                break 'walk;
            }
            if visited_entries >= MAX_HOST_SEARCH_VISITED as u64 {
                truncated = true;
                break 'walk;
            }
            let Some(name_os) = child.file_name() else {
                continue;
            };
            let name = name_os.to_string_lossy().into_owned();
            if name.starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            if jail.check_child_allowed_for_read(&child).is_err() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            visited_entries = visited_entries.saturating_add(1);

            let is_dir = meta.is_dir();
            let is_file = meta.is_file();
            if !is_dir && !is_file {
                continue;
            }

            if is_dir && depth < req.max_depth {
                queue.push_back((child.clone(), depth.saturating_add(1)));
            }

            let name_matched = name_needle
                .as_deref()
                .is_none_or(|needle| matches_name(&name, needle, req.case_sensitive));
            if !name_matched {
                continue;
            }

            if let Some(ref c_needle) = content_needle {
                if !is_file || meta.len() > MAX_HOST_SEARCH_CONTENT_FILE_BYTES {
                    continue;
                }
                let Ok(content_matches) =
                    scan_file_for_content(jail, &child, c_needle, req.case_sensitive, deadline)
                else {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        truncated = true;
                        break 'walk;
                    }
                    continue;
                };
                for (line_number, snippet) in content_matches {
                    if hits.len() >= max_results {
                        truncated = true;
                        break 'walk;
                    }
                    let hit = HostFileSearchHit {
                        path: child.to_string_lossy().into_owned(),
                        name: name.clone(),
                        kind: HostFileEntryKind::File,
                        size_bytes: meta.len(),
                        line_number: Some(line_number),
                        snippet: Some(snippet),
                    };
                    let hit_bytes = serde_json::to_vec(&hit).map_or(256, |b| b.len());
                    if approx_json_bytes.saturating_add(hit_bytes)
                        > MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES
                    {
                        truncated = true;
                        break 'walk;
                    }
                    approx_json_bytes = approx_json_bytes.saturating_add(hit_bytes);
                    hits.push(hit);
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    truncated = true;
                    break 'walk;
                }
            } else {
                if hits.len() >= max_results {
                    truncated = true;
                    break 'walk;
                }
                let hit = HostFileSearchHit {
                    path: child.to_string_lossy().into_owned(),
                    name,
                    kind: if is_dir {
                        HostFileEntryKind::Dir
                    } else {
                        HostFileEntryKind::File
                    },
                    size_bytes: if is_file { meta.len() } else { 0 },
                    line_number: None,
                    snippet: None,
                };
                let hit_bytes = serde_json::to_vec(&hit).map_or(256, |b| b.len());
                if approx_json_bytes.saturating_add(hit_bytes)
                    > MAX_HOST_FILES_EXT_RESPONSE_FRAME_BYTES
                {
                    truncated = true;
                    break 'walk;
                }
                approx_json_bytes = approx_json_bytes.saturating_add(hit_bytes);
                hits.push(hit);
            }
        }
    }

    Ok(HostFileSearchResult {
        root_path: root_canon.to_string_lossy().into_owned(),
        hits,
        visited_entries,
        truncated,
        timed_out,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn matches_name(name: &str, needle: &str, case_sensitive: bool) -> bool {
    let hay = if case_sensitive {
        name.to_owned()
    } else {
        name.to_ascii_lowercase()
    };
    if needle.contains('*') {
        wildcard_match(needle, &hay)
    } else {
        hay.contains(needle)
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_idx, mut match_idx) = (None, 0_usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn scan_file_for_content(
    jail: &HostFileJail,
    path: &Path,
    needle: &str,
    case_sensitive: bool,
    deadline: Instant,
) -> Result<Vec<(u32, String)>, HostFileError> {
    let path_str = path.to_string_lossy();
    let (_canon, mut file, _meta) = jail.open_regular_file_read(&path_str)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_HOST_SEARCH_CONTENT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_HOST_SEARCH_CONTENT_FILE_BYTES {
        return Ok(Vec::new());
    }
    let probe_len = bytes.len().min(BINARY_PROBE_BYTES);
    if bytes[..probe_len].contains(&0) {
        return Ok(Vec::new());
    }

    // Stream the file line-by-line through a single stateful `InStreamRedactor` so multi-line PEM
    // blocks stay redacted across line boundaries while exact 1-based line numbers are preserved,
    // and match `needle` STRICTLY against the redacted line (preventing secret-extraction oracles).
    let text = String::from_utf8_lossy(&bytes);
    let mut redactor = InStreamRedactor::new();
    let mut out = Vec::new();
    let mut line_buf = Vec::new();
    let mut line_no: u32 = 0;

    for raw_line in text.split('\n') {
        line_no = line_no.saturating_add(1);
        if line_no.is_multiple_of(256) && Instant::now() >= deadline {
            break;
        }
        line_buf.clear();
        line_buf.extend_from_slice(raw_line.trim_end_matches('\r').as_bytes());
        line_buf.push(b'\n');

        let scrubbed_bytes = redactor.redact_chunk(&line_buf);
        if scrubbed_bytes.is_empty() {
            continue;
        }
        let scrubbed = String::from_utf8_lossy(&scrubbed_bytes);
        let trimmed = scrubbed
            .trim_end_matches(['\r', '\n'])
            .trim()
            .replace('\0', "");
        if trimmed.is_empty() {
            continue;
        }
        let matched = if case_sensitive {
            trimmed.contains(needle)
        } else {
            trimmed.to_ascii_lowercase().contains(needle)
        };
        if matched {
            let snippet = truncate_utf8_bytes(&trimmed, MAX_HOST_SEARCH_SNIPPET_BYTES);
            out.push((line_no, snippet));
            if out.len() >= MAX_CONTENT_HITS_PER_FILE {
                break;
            }
        }
    }

    if out.len() < MAX_CONTENT_HITS_PER_FILE && Instant::now() < deadline {
        let tail_bytes = redactor.finish();
        if !tail_bytes.is_empty() {
            let scrubbed = String::from_utf8_lossy(&tail_bytes);
            let trimmed = scrubbed
                .trim_end_matches(['\r', '\n'])
                .trim()
                .replace('\0', "");
            if !trimmed.is_empty() {
                let matched = if case_sensitive {
                    trimmed.contains(needle)
                } else {
                    trimmed.to_ascii_lowercase().contains(needle)
                };
                if matched {
                    let snippet = truncate_utf8_bytes(&trimmed, MAX_HOST_SEARCH_SNIPPET_BYTES);
                    out.push((line_no.max(1), snippet));
                }
            }
        }
    }

    Ok(out)
}

fn ensure_dst_parent_dir(dst_path: &Path) -> Result<(), HostFileError> {
    let Some(parent) = dst_path.parent() else {
        return Err(HostFileError::Forbidden(
            "destination path has no parent directory".to_owned(),
        ));
    };
    let pmeta = fs::symlink_metadata(parent).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            HostFileError::NotFound(format!(
                "destination parent directory `{}` does not exist",
                parent.display()
            ))
        } else {
            HostFileError::Io(err)
        }
    })?;
    if is_symlink_or_reparse(&pmeta) || !pmeta.is_dir() {
        return Err(HostFileError::Forbidden(format!(
            "destination parent `{}` must be a real non-symlink directory",
            parent.display()
        )));
    }
    Ok(())
}
