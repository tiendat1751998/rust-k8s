//! Atomic host filesystem operations: directory listing, raw chunk reads, CAS atomic writes, mkdir, and delete.

use std::collections::HashMap;
use std::ffi::OsStr;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::DateTime;
use common::{
    CreateHostDirRequest, DeleteHostPathRequest, HOST_FILE_CHUNK_BYTES, HostDirListing,
    HostFileChunk, HostFileEntryDto, HostFileEntryKind, HostFileWriteResult, ListHostDirRequest,
    MAX_HOST_DIR_ENTRIES, MAX_HOST_FILE_PATH_LEN, MAX_HOST_FILE_TRANSFER_BYTES,
    MAX_TUNNEL_FRAME_BYTES, ReadHostFileChunkRequest, WriteHostFileRequest,
};
use memchr::memchr;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::{DEFAULT_HOST_DIR_MODE, DEFAULT_HOST_FILE_MODE};

#[cfg(not(unix))]
use super::jail::is_symlink_or_reparse;
use super::jail::{HostFileError, HostFileJail, TEMP_FILE_PREFIX};

#[cfg(unix)]
use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RawMode, fchmod, fstat, fsync, mkdirat, openat,
    readlinkat, renameat, unlinkat,
};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

const HASH_BUF_BYTES: usize = 64 * 1024;
const BINARY_PROBE_BYTES: usize = 8 * 1024;
const MAX_DIR_SCAN_COLLECT: usize = MAX_HOST_DIR_ENTRIES * 4;
const LISTING_FRAME_RESERVE_BYTES: usize = 2048;

/// RAII cleanup guard unlinking a sibling `.k8sagents-tmp-*` file on any error/drop path.
pub(crate) struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(
                path = %p.display(),
                error = %err,
                "failed to unlink orphan host file temp artifact"
            );
        }
    }
}

pub(crate) async fn list_dir(
    jail: HostFileJail,
    req: ListHostDirRequest,
) -> Result<HostDirListing, HostFileError> {
    tokio::task::spawn_blocking(move || list_dir_blocking(&jail, &req.path))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("list_dir join failed: {err}")))
        })?
}

fn list_dir_blocking(jail: &HostFileJail, raw_path: &str) -> Result<HostDirListing, HostFileError> {
    let (uid_map, gid_map) = load_unix_id_maps();

    #[cfg(unix)]
    let (canon_dir, mut entries, total_entries) = {
        let (canon_dir, dir_fd) = jail.open_dir_jailed(raw_path)?;
        let mut dir =
            Dir::read_from(&dir_fd).map_err(|err| super::jail::map_errno(err, &canon_dir))?;
        let mut entries = Vec::new();
        let mut total: u32 = 0;

        while let Some(item_res) = dir.read() {
            let item = match item_res {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            let raw_name = item.file_name().to_bytes();
            if raw_name == b"." || raw_name == b".." {
                continue;
            }
            let name = String::from_utf8_lossy(raw_name).into_owned();
            if name.starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            total = total.saturating_add(1);
            if entries.len() >= MAX_DIR_SCAN_COLLECT {
                continue;
            }
            let entry_path = canon_dir.join(&name);
            let name_os = OsStr::from_bytes(raw_name);
            let Ok(Some(st)) = super::jail::statat_nofollow(&dir_fd, name_os, &entry_path) else {
                continue;
            };
            let ft = FileType::from_raw_mode(st.st_mode);
            let kind = match ft {
                FileType::Directory => HostFileEntryKind::Dir,
                FileType::RegularFile => HostFileEntryKind::File,
                FileType::Symlink => HostFileEntryKind::Symlink,
                _ => HostFileEntryKind::Other,
            };
            let is_symlink = matches!(kind, HostFileEntryKind::Symlink);
            let symlink_target = if is_symlink {
                readlinkat(&dir_fd, name_os, Vec::new()).ok().map(|cstr| {
                    let s = String::from_utf8_lossy(cstr.as_bytes()).into_owned();
                    truncate_utf8(s, MAX_HOST_FILE_PATH_LEN)
                })
            } else {
                None
            };
            let mode = mode_bits_u32(st.st_mode);
            let modified_at = DateTime::from_timestamp(st.st_mtime, 0);
            let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
            let uid = st.st_uid;
            let gid = st.st_gid;
            entries.push(HostFileEntryDto {
                name,
                path: entry_path.to_string_lossy().into_owned(),
                kind,
                size_bytes,
                mode,
                mode_octal: format!("{mode:04o}"),
                uid,
                gid,
                owner: uid_map.get(&uid).cloned(),
                group: gid_map.get(&gid).cloned(),
                modified_at,
                is_symlink,
                symlink_target,
            });
        }
        (canon_dir, entries, total)
    };

    #[cfg(not(unix))]
    let (canon_dir, mut entries, total_entries) = {
        let _ = (&uid_map, &gid_map);
        let canon_dir = jail.open_dir_jailed_path(raw_path)?;
        let mut entries = Vec::new();
        let mut total: u32 = 0;

        for item_res in fs::read_dir(&canon_dir)? {
            let Ok(item) = item_res else {
                continue;
            };
            let name = item.file_name().to_string_lossy().into_owned();
            if name.starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            total = total.saturating_add(1);
            if entries.len() >= MAX_DIR_SCAN_COLLECT {
                continue;
            }
            let entry_path = canon_dir.join(&name);
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            let is_symlink = is_symlink_or_reparse(&meta);
            let kind = if is_symlink {
                HostFileEntryKind::Symlink
            } else if meta.is_dir() {
                HostFileEntryKind::Dir
            } else if meta.is_file() {
                HostFileEntryKind::File
            } else {
                HostFileEntryKind::Other
            };
            let symlink_target = if is_symlink {
                fs::read_link(&entry_path).ok().map(|p| {
                    truncate_utf8(p.to_string_lossy().into_owned(), MAX_HOST_FILE_PATH_LEN)
                })
            } else {
                None
            };
            let mode = if matches!(kind, HostFileEntryKind::Dir) {
                DEFAULT_HOST_DIR_MODE
            } else {
                DEFAULT_HOST_FILE_MODE
            };
            let modified_at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .and_then(|secs| DateTime::from_timestamp(secs, 0));
            entries.push(HostFileEntryDto {
                name,
                path: entry_path.to_string_lossy().into_owned(),
                kind,
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
                mode,
                mode_octal: format!("{mode:04o}"),
                uid: 0,
                gid: 0,
                owner: None,
                group: None,
                modified_at,
                is_symlink,
                symlink_target,
            });
        }
        (canon_dir, entries, total)
    };

    entries.sort_by(|a, b| {
        kind_sort_rank(a.kind)
            .cmp(&kind_sort_rank(b.kind))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    let truncated =
        (total_entries as usize) > MAX_HOST_DIR_ENTRIES || entries.len() > MAX_HOST_DIR_ENTRIES;
    entries.truncate(MAX_HOST_DIR_ENTRIES);

    let mut listing = HostDirListing {
        path: canon_dir.to_string_lossy().into_owned(),
        entries,
        truncated,
        total_entries,
    };
    enforce_listing_frame_bound(&mut listing);
    Ok(listing)
}

#[derive(Serialize)]
struct HostDirListingRef<'a> {
    path: &'a str,
    entries: &'a [HostFileEntryDto],
    truncated: bool,
    total_entries: u32,
}

/// Ensures serialized `HostDirListing` always fits cleanly inside `MAX_TUNNEL_FRAME_BYTES`.
fn enforce_listing_frame_bound(listing: &mut HostDirListing) {
    let limit = MAX_TUNNEL_FRAME_BYTES.saturating_sub(LISTING_FRAME_RESERVE_BYTES);
    if serde_json::to_vec(listing).is_ok_and(|b| b.len() <= limit) {
        return;
    }

    let mut low = 0_usize;
    let mut high = listing.entries.len();
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        let probe = HostDirListingRef {
            path: &listing.path,
            entries: &listing.entries[..mid],
            truncated: true,
            total_entries: listing.total_entries,
        };
        if serde_json::to_vec(&probe).is_ok_and(|b| b.len() <= limit) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    listing.entries.truncate(low);
    listing.truncated = true;
}

pub(crate) async fn read_chunk(
    jail: HostFileJail,
    req: ReadHostFileChunkRequest,
) -> Result<HostFileChunk, HostFileError> {
    tokio::task::spawn_blocking(move || read_chunk_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("read_chunk join failed: {err}")))
        })?
}

fn read_chunk_blocking(
    jail: &HostFileJail,
    req: &ReadHostFileChunkRequest,
) -> Result<HostFileChunk, HostFileError> {
    #[cfg(unix)]
    let (canon_path, mut file, total_size, mode) = {
        let (path, file, st) = jail.open_regular_file_read(&req.path)?;
        let size = u64::try_from(st.st_size).unwrap_or(0);
        let mode = mode_bits_u32(st.st_mode);
        (path, file, size, mode)
    };

    #[cfg(not(unix))]
    let (canon_path, mut file, total_size, mode) = {
        let (path, file, meta) = jail.open_regular_file_read(&req.path)?;
        (path, file, meta.len(), DEFAULT_HOST_FILE_MODE)
    };

    if req.from_end {
        if total_size > common::MAX_HOST_FILE_TAIL_OFFSET_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "file `{}` size ({total_size} bytes) exceeds maximum tail read limit {} bytes",
                canon_path.display(),
                common::MAX_HOST_FILE_TAIL_OFFSET_BYTES
            )));
        }
        if req.offset > total_size {
            return Err(HostFileError::InvalidInput(format!(
                "tail offset {} exceeds file size {total_size}",
                req.offset
            )));
        }
        let to_read = usize::try_from(req.length)
            .unwrap_or(HOST_FILE_CHUNK_BYTES)
            .min(HOST_FILE_CHUNK_BYTES);
        let window_end = total_size.saturating_sub(req.offset);
        let start_offset = window_end.saturating_sub(to_read as u64);
        let read_len = usize::try_from(window_end.saturating_sub(start_offset))
            .unwrap_or(HOST_FILE_CHUNK_BYTES)
            .min(HOST_FILE_CHUNK_BYTES);

        file.seek(SeekFrom::Start(start_offset))?;
        let mut chunk_buf = Vec::with_capacity(read_len);
        (&mut file)
            .take(read_len as u64)
            .read_to_end(&mut chunk_buf)?;

        let (sha256, is_binary) = if total_size <= MAX_HOST_FILE_TRANSFER_BYTES as u64 {
            file.seek(SeekFrom::Start(0))?;
            hash_and_detect_binary(&mut file)?
        } else {
            let probe = &chunk_buf[..chunk_buf.len().min(8 * 1024)];
            (hex::encode(Sha256::digest(&chunk_buf)), probe.contains(&0))
        };

        let bytes_read = u32::try_from(chunk_buf.len()).unwrap_or(HOST_FILE_CHUNK_BYTES as u32);
        let eof = start_offset.saturating_add(u64::from(bytes_read)) >= total_size;

        return Ok(HostFileChunk {
            path: canon_path.to_string_lossy().into_owned(),
            offset: start_offset,
            data_b64: B64.encode(&chunk_buf),
            bytes_read,
            total_size,
            sha256,
            is_binary,
            eof,
            mode,
            mode_octal: format!("{mode:04o}"),
        });
    }

    if total_size > MAX_HOST_FILE_TRANSFER_BYTES as u64 {
        return Err(HostFileError::InvalidInput(format!(
            "file `{}` size ({total_size} bytes) exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES} bytes",
            canon_path.display()
        )));
    }
    if req.offset > total_size {
        return Err(HostFileError::InvalidInput(format!(
            "offset {} exceeds file size {total_size}",
            req.offset
        )));
    }

    let (sha256, is_binary) = hash_and_detect_binary(&mut file)?;
    file.seek(SeekFrom::Start(req.offset))?;

    let to_read = usize::try_from(req.length)
        .unwrap_or(HOST_FILE_CHUNK_BYTES)
        .min(HOST_FILE_CHUNK_BYTES);
    let mut chunk_buf = Vec::with_capacity(to_read.min(total_size as usize));
    file.take(to_read as u64).read_to_end(&mut chunk_buf)?;

    let bytes_read = u32::try_from(chunk_buf.len()).unwrap_or(HOST_FILE_CHUNK_BYTES as u32);
    let eof = req.offset.saturating_add(u64::from(bytes_read)) >= total_size;

    // Deliberately DO NOT pass raw file bytes through `InStreamRedactor`:
    // config editing fidelity is required; confidentiality is enforced via jail + denylist + Admin RBAC.
    Ok(HostFileChunk {
        path: canon_path.to_string_lossy().into_owned(),
        offset: req.offset,
        data_b64: B64.encode(&chunk_buf),
        bytes_read,
        total_size,
        sha256,
        is_binary,
        eof,
        mode,
        mode_octal: format!("{mode:04o}"),
    })
}

pub(crate) async fn write_file_atomic(
    jail: HostFileJail,
    req: WriteHostFileRequest,
) -> Result<HostFileWriteResult, HostFileError> {
    tokio::task::spawn_blocking(move || {
        let raw_bytes = B64
            .decode(req.content_b64.as_bytes())
            .map_err(|err| HostFileError::InvalidInput(format!("invalid base64 content: {err}")))?;
        if raw_bytes.len() > HOST_FILE_CHUNK_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "single-RPC write size {} exceeds {HOST_FILE_CHUNK_BYTES} bytes; use staged upload",
                raw_bytes.len()
            )));
        }
        write_file_atomic_blocking(&jail, &req, &raw_bytes)
    })
    .await
    .map_err(|err| HostFileError::Io(io::Error::other(format!("write_file join failed: {err}"))))?
}

fn write_file_atomic_blocking(
    jail: &HostFileJail,
    req: &WriteHostFileRequest,
    raw_bytes: &[u8],
) -> Result<HostFileWriteResult, HostFileError> {
    let resolved = jail.resolve_path(&req.path, false)?;
    let Some(parent_dir) = resolved.canon_path.parent() else {
        return Err(HostFileError::Forbidden(
            "target path has no parent directory".to_owned(),
        ));
    };
    let tmp_name = format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4());
    let tmp_path = parent_dir.join(&tmp_name);
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let mut tmp_file = create_sibling_temp_file(jail, &req.path, &tmp_name)?;
    tmp_file.write_all(raw_bytes)?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    let new_sha256 = hex::encode(Sha256::digest(raw_bytes));
    let res = commit_temp_to_target_blocking(
        jail,
        CommitTempParams {
            target_raw: &req.path,
            temp_path: &tmp_path,
            temp_name: OsStr::new(&tmp_name),
            bytes_written: raw_bytes.len() as u64,
            new_sha256,
            expected_sha256: req.expected_sha256.as_deref(),
            create_backup: req.create_backup,
            requested_mode: req.mode,
        },
    )?;
    guard.disarm();
    Ok(res)
}

/// Creates a brand-new `0600` sibling temp file inside the verified jailed parent directory.
pub(crate) fn create_sibling_temp_file(
    jail: &HostFileJail,
    target_raw: &str,
    tmp_name: &str,
) -> Result<File, HostFileError> {
    #[cfg(unix)]
    {
        let (canon_target, _target_name, parent_fd) =
            jail.open_parent_dir_jailed(target_raw, false)?;
        let fd = openat(
            &parent_fd,
            tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|err| super::jail::map_errno(err, &canon_target))?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let (_canon_target, parent_dir, _target_name) =
            jail.open_parent_dir_jailed_path(target_raw, false)?;
        let tmp_path = parent_dir.join(tmp_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        Ok(file)
    }
}

/// Parameters for atomically committing a synced sibling temp file to its jailed target path.
pub(crate) struct CommitTempParams<'a> {
    pub(crate) target_raw: &'a str,
    pub(crate) temp_path: &'a Path,
    pub(crate) temp_name: &'a OsStr,
    pub(crate) bytes_written: u64,
    pub(crate) new_sha256: String,
    pub(crate) expected_sha256: Option<&'a str>,
    pub(crate) create_backup: bool,
    pub(crate) requested_mode: Option<u32>,
}

/// Atomically verifies CAS `expected_sha256`, writes optional `.bak`, renames temp -> target, and fsyncs parent dir.
pub(crate) fn commit_temp_to_target_blocking(
    jail: &HostFileJail,
    params: CommitTempParams<'_>,
) -> Result<HostFileWriteResult, HostFileError> {
    let CommitTempParams {
        target_raw,
        temp_path,
        temp_name,
        bytes_written,
        new_sha256,
        expected_sha256,
        create_backup,
        requested_mode,
    } = params;
    #[cfg(unix)]
    {
        let (canon_target, target_name, parent_fd) =
            jail.open_parent_dir_jailed(target_raw, false)?;
        let existing_st = super::jail::statat_nofollow(&parent_fd, &target_name, &canon_target)?;
        let mut existing_mode: Option<u32> = None;
        let mut backup_path: Option<String> = None;

        if let Some(st) = existing_st {
            let ft = FileType::from_raw_mode(st.st_mode);
            if ft == FileType::Directory {
                return Err(HostFileError::InvalidInput(format!(
                    "cannot overwrite directory `{}` with file",
                    canon_target.display()
                )));
            }
            if ft != FileType::RegularFile {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite symlink or special file `{}`",
                    canon_target.display()
                )));
            }
            existing_mode = Some(mode_bits_u32(st.st_mode) & 0o0777);

            if expected_sha256.is_some() || create_backup {
                let existing_fd = openat(
                    &parent_fd,
                    &target_name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|err| super::jail::map_errno(err, &canon_target))?;
                let fd_st = fstat(&existing_fd)
                    .map_err(|err| super::jail::map_errno(err, &canon_target))?;
                if FileType::from_raw_mode(fd_st.st_mode) != FileType::RegularFile {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to overwrite special file `{}`",
                        canon_target.display()
                    )));
                }
                let mut existing_file = File::from(existing_fd);
                if let Some(expected) = expected_sha256 {
                    let (actual, _) = hash_and_detect_binary(&mut existing_file)?;
                    if !actual.eq_ignore_ascii_case(expected) {
                        return Err(HostFileError::Conflict(format!(
                            "concurrent modification detected for `{}` (expected sha256 {expected}, found {actual})",
                            canon_target.display()
                        )));
                    }
                }
                if create_backup {
                    existing_file.seek(SeekFrom::Start(0))?;
                    let bak = create_backup_unix(
                        jail,
                        &parent_fd,
                        &canon_target,
                        &target_name,
                        &mut existing_file,
                        existing_mode.unwrap_or(DEFAULT_HOST_FILE_MODE),
                    )?;
                    backup_path = Some(bak);
                }
            }
        } else if expected_sha256.is_some() {
            return Err(HostFileError::Conflict(format!(
                "expected existing file `{}` for sha256 precondition, but file does not exist",
                canon_target.display()
            )));
        }

        let final_mode = requested_mode
            .or(existing_mode)
            .unwrap_or(DEFAULT_HOST_FILE_MODE)
            & 0o0777;
        let tmp_fd = openat(
            &parent_fd,
            temp_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| super::jail::map_errno(err, temp_path))?;
        fchmod(&tmp_fd, mode_from_u32(final_mode))
            .map_err(|err| super::jail::map_errno(err, temp_path))?;
        drop(tmp_fd);

        renameat(&parent_fd, temp_name, &parent_fd, &target_name)
            .map_err(|err| super::jail::map_errno(err, &canon_target))?;
        fsync(&parent_fd).map_err(|err| super::jail::map_errno(err, &canon_target))?;

        Ok(HostFileWriteResult {
            path: canon_target.to_string_lossy().into_owned(),
            bytes_written,
            sha256: new_sha256,
            backup_path,
            mode: final_mode,
            mode_octal: format!("{final_mode:04o}"),
        })
    }

    #[cfg(not(unix))]
    {
        let _ = temp_name;
        let (canon_target, parent_dir, target_name) =
            jail.open_parent_dir_jailed_path(target_raw, false)?;
        let mut backup_path: Option<String> = None;

        match fs::symlink_metadata(&canon_target) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to overwrite symlink `{}`",
                        canon_target.display()
                    )));
                }
                if meta.is_dir() {
                    return Err(HostFileError::InvalidInput(format!(
                        "cannot overwrite directory `{}` with file",
                        canon_target.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to overwrite non-regular file `{}`",
                        canon_target.display()
                    )));
                }
                if expected_sha256.is_some() || create_backup {
                    let mut existing = File::open(&canon_target)?;
                    if let Some(expected) = expected_sha256 {
                        let (actual, _) = hash_and_detect_binary(&mut existing)?;
                        if !actual.eq_ignore_ascii_case(expected) {
                            return Err(HostFileError::Conflict(format!(
                                "concurrent modification detected for `{}` (expected sha256 {expected}, found {actual})",
                                canon_target.display()
                            )));
                        }
                    }
                    if create_backup {
                        existing.seek(SeekFrom::Start(0))?;
                        let bak_name = format!("{}.bak", target_name.to_string_lossy());
                        if HostFileJail::is_denied_entry_name(&bak_name) {
                            return Err(HostFileError::Forbidden(
                                "backup filename is forbidden".to_owned(),
                            ));
                        }
                        let bak_path = parent_dir.join(&bak_name);
                        jail.check_child_allowed_for_delete(&bak_path)?;
                        if let Ok(bmeta) = fs::symlink_metadata(&bak_path)
                            && (is_symlink_or_reparse(&bmeta) || bmeta.is_dir())
                        {
                            return Err(HostFileError::Forbidden(
                                "refusing to overwrite symlink or directory backup path".to_owned(),
                            ));
                        }
                        let bak_tmp =
                            parent_dir.join(format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4()));
                        let mut bak_guard = TempFileGuard::new(bak_tmp.clone());
                        {
                            let mut bak_file = OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(&bak_tmp)?;
                            io::copy(&mut existing, &mut bak_file)?;
                            bak_file.sync_all()?;
                        }
                        drop(existing);
                        fs::rename(&bak_tmp, &bak_path)?;
                        bak_guard.disarm();
                        backup_path = Some(bak_path.to_string_lossy().into_owned());
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if expected_sha256.is_some() {
                    return Err(HostFileError::Conflict(format!(
                        "expected existing file `{}` for sha256 precondition, but file does not exist",
                        canon_target.display()
                    )));
                }
            }
            Err(err) => return Err(HostFileError::Io(err)),
        }

        fs::rename(temp_path, &canon_target)?;
        let final_mode = requested_mode.unwrap_or(DEFAULT_HOST_FILE_MODE) & 0o0777;
        Ok(HostFileWriteResult {
            path: canon_target.to_string_lossy().into_owned(),
            bytes_written,
            sha256: new_sha256,
            backup_path,
            mode: final_mode,
            mode_octal: format!("{final_mode:04o}"),
        })
    }
}

#[cfg(unix)]
fn create_backup_unix(
    jail: &HostFileJail,
    parent_fd: &OwnedFd,
    canon_target: &Path,
    target_name: &OsStr,
    existing_file: &mut File,
    mode: u32,
) -> Result<String, HostFileError> {
    let bak_name = format!("{}.bak", target_name.to_string_lossy());
    if HostFileJail::is_denied_entry_name(&bak_name) {
        return Err(HostFileError::Forbidden(
            "backup filename is permanently forbidden".to_owned(),
        ));
    }
    let parent_dir = canon_target.parent().ok_or_else(|| {
        HostFileError::Forbidden("target lacks parent directory for backup".to_owned())
    })?;
    let bak_path = parent_dir.join(&bak_name);
    jail.check_child_allowed_for_delete(&bak_path)?;
    if let Some(st) = super::jail::statat_nofollow(parent_fd, OsStr::new(&bak_name), &bak_path)? {
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft != FileType::RegularFile {
            return Err(HostFileError::Forbidden(format!(
                "refusing to overwrite symlink or non-regular backup `{}`",
                bak_path.display()
            )));
        }
    }

    let bak_tmp_name = format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4());
    let bak_tmp_path = parent_dir.join(&bak_tmp_name);
    let mut bak_guard = TempFileGuard::new(bak_tmp_path);
    let fd = openat(
        parent_fd,
        &bak_tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode_from_u32(mode & 0o0777),
    )
    .map_err(|err| super::jail::map_errno(err, &bak_path))?;
    let mut bak_file = File::from(fd);
    io::copy(existing_file, &mut bak_file)?;
    bak_file.sync_all()?;
    drop(bak_file);

    renameat(parent_fd, &bak_tmp_name, parent_fd, &bak_name)
        .map_err(|err| super::jail::map_errno(err, &bak_path))?;
    bak_guard.disarm();
    Ok(bak_path.to_string_lossy().into_owned())
}

pub(crate) async fn create_dir(
    jail: HostFileJail,
    req: CreateHostDirRequest,
) -> Result<String, HostFileError> {
    tokio::task::spawn_blocking(move || create_dir_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("create_dir join failed: {err}")))
        })?
}

fn create_dir_blocking(
    jail: &HostFileJail,
    req: &CreateHostDirRequest,
) -> Result<String, HostFileError> {
    let mode = req.mode.unwrap_or(DEFAULT_HOST_DIR_MODE) & 0o0777;
    #[cfg(unix)]
    {
        let (canon_target, dir_name, parent_fd) = jail.open_parent_dir_jailed(&req.path, false)?;
        mkdirat(&parent_fd, &dir_name, mode_from_u32(mode))
            .map_err(|err| super::jail::map_errno(err, &canon_target))?;
        fsync(&parent_fd).map_err(|err| super::jail::map_errno(err, &canon_target))?;
        Ok(canon_target.to_string_lossy().into_owned())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let (canon_target, _parent_dir, _dir_name) =
            jail.open_parent_dir_jailed_path(&req.path, false)?;
        fs::create_dir(&canon_target)?;
        Ok(canon_target.to_string_lossy().into_owned())
    }
}

pub(crate) async fn delete_path(
    jail: HostFileJail,
    req: DeleteHostPathRequest,
) -> Result<String, HostFileError> {
    tokio::task::spawn_blocking(move || delete_path_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!("delete_path join failed: {err}")))
        })?
}

fn delete_path_blocking(
    jail: &HostFileJail,
    req: &DeleteHostPathRequest,
) -> Result<String, HostFileError> {
    #[cfg(unix)]
    {
        let (canon_target, entry_name, parent_fd) = jail.open_parent_dir_jailed(&req.path, true)?;
        let Some(st) = super::jail::statat_nofollow(&parent_fd, &entry_name, &canon_target)? else {
            return Err(HostFileError::NotFound(format!(
                "path `{}` not found",
                canon_target.display()
            )));
        };
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Directory {
            if !req.recursive {
                unlinkat(&parent_fd, &entry_name, AtFlags::REMOVEDIR)
                    .map_err(|err| super::jail::map_errno(err, &canon_target))?;
            } else {
                remove_dir_recursive_unix(jail, &parent_fd, &entry_name, &canon_target)?;
            }
        } else {
            unlinkat(&parent_fd, &entry_name, AtFlags::empty())
                .map_err(|err| super::jail::map_errno(err, &canon_target))?;
        }
        fsync(&parent_fd).map_err(|err| super::jail::map_errno(err, &canon_target))?;
        Ok(canon_target.to_string_lossy().into_owned())
    }
    #[cfg(not(unix))]
    {
        let (canon_target, _parent_dir, _entry_name) =
            jail.open_parent_dir_jailed_path(&req.path, true)?;
        let meta = fs::symlink_metadata(&canon_target).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!("path `{}` not found", canon_target.display()))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if meta.is_dir() && !is_symlink_or_reparse(&meta) {
            if !req.recursive {
                fs::remove_dir(&canon_target).map_err(|err| {
                    if err.kind() == io::ErrorKind::DirectoryNotEmpty {
                        HostFileError::Conflict(format!(
                            "directory `{}` is not empty; pass recursive=true to delete",
                            canon_target.display()
                        ))
                    } else {
                        HostFileError::Io(err)
                    }
                })?;
            } else {
                remove_dir_recursive_non_unix(jail, &canon_target)?;
            }
        } else {
            fs::remove_file(&canon_target)?;
        }
        Ok(canon_target.to_string_lossy().into_owned())
    }
}

#[cfg(unix)]
fn remove_dir_recursive_unix(
    jail: &HostFileJail,
    parent_fd: &OwnedFd,
    dir_name: &OsStr,
    dir_path: &Path,
) -> Result<(), HostFileError> {
    let dir_fd = openat(
        parent_fd,
        dir_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| super::jail::map_errno(err, dir_path))?;

    let mut children = Vec::new();
    {
        let mut dir =
            Dir::read_from(&dir_fd).map_err(|err| super::jail::map_errno(err, dir_path))?;
        while let Some(item_res) = dir.read() {
            let item = item_res.map_err(|err| super::jail::map_errno(err, dir_path))?;
            let raw_name = item.file_name().to_bytes();
            if raw_name == b"." || raw_name == b".." {
                continue;
            }
            children.push(OsStr::from_bytes(raw_name).to_owned());
        }
    }

    for child_name in children {
        let child_path = dir_path.join(&child_name);
        jail.check_child_allowed_for_delete(&child_path)?;
        let Some(st) = super::jail::statat_nofollow(&dir_fd, &child_name, &child_path)? else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            remove_dir_recursive_unix(jail, &dir_fd, &child_name, &child_path)?;
        } else {
            unlinkat(&dir_fd, &child_name, AtFlags::empty())
                .map_err(|err| super::jail::map_errno(err, &child_path))?;
        }
    }
    drop(dir_fd);

    unlinkat(parent_fd, dir_name, AtFlags::REMOVEDIR).map_err(|err| {
        if err == Errno::NOTEMPTY {
            HostFileError::Conflict(format!(
                "directory `{}` could not be emptied",
                dir_path.display()
            ))
        } else {
            super::jail::map_errno(err, dir_path)
        }
    })
}

#[cfg(not(unix))]
fn remove_dir_recursive_non_unix(
    jail: &HostFileJail,
    dir_path: &Path,
) -> Result<(), HostFileError> {
    for item_res in fs::read_dir(dir_path)? {
        let item = item_res?;
        let child_path = item.path();
        jail.check_child_allowed_for_delete(&child_path)?;
        let meta = fs::symlink_metadata(&child_path)?;
        if meta.is_dir() && !is_symlink_or_reparse(&meta) {
            remove_dir_recursive_non_unix(jail, &child_path)?;
        } else if is_symlink_or_reparse(&meta) && meta.is_dir() {
            fs::remove_dir(&child_path)?;
        } else {
            fs::remove_file(&child_path)?;
        }
    }
    fs::remove_dir(dir_path)?;
    Ok(())
}

fn hash_and_detect_binary(file: &mut File) -> Result<(String, bool), HostFileError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    let mut probed = 0_usize;
    let mut is_binary = false;
    let mut total = 0_usize;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > MAX_HOST_FILE_TRANSFER_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "file size exceeds maximum {MAX_HOST_FILE_TRANSFER_BYTES} bytes"
            )));
        }
        hasher.update(&buf[..n]);
        if !is_binary && probed < BINARY_PROBE_BYTES {
            let take = (BINARY_PROBE_BYTES - probed).min(n);
            if memchr(0, &buf[..take]).is_some() {
                is_binary = true;
            }
            probed += take;
        }
    }
    Ok((hex::encode(hasher.finalize()), is_binary))
}

const fn kind_sort_rank(kind: HostFileEntryKind) -> u8 {
    match kind {
        HostFileEntryKind::Dir => 0,
        HostFileEntryKind::File => 1,
        HostFileEntryKind::Symlink => 2,
        HostFileEntryKind::Other => 3,
    }
}

fn truncate_utf8(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

fn load_unix_id_maps() -> (HashMap<u32, String>, HashMap<u32, String>) {
    #[cfg(unix)]
    {
        (
            parse_colon_id_file(Path::new("/etc/passwd")),
            parse_colon_id_file(Path::new("/etc/group")),
        )
    }
    #[cfg(not(unix))]
    {
        (HashMap::new(), HashMap::new())
    }
}

#[cfg(unix)]
fn mode_bits_u32(raw: RawMode) -> u32 {
    let m = Mode::from_raw_mode(raw);
    let mut bits = 0_u32;
    for (flag, val) in [
        (Mode::SUID, 0o4000),
        (Mode::SGID, 0o2000),
        (Mode::SVTX, 0o1000),
        (Mode::RUSR, 0o0400),
        (Mode::WUSR, 0o0200),
        (Mode::XUSR, 0o0100),
        (Mode::RGRP, 0o0040),
        (Mode::WGRP, 0o0020),
        (Mode::XGRP, 0o0010),
        (Mode::ROTH, 0o0004),
        (Mode::WOTH, 0o0002),
        (Mode::XOTH, 0o0001),
    ] {
        if m.contains(flag) {
            bits |= val;
        }
    }
    bits
}

#[cfg(unix)]
fn mode_from_u32(bits: u32) -> Mode {
    let mut m = Mode::empty();
    for (flag, val) in [
        (Mode::SUID, 0o4000),
        (Mode::SGID, 0o2000),
        (Mode::SVTX, 0o1000),
        (Mode::RUSR, 0o0400),
        (Mode::WUSR, 0o0200),
        (Mode::XUSR, 0o0100),
        (Mode::RGRP, 0o0040),
        (Mode::WGRP, 0o0020),
        (Mode::XGRP, 0o0010),
        (Mode::ROTH, 0o0004),
        (Mode::WOTH, 0o0002),
        (Mode::XOTH, 0o0001),
    ] {
        if (bits & val) != 0 {
            m |= flag;
        }
    }
    m
}

#[cfg(unix)]
fn parse_colon_id_file(path: &Path) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines() {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else {
            continue;
        };
        let _pw = parts.next();
        let Some(id_str) = parts.next() else {
            continue;
        };
        if let Ok(id) = id_str.parse::<u32>()
            && !name.is_empty()
        {
            map.entry(id).or_insert_with(|| name.to_owned());
        }
    }
    map
}
