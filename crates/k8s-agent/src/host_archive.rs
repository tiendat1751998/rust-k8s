//! Stage 6 Track 3B pure-Rust `.tar.gz` host archive compress & extract (ZipSlip, symlink/device,
//! PAX/GNU heap-OOM, and zip-bomb proof) with Unix `HostFileJail` `openat`/`O_NOFOLLOW`/`fchmod`/`renameat`.

use std::collections::{HashSet, VecDeque};
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use common::HOST_ARCHIVE_MODE_MASK;
use common::{
    CompressHostPathsRequest, ExtractHostArchiveRequest, HostArchiveExtractedResult,
    HostArchiveResult, MAX_HOST_ARCHIVE_ENTRIES, MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES,
    MAX_HOST_ARCHIVE_TOTAL_BYTES, validate_archive_member_rel_path,
};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tar::{Archive, Builder, EntryType, Header};
use uuid::Uuid;

use crate::host_files::jail::{
    HostFileError, HostFileJail, TEMP_FILE_PREFIX, is_symlink_or_reparse,
};

const IO_BUF_BYTES: usize = 64 * 1024;
/// Maximum PAX extended header (`'x'`) payload size (`8 KiB`) before rejecting without heap OOM.
const MAX_PAX_HEADER_BYTES: u64 = 8 * 1024;
/// Maximum GNU LongName (`'L'`) payload size (`4 KiB`) before rejecting without heap OOM.
const MAX_GNU_LONG_NAME_BYTES: u64 = 4 * 1024;
/// Maximum raw tar headers allowed per archive (prevents empty PAX header flood).
const MAX_RAW_TAR_HEADERS: usize = MAX_HOST_ARCHIVE_ENTRIES * 3;
/// Upper bound on total decompressed tar stream (payload + 1 KiB metadata slack per allowed entry)
/// to abort gzip zip bombs immediately before tar parsing can burn CPU on padded zero blocks.
const MAX_DECOMPRESSED_TAR_STREAM_BYTES: u64 =
    MAX_HOST_ARCHIVE_TOTAL_BYTES + ((MAX_HOST_ARCHIVE_ENTRIES as u64) + 32) * 1024;

pub(crate) async fn compress_paths(
    jail: HostFileJail,
    req: CompressHostPathsRequest,
) -> Result<HostArchiveResult, HostFileError> {
    tokio::task::spawn_blocking(move || compress_paths_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!(
                "compress_paths join failed: {err}"
            )))
        })?
}

pub(crate) async fn extract_archive(
    jail: HostFileJail,
    req: ExtractHostArchiveRequest,
) -> Result<HostArchiveExtractedResult, HostFileError> {
    tokio::task::spawn_blocking(move || extract_archive_blocking(&jail, &req))
        .await
        .map_err(|err| {
            HostFileError::Io(io::Error::other(format!(
                "extract_archive join failed: {err}"
            )))
        })?
}

struct TempUnlinkGuard {
    path: Option<PathBuf>,
}

impl TempUnlinkGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempUnlinkGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

struct HashingCountingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingCountingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(self) -> (W, u64, String) {
        let hex = hex::encode(self.hasher.finalize());
        (self.inner, self.written, hex)
    }
}

impl<W: Write> Write for HashingCountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct BoundedStreamReader<R> {
    inner: R,
    read_bytes: u64,
    max_bytes: u64,
}

impl<R: Read> BoundedStreamReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.max_bytes.saturating_sub(self.read_bytes);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "archive decompressed stream exceeds zip-bomb limit ({} bytes)",
                        self.max_bytes
                    ),
                ));
            }
            return Ok(0);
        }
        let cap = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        let n = self.inner.read(&mut buf[..cap])?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        Ok(n)
    }
}

#[derive(Default)]
struct PendingTarExtMeta {
    pax_path: Option<String>,
    pax_size: Option<u64>,
    gnu_long_name: Option<String>,
}

impl PendingTarExtMeta {
    fn is_any_set(&self) -> bool {
        self.pax_path.is_some() || self.pax_size.is_some() || self.gnu_long_name.is_some()
    }
}

fn compress_paths_blocking(
    jail: &HostFileJail,
    req: &CompressHostPathsRequest,
) -> Result<HostArchiveResult, HostFileError> {
    req.validate()
        .map_err(|e| HostFileError::InvalidInput(e.to_string()))?;

    let archive_resolved = jail.resolve_path(&req.archive_path, false)?;
    #[cfg(unix)]
    let (archive_canon, archive_file_name, archive_parent_fd) =
        jail.open_parent_dir_jailed(&req.archive_path, false)?;
    #[cfg(not(unix))]
    let (archive_canon, archive_parent_dir, _archive_file_name) =
        jail.open_parent_dir_jailed_path(&req.archive_path, false)?;

    let Some(parent_dir) = archive_canon.parent() else {
        return Err(HostFileError::Forbidden(
            "archive destination has no parent directory".to_owned(),
        ));
    };

    #[cfg(unix)]
    {
        use crate::host_files::jail::statat_nofollow;
        use rustix::fs::FileType;

        if let Some(existing) =
            statat_nofollow(&archive_parent_fd, &archive_file_name, &archive_canon)?
        {
            if !req.overwrite {
                return Err(HostFileError::Conflict(format!(
                    "archive `{}` already exists (pass overwrite=true to replace)",
                    req.archive_path
                )));
            }
            let ft = FileType::from_raw_mode(existing.st_mode);
            if ft != FileType::RegularFile {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite symlink, directory, or special file `{}`",
                    req.archive_path
                )));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = archive_parent_dir;
        if let Ok(existing_meta) = fs::symlink_metadata(&archive_canon) {
            if !req.overwrite {
                return Err(HostFileError::Conflict(format!(
                    "archive `{}` already exists (pass overwrite=true to replace)",
                    req.archive_path
                )));
            }
            if is_symlink_or_reparse(&existing_meta) || existing_meta.is_dir() {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to overwrite symlink or directory `{}`",
                    req.archive_path
                )));
            }
        }
    }

    // Resolve and validate all source paths up front before touching disk.
    let mut resolved_sources = Vec::with_capacity(req.source_paths.len());
    for raw_src in &req.source_paths {
        let res = jail.resolve_path(raw_src, false)?;
        if res.canon_path == archive_resolved.canon_path {
            return Err(HostFileError::InvalidInput(
                "archive_path cannot be listed inside source_paths".to_owned(),
            ));
        }
        let meta = fs::symlink_metadata(&res.canon_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!("source path `{raw_src}` not found"))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if is_symlink_or_reparse(&meta) || (!meta.is_file() && !meta.is_dir()) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to archive symlink or special file `{raw_src}`"
            )));
        }
        resolved_sources.push(res.canon_path);
    }

    let tmp_name = format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4());
    let tmp_path = parent_dir.join(&tmp_name);
    let mut guard = TempUnlinkGuard::new(tmp_path.clone());
    #[cfg(unix)]
    let tmp_file = {
        use crate::host_files::jail::map_errno;
        use rustix::fs::{Mode, OFlags, openat};
        let fd = openat(
            &archive_parent_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|errno| map_errno(errno, &archive_canon))?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let tmp_file = create_private_temp_file(&tmp_path)?;

    let hash_writer = HashingCountingWriter::new(tmp_file);
    let gz_writer = GzEncoder::new(hash_writer, Compression::default());
    let mut builder = Builder::new(gz_writer);
    builder.follow_symlinks(false);

    let mut entries_archived: u64 = 0;
    let mut uncompressed_bytes: u64 = 0;
    let mut seen_member_paths: HashSet<String> = HashSet::new();

    for src_root in &resolved_sources {
        let base_name = src_root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                HostFileError::InvalidInput("source path has invalid name".to_owned())
            })?;
        let base_rel = validate_archive_member_rel_path(base_name)
            .map_err(|e| HostFileError::Forbidden(e.to_string()))?;

        let mut queue: VecDeque<(PathBuf, String)> = VecDeque::new();
        queue.push_back((src_root.clone(), base_rel));

        while let Some((cur_path, rel_name)) = queue.pop_front() {
            if cur_path == archive_canon || cur_path == tmp_path {
                continue;
            }
            jail.check_child_allowed_for_read(&cur_path)?;
            let meta = fs::symlink_metadata(&cur_path)?;
            if is_symlink_or_reparse(&meta) {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to archive symlink `{}`",
                    cur_path.display()
                )));
            }
            if !meta.is_file() && !meta.is_dir() {
                return Err(HostFileError::Forbidden(format!(
                    "refusing to archive special file `{}`",
                    cur_path.display()
                )));
            }
            if entries_archived >= MAX_HOST_ARCHIVE_ENTRIES as u64 {
                return Err(HostFileError::InvalidInput(format!(
                    "archive exceeds maximum {MAX_HOST_ARCHIVE_ENTRIES} entries"
                )));
            }

            let safe_rel = validate_archive_member_rel_path(&rel_name)
                .map_err(|e| HostFileError::Forbidden(e.to_string()))?;
            if !seen_member_paths.insert(safe_rel.clone()) {
                return Err(HostFileError::Conflict(format!(
                    "duplicate archive member path `{safe_rel}`"
                )));
            }

            if meta.is_dir() {
                let mut hdr = Header::new_ustar();
                hdr.set_entry_type(EntryType::Directory);
                hdr.set_size(0);
                hdr.set_mode(safe_archive_mode(&meta, true));
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_mtime(file_mtime_secs(&meta));
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, format!("{safe_rel}/"), io::empty())
                    .map_err(HostFileError::Io)?;
                entries_archived = entries_archived.saturating_add(1);

                let mut children: Vec<PathBuf> = fs::read_dir(&cur_path)?
                    .flatten()
                    .map(|e| e.path())
                    .collect();
                children.sort();
                for child in children {
                    let Some(child_name) = child.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if child_name.starts_with(TEMP_FILE_PREFIX) {
                        continue;
                    }
                    let next_rel = format!("{safe_rel}/{child_name}");
                    queue.push_back((child, next_rel));
                }
            } else {
                let cur_str = cur_path.to_string_lossy();
                let (_file_canon, file, _fd_meta) = jail.open_regular_file_read(&cur_str)?;
                let fd_fs_meta = file.metadata()?;
                let file_len = fd_fs_meta.len();
                if uncompressed_bytes.saturating_add(file_len) > MAX_HOST_ARCHIVE_TOTAL_BYTES {
                    return Err(HostFileError::InvalidInput(format!(
                        "archive input exceeds maximum {MAX_HOST_ARCHIVE_TOTAL_BYTES} uncompressed bytes"
                    )));
                }
                let mut hdr = Header::new_ustar();
                hdr.set_entry_type(EntryType::Regular);
                hdr.set_size(file_len);
                hdr.set_mode(safe_archive_mode(&fd_fs_meta, false));
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_mtime(file_mtime_secs(&fd_fs_meta));
                hdr.set_cksum();
                builder
                    .append_data(&mut hdr, &safe_rel, file.take(file_len))
                    .map_err(HostFileError::Io)?;
                uncompressed_bytes = uncompressed_bytes.saturating_add(file_len);
                entries_archived = entries_archived.saturating_add(1);
            }
        }
    }

    let gz_writer = builder.into_inner().map_err(HostFileError::Io)?;
    let hash_writer = gz_writer.finish().map_err(HostFileError::Io)?;
    let (mut file, compressed_bytes, sha256) = hash_writer.finish();
    file.flush()?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use crate::host_files::jail::{map_errno, statat_nofollow};
        use rustix::fs::renameat;
        if !req.overwrite
            && statat_nofollow(&archive_parent_fd, &archive_file_name, &archive_canon)?.is_some()
        {
            return Err(HostFileError::Conflict(format!(
                "archive `{}` already exists (pass overwrite=true to replace)",
                req.archive_path
            )));
        }
        renameat(
            &archive_parent_fd,
            &tmp_name,
            &archive_parent_fd,
            &archive_file_name,
        )
        .map_err(|errno| map_errno(errno, &archive_canon))?;
    }
    #[cfg(not(unix))]
    {
        if req.overwrite && fs::symlink_metadata(&archive_canon).is_ok() {
            fs::remove_file(&archive_canon)?;
        }
        fs::rename(&tmp_path, &archive_canon)?;
    }
    guard.disarm();

    Ok(HostArchiveResult {
        archive_path: archive_canon.to_string_lossy().into_owned(),
        entries_archived,
        uncompressed_bytes,
        compressed_bytes,
        sha256,
    })
}

fn extract_archive_blocking(
    jail: &HostFileJail,
    req: &ExtractHostArchiveRequest,
) -> Result<HostArchiveExtractedResult, HostFileError> {
    req.validate()
        .map_err(|e| HostFileError::InvalidInput(e.to_string()))?;

    let (archive_canon, archive_file, _) = jail.open_regular_file_read(&req.archive_path)?;
    let dest_resolved = jail.resolve_path(&req.destination_dir, false)?;

    #[cfg(unix)]
    let dest_root_fd = ensure_dest_root_dir_unix(jail, &req.destination_dir)?;
    #[cfg(not(unix))]
    ensure_dest_root_dir_non_unix(&dest_resolved.canon_path, &req.destination_dir)?;

    let gz_reader = GzDecoder::new(archive_file);
    let bounded_reader = BoundedStreamReader::new(gz_reader, MAX_DECOMPRESSED_TAR_STREAM_BYTES);
    let mut archive = Archive::new(bounded_reader);
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);

    let mut entries_extracted: u64 = 0;
    let mut bytes_extracted: u64 = 0;
    let mut total_payload_bytes: u64 = 0;
    let mut skipped_existing: u64 = 0;
    let mut total_entries_seen: usize = 0;
    let mut raw_headers_seen: usize = 0;
    let mut pending = PendingTarExtMeta::default();

    // Use `raw(true)` so `tar-0.4.46` never allocates unbounded heap memory via `read_all()`
    // on malicious PAX (`'x'`/`'g'`) or GNU LongName/LongLink (`'L'`/`'K'`) headers.
    let entries = archive.entries().map_err(map_tar_io_err)?.raw(true);
    for entry_res in entries {
        let mut entry = entry_res.map_err(map_tar_io_err)?;
        raw_headers_seen = raw_headers_seen.saturating_add(1);
        if raw_headers_seen > MAX_RAW_TAR_HEADERS {
            return Err(HostFileError::InvalidInput(format!(
                "archive exceeds maximum {MAX_RAW_TAR_HEADERS} raw tar headers"
            )));
        }

        let entry_type = entry.header().entry_type();
        match entry_type {
            EntryType::XGlobalHeader => {
                return Err(HostFileError::Forbidden(
                    "archive contains forbidden PAX global header ('g')".to_owned(),
                ));
            }
            EntryType::GNULongLink => {
                return Err(HostFileError::Forbidden(
                    "archive contains forbidden GNU long-link header ('K')".to_owned(),
                ));
            }
            EntryType::XHeader => {
                let sz = entry.header().size().map_err(map_tar_io_err)?;
                if sz > MAX_PAX_HEADER_BYTES {
                    return Err(HostFileError::InvalidInput(format!(
                        "PAX extended header size ({sz} bytes) exceeds maximum {MAX_PAX_HEADER_BYTES} bytes"
                    )));
                }
                if pending.pax_path.is_some() || pending.pax_size.is_some() {
                    return Err(HostFileError::InvalidInput(
                        "duplicate consecutive PAX extended headers are forbidden".to_owned(),
                    ));
                }
                let raw_pax = read_bounded_ext_header(&mut entry, MAX_PAX_HEADER_BYTES, "PAX")?;
                parse_pax_attributes(&raw_pax, &mut pending)?;
                continue;
            }
            EntryType::GNULongName => {
                let sz = entry.header().size().map_err(map_tar_io_err)?;
                if sz > MAX_GNU_LONG_NAME_BYTES {
                    return Err(HostFileError::InvalidInput(format!(
                        "GNU LongName header size ({sz} bytes) exceeds maximum {MAX_GNU_LONG_NAME_BYTES} bytes"
                    )));
                }
                if pending.gnu_long_name.is_some() {
                    return Err(HostFileError::InvalidInput(
                        "duplicate consecutive GNU LongName headers are forbidden".to_owned(),
                    ));
                }
                let mut raw_name =
                    read_bounded_ext_header(&mut entry, MAX_GNU_LONG_NAME_BYTES, "GNU LongName")?;
                while raw_name.last() == Some(&0) {
                    raw_name.pop();
                }
                let name_str = String::from_utf8(raw_name).map_err(|_| {
                    HostFileError::Forbidden("GNU LongName header is not valid UTF-8".to_owned())
                })?;
                pending.gnu_long_name = Some(name_str);
                continue;
            }
            EntryType::Regular | EntryType::Directory => {}
            EntryType::Symlink | EntryType::Link => {
                return Err(HostFileError::Forbidden(
                    "archive contains forbidden symlink or hardlink entry".to_owned(),
                ));
            }
            EntryType::Char | EntryType::Block | EntryType::Fifo => {
                return Err(HostFileError::Forbidden(
                    "archive contains forbidden device or FIFO entry".to_owned(),
                ));
            }
            other => {
                return Err(HostFileError::Forbidden(format!(
                    "archive contains unsupported entry type {:?}",
                    other
                )));
            }
        }

        total_entries_seen = total_entries_seen.saturating_add(1);
        if total_entries_seen > MAX_HOST_ARCHIVE_ENTRIES {
            return Err(HostFileError::InvalidInput(format!(
                "archive exceeds maximum {MAX_HOST_ARCHIVE_ENTRIES} entries"
            )));
        }

        let pax_path = pending.pax_path.take();
        let pax_size = pending.pax_size.take();
        let gnu_name = pending.gnu_long_name.take();

        let raw_path_owned: String = if let Some(p) = pax_path {
            p
        } else if let Some(g) = gnu_name {
            g
        } else {
            let hdr_bytes = entry.header().path_bytes();
            std::str::from_utf8(hdr_bytes.as_ref())
                .map_err(|_| {
                    HostFileError::Forbidden("archive member path is not valid UTF-8".to_owned())
                })?
                .to_owned()
        };

        if entry_type == EntryType::Directory && matches!(raw_path_owned.as_str(), "." | "./") {
            continue;
        }
        let rel_norm = validate_archive_member_rel_path(&raw_path_owned)
            .map_err(|e| HostFileError::Forbidden(e.to_string()))?;

        let target_path = join_validated_rel(&dest_resolved.canon_path, &rel_norm)?;
        jail.check_child_allowed_for_read(&target_path)?;

        let raw_mode = entry.header().mode().unwrap_or(0o0644);

        if entry_type == EntryType::Directory {
            #[cfg(unix)]
            {
                let dir_fd = ensure_safe_dir_chain_unix(
                    &dest_root_fd,
                    &dest_resolved.canon_path,
                    &rel_norm,
                    jail,
                )?;
                apply_extracted_mode_fd(&dir_fd, raw_mode, true)?;
            }
            #[cfg(not(unix))]
            {
                ensure_safe_dir_chain_non_unix(&dest_resolved.canon_path, &rel_norm, jail)?;
                let _ = raw_mode;
            }
            entries_extracted = entries_extracted.saturating_add(1);
            continue;
        }

        let ustar_size = entry.header().size().map_err(map_tar_io_err)?;
        let effective_size = pax_size.map_or(ustar_size, |ps| ps.max(ustar_size));
        if effective_size > MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "archive member `{rel_norm}` size ({effective_size} bytes) exceeds maximum {MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES} bytes"
            )));
        }
        if total_payload_bytes.saturating_add(effective_size) > MAX_HOST_ARCHIVE_TOTAL_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "archive extraction exceeds zip-bomb limit ({MAX_HOST_ARCHIVE_TOTAL_BYTES} bytes)"
            )));
        }
        // Any valid <= 64 MiB member fits natively in USTAR octal size (up to 8 GiB).
        // Rejecting mismatched PAX `size=` prevents stream desynchronization under `raw(true)`.
        if let Some(ps) = pax_size
            && ps != ustar_size
        {
            return Err(HostFileError::InvalidInput(format!(
                "archive member `{rel_norm}` has mismatched PAX size ({ps}) vs USTAR size ({ustar_size})"
            )));
        }

        let parent_rel_str = Path::new(&rel_norm)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        #[cfg(unix)]
        let parent_fd_opt = if parent_rel_str.is_empty() {
            None
        } else {
            Some(ensure_safe_dir_chain_unix(
                &dest_root_fd,
                &dest_resolved.canon_path,
                &parent_rel_str,
                jail,
            )?)
        };
        #[cfg(not(unix))]
        if !parent_rel_str.is_empty() {
            ensure_safe_dir_chain_non_unix(&dest_resolved.canon_path, &parent_rel_str, jail)?;
        }

        let Some(file_name) = target_path.file_name() else {
            return Err(HostFileError::Forbidden(
                "extracted target has no filename".to_owned(),
            ));
        };

        #[cfg(unix)]
        {
            use crate::host_files::jail::{map_errno, statat_nofollow};
            use rustix::fs::{FileType, Mode, OFlags, openat, renameat};

            let active_parent_fd = parent_fd_opt.as_ref().unwrap_or(&dest_root_fd);
            if let Some(existing) = statat_nofollow(active_parent_fd, file_name, &target_path)? {
                let ft = FileType::from_raw_mode(existing.st_mode);
                if ft == FileType::Symlink {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to extract over existing symlink `{}`",
                        target_path.display()
                    )));
                }
                if ft == FileType::Directory {
                    return Err(HostFileError::Conflict(format!(
                        "cannot overwrite directory `{}` with archive file",
                        target_path.display()
                    )));
                }
                if ft != FileType::RegularFile {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to extract over special file `{}`",
                        target_path.display()
                    )));
                }
                if !req.overwrite {
                    drain_skipped_entry(&mut entry, &rel_norm, &mut total_payload_bytes)?;
                    skipped_existing = skipped_existing.saturating_add(1);
                    continue;
                }
            }

            let Some(parent_dir) = target_path.parent() else {
                return Err(HostFileError::Forbidden(
                    "extracted target has no parent directory".to_owned(),
                ));
            };
            let tmp_name = format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4());
            let tmp_file_path = parent_dir.join(&tmp_name);
            let mut tmp_guard = TempUnlinkGuard::new(tmp_file_path);

            let fd = openat(
                active_parent_fd,
                &tmp_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|errno| map_errno(errno, &target_path))?;
            let mut out_file = File::from(fd);

            let written = extract_entry_to_file(
                &mut entry,
                &mut out_file,
                &rel_norm,
                &mut total_payload_bytes,
            )?;
            out_file.flush()?;
            apply_extracted_mode_fd(&out_file, raw_mode, false)?;
            drop(out_file);

            if !req.overwrite
                && statat_nofollow(active_parent_fd, file_name, &target_path)?.is_some()
            {
                skipped_existing = skipped_existing.saturating_add(1);
                continue;
            }
            renameat(active_parent_fd, &tmp_name, active_parent_fd, file_name)
                .map_err(|errno| map_errno(errno, &target_path))?;
            tmp_guard.disarm();
            bytes_extracted = bytes_extracted.saturating_add(written);
            entries_extracted = entries_extracted.saturating_add(1);
        }

        #[cfg(not(unix))]
        {
            let _ = (file_name, raw_mode);
            let mut existing_file = false;
            match fs::symlink_metadata(&target_path) {
                Ok(existing) => {
                    if is_symlink_or_reparse(&existing) {
                        return Err(HostFileError::Forbidden(format!(
                            "refusing to extract over existing symlink `{}`",
                            target_path.display()
                        )));
                    }
                    if existing.is_dir() {
                        return Err(HostFileError::Conflict(format!(
                            "cannot overwrite directory `{}` with archive file",
                            target_path.display()
                        )));
                    }
                    if !req.overwrite {
                        drain_skipped_entry(&mut entry, &rel_norm, &mut total_payload_bytes)?;
                        skipped_existing = skipped_existing.saturating_add(1);
                        continue;
                    }
                    existing_file = true;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(HostFileError::Io(err)),
            }

            let Some(parent_dir) = target_path.parent() else {
                return Err(HostFileError::Forbidden(
                    "extracted target has no parent directory".to_owned(),
                ));
            };
            let tmp_file_path = parent_dir.join(format!("{TEMP_FILE_PREFIX}{}", Uuid::new_v4()));
            let mut tmp_guard = TempUnlinkGuard::new(tmp_file_path.clone());
            let mut out_file = create_private_temp_file(&tmp_file_path)?;

            let written = extract_entry_to_file(
                &mut entry,
                &mut out_file,
                &rel_norm,
                &mut total_payload_bytes,
            )?;
            out_file.flush()?;
            drop(out_file);

            if existing_file {
                fs::remove_file(&target_path)?;
            }
            fs::rename(&tmp_file_path, &target_path)?;
            tmp_guard.disarm();
            bytes_extracted = bytes_extracted.saturating_add(written);
            entries_extracted = entries_extracted.saturating_add(1);
        }
    }

    if pending.is_any_set() {
        return Err(HostFileError::InvalidInput(
            "archive ended with dangling PAX or GNU LongName header".to_owned(),
        ));
    }

    Ok(HostArchiveExtractedResult {
        archive_path: archive_canon.to_string_lossy().into_owned(),
        destination_dir: dest_resolved.canon_path.to_string_lossy().into_owned(),
        entries_extracted,
        bytes_extracted,
        skipped_existing,
    })
}

fn read_bounded_ext_header<R: Read>(
    entry: &mut R,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, HostFileError> {
    let mut buf = Vec::new();
    entry
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(map_tar_io_err)?;
    if buf.len() as u64 > max_bytes {
        return Err(HostFileError::InvalidInput(format!(
            "{label} header payload exceeds maximum {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

fn parse_pax_attributes(raw: &[u8], pending: &mut PendingTarExtMeta) -> Result<(), HostFileError> {
    let mut pos = 0_usize;
    while pos < raw.len() {
        let Some(sp_rel) = raw[pos..].iter().position(|&b| b == b' ') else {
            return Err(HostFileError::InvalidInput(
                "malformed PAX extended header record (missing length delimiter)".to_owned(),
            ));
        };
        let len_str = std::str::from_utf8(&raw[pos..pos + sp_rel]).map_err(|_| {
            HostFileError::InvalidInput("invalid UTF-8 in PAX record length".to_owned())
        })?;
        let rec_len = len_str.parse::<usize>().map_err(|_| {
            HostFileError::InvalidInput("invalid integer in PAX record length".to_owned())
        })?;
        if rec_len < sp_rel + 2 || pos.saturating_add(rec_len) > raw.len() {
            return Err(HostFileError::InvalidInput(
                "truncated or out-of-bounds PAX record length".to_owned(),
            ));
        }
        let rec = &raw[pos..pos + rec_len];
        if rec.last() != Some(&b'\n') {
            return Err(HostFileError::InvalidInput(
                "PAX record missing trailing newline".to_owned(),
            ));
        }
        let body = &rec[sp_rel + 1..rec_len - 1];
        if let Some(eq_idx) = body.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&body[..eq_idx]).map_err(|_| {
                HostFileError::InvalidInput("invalid UTF-8 in PAX attribute key".to_owned())
            })?;
            let val_bytes = &body[eq_idx + 1..];
            match key {
                "path" => {
                    if val_bytes.len() as u64 > MAX_GNU_LONG_NAME_BYTES {
                        return Err(HostFileError::InvalidInput(format!(
                            "PAX path attribute exceeds {MAX_GNU_LONG_NAME_BYTES} bytes"
                        )));
                    }
                    let path_val = std::str::from_utf8(val_bytes).map_err(|_| {
                        HostFileError::Forbidden("PAX path attribute is not valid UTF-8".to_owned())
                    })?;
                    pending.pax_path = Some(path_val.to_owned());
                }
                "linkpath" => {
                    return Err(HostFileError::Forbidden(
                        "PAX linkpath attribute is forbidden".to_owned(),
                    ));
                }
                "size" => {
                    let sz_str = std::str::from_utf8(val_bytes).map_err(|_| {
                        HostFileError::InvalidInput("PAX size attribute is not UTF-8".to_owned())
                    })?;
                    let sz = sz_str.parse::<u64>().map_err(|_| {
                        HostFileError::InvalidInput(
                            "PAX size attribute is not a valid unsigned integer".to_owned(),
                        )
                    })?;
                    pending.pax_size = Some(sz);
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
    Ok(())
}

fn extract_entry_to_file<R: Read>(
    entry: &mut R,
    out_file: &mut File,
    rel_norm: &str,
    total_payload_bytes: &mut u64,
) -> Result<u64, HostFileError> {
    let mut buf = [0u8; IO_BUF_BYTES];
    let mut file_written: u64 = 0;
    loop {
        let n = entry.read(&mut buf).map_err(map_tar_io_err)?;
        if n == 0 {
            break;
        }
        file_written = file_written.saturating_add(n as u64);
        *total_payload_bytes = total_payload_bytes.saturating_add(n as u64);
        if file_written > MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "archive member `{rel_norm}` exceeded single-file limit ({MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES} bytes)"
            )));
        }
        if *total_payload_bytes > MAX_HOST_ARCHIVE_TOTAL_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "archive extraction exceeded zip-bomb limit ({MAX_HOST_ARCHIVE_TOTAL_BYTES} bytes)"
            )));
        }
        out_file.write_all(&buf[..n])?;
    }
    Ok(file_written)
}

fn drain_skipped_entry<R: Read>(
    entry: &mut R,
    rel_norm: &str,
    total_payload_bytes: &mut u64,
) -> Result<(), HostFileError> {
    let mut buf = [0u8; IO_BUF_BYTES];
    let mut skipped_len: u64 = 0;
    loop {
        let n = entry.read(&mut buf).map_err(map_tar_io_err)?;
        if n == 0 {
            break;
        }
        skipped_len = skipped_len.saturating_add(n as u64);
        *total_payload_bytes = total_payload_bytes.saturating_add(n as u64);
        if skipped_len > MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "skipped archive member `{rel_norm}` exceeded single-file limit ({MAX_HOST_ARCHIVE_SINGLE_FILE_BYTES} bytes)"
            )));
        }
        if *total_payload_bytes > MAX_HOST_ARCHIVE_TOTAL_BYTES {
            return Err(HostFileError::InvalidInput(format!(
                "archive extraction exceeded zip-bomb limit ({MAX_HOST_ARCHIVE_TOTAL_BYTES} bytes)"
            )));
        }
    }
    Ok(())
}

fn join_validated_rel(base: &Path, rel_norm: &str) -> Result<PathBuf, HostFileError> {
    let mut out = base.to_path_buf();
    for seg in rel_norm.split('/') {
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(s)), None) => out.push(s),
            _ => {
                return Err(HostFileError::Forbidden(format!(
                    "invalid archive member path component `{seg}`"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn ensure_dest_root_dir_unix(
    jail: &HostFileJail,
    raw_dest: &str,
) -> Result<std::os::fd::OwnedFd, HostFileError> {
    use crate::host_files::jail::map_errno;
    use rustix::fs::{Mode, OFlags, mkdirat, openat};

    match jail.open_dir_jailed(raw_dest) {
        Ok((_canon, fd)) => Ok(fd),
        Err(HostFileError::NotFound(_)) => {
            let (canon, name, parent_fd) = jail.open_parent_dir_jailed(raw_dest, false)?;
            mkdirat(&parent_fd, &name, Mode::from_raw_mode(0o0755))
                .map_err(|errno| map_errno(errno, &canon))?;
            openat(
                &parent_fd,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|errno| map_errno(errno, &canon))
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn ensure_dest_root_dir_non_unix(dest_canon: &Path, raw_dest: &str) -> Result<(), HostFileError> {
    match fs::symlink_metadata(dest_canon) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(HostFileError::Forbidden(format!(
                    "destination_dir `{raw_dest}` must be a real non-symlink directory"
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dest_canon.parent() {
                let pmeta = fs::symlink_metadata(parent).map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        HostFileError::NotFound(format!(
                            "destination parent directory `{}` does not exist",
                            parent.display()
                        ))
                    } else {
                        HostFileError::Io(e)
                    }
                })?;
                if is_symlink_or_reparse(&pmeta) || !pmeta.is_dir() {
                    return Err(HostFileError::Forbidden(
                        "destination parent must be a real non-symlink directory".to_owned(),
                    ));
                }
            }
            fs::create_dir(dest_canon)?;
        }
        Err(err) => return Err(HostFileError::Io(err)),
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_safe_dir_chain_unix(
    dest_root_fd: &std::os::fd::OwnedFd,
    dest_root_path: &Path,
    rel_dir: &str,
    jail: &HostFileJail,
) -> Result<std::os::fd::OwnedFd, HostFileError> {
    use crate::host_files::jail::map_errno;
    use rustix::fs::{Mode, OFlags, mkdirat, openat};
    use rustix::io::Errno;

    let mut cur_path = dest_root_path.to_path_buf();
    let mut cur_fd: Option<std::os::fd::OwnedFd> = None;

    for seg in rel_dir.split('/').filter(|s| !s.is_empty()) {
        cur_path.push(seg);
        jail.check_child_allowed_for_read(&cur_path)?;
        let parent_ref = cur_fd.as_ref().unwrap_or(dest_root_fd);
        match openat(
            parent_ref,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => cur_fd = Some(fd),
            Err(Errno::NOENT) => {
                mkdirat(parent_ref, seg, Mode::from_raw_mode(0o0755))
                    .map_err(|errno| map_errno(errno, &cur_path))?;
                let fd = openat(
                    parent_ref,
                    seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|errno| map_errno(errno, &cur_path))?;
                cur_fd = Some(fd);
            }
            Err(Errno::NOTDIR) => {
                return Err(HostFileError::Conflict(format!(
                    "path component `{}` exists and is not a directory",
                    cur_path.display()
                )));
            }
            Err(errno) => return Err(map_errno(errno, &cur_path)),
        }
    }

    match cur_fd {
        Some(fd) => Ok(fd),
        None => openat(
            dest_root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| map_errno(errno, dest_root_path)),
    }
}

#[cfg(not(unix))]
fn ensure_safe_dir_chain_non_unix(
    dest_root: &Path,
    rel_dir: &str,
    jail: &HostFileJail,
) -> Result<(), HostFileError> {
    let mut cur = dest_root.to_path_buf();
    for seg in rel_dir.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        jail.check_child_allowed_for_read(&cur)?;
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to traverse existing symlink `{}` during archive extraction",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(HostFileError::Conflict(format!(
                        "path component `{}` exists and is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(err) => return Err(HostFileError::Io(err)),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_private_temp_file(path: &Path) -> Result<File, HostFileError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(HostFileError::Io)
}

fn safe_archive_mode(meta: &fs::Metadata, is_dir: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.mode() & HOST_ARCHIVE_MODE_MASK) | if is_dir { 0o0700 } else { 0o0600 }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if is_dir { 0o0755 } else { 0o0644 }
    }
}

#[cfg(unix)]
fn apply_extracted_mode_fd<Fd: std::os::fd::AsFd>(
    fd: &Fd,
    raw_mode: u32,
    is_dir: bool,
) -> Result<(), HostFileError> {
    use rustix::fs::{Mode, fchmod};
    let masked = (raw_mode & HOST_ARCHIVE_MODE_MASK) | if is_dir { 0o0700 } else { 0o0600 };
    fchmod(fd, Mode::from_raw_mode(masked as rustix::fs::RawMode))
        .map_err(|errno| HostFileError::Io(io::Error::from(errno)))
}

fn file_mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn map_tar_io_err(err: io::Error) -> HostFileError {
    if err.kind() == io::ErrorKind::InvalidData {
        HostFileError::InvalidInput(err.to_string())
    } else {
        HostFileError::Io(err)
    }
}
