//! Bounded `.gz` & `.zst` rotated log segment discovery, jail checks, and `8 KB` streaming decompression.

use std::cmp::Reverse;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use common::{InStreamRedactor, LogSourceInfoDto};
use flate2::read::MultiGzDecoder;
use memchr::memchr;
use thiserror::Error;

use crate::backup::BackupExecError;
use crate::backup::path_jail::validate_contained_path;
use crate::logs_watcher::LogSourceSpec;

pub const MAX_ROTATED_INFLATE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ROTATED_SEGMENTS_PER_SOURCE: usize = 32;
pub const STREAM_READ_CHUNK_BYTES: usize = 8192;
const MAX_LINE_BYTES: usize = 65_536;

const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;
const ZSTD_MAX_BLOCK_BYTES: usize = 128 * 1024;

#[derive(Debug, Error)]
pub enum RotatedReadError {
    #[error("path access forbidden by AGENT_ALLOWED_LOG_ROOTS jail: {0}")]
    Forbidden(String),
    #[error(
        "rotated log inflated payload exceeds {0} byte safety limit (decompression bomb guard)"
    )]
    BombExceeded(usize),
    #[error("rotated log scan exceeded deadline")]
    DeadlineExceeded,
    #[error("invalid compressed rotated log stream: {0}")]
    CorruptStream(String),
    #[error("I/O error reading rotated log segment: {0}")]
    Io(#[from] io::Error),
}

/// Re-validates `raw_path` against `AGENT_ALLOWED_LOG_ROOTS`, rejects symlinks/junction escapes, and opens the regular file.
pub(crate) fn open_jailed_regular_file(
    raw_path: &Path,
    allowed_roots: &[PathBuf],
) -> Result<Option<File>, RotatedReadError> {
    if allowed_roots.is_empty() {
        return Err(RotatedReadError::Forbidden(
            "AGENT_ALLOWED_LOG_ROOTS is empty; path access is fail-closed".to_owned(),
        ));
    }

    match fs::symlink_metadata(raw_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RotatedReadError::Forbidden(format!(
                    "symlink log path `{}` rejected at open boundary",
                    raw_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(RotatedReadError::Io(err)),
    }

    let canon_path = validate_contained_path(raw_path, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
        .map_err(|err| match err {
            BackupExecError::Forbidden(msg) | BackupExecError::InvalidInput(msg) => {
                RotatedReadError::Forbidden(msg)
            }
            BackupExecError::Io(io_err) => RotatedReadError::Io(io_err),
            other => RotatedReadError::Forbidden(other.to_string()),
        })?;

    let pre_meta = match fs::symlink_metadata(&canon_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(RotatedReadError::Io(err)),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(RotatedReadError::Forbidden(format!(
            "log target `{}` must be a regular non-symlink file",
            canon_path.display()
        )));
    }

    let file = match File::open(&canon_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(RotatedReadError::Io(err)),
    };

    let post_meta = fs::symlink_metadata(&canon_path)?;
    let fd_meta = file.metadata()?;
    if post_meta.file_type().is_symlink() || !fd_meta.is_file() {
        return Err(RotatedReadError::Forbidden(format!(
            "log target `{}` violated regular-file check on open",
            canon_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.dev(), fd_meta.ino()) != (post_meta.dev(), post_meta.ino()) {
            return Err(RotatedReadError::Forbidden(format!(
                "log target `{}` changed inode during open",
                canon_path.display()
            )));
        }
    }

    Ok(Some(file))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotatedCompression {
    Plain,
    Gzip,
    Zstd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedSegment {
    pub path: PathBuf,
    pub compressed_bytes: u64,
    pub modified_epoch_secs: i64,
    pub compression: RotatedCompression,
}

/// Discovers rotated sibling segments under `AGENT_ALLOWED_LOG_ROOTS` (capped at 32 per active source).
pub fn discover_rotated_segments(
    active_path: &Path,
    allowed_roots: &[PathBuf],
    include_plain_numbered: bool,
) -> Vec<RotatedSegment> {
    if allowed_roots.is_empty() {
        return Vec::new();
    }
    let Some(parent_raw) = active_path.parent() else {
        return Vec::new();
    };
    let Ok(canon_parent) =
        validate_contained_path(parent_raw, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
    else {
        return Vec::new();
    };
    let Some(active_name) = active_path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let active_stem = active_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| *s != active_name && !s.is_empty());

    let Ok(entries) = fs::read_dir(&canon_parent) else {
        return Vec::new();
    };

    let mut found: Vec<(Reverse<i64>, String, RotatedSegment)> = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if fname_str == active_name {
            continue;
        }
        let Some(compression) =
            classify_rotated_sibling(active_name, active_stem, &fname_str, include_plain_numbered)
        else {
            continue;
        };
        let Ok(canon_seg) =
            validate_contained_path(&entry.path(), allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
        else {
            tracing::warn!(
                path = %entry.path().display(),
                "skipping rotated log sibling rejected by AGENT_ALLOWED_LOG_ROOTS path jail"
            );
            continue;
        };
        let Ok(meta) = fs::metadata(&canon_seg) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified_epoch_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let seg = RotatedSegment {
            path: canon_seg,
            compressed_bytes: meta.len(),
            modified_epoch_secs,
            compression,
        };
        found.push((Reverse(modified_epoch_secs), fname_str.into_owned(), seg));
    }

    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    found
        .into_iter()
        .take(MAX_ROTATED_SEGMENTS_PER_SOURCE)
        .map(|(_, _, seg)| seg)
        .collect()
}

fn classify_rotated_sibling(
    active_name: &str,
    active_stem: Option<&str>,
    candidate: &str,
    include_plain_numbered: bool,
) -> Option<RotatedCompression> {
    let matches_base = matches_prefix_sep(candidate, active_name)
        || active_stem.is_some_and(|stem| matches_prefix_sep(candidate, stem));
    if !matches_base {
        return None;
    }

    if candidate.ends_with(".gz") {
        return Some(RotatedCompression::Gzip);
    }
    if candidate.ends_with(".zst") {
        return Some(RotatedCompression::Zstd);
    }
    if include_plain_numbered
        && let Some((_, suffix)) = candidate.rsplit_once('.')
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(RotatedCompression::Plain);
    }
    None
}

fn matches_prefix_sep(candidate: &str, base: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(base) else {
        return false;
    };
    rest.starts_with('.') || rest.starts_with('-')
}

/// Summarizes active byte sizes and discovered `.gz`/`.zst` rotated segment totals per source.
pub fn collect_log_sources_info(
    sources: &[LogSourceSpec],
    allowed_roots: &[PathBuf],
) -> Vec<LogSourceInfoDto> {
    sources
        .iter()
        .map(|spec| {
            let active_bytes =
                validate_contained_path(&spec.path, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
                    .ok()
                    .and_then(|p| fs::metadata(p).ok())
                    .filter(fs::Metadata::is_file)
                    .map_or(0, |m| m.len());

            let segments = discover_rotated_segments(&spec.path, allowed_roots, false);
            let rotated_segments = u32::try_from(segments.len()).unwrap_or(u32::MAX);
            let rotated_bytes = segments
                .iter()
                .map(|s| s.compressed_bytes)
                .fold(0u64, u64::saturating_add);

            LogSourceInfoDto {
                path: spec.path.to_string_lossy().into_owned(),
                active_bytes,
                rotated_segments,
                rotated_bytes,
            }
        })
        .collect()
}

/// Streams a single rotated segment in `8 KB` chunks, re-validating against `allowed_roots` on open and scrubbing secrets BEFORE yielding lines.
pub fn stream_redacted_lines<F>(
    seg: &RotatedSegment,
    allowed_roots: &[PathBuf],
    total_inflated: &mut usize,
    max_total_inflated: usize,
    deadline: Instant,
    mut on_line: F,
) -> Result<(), RotatedReadError>
where
    F: FnMut(&str) -> bool,
{
    let mut reader = open_segment_reader(&seg.path, allowed_roots, seg.compression)?;
    let mut chunk = [0u8; STREAM_READ_CHUNK_BYTES];
    let mut redactor = InStreamRedactor::new();
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut stop_early = false;

    loop {
        if Instant::now() >= deadline {
            return Err(RotatedReadError::DeadlineExceeded);
        }
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next_total = total_inflated.saturating_add(n);
        if next_total > max_total_inflated {
            return Err(RotatedReadError::BombExceeded(max_total_inflated));
        }
        *total_inflated = next_total;

        let scrubbed = redactor.redact_chunk(&chunk[..n]);
        if !feed_scrubbed_lines(&scrubbed, &mut line_buf, &mut on_line) {
            stop_early = true;
            break;
        }
    }

    if !stop_early {
        let tail = redactor.finish();
        if !tail.is_empty() {
            let _ = feed_scrubbed_lines(&tail, &mut line_buf, &mut on_line);
        }
        let final_line = line_buf.strip_suffix(b"\r").unwrap_or(&line_buf);
        if !final_line.is_empty() {
            let text = String::from_utf8_lossy(final_line);
            let _ = on_line(text.as_ref());
        }
    }

    Ok(())
}

/// Streams a rotated segment as redacted UTF-8-safe byte chunks (used by S3 cold archive chunking).
pub fn stream_redacted_bytes<F>(
    seg: &RotatedSegment,
    allowed_roots: &[PathBuf],
    total_inflated: &mut usize,
    max_total_inflated: usize,
    deadline: Instant,
    mut on_chunk: F,
) -> Result<(), RotatedReadError>
where
    F: FnMut(&[u8]),
{
    let mut reader = open_segment_reader(&seg.path, allowed_roots, seg.compression)?;
    let mut chunk = [0u8; STREAM_READ_CHUNK_BYTES];
    let mut redactor = InStreamRedactor::new();

    loop {
        if Instant::now() >= deadline {
            return Err(RotatedReadError::DeadlineExceeded);
        }
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next_total = total_inflated.saturating_add(n);
        if next_total > max_total_inflated {
            return Err(RotatedReadError::BombExceeded(max_total_inflated));
        }
        *total_inflated = next_total;

        let scrubbed = redactor.redact_chunk(&chunk[..n]);
        if !scrubbed.is_empty() {
            on_chunk(&scrubbed);
        }
    }

    let tail = redactor.finish();
    if !tail.is_empty() {
        on_chunk(&tail);
    }
    Ok(())
}

fn feed_scrubbed_lines<F>(scrubbed: &[u8], line_buf: &mut Vec<u8>, on_line: &mut F) -> bool
where
    F: FnMut(&str) -> bool,
{
    let mut pos = 0usize;
    while pos < scrubbed.len() {
        if let Some(nl_rel) = memchr(b'\n', &scrubbed[pos..]) {
            let take = (MAX_LINE_BYTES.saturating_sub(line_buf.len())).min(nl_rel);
            line_buf.extend_from_slice(&scrubbed[pos..pos + take]);
            let trimmed = line_buf.strip_suffix(b"\r").unwrap_or(line_buf);
            if !trimmed.is_empty() {
                let text = String::from_utf8_lossy(trimmed);
                let keep_going = on_line(text.as_ref());
                line_buf.clear();
                if !keep_going {
                    return false;
                }
            } else {
                line_buf.clear();
            }
            pos += nl_rel + 1;
        } else {
            let rem = &scrubbed[pos..];
            let take = (MAX_LINE_BYTES.saturating_sub(line_buf.len())).min(rem.len());
            line_buf.extend_from_slice(&rem[..take]);
            break;
        }
    }
    true
}

fn open_segment_reader(
    path: &Path,
    allowed_roots: &[PathBuf],
    compression: RotatedCompression,
) -> Result<Box<dyn Read>, RotatedReadError> {
    let mut file = open_jailed_regular_file(path, allowed_roots)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "rotated log segment disappeared")
    })?;
    match compression {
        RotatedCompression::Plain => Ok(Box::new(BufReader::with_capacity(
            STREAM_READ_CHUNK_BYTES,
            file,
        ))),
        RotatedCompression::Gzip => {
            let mut magic = [0u8; 2];
            file.read_exact(&mut magic).map_err(|err| {
                RotatedReadError::CorruptStream(format!("truncated gzip header: {err}"))
            })?;
            if magic != [0x1F, 0x8B] {
                return Err(RotatedReadError::CorruptStream(
                    "invalid gzip magic header".to_owned(),
                ));
            }
            file.seek(SeekFrom::Start(0))?;
            Ok(Box::new(MultiGzDecoder::new(BufReader::with_capacity(
                STREAM_READ_CHUNK_BYTES,
                file,
            ))))
        }
        RotatedCompression::Zstd => Ok(Box::new(StreamingZstdReader::new(file))),
    }
}

enum ZstdBlockState {
    NeedHeader,
    RawRemaining(usize),
    RleRemaining { byte: u8, remaining: usize },
    FrameComplete,
}

/// Streaming RFC 8878 Zstd reader (supports Raw/RLE everywhere + native `zstd` decoder fallback on non-`windows-gnu`).
struct StreamingZstdReader {
    inner: BufReader<File>,
    state: ZstdBlockState,
    in_frame: bool,
    has_checksum: bool,
    last_block: bool,
    emitted_any: bool,
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    native_fallback: Option<Box<dyn Read>>,
}

impl StreamingZstdReader {
    fn new(file: File) -> Self {
        Self {
            inner: BufReader::with_capacity(STREAM_READ_CHUNK_BYTES, file),
            state: ZstdBlockState::NeedHeader,
            in_frame: false,
            has_checksum: false,
            last_block: false,
            emitted_any: false,
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            native_fallback: None,
        }
    }

    fn start_next_frame(&mut self) -> Result<bool, io::Error> {
        loop {
            let mut magic_bytes = [0u8; 4];
            let n = read_up_to_4(&mut self.inner, &mut magic_bytes)?;
            if n == 0 {
                return Ok(false);
            }
            if n < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated zstd frame magic",
                ));
            }
            let magic = u32::from_le_bytes(magic_bytes);
            if (ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX).contains(&magic) {
                let mut len_bytes = [0u8; 4];
                self.inner.read_exact(&mut len_bytes)?;
                let skip_len = u32::from_le_bytes(len_bytes);
                self.inner.seek_relative(i64::from(skip_len))?;
                continue;
            }
            if magic != ZSTD_FRAME_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid zstd frame magic",
                ));
            }

            let mut fhd = [0u8; 1];
            self.inner.read_exact(&mut fhd)?;
            if ((fhd[0] >> 3) & 1) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid zstd reserved frame header bit",
                ));
            }
            let fcs_flag = fhd[0] >> 6;
            let single_segment = ((fhd[0] >> 5) & 1) != 0;
            let has_checksum = ((fhd[0] >> 2) & 1) != 0;
            let did_flag = fhd[0] & 0b11;

            if !single_segment {
                let mut wd = [0u8; 1];
                self.inner.read_exact(&mut wd)?;
            }
            let did_len = match did_flag {
                0 => 0usize,
                1 => 1usize,
                2 => 2usize,
                _ => 4usize,
            };
            if did_len > 0 {
                let mut did = [0u8; 4];
                self.inner.read_exact(&mut did[..did_len])?;
                if did[..did_len].iter().any(|&b| b != 0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "external zstd dictionary not supported",
                    ));
                }
            }

            let fcs_len = match (fcs_flag, single_segment) {
                (0, false) => 0usize,
                (0, true) => 1usize,
                (1, _) => 2usize,
                (2, _) => 4usize,
                _ => 8usize,
            };
            if fcs_len > 0 {
                let mut fcs_buf = [0u8; 8];
                self.inner.read_exact(&mut fcs_buf[..fcs_len])?;
                let declared = match fcs_len {
                    1 => u64::from(fcs_buf[0]),
                    2 => u64::from(u16::from_le_bytes([fcs_buf[0], fcs_buf[1]])) + 256,
                    4 => u64::from(u32::from_le_bytes([
                        fcs_buf[0], fcs_buf[1], fcs_buf[2], fcs_buf[3],
                    ])),
                    _ => u64::from_le_bytes(fcs_buf),
                };
                if declared > MAX_ROTATED_INFLATE_BYTES as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "zstd declared size {declared} exceeds {MAX_ROTATED_INFLATE_BYTES} limit"
                        ),
                    ));
                }
            }

            self.in_frame = true;
            self.has_checksum = has_checksum;
            self.last_block = false;
            self.state = ZstdBlockState::NeedHeader;
            return Ok(true);
        }
    }
}

impl Read for StreamingZstdReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        if let Some(ref mut dec) = self.native_fallback {
            return dec.read(out);
        }

        loop {
            if !self.in_frame && !self.start_next_frame()? {
                return Ok(0);
            }
            match self.state {
                ZstdBlockState::RawRemaining(rem) => {
                    let take = rem.min(out.len());
                    if take == 0 {
                        self.state = if self.last_block {
                            ZstdBlockState::FrameComplete
                        } else {
                            ZstdBlockState::NeedHeader
                        };
                        continue;
                    }
                    self.inner.read_exact(&mut out[..take])?;
                    self.emitted_any = true;
                    let left = rem - take;
                    self.state = if left == 0 {
                        if self.last_block {
                            ZstdBlockState::FrameComplete
                        } else {
                            ZstdBlockState::NeedHeader
                        }
                    } else {
                        ZstdBlockState::RawRemaining(left)
                    };
                    return Ok(take);
                }
                ZstdBlockState::RleRemaining { byte, remaining } => {
                    let take = remaining.min(out.len());
                    if take == 0 {
                        self.state = if self.last_block {
                            ZstdBlockState::FrameComplete
                        } else {
                            ZstdBlockState::NeedHeader
                        };
                        continue;
                    }
                    out[..take].fill(byte);
                    self.emitted_any = true;
                    let left = remaining - take;
                    self.state = if left == 0 {
                        if self.last_block {
                            ZstdBlockState::FrameComplete
                        } else {
                            ZstdBlockState::NeedHeader
                        }
                    } else {
                        ZstdBlockState::RleRemaining {
                            byte,
                            remaining: left,
                        }
                    };
                    return Ok(take);
                }
                ZstdBlockState::FrameComplete => {
                    if self.has_checksum {
                        let mut csum = [0u8; 4];
                        self.inner.read_exact(&mut csum)?;
                    }
                    self.in_frame = false;
                }
                ZstdBlockState::NeedHeader => {
                    let mut hdr_bytes = [0u8; 3];
                    self.inner.read_exact(&mut hdr_bytes)?;
                    let hdr = u32::from(hdr_bytes[0])
                        | (u32::from(hdr_bytes[1]) << 8)
                        | (u32::from(hdr_bytes[2]) << 16);
                    self.last_block = (hdr & 1) != 0;
                    let block_type = (hdr >> 1) & 0b11;
                    let block_size = (hdr >> 3) as usize;
                    if block_size > ZSTD_MAX_BLOCK_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zstd block exceeds 128 KiB limit",
                        ));
                    }
                    match block_type {
                        0 => {
                            self.state = ZstdBlockState::RawRemaining(block_size);
                        }
                        1 => {
                            let mut rep = [0u8; 1];
                            self.inner.read_exact(&mut rep)?;
                            self.state = ZstdBlockState::RleRemaining {
                                byte: rep[0],
                                remaining: block_size,
                            };
                        }
                        2 => {
                            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
                            if !self.emitted_any {
                                self.inner.seek(SeekFrom::Start(0))?;
                                let mut dummy =
                                    BufReader::new(File::try_clone(self.inner.get_ref())?);
                                dummy.seek(SeekFrom::Start(0))?;
                                let dec = zstd::stream::read::Decoder::with_buffer(dummy)?;
                                let boxed: Box<dyn Read> = Box::new(dec);
                                self.native_fallback = Some(boxed);
                                if let Some(ref mut fb) = self.native_fallback {
                                    return fb.read(out);
                                }
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "compressed zstd block not supported without native zstd decoder",
                            ));
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "reserved zstd block type",
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn read_up_to_4<R: Read>(reader: &mut R, buf: &mut [u8; 4]) -> io::Result<usize> {
    let mut read_total = 0usize;
    while read_total < 4 {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(read_total)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use common::{compress_log_archive_gzip, compress_log_archive_zstd_rle};
    use std::time::Duration;
    use uuid::Uuid;

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn streams_zstd_rle_and_gzip_in_8kb_chunks_and_aborts_on_bomb() {
        let dir = temp_dir("rot_stream_unit");
        let active = dir.join("svc.log");
        fs::write(&active, "2026-12-01T00:00:00Z INFO open\n").unwrap();

        let mut huge_repeating = vec![b'A'; 40_000];
        huge_repeating
            .extend_from_slice(b"\n2026-12-01T00:00:01Z INFO token Bearer my-secret-tok\n");
        let zst_path = dir.join("svc.log.1.zst");
        fs::write(
            &zst_path,
            compress_log_archive_zstd_rle(&huge_repeating).unwrap(),
        )
        .unwrap();

        let gz_path = dir.join("svc.log.2.gz");
        fs::write(
            &gz_path,
            compress_log_archive_gzip(b"2026-12-01T00:00:02Z WARN gz line\n").unwrap(),
        )
        .unwrap();

        let segs = discover_rotated_segments(&active, std::slice::from_ref(&dir), false);
        assert_eq!(segs.len(), 2);

        let mut total = 0usize;
        let mut lines = Vec::new();
        for seg in &segs {
            stream_redacted_lines(
                seg,
                std::slice::from_ref(&dir),
                &mut total,
                MAX_ROTATED_INFLATE_BYTES,
                Instant::now() + Duration::from_secs(4),
                |line| {
                    lines.push(line.to_owned());
                    true
                },
            )
            .unwrap();
        }
        assert!(lines.iter().any(|l| l.contains("gz line")));
        assert!(lines.iter().any(|l| l.contains("[REDACTED]")));
        assert!(!lines.iter().any(|l| l.contains("my-secret-tok")));

        // Tiny max_total_inflated triggers fail-closed BombExceeded without full read
        let mut bomb_total = 0usize;
        let err = stream_redacted_lines(
            &segs[0],
            std::slice::from_ref(&dir),
            &mut bomb_total,
            1024,
            Instant::now() + Duration::from_secs(4),
            |_| true,
        )
        .unwrap_err();
        assert!(matches!(err, RotatedReadError::BombExceeded(1024)));

        let _ = fs::remove_dir_all(&dir);
    }
}
