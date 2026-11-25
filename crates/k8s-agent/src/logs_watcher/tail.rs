use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use chrono::Utc;
use common::{InStreamRedactor, LogBatchItem};
use memchr::memchr;

use crate::logs_ring::{LOG_RING_SLAB_BYTES, parse_log_line_meta};

pub const READ_CHUNK_BYTES: usize = 8192;
pub const MAX_POLL_BYTES_PER_FILE: usize = 256 * 1024;
pub const MAX_POLL_LINES_PER_FILE: usize = 512;
const MAX_ROTATE_DRAIN_BYTES: usize = LOG_RING_SLAB_BYTES;
const MAX_PENDING_LINE_BYTES: usize = 65_536;

/// Target log file path and display source label (`docker:api`, `host:syslog`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSourceSpec {
    pub path: PathBuf,
    pub source: String,
}

#[derive(Clone)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    prefix: Vec<u8>,
}

pub(super) struct TailedFile {
    spec: LogSourceSpec,
    file: Option<File>,
    offset: u64,
    identity: Option<FileIdentity>,
    redactor: InStreamRedactor,
    line_buf: Vec<u8>,
    read_buf: Box<[u8; READ_CHUNK_BYTES]>,
}

impl TailedFile {
    pub(super) fn new(spec: LogSourceSpec) -> anyhow::Result<Self> {
        let read_buf: Box<[u8; READ_CHUNK_BYTES]> = vec![0u8; READ_CHUNK_BYTES]
            .into_boxed_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("read buffer allocation length mismatch"))?;
        Ok(Self {
            spec,
            file: None,
            offset: 0,
            identity: None,
            redactor: InStreamRedactor::new(),
            line_buf: Vec::with_capacity(512),
            read_buf,
        })
    }

    pub(super) fn poll_with(
        &mut self,
        node_name: &str,
        sink: &mut impl FnMut(LogBatchItem),
    ) -> anyhow::Result<bool> {
        if self.file.is_none() {
            if !self.try_open_initial()? {
                return Ok(false);
            }
            let (_bytes, hit_eof) = self.drain_open_slice(
                node_name,
                MAX_POLL_BYTES_PER_FILE,
                MAX_POLL_LINES_PER_FILE,
                sink,
            )?;
            return Ok(!hit_eof);
        }

        let path_meta = match fs::metadata(&self.spec.path) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };

        if let Some(pm) = path_meta {
            if self.check_rotated(&pm)? {
                let mut rot_drained = 0usize;
                while rot_drained < MAX_ROTATE_DRAIN_BYTES {
                    let slice_cap =
                        MAX_POLL_BYTES_PER_FILE.min(MAX_ROTATE_DRAIN_BYTES - rot_drained);
                    let (bytes, hit_eof) =
                        self.drain_open_slice(node_name, slice_cap, MAX_POLL_LINES_PER_FILE, sink)?;
                    rot_drained += bytes;
                    if hit_eof || bytes == 0 {
                        break;
                    }
                }
                self.finish_redactor(node_name, sink);
                self.reset_state();
                if self.try_open_fresh()? {
                    let (_bytes, hit_eof) = self.drain_open_slice(
                        node_name,
                        MAX_POLL_BYTES_PER_FILE,
                        MAX_POLL_LINES_PER_FILE,
                        sink,
                    )?;
                    return Ok(!hit_eof);
                }
                return Ok(false);
            }
            if pm.len() < self.offset {
                self.offset = 0;
                self.line_buf.clear();
                self.redactor = InStreamRedactor::new();
            }
        }

        let (_bytes, hit_eof) = self.drain_open_slice(
            node_name,
            MAX_POLL_BYTES_PER_FILE,
            MAX_POLL_LINES_PER_FILE,
            sink,
        )?;
        Ok(!hit_eof)
    }

    fn try_open_initial(&mut self) -> anyhow::Result<bool> {
        let mut f = match File::open(&self.spec.path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        let meta = f.metadata()?;
        let mut start_offset = meta.len().saturating_sub(LOG_RING_SLAB_BYTES as u64);
        if start_offset > 0 {
            f.seek(SeekFrom::Start(start_offset))?;
            let mut probe = [0u8; 4096];
            loop {
                let n = f.read(&mut probe)?;
                if n == 0 {
                    start_offset = meta.len();
                    break;
                }
                if let Some(nl) = memchr(b'\n', &probe[..n]) {
                    start_offset += (nl + 1) as u64;
                    break;
                }
                start_offset += n as u64;
            }
        }
        self.offset = start_offset;
        self.identity = Some(capture_identity(&mut f, &meta)?);
        self.file = Some(f);
        Ok(true)
    }

    fn try_open_fresh(&mut self) -> anyhow::Result<bool> {
        let mut f = match File::open(&self.spec.path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        let meta = f.metadata()?;
        self.offset = 0;
        self.identity = Some(capture_identity(&mut f, &meta)?);
        self.file = Some(f);
        Ok(true)
    }

    fn reset_state(&mut self) {
        self.file = None;
        self.offset = 0;
        self.identity = None;
        self.redactor = InStreamRedactor::new();
        self.line_buf.clear();
    }

    fn check_rotated(&mut self, path_meta: &Metadata) -> anyhow::Result<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Some(ref id) = self.identity else {
                return Ok(false);
            };
            Ok(path_meta.dev() != id.dev || path_meta.ino() != id.ino)
        }
        #[cfg(not(unix))]
        {
            let Some(ref open_file) = self.file else {
                return Ok(false);
            };
            let open_meta = open_file.metadata()?;
            if open_meta.created().ok() != path_meta.created().ok()
                || path_meta.len() != open_meta.len()
                || open_meta.modified().ok() != path_meta.modified().ok()
            {
                return Ok(true);
            }
            if let Some(ref id) = self.identity
                && !id.prefix.is_empty()
                && read_file_prefix(&self.spec.path, id.prefix.len())? != id.prefix
            {
                return Ok(true);
            }
            Ok(false)
        }
    }

    fn drain_open_slice(
        &mut self,
        node_name: &str,
        byte_cap: usize,
        line_cap: usize,
        sink: &mut impl FnMut(LogBatchItem),
    ) -> anyhow::Result<(usize, bool)> {
        let Some(ref mut file) = self.file else {
            return Ok((0, true));
        };
        file.seek(SeekFrom::Start(self.offset))?;
        let mut bytes_read = 0usize;
        let mut lines_emitted = 0usize;
        loop {
            if bytes_read >= byte_cap || lines_emitted >= line_cap {
                return Ok((bytes_read, false));
            }
            let to_read = READ_CHUNK_BYTES.min(byte_cap - bytes_read);
            let n = file.read(&mut self.read_buf[..to_read])?;
            if n == 0 {
                return Ok((bytes_read, true));
            }
            bytes_read += n;
            self.offset += n as u64;
            #[cfg(not(unix))]
            if let Some(ref mut id) = self.identity
                && id.prefix.is_empty()
            {
                id.prefix.extend_from_slice(&self.read_buf[..n.min(64)]);
            }
            let scrubbed = self.redactor.redact_chunk(&self.read_buf[..n]);
            push_scrubbed_bytes(
                &mut self.line_buf,
                &scrubbed,
                node_name,
                &self.spec.source,
                &mut |item| {
                    lines_emitted += 1;
                    sink(item);
                },
            );
        }
    }

    fn finish_redactor(&mut self, node_name: &str, sink: &mut impl FnMut(LogBatchItem)) {
        let tail = self.redactor.finish();
        if !tail.is_empty() {
            push_scrubbed_bytes(
                &mut self.line_buf,
                &tail,
                node_name,
                &self.spec.source,
                sink,
            );
        }
        if !self.line_buf.is_empty() {
            let rem = core::mem::take(&mut self.line_buf);
            emit_line(&rem, node_name, &self.spec.source, sink);
        }
    }
}

fn push_scrubbed_bytes(
    line_buf: &mut Vec<u8>,
    bytes: &[u8],
    node_name: &str,
    source: &str,
    sink: &mut impl FnMut(LogBatchItem),
) {
    let mut cursor = 0usize;
    while let Some(nl_rel) = memchr(b'\n', &bytes[cursor..]) {
        let nl = cursor + nl_rel;
        let segment = &bytes[cursor..nl];
        if line_buf.is_empty() {
            emit_line(segment, node_name, source, sink);
        } else {
            let take = segment
                .len()
                .min(MAX_PENDING_LINE_BYTES.saturating_sub(line_buf.len()));
            line_buf.extend_from_slice(&segment[..take]);
            let assembled = core::mem::take(line_buf);
            emit_line(&assembled, node_name, source, sink);
        }
        cursor = nl + 1;
    }
    if cursor < bytes.len() {
        let rem = &bytes[cursor..];
        let take = rem
            .len()
            .min(MAX_PENDING_LINE_BYTES.saturating_sub(line_buf.len()));
        line_buf.extend_from_slice(&rem[..take]);
    }
}

fn emit_line(raw: &[u8], node_name: &str, source: &str, sink: &mut impl FnMut(LogBatchItem)) {
    let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
    if trimmed.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(trimmed).into_owned();
    let (ts, level) = parse_log_line_meta(&text, Utc::now());
    sink(LogBatchItem {
        ts,
        node: node_name.to_owned(),
        source: source.to_owned(),
        level,
        line: text,
    });
}

#[cfg(unix)]
fn capture_identity(_file: &mut File, meta: &Metadata) -> anyhow::Result<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    Ok(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

#[cfg(not(unix))]
fn capture_identity(file: &mut File, meta: &Metadata) -> anyhow::Result<FileIdentity> {
    let mut prefix = Vec::with_capacity(64);
    if meta.len() > 0 {
        let mut buf = [0u8; 64];
        file.seek(SeekFrom::Start(0))?;
        let n = file.read(&mut buf)?;
        prefix.extend_from_slice(&buf[..n]);
    }
    Ok(FileIdentity { prefix })
}

#[cfg(not(unix))]
fn read_file_prefix(path: &std::path::Path, max_len: usize) -> anyhow::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; max_len];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}
