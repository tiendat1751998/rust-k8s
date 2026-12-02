//! `inotify`/poll log tailer with `logrotate` old-FD tail drain and bounded `mpsc(512)` forwarding.

use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{InStreamRedactor, LogBatchItem};
use memchr::memchr;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use crate::logs_coalesce::{
    COALESCE_BURST_WINDOW, COALESCE_FLUSH_TICK, LOG_CHANNEL_CAPACITY, LogCoalescer, LogProducer,
};
use crate::logs_ring::{LOG_RING_SLAB_BYTES, LogRingSlab, parse_log_line_meta};
use crate::logs_rotated::open_jailed_regular_file;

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

struct TailedFile {
    spec: LogSourceSpec,
    allowed_roots: Arc<[PathBuf]>,
    file: Option<File>,
    offset: u64,
    identity: Option<FileIdentity>,
    redactor: InStreamRedactor,
    line_buf: Vec<u8>,
    read_buf: Box<[u8; READ_CHUNK_BYTES]>,
}

impl TailedFile {
    fn new(spec: LogSourceSpec, allowed_roots: Arc<[PathBuf]>) -> anyhow::Result<Self> {
        let read_buf: Box<[u8; READ_CHUNK_BYTES]> = vec![0u8; READ_CHUNK_BYTES]
            .into_boxed_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("read buffer allocation length mismatch"))?;
        Ok(Self {
            spec,
            allowed_roots,
            file: None,
            offset: 0,
            identity: None,
            redactor: InStreamRedactor::new(),
            line_buf: Vec::with_capacity(512),
            read_buf,
        })
    }

    fn poll_with(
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

        if let Err(err) = crate::backup::path_jail::validate_contained_path(
            &self.spec.path,
            &self.allowed_roots,
            "AGENT_ALLOWED_LOG_ROOTS",
        ) {
            self.reset_state();
            return Err(err.into());
        }

        let path_meta = match fs::symlink_metadata(&self.spec.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    self.reset_state();
                    anyhow::bail!(
                        "symlink log path `{}` rejected at poll boundary",
                        self.spec.path.display()
                    );
                }
                Some(meta)
            }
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
        let Some(mut f) = open_jailed_regular_file(&self.spec.path, &self.allowed_roots)? else {
            return Ok(false);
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
        let Some(mut f) = open_jailed_regular_file(&self.spec.path, &self.allowed_roots)? else {
            return Ok(false);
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
                && read_file_prefix(&self.spec.path, &self.allowed_roots, id.prefix.len())?
                    != id.prefix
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
fn read_file_prefix(
    path: &std::path::Path,
    allowed_roots: &[PathBuf],
    max_len: usize,
) -> anyhow::Result<Vec<u8>> {
    let Some(mut f) = open_jailed_regular_file(path, allowed_roots)? else {
        return Ok(Vec::new());
    };
    let mut buf = vec![0u8; max_len];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// Cross-platform log tailer preserving old-FD unread bytes across `logrotate` swaps and truncations.
pub struct LogTailWatcher {
    node_name: String,
    files: Vec<TailedFile>,
}

impl LogTailWatcher {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(node_name: impl Into<String>, sources: Vec<LogSourceSpec>) -> anyhow::Result<Self> {
        let mut derived_roots = Vec::new();
        for spec in &sources {
            if let Some(parent) = spec.path.parent()
                && !derived_roots.iter().any(|r| r == parent)
            {
                derived_roots.push(parent.to_path_buf());
            }
        }
        Self::new_jailed(node_name, sources, Arc::from(derived_roots))
    }

    pub fn new_jailed(
        node_name: impl Into<String>,
        sources: Vec<LogSourceSpec>,
        allowed_roots: Arc<[PathBuf]>,
    ) -> anyhow::Result<Self> {
        let mut files = Vec::with_capacity(sources.len());
        for spec in sources {
            files.push(TailedFile::new(spec, Arc::clone(&allowed_roots))?);
        }
        Ok(Self {
            node_name: node_name.into(),
            files,
        })
    }

    /// Streams up to `256 KiB` / `512` lines per source into `sink`, returning `true` if more remain.
    pub fn poll_with(&mut self, mut sink: impl FnMut(LogBatchItem)) -> anyhow::Result<bool> {
        let mut more_pending = false;
        for tailed in &mut self.files {
            if tailed.poll_with(&self.node_name, &mut sink)? {
                more_pending = true;
            }
        }
        Ok(more_pending)
    }

    pub fn poll_lines(&mut self, out: &mut Vec<LogBatchItem>) -> anyhow::Result<bool> {
        self.poll_with(|item| out.push(item))
    }
}

/// Spawns the `inotify`/poll watcher pumping coalesced lines into `LogRingSlab` and `mpsc::channel(512)`.
pub fn spawn_log_watcher(
    node_name: String,
    sources: Vec<LogSourceSpec>,
    allowed_roots: Arc<[PathBuf]>,
    slab: Arc<Mutex<LogRingSlab>>,
    producer: LogProducer,
    shutdown: CancellationToken,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let mut watcher =
        LogTailWatcher::new_jailed(node_name, sources.clone(), allowed_roots.clone())?;
    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(64);

    #[cfg(unix)]
    let fs_watcher = start_unix_notify_watcher(&sources, &allowed_roots, wake_tx.clone())?;
    #[cfg(not(unix))]
    let fs_watcher = Some(wake_tx);

    Ok(tokio::spawn(async move {
        let _keep_watcher = fs_watcher;
        let mut coalescer = LogCoalescer::new();
        let mut safety_tick = tokio::time::interval(Duration::from_millis(250));
        safety_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut more_pending = false;

        loop {
            let poll_now = if more_pending {
                if shutdown.is_cancelled() {
                    if let Some(item) = coalescer.flush_all() {
                        commit_item(&slab, &producer, item);
                    }
                    break;
                }
                tokio::task::yield_now().await;
                true
            } else {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        if let Some(item) = coalescer.flush_all() {
                            commit_item(&slab, &producer, item);
                        }
                        break;
                    }
                    maybe_wake = wake_rx.recv() => maybe_wake.is_some(),
                    _ = safety_tick.tick() => true,
                }
            };
            if !poll_now {
                continue;
            }
            let slab_blk = Arc::clone(&slab);
            let prod_blk = producer.clone();
            let poll_res = tokio::task::spawn_blocking(move || {
                let now = Instant::now();
                let res = watcher.poll_with(|line| {
                    if let Some(item) = coalescer.push(line, now) {
                        commit_item(&slab_blk, &prod_blk, item);
                    }
                });
                if let Some(item) = coalescer.flush_expired(Instant::now()) {
                    commit_item(&slab_blk, &prod_blk, item);
                }
                (watcher, coalescer, res)
            })
            .await;
            let (returned_watcher, returned_coalescer, res) = match poll_res {
                Ok(tuple) => tuple,
                Err(err) => {
                    tracing::error!(error = %err, "log watcher blocking task failed");
                    break;
                }
            };
            watcher = returned_watcher;
            coalescer = returned_coalescer;
            more_pending = match res {
                Ok(pending) => pending,
                Err(err) => {
                    tracing::warn!(error = %err, "log tail poll error");
                    false
                }
            };
        }
    }))
}

fn commit_item(slab: &Arc<Mutex<LogRingSlab>>, producer: &LogProducer, item: LogBatchItem) {
    {
        let mut guard = slab.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push_scrubbed(item.ts, item.level, &item.source, &item.line);
    }
    let _sent = producer.try_send(item);
}

#[cfg(unix)]
fn start_unix_notify_watcher(
    sources: &[LogSourceSpec],
    allowed_roots: &[PathBuf],
    wake_tx: mpsc::Sender<()>,
) -> anyhow::Result<Option<notify::RecommendedWatcher>> {
    use std::collections::HashSet;
    use std::path::Path;

    use crate::backup::path_jail::validate_contained_path;
    use notify::{RecursiveMode, Watcher};
    if sources.is_empty() || allowed_roots.is_empty() {
        return Ok(None);
    }
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if res.is_ok()
            && let Err(err) = wake_tx.try_send(())
        {
            tracing::trace!(error = %err, "log watcher wakeup coalesced or closed");
        }
    })?;
    let mut watched_dirs = HashSet::new();
    for spec in sources {
        let dir = spec
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let Ok(canon_dir) = validate_contained_path(dir, allowed_roots, "AGENT_ALLOWED_LOG_ROOTS")
        else {
            continue;
        };
        if watched_dirs.insert(canon_dir.clone()) && canon_dir.exists() {
            watcher.watch(&canon_dir, RecursiveMode::NonRecursive)?;
        }
    }
    Ok(Some(watcher))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn poll_caps_active_slice_at_256kib_or_512_lines_and_drains_across_passes() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("k8sagents-poll-cap-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("burst.log");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            for i in 0..700usize {
                writeln!(f, "2026-11-23T08:00:00Z INFO burst-line-{i:04}").unwrap();
            }
            f.flush().unwrap();
        }
        let roots: Arc<[PathBuf]> = Arc::from([dir.clone()]);
        let mut watcher = LogTailWatcher::new_jailed(
            "edge-cap-01",
            vec![LogSourceSpec {
                path: path.clone(),
                source: "docker:api".into(),
            }],
            Arc::clone(&roots),
        )
        .unwrap();

        let mut pass1 = Vec::new();
        let more1 = watcher.poll_lines(&mut pass1).unwrap();
        assert!(more1);
        assert!(pass1.len() >= MAX_POLL_LINES_PER_FILE && pass1.len() < 700);

        let mut pass2 = Vec::new();
        while watcher.poll_lines(&mut pass2).unwrap() {}
        assert_eq!(pass1.len() + pass2.len(), 700);

        // Also verify 256 KiB byte cap triggers before 512 lines when lines are ~1 KiB each.
        let wide_path = dir.join("wide.log");
        {
            let mut f = std::fs::File::create(&wide_path).unwrap();
            let pad = "W".repeat(1000);
            for i in 0..350usize {
                writeln!(f, "2026-11-23T08:00:00Z INFO wide-{i:03} {pad}").unwrap();
            }
            f.flush().unwrap();
        }
        let mut wide_watcher = LogTailWatcher::new_jailed(
            "edge-cap-01",
            vec![LogSourceSpec {
                path: wide_path,
                source: "docker:api".into(),
            }],
            roots,
        )
        .unwrap();
        let mut w1 = Vec::new();
        assert!(wide_watcher.poll_lines(&mut w1).unwrap());
        assert!(w1.len() < 350);
        let mut w2 = Vec::new();
        while wide_watcher.poll_lines(&mut w2).unwrap() {}
        assert_eq!(w1.len() + w2.len(), 350);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
