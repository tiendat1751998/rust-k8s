//! `inotify`/poll log tailer with `logrotate` old-FD tail drain and bounded `mpsc(512)` forwarding.

use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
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

pub const READ_CHUNK_BYTES: usize = 8192;
const MAX_PENDING_LINE_BYTES: usize = 65_536;

/// Target log file path and display source label (`docker:api`, `host:syslog`, etc.).
#[derive(Debug, Clone)]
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
    file: Option<File>,
    offset: u64,
    identity: Option<FileIdentity>,
    redactor: InStreamRedactor,
    line_buf: Vec<u8>,
    read_buf: Box<[u8; READ_CHUNK_BYTES]>,
}

impl TailedFile {
    fn new(spec: LogSourceSpec) -> anyhow::Result<Self> {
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

    fn poll_lines(&mut self, node_name: &str, out: &mut Vec<LogBatchItem>) -> anyhow::Result<()> {
        if self.file.is_none() {
            if !self.try_open_initial()? {
                return Ok(());
            }
            self.drain_open(node_name, out)?;
            return Ok(());
        }

        let path_meta = match fs::metadata(&self.spec.path) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };

        if let Some(pm) = path_meta {
            if self.check_rotated(&pm)? {
                self.drain_open(node_name, out)?;
                self.finish_redactor(node_name, out);
                self.reset_state();
                if self.try_open_fresh()? {
                    self.drain_open(node_name, out)?;
                }
                return Ok(());
            }
            if pm.len() < self.offset {
                self.offset = 0;
                self.line_buf.clear();
                self.redactor = InStreamRedactor::new();
            }
        }

        self.drain_open(node_name, out)?;
        Ok(())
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

    fn drain_open(&mut self, node_name: &str, out: &mut Vec<LogBatchItem>) -> anyhow::Result<()> {
        let Some(ref mut file) = self.file else {
            return Ok(());
        };
        file.seek(SeekFrom::Start(self.offset))?;
        loop {
            let n = file.read(&mut self.read_buf[..])?;
            if n == 0 {
                break;
            }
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
                out,
            );
        }
        Ok(())
    }

    fn finish_redactor(&mut self, node_name: &str, out: &mut Vec<LogBatchItem>) {
        let tail = self.redactor.finish();
        if !tail.is_empty() {
            push_scrubbed_bytes(&mut self.line_buf, &tail, node_name, &self.spec.source, out);
        }
        if !self.line_buf.is_empty() {
            let rem = core::mem::take(&mut self.line_buf);
            emit_line(&rem, node_name, &self.spec.source, out);
        }
    }
}

fn push_scrubbed_bytes(
    line_buf: &mut Vec<u8>,
    bytes: &[u8],
    node_name: &str,
    source: &str,
    out: &mut Vec<LogBatchItem>,
) {
    let mut cursor = 0usize;
    while let Some(nl_rel) = memchr(b'\n', &bytes[cursor..]) {
        let nl = cursor + nl_rel;
        let segment = &bytes[cursor..nl];
        if line_buf.is_empty() {
            emit_line(segment, node_name, source, out);
        } else {
            let take = segment
                .len()
                .min(MAX_PENDING_LINE_BYTES.saturating_sub(line_buf.len()));
            line_buf.extend_from_slice(&segment[..take]);
            let assembled = core::mem::take(line_buf);
            emit_line(&assembled, node_name, source, out);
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

fn emit_line(raw: &[u8], node_name: &str, source: &str, out: &mut Vec<LogBatchItem>) {
    let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
    if trimmed.is_empty() {
        return;
    }
    let text = String::from_utf8_lossy(trimmed).into_owned();
    let (ts, level) = parse_log_line_meta(&text, Utc::now());
    out.push(LogBatchItem {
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
fn read_file_prefix(path: &Path, max_len: usize) -> anyhow::Result<Vec<u8>> {
    let mut f = File::open(path)?;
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
    pub fn new(node_name: impl Into<String>, sources: Vec<LogSourceSpec>) -> anyhow::Result<Self> {
        let mut files = Vec::with_capacity(sources.len());
        for spec in sources {
            files.push(TailedFile::new(spec)?);
        }
        Ok(Self {
            node_name: node_name.into(),
            files,
        })
    }

    pub fn poll_lines(&mut self, out: &mut Vec<LogBatchItem>) -> anyhow::Result<()> {
        for tailed in &mut self.files {
            tailed.poll_lines(&self.node_name, out)?;
        }
        Ok(())
    }
}

/// Spawns the `inotify`/poll watcher pumping coalesced lines into `LogRingSlab` and `mpsc::channel(512)`.
pub fn spawn_log_watcher(
    node_name: String,
    sources: Vec<LogSourceSpec>,
    slab: Arc<Mutex<LogRingSlab>>,
    producer: LogProducer,
    shutdown: CancellationToken,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let mut watcher = LogTailWatcher::new(node_name, sources.clone())?;
    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(64);

    #[cfg(unix)]
    let fs_watcher = start_unix_notify_watcher(&sources, wake_tx.clone())?;
    #[cfg(not(unix))]
    let fs_watcher = Some(wake_tx);

    Ok(tokio::spawn(async move {
        let _keep_watcher = fs_watcher;
        let mut coalescer = LogCoalescer::new();
        let mut safety_tick = tokio::time::interval(Duration::from_millis(250));
        safety_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let poll_now = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    if let Some(item) = coalescer.flush_all() {
                        commit_item(&slab, &producer, item);
                    }
                    break;
                }
                maybe_wake = wake_rx.recv() => maybe_wake.is_some(),
                _ = safety_tick.tick() => true,
            };
            if !poll_now {
                continue;
            }
            let poll_res = tokio::task::spawn_blocking(move || {
                let mut lines = Vec::new();
                let res = watcher.poll_lines(&mut lines);
                (watcher, lines, res)
            })
            .await;
            let (returned_watcher, lines, res) = match poll_res {
                Ok(tuple) => tuple,
                Err(err) => {
                    tracing::error!(error = %err, "log watcher blocking task failed");
                    break;
                }
            };
            watcher = returned_watcher;
            if let Err(err) = res {
                tracing::warn!(error = %err, "log tail poll error");
            }
            let now = Instant::now();
            for line in lines {
                if let Some(item) = coalescer.push(line, now) {
                    commit_item(&slab, &producer, item);
                }
            }
            if let Some(item) = coalescer.flush_expired(now) {
                commit_item(&slab, &producer, item);
            }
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
    wake_tx: mpsc::Sender<()>,
) -> anyhow::Result<Option<notify::RecommendedWatcher>> {
    use std::collections::HashSet;

    use notify::{RecursiveMode, Watcher};
    if sources.is_empty() {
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
        if watched_dirs.insert(dir) && dir.exists() {
            watcher.watch(dir, RecursiveMode::NonRecursive)?;
        }
    }
    Ok(Some(watcher))
}
