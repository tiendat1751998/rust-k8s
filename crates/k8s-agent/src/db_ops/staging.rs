//! Bounded staged `0600` `.gz` dump manager (`<= 16 MiB` compressed, max 2, 120s TTL, streaming SHA-256 & S3).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentResponse, DB_DUMP_CHUNK_BYTES, DB_DUMP_FILE_MODE, DB_DUMP_STAGED_TTL_SECS,
    DbDumpChunkResult, DbDumpDestination, DbDumpPrepareRequest, DbDumpPreparedResult,
    DbDumpReadChunkRequest, ErrorCode, InStreamRedactor, MAX_DB_DUMP_COMPRESSED_BYTES,
    MAX_DB_STAGED_DUMPS,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::backup::s3_writer::{ParsedS3Uri, upload_s3_from_receiver};
use crate::git_deploy::process::ensure_dir_0700_no_symlink;

use super::{DbOpsService, elapsed_ms, internal_box, internal_resp};

const DUMP_FILE_PREFIX: &str = ".k8sagents-dbdump-";
const DUMP_IO_CHUNK_BYTES: usize = 64 * 1024;

enum DumpSlotState {
    Preparing,
    Ready {
        path: PathBuf,
        total_bytes: u64,
        deadline: Instant,
    },
}

pub(crate) struct StagedDumpManager {
    ttl: Duration,
    slots: Mutex<HashMap<Uuid, DumpSlotState>>,
}

pub(crate) struct DumpSlotGuard {
    dump_id: Uuid,
    mgr: Arc<StagedDumpManager>,
    committed: bool,
}

impl DumpSlotGuard {
    pub(crate) fn commit_ready(
        mut self,
        path: PathBuf,
        total_bytes: u64,
    ) -> Result<DateTime<Utc>, Box<AgentResponse>> {
        let ttl = self.mgr.ttl;
        let deadline = Instant::now() + ttl;
        let ttl_chrono = ChronoDuration::from_std(ttl)
            .unwrap_or_else(|_| ChronoDuration::seconds(DB_DUMP_STAGED_TTL_SECS as i64));
        let expires_at = Utc::now() + ttl_chrono;
        let still_preparing = {
            let mut guard = self
                .mgr
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(guard.get(&self.dump_id), Some(DumpSlotState::Preparing)) {
                guard.insert(
                    self.dump_id,
                    DumpSlotState::Ready {
                        path: path.clone(),
                        total_bytes,
                        deadline,
                    },
                );
                true
            } else {
                false
            }
        };
        self.committed = true;
        if !still_preparing {
            unlink_quietly(&path);
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Conflict,
                message: format!(
                    "staged dump '{}' was aborted or disconnected before completion",
                    self.dump_id
                ),
            }));
        }
        // Spawn lightweight delayed TTL sweep so abandoned dumps unlink actively on expiry.
        let weak_mgr = Arc::downgrade(&self.mgr);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                tokio::time::sleep(ttl).await;
                if let Some(mgr) = weak_mgr.upgrade() {
                    mgr.evict_expired();
                }
            });
        }
        Ok(expires_at)
    }
}

impl Drop for DumpSlotGuard {
    fn drop(&mut self) {
        if !self.committed {
            let mut guard = self
                .mgr
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(guard.get(&self.dump_id), Some(DumpSlotState::Preparing)) {
                guard.remove(&self.dump_id);
            }
        }
    }
}

impl StagedDumpManager {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn reserve_slot(
        self: &Arc<Self>,
        dump_id: Uuid,
    ) -> Result<DumpSlotGuard, Box<AgentResponse>> {
        self.evict_expired();
        let mut guard = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(&dump_id) {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Conflict,
                message: format!("dump '{dump_id}' is already active"),
            }));
        }
        if guard.len() >= MAX_DB_STAGED_DUMPS {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::RateLimited,
                message: format!("maximum concurrent staged dumps ({MAX_DB_STAGED_DUMPS}) reached"),
            }));
        }
        guard.insert(dump_id, DumpSlotState::Preparing);
        Ok(DumpSlotGuard {
            dump_id,
            mgr: Arc::clone(self),
            committed: false,
        })
    }

    pub(crate) fn read_chunk(&self, req: DbDumpReadChunkRequest) -> AgentResponse {
        self.evict_expired();
        let (path, total_bytes) = {
            let guard = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.get(&req.dump_id) {
                Some(DumpSlotState::Ready {
                    path,
                    total_bytes,
                    deadline,
                }) if Instant::now() < *deadline => (path.clone(), *total_bytes),
                _ => {
                    return AgentResponse::Error {
                        code: ErrorCode::NotFound,
                        message: format!("staged dump '{}' not found or expired", req.dump_id),
                    };
                }
            }
        };
        if req.offset > total_bytes {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "chunk offset exceeds dump size".to_owned(),
            };
        }
        let max_len = req.max_bytes.map_or(DB_DUMP_CHUNK_BYTES, |m| {
            (m as usize).min(DB_DUMP_CHUNK_BYTES)
        });
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) => return internal_resp(&format!("opening staged dump failed: {e}")),
        };
        if let Err(e) = file.seek(SeekFrom::Start(req.offset)) {
            return internal_resp(&format!("seeking staged dump failed: {e}"));
        }
        let mut buf = vec![0u8; max_len];
        let mut read_total = 0;
        while read_total < max_len {
            match file.read(&mut buf[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) => return internal_resp(&format!("reading staged dump failed: {e}")),
            }
        }
        drop(file);
        buf.truncate(read_total);
        let eof = req.offset.saturating_add(read_total as u64) >= total_bytes;
        if eof {
            let _removed = self.abort(req.dump_id);
        }
        AgentResponse::DbDumpChunk(DbDumpChunkResult {
            dump_id: req.dump_id,
            offset: req.offset,
            data_b64: B64.encode(&buf),
            chunk_bytes: read_total as u32,
            total_bytes,
            eof,
        })
    }

    pub(crate) fn abort(&self, dump_id: Uuid) -> bool {
        let removed = {
            let mut guard = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&dump_id)
        };
        match removed {
            Some(DumpSlotState::Ready { path, .. }) => {
                unlink_quietly(&path);
                true
            }
            Some(DumpSlotState::Preparing) => true,
            None => false,
        }
    }

    pub(crate) fn evict_expired(&self) {
        let now = Instant::now();
        let expired: Vec<PathBuf> = {
            let mut guard = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let keys: Vec<Uuid> = guard
                .iter()
                .filter_map(|(k, st)| match st {
                    DumpSlotState::Ready { deadline, .. } if now >= *deadline => Some(*k),
                    _ => None,
                })
                .collect();
            keys.into_iter()
                .filter_map(|k| match guard.remove(&k) {
                    Some(DumpSlotState::Ready { path, .. }) => Some(path),
                    _ => None,
                })
                .collect()
        };
        for p in expired {
            unlink_quietly(&p);
        }
    }

    pub(crate) fn abort_all(&self) {
        let paths: Vec<PathBuf> = {
            let mut guard = self
                .slots
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .drain()
                .filter_map(|(_, st)| match st {
                    DumpSlotState::Ready { path, .. } => Some(path),
                    DumpSlotState::Preparing => None,
                })
                .collect()
        };
        for p in paths {
            unlink_quietly(&p);
        }
    }
}

impl Drop for StagedDumpManager {
    fn drop(&mut self) {
        self.abort_all();
    }
}

struct BoundedHashingFileWriter {
    inner: BufWriter<File>,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
}

impl BoundedHashingFileWriter {
    fn create_0600(
        dump_dir: &Path,
        dump_id: Uuid,
    ) -> Result<(PathBuf, GzEncoder<Self>), Box<AgentResponse>> {
        ensure_dir_0700_no_symlink(dump_dir, "AGENT_DB_OPS_DUMP_DIR")?;
        let path = dump_dir.join(format!("{DUMP_FILE_PREFIX}{dump_id}.gz"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(DB_DUMP_FILE_MODE);
        }
        #[cfg(not(unix))]
        let _ = DB_DUMP_FILE_MODE;

        let file = opts
            .open(&path)
            .map_err(|e| internal_box(format!("creating staged dump file failed: {e}")))?;
        let writer = Self {
            inner: BufWriter::with_capacity(DUMP_IO_CHUNK_BYTES, file),
            hasher: Sha256::new(),
            written: 0,
            max_bytes: MAX_DB_DUMP_COMPRESSED_BYTES as u64,
        };
        Ok((path, GzEncoder::new(writer, Compression::default())))
    }

    fn finish_and_sync(mut self) -> io::Result<(u64, String)> {
        self.inner.flush()?;
        let file = self.inner.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        Ok((self.written, hex::encode(self.hasher.finalize())))
    }
}

impl Write for BoundedHashingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "compressed dump exceeded {MAX_DB_DUMP_COMPRESSED_BYTES} byte (16 MiB) cap"
                ),
            ));
        }
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) struct GzipSinkHandle {
    pub(crate) path: PathBuf,
    pub(crate) tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
    pub(crate) task: JoinHandle<Result<(u64, String), Box<AgentResponse>>>,
}

/// Spawns a non-blocking `spawn_blocking` streaming gzip + SHA-256 writer enforcing `<= 16 MiB` compressed.
pub(crate) async fn spawn_gzip_sink(
    dump_dir: PathBuf,
    dump_id: Uuid,
) -> Result<GzipSinkHandle, Box<AgentResponse>> {
    let (path, gz_writer) = tokio::task::spawn_blocking(move || {
        BoundedHashingFileWriter::create_0600(&dump_dir, dump_id)
    })
    .await
    .map_err(|e| internal_box(format!("creating dump file join failed: {e}")))??;

    let (tx, mut rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let writer_path = path.clone();
    let task = tokio::task::spawn_blocking(move || -> Result<(u64, String), Box<AgentResponse>> {
        let mut gz = gz_writer;
        while let Some(chunk) = rx.blocking_recv() {
            if let Err(e) = gz.write_all(&chunk) {
                unlink_quietly(&writer_path);
                let code = if e.kind() == ErrorKind::InvalidData {
                    ErrorCode::UnprocessableEntity
                } else {
                    ErrorCode::InternalError
                };
                return Err(Box::new(AgentResponse::Error {
                    code,
                    message: e.to_string(),
                }));
            }
        }
        let inner = gz.finish().map_err(|e| {
            unlink_quietly(&writer_path);
            let code = if e.kind() == ErrorKind::InvalidData {
                ErrorCode::UnprocessableEntity
            } else {
                ErrorCode::InternalError
            };
            Box::new(AgentResponse::Error {
                code,
                message: e.to_string(),
            })
        })?;
        inner.finish_and_sync().map_err(|e| {
            unlink_quietly(&writer_path);
            internal_box(format!("syncing compressed dump failed: {e}"))
        })
    });

    Ok(GzipSinkHandle { path, tx, task })
}

pub(crate) struct FinalizeDumpOpts {
    pub(crate) slot: DumpSlotGuard,
    pub(crate) path: PathBuf,
    pub(crate) filename: String,
    pub(crate) compressed_bytes: u64,
    pub(crate) sha256_hex: String,
    pub(crate) truncated: bool,
    pub(crate) started: Instant,
}

/// Finalizes a finished `.gz` dump file either by staging for chunked download or streaming to S3.
pub(crate) async fn finalize_dump_file(
    service: &DbOpsService,
    req: &DbDumpPrepareRequest,
    opts: FinalizeDumpOpts,
) -> AgentResponse {
    let FinalizeDumpOpts {
        slot,
        path,
        filename,
        compressed_bytes,
        sha256_hex,
        truncated,
        started,
    } = opts;
    match req.destination {
        DbDumpDestination::Download => match slot.commit_ready(path, compressed_bytes) {
            Ok(expires_at) => AgentResponse::DbDumpPrepared(DbDumpPreparedResult {
                dump_id: req.dump_id,
                engine: req.target.engine,
                destination: DbDumpDestination::Download,
                filename,
                compressed_bytes,
                sha256_hex,
                s3_uri: None,
                expires_at: Some(expires_at),
                truncated,
                duration_ms: elapsed_ms(started),
            }),
            Err(resp) => *resp,
        },
        DbDumpDestination::S3 => {
            let res = upload_staged_file_to_s3(service, req, &path, &filename).await;
            unlink_quietly(&path);
            drop(slot);
            match res {
                Ok(s3_uri) => AgentResponse::DbDumpPrepared(DbDumpPreparedResult {
                    dump_id: req.dump_id,
                    engine: req.target.engine,
                    destination: DbDumpDestination::S3,
                    filename,
                    compressed_bytes,
                    sha256_hex,
                    s3_uri: Some(s3_uri),
                    expires_at: None,
                    truncated,
                    duration_ms: elapsed_ms(started),
                }),
                Err(resp) => *resp,
            }
        }
    }
}

async fn upload_staged_file_to_s3(
    service: &DbOpsService,
    req: &DbDumpPrepareRequest,
    path: &Path,
    filename: &str,
) -> Result<String, Box<AgentResponse>> {
    let client = service.build_s3_client()?;
    let raw_uri = req.s3_uri.as_deref().ok_or_else(|| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "s3_uri is required for S3 dump".to_owned(),
        })
    })?;
    let parsed = ParsedS3Uri::parse(raw_uri).map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: e.to_string(),
        })
    })?;
    let object_key = if parsed.key.is_empty() {
        filename.to_owned()
    } else if parsed.key.ends_with(".gz") {
        parsed.key.clone()
    } else {
        format!("{}/{filename}", parsed.key)
    };
    let final_uri = ParsedS3Uri::format_uri(&parsed.bucket, &object_key);

    let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let (commit_tx, commit_rx) = oneshot::channel::<bool>();
    let upload_task = tokio::spawn(upload_s3_from_receiver(
        client,
        parsed.bucket,
        object_key,
        rx,
        commit_rx,
    ));

    let path_owned = path.to_path_buf();
    let read_res = tokio::task::spawn_blocking(move || -> io::Result<()> {
        let mut f = File::open(&path_owned)?;
        let mut buf = vec![0u8; DUMP_IO_CHUNK_BYTES];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if tx.blocking_send(Zeroizing::new(buf[..n].to_vec())).is_err() {
                break;
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| internal_box(format!("S3 dump file reader join failed: {e}")))?;

    let ok = read_res.is_ok();
    if commit_tx.send(ok).is_err() {
        tracing::debug!("S3 dump commit channel closed early");
    }
    if let Err(io_e) = read_res {
        if let Err(join_e) = upload_task.await {
            tracing::debug!(error = %join_e, "S3 dump abort join failed");
        }
        return Err(internal_box(format!(
            "reading dump file for S3 failed: {io_e}"
        )));
    }
    upload_task
        .await
        .map_err(|e| internal_box(format!("S3 dump upload task join failed: {e}")))?
        .map_err(|e| {
            let mut msg = InStreamRedactor::redact_str(&format!("S3 dump upload failed: {e}"));
            if let Some(sec) = service.s3_secret_for_scrub()
                && msg.contains(sec.as_str())
            {
                msg = msg.replace(sec.as_str(), "[REDACTED]");
            }
            Box::new(AgentResponse::Error {
                code: ErrorCode::AgentUnreachable,
                message: msg,
            })
        })?;
    Ok(final_uri)
}

pub(crate) fn unlink_quietly(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != ErrorKind::NotFound
    {
        tracing::debug!(path = %path.display(), error = %err, "failed unlinking staged db dump");
    }
}
