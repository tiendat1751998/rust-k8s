//! Stage 6 Track 3B chunked PostgreSQL `.sql.gz` restore staging & execution manager.
//!
//! Enforces `AGENT_ALLOW_DB_MUTATIONS=true`, `<= 2` concurrent staged sessions, `0600` temp staging files
//! capped at `256 MiB`, gzip magic `\x1f\x8b` validation, streaming `GzDecoder -> psql -v ON_ERROR_STOP=1`
//! with `.env_clear()`, `ChildPgidDropGuard`, `300s` timeout, `15m` TTL, and unconditional temp cleanup.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
#[cfg(unix)]
use common::DB_DUMP_FILE_MODE;
use common::{
    AgentResponse, DB_RESTORE_CHUNK_BYTES, DB_RESTORE_SESSION_TTL_SECS, DbAccessMode,
    DbConnectionCredentials, DbRestoreAbortRequest, DbRestoreBeginRequest, DbRestoreChunkRequest,
    DbRestoreCommitRequest, DbRestoreCommittedResult, DbRestoreStagedResult, DbTargetSpec,
    ErrorCode, MAX_DB_RESTORE_BYTES, MAX_DB_RESTORE_OUTPUT_BYTES, MAX_DB_RESTORE_SESSIONS,
};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::config::db_ops::{DB_RESTORE_EXEC_TIMEOUT, DB_RESTORE_SESSION_TTL};
use crate::docker_ops::truncate_utf8_bytes;
use crate::git_deploy::process::ensure_dir_0700_no_symlink;
use crate::process_guard::{ChildPgidDropGuard, child_pgid};

use super::postgres::{build_pg_env, psql_bin};
use super::sql_guard::PsqlRestoreSqlScanner;
use super::staging::unlink_quietly;
use super::transport::{build_cleared_host_cmd, terminate_db_child_and_reap};
use super::{DbExecCtx, DbOpsService, elapsed_ms, internal_box, validate_db_target_network};

const RESTORE_FILE_PREFIX: &str = ".k8sagents-dbrestore-";
const RESTORE_DECOMPRESS_BUF_BYTES: usize = 64 * 1024;
/// Upper bound on decompressed SQL bytes pre-scanned & streamed into `psql` (`256 MiB`) to defeat gzip bombs.
const MAX_DECOMPRESSED_RESTORE_SQL_BYTES: u64 = MAX_DB_RESTORE_BYTES;

struct StagedRestoreSession {
    path: PathBuf,
    target: DbTargetSpec,
    credentials: DbConnectionCredentials,
    effective_host: String,
    resolved_ip: Option<IpAddr>,
    total_expected_bytes: u64,
    bytes_received: u64,
    expected_sha256: Option<String>,
    hasher: Sha256,
    deadline: Instant,
}

impl Drop for StagedRestoreSession {
    fn drop(&mut self) {
        // Note: on commit we clear `path` (moving ownership to `RestoreFileCleanupGuard`);
        // any dropped/evicted/aborted session unconditionally unlinks its temp file.
        if !self.path.as_os_str().is_empty() {
            unlink_quietly(&self.path);
        }
    }
}

struct RestoreFileCleanupGuard {
    path: PathBuf,
}

impl Drop for RestoreFileCleanupGuard {
    fn drop(&mut self) {
        unlink_quietly(&self.path);
    }
}

pub(crate) struct StagedRestoreManager {
    ttl: Duration,
    sessions: Mutex<HashMap<Uuid, StagedRestoreSession>>,
}

impl Drop for StagedRestoreManager {
    fn drop(&mut self) {
        self.abort_all();
    }
}

impl StagedRestoreManager {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn default_ttl() -> Self {
        Self::new(DB_RESTORE_SESSION_TTL)
    }

    pub(crate) fn abort_all(&self) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, mut sess) in guard.drain() {
            unlink_quietly(&sess.path);
            sess.path = PathBuf::new();
        }
    }

    pub(crate) fn evict_expired(&self) {
        let now = Instant::now();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expired: Vec<Uuid> = guard
            .iter()
            .filter_map(|(id, sess)| (sess.deadline <= now).then_some(*id))
            .collect();
        for id in expired {
            if let Some(mut sess) = guard.remove(&id) {
                unlink_quietly(&sess.path);
                sess.path = PathBuf::new();
            }
        }
    }

    fn next_deadline_for(&self, restore_id: Uuid) -> Option<Instant> {
        let guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(&restore_id).map(|s| s.deadline)
    }

    fn compute_expires_at(&self) -> (Instant, DateTime<Utc>) {
        let deadline = Instant::now() + self.ttl;
        let ttl_chrono = ChronoDuration::from_std(self.ttl)
            .unwrap_or_else(|_| ChronoDuration::seconds(DB_RESTORE_SESSION_TTL_SECS as i64));
        (deadline, Utc::now() + ttl_chrono)
    }
}

/// Begins a bounded chunked PostgreSQL `.sql.gz` restore session (`0600` temp file, `<= 2` active).
pub(crate) async fn restore_begin(
    service: &DbOpsService,
    req: DbRestoreBeginRequest,
) -> AgentResponse {
    if let Err(resp) = service.require_mutations_enabled() {
        return *resp;
    }
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let (effective_host, resolved_ip) =
        match validate_db_target_network(&service.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };

    let resolved_creds = match service.resolve_credentials(&req.credentials) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    service.restores.evict_expired();
    {
        let guard = service
            .restores
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(&req.restore_id) {
            return AgentResponse::Error {
                code: ErrorCode::Conflict,
                message: format!("restore session '{}' already exists", req.restore_id),
            };
        }
        if guard.len() >= MAX_DB_RESTORE_SESSIONS {
            return AgentResponse::Error {
                code: ErrorCode::RateLimited,
                message: format!(
                    "maximum concurrent database restore sessions ({MAX_DB_RESTORE_SESSIONS}) reached"
                ),
            };
        }
    }

    let dump_dir = service.cfg.dump_dir.clone();
    let restore_id = req.restore_id;
    let path = match tokio::task::spawn_blocking(move || {
        create_restore_staging_file(&dump_dir, restore_id)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(resp)) => return *resp,
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("creating restore staging file join failed: {err}"),
            };
        }
    };

    let (deadline, expires_at) = service.restores.compute_expires_at();
    let inserted = {
        let mut guard = service
            .restores
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(&restore_id) || guard.len() >= MAX_DB_RESTORE_SESSIONS {
            false
        } else {
            guard.insert(
                restore_id,
                StagedRestoreSession {
                    path: path.clone(),
                    target: req.target,
                    credentials: resolved_creds,
                    effective_host,
                    resolved_ip,
                    total_expected_bytes: req.total_compressed_bytes,
                    bytes_received: 0,
                    expected_sha256: req.expected_sha256,
                    hasher: Sha256::new(),
                    deadline,
                },
            );
            true
        }
    };

    if !inserted {
        unlink_quietly(&path);
        return AgentResponse::Error {
            code: ErrorCode::RateLimited,
            message: "restore session slot unavailable".to_owned(),
        };
    }

    // Spawn lightweight TTL sweep looping until the session's (potentially extended) deadline expires.
    let weak_mgr = Arc::downgrade(&service.restores);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            loop {
                let sleep_dur = {
                    let Some(mgr) = weak_mgr.upgrade() else {
                        break;
                    };
                    let Some(dl) = mgr.next_deadline_for(restore_id) else {
                        break;
                    };
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        mgr.evict_expired();
                        continue;
                    }
                    rem
                };
                tokio::time::sleep(sleep_dur).await;
            }
        });
    }

    AgentResponse::DbRestoreStaged(DbRestoreStagedResult {
        restore_id,
        bytes_received: 0,
        total_expected_bytes: req.total_compressed_bytes,
        expires_at,
    })
}

/// Appends a sequential gzip chunk (`<= 512 KiB`) to an active restore staging file.
pub(crate) async fn restore_chunk(
    service: &DbOpsService,
    req: DbRestoreChunkRequest,
) -> AgentResponse {
    if let Err(resp) = service.require_mutations_enabled() {
        return *resp;
    }
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let mgr = Arc::clone(&service.restores);
    match tokio::task::spawn_blocking(move || append_restore_chunk_blocking(&mgr, req)).await {
        Ok(resp) => resp,
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("restore chunk join failed: {err}"),
        },
    }
}

fn append_restore_chunk_blocking(
    mgr: &StagedRestoreManager,
    req: DbRestoreChunkRequest,
) -> AgentResponse {
    mgr.evict_expired();
    let decoded = match B64.decode(req.data_b64.as_bytes()) {
        Ok(b) if !b.is_empty() && b.len() <= DB_RESTORE_CHUNK_BYTES => b,
        Ok(_) => {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("restore chunk must be 1..={DB_RESTORE_CHUNK_BYTES} bytes"),
            };
        }
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("invalid base64 restore chunk: {err}"),
            };
        }
    };

    let mut guard = mgr
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(sess) = guard.get_mut(&req.restore_id) else {
        return AgentResponse::Error {
            code: ErrorCode::NotFound,
            message: format!("restore session '{}' not found or expired", req.restore_id),
        };
    };

    if req.offset != sess.bytes_received {
        return AgentResponse::Error {
            code: ErrorCode::Conflict,
            message: format!(
                "out-of-order restore chunk offset {} (expected {})",
                req.offset, sess.bytes_received
            ),
        };
    }
    let next_received = sess.bytes_received.saturating_add(decoded.len() as u64);
    if next_received > sess.total_expected_bytes || next_received > MAX_DB_RESTORE_BYTES {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!(
                "restore chunk exceeds declared total_compressed_bytes ({})",
                sess.total_expected_bytes
            ),
        };
    }

    // Verify gzip magic header `\x1f\x8b` on the very first chunk; reject & unlink immediately if invalid.
    if req.offset == 0 && (decoded.len() < 2 || decoded[0] != 0x1f || decoded[1] != 0x8b) {
        if let Some(mut bad) = guard.remove(&req.restore_id) {
            unlink_quietly(&bad.path);
            bad.path = PathBuf::new();
        }
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "restore payload does not start with valid gzip magic header (\\x1f\\x8b)"
                .to_owned(),
        };
    }

    let mut file = match open_restore_file_nofollow_append(&sess.path) {
        Ok(f) => f,
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("opening restore staging file failed: {err}"),
            };
        }
    };
    if let Err(err) = file.write_all(&decoded) {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("writing restore staging chunk failed: {err}"),
        };
    }

    sess.hasher.update(&decoded);
    sess.bytes_received = next_received;
    let (deadline, expires_at) = mgr.compute_expires_at();
    sess.deadline = deadline;

    AgentResponse::DbRestoreStaged(DbRestoreStagedResult {
        restore_id: req.restore_id,
        bytes_received: sess.bytes_received,
        total_expected_bytes: sess.total_expected_bytes,
        expires_at,
    })
}

/// Verifies gzip magic + SHA-256, streams decompressed SQL into `psql -v ON_ERROR_STOP=1`, and
/// unconditionally deletes the staging file on exit (commit, error, or panic).
pub(crate) async fn restore_commit(
    service: &DbOpsService,
    req: DbRestoreCommitRequest,
) -> AgentResponse {
    let started = Instant::now();
    if let Err(resp) = service.require_mutations_enabled() {
        return *resp;
    }
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    service.restores.evict_expired();
    let mut sess = {
        let mut guard = service
            .restores
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(s) = guard.remove(&req.restore_id) else {
            return AgentResponse::Error {
                code: ErrorCode::NotFound,
                message: format!("restore session '{}' not found or expired", req.restore_id),
            };
        };
        s
    };

    // Transfer ownership of the staging path into an unconditional cleanup guard.
    let staging_path = std::mem::take(&mut sess.path);
    let _cleanup_guard = RestoreFileCleanupGuard {
        path: staging_path.clone(),
    };

    if sess.bytes_received != sess.total_expected_bytes {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!(
                "incomplete restore upload: received {} of {} bytes",
                sess.bytes_received, sess.total_expected_bytes
            ),
        };
    }

    let computed_sha = hex::encode(sess.hasher.clone().finalize());
    for expected in [
        sess.expected_sha256.as_deref(),
        req.expected_sha256.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !computed_sha.eq_ignore_ascii_case(expected) {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "restore archive SHA-256 checksum mismatch".to_owned(),
            };
        }
    }

    // Pre-scan the entire staged `.sql.gz` stream (gzip magic + <= 256 MiB decompressed cap +
    // fail-closed `psql` meta-command / `COPY ... PROGRAM` scanner) BEFORE spawning `psql` so a
    // malicious or oversized payload never spawns `psql` or commits partial SQL statements.
    let prescan_res = tokio::task::spawn_blocking({
        let p = staging_path.clone();
        move || prescan_staged_restore_archive(&p)
    })
    .await;
    match prescan_res {
        Ok(Ok(_prescanned_bytes)) => {}
        Ok(Err((code, msg))) => {
            return AgentResponse::Error { code, message: msg };
        }
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("restore pre-scan join failed: {err}"),
            };
        }
    }

    let Ok(_permit) = Arc::clone(&service.db_ops_sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "db ops semaphore closed".to_owned(),
        };
    };

    let timeout = req
        .timeout_secs
        .map(|s| Duration::from_secs(u64::from(s)).min(DB_RESTORE_EXEC_TIMEOUT))
        .unwrap_or(DB_RESTORE_EXEC_TIMEOUT);

    let ctx = DbExecCtx::new(
        service,
        &sess.target,
        &sess.credentials,
        sess.effective_host.clone(),
        sess.resolved_ip,
    );

    match execute_psql_restore_stream(&ctx, staging_path, timeout).await {
        Ok((bytes_decompressed, exit_code, output, output_truncated)) => {
            AgentResponse::DbRestoreCommitted(DbRestoreCommittedResult {
                restore_id: req.restore_id,
                bytes_compressed: sess.bytes_received,
                bytes_decompressed,
                sha256_hex: computed_sha,
                exit_code,
                output,
                output_truncated,
                duration_ms: elapsed_ms(started),
            })
        }
        Err(resp) => *resp,
    }
}

/// Aborts and immediately unlinks an active restore staging file.
pub(crate) fn restore_abort(service: &DbOpsService, req: DbRestoreAbortRequest) -> AgentResponse {
    if !service.cfg.enabled {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "db ops is disabled (AGENT_ENABLE_DB_OPS is false)".to_owned(),
        };
    }
    let existed = {
        let mut guard = service
            .restores
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut sess) = guard.remove(&req.restore_id) {
            unlink_quietly(&sess.path);
            sess.path = PathBuf::new();
            true
        } else {
            false
        }
    };
    AgentResponse::CommandOk {
        message: Some(if existed {
            "staged database restore aborted and unlinked".to_owned()
        } else {
            "staged database restore session not found or already cleaned up".to_owned()
        }),
        detail: Some(serde_json::json!({
            "restore_id": req.restore_id,
            "existed": existed,
        })),
    }
}

async fn execute_psql_restore_stream(
    ctx: &DbExecCtx<'_>,
    staging_path: PathBuf,
    timeout: Duration,
) -> Result<(u64, i32, String, bool), Box<AgentResponse>> {
    let mut env = build_pg_env(ctx, false);
    env.retain(|(k, _)| k != "PGOPTIONS");
    env.push((
        "PGOPTIONS".to_owned(),
        zeroize::Zeroizing::new("-c standard_conforming_strings=on".to_owned()),
    ));
    let args = vec![
        "-X".to_owned(),
        "--no-password".to_owned(),
        "-v".to_owned(),
        "ON_ERROR_STOP=1".to_owned(),
    ];

    match ctx.target.access_mode {
        DbAccessMode::HostTcp => {
            let bin = psql_bin(ctx);
            let mut cmd = build_cleared_host_cmd(ctx.cfg, bin, &args, &env);
            cmd.stdin(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::AgentUnreachable,
                        message: format!("RUNTIME_UNAVAILABLE: '{bin}' is not installed"),
                    }));
                }
                Err(err) => {
                    return Err(internal_box(
                        ctx.scrub(&format!("spawning '{bin}' failed: {err}")),
                    ));
                }
            };
            let mut pgid_guard = ChildPgidDropGuard::new(child_pgid(&child));
            let Some(mut stdin_pipe) = child.stdin.take() else {
                terminate_db_child_and_reap(&mut child).await;
                pgid_guard.disarm();
                return Err(internal_box("psql stdin pipe unavailable".to_owned()));
            };

            let out_task = tokio::spawn(read_pipe_capped_local(
                child.stdout.take(),
                MAX_DB_RESTORE_OUTPUT_BYTES,
            ));
            let err_task = tokio::spawn(read_pipe_capped_local(
                child.stderr.take(),
                MAX_DB_RESTORE_OUTPUT_BYTES,
            ));

            let (sql_tx, mut sql_rx) = mpsc::channel::<Vec<u8>>(4);
            let cancel_decomp = Arc::new(AtomicBool::new(false));
            let cancel_decomp_bg = Arc::clone(&cancel_decomp);
            let decomp_task = tokio::task::spawn_blocking(move || -> Result<u64, String> {
                let file = open_restore_file_nofollow_read(&staging_path)
                    .map_err(|e| format!("opening staged restore archive failed: {e}"))?;
                let mut decoder = GzDecoder::new(file);
                let mut buf = vec![0u8; RESTORE_DECOMPRESS_BUF_BYTES];
                let mut total_decomp: u64 = 0;
                loop {
                    if cancel_decomp_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let n = decoder
                        .read(&mut buf)
                        .map_err(|e| format!("gzip decompression failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    total_decomp = total_decomp.saturating_add(n as u64);
                    if total_decomp > MAX_DECOMPRESSED_RESTORE_SQL_BYTES {
                        return Err(format!(
                            "decompressed restore SQL exceeded maximum limit ({MAX_DECOMPRESSED_RESTORE_SQL_BYTES} bytes)"
                        ));
                    }
                    if sql_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Ok(total_decomp)
            });

            let run_fut = async {
                while let Some(chunk) = sql_rx.recv().await {
                    if stdin_pipe.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = stdin_pipe.shutdown().await;
                drop(stdin_pipe);
                drop(sql_rx);
                child.wait().await
            };

            let status = match tokio::time::timeout(timeout, run_fut).await {
                Ok(Ok(st)) => {
                    pgid_guard.disarm();
                    st
                }
                Ok(Err(err)) => {
                    cancel_decomp.store(true, Ordering::Relaxed);
                    terminate_db_child_and_reap(&mut child).await;
                    pgid_guard.disarm();
                    out_task.abort();
                    err_task.abort();
                    let _ = decomp_task.await;
                    return Err(internal_box(
                        ctx.scrub(&format!("waiting on '{bin}' failed: {err}")),
                    ));
                }
                Err(_) => {
                    cancel_decomp.store(true, Ordering::Relaxed);
                    terminate_db_child_and_reap(&mut child).await;
                    pgid_guard.disarm();
                    out_task.abort();
                    err_task.abort();
                    let _ = decomp_task.await;
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::UpstreamTimeout,
                        message: format!("database restore timed out after {}s", timeout.as_secs()),
                    }));
                }
            };

            let (out_bytes, out_trunc) = out_task.await.unwrap_or_default();
            let (err_bytes, err_trunc) = err_task.await.unwrap_or_default();
            let decomp_bytes = match decomp_task.await {
                Ok(Ok(n)) => n,
                Ok(Err(msg)) => {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: ctx.scrub(&msg),
                    }));
                }
                Err(err) => {
                    return Err(internal_box(format!(
                        "restore decompress join failed: {err}"
                    )));
                }
            };

            let combined = combine_scrubbed_output(ctx, &out_bytes, &err_bytes);
            if !status.success() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::UnprocessableEntity,
                    message: format!(
                        "'{bin}' restore exited with code {}: {}",
                        status.code().unwrap_or(-1),
                        truncate_utf8_bytes(combined.trim(), 512)
                    ),
                }));
            }
            let bounded_out = truncate_utf8_bytes(&combined, MAX_DB_RESTORE_OUTPUT_BYTES);
            let truncated = out_trunc || err_trunc || bounded_out.len() < combined.len();
            Ok((
                decomp_bytes,
                status.code().unwrap_or(0),
                bounded_out,
                truncated,
            ))
        }
        DbAccessMode::DockerContainer => {
            #[cfg(any(unix, test, feature = "test-support"))]
            {
                execute_docker_psql_restore_stream(ctx, staging_path, &args, &env, timeout).await
            }
            #[cfg(not(any(unix, test, feature = "test-support")))]
            {
                let _ = (staging_path, args, env, timeout);
                Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::AgentUnreachable,
                    message: "RUNTIME_UNAVAILABLE: Docker daemon is not available on this host"
                        .to_owned(),
                }))
            }
        }
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn execute_docker_psql_restore_stream(
    ctx: &DbExecCtx<'_>,
    staging_path: PathBuf,
    args: &[String],
    env: &[(String, zeroize::Zeroizing<String>)],
    timeout: Duration,
) -> Result<(u64, i32, String, bool), Box<AgentResponse>> {
    use bollard::container::LogOutput;
    use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
    use futures_util::StreamExt;

    let Some(docker) = ctx.service.docker.client() else {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: Docker daemon is not available on this host".to_owned(),
        }));
    };
    let container = ctx.target.container_name.as_deref().unwrap_or("");
    let mut cmd_vec = Vec::with_capacity(args.len() + 1);
    cmd_vec.push(psql_bin(ctx).to_owned());
    cmd_vec.extend(args.iter().cloned());
    let env_vec: Vec<String> = env
        .iter()
        .map(|(k, v)| format!("{k}={}", v.as_str()))
        .collect();

    let created = tokio::time::timeout(
        timeout,
        docker.create_exec(
            container,
            CreateExecOptions {
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                tty: Some(false),
                cmd: Some(cmd_vec),
                env: Some(env_vec),
                ..Default::default()
            },
        ),
    )
    .await
    .map_err(|_| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            message: "docker restore create_exec timed out".to_owned(),
        })
    })?
    .map_err(|e| internal_box(ctx.scrub(&format!("docker restore create_exec failed: {e}"))))?;

    let started = tokio::time::timeout(
        timeout,
        docker.start_exec(
            &created.id,
            Some(StartExecOptions {
                detach: false,
                tty: false,
                output_capacity: None,
            }),
        ),
    )
    .await
    .map_err(|_| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            message: "docker restore start_exec timed out".to_owned(),
        })
    })?
    .map_err(|e| internal_box(ctx.scrub(&format!("docker restore start_exec failed: {e}"))))?;

    let StartExecResults::Attached {
        mut output,
        mut input,
    } = started
    else {
        return Err(internal_box(
            "docker restore exec unexpectedly detached".to_owned(),
        ));
    };

    let (sql_tx, mut sql_rx) = mpsc::channel::<Vec<u8>>(4);
    let cancel_decomp = Arc::new(AtomicBool::new(false));
    let cancel_decomp_bg = Arc::clone(&cancel_decomp);
    let decomp_task = tokio::task::spawn_blocking(move || -> Result<u64, String> {
        let file = open_restore_file_nofollow_read(&staging_path)
            .map_err(|e| format!("opening staged restore archive failed: {e}"))?;
        let mut decoder = GzDecoder::new(file);
        let mut buf = vec![0u8; RESTORE_DECOMPRESS_BUF_BYTES];
        let mut total_decomp: u64 = 0;
        loop {
            if cancel_decomp_bg.load(Ordering::Relaxed) {
                break;
            }
            let n = decoder
                .read(&mut buf)
                .map_err(|e| format!("gzip decompression failed: {e}"))?;
            if n == 0 {
                break;
            }
            total_decomp = total_decomp.saturating_add(n as u64);
            if total_decomp > MAX_DECOMPRESSED_RESTORE_SQL_BYTES {
                return Err(format!(
                    "decompressed restore SQL exceeded maximum limit ({MAX_DECOMPRESSED_RESTORE_SQL_BYTES} bytes)"
                ));
            }
            if sql_tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
        Ok(total_decomp)
    });

    let write_task = tokio::spawn(async move {
        while let Some(chunk) = sql_rx.recv().await {
            if input.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = input.shutdown().await;
    });

    let mut captured = Vec::new();
    let mut truncated = false;
    let drain_fut = async {
        while let Some(item) = output.next().await {
            if let Ok(
                LogOutput::StdOut { message }
                | LogOutput::StdErr { message }
                | LogOutput::Console { message },
            ) = item
            {
                let rem = MAX_DB_RESTORE_OUTPUT_BYTES.saturating_sub(captured.len());
                if rem == 0 {
                    truncated = true;
                } else {
                    let take = rem.min(message.len());
                    captured.extend_from_slice(&message[..take]);
                    if message.len() > take {
                        truncated = true;
                    }
                }
            }
        }
    };

    if tokio::time::timeout(timeout, drain_fut).await.is_err() {
        cancel_decomp.store(true, Ordering::Relaxed);
        write_task.abort();
        let _ = write_task.await;
        let _ = decomp_task.await;
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            message: format!(
                "docker database restore timed out after {}s",
                timeout.as_secs()
            ),
        }));
    }
    let _ = write_task.await;
    let decomp_bytes = match decomp_task.await {
        Ok(Ok(n)) => n,
        Ok(Err(msg)) => {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: ctx.scrub(&msg),
            }));
        }
        Err(err) => {
            return Err(internal_box(format!(
                "restore decompress join failed: {err}"
            )));
        }
    };

    let inspect = tokio::time::timeout(
        crate::docker_ops::unix::DOCKER_TIMEOUT,
        docker.inspect_exec(&created.id),
    )
    .await
    .map_err(|_| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            message: "docker restore inspect_exec timed out".to_owned(),
        })
    })?
    .map_err(|e| internal_box(ctx.scrub(&format!("docker restore inspect_exec failed: {e}"))))?;

    let Some(raw_exit_code) = inspect.exit_code else {
        return Err(internal_box(
            "docker restore inspect_exec returned no exit_code (fail-closed)".to_owned(),
        ));
    };
    let exit_code = i32::try_from(raw_exit_code).unwrap_or(-1);

    let scrubbed = ctx.scrub(&String::from_utf8_lossy(&captured));
    let bounded = truncate_utf8_bytes(&scrubbed, MAX_DB_RESTORE_OUTPUT_BYTES);
    if exit_code != 0 {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: format!(
                "docker psql restore exited with code {exit_code}: {}",
                truncate_utf8_bytes(bounded.trim(), 512)
            ),
        }));
    }
    Ok((decomp_bytes, exit_code, bounded, truncated))
}

fn prescan_staged_restore_archive(path: &std::path::Path) -> Result<u64, (ErrorCode, String)> {
    let mut magic_file = open_restore_file_nofollow_read(path).map_err(|e| {
        (
            ErrorCode::InternalError,
            format!("opening staged restore archive failed: {e}"),
        )
    })?;
    let mut hdr = [0u8; 2];
    if magic_file.read_exact(&mut hdr).is_err() || hdr != [0x1f, 0x8b] {
        return Err((
            ErrorCode::InvalidInput,
            "staged restore file failed gzip magic header check".to_owned(),
        ));
    }
    drop(magic_file);

    let file = open_restore_file_nofollow_read(path).map_err(|e| {
        (
            ErrorCode::InternalError,
            format!("reopening staged restore archive failed: {e}"),
        )
    })?;
    let mut decoder = GzDecoder::new(file);
    let mut scanner = PsqlRestoreSqlScanner::new();
    let mut buf = vec![0u8; RESTORE_DECOMPRESS_BUF_BYTES];
    let mut total_decomp: u64 = 0;

    loop {
        let n = decoder.read(&mut buf).map_err(|e| {
            (
                ErrorCode::InvalidInput,
                format!("gzip decompression failed during pre-scan: {e}"),
            )
        })?;
        if n == 0 {
            break;
        }
        total_decomp = total_decomp.saturating_add(n as u64);
        if total_decomp > MAX_DECOMPRESSED_RESTORE_SQL_BYTES {
            return Err((
                ErrorCode::InvalidInput,
                format!(
                    "decompressed restore SQL exceeded maximum limit ({MAX_DECOMPRESSED_RESTORE_SQL_BYTES} bytes)"
                ),
            ));
        }
        scanner.feed(&buf[..n])?;
    }
    scanner.finish()?;
    Ok(total_decomp)
}

fn open_restore_file_nofollow_read(path: &std::path::Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let st = fstat(&fd).map_err(std::io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "restore staging path is not a regular file",
            ));
        }
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "restore staging path is not a regular file",
            ));
        }
        File::open(path)
    }
}

fn open_restore_file_nofollow_append(path: &std::path::Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let st = fstat(&fd).map_err(std::io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "restore staging path is not a regular file",
            ));
        }
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "restore staging path is not a regular file",
            ));
        }
        OpenOptions::new().append(true).open(path)
    }
}

fn create_restore_staging_file(
    dump_dir: &std::path::Path,
    restore_id: Uuid,
) -> Result<PathBuf, Box<AgentResponse>> {
    ensure_dir_0700_no_symlink(dump_dir, "AGENT_DB_OPS_DUMP_DIR")?;
    let path = dump_dir.join(format!("{RESTORE_FILE_PREFIX}{restore_id}.sql.gz"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(DB_DUMP_FILE_MODE);
    }
    opts.open(&path)
        .map_err(|e| internal_box(format!("creating 0600 restore staging file failed: {e}")))?;
    Ok(path)
}

async fn read_pipe_capped_local<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    cap: usize,
) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::with_capacity(4096);
    {
        let mut limited = (&mut reader).take(cap as u64 + 1);
        let _ = limited.read_to_end(&mut buf).await;
    }
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
        let mut discard = [0u8; 8192];
        while matches!(reader.read(&mut discard).await, Ok(n) if n > 0) {}
    }
    (buf, truncated)
}

fn combine_scrubbed_output(ctx: &DbExecCtx<'_>, out: &[u8], err: &[u8]) -> String {
    let o = ctx.scrub(&String::from_utf8_lossy(out));
    let e = ctx.scrub(&String::from_utf8_lossy(err));
    match (o.trim().is_empty(), e.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => o,
        (true, false) => e,
        (false, false) => format!("{o}\n{e}"),
    }
}
