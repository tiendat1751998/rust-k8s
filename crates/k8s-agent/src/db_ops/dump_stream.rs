//! Stage 6 Track 3B O(1)-RAM streaming PostgreSQL `.sql.gz` dump over `StreamOutputChunk::Binary`.

use std::io::{self, ErrorKind, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    DbAccessMode, DbDumpDestination, DbDumpPrepareRequest, DbEngine, ErrorCode,
    MAX_STREAM_DB_DUMP_BYTES, STREAM_BINARY_CHUNK_MAX_BYTES,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::backup::exec_transport::{ExecLocation, ExecSpec, spawn_streaming_exec};
use crate::docker_ops::truncate_utf8_bytes;
use crate::process_guard::{ChildPgidDropGuard, StreamEmitError, StreamEmitter, child_pgid};

use super::postgres::{build_pg_env, pg_dump_bin};
use super::transport::{build_cleared_host_cmd, terminate_db_child_and_reap};
use super::{DbExecCtx, DbOpsService, elapsed_ms, validate_db_target_network};

const STREAM_READ_BUF_BYTES: usize = 64 * 1024;
const STREAM_PIPE_CHANNEL_CAP: usize = 4;

struct StreamChunkWriter {
    tx: mpsc::Sender<Vec<u8>>,
    buf: Vec<u8>,
    hasher: Sha256,
    compressed_bytes: u64,
    max_bytes: u64,
}

impl StreamChunkWriter {
    fn new(tx: mpsc::Sender<Vec<u8>>, max_bytes: u64) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(STREAM_BINARY_CHUNK_MAX_BYTES),
            hasher: Sha256::new(),
            compressed_bytes: 0,
            max_bytes,
        }
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(
            &mut self.buf,
            Vec::with_capacity(STREAM_BINARY_CHUNK_MAX_BYTES),
        );
        self.tx
            .blocking_send(chunk)
            .map_err(|_| io::Error::new(ErrorKind::BrokenPipe, "dump stream consumer closed"))
    }

    fn finish(mut self) -> io::Result<(u64, String)> {
        self.flush_buf()?;
        Ok((self.compressed_bytes, hex::encode(self.hasher.finalize())))
    }
}

impl Write for StreamChunkWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut offset = 0usize;
        while offset < data.len() {
            let space = STREAM_BINARY_CHUNK_MAX_BYTES.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_buf()?;
                continue;
            }
            let take = (data.len() - offset).min(space);
            let slice = &data[offset..offset + take];
            let next_total = self.compressed_bytes.saturating_add(take as u64);
            if next_total > self.max_bytes {
                return Err(io::Error::new(
                    ErrorKind::FileTooLarge,
                    format!(
                        "streaming db dump exceeded maximum compressed cap ({} bytes)",
                        self.max_bytes
                    ),
                ));
            }
            self.compressed_bytes = next_total;
            self.hasher.update(slice);
            self.buf.extend_from_slice(slice);
            offset += take;
            if self.buf.len() >= STREAM_BINARY_CHUNK_MAX_BYTES {
                self.flush_buf()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()
    }
}

/// Streams `pg_dump` through an in-process `flate2` gzip encoder into `<= 256 KiB`
/// `StreamOutputChunk::Binary` frames with O(1) RAM (`<= 512 MiB` compressed cap).
pub(crate) async fn stream_pg_dump(
    service: DbOpsService,
    req: DbDumpPrepareRequest,
    emitter: StreamEmitter,
    cancel: CancellationToken,
) {
    let started = Instant::now();
    if !service.cfg.enabled {
        emitter
            .finish_error(
                ErrorCode::Forbidden,
                "db ops is disabled (AGENT_ENABLE_DB_OPS is false)",
            )
            .await;
        return;
    }
    if let Err(err) = req.validate() {
        emitter
            .finish_error(err.error_code(), err.to_string())
            .await;
        return;
    }
    if req.target.engine != DbEngine::Postgres || req.destination != DbDumpDestination::Download {
        emitter
            .finish_error(
                ErrorCode::InvalidInput,
                "StreamDbDump requires postgres engine and download destination",
            )
            .await;
        return;
    }

    let (host, resolved_ip) = match validate_db_target_network(&service.cfg, &req.target).await {
        Ok(pair) => pair,
        Err(resp) => {
            emit_agent_err(&emitter, *resp).await;
            return;
        }
    };

    let resolved_creds = match service.resolve_credentials(&req.credentials) {
        Ok(c) => c,
        Err(resp) => {
            emit_agent_err(&emitter, *resp).await;
            return;
        }
    };

    let emitter = if let Some(ref pw) = resolved_creds.password {
        emitter.with_secret_literals(vec![pw.expose_secret().to_owned()])
    } else {
        emitter
    };

    let permit = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            emitter.finish_error(ErrorCode::Conflict, "stream db dump cancelled").await;
            return;
        }
        p = Arc::clone(&service.db_ops_sem).acquire_owned() => {
            match p {
                Ok(p) => p,
                Err(_) => {
                    emitter.finish_error(ErrorCode::InternalError, "db ops semaphore closed").await;
                    return;
                }
            }
        }
    };
    let _permit = permit;

    let timeout = match req.timeout_secs {
        Some(s) => Duration::from_secs(u64::from(s)).min(service.cfg.dump_timeout),
        None => service.cfg.dump_timeout,
    };

    let ctx = DbExecCtx::new(&service, &req.target, &resolved_creds, host, resolved_ip);
    let env = build_pg_env(&ctx, false);
    let args = vec![
        "--no-owner".to_owned(),
        "--no-privileges".to_owned(),
        "--format=plain".to_owned(),
        "--no-password".to_owned(),
    ];

    if emitter
        .emit_phase("dump", "starting streaming pg_dump (.sql.gz)")
        .await
        .is_err()
    {
        return;
    }

    let (raw_tx, mut raw_rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(STREAM_PIPE_CHANNEL_CAP);
    let (gz_tx, mut gz_rx) = mpsc::channel::<Vec<u8>>(STREAM_PIPE_CHANNEL_CAP);

    let gz_task =
        tokio::task::spawn_blocking(move || -> Result<(u64, u64, String), (ErrorCode, String)> {
            let writer = StreamChunkWriter::new(gz_tx, MAX_STREAM_DB_DUMP_BYTES);
            let mut encoder = GzEncoder::new(writer, Compression::default());
            let mut uncompressed: u64 = 0;

            while let Some(chunk) = raw_rx.blocking_recv() {
                uncompressed = uncompressed.saturating_add(chunk.len() as u64);
                if let Err(err) = encoder.write_all(&chunk) {
                    let code = if err.kind() == ErrorKind::FileTooLarge {
                        ErrorCode::InvalidInput
                    } else {
                        ErrorCode::InternalError
                    };
                    return Err((code, err.to_string()));
                }
            }

            let inner = encoder.finish().map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("gzip finish failed: {err}"),
                )
            })?;
            let (compressed, sha256_hex) = inner.finish().map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("gzip flush failed: {err}"),
                )
            })?;
            Ok((uncompressed, compressed, sha256_hex))
        });

    // Forward compressed <= 256 KiB binary chunks concurrently so gzip thread never stalls on channel backpressure.
    let forward_emitter = emitter.clone();
    let forward_cancel = cancel.clone();
    let forward_task = tokio::spawn(async move {
        let mut emitted_bytes: u64 = 0;
        loop {
            tokio::select! {
                biased;
                () = forward_cancel.cancelled() => return Err(StreamEmitError::Closed),
                maybe = gz_rx.recv() => {
                    let Some(chunk) = maybe else {
                        return Ok(emitted_bytes);
                    };
                    emitted_bytes = emitted_bytes.saturating_add(chunk.len() as u64);
                    forward_emitter.emit_binary(&chunk).await?;
                }
            }
        }
    });

    let dump_res = run_pg_dump_to_channel(&ctx, &args, &env, timeout, raw_tx, &cancel).await;
    let gz_res = gz_task.await;
    let fwd_res = forward_task.await;

    let sink_closed = match dump_res {
        Ok(()) => false,
        Err(DumpStreamFailure::SinkClosed) => true,
        Err(DumpStreamFailure::Error(code, msg)) => {
            emitter.finish_error(code, msg).await;
            return;
        }
    };

    match (gz_res, fwd_res) {
        (Ok(Ok((uncompressed_bytes, compressed_bytes, sha256_hex))), Ok(Ok(_))) => {
            if sink_closed {
                emitter
                    .finish_error(
                        ErrorCode::Conflict,
                        "stream db dump aborted: downstream sink closed",
                    )
                    .await;
                return;
            }
            emitter
                .finish_done(
                    0,
                    Some(serde_json::json!({
                        "dump_id": req.dump_id,
                        "compressed_bytes": compressed_bytes,
                        "uncompressed_bytes": uncompressed_bytes,
                        "sha256_hex": sha256_hex,
                        "duration_ms": elapsed_ms(started),
                    })),
                )
                .await;
        }
        (Ok(Err((code, msg))), _) => {
            emitter.finish_error(code, msg).await;
        }
        (Err(join_err), _) => {
            emitter
                .finish_error(
                    ErrorCode::InternalError,
                    format!("gzip stream join failed: {join_err}"),
                )
                .await;
        }
        (_, Ok(Err(StreamEmitError::Stalled))) => {
            emitter
                .finish_error(
                    ErrorCode::UpstreamTimeout,
                    "stream db dump aborted: consumer stalled",
                )
                .await;
        }
        (_, Ok(Err(StreamEmitError::Closed))) => {}
        (_, Err(join_err)) => {
            emitter
                .finish_error(
                    ErrorCode::InternalError,
                    format!("stream forwarder join failed: {join_err}"),
                )
                .await;
        }
    }
}

enum DumpStreamFailure {
    SinkClosed,
    Error(ErrorCode, String),
}

async fn run_pg_dump_to_channel(
    ctx: &DbExecCtx<'_>,
    args: &[String],
    env: &[(String, Zeroizing<String>)],
    timeout: Duration,
    raw_tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
    cancel: &CancellationToken,
) -> Result<(), DumpStreamFailure> {
    let bin = pg_dump_bin(ctx);
    match ctx.target.access_mode {
        DbAccessMode::DockerContainer => {
            let container = ctx.target.container_name.clone().unwrap_or_default();
            let spec = ExecSpec {
                location: ExecLocation::Docker {
                    container,
                    socket_path: Some(ctx.service.docker_sock_path.clone()),
                },
                program: bin.to_owned(),
                args: args.to_vec(),
                env: env
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
                    .collect(),
            };
            let mut handle = spawn_streaming_exec(spec, Some(&ctx.service.docker), None, timeout)
                .await
                .map_err(|e| DumpStreamFailure::Error(e.error_code(), ctx.scrub(&e.to_string())))?;

            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        handle.wait_task.abort_now();
                        return Err(DumpStreamFailure::Error(
                            ErrorCode::Conflict,
                            "stream db dump cancelled by stream close".to_owned(),
                        ));
                    }
                    maybe = handle.stdout_rx.recv() => {
                        let Some(chunk) = maybe else {
                            break;
                        };
                        if raw_tx.send(chunk).await.is_err() {
                            handle.wait_task.abort_now();
                            return Err(DumpStreamFailure::SinkClosed);
                        }
                    }
                }
            }
            drop(raw_tx);
            handle
                .wait_task
                .await
                .map_err(|e| {
                    DumpStreamFailure::Error(
                        ErrorCode::InternalError,
                        ctx.scrub(&format!("docker pg_dump join failed: {e}")),
                    )
                })?
                .map_err(|e| DumpStreamFailure::Error(e.error_code(), ctx.scrub(&e.to_string())))?;
            Ok(())
        }
        DbAccessMode::HostTcp => {
            let mut cmd = build_cleared_host_cmd(ctx.cfg, bin, args, env);
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(DumpStreamFailure::Error(
                        ErrorCode::AgentUnreachable,
                        format!("RUNTIME_UNAVAILABLE: '{bin}' is not installed"),
                    ));
                }
                Err(err) => {
                    return Err(DumpStreamFailure::Error(
                        ErrorCode::InternalError,
                        ctx.scrub(&format!("spawning '{bin}' failed: {err}")),
                    ));
                }
            };
            let mut pgid_guard = ChildPgidDropGuard::new(child_pgid(&child));
            let Some(mut stdout) = child.stdout.take() else {
                terminate_db_child_and_reap(&mut child).await;
                pgid_guard.disarm();
                return Err(DumpStreamFailure::Error(
                    ErrorCode::InternalError,
                    "pg_dump stdout missing".to_owned(),
                ));
            };
            let stderr_task = tokio::spawn(read_stderr_capped(child.stderr.take(), 64 * 1024));

            let deadline = tokio::time::sleep(timeout);
            tokio::pin!(deadline);
            let mut buf = vec![0u8; STREAM_READ_BUF_BYTES];

            let loop_err: Option<DumpStreamFailure> = loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        terminate_db_child_and_reap(&mut child).await;
                        pgid_guard.disarm();
                        break Some(DumpStreamFailure::Error(
                            ErrorCode::Conflict,
                            "stream db dump cancelled by stream close".to_owned(),
                        ));
                    }
                    () = &mut deadline => {
                        terminate_db_child_and_reap(&mut child).await;
                        pgid_guard.disarm();
                        break Some(DumpStreamFailure::Error(
                            ErrorCode::UpstreamTimeout,
                            format!("streaming pg_dump timed out after {}s", timeout.as_secs()),
                        ));
                    }
                    read_res = stdout.read(&mut buf) => {
                        match read_res {
                            Ok(0) => break None,
                            Ok(n) => {
                                let send_res = tokio::select! {
                                    biased;
                                    () = cancel.cancelled() => {
                                        terminate_db_child_and_reap(&mut child).await;
                                        pgid_guard.disarm();
                                        stderr_task.abort();
                                        return Err(DumpStreamFailure::Error(
                                            ErrorCode::Conflict,
                                            "stream db dump cancelled by stream close".to_owned(),
                                        ));
                                    }
                                    () = &mut deadline => {
                                        terminate_db_child_and_reap(&mut child).await;
                                        pgid_guard.disarm();
                                        stderr_task.abort();
                                        return Err(DumpStreamFailure::Error(
                                            ErrorCode::UpstreamTimeout,
                                            format!("streaming pg_dump timed out after {}s", timeout.as_secs()),
                                        ));
                                    }
                                    res = raw_tx.send(Zeroizing::new(buf[..n].to_vec())) => res,
                                };
                                if send_res.is_err() {
                                    terminate_db_child_and_reap(&mut child).await;
                                    pgid_guard.disarm();
                                    break Some(DumpStreamFailure::SinkClosed);
                                }
                            }
                            Err(err) => {
                                terminate_db_child_and_reap(&mut child).await;
                                pgid_guard.disarm();
                                break Some(DumpStreamFailure::Error(
                                    ErrorCode::InternalError,
                                    ctx.scrub(&format!("reading pg_dump stdout failed: {err}")),
                                ));
                            }
                        }
                    }
                }
            };

            drop(raw_tx);
            if let Some(err) = loop_err {
                stderr_task.abort();
                return Err(err);
            }

            let status = match tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    terminate_db_child_and_reap(&mut child).await;
                    pgid_guard.disarm();
                    stderr_task.abort();
                    return Err(DumpStreamFailure::Error(
                        ErrorCode::Conflict,
                        "stream db dump cancelled".to_owned(),
                    ));
                }
                () = &mut deadline => {
                    terminate_db_child_and_reap(&mut child).await;
                    pgid_guard.disarm();
                    stderr_task.abort();
                    return Err(DumpStreamFailure::Error(
                        ErrorCode::UpstreamTimeout,
                        format!("streaming pg_dump timed out after {}s", timeout.as_secs()),
                    ));
                }
                res = child.wait() => res,
            } {
                Ok(st) => {
                    pgid_guard.disarm();
                    st
                }
                Err(err) => {
                    terminate_db_child_and_reap(&mut child).await;
                    pgid_guard.disarm();
                    stderr_task.abort();
                    return Err(DumpStreamFailure::Error(
                        ErrorCode::InternalError,
                        ctx.scrub(&format!("waiting on '{bin}' failed: {err}")),
                    ));
                }
            };

            let stderr_bytes = stderr_task.await.unwrap_or_default();
            if !status.success() {
                let err_text = ctx.scrub(&String::from_utf8_lossy(&stderr_bytes));
                return Err(DumpStreamFailure::Error(
                    ErrorCode::UnprocessableEntity,
                    format!(
                        "'{bin}' exited with code {}: {}",
                        status.code().unwrap_or(-1),
                        truncate_utf8_bytes(err_text.trim(), 512)
                    ),
                ));
            }
            Ok(())
        }
    }
}

async fn read_stderr_capped<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    cap: usize,
) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let _ = (&mut reader).take(cap as u64).read_to_end(&mut out).await;
    out
}

async fn emit_agent_err(emitter: &StreamEmitter, resp: common::AgentResponse) {
    match resp {
        common::AgentResponse::Error { code, message } => {
            emitter.finish_error(code, message).await;
        }
        _ => {
            emitter
                .finish_error(ErrorCode::InternalError, "unexpected stream db dump error")
                .await;
        }
    }
}
