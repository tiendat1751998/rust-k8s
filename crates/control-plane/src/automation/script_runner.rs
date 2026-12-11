//! Background bounded multi-host script fan-out executor, per-target outcome persistence,
//! aggregate run finalization, and periodic + on-read stale-run reconciliation.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    AgentCommand, ErrorCode, HostScriptOutcome, InStreamRedactor, MAX_SCRIPT_STREAM_BYTES, NodeId,
    RunHostScriptRequest, SCRIPT_KILL_GRACE_SECS, SCRIPT_STALE_GRACE_SECS, ScriptRunStatus,
    ScriptTargetStatus, StreamFd, StreamOutputChunk, UserId, WorkspaceId,
};
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use crate::AppState;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::inventory::stream_bridge::{
    JobStreamHandle, append_bounded_log, decode_and_scrub_stream_chunk, open_bridged_agent_stream,
};
use crate::inventory::{StreamChunk, StreamPoolKind};

const MAX_TARGET_ERROR_LEN: usize = 1_024;

pub(crate) struct SpawnTarget {
    pub(crate) target_row_id: Uuid,
    pub(crate) node_id: NodeId,
    pub(crate) hostname: String,
    pub(crate) stream_handle: JobStreamHandle,
}

pub(crate) struct FanoutJob {
    pub(crate) state: AppState,
    pub(crate) workspace_id: WorkspaceId,
    pub(crate) actor_user_id: UserId,
    pub(crate) request_id: Option<Uuid>,
    pub(crate) ip_addr: Option<IpAddr>,
    pub(crate) run_id: Uuid,
    pub(crate) wire_req: RunHostScriptRequest,
    pub(crate) targets: Vec<SpawnTarget>,
}

/// Computes deterministic aggregate [`ScriptRunStatus`] from per-target terminal counts.
pub(crate) fn compute_aggregate_run_status(
    current: ScriptRunStatus,
    total: i32,
    succeeded: i32,
    cancelled: i32,
    failed_other: i32,
) -> ScriptRunStatus {
    if current == ScriptRunStatus::Cancelled {
        return ScriptRunStatus::Cancelled;
    }
    if total > 0 && succeeded == total {
        ScriptRunStatus::Succeeded
    } else if succeeded > 0 {
        ScriptRunStatus::PartialFailure
    } else if cancelled > 0 && failed_other == 0 {
        ScriptRunStatus::Cancelled
    } else {
        ScriptRunStatus::Failed
    }
}

fn truncate_redacted_err(raw: &str) -> String {
    let redacted = InStreamRedactor::redact_str(raw);
    if redacted.len() <= MAX_TARGET_ERROR_LEN {
        return redacted;
    }
    let mut end = MAX_TARGET_ERROR_LEN;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

pub(crate) async fn execute_script_run_fanout(
    mut job: FanoutJob,
    _global_permit: OwnedSemaphorePermit,
) {
    let fanout_sem = Arc::new(Semaphore::new(
        job.state.config.script_runner.fanout_max_concurrency,
    ));
    let rpc_timeout = Duration::from_secs(u64::from(job.wire_req.timeout_secs))
        .saturating_add(Duration::from_secs(SCRIPT_KILL_GRACE_SECS))
        .saturating_add(job.state.config.script_runner.rpc_wire_margin);

    let targets = std::mem::take(&mut job.targets);
    let mut join_set = JoinSet::new();
    for target in targets {
        let state_t = job.state.clone();
        let sem_t = Arc::clone(&fanout_sem);
        let req_t = job.wire_req.clone();
        let ws_id = job.workspace_id;
        let run_id = job.run_id;
        join_set.spawn(async move {
            let permit = tokio::select! {
                biased;
                () = state_t.shutdown.cancelled() => return,
                res = sem_t.acquire_owned() => match res { Ok(p) => p, Err(_) => return },
            };
            let _permit = permit;
            run_single_target(&state_t, ws_id, run_id, target, req_t, rpc_timeout).await;
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Err(err) = res {
            tracing::warn!(run_id = %job.run_id, error = %err, "script target task panicked");
        }
    }
    if job.state.shutdown.is_cancelled() {
        tracing::info!(
            workspace_id = %job.workspace_id,
            run_id = %job.run_id,
            "skipping script run finalization during graceful shutdown; stale reconciler will recover remaining targets"
        );
        return;
    }
    if let Err(err) = finalize_script_run(&job).await {
        tracing::warn!(
            workspace_id = %job.workspace_id,
            run_id = %job.run_id,
            error = ?err,
            "failed finalizing multi-host script run summary"
        );
    }
}

struct TargetPersistOutcome {
    status: ScriptTargetStatus,
    exit_code: Option<i32>,
    stdout_text: String,
    stderr_text: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: Option<i64>,
    error_message: Option<String>,
}

impl TargetPersistOutcome {
    fn error_only(status: ScriptTargetStatus, raw_message: &str) -> Self {
        Self {
            status,
            exit_code: None,
            stdout_text: String::new(),
            stderr_text: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: None,
            error_message: Some(truncate_redacted_err(raw_message)),
        }
    }
}

async fn flush_script_target_output_incremental(
    state: &AppState,
    workspace_id: WorkspaceId,
    target_row_id: Uuid,
    stdout_text: &str,
    stderr_text: &str,
    stdout_truncated: bool,
    stderr_truncated: bool,
) {
    match begin_workspace_tx(&state.pool, workspace_id).await {
        Ok(mut tx) => {
            let upd = sqlx::query(
                "UPDATE script_run_targets \
                 SET stdout_text = $3, stderr_text = $4, \
                     stdout_truncated = $5, stderr_truncated = $6 \
                 WHERE id = $1 AND workspace_id = $2 AND status = 'running'",
            )
            .bind(target_row_id)
            .bind(workspace_id.as_uuid())
            .bind(stdout_text)
            .bind(stderr_text)
            .bind(stdout_truncated)
            .bind(stderr_truncated)
            .execute(&mut *tx)
            .await;
            match upd {
                Ok(_) => {
                    if let Err(err) = tx.commit().await {
                        tracing::warn!(error = ?err, %target_row_id, "incremental script output commit failed");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = ?err, %target_row_id, "incremental script output update failed");
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = ?err, %target_row_id, "incremental script output tx begin failed");
        }
    }
}

async fn run_single_target(
    state: &AppState,
    workspace_id: WorkspaceId,
    run_id: Uuid,
    target: SpawnTarget,
    wire_req: RunHostScriptRequest,
    rpc_timeout: Duration,
) {
    let claimed = match claim_pending_target_pg(state, workspace_id, target.target_row_id).await {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(
                workspace_id = %workspace_id,
                run_id = %run_id,
                node_id = %target.node_id,
                error = ?err,
                "failed claiming script target"
            );
            return;
        }
    };
    if !claimed {
        return;
    }

    let started = Instant::now();
    let cancel_tok = target.stream_handle.cancel_token();
    if cancel_tok.is_cancelled() {
        let outcome = TargetPersistOutcome::error_only(
            ScriptTargetStatus::Cancelled,
            "script execution cancelled",
        );
        if let Err(err) =
            persist_target_outcome_pg(state, workspace_id, target.target_row_id, outcome).await
        {
            tracing::warn!(error = ?err, %run_id, node_id = %target.node_id, "failed persisting cancelled script outcome");
        }
        target.stream_handle.send_chunk(StreamOutputChunk::Error {
            seq: 1,
            code: ErrorCode::Conflict,
            message: "script execution cancelled".to_owned(),
        });
        return;
    }

    let opened = open_bridged_agent_stream(
        state,
        StreamPoolKind::Mutation,
        workspace_id,
        None,
        target.node_id,
        AgentCommand::StreamScriptExecution(wire_req),
    )
    .await;

    let mut bridged = match opened {
        Ok(b) => b,
        Err(err) => {
            let st = match err.code() {
                ErrorCode::AgentUnreachable | ErrorCode::NotFound => {
                    ScriptTargetStatus::Unreachable
                }
                ErrorCode::UpstreamTimeout => ScriptTargetStatus::TimedOut,
                _ => ScriptTargetStatus::Failed,
            };
            let redacted = truncate_redacted_err(err.message());
            let outcome = TargetPersistOutcome::error_only(st, &redacted);
            if let Err(pe) =
                persist_target_outcome_pg(state, workspace_id, target.target_row_id, outcome).await
            {
                tracing::warn!(error = ?pe, %run_id, node_id = %target.node_id, "failed persisting script stream open error");
            }
            target.stream_handle.send_chunk(StreamOutputChunk::Error {
                seq: 1,
                code: err.code(),
                message: redacted,
            });
            return;
        }
    };

    let deadline = tokio::time::Instant::now() + rpc_timeout;
    let flush_bytes_threshold = state.config.stream_bridge.db_flush_bytes;
    let mut flush_tick = tokio::time::interval(state.config.stream_bridge.db_flush_interval);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_tick.tick().await;

    let mut stdout_buf = String::new();
    let mut stderr_buf = String::new();
    let mut stdout_trunc = false;
    let mut stderr_trunc = false;
    let mut pending_bytes: usize = 0;
    let mut last_seen_seq: u64 = 0;

    let (outcome, terminal_chunk) = loop {
        tokio::select! {
            biased;
            () = cancel_tok.cancelled() => {
                bridged.close().await;
                let msg = "script execution cancelled".to_owned();
                break (
                    TargetPersistOutcome {
                        status: ScriptTargetStatus::Cancelled,
                        exit_code: None,
                        stdout_text: stdout_buf,
                        stderr_text: stderr_buf,
                        stdout_truncated: stdout_trunc,
                        stderr_truncated: stderr_trunc,
                        duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                        error_message: Some(msg.clone()),
                    },
                    StreamOutputChunk::Error {
                        seq: last_seen_seq.saturating_add(1),
                        code: ErrorCode::Conflict,
                        message: msg,
                    },
                );
            }
            () = tokio::time::sleep_until(deadline) => {
                bridged.close().await;
                let msg = format!("script execution timed out after {}s", rpc_timeout.as_secs());
                break (
                    TargetPersistOutcome {
                        status: ScriptTargetStatus::TimedOut,
                        exit_code: None,
                        stdout_text: stdout_buf,
                        stderr_text: stderr_buf,
                        stdout_truncated: stdout_trunc,
                        stderr_truncated: stderr_trunc,
                        duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                        error_message: Some(msg.clone()),
                    },
                    StreamOutputChunk::Error {
                        seq: last_seen_seq.saturating_add(1),
                        code: ErrorCode::UpstreamTimeout,
                        message: msg,
                    },
                );
            }
            _ = flush_tick.tick() => {
                if pending_bytes > 0 {
                    flush_script_target_output_incremental(
                        state,
                        workspace_id,
                        target.target_row_id,
                        &stdout_buf,
                        &stderr_buf,
                        stdout_trunc,
                        stderr_trunc,
                    )
                    .await;
                    target.stream_handle.mark_flushed_seq(last_seen_seq);
                    pending_bytes = 0;
                }
            }
            frame = bridged.recv() => {
                match frame {
                    Some(StreamChunk::Data(raw)) => {
                        let chunk = match decode_and_scrub_stream_chunk(&raw, &[]) {
                            Ok(c) => c,
                            Err(err) => {
                                bridged.close().await;
                                let msg = truncate_redacted_err(err.message());
                                break (
                                    TargetPersistOutcome {
                                        status: ScriptTargetStatus::Failed,
                                        exit_code: None,
                                        stdout_text: stdout_buf,
                                        stderr_text: stderr_buf,
                                        stdout_truncated: stdout_trunc,
                                        stderr_truncated: stderr_trunc,
                                        duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                                        error_message: Some(msg.clone()),
                                    },
                                    StreamOutputChunk::Error {
                                        seq: last_seen_seq.saturating_add(1),
                                        code: ErrorCode::InvalidInput,
                                        message: msg,
                                    },
                                );
                            }
                        };
                        last_seen_seq = last_seen_seq.max(chunk.seq());
                        match chunk {
                            StreamOutputChunk::Log { seq, fd, data } => {
                                match fd {
                                    StreamFd::Stderr => {
                                        if append_bounded_log(
                                            &mut stderr_buf,
                                            &data,
                                            MAX_SCRIPT_STREAM_BYTES,
                                        ) {
                                            stderr_trunc = true;
                                        }
                                    }
                                    StreamFd::Stdout | StreamFd::System => {
                                        if append_bounded_log(
                                            &mut stdout_buf,
                                            &data,
                                            MAX_SCRIPT_STREAM_BYTES,
                                        ) {
                                            stdout_trunc = true;
                                        }
                                    }
                                }
                                pending_bytes = pending_bytes.saturating_add(data.len());
                                target.stream_handle.send_chunk(StreamOutputChunk::Log { seq, fd, data });
                                if pending_bytes >= flush_bytes_threshold {
                                    flush_script_target_output_incremental(
                                        state,
                                        workspace_id,
                                        target.target_row_id,
                                        &stdout_buf,
                                        &stderr_buf,
                                        stdout_trunc,
                                        stderr_trunc,
                                    )
                                    .await;
                                    target.stream_handle.mark_flushed_seq(last_seen_seq);
                                    pending_bytes = 0;
                                }
                            }
                            StreamOutputChunk::Phase { .. }
                            | StreamOutputChunk::Progress { .. }
                            | StreamOutputChunk::Binary { .. } => {
                                target.stream_handle.send_chunk(chunk);
                            }
                            StreamOutputChunk::Done { seq, exit_code, summary_json } => {
                                bridged.close().await;
                                let parsed = summary_json
                                    .clone()
                                    .and_then(|v| serde_json::from_value::<HostScriptOutcome>(v).ok());
                                let done_chunk = StreamOutputChunk::Done {
                                    seq,
                                    exit_code,
                                    summary_json,
                                };
                                match parsed {
                                    Some(mut res) => {
                                        res.redact_in_place();
                                        let use_stream_bufs = !stdout_buf.is_empty() || !stderr_buf.is_empty();
                                        let (final_stdout, final_stdout_trunc) = if use_stream_bufs {
                                            (stdout_buf, stdout_trunc || res.stdout_truncated)
                                        } else {
                                            (res.stdout, res.stdout_truncated)
                                        };
                                        let (final_stderr, final_stderr_trunc) = if use_stream_bufs {
                                            (stderr_buf, stderr_trunc || res.stderr_truncated)
                                        } else {
                                            (res.stderr, res.stderr_truncated)
                                        };
                                        break (
                                            TargetPersistOutcome {
                                                status: res.status,
                                                exit_code: res.exit_code.or(Some(exit_code)),
                                                stdout_text: final_stdout,
                                                stderr_text: final_stderr,
                                                stdout_truncated: final_stdout_trunc,
                                                stderr_truncated: final_stderr_trunc,
                                                duration_ms: i64::try_from(res.duration_ms)
                                                    .ok()
                                                    .or_else(|| i64::try_from(started.elapsed().as_millis()).ok()),
                                                error_message: None,
                                            },
                                            done_chunk,
                                        );
                                    }
                                    None => {
                                        let st = if exit_code == 0 {
                                            ScriptTargetStatus::Succeeded
                                        } else {
                                            ScriptTargetStatus::Failed
                                        };
                                        break (
                                            TargetPersistOutcome {
                                                status: st,
                                                exit_code: Some(exit_code),
                                                stdout_text: stdout_buf,
                                                stderr_text: stderr_buf,
                                                stdout_truncated: stdout_trunc,
                                                stderr_truncated: stderr_trunc,
                                                duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                                                error_message: None,
                                            },
                                            done_chunk,
                                        );
                                    }
                                }
                            }
                            StreamOutputChunk::Error { seq, code, message } => {
                                bridged.close().await;
                                let msg = truncate_redacted_err(&message);
                                let st = match code {
                                    ErrorCode::UpstreamTimeout => ScriptTargetStatus::TimedOut,
                                    ErrorCode::AgentUnreachable => ScriptTargetStatus::Unreachable,
                                    ErrorCode::Conflict => ScriptTargetStatus::Cancelled,
                                    _ => ScriptTargetStatus::Failed,
                                };
                                break (
                                    TargetPersistOutcome {
                                        status: st,
                                        exit_code: None,
                                        stdout_text: stdout_buf,
                                        stderr_text: stderr_buf,
                                        stdout_truncated: stdout_trunc,
                                        stderr_truncated: stderr_trunc,
                                        duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                                        error_message: Some(msg.clone()),
                                    },
                                    StreamOutputChunk::Error {
                                        seq,
                                        code,
                                        message: msg,
                                    },
                                );
                            }
                        }
                    }
                    Some(StreamChunk::Closed) | None => {
                        if cancel_tok.is_cancelled() {
                            let msg = "script execution cancelled".to_owned();
                            break (
                                TargetPersistOutcome {
                                    status: ScriptTargetStatus::Cancelled,
                                    exit_code: None,
                                    stdout_text: stdout_buf,
                                    stderr_text: stderr_buf,
                                    stdout_truncated: stdout_trunc,
                                    stderr_truncated: stderr_trunc,
                                    duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                                    error_message: Some(msg.clone()),
                                },
                                StreamOutputChunk::Error {
                                    seq: last_seen_seq.saturating_add(1),
                                    code: ErrorCode::Conflict,
                                    message: msg,
                                },
                            );
                        }
                        let msg = "agent script stream closed unexpectedly".to_owned();
                        break (
                            TargetPersistOutcome {
                                status: ScriptTargetStatus::Unreachable,
                                exit_code: None,
                                stdout_text: stdout_buf,
                                stderr_text: stderr_buf,
                                stdout_truncated: stdout_trunc,
                                stderr_truncated: stderr_trunc,
                                duration_ms: i64::try_from(started.elapsed().as_millis()).ok(),
                                error_message: Some(msg.clone()),
                            },
                            StreamOutputChunk::Error {
                                seq: last_seen_seq.saturating_add(1),
                                code: ErrorCode::AgentUnreachable,
                                message: msg,
                            },
                        );
                    }
                }
            }
        }
    };

    // Commit final outcome & buffered logs to PG16 STRICTLY BEFORE broadcasting SSE Done/Error.
    let persisted =
        persist_target_outcome_pg(state, workspace_id, target.target_row_id, outcome).await;
    let effective_chunk = match persisted {
        Ok(Some(ScriptTargetStatus::Cancelled)) => StreamOutputChunk::Error {
            seq: terminal_chunk.seq(),
            code: ErrorCode::Conflict,
            message: "script execution cancelled".to_owned(),
        },
        Ok(_) => terminal_chunk,
        Err(err) => {
            tracing::warn!(
                workspace_id = %workspace_id,
                run_id = %run_id,
                node_id = %target.node_id,
                hostname = %target.hostname,
                error = ?err,
                "failed persisting script target outcome"
            );
            terminal_chunk
        }
    };
    target.stream_handle.send_chunk(effective_chunk);
}

async fn claim_pending_target_pg(
    state: &AppState,
    workspace_id: WorkspaceId,
    target_row_id: Uuid,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let claimed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE script_run_targets t SET status = 'running', started_at = now() \
         FROM script_runs r \
         WHERE t.id = $1 AND t.workspace_id = $2 AND t.status = 'pending' \
           AND r.id = t.run_id AND r.workspace_id = $2 AND r.status = 'running' \
         RETURNING t.id",
    )
    .bind(target_row_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(claimed.is_some())
}

async fn persist_target_outcome_pg(
    state: &AppState,
    workspace_id: WorkspaceId,
    target_row_id: Uuid,
    outcome: TargetPersistOutcome,
) -> Result<Option<ScriptTargetStatus>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let persisted_raw: Option<String> = sqlx::query_scalar(
        "UPDATE script_run_targets \
         SET status = CASE WHEN status = 'cancelled' THEN 'cancelled' ELSE $3 END, \
             exit_code = CASE WHEN status = 'cancelled' THEN exit_code ELSE $4 END, \
             stdout_text = CASE WHEN octet_length($5) >= octet_length(stdout_text) THEN $5 ELSE stdout_text END, \
             stderr_text = CASE WHEN octet_length($6) >= octet_length(stderr_text) THEN $6 ELSE stderr_text END, \
             stdout_truncated = stdout_truncated OR $7, \
             stderr_truncated = stderr_truncated OR $8, \
             duration_ms = COALESCE($9, duration_ms), \
             error_message = CASE WHEN status = 'cancelled' THEN COALESCE(error_message, $10) ELSE $10 END, \
             finished_at = COALESCE(finished_at, now()) \
         WHERE id = $1 AND workspace_id = $2 AND status IN ('pending', 'running', 'cancelled') \
         RETURNING status",
    )
    .bind(target_row_id)
    .bind(workspace_id.as_uuid())
    .bind(outcome.status.as_str())
    .bind(outcome.exit_code)
    .bind(&outcome.stdout_text)
    .bind(&outcome.stderr_text)
    .bind(outcome.stdout_truncated)
    .bind(outcome.stderr_truncated)
    .bind(outcome.duration_ms)
    .bind(&outcome.error_message)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    persisted_raw
        .map(|s| s.parse::<ScriptTargetStatus>().map_err(AppError::from))
        .transpose()
}

pub(crate) async fn recompute_run_summary_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    run_id: Uuid,
) -> Result<Option<(ScriptRunStatus, i32, i32)>, AppError> {
    let current_raw: Option<String> = sqlx::query_scalar(
        "SELECT status FROM script_runs WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(current_raw) = current_raw else {
        return Ok(None);
    };
    let current: ScriptRunStatus = current_raw.parse()?;
    let counts = sqlx::query(
        "SELECT COUNT(*)::int AS total, \
           COUNT(*) FILTER (WHERE status = 'succeeded')::int AS succeeded, \
           COUNT(*) FILTER (WHERE status = 'cancelled')::int AS cancelled, \
           COUNT(*) FILTER (WHERE status IN ('failed', 'timed_out', 'unreachable'))::int AS failed_other \
         FROM script_run_targets WHERE run_id = $1 AND workspace_id = $2",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .fetch_one(&mut **tx)
    .await?;
    let total: i32 = counts.try_get("total")?;
    let succeeded: i32 = counts.try_get("succeeded")?;
    let cancelled: i32 = counts.try_get("cancelled")?;
    let failed_other: i32 = counts.try_get("failed_other")?;
    let failed_total = failed_other.saturating_add(cancelled);
    let final_status =
        compute_aggregate_run_status(current, total, succeeded, cancelled, failed_other);

    sqlx::query(
        "UPDATE script_runs SET status = $3, succeeded_count = $4, failed_count = $5, \
         finished_at = COALESCE(finished_at, now()) WHERE id = $1 AND workspace_id = $2",
    )
    .bind(run_id)
    .bind(workspace_id.as_uuid())
    .bind(final_status.as_str())
    .bind(succeeded)
    .bind(failed_total)
    .execute(&mut **tx)
    .await?;
    Ok(Some((final_status, succeeded, failed_total)))
}

async fn finalize_script_run(job: &FanoutJob) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&job.state.pool, job.workspace_id).await?;
    let Some((final_status, succeeded, failed)) =
        recompute_run_summary_in_tx(&mut tx, job.workspace_id, job.run_id).await?
    else {
        tx.commit().await?;
        return Ok(());
    };
    record_audit_event(
        &mut tx,
        job.state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: job.workspace_id,
            actor_user_id: Some(job.actor_user_id),
            request_id: job.request_id,
            step_up: false,
            action: "script.run.completed",
            target_type: "script_run",
            target_id: &job.run_id.to_string(),
            metadata: json!({
                "status": final_status.as_str(),
                "succeeded_count": succeeded,
                "failed_count": failed,
            }),
            ip_addr: job.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Reconciles `'running'` runs and `'cancelled'` runs with orphaned `'pending'`/`'running'` targets
/// whose progress watermark (`GREATEST(run.started_at, MAX(target.{started_at,finished_at}))`) has
/// exceeded `timeout_secs + SCRIPT_STALE_GRACE_SECS` (capped to 100 runs per sweep).
pub async fn reconcile_stale_runs_in_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<usize, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let stale_rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT r.id, r.status FROM script_runs r \
         WHERE r.workspace_id = $1 \
           AND ( \
             r.status = 'running' \
             OR ( \
               r.status = 'cancelled' \
               AND EXISTS ( \
                 SELECT 1 FROM script_run_targets t_act \
                 WHERE t_act.run_id = r.id AND t_act.workspace_id = $1 \
                   AND t_act.status IN ('pending', 'running') \
               ) \
             ) \
           ) \
           AND now() > GREATEST( \
             r.started_at, \
             COALESCE( \
               ( \
                 SELECT MAX(GREATEST( \
                   COALESCE(t.started_at, r.started_at), \
                   COALESCE(t.finished_at, r.started_at) \
                 )) \
                 FROM script_run_targets t \
                 WHERE t.run_id = r.id AND t.workspace_id = $1 \
               ), \
               r.started_at \
             ) \
           ) + ((r.timeout_secs::bigint + $2) * interval '1 second') \
         ORDER BY r.started_at ASC \
         LIMIT 100 \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(workspace_id.as_uuid())
    .bind(SCRIPT_STALE_GRACE_SECS as i64)
    .fetch_all(&mut *tx)
    .await?;

    let mut reconciled = 0_usize;
    for (run_id, raw_status) in stale_rows {
        let run_status: ScriptRunStatus = raw_status.parse()?;
        let (target_status, stale_msg) = match run_status {
            ScriptRunStatus::Cancelled => (
                ScriptTargetStatus::Cancelled,
                "script run cancelled; target reconciled after stale grace deadline",
            ),
            _ => (
                ScriptTargetStatus::TimedOut,
                "script run exceeded stale grace deadline",
            ),
        };
        sqlx::query(
            "UPDATE script_run_targets \
             SET status = $3, \
                 error_message = COALESCE(error_message, $4), \
                 finished_at = now() \
             WHERE run_id = $1 AND workspace_id = $2 AND status IN ('pending', 'running')",
        )
        .bind(run_id)
        .bind(workspace_id.as_uuid())
        .bind(target_status.as_str())
        .bind(stale_msg)
        .execute(&mut *tx)
        .await?;
        recompute_run_summary_in_tx(&mut tx, workspace_id, run_id).await?;
        reconciled += 1;
    }
    tx.commit().await?;
    Ok(reconciled)
}

/// Spawns periodic stale-run reconciler bound to `state.shutdown`.
pub fn spawn_stale_run_reconciler(state: &AppState) -> JoinHandle<()> {
    let state = state.clone();
    let interval = state.config.script_runner.stale_reconcile_interval;
    let shutdown = state.shutdown.child_token();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("script stale-run reconciler shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    match sqlx::query_scalar::<_, Uuid>("SELECT id FROM workspaces ORDER BY id")
                        .fetch_all(&state.pool)
                        .await
                    {
                        Ok(ws_ids) => {
                            for raw_ws in ws_ids {
                                let ws_id = WorkspaceId::from(raw_ws);
                                if let Err(err) = reconcile_stale_runs_in_workspace(&state, ws_id).await {
                                    tracing::warn!(workspace_id = %ws_id, error = ?err, "script stale-run reconcile failed");
                                }
                            }
                        }
                        Err(err) => tracing::warn!(error = ?err, "script stale-run reconciler failed listing workspaces"),
                    }
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn compute_aggregate_run_status_covers_all_terminal_outcomes() {
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 3, 3, 0, 0),
            ScriptRunStatus::Succeeded
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 3, 2, 0, 1),
            ScriptRunStatus::PartialFailure
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 2, 0, 0, 2),
            ScriptRunStatus::Failed
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Running, 2, 0, 2, 0),
            ScriptRunStatus::Cancelled
        );
        assert_eq!(
            compute_aggregate_run_status(ScriptRunStatus::Cancelled, 2, 1, 1, 0),
            ScriptRunStatus::Cancelled
        );
    }
}
