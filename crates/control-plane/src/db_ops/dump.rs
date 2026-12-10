//! Privileged streaming `.gz` & S3 DB dump handler (`ACTION_DB_CONN_DUMP` + PG lease + RAII abort).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, DB_DUMP_CHUNK_BYTES, DbDumpDestination, DbDumpPrepareRequest,
    DbDumpPreparedResult, DbDumpReadChunkRequest, ErrorCode, NodeId, WorkspaceId,
};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_DB_CONN_DUMP, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::backups::net_guard::parse_strict_s3_uri;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::TunnelHub;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::actions::decrypt_connection_credentials;
use super::connections::load_db_connection_for_member;
use super::{
    DbDumpHttpRequest, DbDumpS3Response, LoadedDbConnection, db_dump_lease_key, scrub_db_text,
};

const DUMP_STREAM_CHANNEL_CAP: usize = 2;

/// RAII Drop guard releasing `db_dump_lease` and aborting any staged agent dump on disconnect/error.
struct DbDumpCleanupGuard {
    pool: PgPool,
    tunnel_hub: Arc<TunnelHub>,
    ws_id: WorkspaceId,
    node_id: NodeId,
    lease_key: String,
    lease_owner: Uuid,
    staged_dump_id: Option<Uuid>,
    abort_timeout: Duration,
    armed: bool,
}

impl DbDumpCleanupGuard {
    fn new(
        state: &AppState,
        ws_id: WorkspaceId,
        node_id: NodeId,
        lease_key: String,
        lease_owner: Uuid,
    ) -> Self {
        Self {
            pool: state.pool.clone(),
            tunnel_hub: Arc::clone(&state.tunnel_hub),
            ws_id,
            node_id,
            lease_key,
            lease_owner,
            staged_dump_id: None,
            abort_timeout: state.config.timings.db_ops_inspect_timeout,
            armed: true,
        }
    }

    async fn cleanup_now(mut self) {
        self.armed = false;
        run_dump_cleanup(DumpCleanupTask {
            pool: self.pool.clone(),
            hub: Arc::clone(&self.tunnel_hub),
            ws_id: self.ws_id,
            node_id: self.node_id,
            lease_key: self.lease_key.clone(),
            lease_owner: self.lease_owner,
            staged_dump_id: self.staged_dump_id.take(),
            abort_timeout: self.abort_timeout,
        })
        .await;
    }
}

impl Drop for DbDumpCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let task = DumpCleanupTask {
            pool: self.pool.clone(),
            hub: Arc::clone(&self.tunnel_hub),
            ws_id: self.ws_id,
            node_id: self.node_id,
            lease_key: self.lease_key.clone(),
            lease_owner: self.lease_owner,
            staged_dump_id: self.staged_dump_id.take(),
            abort_timeout: self.abort_timeout,
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(run_dump_cleanup(task));
        }
    }
}

struct DumpCleanupTask {
    pool: PgPool,
    hub: Arc<TunnelHub>,
    ws_id: WorkspaceId,
    node_id: NodeId,
    lease_key: String,
    lease_owner: Uuid,
    staged_dump_id: Option<Uuid>,
    abort_timeout: Duration,
}

async fn run_dump_cleanup(task: DumpCleanupTask) {
    if let Some(dump_id) = task.staged_dump_id
        && let Err(err) = task
            .hub
            .dispatch_rpc_in_workspace(
                task.ws_id,
                task.node_id,
                AgentCommand::DbDumpAbort { dump_id },
                task.abort_timeout,
            )
            .await
    {
        tracing::warn!(error = ?err, %dump_id, node_id = %task.node_id, "failed sending DbDumpAbort on cleanup");
    }
    if let Err(err) = release_lease_async(&task.pool, &task.lease_key, task.lease_owner).await {
        tracing::warn!(error = ?err, lease_key = %task.lease_key, lease_owner = %task.lease_owner, "failed releasing db_dump_lease");
    }
}

fn sanitize_content_disposition_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "database-dump.gz".to_owned()
    } else {
        cleaned
    }
}

async fn resolve_dump_s3_uri(
    state: &AppState,
    ws_id: WorkspaceId,
    node_id: NodeId,
    explicit: Option<&str>,
) -> Result<String, AppError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let (bucket, prefix) = parse_strict_s3_uri(raw, false)?;
        return Ok(if prefix.is_empty() {
            format!("s3://{bucket}")
        } else {
            format!("s3://{bucket}/{prefix}")
        });
    }
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let policy_uri: Option<String> = sqlx::query_scalar(
        "SELECT dest_uri FROM backup_policies \
         WHERE workspace_id = $1 AND dest_kind = 's3_worm' AND enabled = true \
         ORDER BY (node_id = $2) DESC, created_at DESC LIMIT 1",
    )
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(base_uri) = policy_uri else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "s3_uri is required for S3 dumps when no enabled workspace S3 backup policy exists",
        ));
    };
    let (bucket, prefix) = parse_strict_s3_uri(&base_uri, false)?;
    Ok(if prefix.is_empty() {
        format!("s3://{bucket}/db-dumps")
    } else {
        format!("s3://{bucket}/{prefix}/db-dumps")
    })
}

async fn send_stream_err(
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    dump_id: Uuid,
    msg: String,
) {
    if tx.send(Err(std::io::Error::other(msg))).await.is_err() {
        tracing::debug!(%dump_id, "dump stream client already disconnected before error delivery");
    }
}

struct DumpPrepareOpts<'a> {
    loaded: &'a LoadedDbConnection,
    target: common::DbTargetSpec,
    destination: DbDumpDestination,
    resolved_s3_uri: Option<String>,
    effective_timeout_secs: u32,
    peek_totp: bool,
}

async fn prepare_and_audit_dump(
    state: &AppState,
    ctx: &RequestAuditCtx,
    opts: DumpPrepareOpts<'_>,
    guard: &mut DbDumpCleanupGuard,
) -> Result<DbDumpPreparedResult, AppError> {
    let DumpPrepareOpts {
        loaded,
        target,
        destination,
        resolved_s3_uri,
        effective_timeout_secs,
        peek_totp,
    } = opts;
    let conn_id = loaded.dto.id;
    let target_binding = conn_id.to_string();
    let approval_sha = canonical_payload_sha256(&json!({
        "connection_id": conn_id,
        "destination": destination,
        "s3_uri": &resolved_s3_uri,
    }));

    let mut gov_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let approval_audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut gov_tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_DB_CONN_DUMP,
        &target_binding,
        &approval_sha,
        peek_totp,
    )
    .await?;
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        &mut gov_tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_DUMP, &target_binding)),
    )
    .await?;
    approval_audit
        .record(&mut gov_tx, state.audit_chain_key.as_bytes())
        .await?;
    gov_tx.commit().await?;

    let credentials = decrypt_connection_credentials(state, loaded).await?;
    let pw_ref = credentials.password.clone();
    let cmd = AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
        dump_id: Uuid::new_v4(),
        target,
        credentials,
        destination,
        s3_uri: resolved_s3_uri,
        timeout_secs: Some(effective_timeout_secs),
    }));
    cmd.validate()?;

    let rpc_timeout = Duration::from_secs(u64::from(effective_timeout_secs));
    let prepared = match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ctx.ws.workspace_id, loaded.dto.node_id, cmd, rpc_timeout)
        .await
    {
        Ok(AgentResponse::DbDumpPrepared(res)) => res,
        Ok(AgentResponse::Error { code, message }) => {
            return Err(AppError::new(
                code,
                scrub_db_text(&message, pw_ref.as_ref(), 2048),
            ));
        }
        Ok(other) => {
            tracing::warn!(?other, "unexpected agent response for DbDumpPrepare");
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "unexpected response payload returned by edge agent",
            ));
        }
        Err(err) => {
            return Err(AppError::new(
                err.code(),
                scrub_db_text(err.message(), pw_ref.as_ref(), 2048),
            ));
        }
    };

    if destination == DbDumpDestination::Download {
        guard.staged_dump_id = Some(prepared.dump_id);
    }

    let mut audit_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut audit_tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "db_ops.dump.executed",
            target_type: "db_connection",
            target_id: &target_binding,
            metadata: json!({
                "name": loaded.dto.name,
                "node_id": loaded.dto.node_id,
                "db_engine": loaded.dto.db_engine,
                "destination": prepared.destination,
                "dump_id": prepared.dump_id,
                "filename": &prepared.filename,
                "compressed_bytes": prepared.compressed_bytes,
                "sha256": &prepared.sha256_hex,
                "s3_uri": &prepared.s3_uri,
                "truncated": prepared.truncated,
                "duration_ms": prepared.duration_ms,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    audit_tx.commit().await?;
    Ok(prepared)
}

/// `POST /api/v1/db-ops/connections/{id}/dump` (`admin` + mandatory Step-Up + 4-Eyes `ACTION_DB_CONN_DUMP`
/// w/ Solo DevOps Admin bypass + PG dump lease + streaming `.gz` download or S3 upload).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn dump_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    raw_body: Bytes,
) -> Result<Response, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let req: DbDumpHttpRequest = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
        DbDumpHttpRequest::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid db dump JSON body: {err}"),
            )
        })?
    };

    let loaded = load_db_connection_for_member(&state, &ctx, id).await?;
    let target = loaded.to_target_spec()?;
    let resolved_s3_uri = match req.destination {
        DbDumpDestination::Download => {
            if req.s3_uri.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "download dump forbids s3_uri",
                ));
            }
            None
        }
        DbDumpDestination::S3 => Some(
            resolve_dump_s3_uri(
                &state,
                ctx.ws.workspace_id,
                loaded.dto.node_id,
                req.s3_uri.as_deref(),
            )
            .await?,
        ),
    };

    let configured_timeout = state.config.timings.db_ops_dump_timeout;
    let effective_timeout_secs: u32 = match req.timeout_secs {
        Some(t) if (15..=260).contains(&t) => {
            t.min(u32::try_from(configured_timeout.as_secs()).unwrap_or(260))
        }
        Some(_) => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "dump timeout_secs must be between 15 and 260",
            ));
        }
        None => u32::try_from(configured_timeout.as_secs().clamp(15, 260)).unwrap_or(120),
    };

    let target_binding = id.to_string();
    let peek_totp = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_DUMP, &target_binding)),
    )
    .await?
    .used_totp;

    let lease_key = db_dump_lease_key(ctx.ws.workspace_id, id);
    let lease_owner = Uuid::new_v4();
    let lease_ttl = configured_timeout.saturating_add(state.config.timings.db_ops_dump_lease_grace);
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "a database dump is already in progress for this connection",
        ));
    }
    let mut guard = DbDumpCleanupGuard::new(
        &state,
        ctx.ws.workspace_id,
        loaded.dto.node_id,
        lease_key,
        lease_owner,
    );

    let prepared = match prepare_and_audit_dump(
        &state,
        &ctx,
        DumpPrepareOpts {
            loaded: &loaded,
            target,
            destination: req.destination,
            resolved_s3_uri,
            effective_timeout_secs,
            peek_totp,
        },
        &mut guard,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            guard.cleanup_now().await;
            return Err(err);
        }
    };

    if req.destination == DbDumpDestination::S3 {
        guard.cleanup_now().await;
        let final_uri = prepared.s3_uri.clone().unwrap_or_default();
        let s3_key = parse_strict_s3_uri(&final_uri, false)
            .map(|(_, key)| key)
            .unwrap_or_else(|_| prepared.filename.clone());
        return Ok(ok_json(
            &ctx.req_id,
            DbDumpS3Response {
                dump_id: prepared.dump_id,
                engine: prepared.engine,
                filename: prepared.filename,
                s3_uri: final_uri,
                s3_key,
                sha256: prepared.sha256_hex,
                compressed_bytes: prepared.compressed_bytes,
                truncated: prepared.truncated,
                duration_ms: prepared.duration_ms,
            },
        )
        .into_response());
    }

    let safe_filename = sanitize_content_disposition_filename(&prepared.filename);
    let content_disp = HeaderValue::from_str(&format!("attachment; filename=\"{safe_filename}\""))
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "invalid Content-Disposition header",
            )
        })?;
    let sha_hdr = HeaderValue::from_str(&prepared.sha256_hex)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "invalid X-Content-Sha256 header"))?;

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(DUMP_STREAM_CHANNEL_CAP);
    let (state_bg, ws_id, node_id) = (state.clone(), ctx.ws.workspace_id, loaded.dto.node_id);
    let (chunk_timeout, dump_id) = (
        state.config.timings.db_ops_dump_chunk_timeout,
        prepared.dump_id,
    );

    tokio::spawn(async move {
        let mut cleanup = guard;
        let mut offset: u64 = 0;
        let mut completed_eof = false;
        loop {
            if tx.is_closed() {
                break;
            }
            let req_cmd = AgentCommand::DbDumpReadChunk(DbDumpReadChunkRequest {
                dump_id,
                offset,
                max_bytes: Some(DB_DUMP_CHUNK_BYTES as u32),
            });
            let rpc_fut = state_bg.tunnel_hub.dispatch_rpc_in_workspace(
                ws_id,
                node_id,
                req_cmd,
                chunk_timeout,
            );
            let rpc_res = tokio::select! {
                biased;
                () = tx.closed() => break,
                res = rpc_fut => res,
            };
            let chunk = match rpc_res {
                Ok(AgentResponse::DbDumpChunk(c)) => c,
                Ok(AgentResponse::Error { message, .. }) => {
                    send_stream_err(&tx, dump_id, scrub_db_text(&message, None, 512)).await;
                    break;
                }
                Ok(_) => {
                    send_stream_err(&tx, dump_id, "unexpected dump chunk response".to_owned())
                        .await;
                    break;
                }
                Err(err) => {
                    send_stream_err(&tx, dump_id, err.message().to_owned()).await;
                    break;
                }
            };
            let decoded = match B64.decode(&chunk.data_b64) {
                Ok(b) if b.len() == chunk.chunk_bytes as usize => b,
                _ => {
                    send_stream_err(&tx, dump_id, "corrupt base64 dump chunk".to_owned()).await;
                    break;
                }
            };
            offset = offset.saturating_add(decoded.len() as u64);
            if !decoded.is_empty() && tx.send(Ok(Bytes::from(decoded))).await.is_err() {
                break;
            }
            if chunk.eof {
                completed_eof = true;
                break;
            }
            if chunk.chunk_bytes == 0 {
                send_stream_err(&tx, dump_id, "empty non-EOF dump chunk".to_owned()).await;
                break;
            }
        }
        if completed_eof {
            cleanup.staged_dump_id = None;
        }
        cleanup.cleanup_now().await;
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/gzip")
        .header(header::CONTENT_DISPOSITION, content_disp)
        .header("x-content-sha256", sha_hdr)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("building streaming dump response failed: {err}"),
            )
        })
}
