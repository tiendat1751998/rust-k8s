//! Streaming O(1)-RAM PostgreSQL `.sql.gz` dump endpoint (`POST /api/v1/hosts/{id}/db/dump/stream`, timeout-exempt `stream_router`).
//!
//! Decodes `StreamDbDump` `StreamOutputChunk::Binary` frames directly into raw gzip bytes in the
//! HTTP response body (`Content-Type: application/gzip`) while holding a `StreamPoolKind::Mutation`
//! quota permit and `bind_sse_revocation` cancellation guard.

#![forbid(unsafe_code)]

use core::fmt;
use std::io;
use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, Capability, DbConnectionCredentials, DbDumpDestination, DbDumpPrepareRequest,
    DbEngine, DbTargetSpec, ErrorCode, MAX_STREAM_DB_DUMP_BYTES, NodeId, StreamOutputChunk,
};
use futures_util::stream;
use serde::Deserialize;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DB_CONN_DUMP, canonical_payload_sha256};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::db_ops::pg_inspector::{DbConnWritePolicy, resolve_host_db_target_and_creds};
use crate::db_ops::{consume_db_mandatory_gov_in_tx, db_dump_lease_key};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::inventory::stream_bridge::{
    BridgedAgentStream, bind_sse_revocation, open_bridged_agent_stream_with_permit,
};
use crate::inventory::{StreamChunk, StreamPoolKind};
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::ws_registry::ActiveWsGuard;
use sqlx::PgPool;

const MAX_DUMP_FILENAME_BASE_BYTES: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbStreamDumpRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    #[serde(default)]
    pub dump_id: Option<Uuid>,
    #[serde(default)]
    pub timeout_secs: Option<u32>,
}

impl fmt::Debug for HostDbStreamDumpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbStreamDumpRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("dump_id", &self.dump_id)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Sanitizes a database name into a safe RFC 6266 `.sql.gz` attachment filename.
pub(crate) fn sanitize_db_dump_filename(db_name: Option<&str>) -> String {
    let cleaned: String = db_name
        .unwrap_or("database")
        .chars()
        .take(MAX_DUMP_FILENAME_BASE_BYTES)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "database.sql.gz".to_owned()
    } else {
        format!("{trimmed}.sql.gz")
    }
}

/// RAII guard releasing the PostgreSQL `db_dump_lease` on error, completion, or client disconnect.
struct StreamDumpLeaseGuard {
    pool: PgPool,
    lease_key: String,
    lease_owner: Uuid,
    armed: bool,
}

impl StreamDumpLeaseGuard {
    fn new(pool: PgPool, lease_key: String, lease_owner: Uuid) -> Self {
        Self {
            pool,
            lease_key,
            lease_owner,
            armed: true,
        }
    }

    async fn release_now(mut self) {
        self.armed = false;
        if let Err(err) = release_lease_async(&self.pool, &self.lease_key, self.lease_owner).await {
            tracing::warn!(error = ?err, lease_key = %self.lease_key, "failed releasing streaming db dump lease");
        }
    }
}

impl Drop for StreamDumpLeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let pool = self.pool.clone();
        let key = self.lease_key.clone();
        let owner = self.lease_owner;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = release_lease_async(&pool, &key, owner).await {
                    tracing::warn!(error = ?err, lease_key = %key, "failed releasing streaming db dump lease on drop");
                }
            });
        }
    }
}

struct DumpBinaryStreamState {
    stream: BridgedAgentStream,
    cancel: CancellationToken,
    _ws_guard: ActiveWsGuard,
    _lease_guard: StreamDumpLeaseGuard,
    idle_timeout: Duration,
    hard_deadline: tokio::time::Instant,
    bytes_emitted: u64,
}

/// `POST /api/v1/hosts/{id}/db/dump/stream` (`admin` + mandatory Step-Up + 4-Eyes + PG dump lease, `stream_router`, O(1) RAM raw gzip stream).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn stream_pg_dump(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbStreamDumpRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresWrite,
        WorkspaceRole::Admin,
        DbConnWritePolicy::ReadOnlyAllowed,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let dump_id = req.dump_id.unwrap_or_else(Uuid::new_v4);
    let db_name = target.database.clone();
    let access_mode = target.access_mode;
    let access_mode_str = crate::db_ops::db_access_mode_as_str(access_mode);
    let target_sha256 = crate::db_ops::compute_db_target_sha256(node_id, &target);
    let wire = DbDumpPrepareRequest {
        dump_id,
        target,
        credentials,
        destination: DbDumpDestination::Download,
        s3_uri: None,
        timeout_secs: req.timeout_secs,
    };
    wire.validate()?;

    // Acquire isolated Mutation quota permit BEFORE consuming single-use Step-Up / 4-Eyes proofs.
    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::Mutation,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;
    let target_binding = req
        .connection_id
        .map(|c| c.to_string())
        .unwrap_or_else(|| node_id.to_string());
    let approval_sha = canonical_payload_sha256(&json!({
        "node_id": node_id,
        "connection_id": req.connection_id,
        "database": &db_name,
        "access_mode": access_mode_str,
        "target_sha256": &target_sha256,
    }));

    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_DUMP, &target_binding)),
    )
    .await?;

    let lease_entity_id = req.connection_id.unwrap_or_else(|| node_id.as_uuid());
    let lease_key = db_dump_lease_key(ctx.ws.workspace_id, lease_entity_id);
    let lease_owner = Uuid::new_v4();
    let lease_ttl = state
        .config
        .timings
        .db_ops_dump_timeout
        .saturating_add(state.config.timings.db_ops_dump_lease_grace);
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "a database dump is already in progress for this target",
        ));
    }
    let lease_guard = StreamDumpLeaseGuard::new(state.pool.clone(), lease_key, lease_owner);

    let gov_res: Result<(bool, String), AppError> = async {
        let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let (used_totp, approval_audit) = match consume_db_mandatory_gov_in_tx(
            &mut tx1,
            &state,
            &ctx,
            ACTION_DB_CONN_DUMP,
            &target_binding,
            &approval_sha,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                tx1.rollback().await?;
                return Err(err);
            }
        };
        let gov_mode = approval_audit.governance_mode().as_str().to_owned();
        approval_audit
            .record(&mut tx1, state.audit_chain_key.as_bytes())
            .await?;
        tx1.commit().await?;
        Ok((used_totp, gov_mode))
    }
    .await;
    let (used_totp, gov_mode) = match gov_res {
        Ok(v) => v,
        Err(err) => {
            lease_guard.release_now().await;
            return Err(err);
        }
    };

    let bridged = match open_bridged_agent_stream_with_permit(
        &state,
        ctx.ws.workspace_id,
        node_id,
        AgentCommand::StreamDbDump(Box::new(wire)),
        quota_permit,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            lease_guard.release_now().await;
            return Err(err);
        }
    };

    let audit_res: Result<(), AppError> = async {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ctx.ws.workspace_id,
                actor_user_id: Some(ctx.auth.user_id),
                request_id: ctx.req_id.as_uuid(),
                step_up: used_totp,
                action: "db.dump.streamed",
                target_type: "host_db",
                target_id: &target_binding,
                metadata: json!({
                    "node_id": node_id,
                    "connection_id": req.connection_id,
                    "dump_id": dump_id,
                    "database": db_name,
                    "access_mode": access_mode_str,
                    "governance_mode": gov_mode,
                }),
                ip_addr: ctx.ip_addr,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(err) = audit_res {
        lease_guard.release_now().await;
        return Err(err);
    }

    let filename = sanitize_db_dump_filename(db_name.as_deref());
    let (cancel, ws_guard) = bind_sse_revocation(&state, ctx.ws.workspace_id, &ctx.auth);
    let init = DumpBinaryStreamState {
        stream: bridged,
        cancel,
        _ws_guard: ws_guard,
        _lease_guard: lease_guard,
        idle_timeout: state.config.stream_bridge.idle_timeout,
        hard_deadline: tokio::time::Instant::now()
            + state.config.stream_bridge.max_mutation_duration,
        bytes_emitted: 0,
    };

    let body_stream = stream::try_unfold(init, |mut st| async move {
        loop {
            if st.cancel.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "database dump stream cancelled",
                ));
            }
            let next_chunk = tokio::select! {
                biased;
                () = st.cancel.cancelled() => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "database dump stream cancelled",
                    ));
                }
                () = tokio::time::sleep_until(st.hard_deadline) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "database dump stream exceeded maximum duration"));
                }
                () = tokio::time::sleep(st.idle_timeout) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "database dump stream idle timeout"));
                }
                item = st.stream.recv() => item,
            };
            match next_chunk {
                Some(StreamChunk::Data(raw)) => {
                    let parsed: StreamOutputChunk = serde_json::from_slice(&raw)
                        .map_err(|_| io::Error::other("malformed dump stream frame"))?;
                    parsed
                        .validate()
                        .map_err(|err| io::Error::other(format!("invalid dump chunk: {err}")))?;
                    match parsed {
                        StreamOutputChunk::Binary { data_b64, .. } => {
                            let decoded = B64
                                .decode(&data_b64)
                                .map_err(|_| io::Error::other("malformed base64 dump payload"))?;
                            let next_total = st.bytes_emitted.saturating_add(decoded.len() as u64);
                            if next_total > MAX_STREAM_DB_DUMP_BYTES {
                                return Err(io::Error::other(
                                    "database dump stream exceeded maximum compressed size cap",
                                ));
                            }
                            st.bytes_emitted = next_total;
                            if !decoded.is_empty() {
                                return Ok(Some((Bytes::from(decoded), st)));
                            }
                        }
                        StreamOutputChunk::Done { exit_code, .. } => {
                            if exit_code != 0 {
                                return Err(io::Error::other(format!(
                                    "database dump exited with non-zero status {exit_code}"
                                )));
                            }
                            return Ok(None);
                        }
                        StreamOutputChunk::Error { message, .. } => {
                            return Err(io::Error::other(common::InStreamRedactor::redact_str(
                                &message,
                            )));
                        }
                        StreamOutputChunk::Phase { .. }
                        | StreamOutputChunk::Progress { .. }
                        | StreamOutputChunk::Log { .. } => continue,
                    }
                }
                Some(StreamChunk::Closed) | None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "database dump stream closed prematurely before completion",
                    ));
                }
            }
        }
    });

    let disposition = format!("attachment; filename=\"{filename}\"");
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/gzip"),
        )
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, private"),
        )
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        builder = builder.header(header::CONTENT_DISPOSITION, val);
    }
    builder.body(Body::from_stream(body_stream)).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed building dump stream response: {err}"),
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_db_dump_filename_neutralizes_path_and_header_chars() {
        assert_eq!(
            sanitize_db_dump_filename(Some("prod_app")),
            "prod_app.sql.gz"
        );
        assert_eq!(
            sanitize_db_dump_filename(Some("../../etc/passwd\r\n")),
            "etc_passwd.sql.gz"
        );
        assert_eq!(sanitize_db_dump_filename(None), "database.sql.gz");
        assert_eq!(sanitize_db_dump_filename(Some("...")), "database.sql.gz");
    }
}
