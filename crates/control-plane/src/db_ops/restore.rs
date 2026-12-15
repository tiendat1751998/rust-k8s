//! Chunked PostgreSQL 16 Restore REST handlers (`/api/v1/hosts/{id}/db/restore/{begin,chunk,commit,abort}`).
//!
//! RBAC & Governance Matrix:
//! - `POST .../restore/begin`:  Admin + Step-Up
//! - `POST .../restore/chunk`:  Admin (route-scoped `1 MiB` `DefaultBodyLimit`)
//! - `POST .../restore/commit`: Admin + Step-Up + 4-Eyes (`long_ops_router`) + audit
//! - `POST .../restore/abort`:  Admin

#![forbid(unsafe_code)]

use core::fmt;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, Capability, DbConnectionCredentials, DbEngine,
    DbRestoreAbortRequest, DbRestoreBeginRequest, DbRestoreChunkRequest, DbRestoreCommitRequest,
    DbTargetSpec, ErrorCode, NodeId, WorkspaceId,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DB_RESTORE_COMMIT, canonical_payload_sha256};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::config::{
    DEFAULT_DB_RESTORE_BINDING_TTL, MAX_DB_RESTORE_BINDING_TTL, MIN_DB_RESTORE_BINDING_TTL,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::db_ops::consume_db_mandatory_gov_in_tx;
use crate::db_ops::pg_inspector::{
    DbConnWritePolicy, ensure_host_node_exists_and_cluster, map_host_db_agent_err,
    resolve_host_db_target_and_creds,
};
use crate::ephemeral::{EphemeralTokenKind, EphemeralTokenPayload};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

fn restore_binding_token_key(ws: WorkspaceId, node_id: NodeId, restore_id: Uuid) -> String {
    format!("db_restore:{ws}:{node_id}:{restore_id}")
}

/// Computes deterministic lowercase hex SHA-256 binding a staged restore to its exact database target.
pub(crate) fn compute_restore_target_sha256(node_id: NodeId, target: &DbTargetSpec) -> String {
    let digest = canonical_payload_sha256(&json!({
        "node_id": node_id,
        "connection_kind": crate::db_ops::db_access_mode_as_str(target.access_mode),
        "host": target.host.as_deref().map(str::trim),
        "port": target.port,
        "database": target.database.as_deref().map(str::trim),
        "container_name": target.container_name.as_deref().map(str::trim),
    }));
    hex::encode(digest)
}

fn require_normalized_expected_sha256(raw: Option<String>) -> Result<String, AppError> {
    let s = raw
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "expected_sha256 is required for database restore",
            )
        })?;
    let lower = s.to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_sha256 must be a 64-character lowercase hex SHA-256 digest",
        ));
    }
    Ok(lower)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbRestoreBeginRequest {
    #[serde(default)]
    pub restore_id: Option<Uuid>,
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    pub total_compressed_bytes: u64,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

impl fmt::Debug for HostDbRestoreBeginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbRestoreBeginRequest")
            .field("restore_id", &self.restore_id)
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("total_compressed_bytes", &self.total_compressed_bytes)
            .field("expected_sha256", &self.expected_sha256)
            .finish()
    }
}

/// `POST /api/v1/hosts/{id}/db/restore/begin` (`admin + Step-Up`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn begin_pg_restore(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbRestoreBeginRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    if req.restore_id.is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "restore_id is server-generated and must not be provided by client",
        ));
    }
    let expected_sha256 = require_normalized_expected_sha256(req.expected_sha256)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresWrite,
        WorkspaceRole::Admin,
        DbConnWritePolicy::RequireReadWrite,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let restore_id = Uuid::new_v4();
    let target_sha256 = compute_restore_target_sha256(node_id, &target);
    let wire = DbRestoreBeginRequest {
        restore_id,
        target,
        credentials: credentials.clone(),
        total_compressed_bytes: req.total_compressed_bytes,
        expected_sha256: Some(expected_sha256.clone()),
    };
    wire.validate()?;

    let target_binding = node_id.to_string();
    let _step_up = StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_RESTORE_COMMIT, &target_binding)),
    )
    .await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbRestoreBegin(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbRestoreStaged(res) => {
            let ttl = (res.expires_at - Utc::now())
                .to_std()
                .map(|d| d.clamp(MIN_DB_RESTORE_BINDING_TTL, MAX_DB_RESTORE_BINDING_TTL))
                .unwrap_or(DEFAULT_DB_RESTORE_BINDING_TTL);
            let binding_key = restore_binding_token_key(ctx.ws.workspace_id, node_id, restore_id);
            state
                .ephemeral_tokens
                .insert_async(
                    &binding_key,
                    EphemeralTokenPayload {
                        kind: EphemeralTokenKind::DbRestoreBinding,
                        user_id: ctx.auth.user_id,
                        workspace_id: ctx.ws.workspace_id,
                        session_id: ctx.auth.session_id.unwrap_or_else(Uuid::nil),
                        metadata: json!({
                            "node_id": node_id,
                            "restore_id": restore_id,
                            "connection_id": req.connection_id,
                            "target_sha256": &target_sha256,
                            "expected_sha256": &expected_sha256,
                        }),
                    },
                    ttl,
                )
                .await
                .map_err(|err| {
                    AppError::new(
                        ErrorCode::InternalError,
                        format!("failed storing restore binding: {err}"),
                    )
                })?;
            Ok(ok_json(
                &ctx.req_id,
                json!({
                    "restore_id": res.restore_id,
                    "bytes_received": res.bytes_received,
                    "total_expected_bytes": res.total_expected_bytes,
                    "expires_at": res.expires_at,
                    "target_sha256": target_sha256,
                }),
            ))
        }
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/restore/chunk` (`admin`, route-scoped `1 MiB` `DefaultBodyLimit`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn append_pg_restore_chunk(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<DbRestoreChunkRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    let cluster_id =
        ensure_host_node_exists_and_cluster(&state, ctx.ws.workspace_id, node_id).await?;

    let binding_key = restore_binding_token_key(ctx.ws.workspace_id, node_id, req.restore_id);
    let binding = state
        .ephemeral_tokens
        .peek_async(&binding_key, EphemeralTokenKind::DbRestoreBinding)
        .await
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "staged database restore session not found or expired",
            )
        })?;
    if binding.workspace_id != ctx.ws.workspace_id || binding.user_id != ctx.auth.user_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "staged database restore session belongs to another actor",
        ));
    }
    enforce_restore_binding_policy(&ctx, &binding.metadata, node_id, cluster_id)?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbRestoreChunk(req),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbRestoreStaged(res) => Ok(ok_json(&ctx.req_id, res)),
        AgentResponse::Error { code, message } => Err(map_host_db_agent_err(code, &message, None)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/restore/commit` (`admin` + Step-Up + 4-Eyes, `long_ops_router`) + audit.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn commit_pg_restore(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<DbRestoreCommitRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let mut req = map_json_rejection(payload)?;
    let expected_sha256 = require_normalized_expected_sha256(req.expected_sha256.take())?;
    req.expected_sha256 = Some(expected_sha256.clone());
    req.validate()?;
    let cluster_id =
        ensure_host_node_exists_and_cluster(&state, ctx.ws.workspace_id, node_id).await?;

    let binding_key = restore_binding_token_key(ctx.ws.workspace_id, node_id, req.restore_id);
    let peeked_binding = state
        .ephemeral_tokens
        .peek_async(&binding_key, EphemeralTokenKind::DbRestoreBinding)
        .await
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "staged database restore session not found or expired",
            )
        })?;
    if peeked_binding.workspace_id != ctx.ws.workspace_id
        || peeked_binding.user_id != ctx.auth.user_id
    {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "staged database restore session belongs to another actor",
        ));
    }
    enforce_restore_binding_policy(&ctx, &peeked_binding.metadata, node_id, cluster_id)?;
    let stored_expected_sha = peeked_binding
        .metadata
        .get("expected_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if stored_expected_sha != expected_sha256 {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "commit expected_sha256 does not match staged restore binding",
        ));
    }
    let target_sha256 = peeked_binding
        .metadata
        .get("target_sha256")
        .and_then(|v| v.as_str())
        .filter(|s| s.len() == 64)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InternalError,
                "corrupted staged database restore binding",
            )
        })?
        .to_owned();

    let restore_id = req.restore_id;
    let target_binding = format!("{node_id}:{restore_id}");
    let payload_sha = canonical_payload_sha256(&json!({
        "node_id": node_id,
        "restore_id": restore_id,
        "target_sha256": &target_sha256,
        "expected_sha256": &expected_sha256,
        "timeout_secs": req.timeout_secs,
    }));
    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (step_up_used, approval_audit) = match consume_db_mandatory_gov_in_tx(
        &mut tx1,
        &state,
        &ctx,
        ACTION_DB_RESTORE_COMMIT,
        &target_binding,
        &payload_sha,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };
    let consumed_binding = state
        .ephemeral_tokens
        .consume_in_tx(&mut tx1, &binding_key, EphemeralTokenKind::DbRestoreBinding)
        .await;
    if consumed_binding.is_none() {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "staged database restore session was already consumed or expired",
        ));
    }
    let gov_mode = approval_audit.governance_mode();
    approval_audit
        .record(&mut tx1, state.audit_chain_key.as_bytes())
        .await?;
    tx1.commit().await?;

    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbRestoreCommit(req),
            state.config.timings.http_long_ops_timeout,
        )
        .await;
    let resp = match rpc_res {
        Ok(r) => r,
        Err(err) => {
            record_restore_failed_audit(
                &state,
                &ctx,
                RestoreFailedAudit {
                    step_up_used,
                    target_binding: &target_binding,
                    node_id,
                    restore_id,
                    target_sha256: &target_sha256,
                    error_code: err.code(),
                    gov_mode: gov_mode.as_str(),
                },
            )
            .await;
            return Err(err);
        }
    };
    match resp {
        AgentResponse::DbRestoreCommitted(res) => {
            let mut tx2 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ctx.ws.workspace_id,
                    actor_user_id: Some(ctx.auth.user_id),
                    request_id: ctx.req_id.as_uuid(),
                    step_up: step_up_used,
                    action: "db.restore.committed",
                    target_type: "host_db",
                    target_id: &target_binding,
                    metadata: json!({
                        "node_id": node_id,
                        "restore_id": res.restore_id,
                        "target_sha256": &target_sha256,
                        "bytes_compressed": res.bytes_compressed,
                        "bytes_decompressed": res.bytes_decompressed,
                        "sha256_hex": res.sha256_hex,
                        "exit_code": res.exit_code,
                        "duration_ms": res.duration_ms,
                        "governance_mode": gov_mode.as_str(),
                    }),
                    ip_addr: ctx.ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;
            Ok(ok_json(&ctx.req_id, res))
        }
        AgentResponse::Error { code, message } => {
            record_restore_failed_audit(
                &state,
                &ctx,
                RestoreFailedAudit {
                    step_up_used,
                    target_binding: &target_binding,
                    node_id,
                    restore_id,
                    target_sha256: &target_sha256,
                    error_code: code,
                    gov_mode: gov_mode.as_str(),
                },
            )
            .await;
            Err(map_host_db_agent_err(code, &message, None))
        }
        other => {
            let err = unexpected_resp_err(other);
            record_restore_failed_audit(
                &state,
                &ctx,
                RestoreFailedAudit {
                    step_up_used,
                    target_binding: &target_binding,
                    node_id,
                    restore_id,
                    target_sha256: &target_sha256,
                    error_code: err.code(),
                    gov_mode: gov_mode.as_str(),
                },
            )
            .await;
            Err(err)
        }
    }
}

struct RestoreFailedAudit<'a> {
    step_up_used: bool,
    target_binding: &'a str,
    node_id: NodeId,
    restore_id: Uuid,
    target_sha256: &'a str,
    error_code: ErrorCode,
    gov_mode: &'a str,
}

async fn record_restore_failed_audit(
    state: &AppState,
    ctx: &RequestAuditCtx,
    info: RestoreFailedAudit<'_>,
) {
    if let Ok(mut tx) = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await {
        let res = record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ctx.ws.workspace_id,
                actor_user_id: Some(ctx.auth.user_id),
                request_id: ctx.req_id.as_uuid(),
                step_up: info.step_up_used,
                action: "db.restore.failed",
                target_type: "host_db",
                target_id: info.target_binding,
                metadata: json!({
                    "node_id": info.node_id,
                    "restore_id": info.restore_id,
                    "target_sha256": info.target_sha256,
                    "error_code": info.error_code.as_str(),
                    "governance_mode": info.gov_mode,
                }),
                ip_addr: ctx.ip_addr,
            },
        )
        .await;
        if res.is_ok()
            && let Err(err) = tx.commit().await
        {
            tracing::warn!(error = ?err, restore_id = %info.restore_id, "failed committing db.restore.failed audit");
        }
    }
}

fn enforce_restore_binding_policy(
    ctx: &RequestAuditCtx,
    metadata: &serde_json::Value,
    node_id: NodeId,
    cluster_id: Option<common::ClusterId>,
) -> Result<(), AppError> {
    if let Some(conn_id) = metadata
        .get("connection_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        ctx.policy.require_db_connection(
            Capability::PostgresWrite,
            conn_id,
            Some(node_id),
            cluster_id,
            WorkspaceRole::Admin,
        )
    } else {
        ctx.policy.require_inline_db_target(
            Capability::PostgresWrite,
            node_id,
            cluster_id,
            WorkspaceRole::Admin,
        )
    }
}

/// `POST /api/v1/hosts/{id}/db/restore/abort` (`postgres:write` / `admin`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn abort_pg_restore(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<DbRestoreAbortRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    let cluster_id =
        match ensure_host_node_exists_and_cluster(&state, ctx.ws.workspace_id, node_id).await {
            Ok(c) => c,
            Err(err) if err.code() == ErrorCode::NotFound => {
                if !ctx.policy.allows(
                    Capability::PostgresWrite,
                    crate::auth::policy::PolicyResource::Workspace,
                    WorkspaceRole::Admin,
                ) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "insufficient permissions for host database restore abort",
                    ));
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };

    let restore_id = req.restore_id;
    let binding_key = restore_binding_token_key(ctx.ws.workspace_id, node_id, restore_id);
    if let Some(binding) = state
        .ephemeral_tokens
        .peek_async(&binding_key, EphemeralTokenKind::DbRestoreBinding)
        .await
    {
        if binding.workspace_id != ctx.ws.workspace_id || binding.user_id != ctx.auth.user_id {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "staged database restore session belongs to another actor",
            ));
        }
        enforce_restore_binding_policy(&ctx, &binding.metadata, node_id, cluster_id)?;
        let _consumed = state
            .ephemeral_tokens
            .consume_async(&binding_key, EphemeralTokenKind::DbRestoreBinding)
            .await;
    } else {
        ctx.policy.require_node(
            Capability::PostgresWrite,
            node_id,
            cluster_id,
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbRestoreAbort(req),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::CommandOk { .. } => Ok(ok_json(
            &ctx.req_id,
            json!({ "restore_id": restore_id, "aborted": true }),
        )),
        AgentResponse::Error { code, message } => Err(map_host_db_agent_err(code, &message, None)),
        other => Err(unexpected_resp_err(other)),
    }
}
