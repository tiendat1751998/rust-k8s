//! Interactive PostgreSQL 16 Workbench REST handlers (`/api/v1/hosts/{id}/db/{tables,tables/inspect,activity,activity/signal}`).
//!
//! Supports both inline `(target, credentials)` and saved `connection_id` references.
//! NEVER logs or audits `credentials` or passwords.

#![forbid(unsafe_code)]

use core::fmt;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, DEFAULT_DB_TABLE_PREVIEW_ROWS, DbConnectionCredentials, DbEngine,
    DbInspectTableRequest, DbListActivityRequest, DbListTablesRequest, DbSignalSessionRequest,
    DbTargetSpec, ErrorCode, NodeId, PgSessionSignalKind,
};
use secrecy::ExposeSecret as _;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DB_SESSION_SIGNAL, canonical_payload_sha256};
use crate::auth::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::db_ops::actions::decrypt_connection_credentials;
use crate::db_ops::connections::load_db_connection_for_member;
use crate::db_ops::{consume_db_mandatory_gov_in_tx, reject_imds_host, scrub_db_text};
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::host_files::ensure_node_in_workspace_pg;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_AGENT_ERR_BYTES: usize = 512;

const fn default_preview_limit() -> u16 {
    DEFAULT_DB_TABLE_PREVIEW_ROWS
}

/// Shared host DB target/credentials resolver supporting saved `connection_id` OR inline `(target, credentials)`.
pub(crate) async fn resolve_host_db_target_and_creds(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    expected_engine: DbEngine,
    connection_id: Option<Uuid>,
    inline_target: Option<DbTargetSpec>,
    inline_credentials: Option<DbConnectionCredentials>,
) -> Result<(DbTargetSpec, DbConnectionCredentials), AppError> {
    ensure_node_in_workspace_pg(state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;

    let (target, creds) = if let Some(conn_id) = connection_id {
        if inline_target.is_some() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "specify either connection_id or inline target, not both",
            ));
        }
        let loaded = load_db_connection_for_member(state, ctx, conn_id).await?;
        if loaded.dto.node_id != node_id {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "db connection belongs to a different host node",
            ));
        }
        let spec = loaded.to_target_spec()?;
        let creds = decrypt_connection_credentials(state, &loaded).await?;
        (spec, creds)
    } else {
        if !ctx.ws.role.satisfies(WorkspaceRole::Operator) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "viewers may only inspect saved database connections; inline targets require operator or admin role",
            ));
        }
        let spec = inline_target.ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "either target or connection_id must be provided",
            )
        })?;
        if let Some(ref host) = spec.host {
            reject_imds_host(host)?;
        }
        let creds = inline_credentials.unwrap_or_default();
        if creds
            .password
            .as_ref()
            .is_some_and(|p| p.expose_secret().trim().starts_with("env:"))
            && ctx.ws.role != WorkspaceRole::Admin
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "env: password references on inline database targets require admin role",
            ));
        }
        (spec, creds)
    };

    if target.engine != expected_engine {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "database engine mismatch: expected {}, got {:?}",
                crate::db_ops::db_engine_as_str(expected_engine),
                target.engine
            ),
        ));
    }
    target.validate()?;
    creds.validate()?;
    Ok((target, creds))
}

pub(crate) fn map_host_db_agent_err(
    code: ErrorCode,
    message: &str,
    creds: Option<&DbConnectionCredentials>,
) -> AppError {
    let scrubbed = scrub_db_text(
        message,
        creds.and_then(|c| c.password.as_ref()),
        MAX_AGENT_ERR_BYTES,
    );
    match code {
        ErrorCode::InvalidInput
        | ErrorCode::Forbidden
        | ErrorCode::NotFound
        | ErrorCode::Conflict
        | ErrorCode::RateLimited
        | ErrorCode::UpstreamTimeout => AppError::new(code, scrubbed),
        _ => AppError::new(ErrorCode::AgentUnreachable, scrubbed),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbListTablesRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
}

impl fmt::Debug for HostDbListTablesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbListTablesRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("schema", &self.schema)
            .field("search", &self.search)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbInspectTableRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    pub schema: String,
    pub table: String,
    #[serde(default = "default_preview_limit")]
    pub preview_limit: u16,
    #[serde(default)]
    pub preview_offset: u32,
}

impl fmt::Debug for HostDbInspectTableRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbInspectTableRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("schema", &self.schema)
            .field("table", &self.table)
            .field("preview_limit", &self.preview_limit)
            .field("preview_offset", &self.preview_offset)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbListActivityRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    #[serde(default)]
    pub include_idle: bool,
}

impl fmt::Debug for HostDbListActivityRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbListActivityRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("include_idle", &self.include_idle)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbSignalSessionRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    pub pid: i32,
    pub signal: PgSessionSignalKind,
}

impl fmt::Debug for HostDbSignalSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbSignalSessionRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("pid", &self.pid)
            .field("signal", &self.signal)
            .finish()
    }
}

/// `POST /api/v1/hosts/{id}/db/tables` (`viewer+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_pg_tables(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbListTablesRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let wire = DbListTablesRequest {
        target,
        credentials: credentials.clone(),
        schema: req.schema,
        search: req.search,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbListTables(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbTablesList(res) => Ok(ok_json(&ctx.req_id, res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/tables/inspect` (`viewer+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_pg_table(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbInspectTableRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let wire = DbInspectTableRequest {
        target,
        credentials: credentials.clone(),
        schema: req.schema,
        table: req.table,
        preview_limit: req.preview_limit,
        preview_offset: req.preview_offset,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbInspectTable(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbTableDetail(res) => Ok(ok_json(&ctx.req_id, *res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/activity` (`viewer+`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_pg_activity(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbListActivityRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let wire = DbListActivityRequest {
        target,
        credentials: credentials.clone(),
        include_idle: req.include_idle,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbListActivity(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbActivityList(res) => Ok(ok_json(&ctx.req_id, res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/activity/signal` (`admin` + Step-Up + 4-Eyes + audit).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn signal_pg_session(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbSignalSessionRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let database = target.database.clone();
    let target_sha256 = crate::db_ops::compute_db_target_sha256(node_id, &target);
    let wire = DbSignalSessionRequest {
        target,
        credentials: credentials.clone(),
        pid: req.pid,
        signal: req.signal,
    };
    wire.validate()?;

    let target_binding = format!("{node_id}:{}", req.pid);
    let payload_sha = canonical_payload_sha256(&json!({
        "node_id": node_id,
        "database": &database,
        "pid": req.pid,
        "signal": req.signal,
        "target_sha256": &target_sha256,
    }));
    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (step_up_used, approval_audit) = match consume_db_mandatory_gov_in_tx(
        &mut tx1,
        &state,
        &ctx,
        ACTION_DB_SESSION_SIGNAL,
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
    let gov_mode = approval_audit.governance_mode();
    approval_audit
        .record(&mut tx1, state.audit_chain_key.as_bytes())
        .await?;
    tx1.commit().await?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbSignalSession(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbSessionSignaled(res) => {
            let mut tx2 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ctx.ws.workspace_id,
                    actor_user_id: Some(ctx.auth.user_id),
                    request_id: ctx.req_id.as_uuid(),
                    step_up: step_up_used,
                    action: "db.session.signaled",
                    target_type: "host_db",
                    target_id: &target_binding,
                    metadata: json!({
                        "node_id": node_id,
                        "database": database,
                        "pid": res.pid,
                        "signal": res.signal,
                        "signaled": res.signaled,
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
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}
