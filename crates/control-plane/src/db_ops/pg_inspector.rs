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
    AgentCommand, AgentResponse, Capability, ClusterId, DEFAULT_DB_EXPLAIN_TIMEOUT_MS,
    DEFAULT_DB_TABLE_PREVIEW_ROWS, DbConnectionCredentials, DbEngine, DbExplainRequest,
    DbInspectLocksRequest, DbInspectTableRequest, DbListActivityRequest, DbListTablesRequest,
    DbSignalSessionRequest, DbTargetSpec, ErrorCode, NodeId, PgSessionSignalKind,
    validate_pg_explain_target_sql,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DB_SESSION_SIGNAL, canonical_payload_sha256};
use crate::auth::{PolicyResource, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::db_ops::actions::decrypt_connection_credentials;
use crate::db_ops::connections::load_db_connection_with_cluster;
use crate::db_ops::{consume_db_mandatory_gov_in_tx, reject_imds_host, scrub_db_text};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_AGENT_ERR_BYTES: usize = 512;

const fn default_preview_limit() -> u16 {
    DEFAULT_DB_TABLE_PREVIEW_ROWS
}

pub(crate) async fn ensure_host_node_exists_and_cluster(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    node_id: NodeId,
) -> Result<Option<ClusterId>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    let Some(cluster_opt) = row else {
        return Err(AppError::new(ErrorCode::NotFound, "node not found"));
    };
    Ok(cluster_opt.map(ClusterId::from_uuid))
}

/// Governs whether a saved `db_connections` row marked `read_only_only = true` is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DbConnWritePolicy {
    ReadOnlyAllowed,
    RequireReadWrite,
}

/// Shared host DB target/credentials resolver supporting saved `connection_id` OR inline `(target, credentials)`
/// with strict `PolicyEngine` isolation (`InlineDbTarget` NEVER matches `DbConnection`-only grants).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_host_db_target_and_creds(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    expected_engine: DbEngine,
    cap: Capability,
    legacy_min_role: WorkspaceRole,
    write_policy: DbConnWritePolicy,
    connection_id: Option<Uuid>,
    inline_target: Option<DbTargetSpec>,
    inline_credentials: Option<DbConnectionCredentials>,
) -> Result<(DbTargetSpec, DbConnectionCredentials), AppError> {
    if connection_id.is_some() && inline_target.is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "specify either connection_id or inline target, not both",
        ));
    }

    let cluster_id =
        match ensure_host_node_exists_and_cluster(state, ctx.ws.workspace_id, node_id).await {
            Ok(c) => c,
            Err(err) if err.code() == ErrorCode::NotFound => {
                let check_role = if connection_id.is_none() {
                    legacy_min_role.max(WorkspaceRole::Operator)
                } else {
                    legacy_min_role
                };
                if !ctx.policy.allows(
                    cap,
                    crate::auth::policy::PolicyResource::Workspace,
                    check_role,
                ) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "insufficient permissions for host database target",
                    ));
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };

    let (target, creds) = if let Some(conn_id) = connection_id {
        let (loaded, conn_cluster) =
            match load_db_connection_with_cluster(state, ctx.ws.workspace_id, conn_id).await {
                Ok(pair) => pair,
                Err(err) if err.code() == ErrorCode::NotFound => {
                    if !ctx.policy.allows(
                        cap,
                        crate::auth::policy::PolicyResource::Workspace,
                        legacy_min_role,
                    ) {
                        return Err(AppError::new(
                            ErrorCode::Forbidden,
                            "insufficient permissions for database connection",
                        ));
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
        ctx.policy.require_db_connection(
            cap,
            conn_id,
            Some(loaded.dto.node_id),
            conn_cluster,
            legacy_min_role,
        )?;
        if loaded.dto.node_id != node_id {
            if !ctx.policy.allows(
                cap,
                PolicyResource::Node {
                    node_id,
                    cluster_id,
                },
                legacy_min_role,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for host database target",
                ));
            }
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "db connection belongs to a different host node",
            ));
        }
        if write_policy == DbConnWritePolicy::RequireReadWrite && loaded.dto.read_only_only {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "database connection is configured as read-only",
            ));
        }
        let spec = loaded.to_target_spec()?;
        let creds = decrypt_connection_credentials(state, &loaded).await?;
        (spec, creds)
    } else {
        let inline_min_role = legacy_min_role.max(WorkspaceRole::Operator);
        ctx.policy
            .require_inline_db_target(cap, node_id, cluster_id, inline_min_role)?;
        let spec = inline_target.ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "either target or connection_id must be provided",
            )
        })?;
        if let Some(ref host) = spec.host {
            reject_imds_host(host)?;
        }
        let mut creds = inline_credentials.unwrap_or_default();
        if let Some(pw) = creds.password.as_ref() {
            let trimmed = pw.expose_secret().trim();
            if trimmed.starts_with("vault:") || trimmed.starts_with("env:") {
                let parsed = common::SecretRefName::parse(trimmed)?;
                if !ctx.policy.allows(
                    Capability::DbConnectionsManage,
                    PolicyResource::Node {
                        node_id,
                        cluster_id,
                    },
                    WorkspaceRole::Admin,
                ) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "env:/vault: password references on inline database targets require admin role or db_connections:manage",
                    ));
                }
                if trimmed != pw.expose_secret() {
                    creds.password = Some(SecretString::from(parsed.as_str().to_owned()));
                }
            }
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
        | ErrorCode::UnprocessableEntity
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
    ctx.policy
        .require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresRead,
        WorkspaceRole::Viewer,
        DbConnWritePolicy::ReadOnlyAllowed,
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
    ctx.policy
        .require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresRead,
        WorkspaceRole::Viewer,
        DbConnWritePolicy::ReadOnlyAllowed,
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
    ctx.policy
        .require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresRead,
        WorkspaceRole::Viewer,
        DbConnWritePolicy::ReadOnlyAllowed,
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
        DbConnWritePolicy::RequireReadWrite,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbExplainRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    pub sql: String,
    #[serde(default)]
    pub analyze: bool,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

impl fmt::Debug for HostDbExplainRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbExplainRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("sql_bytes", &self.sql.len())
            .field("analyze", &self.analyze)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDbInspectLocksRequest {
    #[serde(default)]
    pub connection_id: Option<Uuid>,
    #[serde(default)]
    pub target: Option<DbTargetSpec>,
    #[serde(default)]
    pub credentials: Option<DbConnectionCredentials>,
    #[serde(default)]
    pub only_blocking: bool,
}

impl fmt::Debug for HostDbInspectLocksRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDbInspectLocksRequest")
            .field("connection_id", &self.connection_id)
            .field("target", &self.target)
            .field("credentials", &"[REDACTED]")
            .field("only_blocking", &self.only_blocking)
            .finish()
    }
}

/// `POST /api/v1/hosts/{id}/db/explain` (`long_ops_router`, `viewer+`, `Capability::PostgresRead`, uniform 403 IAM).
///
/// Validates strict read-only target SQL before touching the tunnel and records `db_ops.explain.executed`
/// with SHA-256 & byte-size metadata ONLY (NEVER logs or audits raw SQL text).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn explain_pg_query(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbExplainRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let conn_id = req.connection_id;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresRead,
        WorkspaceRole::Viewer,
        DbConnWritePolicy::ReadOnlyAllowed,
        conn_id,
        req.target,
        req.credentials,
    )
    .await?;

    let cleaned_sql = validate_pg_explain_target_sql(&req.sql)?;
    let sql_bytes = cleaned_sql.len();
    let sql_sha256 = hex::encode(Sha256::digest(cleaned_sql.as_bytes()));
    let database = target.database.clone();

    let wire = DbExplainRequest {
        target,
        credentials: credentials.clone(),
        sql: cleaned_sql,
        analyze: req.analyze,
        timeout_ms: Some(req.timeout_ms.unwrap_or(DEFAULT_DB_EXPLAIN_TIMEOUT_MS)),
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbExplain(Box::new(wire)),
            state.config.timings.db_ops_query_timeout,
        )
        .await?;
    match resp {
        AgentResponse::DbExplainResult(res) => {
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            record_audit_event(
                &mut tx,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ctx.ws.workspace_id,
                    actor_user_id: Some(ctx.auth.user_id),
                    request_id: ctx.req_id.as_uuid(),
                    step_up: false,
                    action: "db_ops.explain.executed",
                    target_type: "host_db",
                    target_id: &node_id.to_string(),
                    metadata: json!({
                        "node_id": node_id,
                        "connection_id": conn_id,
                        "database": database,
                        "analyze": res.analyze,
                        "sql_bytes": sql_bytes,
                        "sql_sha256": sql_sha256,
                        "planning_time_ms": res.planning_time_ms,
                        "execution_time_ms": res.execution_time_ms,
                        "total_cost": res.total_cost,
                        "truncated": res.truncated,
                        "duration_ms": res.duration_ms,
                    }),
                    ip_addr: ctx.ip_addr,
                },
            )
            .await?;
            tx.commit().await?;
            Ok(ok_json(&ctx.req_id, *res))
        }
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/db/locks` (`viewer+`, `Capability::PostgresRead`, uniform 403 IAM).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_pg_locks(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostDbInspectLocksRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::PostgresRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let (target, credentials) = resolve_host_db_target_and_creds(
        &state,
        &ctx,
        node_id,
        DbEngine::Postgres,
        Capability::PostgresRead,
        WorkspaceRole::Viewer,
        DbConnWritePolicy::ReadOnlyAllowed,
        req.connection_id,
        req.target,
        req.credentials,
    )
    .await?;

    let wire = DbInspectLocksRequest {
        target,
        credentials: credentials.clone(),
        only_blocking: req.only_blocking,
    };
    wire.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::DbInspectLocks(Box::new(wire)),
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;
    match resp {
        AgentResponse::DbLocksResult(res) => Ok(ok_json(&ctx.req_id, *res)),
        AgentResponse::Error { code, message } => {
            Err(map_host_db_agent_err(code, &message, Some(&credentials)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}
