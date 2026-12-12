//! Stage 5 M1 Multi-Host Script Runner (`/api/v1/automation/scripts/*`) & Stale-Run Reconciler.
//!
//! Commits `script_runs` + `script_run_targets` + 4-Eyes consumption + immutable audit in ONE
//! `WorkspaceTx` before spawning a bounded `Semaphore` fan-out (`202 Accepted`). Each target persists
//! its own redacted outcome independently so partial failures never roll back sibling outputs.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, Capability, DEFAULT_SCRIPT_TIMEOUT_SECS, DomainError, ErrorCode,
    MAX_SCRIPT_BODY_BYTES, MAX_SCRIPT_TARGETS, MAX_SCRIPT_TIMEOUT_SECS, MIN_SCRIPT_TIMEOUT_SECS,
    NodeId, PageCursor, RunHostScriptRequest, ScriptRunStatus, ScriptShellKind, ScriptTargetStatus,
    UserId, WorkspaceId, clamp_limit, validate_host_file_path,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use super::script_runner::{
    FanoutJob, SpawnTarget, execute_script_run_fanout, recompute_run_summary_in_tx,
};
pub use super::script_runner::{reconcile_stale_runs_in_workspace, spawn_stale_run_reconciler};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_SCRIPT_RUN, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::event_bus::publish_cancel_job_stream;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::JobStreamKind;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_TEMPLATE_NAME_LEN: usize = 128;
const MAX_RUN_NAME_LEN: usize = 160;
const MAX_TEMPLATE_DESC_LEN: usize = 500;
const DEFAULT_AD_HOC_RUN_NAME: &str = "Ad-hoc Script";
const RATE_LIMIT_RETRY_AFTER_SECS: u64 = 5;

const TEMPLATE_COLS: &str = "id, workspace_id, name, description, shell, script_body, timeout_secs, working_dir, created_by, created_at, updated_at";
const RUN_SUMMARY_COLS: &str = "id, workspace_id, template_id, name, shell, script_sha256, timeout_secs, working_dir, status, target_count, succeeded_count, failed_count, owner_replica_id, triggered_by, started_at, finished_at";
const TARGET_COLS: &str = "id, run_id, node_id, hostname, status, exit_code, stdout_text, stderr_text, stdout_truncated, stderr_truncated, duration_ms, error_message, started_at, finished_at";

const fn default_timeout_secs() -> u16 {
    DEFAULT_SCRIPT_TIMEOUT_SECS
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptTemplateDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub shell: ScriptShellKind,
    pub script_body: String,
    pub timeout_secs: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptRunSummaryDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_id: Option<Uuid>,
    pub name: String,
    pub shell: ScriptShellKind,
    pub script_sha256: String,
    pub timeout_secs: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    pub status: ScriptRunStatus,
    pub target_count: i32,
    pub succeeded_count: i32,
    pub failed_count: i32,
    pub owner_replica_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triggered_by: Option<UserId>,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptRunTargetDto {
    pub id: Uuid,
    pub run_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    pub hostname: String,
    pub status: ScriptTargetStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub stdout_text: String,
    pub stderr_text: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptRunDetailDto {
    #[serde(flatten)]
    pub run: ScriptRunSummaryDto,
    pub script_body: String,
    pub targets: Vec<ScriptRunTargetDto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaginationQuery {
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateScriptTemplateRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub shell: ScriptShellKind,
    pub script_body: String,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u16,
    #[serde(default)]
    pub working_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateScriptTemplateRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub clear_description: bool,
    #[serde(default)]
    pub shell: Option<ScriptShellKind>,
    #[serde(default)]
    pub script_body: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u16>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub clear_working_dir: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunScriptRequest {
    #[serde(default)]
    pub template_id: Option<Uuid>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub shell: Option<ScriptShellKind>,
    #[serde(default)]
    pub script_body: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u16>,
    #[serde(default)]
    pub working_dir: Option<String>,
    pub node_ids: Vec<NodeId>,
}

fn validate_label(raw: &str, field: &str, max_len: usize) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_len {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must be 1..={max_len} characters"),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field} must not contain control characters"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_optional_description(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if text.chars().count() > MAX_TEMPLATE_DESC_LEN || text.contains('\0') {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("description must be <= {MAX_TEMPLATE_DESC_LEN} non-NUL characters"),
        ));
    }
    Ok(Some(text.to_owned()))
}

fn validate_optional_working_dir(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(dir) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    validate_host_file_path(dir)?;
    Ok(Some(dir.to_owned()))
}

fn validate_script_spec(
    script_body: &str,
    timeout_secs: u16,
    working_dir: Option<&str>,
) -> Result<(), AppError> {
    if script_body.trim().is_empty()
        || script_body.len() > MAX_SCRIPT_BODY_BYTES
        || script_body.contains('\0')
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("script_body must be 1..={MAX_SCRIPT_BODY_BYTES} non-NUL bytes"),
        ));
    }
    if !(MIN_SCRIPT_TIMEOUT_SECS..=MAX_SCRIPT_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "timeout_secs must be between {MIN_SCRIPT_TIMEOUT_SECS} and {MAX_SCRIPT_TIMEOUT_SECS}"
            ),
        ));
    }
    if let Some(dir) = working_dir {
        validate_host_file_path(dir)?;
    }
    Ok(())
}

pub(crate) fn dedup_target_nodes(raw: &[NodeId]) -> Result<Vec<NodeId>, AppError> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(raw.len().min(MAX_SCRIPT_TARGETS));
    for &nid in raw {
        if seen.insert(nid.as_uuid()) {
            unique.push(nid);
        }
    }
    if unique.is_empty() || unique.len() > MAX_SCRIPT_TARGETS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("node_ids must contain 1..={MAX_SCRIPT_TARGETS} unique hosts"),
        ));
    }
    Ok(unique)
}

fn decode_ts_cursor(raw: Option<&str>) -> Result<Option<(DateTime<Utc>, Uuid)>, AppError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let c = PageCursor::decode(s)?;
    let ts =
        c.ts.ok_or_else(|| AppError::from(DomainError::InvalidCursor("cursor missing ts".into())))?;
    Ok(Some((ts, c.id)))
}

fn finalize_ts_page<T>(
    mut items: Vec<T>,
    limit: u16,
    key_of: impl Fn(&T) -> (DateTime<Utc>, Uuid),
) -> Result<(Vec<T>, Option<String>, bool), AppError> {
    let has_more = items.len() > usize::from(limit);
    if has_more {
        items.truncate(usize::from(limit));
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|last| {
                let (ts, id) = key_of(last);
                PageCursor {
                    ts: Some(ts),
                    sort_key: None,
                    id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };
    Ok((items, next_cursor, has_more))
}

fn row_to_template_dto(row: &sqlx::postgres::PgRow) -> Result<ScriptTemplateDto, AppError> {
    Ok(ScriptTemplateDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from(row.try_get::<Uuid, _>("workspace_id")?),
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        shell: row.try_get::<String, _>("shell")?.parse()?,
        script_body: row.try_get("script_body")?,
        timeout_secs: u16::try_from(row.try_get::<i16, _>("timeout_secs")?)
            .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS),
        working_dir: row.try_get("working_dir")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn row_to_run_summary_dto(row: &sqlx::postgres::PgRow) -> Result<ScriptRunSummaryDto, AppError> {
    Ok(ScriptRunSummaryDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from(row.try_get::<Uuid, _>("workspace_id")?),
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        shell: row.try_get::<String, _>("shell")?.parse()?,
        script_sha256: row.try_get("script_sha256")?,
        timeout_secs: u16::try_from(row.try_get::<i16, _>("timeout_secs")?)
            .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS),
        working_dir: row.try_get("working_dir")?,
        status: row.try_get::<String, _>("status")?.parse()?,
        target_count: row.try_get("target_count")?,
        succeeded_count: row.try_get("succeeded_count")?,
        failed_count: row.try_get("failed_count")?,
        owner_replica_id: row.try_get("owner_replica_id")?,
        triggered_by: row
            .try_get::<Option<Uuid>, _>("triggered_by")?
            .map(UserId::from),
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
    })
}

fn row_to_target_dto(row: &sqlx::postgres::PgRow) -> Result<ScriptRunTargetDto, AppError> {
    Ok(ScriptRunTargetDto {
        id: row.try_get("id")?,
        run_id: row.try_get("run_id")?,
        node_id: row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid),
        hostname: row.try_get("hostname")?,
        status: row.try_get::<String, _>("status")?.parse()?,
        exit_code: row.try_get("exit_code")?,
        stdout_text: row.try_get("stdout_text")?,
        stderr_text: row.try_get("stderr_text")?,
        stdout_truncated: row.try_get("stdout_truncated")?,
        stderr_truncated: row.try_get("stderr_truncated")?,
        duration_ms: row.try_get("duration_ms")?,
        error_message: row.try_get("error_message")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
    })
}

#[allow(clippy::too_many_arguments)]
async fn audit_script_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    chain_key: &[u8; 32],
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_type: &str,
    target_id: &str,
    metadata: Value,
) -> Result<(), AppError> {
    record_audit_event(
        tx,
        chain_key,
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up,
            action,
            target_type,
            target_id,
            metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    Ok(())
}

async fn fetch_ts_paginated_rows(
    state: &AppState,
    workspace_id: WorkspaceId,
    table: &str,
    cols: &str,
    ts_col: &str,
    cursor: Option<(DateTime<Utc>, Uuid)>,
    limit: u16,
) -> Result<Vec<sqlx::postgres::PgRow>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let fetch_limit = i64::from(limit) + 1;
    let rows = match cursor {
        Some((ts, id)) => {
            let sql = format!(
                "SELECT {cols} FROM {table} WHERE workspace_id = $1 AND ({ts_col}, id) < ($2, $3) ORDER BY {ts_col} DESC, id DESC LIMIT $4"
            );
            sqlx::query(&sql)
                .bind(workspace_id.as_uuid())
                .bind(ts)
                .bind(id)
                .bind(fetch_limit)
                .fetch_all(&mut *tx)
                .await?
        }
        None => {
            let sql = format!(
                "SELECT {cols} FROM {table} WHERE workspace_id = $1 ORDER BY {ts_col} DESC, id DESC LIMIT $2"
            );
            sqlx::query(&sql)
                .bind(workspace_id.as_uuid())
                .bind(fetch_limit)
                .fetch_all(&mut *tx)
                .await?
        }
    };
    tx.commit().await?;
    Ok(rows)
}

/// `GET /api/v1/automation/scripts/templates` (`operator+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_script_templates(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<PaginationQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::ScriptsRun, WorkspaceRole::Operator)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = decode_ts_cursor(query.cursor.as_deref())?;
    let rows = fetch_ts_paginated_rows(
        &state,
        ws.workspace_id,
        "script_templates",
        TEMPLATE_COLS,
        "updated_at",
        cursor,
        limit,
    )
    .await?;
    let items: Vec<ScriptTemplateDto> = rows
        .iter()
        .map(row_to_template_dto)
        .collect::<Result<_, _>>()?;
    let (items, next_cursor, has_more) = finalize_ts_page(items, limit, |t| (t.updated_at, t.id))?;
    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `POST /api/v1/automation/scripts/templates` (`admin`, `256 KiB` limit).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_script_template(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateScriptTemplateRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let name = validate_label(&req.name, "name", MAX_TEMPLATE_NAME_LEN)?;
    let description = validate_optional_description(req.description.as_deref())?;
    let working_dir = validate_optional_working_dir(req.working_dir.as_deref())?;
    validate_script_spec(&req.script_body, req.timeout_secs, working_dir.as_deref())?;

    let script_sha256 = hex::encode(Sha256::digest(req.script_body.as_bytes()));
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql = format!(
        "INSERT INTO script_templates (workspace_id, name, description, shell, script_body, timeout_secs, working_dir, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {TEMPLATE_COLS}"
    );
    let row = sqlx::query(&sql)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(&description)
        .bind(req.shell.as_str())
        .bind(&req.script_body)
        .bind(i16::try_from(req.timeout_secs).unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS as i16))
        .bind(&working_dir)
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
    let dto = row_to_template_dto(&row)?;
    let tid = dto.id.to_string();
    audit_script_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        &ctx,
        false,
        "script.template.created",
        "script_template",
        &tid,
        json!({ "name": dto.name, "shell": dto.shell.as_str(), "timeout_secs": dto.timeout_secs, "script_sha256": script_sha256 }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/automation/scripts/templates/{id}` (`admin`, `256 KiB` limit).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, template_id = %id))]
pub async fn update_script_template(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateScriptTemplateRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sel = format!(
        "SELECT {TEMPLATE_COLS} FROM script_templates WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let existing = row_to_template_dto(
        &sqlx::query(&sel)
            .bind(id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "script template not found"))?,
    )?;

    let name = match req.name.as_deref() {
        Some(r) => validate_label(r, "name", MAX_TEMPLATE_NAME_LEN)?,
        None => existing.name,
    };
    let description = if req.clear_description {
        None
    } else if let Some(ref r) = req.description {
        validate_optional_description(Some(r))?
    } else {
        existing.description
    };
    let shell = req.shell.unwrap_or(existing.shell);
    let script_body = req.script_body.unwrap_or(existing.script_body);
    let timeout_secs = req.timeout_secs.unwrap_or(existing.timeout_secs);
    let working_dir = if req.clear_working_dir {
        None
    } else if let Some(ref r) = req.working_dir {
        validate_optional_working_dir(Some(r))?
    } else {
        existing.working_dir
    };
    validate_script_spec(&script_body, timeout_secs, working_dir.as_deref())?;

    let script_sha256 = hex::encode(Sha256::digest(script_body.as_bytes()));
    let upd = format!(
        "UPDATE script_templates SET name = $3, description = $4, shell = $5, script_body = $6, \
         timeout_secs = $7, working_dir = $8, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 RETURNING {TEMPLATE_COLS}"
    );
    let row = sqlx::query(&upd)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(&description)
        .bind(shell.as_str())
        .bind(&script_body)
        .bind(i16::try_from(timeout_secs).unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS as i16))
        .bind(&working_dir)
        .fetch_one(&mut *tx)
        .await?;
    let dto = row_to_template_dto(&row)?;
    let tid = dto.id.to_string();
    audit_script_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        &ctx,
        false,
        "script.template.updated",
        "script_template",
        &tid,
        json!({ "name": dto.name, "shell": dto.shell.as_str(), "timeout_secs": dto.timeout_secs, "script_sha256": script_sha256 }),
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/automation/scripts/templates/{id}` (`admin`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, template_id = %id))]
pub async fn delete_script_template(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let deleted: Option<String> = sqlx::query_scalar(
        "DELETE FROM script_templates WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = deleted else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "script template not found",
        ));
    };
    let tid = id.to_string();
    audit_script_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        &ctx,
        false,
        "script.template.deleted",
        "script_template",
        &tid,
        json!({ "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&ctx.req_id, json!({ "id": id, "deleted": true })))
}

struct ResolvedRunSpec {
    name: String,
    shell: ScriptShellKind,
    script_body: String,
    script_sha256: String,
    timeout_secs: u16,
    working_dir: Option<String>,
}

async fn resolve_run_spec_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    req: &RunScriptRequest,
) -> Result<ResolvedRunSpec, AppError> {
    let template = match req.template_id {
        Some(tid) => {
            let q = format!(
                "SELECT {TEMPLATE_COLS} FROM script_templates WHERE id = $1 AND workspace_id = $2"
            );
            let row = sqlx::query(&q)
                .bind(tid)
                .bind(workspace_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?
                .ok_or_else(|| AppError::new(ErrorCode::NotFound, "script template not found"))?;
            Some(row_to_template_dto(&row)?)
        }
        None => None,
    };
    let name_raw = req
        .name
        .as_deref()
        .or_else(|| template.as_ref().map(|t| t.name.as_str()))
        .unwrap_or(DEFAULT_AD_HOC_RUN_NAME);
    let name = validate_label(name_raw, "name", MAX_RUN_NAME_LEN)?;
    let shell = req
        .shell
        .or_else(|| template.as_ref().map(|t| t.shell))
        .unwrap_or_default();
    let script_body = req
        .script_body
        .clone()
        .or_else(|| template.as_ref().map(|t| t.script_body.clone()))
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "script_body is required when template_id is omitted",
            )
        })?;
    let timeout_secs = req
        .timeout_secs
        .or_else(|| template.as_ref().map(|t| t.timeout_secs))
        .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS);
    let working_dir = match req.working_dir.as_deref() {
        Some(dir) => validate_optional_working_dir(Some(dir))?,
        None => template.as_ref().and_then(|t| t.working_dir.clone()),
    };
    validate_script_spec(&script_body, timeout_secs, working_dir.as_deref())?;
    let script_sha256 = hex::encode(Sha256::digest(script_body.as_bytes()));
    Ok(ResolvedRunSpec {
        name,
        shell,
        script_body,
        script_sha256,
        timeout_secs,
        working_dir,
    })
}

/// `POST /api/v1/automation/scripts/run` (`admin`, `256 KiB` limit, returns `202 Accepted`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn run_script(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<RunScriptRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let node_ids = dedup_target_nodes(&req.node_ids)?;
    let cluster_map = ctx.policy.lookup_node_clusters(&state, &node_ids).await?;
    for &node_id in &node_ids {
        ctx.policy.require_node(
            Capability::ScriptsRun,
            node_id,
            cluster_map.get(&node_id).copied().flatten(),
            WorkspaceRole::Admin,
        )?;
    }
    let global_permit = Arc::clone(&state.script_run_sem)
        .try_acquire_owned()
        .map_err(|_| AppError::rate_limited(RATE_LIMIT_RETRY_AFTER_SECS))?;

    let target_binding = ctx.ws.workspace_id.to_string();
    let peek = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_SCRIPT_RUN, &target_binding)),
    )
    .await?;

    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let spec = match resolve_run_spec_in_tx(&mut tx1, ctx.ws.workspace_id, &req).await {
        Ok(s) => s,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };

    let node_uuids: Vec<Uuid> = node_ids.iter().map(|n| n.as_uuid()).collect();
    let node_rows =
        sqlx::query("SELECT id, hostname FROM nodes WHERE workspace_id = $1 AND id = ANY($2)")
            .bind(ctx.ws.workspace_id.as_uuid())
            .bind(&node_uuids)
            .fetch_all(&mut *tx1)
            .await?;
    let mut hostname_by_id = HashMap::with_capacity(node_rows.len());
    for row in node_rows {
        hostname_by_id.insert(
            row.try_get::<Uuid, _>("id")?,
            row.try_get::<String, _>("hostname")?,
        );
    }
    if hostname_by_id.len() != node_ids.len() {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "one or more target nodes not found in workspace",
        ));
    }

    let mut sorted_node_ids: Vec<String> = node_ids.iter().map(ToString::to_string).collect();
    sorted_node_ids.sort();
    let approval_sha = canonical_payload_sha256(&json!({
        "shell": spec.shell.as_str(),
        "script_sha256": &spec.script_sha256,
        "timeout_secs": spec.timeout_secs,
        "working_dir": &spec.working_dir,
        "node_ids": sorted_node_ids,
    }));

    let approval_audit = match consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx1,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_SCRIPT_RUN,
        &target_binding,
        &approval_sha,
        peek.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };
    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_SCRIPT_RUN, &target_binding)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx1.rollback().await?;
            return Err(err);
        }
    };

    let governance_mode = approval_audit.governance_mode();
    let target_count = i32::try_from(node_ids.len()).unwrap_or(MAX_SCRIPT_TARGETS as i32);
    let ins_run = format!(
        "INSERT INTO script_runs (workspace_id, template_id, name, shell, script_sha256, script_body, \
         timeout_secs, working_dir, status, target_count, owner_replica_id, triggered_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'running', $9, $10, $11) RETURNING {RUN_SUMMARY_COLS}"
    );
    let run_summary = row_to_run_summary_dto(
        &sqlx::query(&ins_run)
            .bind(ctx.ws.workspace_id.as_uuid())
            .bind(req.template_id)
            .bind(&spec.name)
            .bind(spec.shell.as_str())
            .bind(&spec.script_sha256)
            .bind(&spec.script_body)
            .bind(i16::try_from(spec.timeout_secs).unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS as i16))
            .bind(&spec.working_dir)
            .bind(target_count)
            .bind(state.replica_id)
            .bind(ctx.auth.user_id.as_uuid())
            .fetch_one(&mut *tx1)
            .await?,
    )?;

    let batch_node_uuids: Vec<Uuid> = node_ids.iter().map(|n| n.as_uuid()).collect();
    let batch_hostnames: Vec<String> = node_ids
        .iter()
        .map(|nid| {
            hostname_by_id
                .get(&nid.as_uuid())
                .cloned()
                .unwrap_or_else(|| nid.to_string())
        })
        .collect();
    let ins_targets = format!(
        "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status) \
         SELECT $1, $2, u.nid, u.hname, 'pending' \
         FROM UNNEST($3::uuid[], $4::text[]) WITH ORDINALITY AS u(nid, hname, ord) \
         ORDER BY u.ord \
         RETURNING {TARGET_COLS}"
    );
    let target_rows = sqlx::query(&ins_targets)
        .bind(run_summary.id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&batch_node_uuids)
        .bind(&batch_hostnames)
        .fetch_all(&mut *tx1)
        .await?;
    let mut target_dtos = Vec::with_capacity(target_rows.len());
    let mut spawn_targets = Vec::with_capacity(target_rows.len());
    for row in &target_rows {
        let tdto = row_to_target_dto(row)?;
        if let Some(nid) = tdto.node_id {
            let stream_handle = state.active_job_streams.register(
                ctx.ws.workspace_id,
                tdto.id,
                JobStreamKind::ScriptTarget {
                    run_id: run_summary.id,
                },
                &state.shutdown,
            );
            spawn_targets.push(SpawnTarget {
                target_row_id: tdto.id,
                node_id: nid,
                hostname: tdto.hostname.clone(),
                stream_handle,
            });
        }
        target_dtos.push(tdto);
    }

    approval_audit
        .record(&mut tx1, state.audit_chain_key.as_bytes())
        .await?;
    let run_id_str = run_summary.id.to_string();
    audit_script_in_tx(
        &mut tx1,
        state.audit_chain_key.as_bytes(),
        &ctx,
        step_up.used_totp,
        "script.run.started",
        "script_run",
        &run_id_str,
        json!({
            "name": run_summary.name,
            "template_id": run_summary.template_id,
            "shell": run_summary.shell.as_str(),
            "script_sha256": run_summary.script_sha256,
            "timeout_secs": run_summary.timeout_secs,
            "target_count": run_summary.target_count,
            "governance_mode": governance_mode.as_str(),
        }),
    )
    .await?;
    tx1.commit().await?;

    let wire_req = RunHostScriptRequest {
        run_id: run_summary.id,
        shell: spec.shell,
        script: spec.script_body.clone(),
        timeout_secs: spec.timeout_secs,
        working_dir: spec.working_dir,
    };
    let bg = FanoutJob {
        state: state.clone(),
        workspace_id: ctx.ws.workspace_id,
        actor_user_id: ctx.auth.user_id,
        request_id: ctx.req_id.as_uuid(),
        ip_addr: ctx.ip_addr,
        run_id: run_summary.id,
        wire_req,
        targets: spawn_targets,
    };
    tokio::spawn(execute_script_run_fanout(bg, global_permit));

    Ok((
        StatusCode::ACCEPTED,
        ok_json(
            &ctx.req_id,
            ScriptRunDetailDto {
                run: run_summary,
                script_body: spec.script_body,
                targets: target_dtos,
            },
        ),
    ))
}

/// `GET /api/v1/automation/scripts/runs` (`operator+`, runs on-read stale-run reconciliation).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_script_runs(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<PaginationQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::ScriptsRun, WorkspaceRole::Operator)?;
    if let Err(err) = reconcile_stale_runs_in_workspace(&state, ws.workspace_id).await {
        tracing::warn!(workspace_id = %ws.workspace_id, error = ?err, "on-read script stale reconcile failed");
    }
    let limit = clamp_limit(query.limit)?;
    let cursor = decode_ts_cursor(query.cursor.as_deref())?;
    let rows = fetch_ts_paginated_rows(
        &state,
        ws.workspace_id,
        "script_runs",
        RUN_SUMMARY_COLS,
        "started_at",
        cursor,
        limit,
    )
    .await?;
    let has_more = rows.len() > usize::from(limit);
    let page_runs: Vec<ScriptRunSummaryDto> = rows
        .iter()
        .take(usize::from(limit))
        .map(row_to_run_summary_dto)
        .collect::<Result<_, _>>()?;
    let last_cursor_row = page_runs.last().map(|r| (r.started_at, r.id));

    let items =
        if policy.has_unrestricted_node_access(Capability::ScriptsRun, WorkspaceRole::Operator) {
            page_runs
        } else if page_runs.is_empty() {
            Vec::new()
        } else {
            let run_ids: Vec<Uuid> = page_runs.iter().map(|r| r.id).collect();
            let mut rtx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
            let target_rows = sqlx::query(
                "SELECT run_id, node_id FROM script_run_targets \
             WHERE workspace_id = $1 AND run_id = ANY($2::uuid[])",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(&run_ids)
            .fetch_all(&mut *rtx)
            .await?;
            rtx.commit().await?;

            let mut targets_by_run: HashMap<Uuid, Vec<Option<NodeId>>> = HashMap::new();
            let mut all_node_ids: Vec<NodeId> = Vec::new();
            for row in target_rows {
                let rid: Uuid = row.try_get("run_id")?;
                let nid: Option<NodeId> = row
                    .try_get::<Option<Uuid>, _>("node_id")?
                    .map(NodeId::from_uuid);
                if let Some(n) = nid {
                    all_node_ids.push(n);
                }
                targets_by_run.entry(rid).or_default().push(nid);
            }
            let cluster_map = policy.lookup_node_clusters(&state, &all_node_ids).await?;
            page_runs
                .into_iter()
                .filter(|run| {
                    let Some(t_nodes) = targets_by_run.get(&run.id) else {
                        return false;
                    };
                    !t_nodes.is_empty()
                        && t_nodes.iter().all(|node_opt| match node_opt {
                            Some(nid) => policy.allows(
                                Capability::ScriptsRun,
                                PolicyResource::Node {
                                    node_id: *nid,
                                    cluster_id: cluster_map.get(nid).copied().flatten(),
                                },
                                WorkspaceRole::Operator,
                            ),
                            None => false,
                        })
                })
                .collect()
        };
    let next_cursor = if has_more {
        last_cursor_row
            .map(|(ts, id)| {
                PageCursor {
                    ts: Some(ts),
                    sort_key: None,
                    id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };
    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

async fn load_script_run_detail_pg(
    state: &AppState,
    workspace_id: WorkspaceId,
    run_id: Uuid,
) -> Result<ScriptRunDetailDto, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let run_sql = format!(
        "SELECT {RUN_SUMMARY_COLS}, script_body FROM script_runs WHERE id = $1 AND workspace_id = $2"
    );
    let run_row = sqlx::query(&run_sql)
        .bind(run_id)
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "script run not found"))?;
    let run = row_to_run_summary_dto(&run_row)?;
    let script_body: String = run_row.try_get("script_body")?;
    let target_sql = format!(
        "SELECT {TARGET_COLS} FROM script_run_targets WHERE run_id = $1 AND workspace_id = $2 ORDER BY hostname ASC, id ASC"
    );
    let target_rows = sqlx::query(&target_sql)
        .bind(run_id)
        .bind(workspace_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;

    let targets: Vec<ScriptRunTargetDto> = target_rows
        .iter()
        .map(row_to_target_dto)
        .collect::<Result<_, _>>()?;
    Ok(ScriptRunDetailDto {
        run,
        script_body,
        targets,
    })
}

/// `GET /api/v1/automation/scripts/runs/{id}` (`operator+`, runs on-read stale-run reconciliation).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, run_id = %id))]
pub async fn get_script_run(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::ScriptsRun, WorkspaceRole::Operator)?;
    if let Err(err) = reconcile_stale_runs_in_workspace(&state, ws.workspace_id).await {
        tracing::warn!(workspace_id = %ws.workspace_id, error = ?err, "on-read script stale reconcile failed");
    }
    let detail = match load_script_run_detail_pg(&state, ws.workspace_id, id).await {
        Ok(d) => d,
        Err(err) if err.code() == ErrorCode::NotFound => {
            if !policy.allows(
                Capability::ScriptsRun,
                PolicyResource::Workspace,
                WorkspaceRole::Operator,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for script run",
                ));
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let target_nids: Vec<NodeId> = detail.targets.iter().filter_map(|t| t.node_id).collect();
    let cluster_map = policy.lookup_node_clusters(&state, &target_nids).await?;
    for target in &detail.targets {
        match target.node_id {
            Some(nid) => {
                policy.require_node(
                    Capability::ScriptsRun,
                    nid,
                    cluster_map.get(&nid).copied().flatten(),
                    WorkspaceRole::Operator,
                )?;
            }
            None => {
                if policy.allowed_cluster_ids().is_some() && !policy.is_custom_policy_only() {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "script run target node is outside member allowed_cluster_ids scope",
                    ));
                }
                policy.require_workspace(Capability::ScriptsRun, WorkspaceRole::Operator)?;
            }
        }
    }
    Ok(ok_json(&req_id, detail))
}

/// `POST /api/v1/automation/scripts/runs/{id}/cancel` (`admin`, HA cross-replica via `TunnelHub`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, run_id = %id))]
pub async fn cancel_script_run(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let target_nodes: Vec<Option<NodeId>> = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM script_runs WHERE id = $1 AND workspace_id = $2")
                .bind(id)
                .bind(ctx.ws.workspace_id.as_uuid())
                .fetch_optional(&mut *rtx)
                .await?;
        if exists.is_none() {
            rtx.commit().await?;
            if !ctx.policy.allows(
                Capability::ScriptsRun,
                PolicyResource::Workspace,
                WorkspaceRole::Admin,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for script run",
                ));
            }
            return Err(AppError::new(ErrorCode::NotFound, "script run not found"));
        }
        let nids: Vec<Option<Uuid>> = sqlx::query_scalar(
            "SELECT node_id FROM script_run_targets \
             WHERE run_id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_all(&mut *rtx)
        .await?;
        rtx.commit().await?;
        nids.into_iter()
            .map(|opt| opt.map(NodeId::from_uuid))
            .collect()
    };
    let some_nids: Vec<NodeId> = target_nodes.iter().flatten().copied().collect();
    let cluster_map = ctx.policy.lookup_node_clusters(&state, &some_nids).await?;
    for node_opt in &target_nodes {
        match node_opt {
            Some(nid) => {
                ctx.policy.require_node(
                    Capability::ScriptsRun,
                    *nid,
                    cluster_map.get(nid).copied().flatten(),
                    WorkspaceRole::Admin,
                )?;
            }
            None => {
                if ctx.policy.allowed_cluster_ids().is_some() && !ctx.policy.is_custom_policy_only()
                {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "script run target node is outside member allowed_cluster_ids scope",
                    ));
                }
                ctx.policy
                    .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
            }
        }
    }
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let status_raw: Option<String> = sqlx::query_scalar(
        "SELECT status FROM script_runs WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(status_raw) = status_raw else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "script run not found"));
    };
    let status: ScriptRunStatus = status_raw.parse()?;
    if status.is_terminal() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("script run is already terminal ({status})"),
        ));
    }

    sqlx::query(
        "UPDATE script_runs SET status = 'cancelled', finished_at = now() WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE script_run_targets SET status = 'cancelled', finished_at = now() \
         WHERE run_id = $1 AND workspace_id = $2 AND status = 'pending'",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    let running_node_uuids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT node_id FROM script_run_targets \
         WHERE run_id = $1 AND workspace_id = $2 AND status = 'running' AND node_id IS NOT NULL",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    recompute_run_summary_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;

    let run_id_str = id.to_string();
    audit_script_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        &ctx,
        false,
        "script.run.cancelled",
        "script_run",
        &run_id_str,
        json!({ "running_targets_signalled": running_node_uuids.len() }),
    )
    .await?;
    tx.commit().await?;

    // Cancel all local target streams for this run and notify peer HA replicas (single call).
    let _ = publish_cancel_job_stream(&state, ctx.ws.workspace_id, id).await;

    let cancel_sem = Arc::new(Semaphore::new(
        state.config.script_runner.fanout_max_concurrency,
    ));
    let mut cancel_set = JoinSet::new();
    for raw_nid in running_node_uuids {
        let state_c = state.clone();
        let sem_c = Arc::clone(&cancel_sem);
        let ws_id = ctx.ws.workspace_id;
        let nid = NodeId::from_uuid(raw_nid);
        cancel_set.spawn(async move {
            let permit = tokio::select! {
                biased;
                () = state_c.shutdown.cancelled() => return,
                res = sem_c.acquire_owned() => match res { Ok(p) => p, Err(_) => return },
            };
            let _permit = permit;
            if let Err(err) = state_c
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    ws_id,
                    nid,
                    AgentCommand::CancelScriptRun { run_id: id },
                    state_c.config.timings.host_ops_rpc_timeout(),
                )
                .await
            {
                tracing::debug!(
                    workspace_id = %ws_id,
                    run_id = %id,
                    node_id = %nid,
                    error = ?err,
                    "best-effort CancelScriptRun RPC returned non-ok"
                );
            }
        });
    }
    while let Some(res) = cancel_set.join_next().await {
        if let Err(err) = res {
            tracing::warn!(run_id = %id, error = %err, "cancel script RPC task panicked");
        }
    }

    Ok(ok_json(
        &ctx.req_id,
        load_script_run_detail_pg(&state, ctx.ws.workspace_id, id).await?,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn dedup_target_nodes_preserves_order_and_enforces_bounds() {
        assert!(dedup_target_nodes(&[]).is_err());
        let (n1, n2) = (NodeId::new_v4(), NodeId::new_v4());
        assert_eq!(dedup_target_nodes(&[n1, n2, n1]).unwrap(), vec![n1, n2]);
        let over: Vec<NodeId> = (0..=MAX_SCRIPT_TARGETS).map(|_| NodeId::new_v4()).collect();
        assert!(dedup_target_nodes(&over).is_err());
    }

    #[test]
    fn validate_script_spec_rejects_empty_nul_oversize_and_out_of_bounds_timeout() {
        assert!(validate_script_spec("echo hi", 60, Some("/tmp")).is_ok());
        assert!(validate_script_spec("   ", 60, None).is_err());
        assert!(validate_script_spec("echo \0hi", 60, None).is_err());
        assert!(validate_script_spec("echo hi", 0, None).is_err());
        assert!(validate_script_spec("echo hi", MAX_SCRIPT_TIMEOUT_SECS + 1, None).is_err());
        assert!(validate_script_spec("echo hi", 60, Some("relative/dir")).is_err());
    }
}
