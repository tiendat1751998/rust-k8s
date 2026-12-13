//! Script template CRUD & cron schedule governance handlers (`/api/v1/automation/scripts/templates*`).

use std::collections::{BTreeSet, HashMap};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::Utc;
use common::{
    Capability, ClusterId, DEFAULT_SCRIPT_TIMEOUT_SECS, ErrorCode, MAX_SCRIPT_TARGETS, NodeId,
    ScriptShellKind, UserId, WorkspaceId, clamp_limit,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use super::scripts::{
    MAX_TEMPLATE_NAME_LEN, PaginationQuery, ScriptTemplateDto, TEMPLATE_COLS, audit_script_in_tx,
    decode_ts_cursor, default_timeout_secs, fetch_ts_paginated_rows, finalize_ts_page,
    row_to_template_dto, validate_label, validate_optional_description,
    validate_optional_working_dir, validate_script_spec,
};
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_SCRIPT_SCHEDULE_MUTATE, GovernanceApprovalAudit,
    build_script_schedule_mutate_approval_payload, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::backups::cron_schedule::{CronSchedule, next_cron_after};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_CRON_EXPR_LEN: usize = 128;

/// Returns `true` when updating a script template requires `Admin` + `StepUpVerified` + `v15` 4-Eyes:
/// toggling `cron_enabled: false -> true`, OR modifying any execution/schedule field while active.
#[allow(clippy::too_many_arguments)]
pub(crate) fn update_requires_schedule_governance(
    existing: &ScriptTemplateDto,
    next_cron_enabled: bool,
    next_shell: ScriptShellKind,
    next_script_body: &str,
    next_timeout_secs: u16,
    next_working_dir: Option<&str>,
    next_cron_expr: Option<&str>,
    next_target_nodes: &[NodeId],
) -> bool {
    if !next_cron_enabled {
        return false;
    }
    !existing.cron_enabled
        || next_shell != existing.shell
        || next_script_body != existing.script_body
        || next_timeout_secs != existing.timeout_secs
        || next_working_dir != existing.working_dir.as_deref()
        || next_cron_expr != existing.cron_expr.as_deref()
        || next_target_nodes != existing.cron_target_node_ids.as_slice()
}

/// Validates an optional 5-field UTC cron expression (`None` when omitted or blank).
pub(crate) fn normalize_optional_cron_expr(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > MAX_CRON_EXPR_LEN || trimmed.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("cron_expr must be 1..={MAX_CRON_EXPR_LEN} printable characters"),
        ));
    }
    let _ = CronSchedule::parse(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

/// Deduplicates `cron_target_node_ids` preserving order and enforcing `<= MAX_SCRIPT_TARGETS` (`1..=50` when enabled).
pub(crate) fn normalize_schedule_target_nodes(
    raw: &[NodeId],
    require_non_empty: bool,
) -> Result<Vec<NodeId>, AppError> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(raw.len().min(MAX_SCRIPT_TARGETS));
    for &nid in raw {
        if seen.insert(nid.as_uuid()) {
            unique.push(nid);
        }
    }
    if unique.len() > MAX_SCRIPT_TARGETS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("cron_target_node_ids cannot exceed {MAX_SCRIPT_TARGETS} unique hosts"),
        ));
    }
    if require_non_empty && unique.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "cron_target_node_ids must contain 1..={MAX_SCRIPT_TARGETS} unique hosts when cron_enabled is true"
            ),
        ));
    }
    Ok(unique)
}

/// Enforces unrestricted `Admin` (`!custom_policy_only`) + `Capability::ScriptsRun` on workspace
/// and every scheduled target node (aligned with `script_scheduler` live actor verification).
pub(crate) async fn ensure_schedule_nodes_authorized(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_ids: &[NodeId],
) -> Result<(), AppError> {
    ctx.policy.require_workspace_admin()?;
    if ctx.policy.is_custom_policy_only() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "scheduled scripts require an unrestricted workspace admin",
        ));
    }
    ctx.policy
        .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let cluster_map = ctx.policy.lookup_node_clusters(state, node_ids).await?;
    for &node_id in node_ids {
        ctx.policy.require_node(
            Capability::ScriptsRun,
            node_id,
            cluster_map.get(&node_id).copied().flatten(),
            WorkspaceRole::Admin,
        )?;
    }
    Ok(())
}

/// Verifies every node ID exists in `nodes` for `workspace_id` inside caller's RLS transaction, and
/// when `require_admin_unrestricted` is true, re-enforces unrestricted `Admin` + per-node
/// `ScriptsRun` against the freshly fetched `(id, cluster_id)` inside the `FOR UPDATE` transaction.
pub(crate) async fn verify_and_authorize_schedule_nodes_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    ctx: &RequestAuditCtx,
    node_ids: &[NodeId],
    require_admin_unrestricted: bool,
) -> Result<(), AppError> {
    if require_admin_unrestricted {
        ctx.policy.require_workspace_admin()?;
        if ctx.policy.is_custom_policy_only() {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "scheduled scripts require an unrestricted workspace admin",
            ));
        }
        ctx.policy
            .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    }
    if node_ids.is_empty() {
        return Ok(());
    }
    let uuids: Vec<Uuid> = node_ids.iter().map(NodeId::as_uuid).collect();
    let rows = sqlx::query(
        "SELECT id, cluster_id FROM nodes WHERE workspace_id = $1 AND id = ANY($2::uuid[])",
    )
    .bind(workspace_id.as_uuid())
    .bind(&uuids)
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() != node_ids.len() {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "one or more cron_target_node_ids do not exist in active workspace",
        ));
    }
    if require_admin_unrestricted {
        let mut cluster_by_id: HashMap<Uuid, Option<ClusterId>> =
            HashMap::with_capacity(rows.len());
        for row in rows {
            let nid: Uuid = row.try_get("id")?;
            let cid = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            cluster_by_id.insert(nid, cid);
        }
        for &node_id in node_ids {
            let cluster_id = cluster_by_id.get(&node_id.as_uuid()).copied().flatten();
            ctx.policy.require_node(
                Capability::ScriptsRun,
                node_id,
                cluster_id,
                WorkspaceRole::Admin,
            )?;
        }
    }
    Ok(())
}

/// Peeks `StepUpVerified` strictly outside write TX for `ACTION_SCRIPT_SCHEDULE_MUTATE` (`v15`).
pub(crate) async fn peek_script_schedule_step_up(
    state: &AppState,
    ctx: &RequestAuditCtx,
    approval_template_id: Uuid,
) -> Result<bool, AppError> {
    let target_binding = approval_template_id.to_string();
    let peek = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_SCRIPT_SCHEDULE_MUTATE, &target_binding)),
    )
    .await?;
    Ok(peek.used_totp)
}

/// Consumes mandatory `v15` 4-Eyes + Step-Up for activating or modifying an active scheduled script.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume_script_schedule_gov_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    approval_template_id: Uuid,
    cron_expr: Option<&str>,
    target_node_ids: &[NodeId],
    script_sha256: &str,
    peeked_totp: bool,
) -> Result<(GovernanceApprovalAudit, bool), AppError> {
    let target_binding = approval_template_id.to_string();
    let payload = build_script_schedule_mutate_approval_payload(
        approval_template_id,
        true,
        cron_expr,
        target_node_ids,
        script_sha256,
    );
    let payload_sha256 = canonical_payload_sha256(&payload);
    let approval_audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_SCRIPT_SCHEDULE_MUTATE,
        &target_binding,
        &payload_sha256,
        peeked_totp,
    )
    .await?;
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_SCRIPT_SCHEDULE_MUTATE, &target_binding)),
    )
    .await?;
    Ok((approval_audit, step_up.used_totp))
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
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub cron_enabled: bool,
    #[serde(default)]
    pub cron_target_node_ids: Vec<NodeId>,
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
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub clear_cron_expr: bool,
    #[serde(default)]
    pub cron_enabled: Option<bool>,
    #[serde(default)]
    pub cron_target_node_ids: Option<Vec<NodeId>>,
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

/// `POST /api/v1/automation/scripts/templates` (`admin`, `256 KiB` limit; `cron_enabled=true` requires `StepUpVerified` + `v15` 4-Eyes).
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
    let cron_expr = normalize_optional_cron_expr(req.cron_expr.as_deref())?;
    let cron_target_node_ids =
        normalize_schedule_target_nodes(&req.cron_target_node_ids, req.cron_enabled)?;
    let next_run_at = if req.cron_enabled {
        let expr = cron_expr.as_deref().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "cron_expr is required when cron_enabled is true",
            )
        })?;
        Some(next_cron_after(expr, Utc::now())?)
    } else {
        None
    };

    let peeked_totp = if req.cron_enabled {
        ensure_schedule_nodes_authorized(&state, &ctx, &cron_target_node_ids).await?;
        peek_script_schedule_step_up(&state, &ctx, Uuid::nil()).await?
    } else {
        false
    };

    let script_sha256 = hex::encode(Sha256::digest(req.script_body.as_bytes()));
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    verify_and_authorize_schedule_nodes_in_tx(
        &mut tx,
        ctx.ws.workspace_id,
        &ctx,
        &cron_target_node_ids,
        req.cron_enabled,
    )
    .await?;
    let (four_eyes_audit, step_up_used) = if req.cron_enabled {
        let (audit, used) = consume_script_schedule_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            Uuid::nil(),
            cron_expr.as_deref(),
            &cron_target_node_ids,
            &script_sha256,
            peeked_totp,
        )
        .await?;
        (Some(audit), used)
    } else {
        (None, false)
    };
    let schedule_actor_id = req.cron_enabled.then_some(ctx.auth.user_id.as_uuid());
    let target_uuids: Vec<Uuid> = cron_target_node_ids.iter().map(NodeId::as_uuid).collect();
    let sql = format!(
        "INSERT INTO script_templates \
         (workspace_id, name, description, shell, script_body, timeout_secs, working_dir, \
          created_by, cron_expr, cron_enabled, cron_target_node_ids, schedule_actor_id, next_run_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING {TEMPLATE_COLS}"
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
        .bind(&cron_expr)
        .bind(req.cron_enabled)
        .bind(&target_uuids)
        .bind(schedule_actor_id)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await?;
    let dto = row_to_template_dto(&row)?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    let tid = dto.id.to_string();
    audit_script_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        &ctx,
        step_up_used,
        "script.template.created",
        "script_template",
        &tid,
        json!({
            "name": dto.name,
            "shell": dto.shell.as_str(),
            "timeout_secs": dto.timeout_secs,
            "script_sha256": script_sha256,
            "cron_enabled": dto.cron_enabled,
            "cron_expr": dto.cron_expr,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/automation/scripts/templates/{id}` (`admin`, `256 KiB` limit; activating or mutating an active schedule requires `StepUpVerified` + `v15` 4-Eyes).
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

    // Short read peek outside write TX so Step-Up peek & node cluster lookup never hold row locks.
    let pre_existing = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let sel = format!(
            "SELECT {TEMPLATE_COLS} FROM script_templates WHERE id = $1 AND workspace_id = $2"
        );
        let row = sqlx::query(&sel)
            .bind(id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *rtx)
            .await?;
        rtx.commit().await?;
        let row =
            row.ok_or_else(|| AppError::new(ErrorCode::NotFound, "script template not found"))?;
        row_to_template_dto(&row)?
    };
    let pre_shell = req.shell.unwrap_or(pre_existing.shell);
    let pre_body = req
        .script_body
        .as_deref()
        .unwrap_or(&pre_existing.script_body);
    let pre_timeout = req.timeout_secs.unwrap_or(pre_existing.timeout_secs);
    let pre_wdir = if req.clear_working_dir {
        None
    } else if let Some(ref r) = req.working_dir {
        validate_optional_working_dir(Some(r))?
    } else {
        pre_existing.working_dir.clone()
    };
    let pre_cron_expr = if req.clear_cron_expr {
        None
    } else if let Some(ref r) = req.cron_expr {
        normalize_optional_cron_expr(Some(r))?
    } else {
        pre_existing.cron_expr.clone()
    };
    let pre_cron_enabled = req.cron_enabled.unwrap_or(pre_existing.cron_enabled);
    let pre_targets = match req.cron_target_node_ids.as_deref() {
        Some(list) => normalize_schedule_target_nodes(list, pre_cron_enabled)?,
        None => {
            normalize_schedule_target_nodes(&pre_existing.cron_target_node_ids, pre_cron_enabled)?
        }
    };
    let pre_needs_gov = update_requires_schedule_governance(
        &pre_existing,
        pre_cron_enabled,
        pre_shell,
        pre_body,
        pre_timeout,
        pre_wdir.as_deref(),
        pre_cron_expr.as_deref(),
        &pre_targets,
    );
    let peeked_totp = if pre_needs_gov {
        ensure_schedule_nodes_authorized(&state, &ctx, &pre_targets).await?;
        peek_script_schedule_step_up(&state, &ctx, id).await?
    } else {
        false
    };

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
        None => existing.name.clone(),
    };
    let description = if req.clear_description {
        None
    } else if let Some(ref r) = req.description {
        validate_optional_description(Some(r))?
    } else {
        existing.description.clone()
    };
    let shell = req.shell.unwrap_or(existing.shell);
    let script_body = req
        .script_body
        .unwrap_or_else(|| existing.script_body.clone());
    let timeout_secs = req.timeout_secs.unwrap_or(existing.timeout_secs);
    let working_dir = if req.clear_working_dir {
        None
    } else if let Some(ref r) = req.working_dir {
        validate_optional_working_dir(Some(r))?
    } else {
        existing.working_dir.clone()
    };
    validate_script_spec(&script_body, timeout_secs, working_dir.as_deref())?;

    let cron_expr = if req.clear_cron_expr {
        None
    } else if let Some(ref r) = req.cron_expr {
        normalize_optional_cron_expr(Some(r))?
    } else {
        existing.cron_expr.clone()
    };
    let cron_enabled = req.cron_enabled.unwrap_or(existing.cron_enabled);
    let cron_target_node_ids = match req.cron_target_node_ids.as_deref() {
        Some(list) => normalize_schedule_target_nodes(list, cron_enabled)?,
        None => normalize_schedule_target_nodes(&existing.cron_target_node_ids, cron_enabled)?,
    };

    let script_sha256 = hex::encode(Sha256::digest(script_body.as_bytes()));
    let needs_gov = update_requires_schedule_governance(
        &existing,
        cron_enabled,
        shell,
        &script_body,
        timeout_secs,
        working_dir.as_deref(),
        cron_expr.as_deref(),
        &cron_target_node_ids,
    );
    verify_and_authorize_schedule_nodes_in_tx(
        &mut tx,
        ctx.ws.workspace_id,
        &ctx,
        &cron_target_node_ids,
        needs_gov,
    )
    .await?;
    let (four_eyes_audit, step_up_used, schedule_actor_id, next_run_at) = if needs_gov {
        let expr = cron_expr.as_deref().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "cron_expr is required when cron_enabled is true",
            )
        })?;
        let next_run = next_cron_after(expr, Utc::now())?;
        let (audit, used) = consume_script_schedule_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            id,
            Some(expr),
            &cron_target_node_ids,
            &script_sha256,
            peeked_totp,
        )
        .await?;
        (
            Some(audit),
            used,
            Some(ctx.auth.user_id.as_uuid()),
            Some(next_run),
        )
    } else if !cron_enabled {
        (
            None,
            false,
            existing.schedule_actor_id.as_ref().map(UserId::as_uuid),
            None,
        )
    } else {
        (
            None,
            false,
            existing.schedule_actor_id.as_ref().map(UserId::as_uuid),
            existing.next_run_at,
        )
    };
    let target_uuids: Vec<Uuid> = cron_target_node_ids.iter().map(NodeId::as_uuid).collect();
    let clear_lock = needs_gov || !cron_enabled;

    let upd = format!(
        "UPDATE script_templates SET name = $3, description = $4, shell = $5, script_body = $6, \
         timeout_secs = $7, working_dir = $8, cron_expr = $9, cron_enabled = $10, \
         cron_target_node_ids = $11, schedule_actor_id = $12, next_run_at = $13, \
         locked_until = CASE WHEN $14 THEN NULL ELSE locked_until END, updated_at = now() \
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
        .bind(&cron_expr)
        .bind(cron_enabled)
        .bind(&target_uuids)
        .bind(schedule_actor_id)
        .bind(next_run_at)
        .bind(clear_lock)
        .fetch_one(&mut *tx)
        .await?;
    let dto = row_to_template_dto(&row)?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    let tid = dto.id.to_string();
    audit_script_in_tx(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        &ctx,
        step_up_used,
        "script.template.updated",
        "script_template",
        &tid,
        json!({
            "name": dto.name,
            "shell": dto.shell.as_str(),
            "timeout_secs": dto.timeout_secs,
            "script_sha256": script_sha256,
            "cron_enabled": dto.cron_enabled,
            "cron_expr": dto.cron_expr,
        }),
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
