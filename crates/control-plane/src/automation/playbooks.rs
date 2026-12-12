//! Automation playbooks CRUD & manual trigger handlers (`/api/v1/automation/playbooks*`).

use core::fmt;
use core::str::FromStr;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::k8s_rescue::is_permanently_denied_systemd_unit;
use common::{
    AgentCommand, Capability, DomainError, ErrorCode, NodeId, PageCursor, PlaybookId, PolicyId,
    RuleId, SystemdAction, ValidatedUnitName, WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::AlertSeverity;
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_PLAYBOOK_TRIGGER, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::automation::dispatch::execute_playbook_command;
use crate::automation::load_effective_workspace_policy_in_tx;
use crate::backups::{BackupTriggerKind, next_cron_after, validate_cron_expr};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::hosts::escape_ilike_pattern;
use crate::workloads::rbac_scope::RequestAuditCtx;

/// `GET /api/v1/automation/playbooks` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_playbooks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListPlaybooksQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AutomationRead, WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let trigger_kind = query
        .trigger_kind
        .as_deref()
        .map(str::parse::<PlaybookTriggerKind>)
        .transpose()?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let dec = PageCursor::decode(raw)?;
            let ts = dec.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, dec.id))
        }
        None => None,
    };
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_ilike_pattern);

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());
    if let Some(kind) = trigger_kind {
        qb.push(" AND trigger_kind = ");
        qb.push_bind(kind.as_str());
    }
    if let Some(enabled) = query.enabled {
        qb.push(" AND enabled = ");
        qb.push_bind(enabled);
    }
    if let Some(ref pat) = search {
        qb.push(" AND name ILIKE ");
        qb.push_bind(pat.as_str());
        qb.push(" ESCAPE '\\'");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (created_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_playbook_dto(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|p| {
                PageCursor {
                    ts: Some(p.created_at),
                    sort_key: None,
                    id: p.id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/automation/playbooks/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, playbook_id = %raw_id))]
pub async fn get_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AutomationRead, WorkspaceRole::Viewer)?;
    let playbook_id: PlaybookId = raw_id.parse()?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "automation playbook not found"))?;
    tx.commit().await?;
    Ok(ok_json(&req_id, row_to_playbook_dto(&row)?))
}

/// `POST /api/v1/automation/playbooks` (`admin`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload: Result<Json<CreatePlaybookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AutomationWrite, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let _pre_validated = validate_create_playbook_request_with_default(
        &req,
        state
            .config
            .workspace_defaults
            .playbook_default_cooldown_secs,
    )?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let policy =
        load_effective_workspace_policy_in_tx(&mut tx, &state.config, ws.workspace_id).await?;
    let valid =
        validate_create_playbook_request_with_default(&req, policy.playbook_default_cooldown_secs)?;
    let sql = format!(
        "INSERT INTO automation_playbooks \
         (workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled, next_run_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         RETURNING {PLAYBOOK_COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(ws.workspace_id.as_uuid())
        .bind(&valid.name)
        .bind(valid.trigger_kind.as_str())
        .bind(sqlx::types::Json(&valid.trigger_filter))
        .bind(sqlx::types::Json(&valid.compiled_command))
        .bind(valid.pre_approved)
        .bind(valid.enabled)
        .bind(valid.next_run_at)
        .fetch_one(&mut *tx)
        .await?;

    let dto = row_to_playbook_dto(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "automation.playbook.created",
            target_type: "automation_playbook",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "name": dto.name,
                "trigger_kind": dto.trigger_kind,
                "command_kind": dto.compiled_command.kind_name(),
                "pre_approved": dto.pre_approved,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `PUT /api/v1/automation/playbooks/{id}` (`automation:write` / `admin`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, playbook_id = %raw_id))]
pub async fn update_playbook(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpdatePlaybookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        ..
    } = ctx;
    policy.require_workspace(Capability::AutomationWrite, WorkspaceRole::Admin)?;
    let playbook_id: PlaybookId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let fetch_sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let Some(existing_row) = sqlx::query(&fetch_sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    let cur = row_to_playbook_dto(&existing_row)?;
    let policy =
        load_effective_workspace_policy_in_tx(&mut tx, &state.config, ws.workspace_id).await?;

    let name = validate_playbook_name(req.name.as_deref().unwrap_or(&cur.name))?;
    let trigger_kind = match req.trigger_kind.as_deref() {
        Some(raw) => raw.parse::<PlaybookTriggerKind>()?,
        None => cur.trigger_kind,
    };
    let compiled_command = match req.compiled_command {
        Some(val) => PlaybookCommand::parse_and_validate(&val)?,
        None => cur.compiled_command,
    };
    let merged_filter = req
        .trigger_filter
        .unwrap_or_else(|| cur.trigger_filter.clone());
    let (trigger_filter, computed_next) = validate_trigger_filter_with_default(
        trigger_kind,
        merged_filter,
        req.cron_expr.as_deref(),
        policy.playbook_default_cooldown_secs,
    )?;
    let pre_approved = req.pre_approved.unwrap_or(cur.pre_approved);
    let enabled = req.enabled.unwrap_or(cur.enabled);
    let next_run_at = match trigger_kind {
        PlaybookTriggerKind::Cron => {
            let cron_changed = trigger_filter.get("cron_expr")
                != cur.trigger_filter.get("cron_expr")
                || cur.trigger_kind != PlaybookTriggerKind::Cron
                || (!cur.enabled && enabled);
            if cron_changed || cur.next_run_at.is_none() {
                computed_next
            } else {
                cur.next_run_at
            }
        }
        PlaybookTriggerKind::Incident | PlaybookTriggerKind::NodeOffline => None,
    };

    let update_sql = format!(
        "UPDATE automation_playbooks \
         SET name = $3, trigger_kind = $4, trigger_filter = $5, compiled_command = $6, \
             pre_approved = $7, enabled = $8, next_run_at = $9 \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {PLAYBOOK_COLUMNS}"
    );
    let updated_row = sqlx::query(&update_sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .bind(&name)
        .bind(trigger_kind.as_str())
        .bind(sqlx::types::Json(&trigger_filter))
        .bind(sqlx::types::Json(&compiled_command))
        .bind(pre_approved)
        .bind(enabled)
        .bind(next_run_at)
        .fetch_one(&mut *tx)
        .await?;

    let dto = row_to_playbook_dto(&updated_row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "automation.playbook.updated",
            target_type: "automation_playbook",
            target_id: &dto.id.to_string(),
            metadata: serde_json::json!({
                "enabled": dto.enabled,
                "pre_approved": dto.pre_approved,
                "trigger_kind": dto.trigger_kind,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, dto))
}

/// `DELETE /api/v1/automation/playbooks/{id}` (`admin`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, playbook_id = %raw_id))]
pub async fn delete_playbook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AutomationWrite, WorkspaceRole::Admin)?;
    let playbook_id: PlaybookId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let deleted_name: Option<String> = sqlx::query_scalar(
        "DELETE FROM automation_playbooks WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(playbook_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(name) = deleted_name else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "automation.playbook.deleted",
            target_type: "automation_playbook",
            target_id: &playbook_id.to_string(),
            metadata: serde_json::json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "id": playbook_id, "deleted": true }),
    ))
}

/// `POST /api/v1/automation/playbooks/{id}/trigger` (`automation:write` / `operator+`) — Executes typed command outside DB TX.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, playbook_id = %raw_id))]
pub async fn trigger_playbook(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::AutomationWrite, WorkspaceRole::Operator)?;
    let playbook_id: PlaybookId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let Some(row) = sqlx::query(&sql)
        .bind(playbook_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    let playbook = row_to_playbook_dto(&row)?;
    if !playbook.enabled || !playbook.pre_approved {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "automation playbook must be enabled and pre_approved before triggering",
        ));
    }
    let updated = sqlx::query(
        "UPDATE automation_playbooks SET last_triggered_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND enabled = true AND pre_approved = true",
    )
    .bind(playbook_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "automation playbook must be enabled and pre_approved before triggering",
        ));
    }
    let payload_sha256 =
        canonical_payload_sha256(&serde_json::json!({ "playbook_id": playbook_id }));
    let four_eyes_audit = consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ws.workspace_id,
        auth.user_id,
        ws.role,
        auth.session_id.is_some(),
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_PLAYBOOK_TRIGGER,
        &playbook_id.to_string(),
        &payload_sha256,
        false,
    )
    .await?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    let state_bg = state.clone();
    let ws_id = ws.workspace_id;
    let actor_uid = auth.user_id;
    let req_id_bg = req_id.clone();
    let pb_id = playbook.id;
    let pb_name = playbook.name.clone();
    let pb_cmd = playbook.compiled_command.clone();
    let outcome = tokio::spawn(async move {
        execute_playbook_command(
            &state_bg,
            ws_id,
            Some(actor_uid),
            Some(&req_id_bg),
            ip_addr,
            pb_id,
            &pb_name,
            "manual",
            BackupTriggerKind::Manual,
            &pb_cmd,
        )
        .await
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("playbook trigger task failed: {err}"),
        )
    })??;
    Ok(ok_json(&req_id, outcome))
}

pub const DEFAULT_COOLDOWN_SECS: i32 = 300;
pub const MIN_COOLDOWN_SECS: i32 = 60;
pub const MAX_COOLDOWN_SECS: i32 = 86_400;
const MAX_PLAYBOOK_NAME_LEN: usize = 120;

pub(crate) const PLAYBOOK_COLUMNS: &str = "id, workspace_id, name, trigger_kind, trigger_filter, \
    compiled_command, pre_approved, enabled, next_run_at, locked_until, last_triggered_at, created_at";

/// Trigger classes enforced by `automation_playbooks.trigger_kind` SQL constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookTriggerKind {
    Incident,
    NodeOffline,
    Cron,
}

impl PlaybookTriggerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::NodeOffline => "node_offline",
            Self::Cron => "cron",
        }
    }
}

impl fmt::Display for PlaybookTriggerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PlaybookTriggerKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "incident" => Ok(Self::Incident),
            "node_offline" => Ok(Self::NodeOffline),
            "cron" => Ok(Self::Cron),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid trigger_kind '{other}'; expected incident, node_offline, or cron"),
            )),
        }
    }
}

/// Strictly closed automation command allowlist (`OpenHostPty`, `RunRestore`, `DrainNode`, raw shell impossible).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlaybookCommand {
    RestartContainer {
        node_id: NodeId,
        container_id: String,
    },
    ScaleSwarmService {
        node_id: NodeId,
        service_id: String,
        replicas: u16,
    },
    RunBackup {
        policy_id: PolicyId,
    },
    InspectHost {
        node_id: NodeId,
    },
    ReadJournal {
        node_id: NodeId,
        unit: ValidatedUnitName,
        lines: u16,
    },
    SystemdOp {
        node_id: NodeId,
        unit: ValidatedUnitName,
        action: SystemdAction,
    },
}

impl PlaybookCommand {
    /// Parses untrusted JSON and validates parameters by delegating to `common::AgentCommand::validate`.
    pub fn parse_and_validate(raw: &serde_json::Value) -> Result<Self, AppError> {
        let cmd: Self = serde_json::from_value(raw.clone()).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid compiled_command: {err}"),
            )
        })?;
        cmd.validate()?;
        Ok(cmd)
    }

    pub fn validate(&self) -> Result<(), AppError> {
        match self {
            Self::RestartContainer { container_id, .. } => AgentCommand::RestartContainer {
                container_id: container_id.clone(),
            }
            .validate()?,
            Self::ScaleSwarmService {
                service_id,
                replicas,
                ..
            } => {
                if *replicas > 500 {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "scale_swarm_service replicas must be <= 500",
                    ));
                }
                AgentCommand::ScaleSwarmService {
                    service_id: service_id.clone(),
                    replicas: *replicas,
                }
                .validate()?;
            }
            Self::RunBackup { .. } => {}
            Self::InspectHost { .. } => AgentCommand::InspectHost {}.validate()?,
            Self::ReadJournal { unit, lines, .. } => {
                if !(1..=200).contains(lines) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "read_journal lines must be between 1 and 200",
                    ));
                }
                if is_permanently_denied_systemd_unit(unit) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "systemd unit is permanently denied on the security denylist",
                    ));
                }
                AgentCommand::ReadJournal {
                    unit: unit.clone(),
                    lines: *lines,
                }
                .validate()?;
            }
            Self::SystemdOp { unit, action, .. } => {
                if *action == SystemdAction::Stop {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "playbook systemd_op cannot use stop action",
                    ));
                }
                if is_permanently_denied_systemd_unit(unit) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "systemd unit is permanently denied on the security denylist",
                    ));
                }
                AgentCommand::SystemdOp {
                    unit: unit.clone(),
                    action: *action,
                }
                .validate()?;
            }
        }
        Ok(())
    }

    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::RestartContainer { .. } => "restart_container",
            Self::ScaleSwarmService { .. } => "scale_swarm_service",
            Self::RunBackup { .. } => "run_backup",
            Self::InspectHost { .. } => "inspect_host",
            Self::ReadJournal { .. } => "read_journal",
            Self::SystemdOp { .. } => "systemd_op",
        }
    }

    pub fn target_node_id(&self) -> Option<NodeId> {
        match self {
            Self::RestartContainer { node_id, .. }
            | Self::ScaleSwarmService { node_id, .. }
            | Self::InspectHost { node_id }
            | Self::ReadJournal { node_id, .. }
            | Self::SystemdOp { node_id, .. } => Some(*node_id),
            Self::RunBackup { .. } => None,
        }
    }

    pub fn to_agent_command(&self) -> Option<(NodeId, AgentCommand)> {
        match self {
            Self::RestartContainer {
                node_id,
                container_id,
            } => Some((
                *node_id,
                AgentCommand::RestartContainer {
                    container_id: container_id.clone(),
                },
            )),
            Self::ScaleSwarmService {
                node_id,
                service_id,
                replicas,
            } => Some((
                *node_id,
                AgentCommand::ScaleSwarmService {
                    service_id: service_id.clone(),
                    replicas: *replicas,
                },
            )),
            Self::InspectHost { node_id } => Some((*node_id, AgentCommand::InspectHost {})),
            Self::ReadJournal {
                node_id,
                unit,
                lines,
            } => Some((
                *node_id,
                AgentCommand::ReadJournal {
                    unit: unit.clone(),
                    lines: *lines,
                },
            )),
            Self::SystemdOp {
                node_id,
                unit,
                action,
            } => Some((
                *node_id,
                AgentCommand::SystemdOp {
                    unit: unit.clone(),
                    action: *action,
                },
            )),
            Self::RunBackup { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePlaybookRequest {
    pub name: String,
    pub trigger_kind: String,
    #[serde(default)]
    pub trigger_filter: Option<serde_json::Value>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    pub compiled_command: serde_json::Value,
    #[serde(default)]
    pub pre_approved: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePlaybookRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub trigger_kind: Option<String>,
    #[serde(default)]
    pub trigger_filter: Option<serde_json::Value>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub compiled_command: Option<serde_json::Value>,
    #[serde(default)]
    pub pre_approved: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct ListPlaybooksQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub trigger_kind: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookDto {
    pub id: PlaybookId,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub trigger_kind: PlaybookTriggerKind,
    pub trigger_filter: serde_json::Value,
    pub compiled_command: PlaybookCommand,
    pub pre_approved: bool,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_triggered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ValidatedPlaybookInput {
    pub name: String,
    pub trigger_kind: PlaybookTriggerKind,
    pub trigger_filter: serde_json::Value,
    pub compiled_command: PlaybookCommand,
    pub pre_approved: bool,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
}

pub fn validate_create_playbook_request(
    req: &CreatePlaybookRequest,
) -> Result<ValidatedPlaybookInput, AppError> {
    validate_create_playbook_request_with_default(req, DEFAULT_COOLDOWN_SECS)
}

pub fn validate_create_playbook_request_with_default(
    req: &CreatePlaybookRequest,
    default_cooldown_secs: i32,
) -> Result<ValidatedPlaybookInput, AppError> {
    let name = validate_playbook_name(&req.name)?;
    let trigger_kind: PlaybookTriggerKind = req.trigger_kind.parse()?;
    let compiled_command = PlaybookCommand::parse_and_validate(&req.compiled_command)?;
    let raw_filter = req
        .trigger_filter
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    let (trigger_filter, next_run_at) = validate_trigger_filter_with_default(
        trigger_kind,
        raw_filter,
        req.cron_expr.as_deref(),
        default_cooldown_secs,
    )?;

    Ok(ValidatedPlaybookInput {
        name,
        trigger_kind,
        trigger_filter,
        compiled_command,
        pre_approved: req.pre_approved.unwrap_or(false),
        enabled: req.enabled.unwrap_or(true),
        next_run_at,
    })
}

pub(crate) fn validate_playbook_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_PLAYBOOK_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "playbook name must be 1..=120 non-control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn extract_cooldown_secs_with_default(
    filter: &serde_json::Value,
    default_cooldown_secs: i32,
) -> Result<i32, AppError> {
    let fallback = default_cooldown_secs.clamp(MIN_COOLDOWN_SECS, MAX_COOLDOWN_SECS);
    let Some(obj) = filter.as_object() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trigger_filter must be a JSON object",
        ));
    };
    let Some(val) = obj.get("cooldown_secs") else {
        return Ok(fallback);
    };
    if val.is_null() {
        return Ok(fallback);
    }
    let Some(n) = val.as_i64() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trigger_filter.cooldown_secs must be an integer between 60 and 86400",
        ));
    };
    if !(i64::from(MIN_COOLDOWN_SECS)..=i64::from(MAX_COOLDOWN_SECS)).contains(&n) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "trigger_filter.cooldown_secs must be between {MIN_COOLDOWN_SECS} and {MAX_COOLDOWN_SECS}"
            ),
        ));
    }
    i32::try_from(n).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "trigger_filter.cooldown_secs must be between {MIN_COOLDOWN_SECS} and {MAX_COOLDOWN_SECS}"
            ),
        )
    })
}

pub(crate) fn validate_trigger_filter_with_default(
    trigger_kind: PlaybookTriggerKind,
    raw_filter: serde_json::Value,
    top_level_cron: Option<&str>,
    default_cooldown_secs: i32,
) -> Result<(serde_json::Value, Option<DateTime<Utc>>), AppError> {
    let serde_json::Value::Object(mut map) = raw_filter else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "trigger_filter must be a JSON object",
        ));
    };
    let cooldown = extract_cooldown_secs_with_default(
        &serde_json::Value::Object(map.clone()),
        default_cooldown_secs,
    )?;
    map.insert("cooldown_secs".to_owned(), serde_json::json!(cooldown));

    if let Some(sev_val) = map.get("severity")
        && !sev_val.is_null()
    {
        let raw_sev = sev_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "trigger_filter.severity must be a string",
            )
        })?;
        let _: AlertSeverity = raw_sev.parse()?;
    }
    if let Some(node_val) = map.get("node_id")
        && !node_val.is_null()
    {
        let raw_node = node_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "trigger_filter.node_id must be a UUID string",
            )
        })?;
        let _: NodeId = raw_node.parse()?;
    }
    if let Some(rule_val) = map.get("rule_id")
        && !rule_val.is_null()
    {
        let raw_rule = rule_val.as_str().ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "trigger_filter.rule_id must be a UUID string",
            )
        })?;
        let _: RuleId = raw_rule.parse()?;
    }

    let next_run_at = match trigger_kind {
        PlaybookTriggerKind::Cron => {
            let filter_cron = match map.get("cron_expr") {
                Some(v) if !v.is_null() => Some(
                    v.as_str()
                        .ok_or_else(|| {
                            AppError::new(
                                ErrorCode::InvalidInput,
                                "trigger_filter.cron_expr must be a string",
                            )
                        })?
                        .trim()
                        .to_owned(),
                ),
                _ => None,
            };
            let top_cron = top_level_cron.map(str::trim).filter(|s| !s.is_empty());
            let expr = match (filter_cron.as_deref(), top_cron) {
                (Some(f), Some(t)) if f != t => {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "conflicting cron_expr between top-level field and trigger_filter",
                    ));
                }
                (Some(f), _) => f.to_owned(),
                (None, Some(t)) => t.to_owned(),
                (None, None) => {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "cron playbooks require a 5-field cron_expr in trigger_filter",
                    ));
                }
            };
            validate_cron_expr(&expr)?;
            let next = next_cron_after(&expr, Utc::now())?;
            map.insert("cron_expr".to_owned(), serde_json::Value::String(expr));
            Some(next)
        }
        PlaybookTriggerKind::Incident | PlaybookTriggerKind::NodeOffline => {
            if top_level_cron.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron_expr is only allowed when trigger_kind is 'cron'",
                ));
            }
            None
        }
    };

    Ok((serde_json::Value::Object(map), next_run_at))
}

pub(crate) fn row_to_playbook_dto(row: &sqlx::postgres::PgRow) -> Result<PlaybookDto, AppError> {
    let filter: sqlx::types::Json<serde_json::Value> = row.try_get("trigger_filter")?;
    let cmd_json: sqlx::types::Json<serde_json::Value> = row.try_get("compiled_command")?;
    let compiled_command = PlaybookCommand::parse_and_validate(&cmd_json.0)?;
    Ok(PlaybookDto {
        id: PlaybookId::from_uuid(row.try_get("id")?),
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        trigger_kind: row.try_get::<String, _>("trigger_kind")?.parse()?,
        trigger_filter: filter.0,
        compiled_command,
        pre_approved: row.try_get("pre_approved")?,
        enabled: row.try_get("enabled")?,
        next_run_at: row.try_get("next_run_at")?,
        locked_until: row.try_get("locked_until")?,
        last_triggered_at: row.try_get("last_triggered_at")?,
        created_at: row.try_get("created_at")?,
    })
}
