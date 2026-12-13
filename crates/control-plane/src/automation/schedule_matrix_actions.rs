//! Stage 9 M9.5 Interactive Fleet Schedule Matrix Actions
//! (`POST /api/v1/automation/schedules/{source_kind}/{id}/{action}`).
//!
//! Enforces closed-enum `ScheduleMatrixAction::{Pause, Resume, Trigger}`, per-kind IAM
//! `Capability` + scoped `PolicyResource`, single-row workspace RLS transactions, `v15` 4-Eyes +
//! Step-Up on `scheduled_script` `resume`, `ACTION_SCRIPT_RUN` delegation on `scheduled_script`
//! `trigger`, and immutable `audit_events`.

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    BackupDriver, Capability, ClusterId, ErrorCode, NodeId, PlaybookId, PolicyId, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_ETCD_POLICY_MUTATE, ACTION_PLAYBOOK_TRIGGER, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyResource;
use crate::auth::rbac::{StepUpVerified, WorkspaceRole};
use crate::automation::dispatch::execute_playbook_command;
use crate::automation::playbooks::{
    PLAYBOOK_COLUMNS, PlaybookCommand, PlaybookTriggerKind, row_to_playbook_dto,
};
use crate::automation::schedule_matrix::ScheduleSourceKind;
use crate::automation::script_templates::{
    consume_script_schedule_gov_in_tx, ensure_schedule_nodes_authorized,
    normalize_optional_cron_expr, normalize_schedule_target_nodes, peek_script_schedule_step_up,
    verify_and_authorize_schedule_nodes_in_tx,
};
use crate::automation::scripts::{
    RunScriptRequest, TEMPLATE_COLS, execute_script_run_request, row_to_template_dto,
};
use crate::backups::policies::{
    POLICY_COLUMNS, consume_etcd_policy_gov_for_fields_in_tx, require_unrestricted_etcd_admin,
    row_to_policy_dto,
};
use crate::backups::runs::dispatch_backup_policy;
use crate::backups::{BackupTriggerKind, next_cron_after, parse_driver};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_DELEGATED_RESPONSE_BYTES: usize = 256 * 1024;

/// Closed domain enum for interactive Fleet Schedule Matrix row mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMatrixAction {
    Pause,
    Resume,
    Trigger,
}

impl ScheduleMatrixAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Trigger => "trigger",
        }
    }

    pub fn parse_path_str(raw: &str) -> Result<Self, AppError> {
        match raw.trim() {
            "pause" => Ok(Self::Pause),
            "resume" => Ok(Self::Resume),
            "trigger" => Ok(Self::Trigger),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "invalid schedule matrix action '{other}' (expected pause, resume, or trigger)"
                ),
            )),
        }
    }
}

/// Unified response envelope returned by `POST /api/v1/automation/schedules/{source_kind}/{id}/{action}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleMatrixActionResponse {
    pub source_kind: ScheduleSourceKind,
    pub id: String,
    pub action: ScheduleMatrixAction,
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

/// `POST /api/v1/automation/schedules/{source_kind}/{id}/{action}` — Interactive Fleet Schedule Matrix mutation.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, source_kind = %raw_kind, target_id = %raw_id, action = %raw_action))]
pub async fn execute_schedule_matrix_action(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_kind, raw_id, raw_action)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, AppError> {
    let source_kind = ScheduleSourceKind::parse_path_str(&raw_kind)?;
    let action = ScheduleMatrixAction::parse_path_str(&raw_action)?;

    let response = match source_kind {
        ScheduleSourceKind::BackupPolicy => {
            handle_backup_policy_action(&state, &ctx, &raw_id, action).await?
        }
        ScheduleSourceKind::CronPlaybook => {
            handle_playbook_action(&state, &ctx, &raw_id, action).await?
        }
        ScheduleSourceKind::UptimeProbe => {
            handle_uptime_probe_action(&state, &ctx, &raw_id, action).await?
        }
        ScheduleSourceKind::ScheduledScript => {
            handle_scheduled_script_action(&state, &ctx, &raw_id, action).await?
        }
        ScheduleSourceKind::HostCron => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "host_cron schedules cannot be mutated via schedule matrix; manage via host sysops cron endpoints",
            ));
        }
    };

    Ok(ok_json(&ctx.req_id, response))
}

async fn lookup_single_node_cluster(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
) -> Result<Option<ClusterId>, AppError> {
    let map = ctx.policy.lookup_node_clusters(state, &[node_id]).await?;
    Ok(map.get(&node_id).copied().flatten())
}

async fn lookup_node_cluster_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<Option<ClusterId>, AppError> {
    let cid: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    Ok(cid.flatten().map(ClusterId::from_uuid))
}

/// Resolves the concrete target `(NodeId, Option<ClusterId>)` for ANY `PlaybookCommand`, including
/// `PlaybookCommand::RunBackup { policy_id }` via `backup_policies.node_id` (fail-closed if missing;
/// NEVER falls back to `PolicyResource::Workspace`).
async fn resolve_playbook_target_node_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    cmd: &PlaybookCommand,
    ctx: &RequestAuditCtx,
    min_role: WorkspaceRole,
) -> Result<(NodeId, Option<ClusterId>), AppError> {
    match cmd {
        PlaybookCommand::RunBackup { policy_id } => {
            let row = sqlx::query(
                "SELECT bp.node_id, n.cluster_id \
                 FROM backup_policies bp \
                 LEFT JOIN nodes n ON n.workspace_id = bp.workspace_id AND n.id = bp.node_id \
                 WHERE bp.id = $1 AND bp.workspace_id = $2",
            )
            .bind(policy_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
            let Some(row) = row else {
                if !ctx.policy.allows(
                    Capability::AutomationWrite,
                    PolicyResource::Workspace,
                    min_role,
                ) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "insufficient permissions for automation playbook",
                    ));
                }
                return Err(AppError::new(
                    ErrorCode::NotFound,
                    "backup policy referenced by automation playbook not found",
                ));
            };
            let nid = NodeId::from_uuid(row.try_get::<Uuid, _>("node_id")?);
            let cid = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            Ok((nid, cid))
        }
        other => {
            let nid = other.target_node_id().ok_or_else(|| {
                AppError::new(
                    ErrorCode::Forbidden,
                    "unable to resolve target node for automation playbook",
                )
            })?;
            let cid = lookup_node_cluster_in_tx(tx, workspace_id, nid).await?;
            Ok((nid, cid))
        }
    }
}

async fn handle_backup_policy_action(
    state: &AppState,
    ctx: &RequestAuditCtx,
    raw_id: &str,
    action: ScheduleMatrixAction,
) -> Result<ScheduleMatrixActionResponse, AppError> {
    let min_role = match action {
        ScheduleMatrixAction::Pause | ScheduleMatrixAction::Resume => WorkspaceRole::Admin,
        ScheduleMatrixAction::Trigger => WorkspaceRole::Operator,
    };
    ctx.policy
        .require_any_scope(Capability::BackupsWrite, min_role)?;
    let policy_id: PolicyId = raw_id.parse()?;

    let (node_id, pre_driver, enabled, next_run_at) = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT node_id, driver, enabled, next_run_at \
             FROM backup_policies WHERE id = $1 AND workspace_id = $2",
        )
        .bind(policy_id.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *rtx)
        .await?;
        rtx.commit().await?;
        let Some(row) = row else {
            if !ctx.policy.allows(
                Capability::BackupsWrite,
                PolicyResource::Workspace,
                min_role,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for backup policy",
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "backup policy not found",
            ));
        };
        (
            NodeId::from_uuid(row.try_get::<Uuid, _>("node_id")?),
            parse_driver(&row.try_get::<String, _>("driver")?)?,
            row.try_get::<bool, _>("enabled")?,
            row.try_get::<DateTime<Utc>, _>("next_run_at")?,
        )
    };
    let cluster_id = lookup_single_node_cluster(state, ctx, node_id).await?;
    ctx.policy
        .require_node(Capability::BackupsWrite, node_id, cluster_id, min_role)?;

    match action {
        ScheduleMatrixAction::Pause | ScheduleMatrixAction::Resume => {
            let policy_target = policy_id.to_string();
            let peeked_totp = if pre_driver == BackupDriver::Etcd {
                require_unrestricted_etcd_admin(&ctx.policy)?;
                StepUpVerified::peek_with_governance(
                    state,
                    &ctx.headers,
                    &ctx.auth,
                    ctx.ws,
                    Some((ACTION_BACKUP_ETCD_POLICY_MUTATE, &policy_target)),
                )
                .await?
                .used_totp
            } else {
                false
            };

            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let lock_sql = format!(
                "SELECT {POLICY_COLUMNS} FROM backup_policies \
                 WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
            );
            let Some(locked_row) = sqlx::query(&lock_sql)
                .bind(policy_id.as_uuid())
                .bind(ctx.ws.workspace_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await?
            else {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::NotFound,
                    "backup policy not found",
                ));
            };
            let locked = row_to_policy_dto(&locked_row)?;
            let locked_cluster =
                lookup_node_cluster_in_tx(&mut tx, ctx.ws.workspace_id, locked.node_id).await?;
            ctx.policy.require_node(
                Capability::BackupsWrite,
                locked.node_id,
                locked_cluster,
                WorkspaceRole::Admin,
            )?;

            // Close BackupDriver::Etcd governance bypass on BOTH Pause and Resume.
            let (four_eyes_audit, step_up_used) = if locked.driver == BackupDriver::Etcd {
                require_unrestricted_etcd_admin(&ctx.policy)?;
                let (audit, used) = consume_etcd_policy_gov_for_fields_in_tx(
                    &mut tx,
                    state,
                    ctx,
                    locked.node_id,
                    Some(policy_id),
                    &locked.name,
                    &locked.target_path_or_db,
                    &locked.secret_ref,
                    &locked.x25519_public_key,
                    locked.dest_kind,
                    &locked.dest_uri,
                    &locked.cron_expr,
                    peeked_totp,
                )
                .await?;
                (Some(audit), used)
            } else {
                (None, false)
            };

            let (next_enabled, resp_next_run, audit_action, audit_meta) =
                if action == ScheduleMatrixAction::Resume {
                    let computed_next = next_cron_after(&locked.cron_expr, Utc::now())?;
                    sqlx::query(
                        "UPDATE backup_policies SET enabled = true, next_run_at = $3 \
                         WHERE id = $1 AND workspace_id = $2",
                    )
                    .bind(policy_id.as_uuid())
                    .bind(ctx.ws.workspace_id.as_uuid())
                    .bind(computed_next)
                    .execute(&mut *tx)
                    .await?;
                    (
                        true,
                        Some(computed_next),
                        "automation.schedule.resumed",
                        json!({
                            "source_kind": "backup_policy",
                            "node_id": locked.node_id,
                            "driver": locked.driver,
                            "next_run_at": computed_next,
                        }),
                    )
                } else {
                    sqlx::query(
                        "UPDATE backup_policies SET enabled = false \
                         WHERE id = $1 AND workspace_id = $2",
                    )
                    .bind(policy_id.as_uuid())
                    .bind(ctx.ws.workspace_id.as_uuid())
                    .execute(&mut *tx)
                    .await?;
                    (
                        false,
                        None,
                        "automation.schedule.paused",
                        json!({
                            "source_kind": "backup_policy",
                            "node_id": locked.node_id,
                            "driver": locked.driver,
                        }),
                    )
                };

            if let Some(audit) = four_eyes_audit {
                audit
                    .record(&mut tx, state.audit_chain_key.as_bytes())
                    .await?;
            }
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                step_up_used,
                audit_action,
                "backup_policy",
                &policy_id.to_string(),
                audit_meta,
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::BackupPolicy,
                id: policy_id.to_string(),
                action,
                enabled: next_enabled,
                next_run_at: resp_next_run,
                detail: None,
            })
        }
        ScheduleMatrixAction::Trigger => {
            let run = dispatch_backup_policy(
                state,
                ctx.ws.workspace_id,
                Some(ctx.auth.user_id),
                Some(&ctx.req_id),
                ctx.ip_addr,
                policy_id,
                BackupTriggerKind::Manual,
            )
            .await?;
            let detail = serde_json::to_value(run).ok();
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::BackupPolicy,
                id: policy_id.to_string(),
                action,
                enabled,
                next_run_at: enabled.then_some(next_run_at),
                detail,
            })
        }
    }
}

async fn handle_playbook_action(
    state: &AppState,
    ctx: &RequestAuditCtx,
    raw_id: &str,
    action: ScheduleMatrixAction,
) -> Result<ScheduleMatrixActionResponse, AppError> {
    let min_role = match action {
        ScheduleMatrixAction::Pause | ScheduleMatrixAction::Resume => WorkspaceRole::Admin,
        ScheduleMatrixAction::Trigger => WorkspaceRole::Operator,
    };
    ctx.policy
        .require_any_scope(Capability::AutomationWrite, min_role)?;
    let playbook_id: PlaybookId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked_sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks \
         WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let Some(locked_row) = sqlx::query(&locked_sql)
        .bind(playbook_id.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.rollback().await?;
        if !ctx.policy.allows(
            Capability::AutomationWrite,
            PolicyResource::Workspace,
            min_role,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for automation playbook",
            ));
        }
        return Err(AppError::new(
            ErrorCode::NotFound,
            "automation playbook not found",
        ));
    };
    let locked = row_to_playbook_dto(&locked_row)?;
    let (target_nid, target_cid) = resolve_playbook_target_node_in_tx(
        &mut tx,
        ctx.ws.workspace_id,
        &locked.compiled_command,
        ctx,
        min_role,
    )
    .await?;
    ctx.policy.require_node(
        Capability::AutomationWrite,
        target_nid,
        target_cid,
        min_role,
    )?;

    match action {
        ScheduleMatrixAction::Pause => {
            if locked.trigger_kind != PlaybookTriggerKind::Cron {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "only cron playbooks can be paused via the schedule matrix",
                ));
            }
            sqlx::query(
                "UPDATE automation_playbooks SET enabled = false \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(playbook_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .execute(&mut *tx)
            .await?;
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                false,
                "automation.schedule.paused",
                "automation_playbook",
                &playbook_id.to_string(),
                json!({
                    "source_kind": "cron_playbook",
                    "name": locked.name,
                    "node_id": target_nid,
                }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::CronPlaybook,
                id: playbook_id.to_string(),
                action,
                enabled: false,
                next_run_at: None,
                detail: None,
            })
        }
        ScheduleMatrixAction::Resume => {
            if locked.trigger_kind != PlaybookTriggerKind::Cron {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "only cron playbooks can be resumed via the schedule matrix",
                ));
            }
            let expr = locked
                .trigger_filter
                .get("cron_expr")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "cron playbook is missing trigger_filter.cron_expr",
                    )
                })?;
            let next_run_at = Some(next_cron_after(expr, Utc::now())?);
            sqlx::query(
                "UPDATE automation_playbooks SET enabled = true, next_run_at = $3 \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(playbook_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .bind(next_run_at)
            .execute(&mut *tx)
            .await?;
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                false,
                "automation.schedule.resumed",
                "automation_playbook",
                &playbook_id.to_string(),
                json!({
                    "source_kind": "cron_playbook",
                    "name": locked.name,
                    "node_id": target_nid,
                    "next_run_at": next_run_at,
                }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::CronPlaybook,
                id: playbook_id.to_string(),
                action,
                enabled: true,
                next_run_at,
                detail: None,
            })
        }
        ScheduleMatrixAction::Trigger => {
            if !locked.enabled || !locked.pre_approved {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "automation playbook must be enabled and pre_approved before triggering",
                ));
            }
            sqlx::query(
                "UPDATE automation_playbooks SET last_triggered_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(playbook_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .execute(&mut *tx)
            .await?;
            let payload_sha256 = canonical_payload_sha256(&json!({ "playbook_id": playbook_id }));
            let four_eyes_audit = consume_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                state,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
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

            // Detach execution so client disconnect never cancels mid-flight RPC or audit completion.
            let state_bg = state.clone();
            let ws_id = ctx.ws.workspace_id;
            let actor_uid = ctx.auth.user_id;
            let req_id_bg = ctx.req_id.clone();
            let ip_addr = ctx.ip_addr;
            let pb_id = locked.id;
            let pb_name = locked.name.clone();
            let pb_cmd = locked.compiled_command.clone();
            let outcome = tokio::spawn(async move {
                execute_playbook_command(
                    &state_bg,
                    ws_id,
                    Some(actor_uid),
                    Some(&req_id_bg),
                    ip_addr,
                    pb_id,
                    &pb_name,
                    "schedule_matrix",
                    BackupTriggerKind::Manual,
                    &pb_cmd,
                )
                .await
            })
            .await
            .map_err(|err| {
                AppError::new(
                    ErrorCode::InternalError,
                    format!("schedule matrix playbook trigger task failed: {err}"),
                )
            })??;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::CronPlaybook,
                id: playbook_id.to_string(),
                action,
                enabled: locked.enabled,
                next_run_at: locked.next_run_at,
                detail: serde_json::to_value(outcome).ok(),
            })
        }
    }
}

async fn handle_uptime_probe_action(
    state: &AppState,
    ctx: &RequestAuditCtx,
    raw_id: &str,
    action: ScheduleMatrixAction,
) -> Result<ScheduleMatrixActionResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;
    let probe_id = Uuid::parse_str(raw_id.trim())
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid uptime probe UUID"))?;

    match action {
        ScheduleMatrixAction::Pause => {
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let name: Option<String> = sqlx::query_scalar(
                "UPDATE http_uptime_probes SET enabled = false, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2 RETURNING name",
            )
            .bind(probe_id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            let Some(name) = name else {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::NotFound,
                    "http uptime probe not found",
                ));
            };
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                false,
                "automation.schedule.paused",
                "http_uptime_probe",
                &probe_id.to_string(),
                json!({ "source_kind": "uptime_probe", "name": name }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::UptimeProbe,
                id: probe_id.to_string(),
                action,
                enabled: false,
                next_run_at: None,
                detail: None,
            })
        }
        ScheduleMatrixAction::Resume => {
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let row = sqlx::query(
                "UPDATE http_uptime_probes SET enabled = true, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2 \
                 RETURNING name, interval_secs, last_checked_at",
            )
            .bind(probe_id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::NotFound,
                    "http uptime probe not found",
                ));
            };
            let name: String = row.try_get("name")?;
            let interval_secs: i32 = row.try_get("interval_secs")?;
            let last_checked_at: Option<DateTime<Utc>> = row.try_get("last_checked_at")?;
            let next_run_at = Some(
                last_checked_at
                    .map(|ts| ts + ChronoDuration::seconds(i64::from(interval_secs.max(1))))
                    .unwrap_or_else(Utc::now),
            );
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                false,
                "automation.schedule.resumed",
                "http_uptime_probe",
                &probe_id.to_string(),
                json!({ "source_kind": "uptime_probe", "name": name }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::UptimeProbe,
                id: probe_id.to_string(),
                action,
                enabled: true,
                next_run_at,
                detail: None,
            })
        }
        ScheduleMatrixAction::Trigger => {
            let delegated = crate::alerts::uptime_probes::run_uptime_probe_now(
                State(state.clone()),
                ctx.req_id.clone(),
                ctx.auth.clone(),
                ctx.ws,
                ctx.policy.clone(),
                Path(probe_id),
            )
            .await?
            .into_response();
            let raw_bytes =
                axum::body::to_bytes(delegated.into_body(), MAX_DELEGATED_RESPONSE_BYTES)
                    .await
                    .map_err(|err| {
                        AppError::new(
                            ErrorCode::InternalError,
                            format!("reading delegated uptime probe response: {err}"),
                        )
                    })?;
            let env_val: Value = serde_json::from_slice(&raw_bytes).unwrap_or_else(|_| json!({}));
            let detail = env_val.get("data").cloned();
            let enabled = detail
                .as_ref()
                .and_then(|d| d.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                false,
                "automation.schedule.triggered",
                "http_uptime_probe",
                &probe_id.to_string(),
                json!({ "source_kind": "uptime_probe" }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::UptimeProbe,
                id: probe_id.to_string(),
                action,
                enabled,
                next_run_at: None,
                detail,
            })
        }
    }
}

async fn handle_scheduled_script_action(
    state: &AppState,
    ctx: &RequestAuditCtx,
    raw_id: &str,
    action: ScheduleMatrixAction,
) -> Result<ScheduleMatrixActionResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    let template_id = Uuid::parse_str(raw_id.trim())
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid script template UUID"))?;

    let template = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let sel = format!(
            "SELECT {TEMPLATE_COLS} FROM script_templates WHERE id = $1 AND workspace_id = $2"
        );
        let row = sqlx::query(&sel)
            .bind(template_id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *rtx)
            .await?;
        rtx.commit().await?;
        let Some(row) = row else {
            if !ctx.policy.allows(
                Capability::ScriptsRun,
                PolicyResource::Workspace,
                WorkspaceRole::Admin,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for scheduled script",
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "script template not found",
            ));
        };
        row_to_template_dto(&row)?
    };

    if template.cron_target_node_ids.is_empty() {
        ctx.policy
            .require_workspace(Capability::ScriptsRun, WorkspaceRole::Admin)?;
    } else {
        let cluster_map = ctx
            .policy
            .lookup_node_clusters(state, &template.cron_target_node_ids)
            .await?;
        for &nid in &template.cron_target_node_ids {
            ctx.policy.require_node(
                Capability::ScriptsRun,
                nid,
                cluster_map.get(&nid).copied().flatten(),
                WorkspaceRole::Admin,
            )?;
        }
    }

    match action {
        ScheduleMatrixAction::Pause => {
            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let res = sqlx::query(
                "UPDATE script_templates \
                 SET cron_enabled = FALSE, next_run_at = NULL, locked_until = NULL, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(template_id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() == 0 {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::NotFound,
                    "script template not found",
                ));
            }
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                false,
                "automation.schedule.paused",
                "script_template",
                &template_id.to_string(),
                json!({ "source_kind": "scheduled_script", "name": template.name }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::ScheduledScript,
                id: template_id.to_string(),
                action,
                enabled: false,
                next_run_at: None,
                detail: None,
            })
        }
        ScheduleMatrixAction::Resume => {
            let targets = normalize_schedule_target_nodes(&template.cron_target_node_ids, true)?;
            ensure_schedule_nodes_authorized(state, ctx, &targets).await?;
            let _ = normalize_optional_cron_expr(template.cron_expr.as_deref())?.ok_or_else(
                || {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "script template has no cron_expr configured; set cron_expr before resuming",
                    )
                },
            )?;
            let peeked_totp = peek_script_schedule_step_up(state, ctx, template_id).await?;

            let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
            let sel = format!(
                "SELECT {TEMPLATE_COLS} FROM script_templates \
                 WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
            );
            let locked = row_to_template_dto(
                &sqlx::query(&sel)
                    .bind(template_id)
                    .bind(ctx.ws.workspace_id.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| {
                        AppError::new(ErrorCode::NotFound, "script template not found")
                    })?,
            )?;
            let locked_targets =
                normalize_schedule_target_nodes(&locked.cron_target_node_ids, true)?;
            verify_and_authorize_schedule_nodes_in_tx(
                &mut tx,
                ctx.ws.workspace_id,
                ctx,
                &locked_targets,
                true,
            )
            .await?;
            let locked_expr = normalize_optional_cron_expr(locked.cron_expr.as_deref())?
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "script template has no cron_expr configured; set cron_expr before resuming",
                    )
                })?;
            let next_run_at = next_cron_after(&locked_expr, Utc::now())?;
            let script_sha256 = hex::encode(Sha256::digest(locked.script_body.as_bytes()));
            let (approval_audit, step_up_used) = consume_script_schedule_gov_in_tx(
                &mut tx,
                state,
                ctx,
                template_id,
                Some(&locked_expr),
                &locked_targets,
                &script_sha256,
                peeked_totp,
            )
            .await?;

            sqlx::query(
                "UPDATE script_templates \
                 SET cron_enabled = TRUE, schedule_actor_id = $3, next_run_at = $4, \
                     locked_until = NULL, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(template_id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .bind(ctx.auth.user_id.as_uuid())
            .bind(next_run_at)
            .execute(&mut *tx)
            .await?;
            approval_audit
                .record(&mut tx, state.audit_chain_key.as_bytes())
                .await?;
            record_schedule_audit_in_tx(
                &mut tx,
                state,
                ctx,
                step_up_used,
                "automation.schedule.resumed",
                "script_template",
                &template_id.to_string(),
                json!({
                    "source_kind": "scheduled_script",
                    "name": locked.name,
                    "cron_expr": locked_expr,
                    "next_run_at": next_run_at,
                }),
            )
            .await?;
            tx.commit().await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::ScheduledScript,
                id: template_id.to_string(),
                action,
                enabled: true,
                next_run_at: Some(next_run_at),
                detail: None,
            })
        }
        ScheduleMatrixAction::Trigger => {
            let targets = normalize_schedule_target_nodes(&template.cron_target_node_ids, true)?;
            let run_detail = execute_script_run_request(
                state,
                ctx,
                RunScriptRequest {
                    template_id: Some(template_id),
                    name: None,
                    shell: None,
                    script_body: None,
                    timeout_secs: None,
                    working_dir: None,
                    node_ids: targets,
                },
            )
            .await?;
            Ok(ScheduleMatrixActionResponse {
                source_kind: ScheduleSourceKind::ScheduledScript,
                id: template_id.to_string(),
                action,
                enabled: template.cron_enabled,
                next_run_at: template.next_run_at,
                detail: serde_json::to_value(run_detail.run).ok(),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_schedule_audit_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    step_up: bool,
    action: &str,
    target_type: &str,
    target_id: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let ws_id: WorkspaceId = ctx.ws.workspace_id;
    record_audit_event(
        tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws_id,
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
