//! Stage 9 M9.5 HA `FOR UPDATE SKIP LOCKED` Scheduled Script Runner & `v15` Governance.
//!
//! Zero replica-local cron state: schedules live in PG16 `script_templates.{cron_expr, cron_enabled,
//! cron_target_node_ids, schedule_actor_id, last_scheduled_run_at, next_run_at, locked_until}`.
//! Every tick atomically leases due templates via `FOR UPDATE SKIP LOCKED` and re-verifies in PG16
//! that `schedule_actor_id` is still an active (`users.is_active = TRUE`) unrestricted workspace
//! `admin` authorized on every target node — failing closed (`cron_enabled = FALSE` + audit) on revocation.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, DEFAULT_SCRIPT_TIMEOUT_SECS, MAX_SCRIPT_TARGETS, NodeId,
    RunHostScriptRequest, UserId, WorkspaceId,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::script_runner::{FanoutJob, SpawnTarget, execute_script_run_fanout};
use super::scripts::{
    RUN_SUMMARY_COLS, ScriptTemplateDto, TARGET_COLS, TEMPLATE_COLS, row_to_run_summary_dto,
    row_to_target_dto, row_to_template_dto,
};

use crate::AppState;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::WorkspaceRole;
use crate::backups::cron_schedule::next_cron_after;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::inventory::JobStreamKind;

const SCHEDULE_CLAIM_LEASE_SECS: i32 = 300;
const SCHEDULE_CLAIM_BATCH_LIMIT: i64 = 16;

/// Spawns the HA `FOR UPDATE SKIP LOCKED` scheduled script worker driven by `state.config.script_scheduler_tick`.
pub fn spawn_script_scheduler_worker(state: &AppState) -> JoinHandle<()> {
    let st = state.clone();
    let tick_interval = state.config.script_scheduler_tick;
    let shutdown = state.shutdown.child_token();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(tick_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("scheduled script runner shutting down");
                    break;
                }
                _ = tick.tick() => {
                    let ws_ids: Vec<Uuid> = match sqlx::query_scalar(
                        "SELECT id FROM workspaces ORDER BY id",
                    )
                    .fetch_all(&st.pool)
                    .await
                    {
                        Ok(ids) => ids,
                        Err(err) => {
                            tracing::warn!(error = ?err, "script scheduler failed listing workspaces");
                            continue;
                        }
                    };
                    for ws_uuid in ws_ids {
                        if shutdown.is_cancelled() {
                            break;
                        }
                        let ws_id = WorkspaceId::from_uuid(ws_uuid);
                        if let Err(err) = run_due_scheduled_scripts_once(&st, ws_id).await {
                            tracing::warn!(
                                workspace_id = %ws_id,
                                error = ?err,
                                "scheduled script cycle failed for workspace"
                            );
                        }
                    }
                }
            }
        }
    })
}

/// Claimed due template lease returned by TX 1 (`FOR UPDATE SKIP LOCKED`) and fenced in TX 2.
#[derive(Debug, Clone, Copy)]
pub struct ClaimedScriptTemplate {
    pub id: Uuid,
    pub locked_until: DateTime<Utc>,
}

/// Atomically claims due `script_templates` in `workspace_id` via `FOR UPDATE SKIP LOCKED`,
/// fences each lease in TX 2, re-verifies each `schedule_actor_id` live in PG16 (auto-disabling on
/// revocation), and dispatches authorized templates through the bounded `script_runner` fanout engine.
#[tracing::instrument(skip(state), fields(workspace_id = %workspace_id))]
pub async fn run_due_scheduled_scripts_once(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<usize, AppError> {
    let claimed = claim_due_script_templates(state, workspace_id).await?;
    let mut dispatched = 0_usize;
    for claim in claimed {
        match process_claimed_scheduled_template(state, workspace_id, claim).await {
            Ok(true) => dispatched += 1,
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(
                    workspace_id = %workspace_id,
                    template_id = %claim.id,
                    error = ?err,
                    "failed processing claimed scheduled script template"
                );
            }
        }
    }
    Ok(dispatched)
}

#[cfg(any(test, feature = "test-support"))]
pub async fn claim_due_script_templates_for_test(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<Vec<ClaimedScriptTemplate>, AppError> {
    claim_due_script_templates(state, workspace_id).await
}

#[cfg(any(test, feature = "test-support"))]
pub async fn process_claimed_scheduled_template_for_test(
    state: &AppState,
    workspace_id: WorkspaceId,
    claim: ClaimedScriptTemplate,
) -> Result<bool, AppError> {
    process_claimed_scheduled_template(state, workspace_id, claim).await
}

async fn claim_due_script_templates(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<Vec<ClaimedScriptTemplate>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM script_templates \
         WHERE workspace_id = $1 \
           AND cron_enabled = TRUE \
           AND next_run_at IS NOT NULL \
           AND next_run_at <= NOW() \
           AND (locked_until IS NULL OR locked_until < NOW()) \
         ORDER BY next_run_at ASC, id ASC \
         LIMIT $2 \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(workspace_id.as_uuid())
    .bind(SCHEDULE_CLAIM_BATCH_LIMIT)
    .fetch_all(&mut *tx)
    .await?;
    if ids.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }

    let claimed_rows = sqlx::query(
        "UPDATE script_templates \
         SET locked_until = NOW() + make_interval(secs => $3) \
         WHERE workspace_id = $1 AND id = ANY($2::uuid[]) \
         RETURNING id, locked_until",
    )
    .bind(workspace_id.as_uuid())
    .bind(&ids)
    .bind(SCHEDULE_CLAIM_LEASE_SECS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut claimed = Vec::with_capacity(claimed_rows.len());
    for row in claimed_rows {
        let id: Uuid = row.try_get("id")?;
        let locked_until: DateTime<Utc> = row.try_get("locked_until")?;
        claimed.push(ClaimedScriptTemplate { id, locked_until });
    }
    Ok(claimed)
}

enum ActorVerification {
    Authorized {
        actor_id: UserId,
        nodes: Vec<(NodeId, String)>,
    },
    Revoked(&'static str),
}

async fn verify_schedule_actor_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    schedule_actor_id: Option<UserId>,
    target_node_ids: &[NodeId],
) -> Result<ActorVerification, AppError> {
    let Some(actor_id) = schedule_actor_id else {
        return Ok(ActorVerification::Revoked("schedule_actor_id is missing"));
    };
    let user_row = sqlx::query("SELECT is_active, is_superadmin FROM users WHERE id = $1")
        .bind(actor_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;
    let Some(user_row) = user_row else {
        return Ok(ActorVerification::Revoked(
            "schedule_actor_id user record no longer exists",
        ));
    };
    let is_active: bool = user_row.try_get("is_active")?;
    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    if !is_active {
        return Ok(ActorVerification::Revoked("schedule_actor_id is inactive"));
    }

    let Some(policy) =
        PolicyEngine::load_in_tx(tx, workspace_id, actor_id, is_superadmin, None).await?
    else {
        return Ok(ActorVerification::Revoked(
            "schedule_actor_id is no longer a workspace member",
        ));
    };
    if !policy.is_workspace_admin()
        || policy.is_custom_policy_only()
        || !policy.allows(
            Capability::ScriptsRun,
            PolicyResource::Workspace,
            WorkspaceRole::Admin,
        )
    {
        return Ok(ActorVerification::Revoked(
            "schedule_actor_id lacks active unrestricted workspace admin authority",
        ));
    }

    let target_uuids: Vec<Uuid> = target_node_ids.iter().map(NodeId::as_uuid).collect();
    let node_rows = sqlx::query(
        "SELECT id, hostname, cluster_id FROM nodes \
         WHERE workspace_id = $1 AND id = ANY($2::uuid[])",
    )
    .bind(workspace_id.as_uuid())
    .bind(&target_uuids)
    .fetch_all(&mut **tx)
    .await?;

    let mut info_by_id: HashMap<Uuid, (String, Option<ClusterId>)> =
        HashMap::with_capacity(node_rows.len());
    for row in node_rows {
        let nid: Uuid = row.try_get("id")?;
        let hostname: String = row.try_get("hostname")?;
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid);
        info_by_id.insert(nid, (hostname, cluster_id));
    }

    let mut authorized_nodes = Vec::with_capacity(info_by_id.len());
    for &nid in target_node_ids {
        let Some((hostname, cluster_id)) = info_by_id.get(&nid.as_uuid()) else {
            continue;
        };
        if !policy.allows(
            Capability::ScriptsRun,
            PolicyResource::Node {
                node_id: nid,
                cluster_id: *cluster_id,
            },
            WorkspaceRole::Admin,
        ) {
            return Ok(ActorVerification::Revoked(
                "schedule_actor_id scripts:run access denied on scheduled target node",
            ));
        }
        authorized_nodes.push((nid, hostname.clone()));
    }

    Ok(ActorVerification::Authorized {
        actor_id,
        nodes: authorized_nodes,
    })
}

async fn auto_disable_revoked_schedule_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    workspace_id: WorkspaceId,
    template: &ScriptTemplateDto,
    reason: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE script_templates \
         SET cron_enabled = FALSE, next_run_at = NULL, locked_until = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(template.id)
    .bind(workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;
    record_audit_event(
        tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id,
            actor_user_id: None,
            request_id: None,
            step_up: false,
            action: "automation.script_schedule.auto_disabled_actor_revoked",
            target_type: "script_template",
            target_id: &template.id.to_string(),
            metadata: json!({
                "name": template.name,
                "schedule_actor_id": template.schedule_actor_id,
                "reason": reason,
            }),
            ip_addr: None,
        },
    )
    .await?;
    Ok(())
}

async fn process_claimed_scheduled_template(
    state: &AppState,
    workspace_id: WorkspaceId,
    claim: ClaimedScriptTemplate,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    // Fence TX 2 against concurrent pause, edit, or lease takeover since TX 1 committed.
    let fence_sql = format!(
        "SELECT {TEMPLATE_COLS} FROM script_templates \
         WHERE id = $1 \
           AND workspace_id = $2 \
           AND cron_enabled = TRUE \
           AND next_run_at IS NOT NULL \
           AND next_run_at <= NOW() \
           AND locked_until = $3 \
         FOR UPDATE"
    );
    let Some(locked_row) = sqlx::query(&fence_sql)
        .bind(claim.id)
        .bind(workspace_id.as_uuid())
        .bind(claim.locked_until)
        .fetch_optional(&mut *tx)
        .await?
    else {
        tx.commit().await?;
        return Ok(false);
    };
    let template = row_to_template_dto(&locked_row)?;

    let (actor_id, target_nodes) = match verify_schedule_actor_in_tx(
        &mut tx,
        workspace_id,
        template.schedule_actor_id,
        &template.cron_target_node_ids,
    )
    .await?
    {
        ActorVerification::Authorized { actor_id, nodes } => (actor_id, nodes),
        ActorVerification::Revoked(reason) => {
            auto_disable_revoked_schedule_in_tx(&mut tx, state, workspace_id, &template, reason)
                .await?;
            tx.commit().await?;
            tracing::warn!(
                workspace_id = %workspace_id,
                template_id = %template.id,
                reason,
                "auto-disabled scheduled script because schedule_actor_id was revoked or inactive"
            );
            return Ok(false);
        }
    };

    let Some(ref cron_expr) = template.cron_expr else {
        auto_disable_revoked_schedule_in_tx(
            &mut tx,
            state,
            workspace_id,
            &template,
            "missing cron_expr on enabled schedule",
        )
        .await?;
        tx.commit().await?;
        return Ok(false);
    };
    let next_run_at = match next_cron_after(cron_expr, Utc::now()) {
        Ok(ts) => ts,
        Err(_) => {
            auto_disable_revoked_schedule_in_tx(
                &mut tx,
                state,
                workspace_id,
                &template,
                "invalid cron_expr on enabled schedule",
            )
            .await?;
            tx.commit().await?;
            return Ok(false);
        }
    };

    if target_nodes.is_empty() {
        sqlx::query(
            "UPDATE script_templates \
             SET next_run_at = $3, locked_until = NULL, updated_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(template.id)
        .bind(workspace_id.as_uuid())
        .bind(next_run_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::warn!(
            workspace_id = %workspace_id,
            template_id = %template.id,
            "skipping scheduled script run because none of its target nodes exist in workspace"
        );
        return Ok(false);
    }

    let Ok(global_permit) = Arc::clone(&state.script_run_sem).try_acquire_owned() else {
        sqlx::query(
            "UPDATE script_templates SET locked_until = NULL \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(template.id)
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::warn!(
            workspace_id = %workspace_id,
            template_id = %template.id,
            "deferring scheduled script run because global script_run_sem is saturated"
        );
        return Ok(false);
    };

    let script_sha256 = hex::encode(Sha256::digest(template.script_body.as_bytes()));
    let target_count = i32::try_from(target_nodes.len()).unwrap_or(MAX_SCRIPT_TARGETS as i32);

    sqlx::query(
        "UPDATE script_templates \
         SET last_scheduled_run_at = NOW(), next_run_at = $3, locked_until = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(template.id)
    .bind(workspace_id.as_uuid())
    .bind(next_run_at)
    .execute(&mut *tx)
    .await?;

    let ins_run = format!(
        "INSERT INTO script_runs (workspace_id, template_id, name, shell, script_sha256, script_body, \
         timeout_secs, working_dir, status, target_count, owner_replica_id, triggered_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'running', $9, $10, $11) RETURNING {RUN_SUMMARY_COLS}"
    );
    let run_summary = row_to_run_summary_dto(
        &sqlx::query(&ins_run)
            .bind(workspace_id.as_uuid())
            .bind(Some(template.id))
            .bind(&template.name)
            .bind(template.shell.as_str())
            .bind(&script_sha256)
            .bind(&template.script_body)
            .bind(
                i16::try_from(template.timeout_secs).unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS as i16),
            )
            .bind(&template.working_dir)
            .bind(target_count)
            .bind(state.replica_id)
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?,
    )?;

    let batch_node_uuids: Vec<Uuid> = target_nodes.iter().map(|(n, _)| n.as_uuid()).collect();
    let batch_hostnames: Vec<String> = target_nodes.iter().map(|(_, h)| h.clone()).collect();
    let ins_targets = format!(
        "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status) \
         SELECT $1, $2, u.nid, u.hname, 'pending' \
         FROM UNNEST($3::uuid[], $4::text[]) WITH ORDINALITY AS u(nid, hname, ord) \
         ORDER BY u.ord \
         RETURNING {TARGET_COLS}"
    );
    let target_rows = sqlx::query(&ins_targets)
        .bind(run_summary.id)
        .bind(workspace_id.as_uuid())
        .bind(&batch_node_uuids)
        .bind(&batch_hostnames)
        .fetch_all(&mut *tx)
        .await?;

    let mut spawn_targets = Vec::with_capacity(target_rows.len());
    for row in &target_rows {
        let tdto = row_to_target_dto(row)?;
        if let Some(nid) = tdto.node_id {
            let stream_handle = state.active_job_streams.register(
                workspace_id,
                tdto.id,
                JobStreamKind::ScriptTarget {
                    run_id: run_summary.id,
                },
                &state.shutdown,
            );
            spawn_targets.push(SpawnTarget {
                target_row_id: tdto.id,
                node_id: nid,
                hostname: tdto.hostname,
                stream_handle,
            });
        }
    }

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id,
            actor_user_id: Some(actor_id),
            request_id: None,
            step_up: false,
            action: "script.run.scheduled",
            target_type: "script_run",
            target_id: &run_summary.id.to_string(),
            metadata: json!({
                "template_id": template.id,
                "name": template.name,
                "shell": template.shell.as_str(),
                "script_sha256": script_sha256,
                "target_count": target_count,
                "next_run_at": next_run_at,
            }),
            ip_addr: None,
        },
    )
    .await?;
    tx.commit().await?;

    let wire_req = RunHostScriptRequest {
        run_id: run_summary.id,
        shell: template.shell,
        script: template.script_body,
        timeout_secs: template.timeout_secs,
        working_dir: template.working_dir,
    };
    let bg = FanoutJob {
        state: state.clone(),
        workspace_id,
        actor_user_id: actor_id,
        request_id: None,
        ip_addr: None,
        run_id: run_summary.id,
        wire_req,
        targets: spawn_targets,
    };
    tokio::spawn(execute_script_run_fanout(bg, global_permit));
    Ok(true)
}
