//! Background automation runner: `SystemEvent` subscriber, `SKIP LOCKED` cron claimer & cooldown anti-loop.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{IncidentId, NodeId, PlaybookId, RuleId, WorkspaceId};
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::{Semaphore, broadcast};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::automation::dispatch::{
    execute_playbook_command, record_invalid_command_audit, record_skipped_unapproved,
};
use crate::automation::load_effective_workspace_policy;
use crate::automation::playbooks::{
    PLAYBOOK_COLUMNS, PlaybookDto, PlaybookTriggerKind, extract_cooldown_secs_with_default,
    row_to_playbook_dto,
};
use crate::backups::{BackupTriggerKind, next_cron_after};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const PLAYBOOK_CLAIM_LEASE_SECS: i64 = 60;

#[derive(Debug, Clone)]
pub struct ClaimedCronPlaybook {
    pub workspace_id: WorkspaceId,
    pub playbook: PlaybookDto,
}

/// Spawns the `SystemEvent` + `SKIP LOCKED` cron background runner bound to `shutdown`.
pub fn spawn_runner_worker(
    state: AppState,
    cron_interval: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    let mut rx = state.event_tx.subscribe();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cron_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("automation runner shutting down");
                    break;
                }
                ev = rx.recv() => match ev {
                    Ok(event) => {
                        if let Err(err) = handle_system_event(&state, &event).await {
                            tracing::warn!(error = ?err, "automation event handling failed");
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "automation runner lagged on SystemEvent broadcast; reconciling missed events against PG16");
                        if let Err(err) = reconcile_missed_automation_events(&state).await {
                            tracing::warn!(error = ?err, "automation lagged event reconciliation failed");
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = ticker.tick() => {
                    if let Err(err) = cron_cycle_once(&state, Utc::now()).await {
                        tracing::warn!(error = ?err, "automation cron cycle failed");
                    }
                }
            }
        }
    })
}

/// Evaluates `IncidentFired` / `NodeOffline` against `automation_playbooks` with `pre_approved` & cooldown gates.
#[tracing::instrument(skip(state), fields(event = ?event))]
pub async fn handle_system_event(state: &AppState, event: &SystemEvent) -> Result<usize, AppError> {
    let Some((workspace_id, trigger_kind, dedup_entity)) = (match event {
        SystemEvent::IncidentFired(p) => Some((
            p.workspace_id,
            PlaybookTriggerKind::Incident,
            p.incident_id.to_string(),
        )),
        SystemEvent::NodeOffline {
            workspace_id,
            node_id,
        } => Some((
            *workspace_id,
            PlaybookTriggerKind::NodeOffline,
            node_id.to_string(),
        )),
        _ => None,
    }) else {
        return Ok(0);
    };

    let policy = load_effective_workspace_policy(&state.pool, &state.config, workspace_id).await?;
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks \
         WHERE workspace_id = $1 AND trigger_kind = $2 AND enabled = true \
         ORDER BY created_at ASC, id ASC"
    );
    let rows = sqlx::query(&sql)
        .bind(workspace_id.as_uuid())
        .bind(trigger_kind.as_str())
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;

    let mut executed = 0_usize;
    for row in rows {
        let pb = match parse_row_for_runner(&row) {
            Ok(p) => p,
            Err((pb_id, err_msg)) => {
                record_invalid_command_audit(state, workspace_id, pb_id, trigger_kind, &err_msg)
                    .await;
                continue;
            }
        };
        if !trigger_filter_matches(&pb.trigger_filter, event) {
            continue;
        }
        let dedup_key = format!("{}:{}:{}", trigger_kind.as_str(), pb.id, dedup_entity);
        if !pb.pre_approved {
            record_skipped_unapproved(state, &pb, trigger_kind.as_str(), &dedup_key).await?;
            continue;
        }
        if !claim_event_cooldown_slot(
            &state.pool,
            workspace_id,
            pb.id,
            &dedup_key,
            policy.playbook_default_cooldown_secs,
        )
        .await?
        {
            tracing::debug!(
                workspace_id = %workspace_id,
                playbook_id = %pb.id,
                "automation playbook suppressed by cooldown_secs"
            );
            continue;
        }
        if let Err(err) = execute_playbook_command(
            state,
            workspace_id,
            None,
            None,
            None,
            pb.id,
            &pb.name,
            trigger_kind.as_str(),
            BackupTriggerKind::Manual,
            &pb.compiled_command,
        )
        .await
        {
            tracing::warn!(workspace_id = %workspace_id, playbook_id = %pb.id, error = ?err, "event playbook execution failed");
        }
        executed += 1;
    }

    Ok(executed)
}

/// Claims due `cron` playbooks across workspaces via `FOR UPDATE SKIP LOCKED` and dispatches outside DB TX.
pub async fn cron_cycle_once(state: &AppState, now: DateTime<Utc>) -> Result<usize, AppError> {
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(&state.pool)
        .await?;

    let mut claimed_all = Vec::new();
    for raw_ws in ws_ids {
        let ws_id = WorkspaceId::from(raw_ws);
        match claim_due_playbooks_for_workspace_with_config(
            &state.pool,
            state.audit_chain_key.as_bytes(),
            &state.config,
            ws_id,
            now,
            16,
        )
        .await
        {
            Ok(mut batch) => claimed_all.append(&mut batch),
            Err(err) => {
                tracing::warn!(workspace_id = %ws_id, error = ?err, "claiming due cron playbooks failed");
            }
        }
    }

    let total = claimed_all.len();
    let sem = Arc::new(Semaphore::new(4));
    let mut join_set = JoinSet::new();
    for item in claimed_all {
        let state_bg = state.clone();
        let sem_bg = Arc::clone(&sem);
        join_set.spawn(async move {
            let Ok(_permit) = sem_bg.acquire_owned().await else {
                return;
            };
            if let Err(err) = execute_playbook_command(
                &state_bg,
                item.workspace_id,
                None,
                None,
                None,
                item.playbook.id,
                &item.playbook.name,
                "cron",
                BackupTriggerKind::Cron,
                &item.playbook.compiled_command,
            )
            .await
            {
                tracing::warn!(
                    workspace_id = %item.workspace_id,
                    playbook_id = %item.playbook.id,
                    error = ?err,
                    "cron playbook execution failed"
                );
            }
            if let Err(err) =
                release_playbook_lock(&state_bg.pool, item.workspace_id, item.playbook.id).await
            {
                tracing::warn!(
                    workspace_id = %item.workspace_id,
                    playbook_id = %item.playbook.id,
                    error = ?err,
                    "clearing playbook lock failed"
                );
            }
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Err(err) = res {
            tracing::warn!(error = %err, "cron playbook worker task panicked");
        }
    }

    Ok(total)
}

/// Atomically claims due `cron` playbooks using `FOR UPDATE SKIP LOCKED` and commits before RPC dispatch.
#[tracing::instrument(skip(pool, audit_chain_key), fields(workspace_id = %workspace_id))]
pub async fn claim_due_playbooks_for_workspace(
    pool: &PgPool,
    audit_chain_key: &[u8; 32],
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ClaimedCronPlaybook>, AppError> {
    claim_due_playbooks_for_workspace_internal(
        pool,
        audit_chain_key,
        None,
        workspace_id,
        now,
        limit,
    )
    .await
}

/// Atomically claims due `cron` playbooks using Tier-3 + Tier-2 resolved workspace cooldown defaults.
#[tracing::instrument(skip(pool, audit_chain_key, config), fields(workspace_id = %workspace_id))]
pub async fn claim_due_playbooks_for_workspace_with_config(
    pool: &PgPool,
    audit_chain_key: &[u8; 32],
    config: &crate::AppConfig,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ClaimedCronPlaybook>, AppError> {
    claim_due_playbooks_for_workspace_internal(
        pool,
        audit_chain_key,
        Some(config),
        workspace_id,
        now,
        limit,
    )
    .await
}

async fn claim_due_playbooks_for_workspace_internal(
    pool: &PgPool,
    audit_chain_key: &[u8; 32],
    config: Option<&crate::AppConfig>,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ClaimedCronPlaybook>, AppError> {
    let batch_limit = limit.clamp(1, 100);
    let lease_until = now + ChronoDuration::seconds(PLAYBOOK_CLAIM_LEASE_SECS);
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let default_cooldown = match config {
        Some(cfg) => {
            crate::automation::load_effective_workspace_policy_in_tx(&mut tx, cfg, workspace_id)
                .await?
                .playbook_default_cooldown_secs
        }
        None => crate::automation::playbooks::DEFAULT_COOLDOWN_SECS,
    };

    let select_sql = format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks \
         WHERE workspace_id = $1 \
           AND trigger_kind = 'cron' \
           AND enabled = true \
           AND next_run_at IS NOT NULL \
           AND next_run_at <= $2 \
           AND (locked_until IS NULL OR locked_until <= $2) \
         ORDER BY next_run_at ASC, id ASC \
         FOR UPDATE SKIP LOCKED \
         LIMIT $3"
    );
    let rows = sqlx::query(&select_sql)
        .bind(workspace_id.as_uuid())
        .bind(now)
        .bind(batch_limit)
        .fetch_all(&mut *tx)
        .await?;

    let mut claimed = Vec::with_capacity(rows.len());
    for row in rows {
        let mut pb = match parse_row_for_runner(&row) {
            Ok(p) => p,
            Err((pb_id, err_msg)) => {
                disable_broken_cron_playbook(
                    &mut tx,
                    audit_chain_key,
                    workspace_id,
                    pb_id,
                    &err_msg,
                )
                .await?;
                continue;
            }
        };

        let Some(cron_expr) = pb
            .trigger_filter
            .get("cron_expr")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            disable_broken_cron_playbook(
                &mut tx,
                audit_chain_key,
                workspace_id,
                pb.id,
                "cron playbook missing trigger_filter.cron_expr",
            )
            .await?;
            continue;
        };
        let next_run_at = match next_cron_after(cron_expr, now) {
            Ok(ts) => ts,
            Err(err) => {
                disable_broken_cron_playbook(
                    &mut tx,
                    audit_chain_key,
                    workspace_id,
                    pb.id,
                    err.message(),
                )
                .await?;
                continue;
            }
        };
        let cooldown =
            match extract_cooldown_secs_with_default(&pb.trigger_filter, default_cooldown) {
                Ok(secs) => secs,
                Err(err) => {
                    disable_broken_cron_playbook(
                        &mut tx,
                        audit_chain_key,
                        workspace_id,
                        pb.id,
                        err.message(),
                    )
                    .await?;
                    continue;
                }
            };

        if !pb.pre_approved {
            sqlx::query(
                "UPDATE automation_playbooks SET next_run_at = $2 WHERE id = $1 AND workspace_id = $3",
            )
            .bind(pb.id.as_uuid())
            .bind(next_run_at)
            .bind(workspace_id.as_uuid())
            .execute(&mut *tx)
            .await?;

            record_audit_event(
                &mut tx,
                audit_chain_key,
                AuditEventInsert {
                    workspace_id,
                    actor_user_id: None,
                    request_id: None,
                    step_up: false,
                    action: "automation.skipped_unapproved",
                    target_type: "automation_playbook",
                    target_id: &pb.id.to_string(),
                    metadata: json!({
                        "playbook_id": pb.id,
                        "playbook_name": pb.name,
                        "trigger_kind": "cron",
                        "reason": "playbook requires pre_approved=true for unattended execution",
                    }),
                    ip_addr: None,
                },
            )
            .await?;
            continue;
        }

        let cooldown_ok = pb
            .last_triggered_at
            .is_none_or(|last| last <= now - ChronoDuration::seconds(i64::from(cooldown)));
        if !cooldown_ok {
            sqlx::query(
                "UPDATE automation_playbooks SET next_run_at = $2 WHERE id = $1 AND workspace_id = $3",
            )
            .bind(pb.id.as_uuid())
            .bind(next_run_at)
            .bind(workspace_id.as_uuid())
            .execute(&mut *tx)
            .await?;
            continue;
        }

        sqlx::query(
            "UPDATE automation_playbooks \
             SET next_run_at = $2, locked_until = $3, last_triggered_at = $4 \
             WHERE id = $1 AND workspace_id = $5",
        )
        .bind(pb.id.as_uuid())
        .bind(next_run_at)
        .bind(lease_until)
        .bind(now)
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        pb.next_run_at = Some(next_run_at);
        pb.locked_until = Some(lease_until);
        pb.last_triggered_at = Some(now);
        claimed.push(ClaimedCronPlaybook {
            workspace_id,
            playbook: pb,
        });
    }

    tx.commit().await?;
    Ok(claimed)
}

async fn disable_broken_cron_playbook(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    audit_chain_key: &[u8; 32],
    workspace_id: WorkspaceId,
    playbook_id: PlaybookId,
    err_msg: &str,
) -> Result<(), AppError> {
    tracing::warn!(
        %workspace_id,
        %playbook_id,
        error = %err_msg,
        "disabling malformed cron playbook"
    );
    sqlx::query(
        "UPDATE automation_playbooks SET enabled = false WHERE id = $1 AND workspace_id = $2",
    )
    .bind(playbook_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;
    record_audit_event(
        tx,
        audit_chain_key,
        AuditEventInsert {
            workspace_id,
            actor_user_id: None,
            request_id: None,
            step_up: false,
            action: "automation.playbook.failed",
            target_type: "automation_playbook",
            target_id: &playbook_id.to_string(),
            metadata: json!({
                "playbook_id": playbook_id,
                "trigger_source": "cron",
                "status": "failed",
                "error": err_msg,
            }),
            ip_addr: None,
        },
    )
    .await?;
    Ok(())
}

async fn release_playbook_lock(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    playbook_id: PlaybookId,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE automation_playbooks SET locked_until = NULL WHERE id = $1 AND workspace_id = $2",
    )
    .bind(playbook_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

fn parse_row_for_runner(row: &sqlx::postgres::PgRow) -> Result<PlaybookDto, (PlaybookId, String)> {
    let pb_id = row
        .try_get::<Uuid, _>("id")
        .map(PlaybookId::from_uuid)
        .unwrap_or_else(|_| PlaybookId::new_v4());
    row_to_playbook_dto(row).map_err(|err| (pb_id, err.message().to_owned()))
}

pub(crate) fn trigger_filter_matches(filter: &serde_json::Value, event: &SystemEvent) -> bool {
    let Some(obj) = filter.as_object() else {
        return true;
    };
    match event {
        SystemEvent::IncidentFired(p) => {
            if let Some(sev) = obj.get("severity").and_then(|v| v.as_str())
                && sev != p.severity.as_str()
            {
                return false;
            }
            if let Some(nid) = obj.get("node_id").and_then(|v| v.as_str())
                && p.node_id.is_none_or(|ev_nid| ev_nid.to_string() != nid)
            {
                return false;
            }
            if let Some(rid) = obj.get("rule_id").and_then(|v| v.as_str())
                && p.rule_id.is_none_or(|ev_rid| ev_rid.to_string() != rid)
            {
                return false;
            }
            true
        }
        SystemEvent::NodeOffline { node_id, .. } => {
            if let Some(nid) = obj.get("node_id").and_then(|v| v.as_str())
                && node_id.to_string() != nid
            {
                return false;
            }
            !obj.get("severity").is_some_and(|v| !v.is_null())
                && !obj.get("rule_id").is_some_and(|v| !v.is_null())
        }
        _ => false,
    }
}

/// Reconciles open incidents & recent offline nodes against PG16 after `RecvError::Lagged`,
/// deduplicated through `claim_event_cooldown_slot` so active cooldowns prevent duplicate runs.
async fn reconcile_missed_automation_events(state: &AppState) -> Result<usize, AppError> {
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(&state.pool)
        .await?;

    let mut events = Vec::new();
    for raw_ws in ws_ids {
        let workspace_id = WorkspaceId::from_uuid(raw_ws);
        let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
        let has_event_playbooks: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                SELECT 1 FROM automation_playbooks \
                WHERE workspace_id = $1 \
                  AND enabled = true \
                  AND pre_approved = true \
                  AND trigger_kind IN ('incident', 'node_offline') \
            )",
        )
        .bind(workspace_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        if !has_event_playbooks {
            tx.commit().await?;
            continue;
        }

        let inc_rows = sqlx::query(
            "SELECT id, rule_id, node_id, severity, fingerprint \
             FROM incidents \
             WHERE workspace_id = $1 AND status = 'open' \
             ORDER BY opened_at DESC LIMIT 50",
        )
        .bind(workspace_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        for row in inc_rows {
            let sev_str: String = row.try_get("severity")?;
            let Ok(severity) = sev_str.parse::<AlertSeverity>() else {
                continue;
            };
            events.push(SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id,
                incident_id: IncidentId::from_uuid(row.try_get::<Uuid, _>("id")?),
                rule_id: row
                    .try_get::<Option<Uuid>, _>("rule_id")?
                    .map(RuleId::from_uuid),
                node_id: row
                    .try_get::<Option<Uuid>, _>("node_id")?
                    .map(NodeId::from_uuid),
                severity,
                fingerprint: row.try_get("fingerprint")?,
            }));
        }

        let offline_nodes: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM nodes \
             WHERE workspace_id = $1 \
               AND status = 'offline' \
               AND updated_at >= now() - interval '15 minutes' \
             ORDER BY updated_at DESC LIMIT 50",
        )
        .bind(workspace_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        for nid in offline_nodes {
            events.push(SystemEvent::NodeOffline {
                workspace_id,
                node_id: NodeId::from_uuid(nid),
            });
        }
        tx.commit().await?;
    }

    let mut triggered = 0_usize;
    for ev in events {
        triggered += handle_system_event(state, &ev).await?;
    }
    Ok(triggered)
}

/// Acquires the `(workspace_id, event_dedup_hash)` transaction advisory lock and updates `last_triggered_at`.
pub(super) async fn claim_event_cooldown_slot(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    playbook_id: PlaybookId,
    dedup_key: &str,
    default_cooldown_secs: i32,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    if !crate::ha::try_claim_event_xact_lock(&mut tx, workspace_id, dedup_key).await? {
        tx.commit().await?;
        return Ok(false);
    }
    let claimed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE automation_playbooks \
         SET last_triggered_at = now() \
         WHERE id = $1 \
           AND workspace_id = $2 \
           AND enabled = true \
           AND pre_approved = true \
           AND (last_triggered_at IS NULL \
                OR last_triggered_at <= now() - (GREATEST(COALESCE((trigger_filter->>'cooldown_secs')::int, $3), 60) * interval '1 second')) \
         RETURNING id",
    )
    .bind(playbook_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(default_cooldown_secs.clamp(60, 86_400))
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(claimed.is_some())
}
