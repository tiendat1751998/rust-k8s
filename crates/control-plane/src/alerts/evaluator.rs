//! Continuous `window_secs` hysteresis evaluator, `idx_incidents_open_fp` storm dedup, and post-TX event dispatch.

use std::time::Duration;

use chrono::{DateTime, Utc};
use common::{IncidentId, NodeId, RuleId, WorkspaceId};
use sqlx::{Postgres, Row, Transaction};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::alerts::MetricKind;
pub use crate::alerts::eval_targets::{
    DryRunMatchDto, DryRunRuleResult, compute_incident_fingerprint, evaluate_metric_hysteresis,
    evaluate_node_health_metric, evaluate_node_offline_hysteresis,
};
pub(crate) use crate::alerts::eval_targets::{
    RuleEvalRecord, TargetEvalOutcome, dry_run_rule_against_workspace,
    evaluate_rules_against_state, load_eval_targets_in_tx, observe_workspace_k8s_crashloops,
};
use crate::alerts::incidents::IncidentStatus;
use crate::alerts::maintenance_windows::{
    advance_due_scheduled_windows_in_tx, is_suppressed_by_maintenance, load_active_windows_in_tx,
};
use crate::alerts::notifiers::{
    IncidentRichMeta, NotifierClient, PagerDutyEventAction,
    build_incident_escalation_notifications, build_incident_notifications_with_meta,
    build_incident_resolved_notifications, build_pagerduty_lifecycle_notifications,
};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const CYCLE_TIMEOUT: Duration = Duration::from_secs(12);
const ESCALATION_CLAIM_LIMIT: i64 = 50;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationSummary {
    pub workspaces_evaluated: usize,
    pub incidents_opened: usize,
    pub incidents_resolved: usize,
    pub incidents_escalated: usize,
    pub notifications_sent: usize,
    pub notifications_failed: usize,
}

struct ResolvedIncidentClaim {
    incident_id: IncidentId,
    rule_id: Option<RuleId>,
    node_id: Option<NodeId>,
    fingerprint: String,
    severity: AlertSeverity,
    title: String,
    summary: String,
    opened_at: DateTime<Utc>,
    escalated_at: Option<DateTime<Utc>>,
    resolved_at: DateTime<Utc>,
    resolved_value: Option<f64>,
    duration_secs: Option<i64>,
    notify_on_resolve: bool,
    raw_primary_channels: serde_json::Value,
    raw_escalation_channels: serde_json::Value,
    target_label: String,
    metric_name: MetricKind,
}

async fn reset_recovery_streak_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    rule_id: RuleId,
    fingerprint: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE incidents SET recovery_streak = 0 \
         WHERE workspace_id = $1 AND rule_id = $2 AND fingerprint = $3 \
           AND status <> 'resolved' AND recovery_streak <> 0",
    )
    .bind(workspace_id.as_uuid())
    .bind(rule_id.as_uuid())
    .bind(fingerprint)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn decrypt_channels_best_effort(
    state: &AppState,
    workspace_id: WorkspaceId,
    incident_id: IncidentId,
    raw: &serde_json::Value,
    context: &'static str,
) -> Option<serde_json::Value> {
    match crate::crypto::decrypt_notify_channels_secrets(&state.crypto, workspace_id, raw).await {
        Ok(ch) => Some(ch),
        Err(err) => {
            tracing::error!(workspace_id = %workspace_id, incident_id = %incident_id, error = ?err, context);
            None
        }
    }
}

/// Evaluates all enabled, unsilenced rules for one workspace with strict pre-HTTP DB TX commit.
#[tracing::instrument(skip(state, notifier), fields(workspace_id = %workspace_id, now = %now))]
pub async fn evaluate_workspace_alerts_at(
    state: &AppState,
    notifier: &NotifierClient,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<EvaluationSummary, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    advance_due_scheduled_windows_in_tx(&mut tx, workspace_id, now).await?;

    let rule_rows = sqlx::query(
        "SELECT id, name, metric_name, operator, threshold, window_secs, severity, \
                target_scope, notify_channels \
         FROM alert_rules \
         WHERE workspace_id = $1 \
           AND enabled = true \
           AND (silenced_until IS NULL OR silenced_until <= $2) \
         ORDER BY created_at ASC, id ASC",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    if rule_rows.is_empty() {
        tx.commit().await?;
        return Ok(EvaluationSummary {
            workspaces_evaluated: 1,
            ..Default::default()
        });
    }

    let targets = load_eval_targets_in_tx(&mut tx, workspace_id, now).await?;
    let ws_settings_opt: Option<sqlx::types::Json<serde_json::Value>> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;

    let ws_settings_raw = ws_settings_opt.map_or_else(|| serde_json::json!({}), |j| j.0);
    let ws_settings =
        crate::crypto::decrypt_settings_secrets(&state.crypto, workspace_id, &ws_settings_raw)
            .await?;
    let mut rules = Vec::with_capacity(rule_rows.len());
    for r in rule_rows {
        let scope: sqlx::types::Json<serde_json::Value> = r.try_get("target_scope")?;
        let channels: sqlx::types::Json<serde_json::Value> = r.try_get("notify_channels")?;
        let decrypted_channels = crate::crypto::decrypt_notify_channels_secrets(
            &state.crypto,
            workspace_id,
            &channels.0,
        )
        .await?;
        rules.push(RuleEvalRecord {
            id: RuleId::from_uuid(r.try_get("id")?),
            name: r.try_get("name")?,
            metric_name: r.try_get::<String, _>("metric_name")?.parse()?,
            operator: r.try_get::<String, _>("operator")?.parse()?,
            threshold: r.try_get("threshold")?,
            window_secs: r.try_get("window_secs")?,
            severity: r.try_get::<String, _>("severity")?.parse()?,
            target_scope: scope.0,
            notify_channels: decrypted_channels,
        });
    }

    let k8s_crashloops = if rules
        .iter()
        .any(|r| r.metric_name == MetricKind::K8sPodCrashloop)
    {
        observe_workspace_k8s_crashloops(state, workspace_id).await
    } else {
        Vec::new()
    };

    let evaluations = evaluate_rules_against_state(
        state,
        workspace_id,
        &rules,
        &targets.nodes,
        &targets.probes,
        &targets.backups,
        &k8s_crashloops,
        now,
    )
    .await?;

    let mut incidents_opened = 0_usize;
    let mut events = Vec::new();
    let mut pending_notifications = Vec::new();
    let mut resolved_claims: Vec<ResolvedIncidentClaim> = Vec::new();
    let mut tx2 = begin_workspace_tx(&state.pool, workspace_id).await?;
    let active_windows = load_active_windows_in_tx(&mut tx2, workspace_id, now).await?;
    for eval in &evaluations {
        if is_suppressed_by_maintenance(
            &active_windows,
            eval.cluster_id,
            eval.node_id,
            eval.deploy_app_id,
        ) {
            continue;
        }
        match &eval.outcome {
            TargetEvalOutcome::Breached {
                title,
                summary,
                observed_value,
            } => {
                let inserted: Option<Uuid> = sqlx::query_scalar(
                    "INSERT INTO incidents \
                     (workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                     SELECT $1, $2, $3, $4, $5, 'open', $6, $7, $8 \
                     WHERE EXISTS ( \
                         SELECT 1 FROM alert_rules r \
                         WHERE r.id = $2 \
                           AND r.workspace_id = $1 \
                           AND r.enabled = true \
                           AND (r.silenced_until IS NULL OR r.silenced_until <= $8) \
                     ) \
                     ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' DO NOTHING \
                     RETURNING id",
                )
                .bind(workspace_id.as_uuid())
                .bind(eval.rule_id.as_uuid())
                .bind(eval.node_id.map(|n| n.as_uuid()))
                .bind(&eval.fingerprint)
                .bind(eval.severity.as_str())
                .bind(title)
                .bind(summary)
                .bind(now)
                .fetch_optional(&mut *tx2)
                .await?;

                if let Some(inc_uuid) = inserted {
                    incidents_opened += 1;
                    let incident_id = IncidentId::from_uuid(inc_uuid);
                    events.push(SystemEvent::IncidentFired(IncidentEventPayload {
                        workspace_id,
                        incident_id,
                        rule_id: Some(eval.rule_id),
                        node_id: eval.node_id,
                        severity: eval.severity,
                        fingerprint: eval.fingerprint.clone(),
                    }));
                    pending_notifications.extend(build_incident_notifications_with_meta(
                        workspace_id,
                        incident_id,
                        Some(eval.rule_id),
                        eval.node_id,
                        &eval.fingerprint,
                        eval.severity,
                        title,
                        summary,
                        &eval.notify_channels,
                        &ws_settings,
                        now,
                        IncidentRichMeta {
                            target: Some(&eval.target_label),
                            metric: Some(eval.metric_name.as_str()),
                            observed_value: Some(*observed_value),
                        },
                    ));
                } else {
                    reset_recovery_streak_in_tx(
                        &mut tx2,
                        workspace_id,
                        eval.rule_id,
                        &eval.fingerprint,
                    )
                    .await?;
                }
            }
            TargetEvalOutcome::StillBreachingNoNewIncident => {
                reset_recovery_streak_in_tx(
                    &mut tx2,
                    workspace_id,
                    eval.rule_id,
                    &eval.fingerprint,
                )
                .await?;
            }
            TargetEvalOutcome::Healthy { observed_value } => {
                let maybe_row = sqlx::query(
                    "WITH locked AS ( \
                         SELECT i.id, i.opened_at, i.recovery_streak, \
                                r.resolve_consecutive_cycles, r.notify_on_resolve, \
                                r.notify_channels, r.escalation_channels \
                         FROM incidents i \
                         INNER JOIN alert_rules r \
                             ON r.id = i.rule_id \
                            AND r.workspace_id = i.workspace_id \
                         WHERE i.workspace_id = $1 \
                           AND i.rule_id = $2 \
                           AND i.fingerprint = $3 \
                           AND i.status <> 'resolved' \
                           AND r.enabled = true \
                           AND (r.silenced_until IS NULL OR r.silenced_until <= $4) \
                         FOR UPDATE OF i SKIP LOCKED \
                     ) \
                     UPDATE incidents i \
                     SET recovery_streak = locked.recovery_streak + 1, \
                         status = CASE \
                             WHEN locked.recovery_streak + 1 >= locked.resolve_consecutive_cycles \
                             THEN 'resolved' ELSE i.status END, \
                         auto_resolved = CASE \
                             WHEN locked.recovery_streak + 1 >= locked.resolve_consecutive_cycles \
                             THEN TRUE ELSE i.auto_resolved END, \
                         resolved_at = CASE \
                             WHEN locked.recovery_streak + 1 >= locked.resolve_consecutive_cycles \
                             THEN $4 ELSE i.resolved_at END, \
                         resolved_value = CASE \
                             WHEN locked.recovery_streak + 1 >= locked.resolve_consecutive_cycles \
                             THEN $5 ELSE i.resolved_value END, \
                         duration_secs = CASE \
                             WHEN locked.recovery_streak + 1 >= locked.resolve_consecutive_cycles \
                             THEN GREATEST(0, EXTRACT(EPOCH FROM ($4 - locked.opened_at))::bigint) \
                             ELSE i.duration_secs END \
                     FROM locked \
                     WHERE i.id = locked.id \
                       AND i.workspace_id = $1 \
                     RETURNING \
                         i.id, i.rule_id, i.node_id, i.fingerprint, i.severity, i.status, \
                         i.title, i.summary, i.opened_at, i.escalated_at, i.resolved_at, \
                         i.resolved_value, i.duration_secs, \
                         locked.notify_on_resolve, locked.notify_channels, locked.escalation_channels",
                )
                .bind(workspace_id.as_uuid())
                .bind(eval.rule_id.as_uuid())
                .bind(&eval.fingerprint)
                .bind(now)
                .bind(*observed_value)
                .fetch_optional(&mut *tx2)
                .await?;

                if let Some(row) = maybe_row {
                    let next_status: IncidentStatus =
                        row.try_get::<String, _>("status")?.parse()?;
                    if next_status == IncidentStatus::Resolved {
                        let raw_primary: sqlx::types::Json<serde_json::Value> =
                            row.try_get("notify_channels")?;
                        let raw_esc: sqlx::types::Json<serde_json::Value> =
                            row.try_get("escalation_channels")?;
                        resolved_claims.push(ResolvedIncidentClaim {
                            incident_id: IncidentId::from_uuid(row.try_get("id")?),
                            rule_id: row
                                .try_get::<Option<Uuid>, _>("rule_id")?
                                .map(RuleId::from_uuid),
                            node_id: row
                                .try_get::<Option<Uuid>, _>("node_id")?
                                .map(NodeId::from_uuid),
                            fingerprint: row.try_get("fingerprint")?,
                            severity: row.try_get::<String, _>("severity")?.parse()?,
                            title: row.try_get("title")?,
                            summary: row.try_get("summary")?,
                            opened_at: row.try_get("opened_at")?,
                            escalated_at: row.try_get("escalated_at")?,
                            resolved_at: row
                                .try_get::<Option<DateTime<Utc>>, _>("resolved_at")?
                                .unwrap_or(now),
                            resolved_value: row.try_get("resolved_value")?,
                            duration_secs: row.try_get("duration_secs")?,
                            notify_on_resolve: row.try_get("notify_on_resolve")?,
                            raw_primary_channels: raw_primary.0,
                            raw_escalation_channels: raw_esc.0,
                            target_label: eval.target_label.clone(),
                            metric_name: eval.metric_name,
                        });
                    }
                }
            }
            TargetEvalOutcome::NoObservation => {}
        }
    }

    // Stage-2 Escalation: atomically claim due open unescalated incidents under
    // `FOR UPDATE OF i SKIP LOCKED` inside the same short TX, respecting active
    // maintenance windows, then commit BEFORE decrypting/dispatching I/O.
    let escalated_rows = sqlx::query(
        "WITH due AS ( \
             SELECT i.id, r.escalation_after_mins, r.escalation_channels \
             FROM incidents i \
             INNER JOIN alert_rules r \
                 ON r.id = i.rule_id \
                AND r.workspace_id = i.workspace_id \
             WHERE i.workspace_id = $1 \
               AND i.status = 'open' \
               AND i.escalated_at IS NULL \
               AND r.enabled = true \
               AND (r.silenced_until IS NULL OR r.silenced_until <= $2) \
               AND r.escalation_after_mins IS NOT NULL \
               AND jsonb_array_length(r.escalation_channels) > 0 \
               AND i.opened_at <= $2 - make_interval(mins => r.escalation_after_mins) \
               AND NOT EXISTS ( \
                   SELECT 1 FROM alert_maintenance_windows mw \
                   LEFT JOIN nodes n \
                       ON n.id = i.node_id AND n.workspace_id = i.workspace_id \
                   WHERE mw.workspace_id = i.workspace_id \
                     AND mw.cancelled_at IS NULL \
                     AND mw.starts_at <= $2 \
                     AND mw.ends_at > $2 \
                     AND ( \
                         mw.scope_kind = 'workspace' \
                         OR (mw.scope_kind = 'node' AND mw.scope_target_id = i.node_id) \
                         OR (mw.scope_kind = 'cluster' AND ( \
                             mw.scope_target_id = n.cluster_id \
                             OR (r.target_scope->>'cluster_id') = mw.scope_target_id::text \
                         )) \
                         OR (mw.scope_kind = 'deploy_app' \
                             AND (r.target_scope->>'deploy_app_id') = mw.scope_target_id::text) \
                     ) \
               ) \
             ORDER BY i.opened_at ASC, i.id ASC \
             LIMIT $3 \
             FOR UPDATE OF i SKIP LOCKED \
         ) \
         UPDATE incidents i \
         SET escalated_at = $2 \
         FROM due \
         WHERE i.id = due.id \
           AND i.workspace_id = $1 \
           AND i.status = 'open' \
           AND i.escalated_at IS NULL \
         RETURNING \
             i.id, i.rule_id, i.node_id, i.fingerprint, i.severity, i.title, i.summary, \
             i.opened_at, i.escalated_at, due.escalation_after_mins, due.escalation_channels",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .bind(ESCALATION_CLAIM_LIMIT)
    .fetch_all(&mut *tx2)
    .await?;
    tx2.commit().await?;

    let incidents_resolved = resolved_claims.len();
    for claim in resolved_claims {
        events.push(SystemEvent::IncidentResolved {
            workspace_id,
            incident_id: claim.incident_id,
        });
        let Some(primary_channels) = decrypt_channels_best_effort(
            state,
            workspace_id,
            claim.incident_id,
            &claim.raw_primary_channels,
            "failed decrypting notify_channels after auto-resolve commit",
        )
        .await
        else {
            continue;
        };
        let esc_channels = if claim.escalated_at.is_some() {
            decrypt_channels_best_effort(
                state,
                workspace_id,
                claim.incident_id,
                &claim.raw_escalation_channels,
                "failed decrypting escalation_channels after auto-resolve commit",
            )
            .await
        } else {
            None
        };
        if claim.notify_on_resolve {
            pending_notifications.extend(build_incident_resolved_notifications(
                workspace_id,
                claim.incident_id,
                claim.rule_id,
                claim.node_id,
                &claim.fingerprint,
                claim.severity,
                &claim.title,
                &claim.summary,
                &primary_channels,
                esc_channels.as_ref(),
                &ws_settings,
                claim.opened_at,
                claim.resolved_at,
                true,
                claim.resolved_value,
                claim.duration_secs,
                IncidentRichMeta {
                    target: Some(&claim.target_label),
                    metric: Some(claim.metric_name.as_str()),
                    observed_value: claim.resolved_value,
                },
            ));
        } else {
            // Always close PagerDuty pages on auto-resolve even when general `[RESOLVED]`
            // fan-out is disabled, preventing stale zombie pages (matches `incidents.rs`).
            pending_notifications.extend(build_pagerduty_lifecycle_notifications(
                PagerDutyEventAction::Resolve,
                &claim.fingerprint,
                &primary_channels,
                esc_channels.as_ref(),
                &ws_settings,
            ));
        }
    }

    let incidents_escalated = escalated_rows.len();
    for row in escalated_rows {
        let incident_id = IncidentId::from_uuid(row.try_get::<Uuid, _>("id")?);
        let rule_id = row
            .try_get::<Option<Uuid>, _>("rule_id")?
            .map(RuleId::from_uuid);
        let node_id = row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid);
        let fingerprint: String = row.try_get("fingerprint")?;
        let severity: AlertSeverity = row.try_get::<String, _>("severity")?.parse()?;
        let title: String = row.try_get("title")?;
        let summary: String = row.try_get("summary")?;
        let opened_at: DateTime<Utc> = row.try_get("opened_at")?;
        let escalated_at: DateTime<Utc> = row
            .try_get::<Option<DateTime<Utc>>, _>("escalated_at")?
            .unwrap_or(now);
        let escalation_after_mins: i32 = row.try_get("escalation_after_mins")?;
        let raw_esc_channels: sqlx::types::Json<serde_json::Value> =
            row.try_get("escalation_channels")?;
        let Some(decrypted_esc_channels) = decrypt_channels_best_effort(
            state,
            workspace_id,
            incident_id,
            &raw_esc_channels.0,
            "failed decrypting alert escalation_channels after claim commit",
        )
        .await
        else {
            continue;
        };
        pending_notifications.extend(build_incident_escalation_notifications(
            workspace_id,
            incident_id,
            rule_id,
            node_id,
            &fingerprint,
            severity,
            &title,
            &summary,
            &decrypted_esc_channels,
            &ws_settings,
            opened_at,
            escalated_at,
            escalation_after_mins,
        ));
    }

    for ev in events {
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            ev,
        )
        .await;
    }

    let report = if pending_notifications.is_empty() {
        Default::default()
    } else {
        notifier.dispatch_pending(pending_notifications).await
    };
    Ok(EvaluationSummary {
        workspaces_evaluated: 1,
        incidents_opened,
        incidents_resolved,
        incidents_escalated,
        notifications_sent: report.sent,
        notifications_failed: report.failed,
    })
}

/// Evaluates alerts across every workspace sequentially inside isolated per-workspace RLS transactions.
pub async fn evaluate_all_workspaces_at(
    state: &AppState,
    notifier: &NotifierClient,
    now: DateTime<Utc>,
) -> Result<EvaluationSummary, AppError> {
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(&state.pool)
        .await?;

    let mut total = EvaluationSummary::default();
    for ws_uuid in ws_ids {
        let ws_id = WorkspaceId::from_uuid(ws_uuid);
        match evaluate_workspace_alerts_at(state, notifier, ws_id, now).await {
            Ok(part) => {
                total.workspaces_evaluated += part.workspaces_evaluated;
                total.incidents_opened += part.incidents_opened;
                total.incidents_resolved += part.incidents_resolved;
                total.incidents_escalated += part.incidents_escalated;
                total.notifications_sent += part.notifications_sent;
                total.notifications_failed += part.notifications_failed;
            }
            Err(err) => {
                tracing::warn!(workspace_id = %ws_id, error = ?err, "workspace alert evaluation failed");
            }
        }
    }
    Ok(total)
}

/// Spawns the `15s` continuous alert evaluator loop bound to `CancellationToken`.
pub fn spawn_evaluator_worker(
    state: AppState,
    interval_duration: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    let notifier = NotifierClient::from_config(&state.config);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval_duration);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("alerts evaluator worker shutting down");
                    break;
                }
                _ = tick.tick() => {
                    if !state.advisory_leader.is_leader(crate::ha::advisory_leader::LOCK_ALERTS) {
                        continue;
                    }
                    let fut = evaluate_all_workspaces_at(&state, &notifier, Utc::now());
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => {
                            tracing::info!("alerts evaluator worker cancelled mid-cycle");
                            break;
                        }
                        res = tokio::time::timeout(CYCLE_TIMEOUT, fut) => {
                            if let Ok(Err(err)) = res {
                                tracing::warn!(error = ?err, "alerts evaluation cycle failed");
                            } else if res.is_err() {
                                tracing::warn!("alerts evaluation cycle timed out");
                            }
                        }
                    }
                }
            }
        }
    })
}
