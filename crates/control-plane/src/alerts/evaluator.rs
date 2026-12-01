//! Continuous `window_secs` hysteresis evaluator, `idx_incidents_open_fp` storm dedup, and post-TX event dispatch.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ClusterId, IncidentId, NodeId, RuleId, WorkspaceId};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::alerts::notifiers::{NotifierClient, build_incident_notifications};
use crate::alerts::{AlertOperator, MetricKind};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::telemetry::{NodeWindowSample, query_node_window_at};
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const CYCLE_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationSummary {
    pub workspaces_evaluated: usize,
    pub incidents_opened: usize,
    pub notifications_sent: usize,
    pub notifications_failed: usize,
}

#[derive(Debug, Clone)]
struct RuleEvalRecord {
    id: RuleId,
    name: String,
    metric_name: MetricKind,
    operator: AlertOperator,
    threshold: f64,
    window_secs: i32,
    severity: AlertSeverity,
    target_scope: serde_json::Value,
    notify_channels: serde_json::Value,
}

#[derive(Debug, Clone)]
struct NodeEvalRecord {
    id: NodeId,
    hostname: String,
    cluster_id: Option<ClusterId>,
    runtime_kind: String,
    status: String,
    last_heartbeat_at: Option<DateTime<Utc>>,
    checked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

struct CandidateIncident {
    rule_id: RuleId,
    node_id: NodeId,
    fingerprint: String,
    severity: AlertSeverity,
    title: String,
    summary: String,
    notify_channels: serde_json::Value,
}

/// Evaluates continuous `window_secs` hysteresis over `[now - window_secs, now]`.
/// Fires ONLY when `>= 2` samples exist, span `>= 50%` of `window_secs`, AND every in-window sample breaches `threshold`.
pub fn evaluate_metric_hysteresis(
    samples: &[NodeWindowSample],
    metric: MetricKind,
    operator: AlertOperator,
    threshold: f64,
    window_secs: i64,
    now: DateTime<Utc>,
) -> bool {
    if window_secs < 15 || !threshold.is_finite() || metric == MetricKind::NodeOffline {
        return false;
    }

    let window_start = now - ChronoDuration::seconds(window_secs);
    let mut count = 0_usize;
    let mut min_ts: Option<DateTime<Utc>> = None;
    let mut max_ts: Option<DateTime<Utc>> = None;

    for sample in samples {
        if sample.ts < window_start || sample.ts > now {
            continue;
        }
        let Some(val) = metric.extract(sample) else {
            return false;
        };
        if !operator.evaluate(val, threshold) {
            return false;
        }
        count += 1;
        min_ts = Some(min_ts.map_or(sample.ts, |prev| prev.min(sample.ts)));
        max_ts = Some(max_ts.map_or(sample.ts, |prev| prev.max(sample.ts)));
    }

    let (Some(first), Some(last)) = (min_ts, max_ts) else {
        return false;
    };
    if count < 2 {
        return false;
    }

    let span_ms = (last - first).num_milliseconds();
    span_ms >= window_secs.saturating_mul(500)
}

/// Evaluates `node_offline` hysteresis: node must be `'offline'` and silent for `>= window_secs`.
pub fn evaluate_node_offline_hysteresis(
    status: &str,
    last_heartbeat_at: Option<DateTime<Utc>>,
    checked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    window_secs: i64,
    now: DateTime<Utc>,
) -> bool {
    if window_secs < 15 || status != "offline" {
        return false;
    }
    let reference_ts = last_heartbeat_at.or(checked_at).unwrap_or(created_at);
    (now - reference_ts) >= ChronoDuration::seconds(window_secs)
}

/// Deterministic SHA-256 fingerprint keying `idx_incidents_open_fp` storm deduplication.
pub fn compute_incident_fingerprint(
    rule_id: RuleId,
    node_id: Option<NodeId>,
    metric_name: MetricKind,
) -> String {
    let target = node_id.map_or_else(|| "global".to_owned(), |id| id.to_string());
    let raw = format!("{rule_id}:{target}:{metric_name}");
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn rule_matches_node(scope: &serde_json::Value, node: &NodeEvalRecord) -> bool {
    let Some(obj) = scope.as_object() else {
        return true;
    };
    if let Some(target_node) = obj.get("node_id").and_then(|v| v.as_str())
        && target_node != node.id.to_string()
    {
        return false;
    }
    if let Some(arr) = obj.get("node_ids").and_then(|v| v.as_array()) {
        let id_str = node.id.to_string();
        if !arr.iter().any(|v| v.as_str() == Some(id_str.as_str())) {
            return false;
        }
    }
    if let Some(target_cluster) = obj.get("cluster_id").and_then(|v| v.as_str())
        && !node
            .cluster_id
            .is_some_and(|cid| cid.to_string() == target_cluster)
    {
        return false;
    }
    if let Some(target_rt) = obj.get("runtime_kind").and_then(|v| v.as_str())
        && target_rt != node.runtime_kind
    {
        return false;
    }
    true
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

    let node_rows = sqlx::query(
        "SELECT id, hostname, cluster_id, runtime_kind, status, last_heartbeat_at, checked_at, created_at \
         FROM nodes WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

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

    let mut nodes = Vec::with_capacity(node_rows.len());
    for n in node_rows {
        nodes.push(NodeEvalRecord {
            id: NodeId::from_uuid(n.try_get("id")?),
            hostname: n.try_get("hostname")?,
            cluster_id: n
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid),
            runtime_kind: n.try_get("runtime_kind")?,
            status: n.try_get("status")?,
            last_heartbeat_at: n.try_get("last_heartbeat_at")?,
            checked_at: n.try_get("checked_at")?,
            created_at: n.try_get("created_at")?,
        });
    }

    let mut sample_cache: HashMap<(NodeId, i32), Vec<NodeWindowSample>> = HashMap::new();
    let mut candidates = Vec::new();
    for rule in &rules {
        for node in &nodes {
            if !rule_matches_node(&rule.target_scope, node) {
                continue;
            }
            let fired = if rule.metric_name == MetricKind::NodeOffline {
                evaluate_node_offline_hysteresis(
                    &node.status,
                    node.last_heartbeat_at,
                    node.checked_at,
                    node.created_at,
                    i64::from(rule.window_secs),
                    now,
                )
            } else {
                let key = (node.id, rule.window_secs);
                let samples = match sample_cache.entry(key) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let fetched = query_node_window_at(
                            &state.pool,
                            workspace_id,
                            node.id,
                            now,
                            i64::from(rule.window_secs),
                        )
                        .await?;
                        entry.insert(fetched)
                    }
                };
                evaluate_metric_hysteresis(
                    samples,
                    rule.metric_name,
                    rule.operator,
                    rule.threshold,
                    i64::from(rule.window_secs),
                    now,
                )
            };

            if fired {
                let fp = compute_incident_fingerprint(rule.id, Some(node.id), rule.metric_name);
                let title = format!("{} on {}", rule.name, node.hostname);
                let summary = if rule.metric_name == MetricKind::NodeOffline {
                    format!(
                        "Node {} offline for >= {}s",
                        node.hostname, rule.window_secs
                    )
                } else {
                    format!(
                        "{} {} {} continuously over {}s on {}",
                        rule.metric_name,
                        rule.operator,
                        rule.threshold,
                        rule.window_secs,
                        node.hostname
                    )
                };
                candidates.push(CandidateIncident {
                    rule_id: rule.id,
                    node_id: node.id,
                    fingerprint: fp,
                    severity: rule.severity,
                    title,
                    summary,
                    notify_channels: rule.notify_channels.clone(),
                });
            }
        }
    }

    if candidates.is_empty() {
        return Ok(EvaluationSummary {
            workspaces_evaluated: 1,
            ..Default::default()
        });
    }

    let mut events = Vec::new();
    let mut pending_notifications = Vec::new();
    let mut tx2 = begin_workspace_tx(&state.pool, workspace_id).await?;
    for cand in &candidates {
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
        .bind(cand.rule_id.as_uuid())
        .bind(cand.node_id.as_uuid())
        .bind(&cand.fingerprint)
        .bind(cand.severity.as_str())
        .bind(&cand.title)
        .bind(&cand.summary)
        .bind(now)
        .fetch_optional(&mut *tx2)
        .await?;

        if let Some(inc_uuid) = inserted {
            let incident_id = IncidentId::from_uuid(inc_uuid);
            events.push(SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id,
                incident_id,
                rule_id: Some(cand.rule_id),
                node_id: Some(cand.node_id),
                severity: cand.severity,
                fingerprint: cand.fingerprint.clone(),
            }));
            pending_notifications.extend(build_incident_notifications(
                workspace_id,
                incident_id,
                Some(cand.rule_id),
                Some(cand.node_id),
                &cand.fingerprint,
                cand.severity,
                &cand.title,
                &cand.summary,
                &cand.notify_channels,
                &ws_settings,
                now,
            ));
        }
    }
    tx2.commit().await?;

    let incidents_opened = events.len();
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

    let report = notifier.dispatch_pending(pending_notifications).await;
    Ok(EvaluationSummary {
        workspaces_evaluated: 1,
        incidents_opened,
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
