//! Continuous `window_secs` hysteresis evaluator, `idx_incidents_open_fp` storm dedup, and post-TX event dispatch.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ClusterId, IncidentId, NodeHealthSummary, NodeId, RuleId, WorkspaceId};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::alerts::notifiers::{
    NotifierClient, build_incident_escalation_notifications, build_incident_notifications,
};
use crate::alerts::{AlertOperator, MetricKind};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::telemetry::{NodeWindowSample, query_node_window_at};
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const CYCLE_TIMEOUT: Duration = Duration::from_secs(12);
const ESCALATION_CLAIM_LIMIT: i64 = 50;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationSummary {
    pub workspaces_evaluated: usize,
    pub incidents_opened: usize,
    pub incidents_escalated: usize,
    pub notifications_sent: usize,
    pub notifications_failed: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct RuleEvalRecord {
    pub(crate) id: RuleId,
    pub(crate) name: String,
    pub(crate) metric_name: MetricKind,
    pub(crate) operator: AlertOperator,
    pub(crate) threshold: f64,
    pub(crate) window_secs: i32,
    pub(crate) severity: AlertSeverity,
    pub(crate) target_scope: serde_json::Value,
    pub(crate) notify_channels: serde_json::Value,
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
    health_summary: Option<NodeHealthSummary>,
}

#[derive(Debug, Clone)]
struct UptimeProbeEvalRecord {
    id: Uuid,
    name: String,
    url: String,
    last_ok: Option<bool>,
    consecutive_failures: i32,
    last_status_code: Option<i32>,
    last_error: Option<String>,
}

#[derive(Debug, Clone)]
struct FailedBackupEvalRecord {
    id: Uuid,
    node_id: Option<NodeId>,
    occurred_at: DateTime<Utc>,
    error_message: Option<String>,
}

#[derive(Debug, Clone)]
struct K8sCrashloopEvalRecord {
    cluster_id: ClusterId,
    cluster_name: String,
    crashloop_pods: Vec<String>,
}

struct CandidateIncident {
    rule_id: RuleId,
    node_id: Option<NodeId>,
    fingerprint: String,
    severity: AlertSeverity,
    title: String,
    summary: String,
    notify_channels: serde_json::Value,
    target_label: String,
    observed_value: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunMatchDto {
    pub target: String,
    pub node_id: Option<NodeId>,
    pub value: f64,
    pub title: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunRuleResult {
    pub would_fire: bool,
    pub matched_count: usize,
    pub matches: Vec<DryRunMatchDto>,
    pub evaluated_at: DateTime<Utc>,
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
    if window_secs < 15 || !threshold.is_finite() || !metric.is_telemetry_window_metric() {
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
    compute_scoped_incident_fingerprint(rule_id, &target, metric_name)
}

pub(crate) fn compute_scoped_incident_fingerprint(
    rule_id: RuleId,
    target_key: &str,
    metric_name: MetricKind,
) -> String {
    let raw = format!("{rule_id}:{target_key}:{metric_name}");
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Evaluates the count of stopped/OOM containers or failed systemd units reported in a node's [`NodeHealthSummary`].
pub fn evaluate_node_health_metric(
    summary: Option<&NodeHealthSummary>,
    metric: MetricKind,
    operator: AlertOperator,
    threshold: f64,
) -> Option<(bool, f64, Vec<String>)> {
    let items: &[String] = match (summary, metric) {
        (Some(s), MetricKind::ContainerStopped) => &s.stopped_containers,
        (Some(s), MetricKind::ContainerOom) => &s.oom_killed_containers,
        (Some(s), MetricKind::SystemdUnitFailed) => &s.failed_systemd_units,
        (
            None,
            MetricKind::ContainerStopped | MetricKind::ContainerOom | MetricKind::SystemdUnitFailed,
        ) => {
            return Some((false, 0.0, Vec::new()));
        }
        _ => return None,
    };
    let count = items.len() as f64;
    let fired = !items.is_empty() && operator.evaluate(count, threshold);
    Some((fired, count, items.to_vec()))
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
        && node
            .cluster_id
            .is_none_or(|cid| cid.to_string() != target_cluster)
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
        "SELECT id, hostname, cluster_id, runtime_kind, status, last_heartbeat_at, checked_at, created_at, metadata \
         FROM nodes WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let probe_rows = sqlx::query(
        "SELECT id, name, url, last_ok, consecutive_failures, last_status_code, last_error \
         FROM http_uptime_probes WHERE workspace_id = $1 AND enabled = true ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let backup_rows = sqlx::query(
        "SELECT id, node_id, COALESCE(finished_at, started_at) AS occurred_at, error_message \
         FROM backup_runs \
         WHERE workspace_id = $1 \
           AND status = 'failed' \
           AND COALESCE(finished_at, started_at) >= $2 - INTERVAL '24 hours' \
         ORDER BY COALESCE(finished_at, started_at) DESC \
         LIMIT 200",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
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

    let nodes = parse_node_eval_records(node_rows)?;
    let probes = parse_uptime_probe_records(probe_rows)?;
    let failed_backups = parse_failed_backup_records(backup_rows)?;
    let k8s_crashloops = if rules
        .iter()
        .any(|r| r.metric_name == MetricKind::K8sPodCrashloop)
    {
        observe_workspace_k8s_crashloops(state, workspace_id).await
    } else {
        Vec::new()
    };

    let candidates = evaluate_rules_against_state(
        state,
        workspace_id,
        &rules,
        &nodes,
        &probes,
        &failed_backups,
        &k8s_crashloops,
        now,
    )
    .await?;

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
        .bind(cand.node_id.map(|n| n.as_uuid()))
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
                node_id: cand.node_id,
                severity: cand.severity,
                fingerprint: cand.fingerprint.clone(),
            }));
            pending_notifications.extend(build_incident_notifications(
                workspace_id,
                incident_id,
                Some(cand.rule_id),
                cand.node_id,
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

    // Stage-2 Escalation: atomically claim due open unescalated incidents under
    // `FOR UPDATE OF i SKIP LOCKED` inside the same short TX (always runs even when
    // Stage-1 `candidates.is_empty()`), then commit BEFORE decrypting/dispatching I/O.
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
        let decrypted_esc_channels = match crate::crypto::decrypt_notify_channels_secrets(
            &state.crypto,
            workspace_id,
            &raw_esc_channels.0,
        )
        .await
        {
            Ok(channels) => channels,
            Err(err) => {
                tracing::error!(
                    workspace_id = %workspace_id,
                    incident_id = %incident_id,
                    rule_id = ?rule_id,
                    error = ?err,
                    "failed decrypting alert escalation_channels after claim commit; skipping escalation notification for this incident"
                );
                continue;
            }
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

    let report = if pending_notifications.is_empty() {
        Default::default()
    } else {
        notifier.dispatch_pending(pending_notifications).await
    };
    Ok(EvaluationSummary {
        workspaces_evaluated: 1,
        incidents_opened,
        incidents_escalated,
        notifications_sent: report.sent,
        notifications_failed: report.failed,
    })
}

fn parse_node_eval_records(
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<NodeEvalRecord>, AppError> {
    let mut nodes = Vec::with_capacity(rows.len());
    for n in rows {
        let meta: sqlx::types::Json<serde_json::Value> = n.try_get("metadata")?;
        let health_summary = meta
            .0
            .get("health_summary")
            .and_then(|v| serde_json::from_value::<NodeHealthSummary>(v.clone()).ok());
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
            health_summary,
        });
    }
    Ok(nodes)
}

fn parse_uptime_probe_records(
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<UptimeProbeEvalRecord>, AppError> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(UptimeProbeEvalRecord {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            url: r.try_get("url")?,
            last_ok: r.try_get("last_ok")?,
            consecutive_failures: r.try_get("consecutive_failures")?,
            last_status_code: r.try_get("last_status_code")?,
            last_error: r.try_get("last_error")?,
        });
    }
    Ok(out)
}

fn parse_failed_backup_records(
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<FailedBackupEvalRecord>, AppError> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(FailedBackupEvalRecord {
            id: r.try_get("id")?,
            node_id: r
                .try_get::<Option<Uuid>, _>("node_id")?
                .map(NodeId::from_uuid),
            occurred_at: r.try_get("occurred_at")?,
            error_message: r.try_get("error_message")?,
        });
    }
    Ok(out)
}

async fn observe_workspace_k8s_crashloops(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Vec<K8sCrashloopEvalRecord> {
    let clusters: Vec<(Uuid, String)> = match begin_workspace_tx(&state.pool, workspace_id).await {
        Ok(mut tx) => {
            let rows = sqlx::query(
                "SELECT id, name FROM clusters WHERE workspace_id = $1 ORDER BY id ASC LIMIT 20",
            )
            .bind(workspace_id.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap_or_default();
            if let Err(err) = tx.commit().await {
                tracing::trace!(error = ?err, "k8s crashloop cluster list tx commit failed");
            }
            rows.into_iter()
                .filter_map(|r| {
                    Some((
                        r.try_get::<Uuid, _>("id").ok()?,
                        r.try_get::<String, _>("name").ok()?,
                    ))
                })
                .collect()
        }
        Err(_) => return Vec::new(),
    };
    if clusters.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (cid_uuid, cname) in clusters {
        let cluster_id = ClusterId::from_uuid(cid_uuid);
        let Ok(Some(client)) = crate::workloads::k8s::resolve_workspace_k8s_client_pg(
            state,
            workspace_id,
            Some(cluster_id),
        )
        .await
        else {
            continue;
        };
        let Ok((status, body)) = client
            .request_json(http::Method::GET, "/api/v1/pods?limit=500", None, None)
            .await
        else {
            continue;
        };
        if !status.is_success() {
            continue;
        }
        let mut bad_pods = Vec::new();
        if let Some(items) = body.get("items").and_then(serde_json::Value::as_array) {
            for pod in items {
                let ns = pod
                    .pointer("/metadata/namespace")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("default");
                let name = pod
                    .pointer("/metadata/name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let statuses = pod
                    .pointer("/status/containerStatuses")
                    .and_then(serde_json::Value::as_array);
                let is_crashloop = statuses.is_some_and(|arr| {
                    arr.iter().any(|cs| {
                        let reason = cs
                            .pointer("/state/waiting/reason")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        matches!(
                            reason,
                            "CrashLoopBackOff" | "ImagePullBackOff" | "ErrImagePull"
                        )
                    })
                });
                if is_crashloop && !name.is_empty() {
                    bad_pods.push(format!("{ns}/{name}"));
                }
            }
        }
        if !bad_pods.is_empty() {
            out.push(K8sCrashloopEvalRecord {
                cluster_id,
                cluster_name: cname,
                crashloop_pods: bad_pods,
            });
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_rules_against_state(
    state: &AppState,
    workspace_id: WorkspaceId,
    rules: &[RuleEvalRecord],
    nodes: &[NodeEvalRecord],
    probes: &[UptimeProbeEvalRecord],
    failed_backups: &[FailedBackupEvalRecord],
    k8s_crashloops: &[K8sCrashloopEvalRecord],
    now: DateTime<Utc>,
) -> Result<Vec<CandidateIncident>, AppError> {
    let mut sample_cache: HashMap<(NodeId, i32), Vec<NodeWindowSample>> = HashMap::new();
    let mut candidates = Vec::new();

    for rule in rules {
        match rule.metric_name {
            MetricKind::CpuPct
            | MetricKind::MemPct
            | MetricKind::DiskPct
            | MetricKind::Load1m
            | MetricKind::NodeOffline => {
                for node in nodes {
                    if !rule_matches_node(&rule.target_scope, node) {
                        continue;
                    }
                    let (fired, observed_val) = if rule.metric_name == MetricKind::NodeOffline {
                        let f = evaluate_node_offline_hysteresis(
                            &node.status,
                            node.last_heartbeat_at,
                            node.checked_at,
                            node.created_at,
                            i64::from(rule.window_secs),
                            now,
                        );
                        (f, if f { 1.0 } else { 0.0 })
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
                        let f = evaluate_metric_hysteresis(
                            samples,
                            rule.metric_name,
                            rule.operator,
                            rule.threshold,
                            i64::from(rule.window_secs),
                            now,
                        );
                        let last_val = samples
                            .last()
                            .and_then(|s| rule.metric_name.extract(s))
                            .unwrap_or(0.0);
                        (f, last_val)
                    };

                    if fired {
                        let fp =
                            compute_incident_fingerprint(rule.id, Some(node.id), rule.metric_name);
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
                            node_id: Some(node.id),
                            fingerprint: fp,
                            severity: rule.severity,
                            title,
                            summary,
                            notify_channels: rule.notify_channels.clone(),
                            target_label: node.hostname.clone(),
                            observed_value: observed_val,
                        });
                    }
                }
            }
            MetricKind::ContainerStopped
            | MetricKind::ContainerOom
            | MetricKind::SystemdUnitFailed => {
                for node in nodes {
                    if !rule_matches_node(&rule.target_scope, node) {
                        continue;
                    }
                    if let Some((true, count, names)) = evaluate_node_health_metric(
                        node.health_summary.as_ref(),
                        rule.metric_name,
                        rule.operator,
                        rule.threshold,
                    ) {
                        let fp =
                            compute_incident_fingerprint(rule.id, Some(node.id), rule.metric_name);
                        let preview = names.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                        let title = format!("{} on {}", rule.name, node.hostname);
                        let summary = format!(
                            "{} reported {} affected item(s) on {}: {}",
                            rule.metric_name,
                            names.len(),
                            node.hostname,
                            preview
                        );
                        candidates.push(CandidateIncident {
                            rule_id: rule.id,
                            node_id: Some(node.id),
                            fingerprint: fp,
                            severity: rule.severity,
                            title,
                            summary,
                            notify_channels: rule.notify_channels.clone(),
                            target_label: node.hostname.clone(),
                            observed_value: count,
                        });
                    }
                }
            }
            MetricKind::HttpEndpointDown => {
                let scoped_probe_id = rule
                    .target_scope
                    .get("probe_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim);
                for probe in probes {
                    if let Some(pid) = scoped_probe_id
                        && pid != probe.id.to_string()
                    {
                        continue;
                    }
                    if probe.last_ok == Some(false) {
                        let failures = f64::from(probe.consecutive_failures.max(1));
                        if rule.operator.evaluate(failures, rule.threshold) {
                            let fp = compute_scoped_incident_fingerprint(
                                rule.id,
                                &format!("probe:{}", probe.id),
                                rule.metric_name,
                            );
                            let detail =
                                probe.last_error.as_deref().unwrap_or("probe check failed");
                            let status_note = probe
                                .last_status_code
                                .map(|c| format!(" (HTTP {c})"))
                                .unwrap_or_default();
                            candidates.push(CandidateIncident {
                                rule_id: rule.id,
                                node_id: None,
                                fingerprint: fp,
                                severity: rule.severity,
                                title: format!("{}: {}", rule.name, probe.name),
                                summary: format!(
                                    "HTTP uptime probe '{}' ({}) failed {} consecutive check(s){}: {}",
                                    probe.name,
                                    probe.url,
                                    probe.consecutive_failures.max(1),
                                    status_note,
                                    detail
                                ),
                                notify_channels: rule.notify_channels.clone(),
                                target_label: probe.name.clone(),
                                observed_value: failures,
                            });
                        }
                    }
                }
            }
            MetricKind::BackupFailed => {
                let cutoff = now - ChronoDuration::seconds(i64::from(rule.window_secs));
                let scoped_node = rule
                    .target_scope
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<NodeId>().ok());
                let matched: Vec<&FailedBackupEvalRecord> = failed_backups
                    .iter()
                    .filter(|b| {
                        b.occurred_at >= cutoff
                            && scoped_node.is_none_or(|nid| b.node_id == Some(nid))
                    })
                    .collect();
                let count = matched.len() as f64;
                if !matched.is_empty() && rule.operator.evaluate(count, rule.threshold) {
                    let latest = matched[0];
                    let fp =
                        compute_incident_fingerprint(rule.id, latest.node_id, rule.metric_name);
                    let err_note = latest
                        .error_message
                        .as_deref()
                        .unwrap_or("backup execution failed");
                    candidates.push(CandidateIncident {
                        rule_id: rule.id,
                        node_id: latest.node_id,
                        fingerprint: fp,
                        severity: rule.severity,
                        title: format!("{} ({} failed)", rule.name, matched.len()),
                        summary: format!(
                            "{} backup run(s) failed within {}s (latest run {}: {})",
                            matched.len(),
                            rule.window_secs,
                            latest.id,
                            err_note
                        ),
                        notify_channels: rule.notify_channels.clone(),
                        target_label: latest
                            .node_id
                            .map_or_else(|| "workspace".to_owned(), |n| n.to_string()),
                        observed_value: count,
                    });
                }
            }
            MetricKind::K8sPodCrashloop => {
                let scoped_cluster = rule
                    .target_scope
                    .get("cluster_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim);
                for cl in k8s_crashloops {
                    if let Some(cid) = scoped_cluster
                        && cid != cl.cluster_id.to_string()
                    {
                        continue;
                    }
                    let count = cl.crashloop_pods.len() as f64;
                    if !cl.crashloop_pods.is_empty()
                        && rule.operator.evaluate(count, rule.threshold)
                    {
                        let fp = compute_scoped_incident_fingerprint(
                            rule.id,
                            &format!("cluster:{}", cl.cluster_id),
                            rule.metric_name,
                        );
                        let preview = cl
                            .crashloop_pods
                            .iter()
                            .take(5)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ");
                        candidates.push(CandidateIncident {
                            rule_id: rule.id,
                            node_id: None,
                            fingerprint: fp,
                            severity: rule.severity,
                            title: format!("{} in cluster {}", rule.name, cl.cluster_name),
                            summary: format!(
                                "{} Kubernetes pod(s) in CrashLoopBackOff/ImagePullBackOff in {}: {}",
                                cl.crashloop_pods.len(),
                                cl.cluster_name,
                                preview
                            ),
                            notify_channels: rule.notify_channels.clone(),
                            target_label: cl.cluster_name.clone(),
                            observed_value: count,
                        });
                    }
                }
            }
        }
    }

    Ok(candidates)
}

/// Evaluates one proposed rule against live workspace state with ZERO DB writes and ZERO notifications.
pub(crate) async fn dry_run_rule_against_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
    rule: RuleEvalRecord,
    now: DateTime<Utc>,
) -> Result<DryRunRuleResult, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let node_rows = sqlx::query(
        "SELECT id, hostname, cluster_id, runtime_kind, status, last_heartbeat_at, checked_at, created_at, metadata \
         FROM nodes WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    let probe_rows = sqlx::query(
        "SELECT id, name, url, last_ok, consecutive_failures, last_status_code, last_error \
         FROM http_uptime_probes WHERE workspace_id = $1 AND enabled = true ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    let backup_rows = sqlx::query(
        "SELECT id, node_id, COALESCE(finished_at, started_at) AS occurred_at, error_message \
         FROM backup_runs \
         WHERE workspace_id = $1 \
           AND status = 'failed' \
           AND COALESCE(finished_at, started_at) >= $2 - INTERVAL '24 hours' \
         ORDER BY COALESCE(finished_at, started_at) DESC \
         LIMIT 200",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let nodes = parse_node_eval_records(node_rows)?;
    let probes = parse_uptime_probe_records(probe_rows)?;
    let failed_backups = parse_failed_backup_records(backup_rows)?;
    let k8s_crashloops = if rule.metric_name == MetricKind::K8sPodCrashloop {
        observe_workspace_k8s_crashloops(state, workspace_id).await
    } else {
        Vec::new()
    };

    let cands = evaluate_rules_against_state(
        state,
        workspace_id,
        &[rule],
        &nodes,
        &probes,
        &failed_backups,
        &k8s_crashloops,
        now,
    )
    .await?;

    let matches: Vec<DryRunMatchDto> = cands
        .into_iter()
        .map(|c| DryRunMatchDto {
            target: c.target_label,
            node_id: c.node_id,
            value: c.observed_value,
            title: c.title,
            summary: c.summary,
        })
        .collect();
    Ok(DryRunRuleResult {
        would_fire: !matches.is_empty(),
        matched_count: matches.len(),
        matches,
        evaluated_at: now,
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
