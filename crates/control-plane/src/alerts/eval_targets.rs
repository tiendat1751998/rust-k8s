//! Pure alert rule hysteresis, target observation (nodes, uptime probes, backups, K8s crashloops), and dry-run evaluation.

#![forbid(unsafe_code)]

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ClusterId, NodeHealthSummary, NodeId, RuleId, WorkspaceId};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::alerts::{AlertOperator, MetricKind};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::inventory::NodeStatus;
use crate::telemetry::{NodeWindowSample, query_node_window_at};
use crate::{AlertSeverity, AppState};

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
pub(crate) struct NodeEvalRecord {
    pub(crate) id: NodeId,
    pub(crate) hostname: String,
    pub(crate) cluster_id: Option<ClusterId>,
    pub(crate) runtime_kind: String,
    pub(crate) status: NodeStatus,
    pub(crate) last_heartbeat_at: Option<DateTime<Utc>>,
    pub(crate) checked_at: Option<DateTime<Utc>>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) health_summary: Option<NodeHealthSummary>,
}

#[derive(Debug, Clone)]
pub(crate) struct UptimeProbeEvalRecord {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) last_ok: Option<bool>,
    pub(crate) consecutive_failures: i32,
    pub(crate) last_status_code: Option<i32>,
    pub(crate) last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupRunOutcome {
    Failed,
    Succeeded,
}

#[derive(Debug, Clone)]
pub(crate) struct BackupEvalRecord {
    pub(crate) id: Uuid,
    pub(crate) node_id: Option<NodeId>,
    pub(crate) outcome: BackupRunOutcome,
    pub(crate) occurred_at: DateTime<Utc>,
    pub(crate) error_message: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct K8sCrashloopEvalRecord {
    pub(crate) cluster_id: ClusterId,
    pub(crate) cluster_name: String,
    pub(crate) crashloop_pods: Vec<String>,
}

pub(crate) struct WorkspaceEvalTargets {
    pub(crate) nodes: Vec<NodeEvalRecord>,
    pub(crate) probes: Vec<UptimeProbeEvalRecord>,
    pub(crate) backups: Vec<BackupEvalRecord>,
}

pub(crate) enum TargetEvalOutcome {
    Breached {
        title: String,
        summary: String,
        observed_value: f64,
    },
    StillBreachingNoNewIncident,
    Healthy {
        observed_value: f64,
    },
    NoObservation,
}

pub(crate) struct TargetEvaluation {
    pub(crate) rule_id: RuleId,
    pub(crate) metric_name: MetricKind,
    pub(crate) cluster_id: Option<ClusterId>,
    pub(crate) node_id: Option<NodeId>,
    pub(crate) deploy_app_id: Option<Uuid>,
    pub(crate) fingerprint: String,
    pub(crate) severity: AlertSeverity,
    pub(crate) notify_channels: serde_json::Value,
    pub(crate) target_label: String,
    pub(crate) outcome: TargetEvalOutcome,
}

impl TargetEvaluation {
    #[allow(clippy::too_many_arguments)]
    fn for_rule(
        rule: &RuleEvalRecord,
        cluster_id: Option<ClusterId>,
        node_id: Option<NodeId>,
        deploy_app_id: Option<Uuid>,
        fingerprint: String,
        target_label: String,
        outcome: TargetEvalOutcome,
    ) -> Self {
        Self {
            rule_id: rule.id,
            metric_name: rule.metric_name,
            cluster_id,
            node_id,
            deploy_app_id,
            fingerprint,
            severity: rule.severity,
            notify_channels: rule.notify_channels.clone(),
            target_label,
            outcome,
        }
    }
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
    if window_secs < 15 || status.parse::<NodeStatus>().ok() != Some(NodeStatus::Offline) {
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

fn scope_deploy_app_id(scope: &serde_json::Value) -> Option<Uuid> {
    scope
        .get("deploy_app_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
}

fn scope_cluster_id(scope: &serde_json::Value) -> Option<ClusterId> {
    scope
        .get("cluster_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<ClusterId>().ok())
}

pub(crate) async fn load_eval_targets_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<WorkspaceEvalTargets, AppError> {
    let node_rows = sqlx::query(
        "SELECT id, hostname, cluster_id, runtime_kind, status, last_heartbeat_at, checked_at, created_at, metadata \
         FROM nodes WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut **tx)
    .await?;

    let probe_rows = sqlx::query(
        "SELECT id, name, url, last_ok, consecutive_failures, last_status_code, last_error \
         FROM http_uptime_probes WHERE workspace_id = $1 AND enabled = true ORDER BY id ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut **tx)
    .await?;

    let backup_rows = sqlx::query(
        "SELECT id, node_id, status, COALESCE(finished_at, started_at) AS occurred_at, error_message \
         FROM backup_runs \
         WHERE workspace_id = $1 \
           AND status IN ('failed', 'succeeded') \
           AND COALESCE(finished_at, started_at) >= $2 - INTERVAL '24 hours' \
         ORDER BY COALESCE(finished_at, started_at) DESC \
         LIMIT 200",
    )
    .bind(workspace_id.as_uuid())
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    Ok(WorkspaceEvalTargets {
        nodes: parse_node_eval_records(node_rows)?,
        probes: parse_uptime_probe_records(probe_rows)?,
        backups: parse_backup_eval_records(backup_rows)?,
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
            status: n.try_get::<String, _>("status")?.parse()?,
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

fn parse_backup_eval_records(
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<BackupEvalRecord>, AppError> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let raw_status: String = r.try_get("status")?;
        let outcome = match raw_status.as_str() {
            "failed" => BackupRunOutcome::Failed,
            "succeeded" => BackupRunOutcome::Succeeded,
            _ => continue,
        };
        out.push(BackupEvalRecord {
            id: r.try_get("id")?,
            node_id: r
                .try_get::<Option<Uuid>, _>("node_id")?
                .map(NodeId::from_uuid),
            outcome,
            occurred_at: r.try_get("occurred_at")?,
            error_message: r.try_get("error_message")?,
        });
    }
    Ok(out)
}

pub(crate) async fn observe_workspace_k8s_crashloops(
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
        out.push(K8sCrashloopEvalRecord {
            cluster_id,
            cluster_name: cname,
            crashloop_pods: bad_pods,
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_rules_against_state(
    state: &AppState,
    workspace_id: WorkspaceId,
    rules: &[RuleEvalRecord],
    nodes: &[NodeEvalRecord],
    probes: &[UptimeProbeEvalRecord],
    backups: &[BackupEvalRecord],
    k8s_crashloops: &[K8sCrashloopEvalRecord],
    now: DateTime<Utc>,
) -> Result<Vec<TargetEvaluation>, AppError> {
    let mut sample_cache: HashMap<(NodeId, i32), Vec<NodeWindowSample>> = HashMap::new();
    let mut out = Vec::new();

    for rule in rules {
        let deploy_app_id = scope_deploy_app_id(&rule.target_scope);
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
                    let fp = compute_incident_fingerprint(rule.id, Some(node.id), rule.metric_name);
                    let outcome = if rule.metric_name == MetricKind::NodeOffline {
                        if evaluate_node_offline_hysteresis(
                            node.status.as_str(),
                            node.last_heartbeat_at,
                            node.checked_at,
                            node.created_at,
                            i64::from(rule.window_secs),
                            now,
                        ) {
                            TargetEvalOutcome::Breached {
                                title: format!("{} on {}", rule.name, node.hostname),
                                summary: format!(
                                    "Node {} offline for >= {}s",
                                    node.hostname, rule.window_secs
                                ),
                                observed_value: 1.0,
                            }
                        } else {
                            match node.status {
                                NodeStatus::Online => TargetEvalOutcome::Healthy {
                                    observed_value: 0.0,
                                },
                                NodeStatus::Offline => {
                                    TargetEvalOutcome::StillBreachingNoNewIncident
                                }
                                NodeStatus::Degraded => TargetEvalOutcome::NoObservation,
                            }
                        }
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
                        let window_start =
                            now - ChronoDuration::seconds(i64::from(rule.window_secs));
                        let latest_in_window = samples
                            .iter()
                            .filter(|s| s.ts >= window_start && s.ts <= now)
                            .filter_map(|s| rule.metric_name.extract(s).map(|v| (s.ts, v)))
                            .max_by_key(|(ts, _)| *ts)
                            .map(|(_, v)| v);
                        if evaluate_metric_hysteresis(
                            samples,
                            rule.metric_name,
                            rule.operator,
                            rule.threshold,
                            i64::from(rule.window_secs),
                            now,
                        ) {
                            TargetEvalOutcome::Breached {
                                title: format!("{} on {}", rule.name, node.hostname),
                                summary: format!(
                                    "{} {} {} continuously over {}s on {}",
                                    rule.metric_name,
                                    rule.operator,
                                    rule.threshold,
                                    rule.window_secs,
                                    node.hostname
                                ),
                                observed_value: latest_in_window.unwrap_or(0.0),
                            }
                        } else if let Some(latest_val) = latest_in_window {
                            if rule.operator.evaluate(latest_val, rule.threshold) {
                                TargetEvalOutcome::StillBreachingNoNewIncident
                            } else {
                                TargetEvalOutcome::Healthy {
                                    observed_value: latest_val,
                                }
                            }
                        } else {
                            TargetEvalOutcome::NoObservation
                        }
                    };
                    out.push(TargetEvaluation::for_rule(
                        rule,
                        node.cluster_id,
                        Some(node.id),
                        deploy_app_id,
                        fp,
                        node.hostname.clone(),
                        outcome,
                    ));
                }
            }
            MetricKind::ContainerStopped
            | MetricKind::ContainerOom
            | MetricKind::SystemdUnitFailed => {
                for node in nodes {
                    if !rule_matches_node(&rule.target_scope, node) {
                        continue;
                    }
                    let fp = compute_incident_fingerprint(rule.id, Some(node.id), rule.metric_name);
                    let outcome = if node.health_summary.is_none() {
                        TargetEvalOutcome::NoObservation
                    } else if let Some((fired, count, names)) = evaluate_node_health_metric(
                        node.health_summary.as_ref(),
                        rule.metric_name,
                        rule.operator,
                        rule.threshold,
                    ) {
                        if fired {
                            let preview =
                                names.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                            TargetEvalOutcome::Breached {
                                title: format!("{} on {}", rule.name, node.hostname),
                                summary: format!(
                                    "{} reported {} affected item(s) on {}: {}",
                                    rule.metric_name,
                                    names.len(),
                                    node.hostname,
                                    preview
                                ),
                                observed_value: count,
                            }
                        } else {
                            TargetEvalOutcome::Healthy {
                                observed_value: count,
                            }
                        }
                    } else {
                        TargetEvalOutcome::NoObservation
                    };
                    out.push(TargetEvaluation::for_rule(
                        rule,
                        node.cluster_id,
                        Some(node.id),
                        deploy_app_id,
                        fp,
                        node.hostname.clone(),
                        outcome,
                    ));
                }
            }
            MetricKind::HttpEndpointDown => {
                let scoped_probe_id = rule
                    .target_scope
                    .get("probe_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim);
                let rule_cluster_id = scope_cluster_id(&rule.target_scope);
                for probe in probes {
                    if let Some(pid) = scoped_probe_id
                        && pid != probe.id.to_string()
                    {
                        continue;
                    }
                    let fp = compute_scoped_incident_fingerprint(
                        rule.id,
                        &format!("probe:{}", probe.id),
                        rule.metric_name,
                    );
                    let outcome = match probe.last_ok {
                        None => TargetEvalOutcome::NoObservation,
                        Some(true) => TargetEvalOutcome::Healthy {
                            observed_value: 0.0,
                        },
                        Some(false) => {
                            let failures = f64::from(probe.consecutive_failures.max(1));
                            if rule.operator.evaluate(failures, rule.threshold) {
                                let detail =
                                    probe.last_error.as_deref().unwrap_or("probe check failed");
                                let status_note = probe
                                    .last_status_code
                                    .map(|c| format!(" (HTTP {c})"))
                                    .unwrap_or_default();
                                TargetEvalOutcome::Breached {
                                    title: format!("{}: {}", rule.name, probe.name),
                                    summary: format!(
                                        "HTTP uptime probe '{}' ({}) failed {} consecutive check(s){}: {}",
                                        probe.name,
                                        probe.url,
                                        probe.consecutive_failures.max(1),
                                        status_note,
                                        detail
                                    ),
                                    observed_value: failures,
                                }
                            } else {
                                TargetEvalOutcome::StillBreachingNoNewIncident
                            }
                        }
                    };
                    out.push(TargetEvaluation::for_rule(
                        rule,
                        rule_cluster_id,
                        None,
                        deploy_app_id,
                        fp,
                        probe.name.clone(),
                        outcome,
                    ));
                }
            }
            MetricKind::BackupFailed => {
                let cutoff = now - ChronoDuration::seconds(i64::from(rule.window_secs));
                let scoped_node = rule
                    .target_scope
                    .get("node_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<NodeId>().ok());
                let rule_cluster_id = scope_cluster_id(&rule.target_scope);
                let failed: Vec<&BackupEvalRecord> = backups
                    .iter()
                    .filter(|b| {
                        b.outcome == BackupRunOutcome::Failed
                            && b.occurred_at >= cutoff
                            && scoped_node.is_none_or(|nid| b.node_id == Some(nid))
                    })
                    .collect();
                let count = failed.len() as f64;
                if !failed.is_empty() && rule.operator.evaluate(count, rule.threshold) {
                    let latest = failed[0];
                    let fp =
                        compute_incident_fingerprint(rule.id, latest.node_id, rule.metric_name);
                    let err_note = latest
                        .error_message
                        .as_deref()
                        .unwrap_or("backup execution failed");
                    let node_cluster = latest.node_id.and_then(|nid| {
                        nodes
                            .iter()
                            .find(|n| n.id == nid)
                            .and_then(|n| n.cluster_id)
                    });
                    out.push(TargetEvaluation::for_rule(
                        rule,
                        node_cluster.or(rule_cluster_id),
                        latest.node_id,
                        deploy_app_id,
                        fp,
                        latest
                            .node_id
                            .map_or_else(|| "workspace".to_owned(), |n| n.to_string()),
                        TargetEvalOutcome::Breached {
                            title: format!("{} ({} failed)", rule.name, failed.len()),
                            summary: format!(
                                "{} backup run(s) failed within {}s (latest run {}: {})",
                                failed.len(),
                                rule.window_secs,
                                latest.id,
                                err_note
                            ),
                            observed_value: count,
                        },
                    ));
                } else {
                    let mut seen_nodes = HashSet::new();
                    for b in backups.iter().filter(|b| {
                        b.outcome == BackupRunOutcome::Succeeded
                            && b.occurred_at >= cutoff
                            && scoped_node.is_none_or(|nid| b.node_id == Some(nid))
                    }) {
                        if seen_nodes.insert(b.node_id) {
                            let fp =
                                compute_incident_fingerprint(rule.id, b.node_id, rule.metric_name);
                            let node_cluster = b.node_id.and_then(|nid| {
                                nodes
                                    .iter()
                                    .find(|n| n.id == nid)
                                    .and_then(|n| n.cluster_id)
                            });
                            out.push(TargetEvaluation::for_rule(
                                rule,
                                node_cluster.or(rule_cluster_id),
                                b.node_id,
                                deploy_app_id,
                                fp,
                                b.node_id
                                    .map_or_else(|| "workspace".to_owned(), |n| n.to_string()),
                                TargetEvalOutcome::Healthy {
                                    observed_value: 0.0,
                                },
                            ));
                        }
                    }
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
                    let fp = compute_scoped_incident_fingerprint(
                        rule.id,
                        &format!("cluster:{}", cl.cluster_id),
                        rule.metric_name,
                    );
                    let outcome = if !cl.crashloop_pods.is_empty()
                        && rule.operator.evaluate(count, rule.threshold)
                    {
                        let preview = cl
                            .crashloop_pods
                            .iter()
                            .take(5)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ");
                        TargetEvalOutcome::Breached {
                            title: format!("{} in cluster {}", rule.name, cl.cluster_name),
                            summary: format!(
                                "{} Kubernetes pod(s) in CrashLoopBackOff/ImagePullBackOff in {}: {}",
                                cl.crashloop_pods.len(),
                                cl.cluster_name,
                                preview
                            ),
                            observed_value: count,
                        }
                    } else {
                        TargetEvalOutcome::Healthy {
                            observed_value: count,
                        }
                    };
                    out.push(TargetEvaluation::for_rule(
                        rule,
                        Some(cl.cluster_id),
                        None,
                        deploy_app_id,
                        fp,
                        cl.cluster_name.clone(),
                        outcome,
                    ));
                }
            }
        }
    }

    Ok(out)
}

/// Evaluates one proposed rule against live workspace state with ZERO DB writes and ZERO notifications.
pub(crate) async fn dry_run_rule_against_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
    rule: RuleEvalRecord,
    now: DateTime<Utc>,
) -> Result<DryRunRuleResult, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let targets = load_eval_targets_in_tx(&mut tx, workspace_id, now).await?;
    tx.commit().await?;

    let k8s_crashloops = if rule.metric_name == MetricKind::K8sPodCrashloop {
        observe_workspace_k8s_crashloops(state, workspace_id).await
    } else {
        Vec::new()
    };

    let evals = evaluate_rules_against_state(
        state,
        workspace_id,
        &[rule],
        &targets.nodes,
        &targets.probes,
        &targets.backups,
        &k8s_crashloops,
        now,
    )
    .await?;

    let matches: Vec<DryRunMatchDto> = evals
        .into_iter()
        .filter_map(|e| match e.outcome {
            TargetEvalOutcome::Breached {
                title,
                summary,
                observed_value,
            } => Some(DryRunMatchDto {
                target: e.target_label,
                node_id: e.node_id,
                value: observed_value,
                title,
                summary,
            }),
            _ => None,
        })
        .collect();
    Ok(DryRunRuleResult {
        would_fire: !matches.is_empty(),
        matched_count: matches.len(),
        matches,
        evaluated_at: now,
    })
}
