//! Curated actionable DevOps alert rule presets (`GET /api/v1/alerts/presets`).

#![forbid(unsafe_code)]

use std::collections::HashSet;

use axum::extract::State;
use axum::response::IntoResponse;
use common::{Capability, RuleId, WorkspaceId};
use serde::Serialize;
use serde_json::json;
use sqlx::Row;

use crate::alerts::{AlertOperator, AlertRuleDto, MetricKind};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{AlertSeverity, AppState};

#[derive(Debug, Clone, Serialize)]
pub struct AlertRulePresetDto {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub metric_name: MetricKind,
    pub operator: AlertOperator,
    pub threshold: f64,
    pub window_secs: i32,
    pub severity: AlertSeverity,
}

/// Returns the 10 curated DevOps alert presets spanning core host telemetry and Track 3B operational metrics.
pub fn curated_alert_presets() -> Vec<AlertRulePresetDto> {
    vec![
        AlertRulePresetDto {
            id: "host-cpu-high",
            name: "High Host CPU Usage",
            category: "host",
            description: "Fires when host CPU stays above 85% for 2 minutes continuously.",
            metric_name: MetricKind::CpuPct,
            operator: AlertOperator::Gte,
            threshold: 85.0,
            window_secs: 120,
            severity: AlertSeverity::Warning,
        },
        AlertRulePresetDto {
            id: "host-mem-critical",
            name: "Critical Host Memory Pressure",
            category: "host",
            description: "Fires when host memory utilization reaches 90% for 2 minutes.",
            metric_name: MetricKind::MemPct,
            operator: AlertOperator::Gte,
            threshold: 90.0,
            window_secs: 120,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "host-disk-full",
            name: "Disk Capacity Nearly Full",
            category: "host",
            description: "Fires when root/mounted disk utilization reaches 85% for 5 minutes.",
            metric_name: MetricKind::DiskPct,
            operator: AlertOperator::Gte,
            threshold: 85.0,
            window_secs: 300,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "host-node-offline",
            name: "Host Node Offline",
            category: "availability",
            description: "Fires when an edge agent node remains offline for 60 seconds.",
            metric_name: MetricKind::NodeOffline,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 60,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "docker-container-stopped",
            name: "Docker Container Stopped Unexpectedly",
            category: "docker",
            description: "Fires when a host reports 1 or more unexpectedly stopped containers.",
            metric_name: MetricKind::ContainerStopped,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 60,
            severity: AlertSeverity::Warning,
        },
        AlertRulePresetDto {
            id: "docker-container-oom",
            name: "Docker Container OOMKilled",
            category: "docker",
            description: "Fires immediately when any container is terminated by the kernel OOM killer.",
            metric_name: MetricKind::ContainerOom,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 60,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "k8s-pod-crashloop",
            name: "Kubernetes Pod CrashLoopBackOff",
            category: "kubernetes",
            description: "Fires when any Kubernetes pod enters CrashLoopBackOff or ImagePullBackOff.",
            metric_name: MetricKind::K8sPodCrashloop,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 60,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "systemd-unit-failed",
            name: "Systemd Service Unit Failed",
            category: "host",
            description: "Fires when any monitored systemd unit transitions into failed state.",
            metric_name: MetricKind::SystemdUnitFailed,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 60,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "http-endpoint-down",
            name: "HTTP Uptime Probe Down",
            category: "availability",
            description: "Fires when an enabled HTTP uptime probe fails its expected status check.",
            metric_name: MetricKind::HttpEndpointDown,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 60,
            severity: AlertSeverity::Critical,
        },
        AlertRulePresetDto {
            id: "backup-run-failed",
            name: "Backup Run Failed",
            category: "backups",
            description: "Fires when a workspace backup run finishes with failed status.",
            metric_name: MetricKind::BackupFailed,
            operator: AlertOperator::Gte,
            threshold: 1.0,
            window_secs: 300,
            severity: AlertSeverity::Critical,
        },
    ]
}

/// `GET /api/v1/alerts/presets` (`viewer+`).
#[tracing::instrument(fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_presets(
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsRead, WorkspaceRole::Viewer)?;
    Ok(ok_json(&req_id, curated_alert_presets()))
}

const CORE_FLEET_PACK_PRESET_IDS: [&str; 5] = [
    "host-cpu-high",
    "host-mem-critical",
    "host-disk-full",
    "host-node-offline",
    "systemd-unit-failed",
];

#[derive(Debug, Serialize)]
pub struct ApplyAlertPackResponse {
    pub created_count: usize,
    pub skipped_count: usize,
    pub rules: Vec<AlertRuleDto>,
}

/// `POST /api/v1/alerts/presets/apply-pack` (`alerts:write` / `operator+`) — Idempotently installs
/// the 5 core Fleet SRE alert rules (CPU >85%, Memory >90%, Disk >85%, Node Offline, Systemd Failed),
/// skipping any rule names already present in the workspace.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn apply_core_alert_pack(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::AlertsWrite, WorkspaceRole::Operator)?;

    let core_presets: Vec<AlertRulePresetDto> = curated_alert_presets()
        .into_iter()
        .filter(|p| CORE_FLEET_PACK_PRESET_IDS.contains(&p.id))
        .collect();

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let lock_key = format!("apply_core_alert_pack:{}", ws.workspace_id);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&lock_key)
        .execute(&mut *tx)
        .await?;
    let existing_names: HashSet<String> =
        sqlx::query_scalar("SELECT name FROM alert_rules WHERE workspace_id = $1")
            .bind(ws.workspace_id.as_uuid())
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();

    let mut created_rules = Vec::new();
    let mut skipped_count = 0usize;
    let empty_obj = json!({});
    let empty_arr = json!([]);

    for preset in core_presets {
        if existing_names.contains(preset.name) {
            skipped_count += 1;
            continue;
        }
        let row = sqlx::query(
            "INSERT INTO alert_rules \
             (workspace_id, name, metric_name, operator, threshold, window_secs, \
              severity, target_scope, notify_channels, escalation_after_mins, \
              escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
              silenced_until, enabled) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, 2, true, NULL, true) \
             RETURNING id, workspace_id, name, metric_name, operator, threshold, window_secs, \
                       severity, target_scope, notify_channels, escalation_after_mins, \
                       escalation_channels, resolve_consecutive_cycles, notify_on_resolve, \
                       silenced_until, enabled, created_at, updated_at",
        )
        .bind(ws.workspace_id.as_uuid())
        .bind(preset.name)
        .bind(preset.metric_name.as_str())
        .bind(preset.operator.as_str())
        .bind(preset.threshold)
        .bind(preset.window_secs)
        .bind(preset.severity.as_str())
        .bind(sqlx::types::Json(&empty_obj))
        .bind(sqlx::types::Json(&empty_arr))
        .bind(sqlx::types::Json(&empty_arr))
        .fetch_one(&mut *tx)
        .await?;

        let target_scope: sqlx::types::Json<serde_json::Value> = row.try_get("target_scope")?;
        let notify_channels: sqlx::types::Json<serde_json::Value> =
            row.try_get("notify_channels")?;
        let escalation_channels: sqlx::types::Json<serde_json::Value> =
            row.try_get("escalation_channels")?;
        created_rules.push(AlertRuleDto {
            id: RuleId::from_uuid(row.try_get("id")?),
            workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
            name: row.try_get("name")?,
            metric_name: row.try_get::<String, _>("metric_name")?.parse()?,
            operator: row.try_get::<String, _>("operator")?.parse()?,
            threshold: row.try_get("threshold")?,
            window_secs: row.try_get("window_secs")?,
            severity: row.try_get::<String, _>("severity")?.parse()?,
            target_scope: target_scope.0,
            notify_channels: notify_channels.0,
            escalation_after_mins: row.try_get("escalation_after_mins")?,
            escalation_channels: escalation_channels.0,
            resolve_consecutive_cycles: row.try_get("resolve_consecutive_cycles")?,
            notify_on_resolve: row.try_get("notify_on_resolve")?,
            silenced_until: row.try_get("silenced_until")?,
            enabled: row.try_get("enabled")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        });
    }

    let created_count = created_rules.len();
    let created_names: Vec<&str> = created_rules.iter().map(|r| r.name.as_str()).collect();
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "alert_rule.pack_applied",
            target_type: "workspace",
            target_id: &ws.workspace_id.to_string(),
            metadata: json!({
                "pack": "core_fleet_sre",
                "created_count": created_count,
                "skipped_count": skipped_count,
                "created_names": created_names,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &req_id,
        ApplyAlertPackResponse {
            created_count,
            skipped_count,
            rules: created_rules,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_presets_has_ten_distinct_entries_covering_new_metrics() {
        let presets = curated_alert_presets();
        assert_eq!(presets.len(), 10);
        let metrics: Vec<MetricKind> = presets.iter().map(|p| p.metric_name).collect();
        for required in [
            MetricKind::ContainerStopped,
            MetricKind::ContainerOom,
            MetricKind::K8sPodCrashloop,
            MetricKind::SystemdUnitFailed,
            MetricKind::HttpEndpointDown,
            MetricKind::BackupFailed,
        ] {
            assert!(metrics.contains(&required), "missing preset for {required}");
        }
    }
}
