//! Curated actionable DevOps alert rule presets (`GET /api/v1/alerts/presets`).

#![forbid(unsafe_code)]

use axum::response::IntoResponse;
use common::Capability;
use serde::Serialize;

use crate::AlertSeverity;
use crate::alerts::{AlertOperator, MetricKind};
use crate::auth::policy::PolicyEngine;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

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
