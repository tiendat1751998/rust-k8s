//! Alerts domain module: threshold rules, continuous hysteresis evaluator, incidents, SLOs, and SSRF-safe notifiers.

pub mod cert_radar;
pub mod channels;
pub(crate) mod eval_targets;
pub mod evaluator;
pub mod incidents;
pub mod maintenance_windows;
pub mod notification_cards;
pub mod notifiers;
pub mod presets;
pub mod rca;
pub mod rules;
pub mod security_incidents;
pub mod slo;
pub mod smtp;
pub mod uptime_probes;
pub(crate) mod uptime_runner;

use core::fmt;
use core::str::FromStr;

use axum::Router;
use axum::routing::{delete, get, patch, post};
use common::DomainError;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::AppState;
use crate::telemetry::NodeWindowSample;

pub use evaluator::{
    EvaluationSummary, compute_incident_fingerprint, evaluate_all_workspaces_at,
    evaluate_metric_hysteresis, evaluate_node_offline_hysteresis, evaluate_workspace_alerts_at,
    spawn_evaluator_worker,
};
pub use incidents::{IncidentDto, IncidentStatus};
pub use maintenance_windows::{
    ActiveMaintenanceWindow, CreateMaintenanceWindowRequest, MaintenanceScopeKind,
    MaintenanceSourceKind, MaintenanceWindowDto, UpdateMaintenanceWindowRequest,
    begin_auto_maintenance_window, begin_auto_maintenance_window_in_tx,
    cancel_active_auto_windows_for_target, end_auto_maintenance_window,
    is_suppressed_by_maintenance,
};
pub use notifiers::{
    NotifierClient, NotifierConfig, NotifierError, PagerDutyEventAction, PendingNotification,
    is_disallowed_ip,
};
pub use rules::{AlertRuleDto, CreateAlertRuleRequest, UpdateAlertRuleRequest};
pub use slo::{SloSummary, compute_slo_summary};

/// Supported alert comparison operators matching `alert_rules.operator` SQL constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertOperator {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
}

impl AlertOperator {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Eq => "eq",
        }
    }

    /// Evaluates `sample <op> threshold`, returning `false` for non-finite values.
    pub fn evaluate(self, sample: f64, threshold: f64) -> bool {
        if !sample.is_finite() || !threshold.is_finite() {
            return false;
        }
        match self {
            Self::Gt => sample > threshold,
            Self::Gte => sample >= threshold,
            Self::Lt => sample < threshold,
            Self::Lte => sample <= threshold,
            Self::Eq => (sample - threshold).abs() <= 1e-6,
        }
    }
}

impl fmt::Display for AlertOperator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlertOperator {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "gt" => Ok(Self::Gt),
            "gte" => Ok(Self::Gte),
            "lt" => Ok(Self::Lt),
            "lte" => Ok(Self::Lte),
            "eq" => Ok(Self::Eq),
            other => Err(DomainError::InvalidInput(format!(
                "invalid operator '{other}'; expected gt, gte, lt, lte, or eq"
            ))),
        }
    }
}

/// Supported alert metrics evaluated against telemetry windows, heartbeats, probes, backups, and K8s pods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    CpuPct,
    MemPct,
    DiskPct,
    Load1m,
    NodeOffline,
    ContainerStopped,
    ContainerOom,
    K8sPodCrashloop,
    SystemdUnitFailed,
    HttpEndpointDown,
    BackupFailed,
}

impl MetricKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuPct => "cpu_pct",
            Self::MemPct => "mem_pct",
            Self::DiskPct => "disk_pct",
            Self::Load1m => "load_1m",
            Self::NodeOffline => "node_offline",
            Self::ContainerStopped => "container_stopped",
            Self::ContainerOom => "container_oom",
            Self::K8sPodCrashloop => "k8s_pod_crashloop",
            Self::SystemdUnitFailed => "systemd_unit_failed",
            Self::HttpEndpointDown => "http_endpoint_down",
            Self::BackupFailed => "backup_failed",
        }
    }

    pub fn extract(self, sample: &NodeWindowSample) -> Option<f64> {
        match self {
            Self::CpuPct => Some(f64::from(sample.cpu_pct)),
            Self::MemPct => sample.mem_pct.map(f64::from),
            Self::DiskPct => sample.disk_pct.map(f64::from),
            Self::Load1m => sample.load_1m.map(f64::from),
            Self::NodeOffline
            | Self::ContainerStopped
            | Self::ContainerOom
            | Self::K8sPodCrashloop
            | Self::SystemdUnitFailed
            | Self::HttpEndpointDown
            | Self::BackupFailed => None,
        }
    }

    pub const fn is_telemetry_window_metric(self) -> bool {
        matches!(
            self,
            Self::CpuPct | Self::MemPct | Self::DiskPct | Self::Load1m
        )
    }
}

impl fmt::Display for MetricKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MetricKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "cpu_pct" => Ok(Self::CpuPct),
            "mem_pct" => Ok(Self::MemPct),
            "disk_pct" => Ok(Self::DiskPct),
            "load_1m" => Ok(Self::Load1m),
            "node_offline" => Ok(Self::NodeOffline),
            "container_stopped" => Ok(Self::ContainerStopped),
            "container_oom" => Ok(Self::ContainerOom),
            "k8s_pod_crashloop" => Ok(Self::K8sPodCrashloop),
            "systemd_unit_failed" => Ok(Self::SystemdUnitFailed),
            "http_endpoint_down" => Ok(Self::HttpEndpointDown),
            "backup_failed" => Ok(Self::BackupFailed),
            other => Err(DomainError::InvalidInput(format!(
                "invalid metric_name '{other}'; expected one of the 11 supported alert metrics"
            ))),
        }
    }
}

/// Timeout-protected Group 7 REST routes (`/api/v1/alerts/*`, `/api/v1/incidents/*`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/alerts/presets", get(presets::list_presets))
        .route(
            "/api/v1/alerts/presets/apply-pack",
            post(presets::apply_core_alert_pack),
        )
        .route(
            "/api/v1/alerts/rules",
            get(rules::list_rules).post(rules::create_rule),
        )
        .route("/api/v1/alerts/rules/dry-run", post(rules::dry_run_rule))
        .route(
            "/api/v1/alerts/rules/{id}",
            get(rules::get_rule)
                .put(rules::update_rule)
                .delete(rules::delete_rule),
        )
        .route("/api/v1/alerts/rules/{id}/mute", post(rules::mute_rule))
        .route(
            "/api/v1/alerts/maintenance-windows",
            get(maintenance_windows::list_maintenance_windows)
                .post(maintenance_windows::create_maintenance_window),
        )
        .route(
            "/api/v1/alerts/maintenance-windows/{id}",
            axum::routing::put(maintenance_windows::update_maintenance_window)
                .delete(maintenance_windows::delete_maintenance_window),
        )
        .route(
            "/api/v1/alerts/uptime-probes",
            get(uptime_probes::list_uptime_probes).post(uptime_probes::create_uptime_probe),
        )
        .route(
            "/api/v1/alerts/uptime-probes/{id}",
            patch(uptime_probes::update_uptime_probe).delete(uptime_probes::delete_uptime_probe),
        )
        .route(
            "/api/v1/alerts/uptime-probes/{id}/run",
            post(uptime_probes::run_uptime_probe_now),
        )
        .route("/api/v1/alerts/slos", get(slo::get_slos))
        .route("/api/v1/incidents", get(incidents::list_incidents))
        .route("/api/v1/incidents/{id}", get(incidents::get_incident))
        .route("/api/v1/incidents/{id}/ack", post(incidents::ack_incident))
        .route(
            "/api/v1/incidents/{id}/resolve",
            post(incidents::resolve_incident),
        )
        .route(
            "/api/v1/incidents/{id}/rca",
            get(rca::get_incident_rca).post(rca::trigger_incident_rca),
        )
        .route(
            "/api/v1/alerts/incidents/{id}/rca",
            get(rca::get_incident_rca).post(rca::trigger_incident_rca),
        )
        .route("/api/v1/alerts/certs", get(cert_radar::list_certs))
        .route(
            "/api/v1/alerts/certs/endpoints",
            post(cert_radar::create_endpoint),
        )
        .route(
            "/api/v1/alerts/certs/endpoints/{id}",
            delete(cert_radar::delete_endpoint),
        )
}

/// Long-timeout Group 7 routes (`/api/v1/alerts/certs/scan`) protected by `http_long_ops_timeout`.
pub fn long_ops_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/alerts/certs/scan",
        post(cert_radar::scan_workspace_certs),
    )
}

/// Spawns the configured continuous hysteresis evaluator background task bound to `state.shutdown`.
pub fn spawn_evaluator(state: &AppState) -> JoinHandle<()> {
    spawn_evaluator_worker(
        state.clone(),
        state.config.timings.alert_evaluation_interval,
        state.shutdown.child_token(),
    )
}
