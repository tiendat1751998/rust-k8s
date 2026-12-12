//! Operational runtime configurations: PKI/mTLS, Terminal S3 recording, RDS, K8s security,
//! observability, retention, SLO, timings, bootstrap, S3 SIEM/auditor, and Tier-2 workspace defaults.

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use common::pki::validate_ca_bundle;
use common::ssrf::IpCidr;
use secrecy::{ExposeSecret, SecretString};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use super::{
    ensure_clean_base_url, parse_bool_default, parse_non_empty_default, parse_optional_trimmed,
    parse_range, parse_secs, trim_to_secret,
};

const MIN_BOOTSTRAP_PASSWORD_LEN: usize = 12;

/// First-admin bootstrap configuration (when `users` table is empty).
#[derive(Clone)]
pub struct BootstrapConfig {
    pub admin_email: Option<String>,
    pub admin_password: Option<SecretString>,
    pub admin_name: String,
    pub workspace_slug: String,
    pub workspace_name: String,
}

impl fmt::Debug for BootstrapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapConfig")
            .field("admin_email", &self.admin_email)
            .field(
                "admin_password",
                &self.admin_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("admin_name", &self.admin_name)
            .field("workspace_slug", &self.workspace_slug)
            .field("workspace_name", &self.workspace_name)
            .finish()
    }
}

/// Retention and upcoming partition lookahead windows in days/months.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionConfig {
    pub raw_metrics_days: i64,
    pub metrics_1m_days: i64,
    pub audit_events_days: i64,
    pub otel_spans_days: i64,
    pub git_webhook_deliveries_days: i64,
    pub raw_upcoming_days: u64,
    pub monthly_upcoming_months: u32,
}

#[cfg(any(test, feature = "test-support"))]
impl RetentionConfig {
    pub const fn for_test() -> Self {
        Self {
            raw_metrics_days: 7,
            metrics_1m_days: 90,
            audit_events_days: 365,
            otel_spans_days: 7,
            git_webhook_deliveries_days: 30,
            raw_upcoming_days: 3,
            monthly_upcoming_months: 2,
        }
    }
}

/// Default workspace SLO availability target and rolling window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SloConfig {
    pub default_target_pct: f64,
    pub window_days: i64,
}

#[cfg(any(test, feature = "test-support"))]
impl SloConfig {
    pub const fn for_test() -> Self {
        Self {
            default_target_pct: 99.9,
            window_days: 30,
        }
    }
}

/// HTTP request timeouts, worker cadences, and tunnel heartbeat thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingsConfig {
    pub http_request_timeout: Duration,
    pub http_long_ops_timeout: Duration,
    pub readiness_probe_interval: Duration,
    pub heartbeat_ping_interval: Duration,
    pub heartbeat_degraded_after: Duration,
    pub heartbeat_offline_after: Duration,
    pub metrics_rollup_interval: Duration,
    pub partition_maintenance_interval: Duration,
    pub alert_evaluation_interval: Duration,
    pub backup_scheduler_interval: Duration,
    pub automation_runner_interval: Duration,
    pub k8s_rescue_inspect_timeout: Duration,
    pub k8s_rescue_remediate_timeout: Duration,
    pub k8s_rescue_lease_ttl: Duration,
    pub rca_sweep_interval: Duration,
    pub rca_llm_timeout: Duration,
    pub pg_ha_inspect_timeout: Duration,
    pub sysops_fast_rpc_timeout: Duration,
    pub sysops_nginx_rpc_timeout: Duration,
    pub sysops_apt_rpc_timeout: Duration,
    pub sysops_nginx_lease_ttl: Duration,
    pub sysops_apt_lease_ttl: Duration,
    pub docker_container_ops_rpc_timeout: Duration,
    pub docker_compose_rpc_timeout: Duration,
    pub docker_container_ops_lease_ttl: Duration,
    pub docker_compose_lease_ttl: Duration,
    pub k8s_node_drain_default_timeout: Duration,
    pub k8s_node_drain_lease_ttl: Duration,
    pub helm_repo_http_timeout: Duration,
    pub db_ops_inspect_timeout: Duration,
    pub db_ops_query_timeout: Duration,
    pub db_ops_dump_timeout: Duration,
    pub db_ops_dump_chunk_timeout: Duration,
    pub db_ops_dump_lease_grace: Duration,
    pub git_hub_http_connect_timeout: Duration,
    pub git_hub_http_timeout: Duration,
    pub git_hub_webhook_register_lease_ttl: Duration,
}

impl TimingsConfig {
    /// Short-ops host journal/systemd RPC timeout clamped strictly below Tower's `http_request_timeout`.
    pub fn host_ops_rpc_timeout(&self) -> Duration {
        self.http_request_timeout
            .saturating_sub(Duration::from_secs(3))
            .max(Duration::from_secs(1))
    }
}

/// Non-auth Tier-2 defaults backing per-workspace Tier-3 policy resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceDefaultsConfig {
    pub enroll_token_ttl_secs: i64,
    pub approval_default_ttl_secs: i64,
    pub invite_default_ttl_secs: i64,
    pub playbook_default_cooldown_secs: i32,
}

#[cfg(any(test, feature = "test-support"))]
impl WorkspaceDefaultsConfig {
    pub const fn for_test() -> Self {
        Self {
            enroll_token_ttl_secs: 900,
            approval_default_ttl_secs: 900,
            invite_default_ttl_secs: 604_800,
            playbook_default_cooldown_secs: 300,
        }
    }
}

/// Certificate expiry radar sweep interval and warning/critical thresholds (`CERT_RADAR_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRadarConfig {
    pub interval: Duration,
    pub warn_days: u16,
    pub crit_days: u16,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback_probes_for_test: bool,
    #[cfg(any(test, feature = "test-support"))]
    pub custom_test_root_der: Option<Vec<u8>>,
}

/// Multi-host script runner fan-out, global concurrency cap, and stale-run reconciler cadence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptRunnerConfig {
    pub fanout_max_concurrency: usize,
    pub max_concurrent_runs: usize,
    pub stale_reconcile_interval: Duration,
    pub rpc_wire_margin: Duration,
}

/// Stage 5 M5 Coolify Git-to-Deploy concurrency, SSRF CIDR allowlist, RPC timeout, and reconciler cadence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployConfig {
    pub allow_private_git_cidrs: Vec<IpCidr>,
    pub max_concurrent_builds: usize,
    pub build_rpc_timeout: Duration,
    pub stale_reconcile_interval: Duration,
    pub lease_grace: Duration,
    pub webhook_dedup_ttl: Duration,
}

#[cfg(any(test, feature = "test-support"))]
impl ScriptRunnerConfig {
    pub const fn for_test() -> Self {
        Self {
            fanout_max_concurrency: 8,
            max_concurrent_runs: 16,
            stale_reconcile_interval: Duration::from_secs(60),
            rpc_wire_margin: Duration::from_secs(15),
        }
    }
}

/// Optional OpenAI-compatible incident RCA enrichment endpoint (`LLM_RCA_*`).
#[derive(Clone)]
pub struct LlmRcaConfig {
    pub endpoint: Option<String>,
    pub api_key: Option<SecretString>,
    pub model: String,
}

impl fmt::Debug for LlmRcaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmRcaConfig")
            .field("endpoint", &self.endpoint)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("model", &self.model)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl LlmRcaConfig {
    pub fn for_test() -> Self {
        Self {
            endpoint: None,
            api_key: None,
            model: "gpt-4o-mini".to_owned(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl CertRadarConfig {
    pub const fn for_test() -> Self {
        Self {
            interval: Duration::from_secs(3_600),
            warn_days: 30,
            crit_days: 7,
            allow_loopback_probes_for_test: false,
            custom_test_root_der: None,
        }
    }
}

/// Allowed proxy-forwarded mTLS client certificate header mode (`Off` fail-closed default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentMtlsProxyHeaderMode {
    #[default]
    Off,
    AmznLeaf,
    AmznPassthrough,
    CustomPem,
}

/// Server-side ECDSA P-256 CA, optional direct mTLS listener, and mTLS enforcement config.
#[derive(Clone)]
pub struct AgentPkiConfig {
    pub ca_cert_pem: Option<String>,
    pub ca_key_pem: Option<SecretString>,
    pub require_mtls: bool,
    pub cert_ttl_days: u32,
    pub mtls_bind_addr: Option<SocketAddr>,
    pub mtls_server_cert_pem: Option<String>,
    pub mtls_server_key_pem: Option<SecretString>,
    pub proxy_header_mode: AgentMtlsProxyHeaderMode,
}

impl AgentPkiConfig {
    pub fn ca_key_pem(&self) -> Option<&str> {
        self.ca_key_pem.as_ref().map(ExposeSecret::expose_secret)
    }
}

impl fmt::Debug for AgentPkiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentPkiConfig")
            .field(
                "ca_cert_pem_len",
                &self.ca_cert_pem.as_ref().map(String::len),
            )
            .field(
                "ca_key_pem",
                &self.ca_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("require_mtls", &self.require_mtls)
            .field("cert_ttl_days", &self.cert_ttl_days)
            .field("mtls_bind_addr", &self.mtls_bind_addr)
            .field(
                "mtls_server_cert_pem_len",
                &self.mtls_server_cert_pem.as_ref().map(String::len),
            )
            .field(
                "mtls_server_key_pem",
                &self.mtls_server_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("proxy_header_mode", &self.proxy_header_mode)
            .finish()
    }
}

/// Interactive Host PTY / Exec idle/max durations and optional encrypted S3 recording target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalConfig {
    pub idle_timeout: Duration,
    pub max_duration: Duration,
    pub recordings_s3_uri: Option<String>,
    pub recordings_endpoint_url: Option<String>,
    pub recordings_region: Option<String>,
}

/// PostgreSQL / AWS RDS authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdsAuthMode {
    Password,
    Iam,
}

/// AWS RDS TLS CA bundle verification and IAM auth configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdsConfig {
    pub ca_bundle_path: Option<String>,
    pub auth_mode: RdsAuthMode,
}

/// Kubernetes API SSRF private CIDR allowlist and TLS verification override policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sSecurityConfig {
    pub allow_private_cidrs: Vec<IpCidr>,
    pub allow_insecure_tls: bool,
}

/// Process log formatting mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

/// Logging format and optional OTLP/HTTP trace export configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservabilityConfig {
    pub log_format: LogFormat,
    pub otlp_endpoint: Option<String>,
    pub allow_private_cidrs: Vec<IpCidr>,
    pub allow_insecure_http: bool,
}

pub(super) type S3AuditorFields = (
    Option<SecretString>,
    Option<SecretString>,
    Option<String>,
    Option<String>,
);

pub(super) fn parse_bootstrap(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<BootstrapConfig> {
    let admin_email =
        parse_optional_trimmed(map.remove("BOOTSTRAP_ADMIN_EMAIL")).map(|s| s.to_ascii_lowercase());
    let admin_password = map.remove("BOOTSTRAP_ADMIN_PASSWORD").and_then(|mut raw| {
        if raw.trim().is_empty() {
            raw.zeroize();
            None
        } else {
            Some(SecretString::from(raw))
        }
    });
    match (&admin_email, &admin_password) {
        (None, None) => {}
        (Some(email), Some(pw)) => {
            ensure!(
                email.contains('@') && email.len() <= 254,
                "invalid BOOTSTRAP_ADMIN_EMAIL"
            );
            ensure!(
                pw.expose_secret().len() >= MIN_BOOTSTRAP_PASSWORD_LEN,
                "BOOTSTRAP_ADMIN_PASSWORD must be at least {MIN_BOOTSTRAP_PASSWORD_LEN} characters"
            );
        }
        _ => {
            bail!("BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must both be set or omitted")
        }
    }
    let workspace_slug = parse_non_empty_default(map, "BOOTSTRAP_WORKSPACE_SLUG", "default");
    ensure!(
        workspace_slug.len() <= 64
            && workspace_slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "BOOTSTRAP_WORKSPACE_SLUG must be 1..=64 ASCII alphanumeric, '-', or '_' characters"
    );
    Ok(BootstrapConfig {
        admin_email,
        admin_password,
        admin_name: parse_non_empty_default(map, "BOOTSTRAP_ADMIN_NAME", "Platform Administrator"),
        workspace_slug,
        workspace_name: parse_non_empty_default(
            map,
            "BOOTSTRAP_WORKSPACE_NAME",
            "Default Workspace",
        ),
    })
}

pub(super) fn parse_retention(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<RetentionConfig> {
    Ok(RetentionConfig {
        raw_metrics_days: parse_range(map, "METRICS_RAW_RETENTION_DAYS", 7_i64, 1, 3_650)?,
        metrics_1m_days: parse_range(map, "METRICS_1M_RETENTION_DAYS", 90_i64, 1, 3_650)?,
        audit_events_days: parse_range(map, "AUDIT_RETENTION_DAYS", 365_i64, 1, 3_650)?,
        otel_spans_days: parse_range(map, "OTEL_SPAN_RETENTION_DAYS", 7_i64, 1, 90)?,
        git_webhook_deliveries_days: parse_range(
            map,
            "GIT_WEBHOOK_DELIVERY_RETENTION_DAYS",
            30_i64,
            1,
            365,
        )?,
        raw_upcoming_days: parse_range(map, "PARTITION_RAW_UPCOMING_DAYS", 3_u64, 1, 90)?,
        monthly_upcoming_months: parse_range(
            map,
            "PARTITION_MONTHLY_UPCOMING_MONTHS",
            2_u32,
            1,
            24,
        )?,
    })
}

pub(super) fn parse_slo(map: &mut HashMap<String, String>) -> anyhow::Result<SloConfig> {
    let default_target_pct = match parse_optional_trimmed(map.remove("SLO_DEFAULT_TARGET_PCT")) {
        Some(raw) => {
            let val: f64 = raw
                .parse()
                .context("SLO_DEFAULT_TARGET_PCT must be a finite number")?;
            ensure!(
                val.is_finite() && val > 0.0 && val <= 100.0,
                "SLO_DEFAULT_TARGET_PCT out of range"
            );
            val
        }
        None => 99.9,
    };
    Ok(SloConfig {
        default_target_pct,
        window_days: parse_range(map, "SLO_WINDOW_DAYS", 30_i64, 1, 365)?,
    })
}

pub(super) fn parse_timings(map: &mut HashMap<String, String>) -> anyhow::Result<TimingsConfig> {
    let ping = parse_secs(map, "HEARTBEAT_PING_INTERVAL_SECS", 15, 3_600)?;
    let degraded = parse_secs(map, "HEARTBEAT_DEGRADED_AFTER_SECS", 30, 86_400)?;
    let offline = parse_secs(map, "HEARTBEAT_OFFLINE_AFTER_SECS", 45, 86_400)?;
    ensure!(
        degraded > ping,
        "HEARTBEAT_DEGRADED_AFTER_SECS must be > HEARTBEAT_PING_INTERVAL_SECS"
    );
    ensure!(
        offline > degraded,
        "HEARTBEAT_OFFLINE_AFTER_SECS must be > HEARTBEAT_DEGRADED_AFTER_SECS"
    );
    let http_long_ops_timeout = parse_secs(map, "HTTP_LONG_OPS_TIMEOUT_SECS", 300, 86_400)?;
    let long_ops_rpc_ceiling = http_long_ops_timeout
        .saturating_sub(Duration::from_secs(5))
        .max(Duration::from_secs(1));
    let k8s_rescue_inspect_timeout =
        parse_secs(map, "K8S_RESCUE_INSPECT_TIMEOUT_SECS", 25, 300)?.min(long_ops_rpc_ceiling);
    let k8s_rescue_remediate_timeout =
        parse_secs(map, "K8S_RESCUE_REMEDIATE_TIMEOUT_SECS", 135, 600)?.min(long_ops_rpc_ceiling);
    let k8s_rescue_lease_ttl = parse_secs(map, "K8S_RESCUE_LEASE_TTL_SECS", 150, 900)?;
    ensure!(
        k8s_rescue_lease_ttl >= k8s_rescue_remediate_timeout,
        "K8S_RESCUE_LEASE_TTL_SECS must be >= K8S_RESCUE_REMEDIATE_TIMEOUT_SECS"
    );
    let pg_ha_inspect_timeout =
        parse_secs(map, "PG_HA_INSPECT_TIMEOUT_SECS", 15, 300)?.min(long_ops_rpc_ceiling);
    let sysops_fast_rpc_timeout = Duration::from_secs(parse_range(
        map,
        "SYSOPS_FAST_RPC_TIMEOUT_SECS",
        10_u64,
        1,
        60,
    )?);
    let sysops_nginx_rpc_timeout = Duration::from_secs(parse_range(
        map,
        "SYSOPS_NGINX_RPC_TIMEOUT_SECS",
        30_u64,
        5,
        120,
    )?)
    .min(long_ops_rpc_ceiling);
    let sysops_apt_rpc_timeout = Duration::from_secs(parse_range(
        map,
        "SYSOPS_APT_RPC_TIMEOUT_SECS",
        180_u64,
        15,
        280,
    )?)
    .min(long_ops_rpc_ceiling);
    let sysops_nginx_lease_ttl = Duration::from_secs(parse_range(
        map,
        "SYSOPS_NGINX_LEASE_TTL_SECS",
        45_u64,
        10,
        180,
    )?);
    ensure!(
        sysops_nginx_lease_ttl >= sysops_nginx_rpc_timeout,
        "SYSOPS_NGINX_LEASE_TTL_SECS must be >= SYSOPS_NGINX_RPC_TIMEOUT_SECS"
    );
    let sysops_apt_lease_ttl = Duration::from_secs(parse_range(
        map,
        "SYSOPS_APT_LEASE_TTL_SECS",
        210_u64,
        30,
        300,
    )?);
    ensure!(
        sysops_apt_lease_ttl >= sysops_apt_rpc_timeout,
        "SYSOPS_APT_LEASE_TTL_SECS must be >= SYSOPS_APT_RPC_TIMEOUT_SECS"
    );
    let docker_container_ops_rpc_timeout =
        parse_clamped_secs(map, "DOCKER_CONTAINER_OPS_RPC_TIMEOUT_SECS", 180, 15, 280)?
            .min(long_ops_rpc_ceiling);
    let docker_compose_rpc_timeout =
        parse_clamped_secs(map, "DOCKER_COMPOSE_RPC_TIMEOUT_SECS", 180, 15, 280)?
            .min(long_ops_rpc_ceiling);
    let docker_container_ops_lease_ttl = docker_container_ops_rpc_timeout
        .saturating_add(Duration::from_secs(30))
        .min(Duration::from_secs(300));
    let docker_compose_lease_ttl = docker_compose_rpc_timeout
        .saturating_add(Duration::from_secs(30))
        .min(Duration::from_secs(300));
    let k8s_node_drain_default_timeout = Duration::from_secs(parse_range(
        map,
        "K8S_NODE_DRAIN_DEFAULT_TIMEOUT_SECS",
        90_u64,
        15,
        240,
    )?);
    let k8s_node_drain_lease_ttl = Duration::from_secs(parse_range(
        map,
        "K8S_NODE_DRAIN_LEASE_TTL_SECS",
        270_u64,
        30,
        300,
    )?);
    ensure!(
        k8s_node_drain_lease_ttl >= Duration::from_secs(240),
        "K8S_NODE_DRAIN_LEASE_TTL_SECS must be >= 240 (max drain timeout)"
    );
    let helm_repo_http_timeout = Duration::from_secs(parse_range(
        map,
        "HELM_REPO_HTTP_TIMEOUT_SECS",
        15_u64,
        3,
        60,
    )?);
    let db_ops_inspect_timeout = Duration::from_secs(parse_range(
        map,
        "DB_OPS_INSPECT_TIMEOUT_SECS",
        15_u64,
        3,
        60,
    )?)
    .min(long_ops_rpc_ceiling);
    let db_ops_query_timeout = Duration::from_secs(parse_range(
        map,
        "DB_OPS_QUERY_TIMEOUT_SECS",
        15_u64,
        3,
        30,
    )?)
    .min(long_ops_rpc_ceiling);
    let db_ops_dump_timeout = Duration::from_secs(parse_range(
        map,
        "DB_OPS_DUMP_TIMEOUT_SECS",
        120_u64,
        15,
        280,
    )?)
    .min(long_ops_rpc_ceiling);
    let db_ops_dump_chunk_timeout = Duration::from_secs(30).min(long_ops_rpc_ceiling);
    let db_ops_dump_lease_grace = Duration::from_secs(60);
    let git_hub_http_connect_timeout_raw = Duration::from_secs(parse_range(
        map,
        "GIT_HUB_HTTP_CONNECT_TIMEOUT_SECS",
        5_u64,
        1,
        15,
    )?);
    let git_hub_http_timeout_raw = Duration::from_secs(parse_range(
        map,
        "GIT_HUB_HTTP_TIMEOUT_SECS",
        15_u64,
        3,
        60,
    )?);
    ensure!(
        git_hub_http_timeout_raw >= git_hub_http_connect_timeout_raw,
        "GIT_HUB_HTTP_TIMEOUT_SECS must be >= GIT_HUB_HTTP_CONNECT_TIMEOUT_SECS"
    );
    let git_hub_http_timeout = git_hub_http_timeout_raw.min(long_ops_rpc_ceiling);
    let git_hub_http_connect_timeout = git_hub_http_connect_timeout_raw.min(git_hub_http_timeout);
    let git_hub_webhook_register_lease_ttl =
        git_hub_http_timeout.saturating_add(Duration::from_secs(15));
    Ok(TimingsConfig {
        http_request_timeout: parse_secs(map, "HTTP_REQUEST_TIMEOUT_SECS", 15, 3_600)?,
        http_long_ops_timeout,
        readiness_probe_interval: parse_secs(map, "READINESS_PROBE_INTERVAL_SECS", 10, 3_600)?,
        heartbeat_ping_interval: ping,
        heartbeat_degraded_after: degraded,
        heartbeat_offline_after: offline,
        metrics_rollup_interval: parse_secs(map, "METRICS_ROLLUP_INTERVAL_SECS", 60, 86_400)?,
        partition_maintenance_interval: parse_secs(
            map,
            "PARTITION_MAINTENANCE_INTERVAL_SECS",
            3_600,
            604_800,
        )?,
        alert_evaluation_interval: parse_secs(map, "ALERT_EVALUATION_INTERVAL_SECS", 15, 3_600)?,
        backup_scheduler_interval: parse_secs(map, "BACKUP_SCHEDULER_INTERVAL_SECS", 30, 86_400)?,
        automation_runner_interval: parse_secs(map, "AUTOMATION_RUNNER_INTERVAL_SECS", 15, 3_600)?,
        k8s_rescue_inspect_timeout,
        k8s_rescue_remediate_timeout,
        k8s_rescue_lease_ttl,
        rca_sweep_interval: parse_secs(map, "RCA_SWEEP_INTERVAL_SECS", 10, 3_600)?,
        // Cap strictly below `process_rca_job`'s 60s `locked_until` DB lease (`alerts/rca.rs`).
        rca_llm_timeout: parse_secs(map, "RCA_LLM_TIMEOUT_SECS", 15, 45)?,
        pg_ha_inspect_timeout,
        sysops_fast_rpc_timeout,
        sysops_nginx_rpc_timeout,
        sysops_apt_rpc_timeout,
        sysops_nginx_lease_ttl,
        sysops_apt_lease_ttl,
        docker_container_ops_rpc_timeout,
        docker_compose_rpc_timeout,
        docker_container_ops_lease_ttl,
        docker_compose_lease_ttl,
        k8s_node_drain_default_timeout,
        k8s_node_drain_lease_ttl,
        helm_repo_http_timeout,
        db_ops_inspect_timeout,
        db_ops_query_timeout,
        db_ops_dump_timeout,
        db_ops_dump_chunk_timeout,
        db_ops_dump_lease_grace,
        git_hub_http_connect_timeout,
        git_hub_http_timeout,
        git_hub_webhook_register_lease_ttl,
    })
}

fn parse_clamped_secs(
    map: &mut HashMap<String, String>,
    key: &str,
    default_secs: u64,
    min_secs: u64,
    max_secs: u64,
) -> anyhow::Result<Duration> {
    let secs = match parse_optional_trimmed(map.remove(key)) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("{key} must be a valid integer"))?,
        None => default_secs,
    };
    Ok(Duration::from_secs(secs.clamp(min_secs, max_secs)))
}

pub(super) fn parse_workspace_defaults(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<WorkspaceDefaultsConfig> {
    Ok(WorkspaceDefaultsConfig {
        enroll_token_ttl_secs: parse_range(map, "ENROLL_TOKEN_TTL_SECS", 900_i64, 60, 86_400)?,
        approval_default_ttl_secs: parse_range(
            map,
            "APPROVAL_DEFAULT_TTL_SECS",
            900_i64,
            60,
            86_400,
        )?,
        invite_default_ttl_secs: parse_range(
            map,
            "INVITE_DEFAULT_TTL_SECS",
            604_800_i64,
            60,
            2_592_000,
        )?,
        playbook_default_cooldown_secs: parse_range(
            map,
            "PLAYBOOK_DEFAULT_COOLDOWN_SECS",
            300_i32,
            60,
            86_400,
        )?,
    })
}

pub(super) fn parse_cert_radar(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<CertRadarConfig> {
    let interval_secs = parse_range(map, "CERT_RADAR_INTERVAL_SECS", 3_600_u64, 60, 86_400)?;
    let warn_days = parse_range(map, "CERT_RADAR_WARN_DAYS", 30_u16, 1, 365)?;
    let crit_days = parse_range(map, "CERT_RADAR_CRIT_DAYS", 7_u16, 1, 90)?;
    ensure!(
        crit_days <= warn_days,
        "CERT_RADAR_CRIT_DAYS ({crit_days}) must be <= CERT_RADAR_WARN_DAYS ({warn_days})"
    );
    Ok(CertRadarConfig {
        interval: Duration::from_secs(interval_secs),
        warn_days,
        crit_days,
        #[cfg(any(test, feature = "test-support"))]
        allow_loopback_probes_for_test: false,
        #[cfg(any(test, feature = "test-support"))]
        custom_test_root_der: None,
    })
}

pub(super) fn parse_s3_auditor(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<S3AuditorFields> {
    let id = map
        .remove("S3_AUDITOR_ACCESS_KEY_ID")
        .and_then(trim_to_secret);
    let secret = map
        .remove("S3_AUDITOR_SECRET_ACCESS_KEY")
        .and_then(trim_to_secret);
    let endpoint = parse_optional_trimmed(map.remove("S3_AUDITOR_ENDPOINT_URL"));
    if let Some(ref ep) = endpoint {
        let parsed = Url::parse(ep).context("S3_AUDITOR_ENDPOINT_URL must be a valid URL")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.has_host(),
            "S3_AUDITOR_ENDPOINT_URL must use http(s):// with a valid host"
        );
        ensure_clean_base_url(&parsed, ep, "S3_AUDITOR_ENDPOINT_URL")?;
    }
    let region = parse_optional_trimmed(map.remove("S3_AUDITOR_REGION"));
    match (id, secret) {
        (None, None) => Ok((None, None, endpoint, region)),
        (Some(k), Some(s)) => {
            let reg = region.context(
                "S3_AUDITOR_REGION is required when S3_AUDITOR_ACCESS_KEY_ID and S3_AUDITOR_SECRET_ACCESS_KEY are set",
            )?;
            Ok((Some(k), Some(s), endpoint, Some(reg)))
        }
        _ => bail!(
            "S3_AUDITOR_ACCESS_KEY_ID and S3_AUDITOR_SECRET_ACCESS_KEY must both be set or both omitted"
        ),
    }
}

pub(super) fn parse_audit_siem(
    map: &mut HashMap<String, String>,
    aws_region: Option<&str>,
) -> anyhow::Result<(Option<String>, Option<String>)> {
    let s3_uri = parse_optional_trimmed(map.remove("AUDIT_SIEM_S3_URI"));
    if let Some(ref uri) = s3_uri {
        common::parse_s3_uri_parts(uri, false)
            .map_err(|msg| anyhow::anyhow!("AUDIT_SIEM_S3_URI invalid: {msg}"))?;
        ensure!(
            aws_region.is_some_and(|r| !r.trim().is_empty()),
            "AWS_REGION (or AWS_DEFAULT_REGION) is required when AUDIT_SIEM_S3_URI is configured"
        );
    }
    let endpoint = parse_optional_trimmed(map.remove("AUDIT_SIEM_ENDPOINT_URL"));
    if let Some(ref ep) = endpoint {
        let parsed = Url::parse(ep).context("AUDIT_SIEM_ENDPOINT_URL must be a valid URL")?;
        #[cfg(any(test, feature = "test-support"))]
        let scheme_ok = matches!(parsed.scheme(), "https" | "http");
        #[cfg(not(any(test, feature = "test-support")))]
        let scheme_ok = parsed.scheme() == "https";
        ensure!(
            scheme_ok && parsed.has_host(),
            "AUDIT_SIEM_ENDPOINT_URL must use https:// with a valid host"
        );
        ensure_clean_base_url(&parsed, ep, "AUDIT_SIEM_ENDPOINT_URL")?;
    }
    Ok((
        s3_uri.map(|u| u.trim_end_matches('/').to_owned()),
        endpoint.map(|e| e.trim_end_matches('/').to_owned()),
    ))
}

pub(super) fn parse_log_archive_s3_uri(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<Option<String>> {
    let s3_uri = parse_optional_trimmed(map.remove("LOG_ARCHIVE_S3_URI"));
    if let Some(ref uri) = s3_uri {
        common::parse_s3_uri_parts(uri, false)
            .map_err(|msg| anyhow::anyhow!("LOG_ARCHIVE_S3_URI invalid: {msg}"))?;
    }
    Ok(s3_uri.map(|u| u.trim_end_matches('/').to_owned()))
}

pub(super) fn parse_agent_pki(map: &mut HashMap<String, String>) -> anyhow::Result<AgentPkiConfig> {
    let ca_cert_pem = load_pem_or_path(
        map.remove("AGENT_CA_CERT_PEM"),
        map.remove("AGENT_CA_CERT_PATH"),
        "AGENT_CA_CERT_PEM",
        "AGENT_CA_CERT_PATH",
    )?;
    let ca_key_pem = load_secret_pem_or_path(
        map.remove("AGENT_CA_KEY_PEM"),
        map.remove("AGENT_CA_KEY_PATH"),
        "AGENT_CA_KEY_PEM",
        "AGENT_CA_KEY_PATH",
    )?;
    let require_mtls = parse_bool_default(map, "AGENT_REQUIRE_MTLS", false)?;
    let cert_ttl_days = parse_range(map, "AGENT_CERT_TTL_DAYS", 7_u32, 1, 30)?;
    let mtls_bind_addr = parse_optional_trimmed(map.remove("AGENT_MTLS_BIND_ADDR"))
        .map(|raw| {
            raw.parse::<SocketAddr>()
                .with_context(|| format!("AGENT_MTLS_BIND_ADDR '{raw}' is invalid SocketAddr"))
        })
        .transpose()?;
    let mtls_server_cert_pem = load_pem_or_path(
        map.remove("AGENT_MTLS_SERVER_CERT_PEM"),
        map.remove("AGENT_MTLS_SERVER_CERT_PATH"),
        "AGENT_MTLS_SERVER_CERT_PEM",
        "AGENT_MTLS_SERVER_CERT_PATH",
    )?;
    let mtls_server_key_pem = load_secret_pem_or_path(
        map.remove("AGENT_MTLS_SERVER_KEY_PEM"),
        map.remove("AGENT_MTLS_SERVER_KEY_PATH"),
        "AGENT_MTLS_SERVER_KEY_PEM",
        "AGENT_MTLS_SERVER_KEY_PATH",
    )?;
    let proxy_header_mode = match parse_optional_trimmed(map.remove("AGENT_MTLS_PROXY_HEADER_MODE"))
    {
        None => AgentMtlsProxyHeaderMode::Off,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "off" => AgentMtlsProxyHeaderMode::Off,
            "amzn_leaf" => AgentMtlsProxyHeaderMode::AmznLeaf,
            "amzn_passthrough" => AgentMtlsProxyHeaderMode::AmznPassthrough,
            "custom_pem" => AgentMtlsProxyHeaderMode::CustomPem,
            other => bail!(
                "AGENT_MTLS_PROXY_HEADER_MODE must be 'off', 'amzn_leaf', 'amzn_passthrough', or 'custom_pem' (got '{other}')"
            ),
        },
    };

    if ca_key_pem.is_some() && ca_cert_pem.is_none() {
        bail!("AGENT_CA_CERT_PEM or AGENT_CA_CERT_PATH is required when AGENT_CA_KEY is set");
    }
    if require_mtls && (ca_cert_pem.is_none() || ca_key_pem.is_none()) {
        bail!(
            "AGENT_REQUIRE_MTLS=true requires valid AGENT_CA_CERT_(PEM|PATH) and AGENT_CA_KEY_(PEM|PATH)"
        );
    }
    if let Some(ref cert_pem) = ca_cert_pem {
        validate_ca_bundle(
            cert_pem,
            ca_key_pem.as_ref().map(ExposeSecret::expose_secret),
        )
        .context("validating AGENT_CA certificate/key bundle")?;
    }

    let any_mtls_srv =
        mtls_bind_addr.is_some() || mtls_server_cert_pem.is_some() || mtls_server_key_pem.is_some();
    if any_mtls_srv {
        ensure!(
            mtls_bind_addr.is_some()
                && mtls_server_cert_pem.is_some()
                && mtls_server_key_pem.is_some(),
            "AGENT_MTLS_BIND_ADDR, AGENT_MTLS_SERVER_CERT_PATH, and AGENT_MTLS_SERVER_KEY_PATH must all be set together"
        );
        let ca_pem = ca_cert_pem.as_deref().context(
            "AGENT_CA_CERT_PEM or AGENT_CA_CERT_PATH is required when AGENT_MTLS_BIND_ADDR is configured",
        )?;
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        if let (Some(srv_cert), Some(srv_key)) = (
            mtls_server_cert_pem.as_deref(),
            mtls_server_key_pem.as_ref(),
        ) {
            crate::http::server::build_rustls_mtls_acceptor(
                srv_cert,
                srv_key.expose_secret(),
                ca_pem,
            )
            .context("validating AGENT_MTLS server cert/key against agent CA")?;
        }
        #[cfg(all(target_os = "windows", target_env = "gnu"))]
        let _ca_pem_unused = ca_pem;
    }

    Ok(AgentPkiConfig {
        ca_cert_pem,
        ca_key_pem,
        require_mtls,
        cert_ttl_days,
        mtls_bind_addr,
        mtls_server_cert_pem,
        mtls_server_key_pem,
        proxy_header_mode,
    })
}

pub(super) fn parse_terminal_config(
    map: &mut HashMap<String, String>,
    aws_region: Option<&str>,
) -> anyhow::Result<TerminalConfig> {
    let idle_secs = parse_range(map, "TERMINAL_IDLE_TIMEOUT_SECS", 600_u64, 30, 86_400)?;
    let max_dur_secs = parse_range(map, "TERMINAL_MAX_DURATION_SECS", 1_800_u64, 60, 86_400)?;
    ensure!(
        max_dur_secs >= idle_secs,
        "TERMINAL_MAX_DURATION_SECS ({max_dur_secs}) must be >= TERMINAL_IDLE_TIMEOUT_SECS ({idle_secs})"
    );
    let recordings_s3_uri = parse_optional_trimmed(map.remove("TERMINAL_RECORDINGS_S3_URI"));
    if let Some(ref uri) = recordings_s3_uri {
        common::parse_s3_uri_parts(uri, false)
            .map_err(|msg| anyhow::anyhow!("TERMINAL_RECORDINGS_S3_URI invalid: {msg}"))?;
    }

    let recordings_endpoint_url =
        parse_optional_trimmed(map.remove("TERMINAL_RECORDINGS_ENDPOINT_URL"));
    if let Some(ref ep) = recordings_endpoint_url {
        let parsed =
            Url::parse(ep).context("TERMINAL_RECORDINGS_ENDPOINT_URL must be a valid URL")?;
        #[cfg(any(test, feature = "test-support"))]
        let scheme_ok = matches!(parsed.scheme(), "https" | "http");
        #[cfg(not(any(test, feature = "test-support")))]
        let scheme_ok = parsed.scheme() == "https";
        ensure!(
            scheme_ok && parsed.has_host(),
            "TERMINAL_RECORDINGS_ENDPOINT_URL must use https:// with a valid host"
        );
        ensure_clean_base_url(&parsed, ep, "TERMINAL_RECORDINGS_ENDPOINT_URL")?;
    }

    let recordings_region = parse_optional_trimmed(map.remove("TERMINAL_RECORDINGS_REGION"))
        .or_else(|| {
            aws_region
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    if recordings_s3_uri.is_some() {
        ensure!(
            recordings_region.is_some(),
            "TERMINAL_RECORDINGS_REGION or AWS_REGION is required when TERMINAL_RECORDINGS_S3_URI is configured"
        );
    }

    Ok(TerminalConfig {
        idle_timeout: Duration::from_secs(idle_secs),
        max_duration: Duration::from_secs(max_dur_secs),
        recordings_s3_uri: recordings_s3_uri.map(|u| u.trim_end_matches('/').to_owned()),
        recordings_endpoint_url: recordings_endpoint_url
            .map(|e| e.trim_end_matches('/').to_owned()),
        recordings_region,
    })
}

pub(super) fn parse_rds_config(
    map: &mut HashMap<String, String>,
    aws_region: Option<&str>,
) -> anyhow::Result<RdsConfig> {
    let ca_bundle_path = parse_optional_trimmed(map.remove("RDS_CA_BUNDLE_PATH"));
    if let Some(ref path) = ca_bundle_path {
        let bytes =
            std::fs::read(path).with_context(|| format!("reading RDS_CA_BUNDLE_PATH '{path}'"))?;
        ensure!(
            !bytes.is_empty(),
            "RDS_CA_BUNDLE_PATH '{path}' must not be empty"
        );
    }
    let auth_mode = match parse_optional_trimmed(map.remove("RDS_AUTH_MODE")) {
        None => RdsAuthMode::Password,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "password" => RdsAuthMode::Password,
            "iam" => RdsAuthMode::Iam,
            other => bail!("RDS_AUTH_MODE must be 'password' or 'iam' (got '{other}')"),
        },
    };
    if auth_mode == RdsAuthMode::Iam {
        ensure!(
            aws_region.is_some_and(|r| !r.trim().is_empty()),
            "AWS_REGION (or AWS_DEFAULT_REGION) is required when RDS_AUTH_MODE=iam"
        );
    }
    Ok(RdsConfig {
        ca_bundle_path,
        auth_mode,
    })
}

pub(super) fn parse_private_helm_repo_cidrs(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<Vec<IpCidr>> {
    match parse_optional_trimmed(map.remove("ALLOW_PRIVATE_HELM_REPO_CIDRS")) {
        None => Ok(Vec::new()),
        Some(raw) => raw
            .split(',')
            .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
            .collect(),
    }
}

pub(super) fn parse_helm_bin_path(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<Option<PathBuf>> {
    let Some(raw) = parse_optional_trimmed(map.remove("HELM_BIN_PATH")) else {
        return Ok(None);
    };
    ensure!(
        !raw.chars().any(char::is_control),
        "HELM_BIN_PATH must not contain control characters"
    );
    let path = PathBuf::from(&raw);
    ensure!(
        path.is_absolute(),
        "HELM_BIN_PATH must be an absolute filesystem path (got '{raw}')"
    );
    Ok(Some(path))
}

pub(super) fn parse_k8s_security(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<K8sSecurityConfig> {
    let allow_private_cidrs = match parse_optional_trimmed(map.remove("ALLOW_PRIVATE_K8S_CIDRS")) {
        None => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<Vec<_>>>()?,
    };
    let allow_insecure_tls = parse_bool_default(map, "ALLOW_INSECURE_K8S_TLS", false)?;
    Ok(K8sSecurityConfig {
        allow_private_cidrs,
        allow_insecure_tls,
    })
}

pub(super) fn parse_log_format(map: &mut HashMap<String, String>) -> anyhow::Result<LogFormat> {
    match parse_optional_trimmed(map.remove("LOG_FORMAT")) {
        None => Ok(LogFormat::Text),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "text" => Ok(LogFormat::Text),
            "json" => Ok(LogFormat::Json),
            other => bail!("LOG_FORMAT must be 'text' or 'json' (got '{other}')"),
        },
    }
}

pub(super) fn parse_observability(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<ObservabilityConfig> {
    let log_format = parse_log_format(map)?;
    let allow_private_cidrs = match parse_optional_trimmed(map.remove("ALLOW_PRIVATE_OTEL_CIDRS")) {
        None => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
            .collect::<anyhow::Result<Vec<_>>>()?,
    };
    let allow_insecure_http = parse_bool_default(map, "OTEL_ALLOW_INSECURE_HTTP", false)?;
    let otlp_endpoint = parse_optional_trimmed(map.remove("OTEL_EXPORTER_OTLP_ENDPOINT"));
    if let Some(ref raw_ep) = otlp_endpoint {
        if allow_insecure_http {
            common::ssrf::validate_http_or_https_url_with_allowed_private(
                raw_ep,
                None,
                &allow_private_cidrs,
                true,
            )
            .map_err(|err| anyhow::anyhow!("OTEL_EXPORTER_OTLP_ENDPOINT rejected: {err}"))?;
        } else {
            #[cfg(not(any(test, feature = "test-support")))]
            common::ssrf::validate_https_url_with_allowed_private(
                raw_ep,
                None,
                &allow_private_cidrs,
            )
            .map_err(|err| anyhow::anyhow!("OTEL_EXPORTER_OTLP_ENDPOINT rejected: {err}"))?;
            #[cfg(any(test, feature = "test-support"))]
            common::ssrf::validate_url_allowing_http_loopback_for_test(
                raw_ep,
                None,
                &allow_private_cidrs,
            )
            .map_err(|err| anyhow::anyhow!("OTEL_EXPORTER_OTLP_ENDPOINT rejected: {err}"))?;
        }
    }
    Ok(ObservabilityConfig {
        log_format,
        otlp_endpoint: otlp_endpoint.map(|s| s.trim_end_matches('/').to_owned()),
        allow_private_cidrs,
        allow_insecure_http,
    })
}

pub(super) fn parse_script_runner(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<ScriptRunnerConfig> {
    Ok(ScriptRunnerConfig {
        fanout_max_concurrency: parse_range(map, "SCRIPT_FANOUT_MAX_CONCURRENCY", 8_usize, 1, 32)?,
        max_concurrent_runs: parse_range(map, "SCRIPT_MAX_CONCURRENT_RUNS", 16_usize, 1, 64)?,
        stale_reconcile_interval: parse_secs(
            map,
            "SCRIPT_STALE_RECONCILE_INTERVAL_SECS",
            60,
            3_600,
        )?,
        rpc_wire_margin: Duration::from_secs(15),
    })
}

fn is_forbidden_private_git_cidr(cidr: IpCidr) -> bool {
    let imds_v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 169, 254));
    let imds_v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::new(
        0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254,
    ));
    let lo_v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let lo_v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let addr_bad = match cidr.addr {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    };
    addr_bad
        || cidr.contains(imds_v4)
        || cidr.contains(imds_v6)
        || cidr.contains(lo_v4)
        || cidr.contains(lo_v6)
}

pub(super) fn parse_deploy_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<DeployConfig> {
    let allow_private_git_cidrs = match parse_optional_trimmed(map.remove("ALLOW_PRIVATE_GIT_CIDRS"))
    {
        None => Vec::new(),
        Some(raw) => raw
            .split(',')
            .map(|part| {
                let cidr = IpCidr::parse(part).map_err(anyhow::Error::msg)?;
                ensure!(
                    !is_forbidden_private_git_cidr(cidr),
                    "ALLOW_PRIVATE_GIT_CIDRS must not include loopback, link-local, IMDS, or ULA CIDR '{cidr}'"
                );
                Ok(cidr)
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
    };
    let max_concurrent_builds = parse_range(map, "DEPLOY_MAX_CONCURRENT_BUILDS", 4_usize, 1, 16)?;
    let build_rpc_timeout = Duration::from_secs(parse_range(
        map,
        "DEPLOY_BUILD_RPC_TIMEOUT_SECS",
        270_u64,
        30,
        570,
    )?);
    let stale_reconcile_interval = Duration::from_secs(parse_range(
        map,
        "DEPLOY_STALE_RECONCILE_INTERVAL_SECS",
        60_u64,
        15,
        600,
    )?);
    Ok(DeployConfig {
        allow_private_git_cidrs,
        max_concurrent_builds,
        build_rpc_timeout,
        stale_reconcile_interval,
        lease_grace: Duration::from_secs(60),
        webhook_dedup_ttl: Duration::from_secs(300),
    })
}

pub(super) fn parse_llm_rca(
    map: &mut HashMap<String, String>,
    allow_private_webhook_cidrs: &[IpCidr],
) -> anyhow::Result<LlmRcaConfig> {
    let endpoint = parse_optional_trimmed(map.remove("LLM_RCA_ENDPOINT"));
    let api_key = map.remove("LLM_RCA_API_KEY").and_then(trim_to_secret);
    let model = parse_non_empty_default(map, "LLM_RCA_MODEL", "gpt-4o-mini");
    ensure!(
        !model.is_empty() && model.len() <= 128 && !model.chars().any(char::is_control),
        "LLM_RCA_MODEL must be 1..=128 printable characters"
    );
    if let Some(ref raw_ep) = endpoint {
        #[cfg(not(any(test, feature = "test-support")))]
        common::ssrf::validate_https_url_with_allowed_private(
            raw_ep,
            None,
            allow_private_webhook_cidrs,
        )
        .map_err(|err| anyhow::anyhow!("LLM_RCA_ENDPOINT rejected: {err}"))?;
        #[cfg(any(test, feature = "test-support"))]
        common::ssrf::validate_url_allowing_http_loopback_for_test(
            raw_ep,
            None,
            allow_private_webhook_cidrs,
        )
        .map_err(|err| anyhow::anyhow!("LLM_RCA_ENDPOINT rejected: {err}"))?;
    }
    Ok(LlmRcaConfig {
        endpoint: endpoint.map(|s| s.trim_end_matches('/').to_owned()),
        api_key,
        model,
    })
}

fn load_pem_or_path(
    raw_pem: Option<String>,
    raw_path: Option<String>,
    pem_key: &str,
    path_key: &str,
) -> anyhow::Result<Option<String>> {
    match (
        parse_optional_trimmed(raw_pem),
        parse_optional_trimmed(raw_path),
    ) {
        (Some(_), Some(_)) => bail!("cannot specify both {pem_key} and {path_key}"),
        (Some(pem), None) => Ok(Some(pem)),
        (None, Some(path)) => {
            let content = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {path_key} '{path}'"))?;
            let trimmed = content.trim();
            ensure!(!trimmed.is_empty(), "{path_key} '{path}' is empty");
            Ok(Some(trimmed.to_owned()))
        }
        (None, None) => Ok(None),
    }
}

fn load_secret_pem_or_path(
    raw_pem: Option<String>,
    raw_path: Option<String>,
    pem_key: &str,
    path_key: &str,
) -> anyhow::Result<Option<SecretString>> {
    let pem_opt = raw_pem.and_then(trim_to_secret);
    let path_opt = parse_optional_trimmed(raw_path);
    match (pem_opt, path_opt) {
        (Some(_), Some(_)) => bail!("cannot specify both {pem_key} and {path_key}"),
        (Some(secret), None) => Ok(Some(secret)),
        (None, Some(path)) => {
            let mut content = Zeroizing::new(
                std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {path_key} '{path}'"))?,
            );
            let taken = core::mem::take(&mut *content);
            let secret =
                trim_to_secret(taken).with_context(|| format!("{path_key} '{path}' is empty"))?;
            content.zeroize();
            Ok(Some(secret))
        }
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    fn base_vars() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "DATABASE_URL",
                "postgres://app_user:super-secret-db-pass@127.0.0.1:5432/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "jwt-secret-must-be-at-least-32-bytes-long"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
        ]
    }

    #[test]
    fn parses_proxy_header_modes_and_enforces_trusted_proxy_cidrs() {
        for raw in [None, Some(""), Some("   "), Some("off"), Some(" OFF ")] {
            let mut vars = base_vars();
            if let Some(val) = raw {
                vars.push(("AGENT_MTLS_PROXY_HEADER_MODE", val));
            }
            let cfg = AppConfig::from_vars(vars).unwrap();
            assert_eq!(
                cfg.agent_pki.proxy_header_mode,
                AgentMtlsProxyHeaderMode::Off
            );
        }

        for (raw, expected) in [
            ("amzn_leaf", AgentMtlsProxyHeaderMode::AmznLeaf),
            ("  Amzn_Leaf ", AgentMtlsProxyHeaderMode::AmznLeaf),
            (
                "amzn_passthrough",
                AgentMtlsProxyHeaderMode::AmznPassthrough,
            ),
            (
                "AMZN_PASSTHROUGH",
                AgentMtlsProxyHeaderMode::AmznPassthrough,
            ),
            ("custom_pem", AgentMtlsProxyHeaderMode::CustomPem),
            (" Custom_Pem\t", AgentMtlsProxyHeaderMode::CustomPem),
        ] {
            let mut vars = base_vars();
            vars.push(("AGENT_MTLS_PROXY_HEADER_MODE", raw));
            vars.push(("TRUSTED_PROXY_CIDRS", "10.0.0.0/8"));
            let cfg = AppConfig::from_vars(vars).unwrap();
            assert_eq!(cfg.agent_pki.proxy_header_mode, expected);
            assert!(format!("{cfg:?}").contains("proxy_header_mode"));
        }

        for active in ["amzn_leaf", "amzn_passthrough", "custom_pem"] {
            let mut missing_cidrs = base_vars();
            missing_cidrs.push(("AGENT_MTLS_PROXY_HEADER_MODE", active));
            let err = AppConfig::from_vars(missing_cidrs).unwrap_err().to_string();
            assert!(
                err.contains("TRUSTED_PROXY_CIDRS"),
                "expected TRUSTED_PROXY_CIDRS error for {active}, got: {err}"
            );

            let mut blank_cidrs = base_vars();
            blank_cidrs.push(("AGENT_MTLS_PROXY_HEADER_MODE", active));
            blank_cidrs.push(("TRUSTED_PROXY_CIDRS", "   "));
            assert!(AppConfig::from_vars(blank_cidrs).is_err());
        }
    }

    #[test]
    fn rejects_invalid_proxy_header_mode_and_requires_trusted_proxy_cidrs() {
        let mut bad = base_vars();
        bad.push(("AGENT_MTLS_PROXY_HEADER_MODE", "invalid_mode"));
        assert!(
            AppConfig::from_vars(bad).is_err(),
            "invalid AGENT_MTLS_PROXY_HEADER_MODE must fail fast"
        );

        let mut missing_cidrs = base_vars();
        missing_cidrs.push(("AGENT_MTLS_PROXY_HEADER_MODE", "amzn_leaf"));
        let err = AppConfig::from_vars(missing_cidrs).unwrap_err().to_string();
        assert!(
            err.contains("TRUSTED_PROXY_CIDRS"),
            "expected TRUSTED_PROXY_CIDRS error, got: {err}"
        );
    }

    #[test]
    fn terminal_and_workspace_defaults_validate_bounds_and_cross_constraints() {
        let mut map = HashMap::new();
        let def = parse_workspace_defaults(&mut map).unwrap();
        assert_eq!(def, WorkspaceDefaultsConfig::for_test());

        let term_def = parse_terminal_config(&mut HashMap::new(), None).unwrap();
        assert_eq!(term_def.idle_timeout, Duration::from_secs(600));
        assert_eq!(term_def.max_duration, Duration::from_secs(1_800));

        // Idle timeout widened up to 86_400 when max_duration >= idle_timeout.
        let mut widened = HashMap::from([
            ("TERMINAL_IDLE_TIMEOUT_SECS".to_owned(), "7200".to_owned()),
            ("TERMINAL_MAX_DURATION_SECS".to_owned(), "14400".to_owned()),
        ]);
        let term_wide = parse_terminal_config(&mut widened, None).unwrap();
        assert_eq!(term_wide.idle_timeout, Duration::from_secs(7200));
        assert_eq!(term_wide.max_duration, Duration::from_secs(14400));

        // Cross-check fails when max_duration < idle_timeout.
        let mut bad_cross = HashMap::from([
            ("TERMINAL_IDLE_TIMEOUT_SECS".to_owned(), "1800".to_owned()),
            ("TERMINAL_MAX_DURATION_SECS".to_owned(), "900".to_owned()),
        ]);
        assert!(parse_terminal_config(&mut bad_cross, None).is_err());

        for (k, v) in [
            ("ENROLL_TOKEN_TTL_SECS", "59"),
            ("ENROLL_TOKEN_TTL_SECS", "86401"),
            ("APPROVAL_DEFAULT_TTL_SECS", "59"),
            ("APPROVAL_DEFAULT_TTL_SECS", "86401"),
            ("INVITE_DEFAULT_TTL_SECS", "59"),
            ("INVITE_DEFAULT_TTL_SECS", "2592001"),
            ("PLAYBOOK_DEFAULT_COOLDOWN_SECS", "59"),
            ("PLAYBOOK_DEFAULT_COOLDOWN_SECS", "86401"),
        ] {
            let mut m = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(parse_workspace_defaults(&mut m).is_err(), "{k}={v}");
        }

        let ret_def = parse_retention(&mut HashMap::new()).unwrap();
        assert_eq!(ret_def.otel_spans_days, 7);
        let mut ret_custom =
            HashMap::from([("OTEL_SPAN_RETENTION_DAYS".to_owned(), "30".to_owned())]);
        assert_eq!(
            parse_retention(&mut ret_custom).unwrap().otel_spans_days,
            30
        );
        for bad_otel in ["0", "91", "-1"] {
            let mut m =
                HashMap::from([("OTEL_SPAN_RETENTION_DAYS".to_owned(), bad_otel.to_owned())]);
            assert!(parse_retention(&mut m).is_err(), "bad_otel={bad_otel}");
        }

        let cr_def = parse_cert_radar(&mut HashMap::new()).unwrap();
        assert_eq!(cr_def.interval, Duration::from_secs(3_600));
        assert_eq!(cr_def.warn_days, 30);
        assert_eq!(cr_def.crit_days, 7);

        let mut cr_custom = HashMap::from([
            ("CERT_RADAR_INTERVAL_SECS".to_owned(), "120".to_owned()),
            ("CERT_RADAR_WARN_DAYS".to_owned(), "45".to_owned()),
            ("CERT_RADAR_CRIT_DAYS".to_owned(), "14".to_owned()),
        ]);
        let cr_parsed = parse_cert_radar(&mut cr_custom).unwrap();
        assert_eq!(cr_parsed.interval, Duration::from_secs(120));
        assert_eq!(cr_parsed.warn_days, 45);
        assert_eq!(cr_parsed.crit_days, 14);

        let mut cr_bad = HashMap::from([
            ("CERT_RADAR_WARN_DAYS".to_owned(), "10".to_owned()),
            ("CERT_RADAR_CRIT_DAYS".to_owned(), "15".to_owned()),
        ]);
        assert!(parse_cert_radar(&mut cr_bad).is_err());
        assert!(
            parse_cert_radar(&mut HashMap::from([(
                "CERT_RADAR_INTERVAL_SECS".to_owned(),
                "30".to_owned()
            )]))
            .is_err()
        );
    }

    #[test]
    fn llm_rca_config_validates_ssrf_and_redacts_api_key() {
        let def = parse_llm_rca(&mut HashMap::new(), &[]).unwrap();
        assert!(def.endpoint.is_none());
        assert_eq!(def.model, "gpt-4o-mini");

        let mut imds = HashMap::from([(
            "LLM_RCA_ENDPOINT".to_owned(),
            "https://169.254.169.254/v1/chat/completions".to_owned(),
        )]);
        assert!(parse_llm_rca(&mut imds, &[]).is_err());

        let mut plain_http = HashMap::from([(
            "LLM_RCA_ENDPOINT".to_owned(),
            "http://example.com/v1/chat/completions".to_owned(),
        )]);
        assert!(parse_llm_rca(&mut plain_http, &[]).is_err());

        let mut ok_map = HashMap::from([
            (
                "LLM_RCA_ENDPOINT".to_owned(),
                "https://api.openai.com/v1/chat/completions/".to_owned(),
            ),
            (
                "LLM_RCA_API_KEY".to_owned(),
                "sk-secret-key-9981".to_owned(),
            ),
            ("LLM_RCA_MODEL".to_owned(), "gpt-4.1-mini".to_owned()),
        ]);
        let ok = parse_llm_rca(&mut ok_map, &[]).unwrap();
        assert_eq!(
            ok.endpoint.as_deref(),
            Some("https://api.openai.com/v1/chat/completions")
        );
        assert_eq!(ok.model, "gpt-4.1-mini");
        let dbg = format!("{ok:?}");
        assert!(!dbg.contains("sk-secret-key-9981"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn k8s_rescue_timings_parse_clamp_under_long_ops_and_enforce_lease_ttl() {
        let def = parse_timings(&mut HashMap::new()).unwrap();
        assert_eq!(def.k8s_rescue_inspect_timeout, Duration::from_secs(25));
        assert_eq!(def.k8s_rescue_remediate_timeout, Duration::from_secs(135));
        assert_eq!(def.k8s_rescue_lease_ttl, Duration::from_secs(150));
        assert_eq!(def.host_ops_rpc_timeout(), Duration::from_secs(12));

        let mut clamped = HashMap::from([
            ("HTTP_REQUEST_TIMEOUT_SECS".to_owned(), "2".to_owned()),
            ("HTTP_LONG_OPS_TIMEOUT_SECS".to_owned(), "20".to_owned()),
            ("K8S_RESCUE_LEASE_TTL_SECS".to_owned(), "25".to_owned()),
        ]);
        let cl = parse_timings(&mut clamped).unwrap();
        assert_eq!(cl.host_ops_rpc_timeout(), Duration::from_secs(1));
        assert_eq!(cl.k8s_rescue_inspect_timeout, Duration::from_secs(15));
        assert_eq!(cl.k8s_rescue_remediate_timeout, Duration::from_secs(15));
        assert_eq!(cl.k8s_rescue_lease_ttl, Duration::from_secs(25));

        let mut bad = HashMap::from([
            (
                "K8S_RESCUE_REMEDIATE_TIMEOUT_SECS".to_owned(),
                "120".to_owned(),
            ),
            ("K8S_RESCUE_LEASE_TTL_SECS".to_owned(), "90".to_owned()),
        ]);
        assert!(parse_timings(&mut bad).is_err());
    }

    #[test]
    fn rca_and_pg_ha_timings_parse_defaults_custom_bounds_and_clamp() {
        let def = parse_timings(&mut HashMap::new()).unwrap();
        assert_eq!(def.rca_sweep_interval, Duration::from_secs(10));
        assert_eq!(def.rca_llm_timeout, Duration::from_secs(15));
        assert_eq!(def.pg_ha_inspect_timeout, Duration::from_secs(15));

        let mut custom = HashMap::from([
            ("RCA_SWEEP_INTERVAL_SECS".to_owned(), "25".to_owned()),
            ("RCA_LLM_TIMEOUT_SECS".to_owned(), "45".to_owned()),
            ("PG_HA_INSPECT_TIMEOUT_SECS".to_owned(), "40".to_owned()),
        ]);
        let parsed = parse_timings(&mut custom).unwrap();
        assert_eq!(parsed.rca_sweep_interval, Duration::from_secs(25));
        assert_eq!(parsed.rca_llm_timeout, Duration::from_secs(45));
        assert_eq!(parsed.pg_ha_inspect_timeout, Duration::from_secs(40));

        let mut clamped = HashMap::from([
            ("HTTP_LONG_OPS_TIMEOUT_SECS".to_owned(), "12".to_owned()),
            ("K8S_RESCUE_LEASE_TTL_SECS".to_owned(), "20".to_owned()),
            ("PG_HA_INSPECT_TIMEOUT_SECS".to_owned(), "60".to_owned()),
        ]);
        let cl = parse_timings(&mut clamped).unwrap();
        assert_eq!(cl.pg_ha_inspect_timeout, Duration::from_secs(7));

        for (k, v) in [
            ("RCA_SWEEP_INTERVAL_SECS", "0"),
            ("RCA_SWEEP_INTERVAL_SECS", "3601"),
            ("RCA_SWEEP_INTERVAL_SECS", "abc"),
            ("RCA_LLM_TIMEOUT_SECS", "0"),
            ("RCA_LLM_TIMEOUT_SECS", "46"),
            ("RCA_LLM_TIMEOUT_SECS", "-1"),
            ("PG_HA_INSPECT_TIMEOUT_SECS", "0"),
            ("PG_HA_INSPECT_TIMEOUT_SECS", "301"),
            ("PG_HA_INSPECT_TIMEOUT_SECS", "bad"),
        ] {
            let mut bad_map = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(
                parse_timings(&mut bad_map).is_err(),
                "{k}={v} must fail fast"
            );
        }
    }

    #[test]
    fn script_runner_config_parses_defaults_custom_and_rejects_out_of_bounds() {
        let def = parse_script_runner(&mut HashMap::new()).unwrap();
        assert_eq!(def.fanout_max_concurrency, 8);
        assert_eq!(def.max_concurrent_runs, 16);
        assert_eq!(def.stale_reconcile_interval, Duration::from_secs(60));

        let mut custom = HashMap::from([
            ("SCRIPT_FANOUT_MAX_CONCURRENCY".to_owned(), "12".to_owned()),
            ("SCRIPT_MAX_CONCURRENT_RUNS".to_owned(), "24".to_owned()),
            (
                "SCRIPT_STALE_RECONCILE_INTERVAL_SECS".to_owned(),
                "30".to_owned(),
            ),
        ]);
        let parsed = parse_script_runner(&mut custom).unwrap();
        assert_eq!(parsed.fanout_max_concurrency, 12);
        assert_eq!(parsed.max_concurrent_runs, 24);
        assert_eq!(parsed.stale_reconcile_interval, Duration::from_secs(30));

        for (k, v) in [
            ("SCRIPT_FANOUT_MAX_CONCURRENCY", "0"),
            ("SCRIPT_FANOUT_MAX_CONCURRENCY", "33"),
            ("SCRIPT_FANOUT_MAX_CONCURRENCY", "abc"),
            ("SCRIPT_MAX_CONCURRENT_RUNS", "0"),
            ("SCRIPT_MAX_CONCURRENT_RUNS", "65"),
            ("SCRIPT_MAX_CONCURRENT_RUNS", "-1"),
            ("SCRIPT_STALE_RECONCILE_INTERVAL_SECS", "0"),
            ("SCRIPT_STALE_RECONCILE_INTERVAL_SECS", "3601"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(
                parse_script_runner(&mut bad).is_err(),
                "{k}={v} must fail fast"
            );
        }
    }

    #[test]
    fn sysops_timings_parse_defaults_custom_bounds_clamp_and_lease_invariants() {
        let def = parse_timings(&mut HashMap::new()).unwrap();
        assert_eq!(def.sysops_fast_rpc_timeout, Duration::from_secs(10));
        assert_eq!(def.sysops_nginx_rpc_timeout, Duration::from_secs(30));
        assert_eq!(def.sysops_apt_rpc_timeout, Duration::from_secs(180));
        assert_eq!(def.sysops_nginx_lease_ttl, Duration::from_secs(45));
        assert_eq!(def.sysops_apt_lease_ttl, Duration::from_secs(210));

        let mut custom = HashMap::from([
            ("SYSOPS_FAST_RPC_TIMEOUT_SECS".to_owned(), "20".to_owned()),
            ("SYSOPS_NGINX_RPC_TIMEOUT_SECS".to_owned(), "60".to_owned()),
            ("SYSOPS_APT_RPC_TIMEOUT_SECS".to_owned(), "240".to_owned()),
            ("SYSOPS_NGINX_LEASE_TTL_SECS".to_owned(), "90".to_owned()),
            ("SYSOPS_APT_LEASE_TTL_SECS".to_owned(), "280".to_owned()),
        ]);
        let parsed = parse_timings(&mut custom).unwrap();
        assert_eq!(parsed.sysops_fast_rpc_timeout, Duration::from_secs(20));
        assert_eq!(parsed.sysops_nginx_rpc_timeout, Duration::from_secs(60));
        assert_eq!(parsed.sysops_apt_rpc_timeout, Duration::from_secs(240));
        assert_eq!(parsed.sysops_nginx_lease_ttl, Duration::from_secs(90));
        assert_eq!(parsed.sysops_apt_lease_ttl, Duration::from_secs(280));

        // Out-of-bounds values must fail fast.
        for (k, v) in [
            ("SYSOPS_FAST_RPC_TIMEOUT_SECS", "0"),
            ("SYSOPS_FAST_RPC_TIMEOUT_SECS", "61"),
            ("SYSOPS_NGINX_RPC_TIMEOUT_SECS", "4"),
            ("SYSOPS_NGINX_RPC_TIMEOUT_SECS", "121"),
            ("SYSOPS_APT_RPC_TIMEOUT_SECS", "14"),
            ("SYSOPS_APT_RPC_TIMEOUT_SECS", "281"),
            ("SYSOPS_NGINX_LEASE_TTL_SECS", "9"),
            ("SYSOPS_NGINX_LEASE_TTL_SECS", "181"),
            ("SYSOPS_APT_LEASE_TTL_SECS", "29"),
            ("SYSOPS_APT_LEASE_TTL_SECS", "301"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(parse_timings(&mut bad).is_err(), "{k}={v} must fail fast");
        }

        // Cross-field lease TTL < RPC timeout must fail fast.
        let mut bad_nginx_lease = HashMap::from([
            ("SYSOPS_NGINX_RPC_TIMEOUT_SECS".to_owned(), "60".to_owned()),
            ("SYSOPS_NGINX_LEASE_TTL_SECS".to_owned(), "45".to_owned()),
        ]);
        assert!(parse_timings(&mut bad_nginx_lease).is_err());

        let mut bad_apt_lease = HashMap::from([
            ("SYSOPS_APT_RPC_TIMEOUT_SECS".to_owned(), "240".to_owned()),
            ("SYSOPS_APT_LEASE_TTL_SECS".to_owned(), "180".to_owned()),
        ]);
        assert!(parse_timings(&mut bad_apt_lease).is_err());
    }

    #[test]
    fn docker_ops_and_compose_timings_parse_defaults_clamp_bounds_and_derive_lease_ttl() {
        let def = parse_timings(&mut HashMap::new()).unwrap();
        assert_eq!(
            def.docker_container_ops_rpc_timeout,
            Duration::from_secs(180)
        );
        assert_eq!(def.docker_compose_rpc_timeout, Duration::from_secs(180));
        assert_eq!(def.docker_container_ops_lease_ttl, Duration::from_secs(210));
        assert_eq!(def.docker_compose_lease_ttl, Duration::from_secs(210));

        // Values below 15 clamp to 15s (lease 45s); values above 280 clamp to 280s (lease capped at 300s).
        let mut low = HashMap::from([
            (
                "DOCKER_CONTAINER_OPS_RPC_TIMEOUT_SECS".to_owned(),
                "5".to_owned(),
            ),
            ("DOCKER_COMPOSE_RPC_TIMEOUT_SECS".to_owned(), "1".to_owned()),
        ]);
        let cl_low = parse_timings(&mut low).unwrap();
        assert_eq!(
            cl_low.docker_container_ops_rpc_timeout,
            Duration::from_secs(15)
        );
        assert_eq!(cl_low.docker_compose_rpc_timeout, Duration::from_secs(15));
        assert_eq!(
            cl_low.docker_container_ops_lease_ttl,
            Duration::from_secs(45)
        );
        assert_eq!(cl_low.docker_compose_lease_ttl, Duration::from_secs(45));

        let mut high = HashMap::from([
            (
                "DOCKER_CONTAINER_OPS_RPC_TIMEOUT_SECS".to_owned(),
                "999".to_owned(),
            ),
            (
                "DOCKER_COMPOSE_RPC_TIMEOUT_SECS".to_owned(),
                "280".to_owned(),
            ),
        ]);
        let cl_high = parse_timings(&mut high).unwrap();
        assert_eq!(
            cl_high.docker_container_ops_rpc_timeout,
            Duration::from_secs(280)
        );
        assert_eq!(cl_high.docker_compose_rpc_timeout, Duration::from_secs(280));
        assert_eq!(
            cl_high.docker_container_ops_lease_ttl,
            Duration::from_secs(300)
        );
        assert_eq!(cl_high.docker_compose_lease_ttl, Duration::from_secs(300));

        // Clamped under HTTP_LONG_OPS_TIMEOUT_SECS - 5s.
        let mut ceiling = HashMap::from([
            ("HTTP_LONG_OPS_TIMEOUT_SECS".to_owned(), "40".to_owned()),
            ("K8S_RESCUE_LEASE_TTL_SECS".to_owned(), "45".to_owned()),
            ("SYSOPS_APT_LEASE_TTL_SECS".to_owned(), "45".to_owned()),
            (
                "DOCKER_CONTAINER_OPS_RPC_TIMEOUT_SECS".to_owned(),
                "120".to_owned(),
            ),
            (
                "DOCKER_COMPOSE_RPC_TIMEOUT_SECS".to_owned(),
                "120".to_owned(),
            ),
        ]);
        let cl_ceil = parse_timings(&mut ceiling).unwrap();
        assert_eq!(
            cl_ceil.docker_container_ops_rpc_timeout,
            Duration::from_secs(35)
        );
        assert_eq!(cl_ceil.docker_compose_rpc_timeout, Duration::from_secs(35));
        assert_eq!(
            cl_ceil.docker_container_ops_lease_ttl,
            Duration::from_secs(65)
        );
        assert_eq!(cl_ceil.docker_compose_lease_ttl, Duration::from_secs(65));

        // Non-integers fail fast.
        for (k, v) in [
            ("DOCKER_CONTAINER_OPS_RPC_TIMEOUT_SECS", "abc"),
            ("DOCKER_CONTAINER_OPS_RPC_TIMEOUT_SECS", "-5"),
            ("DOCKER_COMPOSE_RPC_TIMEOUT_SECS", "bad"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(parse_timings(&mut bad).is_err(), "{k}={v} must fail fast");
        }
    }

    #[test]
    fn stage5_m4_drain_and_helm_config_validates_bounds_cidrs_and_abs_path() {
        let def = parse_timings(&mut HashMap::new()).unwrap();
        assert_eq!(def.k8s_node_drain_default_timeout, Duration::from_secs(90));
        assert_eq!(def.k8s_node_drain_lease_ttl, Duration::from_secs(270));
        assert_eq!(def.helm_repo_http_timeout, Duration::from_secs(15));

        let mut custom = HashMap::from([
            (
                "K8S_NODE_DRAIN_DEFAULT_TIMEOUT_SECS".to_owned(),
                "120".to_owned(),
            ),
            ("K8S_NODE_DRAIN_LEASE_TTL_SECS".to_owned(), "240".to_owned()),
            ("HELM_REPO_HTTP_TIMEOUT_SECS".to_owned(), "30".to_owned()),
        ]);
        let parsed = parse_timings(&mut custom).unwrap();
        assert_eq!(
            parsed.k8s_node_drain_default_timeout,
            Duration::from_secs(120)
        );
        assert_eq!(parsed.k8s_node_drain_lease_ttl, Duration::from_secs(240));
        assert_eq!(parsed.helm_repo_http_timeout, Duration::from_secs(30));

        for (k, v) in [
            ("K8S_NODE_DRAIN_DEFAULT_TIMEOUT_SECS", "14"),
            ("K8S_NODE_DRAIN_DEFAULT_TIMEOUT_SECS", "241"),
            ("K8S_NODE_DRAIN_LEASE_TTL_SECS", "239"),
            ("K8S_NODE_DRAIN_LEASE_TTL_SECS", "301"),
            ("HELM_REPO_HTTP_TIMEOUT_SECS", "2"),
            ("HELM_REPO_HTTP_TIMEOUT_SECS", "61"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(parse_timings(&mut bad).is_err(), "{k}={v} must fail fast");
        }

        assert!(
            parse_private_helm_repo_cidrs(&mut HashMap::new())
                .unwrap()
                .is_empty()
        );
        let mut cidrs_map = HashMap::from([(
            "ALLOW_PRIVATE_HELM_REPO_CIDRS".to_owned(),
            "10.0.0.0/8, 192.168.10.0/24".to_owned(),
        )]);
        assert_eq!(
            parse_private_helm_repo_cidrs(&mut cidrs_map).unwrap().len(),
            2
        );
        let mut bad_cidr = HashMap::from([(
            "ALLOW_PRIVATE_HELM_REPO_CIDRS".to_owned(),
            "not-a-cidr".to_owned(),
        )]);
        assert!(parse_private_helm_repo_cidrs(&mut bad_cidr).is_err());

        assert!(parse_helm_bin_path(&mut HashMap::new()).unwrap().is_none());
        let mut rel_path = HashMap::from([("HELM_BIN_PATH".to_owned(), "bin/helm".to_owned())]);
        assert!(parse_helm_bin_path(&mut rel_path).is_err());
        let abs = if cfg!(windows) {
            r"C:\tools\helm.exe"
        } else {
            "/usr/local/bin/helm"
        };
        let mut ok_path = HashMap::from([("HELM_BIN_PATH".to_owned(), abs.to_owned())]);
        assert_eq!(
            parse_helm_bin_path(&mut ok_path).unwrap(),
            Some(PathBuf::from(abs))
        );
    }

    #[test]
    fn stage5_m5_deploy_and_db_ops_config_enforces_defaults_bounds_and_ssrf_cidrs() {
        let def_deploy = parse_deploy_config(&mut HashMap::new()).unwrap();
        assert!(def_deploy.allow_private_git_cidrs.is_empty());
        assert_eq!(def_deploy.max_concurrent_builds, 4);
        assert_eq!(def_deploy.build_rpc_timeout, Duration::from_secs(270));
        assert_eq!(def_deploy.stale_reconcile_interval, Duration::from_secs(60));
        assert_eq!(def_deploy.lease_grace, Duration::from_secs(60));
        assert_eq!(def_deploy.webhook_dedup_ttl, Duration::from_secs(300));

        let mut custom = HashMap::from([
            (
                "ALLOW_PRIVATE_GIT_CIDRS".to_owned(),
                "10.0.0.0/8, 192.168.10.0/24".to_owned(),
            ),
            ("DEPLOY_MAX_CONCURRENT_BUILDS".to_owned(), "8".to_owned()),
            ("DEPLOY_BUILD_RPC_TIMEOUT_SECS".to_owned(), "420".to_owned()),
            (
                "DEPLOY_STALE_RECONCILE_INTERVAL_SECS".to_owned(),
                "30".to_owned(),
            ),
        ]);
        let parsed = parse_deploy_config(&mut custom).unwrap();
        assert_eq!(parsed.allow_private_git_cidrs.len(), 2);
        assert_eq!(parsed.max_concurrent_builds, 8);
        assert_eq!(parsed.build_rpc_timeout, Duration::from_secs(420));
        assert_eq!(parsed.stale_reconcile_interval, Duration::from_secs(30));

        for (k, v) in [
            ("ALLOW_PRIVATE_GIT_CIDRS", "127.0.0.0/8"),
            ("ALLOW_PRIVATE_GIT_CIDRS", "169.254.0.0/16"),
            ("ALLOW_PRIVATE_GIT_CIDRS", "169.254.169.254/32"),
            ("ALLOW_PRIVATE_GIT_CIDRS", "0.0.0.0/0"),
            ("ALLOW_PRIVATE_GIT_CIDRS", "::1/128"),
            ("ALLOW_PRIVATE_GIT_CIDRS", "fd00:ec2::254/128"),
            ("ALLOW_PRIVATE_GIT_CIDRS", "not-a-cidr"),
            ("DEPLOY_MAX_CONCURRENT_BUILDS", "0"),
            ("DEPLOY_MAX_CONCURRENT_BUILDS", "17"),
            ("DEPLOY_BUILD_RPC_TIMEOUT_SECS", "29"),
            ("DEPLOY_BUILD_RPC_TIMEOUT_SECS", "571"),
            ("DEPLOY_STALE_RECONCILE_INTERVAL_SECS", "14"),
            ("DEPLOY_STALE_RECONCILE_INTERVAL_SECS", "601"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(
                parse_deploy_config(&mut bad).is_err(),
                "{k}={v} must fail fast"
            );
        }

        let def_timings = parse_timings(&mut HashMap::new()).unwrap();
        assert_eq!(def_timings.db_ops_inspect_timeout, Duration::from_secs(15));
        assert_eq!(def_timings.db_ops_query_timeout, Duration::from_secs(15));
        assert_eq!(def_timings.db_ops_dump_timeout, Duration::from_secs(120));

        for (k, v) in [
            ("DB_OPS_INSPECT_TIMEOUT_SECS", "2"),
            ("DB_OPS_INSPECT_TIMEOUT_SECS", "61"),
            ("DB_OPS_QUERY_TIMEOUT_SECS", "2"),
            ("DB_OPS_QUERY_TIMEOUT_SECS", "31"),
            ("DB_OPS_DUMP_TIMEOUT_SECS", "14"),
            ("DB_OPS_DUMP_TIMEOUT_SECS", "281"),
            ("GIT_HUB_HTTP_CONNECT_TIMEOUT_SECS", "0"),
            ("GIT_HUB_HTTP_CONNECT_TIMEOUT_SECS", "16"),
            ("GIT_HUB_HTTP_TIMEOUT_SECS", "2"),
            ("GIT_HUB_HTTP_TIMEOUT_SECS", "61"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(parse_timings(&mut bad).is_err(), "{k}={v} must fail fast");
        }

        assert_eq!(
            def_timings.git_hub_http_connect_timeout,
            Duration::from_secs(5)
        );
        assert_eq!(def_timings.git_hub_http_timeout, Duration::from_secs(15));
        let mut cross_bad = HashMap::from([
            (
                "GIT_HUB_HTTP_CONNECT_TIMEOUT_SECS".to_owned(),
                "12".to_owned(),
            ),
            ("GIT_HUB_HTTP_TIMEOUT_SECS".to_owned(), "10".to_owned()),
        ]);
        assert!(parse_timings(&mut cross_bad).is_err());

        let ret_def = parse_retention(&mut HashMap::new()).unwrap();
        assert_eq!(ret_def.git_webhook_deliveries_days, 30);
        for bad_days in ["0", "366", "-1"] {
            let mut m = HashMap::from([(
                "GIT_WEBHOOK_DELIVERY_RETENTION_DAYS".to_owned(),
                bad_days.to_owned(),
            )]);
            assert!(parse_retention(&mut m).is_err());
        }
    }
}
