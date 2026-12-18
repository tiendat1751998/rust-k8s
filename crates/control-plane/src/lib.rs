//! Core `control-plane` HTTP kernel, database runtime, configuration, error mapping, and cross-module state.

#![forbid(unsafe_code)]

pub mod alerts;
pub mod approvals;
pub mod auth;
pub mod automation;
pub mod aws;
pub mod backups;
pub mod config;
pub mod crypto;
pub mod db;
pub mod db_ops;
pub mod deploy;
pub mod ephemeral;
pub mod error;
pub mod git_hub;
pub mod ha;
pub mod http;
pub mod inventory;
pub mod logs;
pub mod observability;
pub mod secops;
pub mod spa;
pub mod telemetry;
pub mod terminal_relay;
pub mod vault;
pub mod workloads;
pub mod ws_registry;

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use common::{DomainError, IncidentId, NodeId, RuleId, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::{Semaphore, broadcast, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use auth::JwtKeys;
pub use aws::AwsCredentialProvider;
pub use config::{
    AgentMtlsProxyHeaderMode, AppConfig, HaMode, MasterEncryptionKey, MigratorCliConfig,
};
pub use crypto::EnvelopeCipher;
pub use db::AuditChainKey;
pub use ephemeral::{EphemeralTokenKind, EphemeralTokenPayload, EphemeralTokenStore};
pub use error::AppError;
pub use ha::advisory_leader::AdvisoryLeaderElection;
pub use ha::mesh::MeshClient;
pub use http::build_router;
#[cfg(any(test, feature = "test-support"))]
pub use http::build_router_with;
pub use http::probes::{HttpMetrics, ReadinessChecks, ReadinessSnapshot};
pub use inventory::{
    ActiveJobStreams, JobStreamKind, SharedPgTailRegistry, StreamPoolKind, StreamQuotaLimiter,
    StreamQuotaPermit, TunnelHub,
};
pub use observability::{
    OtelPgSink, OtlpExporter, init_tracing, init_tracing_parts, init_tracing_parts_with_pg_sink,
    init_tracing_with_pg_sink,
};
pub use telemetry::TelemetryIngestBuffer;
pub use workloads::k8s_pool::K8sClientPool;
pub use ws_registry::{ActiveWsEntrySnapshot, ActiveWsGuard, ActiveWsRegistry};

const EVENT_BUS_CAPACITY: usize = 1024;
const HELM_REPO_FETCH_MAX_CONCURRENCY: usize = 8;
const SECURITY_INCIDENT_NOTIFY_MAX_CONCURRENCY: usize = 4;

/// Returns the service metadata tuple used during bootstrap diagnostics.
pub fn service_info() -> (&'static str, &'static str) {
    ("control-plane", env!("CARGO_PKG_VERSION"))
}

/// Severity levels emitted with incident lifecycle events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for AlertSeverity {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "critical" => Ok(Self::Critical),
            other => Err(DomainError::InvalidInput(format!(
                "invalid alert severity '{other}'; expected info, warning, or critical"
            ))),
        }
    }
}

/// Payload emitted when `alerts` opens a new deduplicated incident row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentEventPayload {
    pub workspace_id: WorkspaceId,
    pub incident_id: IncidentId,
    pub rule_id: Option<RuleId>,
    pub node_id: Option<NodeId>,
    pub severity: AlertSeverity,
    pub fingerprint: String,
}

/// Internal broadcast bus events connecting `inventory`/`alerts` (`T005`/`T010`) to `automation` (`T012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SystemEvent {
    IncidentFired(IncidentEventPayload),
    IncidentResolved {
        workspace_id: WorkspaceId,
        incident_id: IncidentId,
    },
    NodeOnline {
        workspace_id: WorkspaceId,
        node_id: NodeId,
    },
    NodeOffline {
        workspace_id: WorkspaceId,
        node_id: NodeId,
    },
    HostShellRevoked {
        workspace_id: WorkspaceId,
        node_id: NodeId,
    },
    WsStreamRevoked {
        workspace_id: WorkspaceId,
        stream_id: Uuid,
        actor_user_id: UserId,
    },
    AuthSessionRevoked {
        user_id: UserId,
        session_id: Option<Uuid>,
    },
    UserWorkspaceAccessRevoked {
        workspace_id: WorkspaceId,
        user_id: UserId,
    },
    AgentCertRevoked {
        workspace_id: WorkspaceId,
        node_id: NodeId,
    },
    AgentPrevTokenRevoked {
        workspace_id: WorkspaceId,
        node_id: NodeId,
        revoked_token_digest: String,
    },
    CancelJobStream {
        workspace_id: WorkspaceId,
        job_id: Uuid,
    },
}

/// Shared application state cloned cheaply across Axum handlers and background workers.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<AppConfig>,
    pub crypto: Arc<EnvelopeCipher>,
    pub aws_provider: Arc<AwsCredentialProvider>,
    pub jwt_keys: Arc<JwtKeys>,
    pub audit_chain_key: Arc<AuditChainKey>,
    pub command_signing_key: Arc<ed25519_dalek::SigningKey>,
    pub readiness: watch::Receiver<ReadinessSnapshot>,
    pub tunnel_liveness: Arc<AtomicBool>,
    pub tunnel_hub: Arc<TunnelHub>,
    pub ephemeral_tokens: Arc<EphemeralTokenStore>,
    pub active_ws: Arc<ActiveWsRegistry>,
    pub event_tx: broadcast::Sender<SystemEvent>,
    pub telemetry_ingest: TelemetryIngestBuffer,
    pub shutdown: CancellationToken,
    pub replica_id: Uuid,
    pub draining: Arc<AtomicBool>,
    pub advisory_leader: Arc<AdvisoryLeaderElection>,
    pub k8s_pool: Arc<K8sClientPool>,
    pub http_metrics: Arc<HttpMetrics>,
    pub otlp_exporter: Option<Arc<OtlpExporter>>,
    pub otel_pg_sink: Arc<OtelPgSink>,
    pub backup_runtime: Arc<backups::BackupJobRuntime>,
    pub rca_queue: alerts::rca::RcaQueue,
    pub script_run_sem: Arc<Semaphore>,
    pub helm_repo_fetch_sem: Arc<Semaphore>,
    pub git_hub_http_sem: Arc<Semaphore>,
    pub deploy_sem: Arc<Semaphore>,
    pub gitops_rl: Arc<automation::gitops::GitopsWebhookRateLimiter>,
    pub ingress_rl: Arc<auth::ingress_rate_limit::IngressRateLimiter>,
    pub security_notify_sem: Arc<Semaphore>,
    #[cfg(any(test, feature = "test-support"))]
    pub security_notifier_override: Option<alerts::NotifierClient>,
    pub active_job_streams: Arc<ActiveJobStreams>,
    pub shared_pg_tails: Arc<SharedPgTailRegistry>,
    pub stream_quota: Arc<StreamQuotaLimiter>,
}

impl AppState {
    pub fn try_new(
        pool: PgPool,
        config: Arc<AppConfig>,
        readiness: watch::Receiver<ReadinessSnapshot>,
        tunnel_liveness: Arc<AtomicBool>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        let otlp_exporter = config.observability.otlp_endpoint.as_ref().map(|ep| {
            Arc::new(OtlpExporter::with_config(
                ep.clone(),
                config.observability.allow_private_cidrs.clone(),
            ))
        });
        Self::try_new_with_otlp(
            pool,
            config,
            readiness,
            tunnel_liveness,
            shutdown,
            otlp_exporter,
        )
    }

    pub fn try_new_with_otlp(
        pool: PgPool,
        config: Arc<AppConfig>,
        readiness: watch::Receiver<ReadinessSnapshot>,
        tunnel_liveness: Arc<AtomicBool>,
        shutdown: CancellationToken,
        otlp_exporter: Option<Arc<OtlpExporter>>,
    ) -> anyhow::Result<Self> {
        Self::try_new_with_telemetry(
            pool,
            config,
            readiness,
            tunnel_liveness,
            shutdown,
            otlp_exporter,
            Arc::new(OtelPgSink::new()),
        )
    }

    pub fn try_new_with_telemetry(
        pool: PgPool,
        config: Arc<AppConfig>,
        readiness: watch::Receiver<ReadinessSnapshot>,
        tunnel_liveness: Arc<AtomicBool>,
        shutdown: CancellationToken,
        otlp_exporter: Option<Arc<OtlpExporter>>,
        otel_pg_sink: Arc<OtelPgSink>,
    ) -> anyhow::Result<Self> {
        use anyhow::Context as _;

        let crypto = Arc::new(EnvelopeCipher::from_config(&config)?);
        let aws_provider = Arc::new(AwsCredentialProvider::new(config.aws.clone())?);
        let jwt_keys = Arc::new(JwtKeys::from_config(&config)?);
        let audit_chain_key = Arc::new(AuditChainKey::derive_from_config(&config));
        let command_signing_key = Arc::new(config.derive_command_signing_key()?);
        let (event_tx, _rx) = broadcast::channel(EVENT_BUS_CAPACITY);
        let tunnel_hub = Arc::new(TunnelHub::with_timing(config.heartbeat_timing()));
        tunnel_hub.enable_rpc_signing(
            pool.clone(),
            Arc::clone(&crypto),
            Arc::clone(&command_signing_key),
        );
        let replica_id = Uuid::new_v4();
        let draining = Arc::new(AtomicBool::new(false));
        let advisory_leader = if config.ha.is_cluster() {
            let mesh = Arc::new(MeshClient::new(
                config.ha.internal_mesh_shared_secret.clone(),
            )?);
            let advertise_url = config
                .ha
                .replica_advertise_url
                .clone()
                .context("REPLICA_ADVERTISE_URL is required when HA_MODE=cluster")?;
            tunnel_hub.enable_cluster_mesh(pool.clone(), replica_id, advertise_url, mesh);
            AdvisoryLeaderElection::cluster()
        } else {
            AdvisoryLeaderElection::single_node()
        };
        let ephemeral_tokens = Arc::new(EphemeralTokenStore::with_pool(pool.clone()));
        let active_ws = Arc::new(ActiveWsRegistry::new());
        let script_run_sem = Arc::new(Semaphore::new(
            config.script_runner.max_concurrent_runs.max(1),
        ));
        let helm_repo_fetch_sem = Arc::new(Semaphore::new(HELM_REPO_FETCH_MAX_CONCURRENCY));
        let git_hub_http_sem = Arc::new(Semaphore::new(common::GIT_HUB_HTTP_MAX_CONCURRENCY));
        let deploy_sem = Arc::new(Semaphore::new(config.deploy.max_concurrent_builds.max(1)));
        let gitops_rl = Arc::new(automation::gitops::GitopsWebhookRateLimiter::new(
            config.gitops_webhook_rate_limit_per_min,
            config::GITOPS_WEBHOOK_RATE_LIMIT_WINDOW,
        ));
        let ingress_rl = Arc::new(auth::ingress_rate_limit::IngressRateLimiter::from_config(
            &config.auth,
        ));
        let security_notify_sem =
            Arc::new(Semaphore::new(SECURITY_INCIDENT_NOTIFY_MAX_CONCURRENCY));
        let active_job_streams =
            Arc::new(ActiveJobStreams::new(config.stream_bridge.broadcast_cap));
        let shared_pg_tails = Arc::new(SharedPgTailRegistry::new(
            config.stream_bridge.broadcast_cap,
        ));
        let stream_quota = Arc::new(StreamQuotaLimiter::from_config(&config.stream_bridge));
        Ok(Self {
            pool,
            config,
            crypto,
            aws_provider,
            jwt_keys,
            audit_chain_key,
            command_signing_key,
            readiness,
            tunnel_liveness,
            tunnel_hub,
            ephemeral_tokens,
            active_ws,
            event_tx,
            telemetry_ingest: TelemetryIngestBuffer::new(),
            shutdown,
            replica_id,
            draining,
            advisory_leader,
            k8s_pool: Arc::new(K8sClientPool::new()),
            http_metrics: Arc::new(HttpMetrics::new()),
            otlp_exporter,
            otel_pg_sink,
            backup_runtime: Arc::new(backups::BackupJobRuntime::new()),
            rca_queue: alerts::rca::RcaQueue::new(),
            script_run_sem,
            helm_repo_fetch_sem,
            git_hub_http_sem,
            deploy_sem,
            gitops_rl,
            ingress_rl,
            security_notify_sem,
            #[cfg(any(test, feature = "test-support"))]
            security_notifier_override: None,
            active_job_streams,
            shared_pg_tails,
            stream_quota,
        })
    }

    /// Returns the deterministic HA Ed25519 command-verifying public key shared across all replicas.
    pub fn command_verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.command_signing_key.verifying_key()
    }

    /// Returns the 64-character lowercase hex Ed25519 public key distributed to edge agents.
    pub fn command_verify_pubkey_hex(&self) -> String {
        hex::encode(self.command_signing_key.verifying_key().to_bytes())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn service_info_reports_package_metadata() {
        let (service, version) = service_info();
        assert_eq!(service, "control-plane");
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }
}
