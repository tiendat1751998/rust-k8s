//! Edge agent command dispatch router, tunnel client timing/backoff contracts, and stream registry re-exports.

mod db_ops;
mod deploy_backup;
mod docker;
mod host_files;
mod sysops;

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{AgentCommand, AgentResponse, NodeId, RpcRequest, TunnelFrame, WorkspaceId};
use ed25519_dalek::VerifyingKey;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::backup::BackupRuntimeConfig;
use crate::backup::aws_creds::AwsCredentialProvider;
use crate::config::child_env::DEFAULT_LOG_ARCHIVE_INTERVAL;
pub use crate::config::child_env::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_MAX_BACKOFF,
    DEFAULT_SERVER_SILENCE_TIMEOUT,
};
use crate::config::{AgentConfig, EtcdBackupConfig, K8sRescueAgentConfig, LogArchiveAgentConfig};
use crate::db_ops::DbOpsService;
use crate::diagnostics::HostDiagnosticsService;
use crate::docker_compose_cli::DockerComposeRunner;
use crate::docker_ops::DockerOps;
use crate::git_deploy::GitDeployService;
use crate::health::AgentTelemetryState;
use crate::host_files::HostFileService;
use crate::k8s_relay::{K8sRelayConfig, K8sRelayProxy};
#[cfg(any(test, feature = "test-support"))]
use crate::k8s_rescue::K8sRescueOverrides;
use crate::logs_archive::ShippedLedger;
use crate::logs_coalesce::LogStreamHub;
use crate::logs_ring::LogRingSlab;
use crate::logs_watcher::LogSourceSpec;
#[cfg(any(test, feature = "test-support"))]
use crate::pty_session::PtyCommandSpec;
use crate::registry_v2::RegistryV2Client;
use crate::rpc_auth::{AgentRpcAuthEngine, RpcExecutionContext};
use crate::script_runner::ScriptRunner;
pub use crate::stream_dispatcher::StreamRegistry;
use crate::stream_dispatcher::{StreamDispatchDeps, dispatch_streaming_command};
use crate::sysops::HostSysOpsService;
use crate::token_rotation::LiveAgentToken;

/// Timing configuration governing agent keep-alive pings and reconnect checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelClientConfig {
    pub heartbeat_interval: Duration,
    pub silence_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_backoff: Duration,
}

impl Default for TunnelClientConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            silence_timeout: DEFAULT_SERVER_SILENCE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }
}

/// Reason a single outbound tunnel session ended cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEndReason {
    Shutdown,
    RemoteClosed,
    ServerDraining,
    HeartbeatTimeout,
    TokenRotated,
}

/// Error returned by a single outbound tunnel connection attempt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelConnectError {
    #[error("control-plane rejected tunnel handshake with HTTP {status}")]
    HttpRejected { status: u16, body: String },
    #[error("tunnel transport error: {0}")]
    Transport(String),
}

/// Computes jittered exponential backoff clamped between `500 ms` and `30s` (`1s -> 30s` base).
pub fn next_backoff_duration(attempt: u32, jitter_unit: f64) -> Duration {
    next_backoff_duration_with_max(attempt, jitter_unit, DEFAULT_MAX_BACKOFF)
}

/// Computes jittered exponential backoff clamped between `500 ms` and `max_backoff`.
pub fn next_backoff_duration_with_max(
    attempt: u32,
    jitter_unit: f64,
    max_backoff: Duration,
) -> Duration {
    let max_ms = u64::try_from(max_backoff.as_millis())
        .unwrap_or(u64::MAX)
        .max(500);
    let max_secs = (max_ms / 1000).max(1);
    let base_secs = 1u64
        .checked_shl(attempt.min(30))
        .unwrap_or(max_secs)
        .min(max_secs);
    let base_ms = base_secs.saturating_mul(1000).min(max_ms) as f64;
    let clamped = jitter_unit.clamp(0.0, 1.0);
    let jittered_ms = (base_ms * (0.5 + 0.5 * clamped)).round() as u64;
    Duration::from_millis(jittered_ms.clamp(500, max_ms))
}

/// Computes uniform `200ms..=2000ms` fast-reconnect jitter after `Close(1001 GoingAway)`.
pub fn fast_reconnect_delay(jitter_unit: f64) -> Duration {
    let clamped = jitter_unit.clamp(0.0, 1.0);
    let ms = (200.0 + 1800.0 * clamped).round() as u64;
    Duration::from_millis(ms.clamp(200, 2000))
}

/// Pluggable RPC/stream handler invoked on validated `AgentCommand` requests from `control-plane`.
pub trait CommandHandler: Send + Sync {
    fn handle_command(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
    ) -> impl Future<Output = AgentResponse> + Send;

    fn handle_command_with_context(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
        _streams: &StreamRegistry,
    ) -> impl Future<Output = AgentResponse> + Send {
        self.handle_command(stream_id, cmd, outbound)
    }

    fn handle_rpc_request(
        &self,
        stream_id: u64,
        req: RpcRequest,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> impl Future<Output = AgentResponse> + Send {
        self.handle_command_with_context(stream_id, req.cmd, outbound, streams)
    }

    fn x25519_pubkey_hex(&self) -> Option<String> {
        None
    }

    fn on_stream_close(&self, _stream_id: u64) {}

    fn on_tunnel_handshake(
        &self,
        _workspace_id: WorkspaceId,
        _node_id: NodeId,
    ) -> Result<(), String> {
        Ok(())
    }

    fn on_tunnel_connected(
        &self,
        _outbound: mpsc::Sender<TunnelFrame>,
        _session_shutdown: CancellationToken,
    ) {
    }

    fn on_tunnel_disconnected(&self) {}

    fn live_auth_token(&self) -> Option<Arc<LiveAgentToken>> {
        None
    }
}

pub(super) enum DispatchOutcome {
    Handled(Box<AgentResponse>),
    Unhandled(Box<AgentCommand>),
}

impl DispatchOutcome {
    pub(super) fn handled(resp: AgentResponse) -> Self {
        Self::Handled(Box::new(resp))
    }

    pub(super) fn unhandled(cmd: AgentCommand) -> Self {
        Self::Unhandled(Box::new(cmd))
    }
}

/// Edge `AgentCommand` router delegating across SysOps, Docker, DB Ops, Host Files, and Deploy/Backup sub-dispatchers.
pub struct AgentDispatcher {
    pub hostname: String,
    pub host_shell_enabled: bool,
    pub docker: DockerOps,
    pub started_at: Instant,
    #[cfg(any(test, feature = "test-support"))]
    pub pty_command_override: Option<PtyCommandSpec>,
    pub pty_max_duration: Duration,
    pub(super) proc_root: PathBuf,
    pub(super) root_mount: PathBuf,
    pub(super) os_release_path: PathBuf,
    pub(super) os_page_size: u64,
    pub(super) telemetry: Arc<AgentTelemetryState>,
    pub(super) identity: Arc<std::sync::RwLock<(WorkspaceId, Option<NodeId>)>>,
    pub(super) slab: Option<Arc<Mutex<LogRingSlab>>>,
    pub(super) log_sources: Vec<LogSourceSpec>,
    pub(super) allowed_log_roots: Vec<PathBuf>,
    pub(super) log_archive_cfg: LogArchiveAgentConfig,
    pub(super) archive_sem: Arc<Semaphore>,
    pub(super) shipped_ledger: Arc<Mutex<ShippedLedger>>,
    pub(super) archive_interval: Duration,
    pub(super) allowed_systemd_units: Vec<String>,
    pub(super) stream_hub: LogStreamHub,
    pub(super) docker_sock_path: PathBuf,
    pub(super) backup_cfg: BackupRuntimeConfig,
    pub(super) etcd_backup: EtcdBackupConfig,
    pub(super) backup_sem: Arc<Semaphore>,
    pub(super) k8s_relay: K8sRelayProxy,
    pub(super) k8s_rescue: K8sRescueAgentConfig,
    pub(super) k8s_remediate_sem: Arc<Semaphore>,
    pub(super) live_token: Arc<LiveAgentToken>,
    pub(super) rpc_auth: Arc<AgentRpcAuthEngine>,
    pub(super) state_dir: PathBuf,
    pub(super) admin_kubeconfig_path: PathBuf,
    pub(super) host_files: HostFileService,
    pub(super) script_runner: ScriptRunner,
    pub(super) sysops: HostSysOpsService,
    pub(super) diagnostics: HostDiagnosticsService,
    pub(super) docker_compose: DockerComposeRunner,
    pub(super) git_deploy: GitDeployService,
    pub(super) db_ops: DbOpsService,
    pub(super) registry_v2: RegistryV2Client,
    pub(super) prev_proc_sample: Arc<Mutex<Option<crate::host_telemetry::PrevProcSample>>>,
    pub(super) net_mount_limiter: crate::host_telemetry::NetMountProbeLimiter,
    pub(super) stream_stall_timeout: Duration,
    pub(super) active_streams_sem: Arc<Semaphore>,
    pub(super) tail_streams_sem: Arc<Semaphore>,
    #[cfg(any(test, feature = "test-support"))]
    pub systemctl_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub journalctl_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub psql_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub k8s_rescue_overrides: Option<K8sRescueOverrides>,
}

impl AgentDispatcher {
    pub fn from_config(config: &AgentConfig) -> Self {
        Self::from_config_with_docker(config, DockerOps::unavailable())
    }

    pub fn from_config_with_docker(config: &AgentConfig, docker: DockerOps) -> Self {
        let telemetry = Arc::new(AgentTelemetryState::new());
        let slab = LogRingSlab::new(&config.hostname)
            .ok()
            .map(|s| Arc::new(Mutex::new(s)));
        let rpc_auth = Arc::new(AgentRpcAuthEngine::new(
            config.zero_ssh.command_verify_pubkey,
            Some(&config.zero_ssh.state_dir),
        ));
        Self::build_from_parts(config, telemetry, slab, Vec::new(), docker, rpc_auth)
    }

    pub fn try_from_config(
        config: &AgentConfig,
        telemetry: Arc<AgentTelemetryState>,
        log_sources: Vec<LogSourceSpec>,
    ) -> anyhow::Result<Self> {
        Self::try_from_config_with_docker(config, telemetry, log_sources, DockerOps::unavailable())
    }

    pub fn try_from_config_with_docker(
        config: &AgentConfig,
        telemetry: Arc<AgentTelemetryState>,
        log_sources: Vec<LogSourceSpec>,
        docker: DockerOps,
    ) -> anyhow::Result<Self> {
        let slab = Arc::new(Mutex::new(LogRingSlab::new(&config.hostname)?));
        let rpc_auth = Arc::new(AgentRpcAuthEngine::try_new(
            config.zero_ssh.command_verify_pubkey,
            Some(&config.zero_ssh.state_dir),
        )?);
        Ok(Self::build_from_parts(
            config,
            telemetry,
            Some(slab),
            log_sources,
            docker,
            rpc_auth,
        ))
    }

    fn build_from_parts(
        config: &AgentConfig,
        telemetry: Arc<AgentTelemetryState>,
        slab: Option<Arc<Mutex<LogRingSlab>>>,
        log_sources: Vec<LogSourceSpec>,
        mut docker: DockerOps,
        rpc_auth: Arc<AgentRpcAuthEngine>,
    ) -> Self {
        docker.apply_config_exec_idle_timeout(config.exec_idle_timeout);
        docker.apply_allow_root_container_exec(config.allow_root_container_exec);
        let aws_creds = if config.aws_creds.has_any_source() {
            match AwsCredentialProvider::new(config.aws_creds.clone()) {
                Ok(provider) => Some(Arc::new(provider)),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to initialize AWS credential provider");
                    None
                }
            }
        } else {
            None
        };
        let docker_compose = DockerComposeRunner::from_agent_config_with_docker(
            config,
            Some(Arc::new(docker.clone())),
        );
        let git_deploy = GitDeployService::from_agent_config(config, docker.clone());
        let db_ops = DbOpsService::from_agent_config(config, docker.clone(), aws_creds.clone());
        Self {
            hostname: config.hostname.clone(),
            host_shell_enabled: config.enable_host_shell,
            docker,
            started_at: Instant::now(),
            #[cfg(any(test, feature = "test-support"))]
            pty_command_override: None,
            pty_max_duration: config.pty_max_duration,
            proc_root: config.proc_root.clone(),
            root_mount: config.root_mount.clone(),
            os_release_path: config.os_release_path.clone(),
            os_page_size: config.os_page_size,
            stream_hub: LogStreamHub::new(telemetry.clone()),
            telemetry,
            identity: Arc::new(std::sync::RwLock::new((
                config.workspace_id,
                config.node_id,
            ))),
            slab,
            log_sources,
            allowed_log_roots: config.allowed_log_roots.clone(),
            log_archive_cfg: config.log_archive.clone(),
            archive_sem: Arc::new(Semaphore::new(1)),
            shipped_ledger: Arc::new(Mutex::new(ShippedLedger::default())),
            archive_interval: DEFAULT_LOG_ARCHIVE_INTERVAL,
            allowed_systemd_units: config.allowed_systemd_units.clone(),
            docker_sock_path: config.docker_sock_path.clone(),
            backup_cfg: BackupRuntimeConfig {
                workspace_id: config.workspace_id,
                secrets_env_path: config.secrets_env_path.clone(),
                s3_writer: config.s3_writer.clone(),
                aws_creds,
                secret_overrides: Default::default(),
                allowed_volume_roots: config.allowed_volume_roots.clone(),
                allowed_local_nfs_roots: config.allowed_local_nfs_roots.clone(),
            },
            etcd_backup: config.etcd_backup.clone(),
            backup_sem: Arc::new(Semaphore::new(1)),
            k8s_relay: K8sRelayProxy::new(K8sRelayConfig::from_agent_config(config)),
            k8s_rescue: config.k8s_rescue.clone(),
            k8s_remediate_sem: Arc::new(Semaphore::new(1)),
            live_token: Arc::new(LiveAgentToken::from_config(config)),
            rpc_auth,
            state_dir: config.zero_ssh.state_dir.clone(),
            admin_kubeconfig_path: config.zero_ssh.admin_kubeconfig_path.clone(),
            host_files: HostFileService::from_agent_config(config),
            script_runner: ScriptRunner::from_agent_config(
                config,
                crate::host_files::HostFileJail::from_agent_config(config),
            ),
            sysops: HostSysOpsService::from_agent_config(config),
            diagnostics: HostDiagnosticsService::from_agent_config(config),
            docker_compose,
            git_deploy,
            db_ops,
            registry_v2: RegistryV2Client::new(config.health_bind.port()),
            prev_proc_sample: Arc::new(Mutex::new(None)),
            net_mount_limiter: crate::host_telemetry::NetMountProbeLimiter::new(),
            stream_stall_timeout: config.stream_stall_timeout,
            active_streams_sem: Arc::new(Semaphore::new(
                crate::config::child_env::MAX_ACTIVE_STREAMS,
            )),
            tail_streams_sem: Arc::new(Semaphore::new(crate::config::child_env::MAX_TAIL_STREAMS)),
            #[cfg(any(test, feature = "test-support"))]
            systemctl_override: None,
            #[cfg(any(test, feature = "test-support"))]
            journalctl_override: None,
            #[cfg(any(test, feature = "test-support"))]
            psql_override: None,
            #[cfg(any(test, feature = "test-support"))]
            k8s_rescue_overrides: None,
        }
    }

    /// Sets explicit node UUID identity (used by enrolled mTLS bootstrap or integration tests).
    pub fn with_node_identity(self, node_id: NodeId) -> Self {
        let mut guard = self
            .identity
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.1 = Some(node_id);
        drop(guard);
        self
    }

    /// Establishes `(workspace_id, node_id)` in place, failing closed on mismatched `workspace_id`
    /// or any attempt to overwrite an already-pinned `node_id` (from mTLS SPIFFE cert, `AGENT_NODE_ID`, or first handshake).
    pub fn set_node_identity(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<(), String> {
        let mut guard = self
            .identity
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.0 != workspace_id {
            return Err(format!(
                "mismatched workspace_id {workspace_id} != configured {}",
                guard.0
            ));
        }
        if let Some(existing) = guard.1
            && existing != node_id
        {
            return Err(format!(
                "refusing to overwrite pinned node_id {existing} with mismatched node_id {node_id}"
            ));
        }
        guard.1 = Some(node_id);
        Ok(())
    }

    /// Returns current `(workspace_id, node_id)` identity known to this dispatcher.
    pub fn node_identity(&self) -> (WorkspaceId, Option<NodeId>) {
        *self
            .identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Overrides streaming stall timeout in isolated backpressure tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_stream_stall_timeout(mut self, timeout: Duration) -> Self {
        self.stream_stall_timeout = timeout;
        self
    }

    /// Attaches a shared [`LiveAgentToken`] handle coordinating hot rotations and tunnel reconnects.
    pub fn with_live_token(mut self, live_token: Arc<LiveAgentToken>) -> Self {
        self.live_token = live_token;
        self
    }

    /// Returns the shared [`LiveAgentToken`] handle used by this dispatcher.
    pub fn live_token(&self) -> Arc<LiveAgentToken> {
        Arc::clone(&self.live_token)
    }

    /// Returns this agent's ephemeral in-RAM 64-character hex X25519 public key.
    pub fn x25519_pubkey_hex(&self) -> String {
        self.rpc_auth.x25519_pubkey_hex().to_owned()
    }

    /// Configures or updates the pinned Ed25519 control-plane command verification public key,
    /// failing closed if a different key is already pinned.
    pub fn set_command_verify_pubkey(&self, vk: VerifyingKey) -> Result<(), String> {
        self.rpc_auth.set_verify_pubkey(vk)
    }

    /// Builder-style helper configuring the Ed25519 command verification key (used in tests/bootstrap).
    pub fn with_command_verify_pubkey(self, vk: VerifyingKey) -> Self {
        if let Err(err) = self.rpc_auth.set_verify_pubkey(vk) {
            tracing::warn!(error = %err, "ignored conflicting command verify pubkey in builder");
        }
        self
    }

    /// Verifies `RpcRequest.auth` (Ed25519 signature, anti-replay, lease, ephemeral secret unseal)
    /// and dispatches the command with the resulting [`RpcExecutionContext`].
    pub async fn handle_authenticated_rpc(
        &self,
        stream_id: u64,
        req: RpcRequest,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        if let Err(err) = req.cmd.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (workspace_id, node_id) = self.node_identity();
        let exec_ctx = match self
            .rpc_auth
            .authorize_rpc_async(
                workspace_id,
                node_id,
                &req.cmd,
                req.auth.as_ref(),
                Utc::now().timestamp_millis(),
            )
            .await
        {
            Ok(ctx) => ctx,
            Err((code, message)) => return AgentResponse::Error { code, message },
        };
        self.dispatch_with_exec_ctx(stream_id, req.cmd, &exec_ctx, outbound, streams)
            .await
    }

    async fn dispatch_with_exec_ctx(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        exec_ctx: &RpcExecutionContext,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        let cmd = match self
            .try_dispatch_sysops(stream_id, cmd, exec_ctx, &outbound, streams)
            .await
        {
            DispatchOutcome::Handled(resp) => return *resp,
            DispatchOutcome::Unhandled(cmd) => *cmd,
        };
        let cmd = match self
            .try_dispatch_docker(stream_id, cmd, exec_ctx, &outbound, streams)
            .await
        {
            DispatchOutcome::Handled(resp) => return *resp,
            DispatchOutcome::Unhandled(cmd) => *cmd,
        };
        let cmd = match self.try_dispatch_db_ops(cmd, exec_ctx).await {
            DispatchOutcome::Handled(resp) => return *resp,
            DispatchOutcome::Unhandled(cmd) => *cmd,
        };
        let cmd = match self.try_dispatch_host_files(cmd, exec_ctx).await {
            DispatchOutcome::Handled(resp) => return *resp,
            DispatchOutcome::Unhandled(cmd) => *cmd,
        };
        let cmd = match self
            .try_dispatch_deploy_backup(stream_id, cmd, exec_ctx, &outbound)
            .await
        {
            DispatchOutcome::Handled(resp) => return *resp,
            DispatchOutcome::Unhandled(cmd) => *cmd,
        };
        self.dispatch_stream(stream_id, cmd, exec_ctx, outbound, streams)
    }

    fn dispatch_stream(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        exec_ctx: &RpcExecutionContext,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        dispatch_streaming_command(
            stream_id,
            cmd,
            StreamDispatchDeps {
                docker: &self.docker,
                script_runner: &self.script_runner,
                sysops: &self.sysops,
                docker_compose: &self.docker_compose,
                git_deploy: &self.git_deploy,
                db_ops: &self.db_ops,
                exec_ctx,
                stall_timeout: self.stream_stall_timeout,
                active_streams_sem: &self.active_streams_sem,
                tail_streams_sem: &self.tail_streams_sem,
                #[cfg(any(test, feature = "test-support"))]
                journalctl_override: self.journalctl_override.as_deref(),
            },
            outbound,
            streams,
        )
    }
}

impl CommandHandler for AgentDispatcher {
    async fn handle_command(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
    ) -> AgentResponse {
        let standalone = StreamRegistry::standalone();
        self.handle_command_with_context(stream_id, cmd, outbound, &standalone)
            .await
    }

    async fn handle_command_with_context(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        if let Err(err) = cmd.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let empty = RpcExecutionContext::default();
        self.dispatch_with_exec_ctx(stream_id, cmd, &empty, outbound, streams)
            .await
    }

    async fn handle_rpc_request(
        &self,
        stream_id: u64,
        req: RpcRequest,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        self.handle_authenticated_rpc(stream_id, req, outbound, streams)
            .await
    }

    fn x25519_pubkey_hex(&self) -> Option<String> {
        Some(self.rpc_auth.x25519_pubkey_hex().to_owned())
    }

    fn live_auth_token(&self) -> Option<Arc<LiveAgentToken>> {
        Some(Arc::clone(&self.live_token))
    }

    fn on_stream_close(&self, stream_id: u64) {
        self.stream_hub.cancel_stream(stream_id);
    }

    fn on_tunnel_handshake(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<(), String> {
        self.set_node_identity(workspace_id, node_id)
    }

    fn on_tunnel_disconnected(&self) {
        self.host_files.abort_all_staged();
        self.script_runner.cancel_all();
        self.db_ops.abort_all_staged_dumps();
    }

    fn on_tunnel_connected(
        &self,
        outbound: mpsc::Sender<TunnelFrame>,
        session_shutdown: CancellationToken,
    ) {
        self.spawn_periodic_log_archiver(outbound, session_shutdown);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn backoff_scales_exponentially_with_30s_cap_and_jitter() {
        assert_eq!(next_backoff_duration(0, 0.0), Duration::from_millis(500));
        assert_eq!(next_backoff_duration(0, 1.0), Duration::from_secs(1));
        assert_eq!(next_backoff_duration(1, 1.0), Duration::from_secs(2));
        assert_eq!(next_backoff_duration(2, 1.0), Duration::from_secs(4));
        assert_eq!(next_backoff_duration(5, 0.0), Duration::from_secs(15));
        assert_eq!(next_backoff_duration(5, 1.0), Duration::from_secs(30));
        assert_eq!(next_backoff_duration(20, 1.0), Duration::from_secs(30));
        assert_eq!(
            next_backoff_duration_with_max(7, 1.0, Duration::from_secs(120)),
            Duration::from_secs(120)
        );
        assert_eq!(
            next_backoff_duration_with_max(6, 1.0, Duration::from_secs(120)),
            Duration::from_secs(64)
        );
        assert_eq!(
            next_backoff_duration_with_max(4, 1.0, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }
}
