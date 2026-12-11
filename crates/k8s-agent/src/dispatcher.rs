//! Edge agent command dispatch (`InspectHost`, host ops, Docker/Swarm, PTY, logs, backups), stream registry, and backoff math.

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem, LogLevel, NodeId,
    TunnelFrame, WorkspaceId,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::backup::aws_creds::AwsCredentialProvider;
#[cfg(any(test, feature = "test-support"))]
use crate::backup::s3_writer::S3WriterConfig;
use crate::backup::{
    BackupExecOptions, BackupRequest, BackupRuntimeConfig, RestoreExecRequest,
    execute_run_backup_with_options, execute_run_restore_with_options,
};
use crate::baseline;
use crate::config::{AgentConfig, K8sRescueAgentConfig, LogArchiveAgentConfig};
use crate::db_ops::DbOpsService;
use crate::docker_compose_cli::DockerComposeRunner;
use crate::docker_ops::{DockerOps, ExecContainerOpts};
use crate::git_deploy::GitDeployService;
use crate::health::AgentTelemetryState;
use crate::host_files::HostFileService;
use crate::host_ops;
use crate::k8s_relay::{K8sRelayConfig, K8sRelayProxy};
#[cfg(any(test, feature = "test-support"))]
use crate::k8s_rescue::K8sRescueOverrides;
use crate::logs_archive::{ShipLogArchivesContext, ShippedLedger, ship_closed_rotated_archives};
use crate::logs_coalesce::LogStreamHub;
use crate::logs_query::{
    LogHistogramOptions, LogQueryOptions, execute_query_log_histogram,
    execute_query_logs_with_options,
};
use crate::logs_ring::LogRingSlab;
use crate::logs_rotated::collect_log_sources_info;
use crate::logs_watcher::{LogProducer, LogSourceSpec, spawn_log_watcher};
#[cfg(any(test, feature = "test-support"))]
use crate::pty_session::PtyCommandSpec;
use crate::pty_session::{self, PtyOpenOpts};
use crate::script_runner::ScriptRunner;
use crate::stream_dispatcher::{StreamDispatchDeps, dispatch_streaming_command};
use crate::sysops::HostSysOpsService;
#[cfg(any(test, feature = "test-support"))]
use crate::sysops::SysOpsBinOverrides;
use crate::token_rotation::LiveAgentToken;

pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_SERVER_SILENCE_TIMEOUT: Duration = Duration::from_secs(45);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const MAX_BACKOFF_SECS: u64 = 30;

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
    next_backoff_duration_with_max(attempt, jitter_unit, Duration::from_secs(MAX_BACKOFF_SECS))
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

pub use crate::stream_dispatcher::StreamRegistry;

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

    /// Invoked when `control-plane` sends `FrameKind::StreamClose` for an active stream.
    fn on_stream_close(&self, _stream_id: u64) {}

    /// Updates runtime node identity from WebSocket `x-node-id` / `x-workspace-id` upgrade headers.
    fn on_tunnel_handshake(&self, _workspace_id: WorkspaceId, _node_id: NodeId) {}

    /// Invoked once an active WebSocket tunnel session is ready to send background `TunnelFrame`s.
    fn on_tunnel_connected(
        &self,
        _outbound: mpsc::Sender<TunnelFrame>,
        _session_shutdown: CancellationToken,
    ) {
    }

    /// Invoked when an active WebSocket tunnel session disconnects to release per-session resources.
    fn on_tunnel_disconnected(&self) {}

    /// Returns the shared live Bearer token handle when hot token rotation is supported.
    fn live_auth_token(&self) -> Option<Arc<LiveAgentToken>> {
        None
    }
}

const DEFAULT_LOG_ARCHIVE_INTERVAL: Duration = Duration::from_secs(60);

/// Phase 1 `AgentCommand` router handling bare-metal host ops, Docker/Swarm, gated PTY, and logs.
pub struct AgentDispatcher {
    pub hostname: String,
    pub host_shell_enabled: bool,
    pub docker: DockerOps,
    pub started_at: Instant,
    #[cfg(any(test, feature = "test-support"))]
    pub pty_command_override: Option<PtyCommandSpec>,
    pub pty_max_duration: Duration,
    proc_root: PathBuf,
    root_mount: PathBuf,
    os_release_path: PathBuf,
    os_page_size: u64,
    telemetry: Arc<AgentTelemetryState>,
    identity: Arc<std::sync::RwLock<(WorkspaceId, Option<NodeId>)>>,
    slab: Option<Arc<Mutex<LogRingSlab>>>,
    log_sources: Vec<LogSourceSpec>,
    allowed_log_roots: Vec<PathBuf>,
    log_archive_cfg: LogArchiveAgentConfig,
    archive_sem: Arc<Semaphore>,
    shipped_ledger: Arc<Mutex<ShippedLedger>>,
    archive_interval: Duration,
    allowed_systemd_units: Vec<String>,
    stream_hub: LogStreamHub,
    docker_sock_path: PathBuf,
    backup_cfg: BackupRuntimeConfig,
    backup_sem: Arc<Semaphore>,
    k8s_relay: K8sRelayProxy,
    k8s_rescue: K8sRescueAgentConfig,
    live_token: Arc<LiveAgentToken>,
    host_files: HostFileService,
    script_runner: ScriptRunner,
    sysops: HostSysOpsService,
    docker_compose: DockerComposeRunner,
    git_deploy: GitDeployService,
    db_ops: DbOpsService,
    prev_proc_sample: Arc<Mutex<Option<crate::host_telemetry::PrevProcSample>>>,
    net_mount_limiter: crate::host_telemetry::NetMountProbeLimiter,
    stream_stall_timeout: Duration,
    active_streams_sem: Arc<Semaphore>,
    tail_streams_sem: Arc<Semaphore>,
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
        Self::build_from_parts(config, telemetry, slab, Vec::new(), docker)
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
        Ok(Self::build_from_parts(
            config,
            telemetry,
            Some(slab),
            log_sources,
            docker,
        ))
    }

    fn build_from_parts(
        config: &AgentConfig,
        telemetry: Arc<AgentTelemetryState>,
        slab: Option<Arc<Mutex<LogRingSlab>>>,
        log_sources: Vec<LogSourceSpec>,
        mut docker: DockerOps,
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
            backup_sem: Arc::new(Semaphore::new(1)),
            k8s_relay: K8sRelayProxy::new(K8sRelayConfig::from_agent_config(config)),
            k8s_rescue: config.k8s_rescue.clone(),
            live_token: Arc::new(LiveAgentToken::from_config(config)),
            host_files: HostFileService::from_agent_config(config),
            script_runner: ScriptRunner::from_agent_config(
                config,
                crate::host_files::HostFileJail::from_agent_config(config),
            ),
            sysops: HostSysOpsService::from_agent_config(config),
            docker_compose,
            git_deploy,
            db_ops,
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

    /// Updates `(workspace_id, node_id)` in place (used after mTLS enrollment or WS `101` handshake), refusing cross-workspace overwrites.
    pub fn set_node_identity(&self, workspace_id: WorkspaceId, node_id: NodeId) {
        let mut guard = self
            .identity
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.0 != workspace_id {
            tracing::warn!(
                configured_workspace_id = %guard.0,
                incoming_workspace_id = %workspace_id,
                "ignoring node identity update for mismatched workspace_id"
            );
            return;
        }
        guard.1 = Some(node_id);
    }

    /// Returns current `(workspace_id, node_id)` identity known to this dispatcher.
    pub fn node_identity(&self) -> (WorkspaceId, Option<NodeId>) {
        *self
            .identity
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Overrides the periodic cold log archive shipper interval (for isolated integration tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_archive_interval(mut self, interval: Duration) -> Self {
        self.archive_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Overrides the backup runtime configuration (used by isolated integration tests).
    pub fn with_backup_config(mut self, backup_cfg: BackupRuntimeConfig) -> Self {
        self.backup_cfg = backup_cfg;
        self
    }

    /// Overrides the Kubernetes API relay configuration (used by isolated integration tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_k8s_relay_config(mut self, relay_cfg: K8sRelayConfig) -> Self {
        self.k8s_relay = K8sRelayProxy::new(relay_cfg);
        self
    }

    /// Overrides CLI binaries used by [`HostSysOpsService`] in isolated integration tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_sysops_bin_overrides(mut self, overrides: SysOpsBinOverrides) -> Self {
        self.sysops.set_bin_overrides(overrides);
        self
    }

    /// Overrides Certbot binary & live cert dir for isolated TLS issuance tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_certbot_override(mut self, bin: Option<String>, live_dir: Option<PathBuf>) -> Self {
        self.sysops.set_certbot_override(bin, live_dir);
        self
    }

    /// Overrides streaming stall timeout in isolated backpressure tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_stream_stall_timeout(mut self, timeout: Duration) -> Self {
        self.stream_stall_timeout = timeout;
        self
    }

    /// Overrides the `docker` CLI binary used by [`DockerComposeRunner`] in isolated integration tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_docker_compose_bin_override(mut self, docker_bin: String) -> Self {
        self.docker_compose
            .set_docker_bin_override(Some(docker_bin));
        self
    }

    /// Overrides CLI binaries, local repo root, and timeout used by [`GitDeployService`] in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_git_deploy_overrides(
        mut self,
        git_bin: Option<String>,
        docker_bin: Option<String>,
        local_repo_root: Option<PathBuf>,
        timeout: Option<Duration>,
    ) -> Self {
        self.git_deploy.set_git_bin_override(git_bin);
        self.git_deploy.set_docker_bin_override(docker_bin);
        self.git_deploy
            .set_allowed_local_repo_root_for_tests(local_repo_root);
        if let Some(t) = timeout {
            self.git_deploy.set_timeout_for_tests(t);
        }
        self
    }

    /// Overrides CLI binaries, staged dump TTL, and S3 writer used by [`DbOpsService`] in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_db_ops_overrides(
        mut self,
        psql_bin: Option<String>,
        pg_dump_bin: Option<String>,
        redis_bin: Option<String>,
        staged_ttl: Option<Duration>,
        s3_writer: Option<S3WriterConfig>,
    ) -> Self {
        self.db_ops
            .set_bin_overrides(psql_bin, pg_dump_bin, redis_bin);
        if let Some(ttl) = staged_ttl {
            self.db_ops.set_staged_ttl_for_tests(ttl);
        }
        if s3_writer.is_some() {
            self.db_ops.set_s3_writer_for_tests(s3_writer);
        }
        self
    }

    /// Explicitly evicts expired staged DB dump files (for deterministic TTL cleanup tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_expired_db_dumps(&self) {
        self.db_ops.evict_expired_dumps();
    }

    /// Configures `AGENT_ALLOW_DB_MUTATIONS`, restore TTL, and `env:<KEY>` overrides on [`DbOpsService`] in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_db_ops_mutations_for_tests(
        mut self,
        allow_mutations: bool,
        restore_ttl: Option<Duration>,
        secret_overrides: Option<std::collections::HashMap<String, secrecy::SecretString>>,
    ) -> Self {
        self.db_ops.set_allow_mutations_for_tests(allow_mutations);
        if let Some(ttl) = restore_ttl {
            self.db_ops.set_restore_ttl_for_tests(ttl);
        }
        if let Some(map) = secret_overrides {
            self.db_ops.set_secret_overrides_for_tests(map);
        }
        self
    }

    /// Explicitly evicts expired staged DB restore files (for deterministic TTL cleanup tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_expired_db_restores(&self) {
        self.db_ops.evict_expired_restores();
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

    /// Starts background `inotify`/poll watching and bounded `mpsc(512)` fanout until `shutdown`.
    pub fn start_log_pipeline(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Option<JoinHandle<()>>> {
        let Some(ref slab) = self.slab else {
            return Ok(None);
        };
        if self.log_sources.is_empty() {
            return Ok(None);
        }
        let (producer, mut rx) = LogProducer::new(self.telemetry.clone());
        let watcher_handle = spawn_log_watcher(
            self.hostname.clone(),
            self.log_sources.clone(),
            Arc::from(self.allowed_log_roots.as_slice()),
            Arc::clone(slab),
            producer,
            shutdown.child_token(),
        )?;
        let disp = Arc::clone(self);
        Ok(Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    maybe_item = rx.recv() => match maybe_item {
                        Some(item) => disp.stream_hub.fanout_item(&item),
                        None => break,
                    }
                }
            }
            if let Err(err) = watcher_handle.await {
                tracing::debug!(error = %err, "log watcher join error");
            }
        })))
    }

    /// Scrubs a raw log line via `InStreamRedactor`, stores it in the `4 MiB` slab, and fans out via `try_send`.
    pub fn ingest_raw_log(&self, ts: DateTime<Utc>, level: LogLevel, source: &str, raw_line: &str) {
        let scrubbed = InStreamRedactor::redact_str(raw_line);
        if let Some(ref slab) = self.slab {
            let mut guard = slab.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.push_scrubbed(ts, level, source, &scrubbed);
        }
        self.stream_hub.fanout_item(&LogBatchItem {
            ts,
            node: self.hostname.clone(),
            source: source.to_owned(),
            level,
            line: scrubbed,
        });
    }

    fn dispatch_stream(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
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
        let (docker_available, swarm_active) = self.docker.status();
        match cmd {
            AgentCommand::InspectHost {} => {
                host_ops::inspect_host(
                    self.hostname.clone(),
                    self.proc_root.clone(),
                    self.os_release_path.clone(),
                    self.started_at,
                    docker_available,
                    swarm_active,
                    self.host_shell_enabled,
                )
                .await
            }
            AgentCommand::ReadJournal { unit, lines } => {
                host_ops::read_journal_with_allowlist(&unit, lines, &self.allowed_systemd_units)
                    .await
            }
            AgentCommand::SystemdOp { unit, action } => {
                host_ops::systemd_op_with_allowlist(&unit, action, &self.allowed_systemd_units)
                    .await
            }
            AgentCommand::ListHostDisks {} => {
                host_ops::list_host_disks(self.proc_root.clone()).await
            }
            AgentCommand::ListHostProcesses { limit } => {
                host_ops::list_host_processes(self.proc_root.clone(), self.os_page_size, limit)
                    .await
            }
            AgentCommand::OpenHostPty { cols, rows } => {
                #[cfg(any(test, feature = "test-support"))]
                let cmd_override = self.pty_command_override.as_ref();
                #[cfg(not(any(test, feature = "test-support")))]
                let cmd_override = None;
                pty_session::open_host_pty(
                    stream_id,
                    PtyOpenOpts {
                        host_shell_enabled: self.host_shell_enabled,
                        cols,
                        rows,
                        max_duration: self.pty_max_duration,
                        cmd_override,
                    },
                    outbound,
                    streams,
                )
                .await
            }
            AgentCommand::ListContainers { all } => self.docker.list_containers(all).await,
            AgentCommand::InspectContainer { container_id } => {
                self.docker.inspect_container(&container_id).await
            }
            AgentCommand::RestartContainer { container_id } => {
                self.docker.restart_container(&container_id).await
            }
            AgentCommand::ListSwarmServices {} => self.docker.list_swarm_services().await,
            AgentCommand::InspectSwarmService { service_id } => {
                self.docker.inspect_swarm_service(&service_id).await
            }
            AgentCommand::ScaleSwarmService {
                service_id,
                replicas,
            } => self.docker.scale_swarm_service(&service_id, replicas).await,
            AgentCommand::ListSwarmNodes {} => self.docker.list_swarm_nodes().await,
            AgentCommand::DrainNode { target_node } => self.docker.drain_node(&target_node).await,
            AgentCommand::ExecContainer {
                container_id,
                cmd: exec_cmd,
                cols,
                rows,
                fallback_to_sh,
                user,
            } => {
                self.docker
                    .exec_container(
                        stream_id,
                        ExecContainerOpts {
                            container_id: &container_id,
                            cmd: exec_cmd,
                            cols,
                            rows,
                            fallback_to_sh,
                            user: user.as_deref(),
                        },
                        outbound,
                        streams,
                    )
                    .await
            }
            AgentCommand::QueryLogs {
                source,
                query,
                limit,
                since,
                until,
                include_rotated,
            } => {
                execute_query_logs_with_options(LogQueryOptions {
                    slab: self.slab.as_ref(),
                    log_sources: &self.log_sources,
                    allowed_log_roots: &self.allowed_log_roots,
                    node_name: &self.hostname,
                    source,
                    query,
                    limit,
                    since,
                    until,
                    include_rotated,
                })
                .await
            }
            AgentCommand::QueryLogHistogram {
                source,
                query,
                window_secs,
                bucket_secs,
                since,
                until,
                include_rotated,
            } => {
                execute_query_log_histogram(LogHistogramOptions {
                    slab: self.slab.as_ref(),
                    log_sources: &self.log_sources,
                    allowed_log_roots: &self.allowed_log_roots,
                    source,
                    query,
                    window_secs,
                    bucket_secs,
                    since,
                    until,
                    include_rotated,
                    now: Utc::now(),
                })
                .await
            }
            AgentCommand::StreamLogs {
                source,
                filter,
                tail_lines,
            } => {
                self.stream_hub.open_stream(
                    stream_id,
                    self.slab.as_ref(),
                    source,
                    filter,
                    tail_lines,
                    outbound,
                );
                AgentResponse::StreamOpened { stream_id }
            }
            AgentCommand::RunBackup {
                run_id,
                policy_id,
                driver,
                target_path_or_db,
                secret_ref,
                x25519_public_key,
                dest_kind,
                dest_uri,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
            } => {
                execute_backup_cmd(
                    &self.backup_cfg,
                    &self.backup_sem,
                    BackupRequest {
                        run_id,
                        policy_id,
                        driver,
                        target_path_or_db,
                        secret_ref,
                        x25519_public_key,
                        dest_kind,
                        dest_uri,
                    },
                    BackupExecOptions {
                        bwlimit_kbps,
                        timeout_secs,
                        driver_options,
                        progress_tx: Some(outbound),
                        docker: Some(self.docker.clone()),
                        docker_sock_path: Some(self.docker_sock_path.clone()),
                        min_free_bytes: None,
                        allowed_systemd_units: self.allowed_systemd_units.clone(),
                    },
                )
                .await
            }
            AgentCommand::RunRestore {
                run_id,
                source_run_id,
                driver,
                target_path_or_db,
                secret_ref,
                dest_kind,
                artifact_uri,
                dry_run,
                x25519_private_key,
                presigned_get_url,
                expected_sha256_manifest,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
            } => {
                execute_restore_cmd(
                    &self.backup_cfg,
                    &self.backup_sem,
                    RestoreExecRequest {
                        run_id,
                        source_run_id,
                        driver,
                        target_path_or_db,
                        secret_ref,
                        dest_kind,
                        artifact_uri,
                        dry_run,
                        x25519_private_key,
                        presigned_get_url,
                        expected_sha256_manifest,
                    },
                    BackupExecOptions {
                        bwlimit_kbps,
                        timeout_secs,
                        driver_options,
                        progress_tx: Some(outbound),
                        docker: Some(self.docker.clone()),
                        docker_sock_path: Some(self.docker_sock_path.clone()),
                        min_free_bytes: None,
                        allowed_systemd_units: self.allowed_systemd_units.clone(),
                    },
                )
                .await
            }
            AgentCommand::DeployDockerStack {
                stack_name,
                spec_sha256,
                spec,
                registries,
                allow_existing_volumes,
                allow_privileged_ports,
            } => {
                self.docker
                    .deploy_docker_stack(
                        &stack_name,
                        &spec_sha256,
                        spec,
                        registries,
                        &self.backup_cfg.allowed_volume_roots,
                        allow_existing_volumes,
                        allow_privileged_ports,
                    )
                    .await
            }
            AgentCommand::InspectDockerStack { stack_name } => {
                self.docker.inspect_docker_stack(&stack_name).await
            }
            AgentCommand::RemoveDockerStack {
                stack_name,
                remove_volumes,
            } => {
                self.docker
                    .remove_docker_stack(&stack_name, remove_volumes)
                    .await
            }
            AgentCommand::ListDockerVolumes => self.docker.list_docker_volumes().await,
            AgentCommand::CreateDockerVolume {
                name,
                driver,
                labels,
            } => self.docker.create_docker_volume(name, driver, labels).await,
            AgentCommand::RemoveDockerVolume { name, force } => {
                self.docker.remove_docker_volume(&name, force).await
            }
            AgentCommand::PruneDockerVolumes => self.docker.prune_docker_volumes().await,
            AgentCommand::ListDockerNetworks => self.docker.list_docker_networks().await,
            AgentCommand::CreateDockerNetwork {
                name,
                driver,
                internal,
                attachable,
                labels,
            } => {
                self.docker
                    .create_docker_network(name, driver, internal, attachable, labels)
                    .await
            }
            AgentCommand::RemoveDockerNetwork { id_or_name } => {
                self.docker.remove_docker_network(&id_or_name).await
            }
            AgentCommand::PruneDockerNetworks => self.docker.prune_docker_networks().await,
            AgentCommand::ListDockerImages => self.docker.list_docker_images().await,
            AgentCommand::PullDockerImage { image, registry } => {
                self.docker.pull_docker_image(&image, registry).await
            }
            AgentCommand::RemoveDockerImage { image_id, force } => {
                self.docker.remove_docker_image(&image_id, force).await
            }
            AgentCommand::PruneDockerImages { dangling_only } => {
                self.docker.prune_docker_images(dangling_only).await
            }
            AgentCommand::K8sApiProxy(req) => self.k8s_relay.execute(req).await,
            AgentCommand::ListLogSources => AgentResponse::LogSources {
                sources: collect_log_sources_info(&self.log_sources, &self.allowed_log_roots),
            },
            AgentCommand::ShipLogArchives { s3_uri } => {
                let (workspace_id, node_id) = self.node_identity();
                match ship_closed_rotated_archives(ShipLogArchivesContext {
                    workspace_id,
                    node_id,
                    log_sources: &self.log_sources,
                    allowed_log_roots: &self.allowed_log_roots,
                    s3_uri_override: Some(s3_uri.as_str()),
                    archive_cfg: &self.log_archive_cfg,
                    s3_writer: self.backup_cfg.s3_writer.as_ref(),
                    aws_creds: self.backup_cfg.aws_creds.as_ref(),
                    sem: &self.archive_sem,
                    ledger: &self.shipped_ledger,
                })
                .await
                {
                    Ok(manifests) => AgentResponse::LogArchivesShipped { manifests },
                    Err(err) => AgentResponse::Error {
                        code: err.error_code(),
                        message: err.to_string(),
                    },
                }
            }
            AgentCommand::CaptureHostBaseline(req) => {
                #[cfg(any(test, feature = "test-support"))]
                let systemctl_override = self.systemctl_override.as_deref();
                #[cfg(not(any(test, feature = "test-support")))]
                let systemctl_override: Option<&str> = None;
                match systemctl_override {
                    #[cfg(any(test, feature = "test-support"))]
                    Some(bin) => {
                        baseline::capture_host_baseline_with_systemctl_override(
                            req,
                            self.proc_root.clone(),
                            &self.allowed_systemd_units,
                            &self.docker,
                            Some(bin),
                        )
                        .await
                    }
                    _ => {
                        baseline::capture_host_baseline(
                            req,
                            self.proc_root.clone(),
                            &self.allowed_systemd_units,
                            &self.docker,
                        )
                        .await
                    }
                }
            }
            AgentCommand::RotateAgentToken(req) => self.live_token.rotate_command(req).await,
            AgentCommand::InspectPgReplication(req) => {
                #[cfg(any(test, feature = "test-support"))]
                if self.psql_override.is_some()
                    || !self.backup_cfg.secret_overrides.is_empty()
                    || self.backup_cfg.secrets_env_path.is_some()
                {
                    return crate::pg_ha::inspect_pg_replication_with_options(
                        req,
                        self.backup_cfg.secrets_env_path.as_deref(),
                        Some(&self.backup_cfg.secret_overrides),
                        self.psql_override.as_deref(),
                        None,
                    )
                    .await;
                }
                #[cfg(not(any(test, feature = "test-support")))]
                if let Some(secrets_path) = self.backup_cfg.secrets_env_path.as_deref() {
                    return crate::pg_ha::inspect_pg_replication_with_secrets_path(
                        req,
                        Some(secrets_path),
                    )
                    .await;
                }
                crate::pg_ha::inspect_pg_replication(req).await
            }
            AgentCommand::PromotePgStandby(req) => {
                #[cfg(any(test, feature = "test-support"))]
                if self.psql_override.is_some()
                    || !self.backup_cfg.secret_overrides.is_empty()
                    || self.backup_cfg.secrets_env_path.is_some()
                {
                    return crate::pg_ha::promote_pg_standby_with_options(
                        req,
                        self.backup_cfg.secrets_env_path.as_deref(),
                        Some(&self.backup_cfg.secret_overrides),
                        self.psql_override.as_deref(),
                        None,
                    )
                    .await;
                }
                #[cfg(not(any(test, feature = "test-support")))]
                if let Some(secrets_path) = self.backup_cfg.secrets_env_path.as_deref() {
                    return crate::pg_ha::promote_pg_standby_with_secrets_path(
                        req,
                        Some(secrets_path),
                    )
                    .await;
                }
                crate::pg_ha::promote_pg_standby(req).await
            }
            AgentCommand::InspectK8sNodeHealth(req) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    let mut effective = self.k8s_rescue_overrides.clone().unwrap_or_default();
                    if effective.systemctl_bin.is_none() {
                        effective.systemctl_bin = self.systemctl_override.clone();
                    }
                    crate::k8s_rescue::inspect_k8s_node_health_with_overrides(
                        req,
                        &self.proc_root,
                        &self.root_mount,
                        &self.k8s_rescue,
                        Some(&effective),
                    )
                    .await
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    crate::k8s_rescue::inspect_k8s_node_health(
                        req,
                        &self.proc_root,
                        &self.root_mount,
                        &self.k8s_rescue,
                    )
                    .await
                }
            }
            AgentCommand::RemediateK8sNode(req) => {
                #[cfg(any(test, feature = "test-support"))]
                {
                    let mut effective = self.k8s_rescue_overrides.clone().unwrap_or_default();
                    if effective.systemctl_bin.is_none() {
                        effective.systemctl_bin = self.systemctl_override.clone();
                    }
                    crate::k8s_rescue::remediate_k8s_node_with_overrides(
                        req,
                        &self.k8s_rescue,
                        &self.allowed_systemd_units,
                        Some(&effective),
                    )
                    .await
                }
                #[cfg(not(any(test, feature = "test-support")))]
                {
                    crate::k8s_rescue::remediate_k8s_node(
                        req,
                        &self.k8s_rescue,
                        &self.allowed_systemd_units,
                    )
                    .await
                }
            }
            AgentCommand::InspectHostDeepTelemetry(req) => {
                crate::host_telemetry::inspect_host_deep_telemetry(
                    req,
                    self.proc_root.clone(),
                    self.os_release_path.clone(),
                    self.os_page_size,
                    &self.docker,
                    &self.prev_proc_sample,
                    &self.net_mount_limiter,
                )
                .await
            }
            AgentCommand::ListSystemdUnits(req) => {
                crate::systemd_units::list_systemd_units(req, &self.allowed_systemd_units).await
            }
            AgentCommand::InspectK8sClusterDiscovery(req) => {
                crate::k8s_discovery::inspect_k8s_cluster_discovery(req, &self.hostname).await
            }
            AgentCommand::StartContainer { container_id } => {
                self.docker.start_container(&container_id).await
            }
            AgentCommand::StopContainer {
                container_id,
                timeout_secs,
            } => {
                self.docker
                    .stop_container(&container_id, timeout_secs)
                    .await
            }
            AgentCommand::RemoveContainer {
                container_id,
                force,
            } => self.docker.remove_container(&container_id, force).await,
            AgentCommand::ReadContainerLogs {
                container_id,
                tail_lines,
            } => {
                self.docker
                    .read_container_logs(&container_id, tail_lines)
                    .await
            }
            AgentCommand::ListHostDir(req) => self.host_files.list_dir(req).await,
            AgentCommand::ReadHostFileChunk(req) => self.host_files.read_chunk(req).await,
            AgentCommand::WriteHostFile(req) => self.host_files.write_file(req).await,
            AgentCommand::BeginHostFileWrite(req) => self.host_files.begin_write(req).await,
            AgentCommand::AppendHostFileChunk(req) => self.host_files.append_chunk(req).await,
            AgentCommand::CommitHostFileWrite(req) => self.host_files.commit_write(req).await,
            AgentCommand::AbortHostFileWrite(req) => self.host_files.abort_write(req),
            AgentCommand::CreateHostDir(req) => self.host_files.create_dir(req).await,
            AgentCommand::DeleteHostPath(req) => self.host_files.delete_path(req).await,
            AgentCommand::RunHostScript(req) => {
                self.script_runner
                    .run_script(req, streams.session_token())
                    .await
            }
            AgentCommand::CancelScriptRun { run_id } => self.script_runner.cancel_run(run_id),
            AgentCommand::SignalHostProcess(req) => self.sysops.signal_process(req).await,
            AgentCommand::InspectHostFirewall(req) => self.sysops.inspect_firewall(req).await,
            AgentCommand::AddFirewallRule(req) => self.sysops.add_firewall_rule(req).await,
            AgentCommand::DeleteFirewallRule(req) => self.sysops.delete_firewall_rule(req).await,
            AgentCommand::ListHostPackages(req) => self.sysops.list_packages(req).await,
            AgentCommand::RefreshAptIndex(req) => self.sysops.refresh_apt_index(req).await,
            AgentCommand::UpgradeHostPackages(req) => self.sysops.upgrade_packages(req).await,
            AgentCommand::ListHostSchedules(req) => self.sysops.list_schedules(req).await,
            AgentCommand::UpsertManagedCronJob(req) => self.sysops.upsert_managed_cron(req).await,
            AgentCommand::DeleteManagedCronJob(req) => self.sysops.delete_managed_cron(req).await,
            AgentCommand::InspectHostNginx(req) => self.sysops.inspect_nginx(req).await,
            AgentCommand::ReadHostNginxVhost(req) => self.sysops.read_nginx_vhost(req).await,
            AgentCommand::ApplyHostNginxVhost(req) => self.sysops.apply_nginx_vhost(req).await,
            AgentCommand::DeleteHostNginxVhost(req) => self.sysops.delete_nginx_vhost(req).await,
            AgentCommand::IssueNginxTlsCert(req) => self.sysops.issue_nginx_tls_cert(req).await,
            AgentCommand::CreateContainer(req) => {
                self.docker
                    .create_container(*req, &self.backup_cfg.allowed_volume_roots)
                    .await
            }
            AgentCommand::RecreateContainer(req) => {
                self.docker
                    .recreate_container(req, &self.backup_cfg.allowed_volume_roots)
                    .await
            }
            AgentCommand::ComposeStackAction(req) => self.docker_compose.execute(*req).await,
            AgentCommand::GitDeployBuild(req) => {
                self.git_deploy.execute_build(*req, &self.sysops).await
            }
            AgentCommand::GitDeployRollback(req) => {
                self.git_deploy.execute_rollback(*req, &self.sysops).await
            }
            AgentCommand::GitDeployTeardown(req) => {
                self.git_deploy.execute_teardown(req, &self.sysops).await
            }
            AgentCommand::GitFetchManifest(req) => {
                self.git_deploy.execute_fetch_manifest(*req).await
            }
            AgentCommand::DbInspect(req) => self.db_ops.inspect(*req).await,
            AgentCommand::DbQuery(req) => self.db_ops.query(*req).await,
            AgentCommand::DbDumpPrepare(req) => self.db_ops.dump_prepare(*req).await,
            AgentCommand::DbDumpReadChunk(req) => self.db_ops.dump_read_chunk(req).await,
            AgentCommand::DbDumpAbort { dump_id } => self.db_ops.dump_abort(dump_id),
            AgentCommand::MoveHostPath(req) => self.host_files.move_path(req).await,
            AgentCommand::CopyHostPath(req) => self.host_files.copy_path(req).await,
            AgentCommand::ChmodHostPath(req) => self.host_files.chmod_path(req).await,
            AgentCommand::SearchHostFiles(req) => self.host_files.search_files(req).await,
            AgentCommand::CompressHostPaths(req) => self.host_files.compress_paths(req).await,
            AgentCommand::ExtractHostArchive(req) => self.host_files.extract_archive(req).await,
            AgentCommand::PauseContainer { container_id } => {
                self.docker.pause_container(&container_id).await
            }
            AgentCommand::UnpauseContainer { container_id } => {
                self.docker.unpause_container(&container_id).await
            }
            AgentCommand::InspectContainerLiveStats { container_id } => {
                self.docker
                    .inspect_container_live_stats(container_id.as_deref())
                    .await
            }
            AgentCommand::InspectDockerVolumeUsage => {
                self.docker.inspect_docker_volume_usage().await
            }
            AgentCommand::InspectDockerNetworkDetail { id_or_name } => {
                self.docker.inspect_docker_network_detail(&id_or_name).await
            }
            AgentCommand::DbListTables(req) => self.db_ops.list_tables(*req).await,
            AgentCommand::DbInspectTable(req) => self.db_ops.inspect_table(*req).await,
            AgentCommand::DbListActivity(req) => self.db_ops.list_activity(*req).await,
            AgentCommand::DbSignalSession(req) => self.db_ops.signal_session(*req).await,
            AgentCommand::DbRestoreBegin(req) => self.db_ops.restore_begin(*req).await,
            AgentCommand::DbRestoreChunk(req) => self.db_ops.restore_chunk(req).await,
            AgentCommand::DbRestoreCommit(req) => self.db_ops.restore_commit(req).await,
            AgentCommand::DbRestoreAbort(req) => self.db_ops.restore_abort(req),
            AgentCommand::RedisBrowseKeys(req) => self.db_ops.browse_redis_keys(*req).await,
            AgentCommand::RedisGetKey(req) => self.db_ops.get_redis_key(*req).await,
            AgentCommand::RedisMutateKey(req) => self.db_ops.mutate_redis_key(*req).await,
            cmd @ (AgentCommand::StreamGitDeployBuild(_)
            | AgentCommand::StreamScriptExecution(_)
            | AgentCommand::StreamComposeAction(_)
            | AgentCommand::StreamDockerPull(_)
            | AgentCommand::StreamDockerLogs { .. }
            | AgentCommand::StreamHostJournal { .. }
            | AgentCommand::StreamAptUpgrade(_)
            | AgentCommand::StreamDbDump(_)) => {
                self.dispatch_stream(stream_id, cmd, outbound, streams)
            }
        }
    }

    fn live_auth_token(&self) -> Option<Arc<LiveAgentToken>> {
        Some(Arc::clone(&self.live_token))
    }

    fn on_stream_close(&self, stream_id: u64) {
        self.stream_hub.cancel_stream(stream_id);
    }

    fn on_tunnel_handshake(&self, workspace_id: WorkspaceId, node_id: NodeId) {
        self.set_node_identity(workspace_id, node_id);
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
        if self.log_archive_cfg.s3_uri.is_none() || self.log_sources.is_empty() {
            return;
        }
        let identity = Arc::clone(&self.identity);
        let log_sources = self.log_sources.clone();
        let allowed_log_roots = self.allowed_log_roots.clone();
        let archive_cfg = self.log_archive_cfg.clone();
        let s3_writer = self.backup_cfg.s3_writer.clone();
        let aws_creds = self.backup_cfg.aws_creds.clone();
        let archive_sem = Arc::clone(&self.archive_sem);
        let shipped_ledger = Arc::clone(&self.shipped_ledger);
        let interval = self.archive_interval;

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    () = session_shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                let (workspace_id, node_id) = *identity
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if node_id.is_none() {
                    continue;
                }
                match ship_closed_rotated_archives(ShipLogArchivesContext {
                    workspace_id,
                    node_id,
                    log_sources: &log_sources,
                    allowed_log_roots: &allowed_log_roots,
                    s3_uri_override: None,
                    archive_cfg: &archive_cfg,
                    s3_writer: s3_writer.as_ref(),
                    aws_creds: aws_creds.as_ref(),
                    sem: &archive_sem,
                    ledger: &shipped_ledger,
                })
                .await
                {
                    Ok(manifests) => {
                        for manifest in manifests {
                            match TunnelFrame::encode_log_archive_manifest(&manifest) {
                                Ok(frame) => {
                                    if outbound.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed encoding LogArchiveManifest frame");
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic S3 cold log archive ship failed");
                    }
                }
            }
        });
    }
}

async fn execute_backup_cmd(
    cfg: &BackupRuntimeConfig,
    sem: &Arc<Semaphore>,
    req: BackupRequest,
    opts: BackupExecOptions,
) -> AgentResponse {
    let Ok(_permit) = Arc::clone(sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "backup execution semaphore closed".to_owned(),
        };
    };
    match execute_run_backup_with_options(cfg, req, opts).await {
        Ok(manifest) => AgentResponse::BackupManifest(manifest),
        Err(err) => AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        },
    }
}

async fn execute_restore_cmd(
    cfg: &BackupRuntimeConfig,
    sem: &Arc<Semaphore>,
    req: RestoreExecRequest,
    opts: BackupExecOptions,
) -> AgentResponse {
    let Ok(_permit) = Arc::clone(sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "backup execution semaphore closed".to_owned(),
        };
    };
    match execute_run_restore_with_options(cfg, req, opts).await {
        Ok(message) => AgentResponse::CommandOk {
            message: Some(message),
            detail: None,
        },
        Err(err) => AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use common::{BackupDestKind, BackupDriver, BackupRunId, PolicyId, SecretRefName};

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

    #[tokio::test]
    async fn dispatcher_handles_inspect_and_enforces_command_guards() {
        let cfg = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "ws://127.0.0.1:8080/api/v1/agents/tunnel",
            ),
            (
                "AGENT_AUTH_TOKEN",
                "k8sa_00000000-0000-0000-0000-000000000001_00",
            ),
            ("AGENT_HOSTNAME", "edge-test-01"),
        ])
        .unwrap();
        let dispatcher = AgentDispatcher::from_config(&cfg);
        let (tx, _rx) = mpsc::channel(4);

        let ok = dispatcher
            .handle_command(0, AgentCommand::InspectHost {}, tx.clone())
            .await;
        match ok {
            AgentResponse::HostInspect(info) => {
                assert_eq!(info.hostname, "edge-test-01");
                assert!(!info.host_shell_enabled);
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let logs = dispatcher
            .handle_command(
                0,
                AgentCommand::QueryLogs {
                    source: None,
                    query: None,
                    limit: 10,
                    since: None,
                    until: None,
                    include_rotated: false,
                },
                tx.clone(),
            )
            .await;
        assert!(matches!(logs, AgentResponse::LogQueryResult { .. }));

        let bad_backup = dispatcher
            .handle_command(
                0,
                AgentCommand::RunBackup {
                    run_id: BackupRunId::new_v4(),
                    policy_id: PolicyId::new_v4(),
                    driver: BackupDriver::Postgres,
                    target_path_or_db: "db".into(),
                    secret_ref: SecretRefName::parse("env:BK_KEY").unwrap(),
                    x25519_public_key: "pub".into(),
                    dest_kind: BackupDestKind::LocalNfs,
                    dest_uri: "/backups".into(),
                    bwlimit_kbps: None,
                    timeout_secs: None,
                    driver_options: Default::default(),
                },
                tx.clone(),
            )
            .await;
        assert!(matches!(
            bad_backup,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));

        for (driver, target) in [
            (BackupDriver::Mysql, "db"),
            (BackupDriver::Mongodb, "db"),
            (BackupDriver::Valkey, "/var/lib/valkey/dump.rdb"),
        ] {
            let wired_resp = dispatcher
                .handle_command(
                    0,
                    AgentCommand::RunBackup {
                        run_id: BackupRunId::new_v4(),
                        policy_id: PolicyId::new_v4(),
                        driver,
                        target_path_or_db: target.into(),
                        secret_ref: SecretRefName::parse("env:BK_KEY").unwrap(),
                        x25519_public_key: "11".repeat(32),
                        dest_kind: BackupDestKind::LocalNfs,
                        dest_uri: "/backups".into(),
                        bwlimit_kbps: None,
                        timeout_secs: None,
                        driver_options: Default::default(),
                    },
                    tx.clone(),
                )
                .await;
            match wired_resp {
                AgentResponse::Error { code, message } => {
                    assert!(
                        !message.contains("Wave 6B/6C"),
                        "driver {driver:?} must no longer return pending Wave 6B/6C: {message}"
                    );
                    assert!(matches!(
                        code,
                        ErrorCode::InvalidInput | ErrorCode::Forbidden
                    ));
                }
                other => panic!("expected error for missing secret/roots, got {other:?}"),
            }
        }

        let pty_disabled = dispatcher
            .handle_command(0, AgentCommand::OpenHostPty { cols: 80, rows: 24 }, tx)
            .await;
        assert!(matches!(
            pty_disabled,
            AgentResponse::Error {
                code: ErrorCode::HostShellDisabled,
                ..
            }
        ));
    }
}
