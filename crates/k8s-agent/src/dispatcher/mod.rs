//! Edge agent command dispatch (`InspectHost`, host ops, Docker/Swarm, PTY, logs) and backoff math.

mod backoff;
mod backup_exec;
mod stream_registry;

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem, LogLevel, TunnelFrame,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use backoff::{
    SessionEndReason, TunnelConnectError, fast_reconnect_delay, next_backoff_duration,
    next_backoff_duration_with_max,
};
use backup_exec::{RunBackupInput, RunRestoreInput, execute_backup_cmd, execute_restore_cmd};
pub use stream_registry::StreamRegistry;

use crate::backup::BackupRuntimeConfig;
use crate::backup::aws_creds::AwsCredentialProvider;
use crate::config::AgentConfig;
use crate::docker_ops::{DockerOps, ExecContainerOpts};
use crate::health::AgentTelemetryState;
use crate::host_ops;
use crate::logs_coalesce::LogStreamHub;
use crate::logs_query::execute_query_logs;
use crate::logs_ring::LogRingSlab;
use crate::logs_watcher::{LogProducer, LogSourceSpec, spawn_log_watcher};
#[cfg(any(test, feature = "test-support"))]
use crate::pty_session::PtyCommandSpec;
use crate::pty_session::{self, DEFAULT_PTY_MAX_DURATION, PtyOpenOpts};

pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_SERVER_SILENCE_TIMEOUT: Duration = Duration::from_secs(45);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);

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
}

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
    os_release_path: PathBuf,
    os_page_size: u64,
    telemetry: Arc<AgentTelemetryState>,
    slab: Option<Arc<Mutex<LogRingSlab>>>,
    log_sources: Vec<LogSourceSpec>,
    allowed_systemd_units: Vec<String>,
    stream_hub: LogStreamHub,
    backup_cfg: BackupRuntimeConfig,
    backup_sem: Arc<Semaphore>,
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
        docker: DockerOps,
    ) -> Self {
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
        Self {
            hostname: config.hostname.clone(),
            host_shell_enabled: config.enable_host_shell,
            docker,
            started_at: Instant::now(),
            #[cfg(any(test, feature = "test-support"))]
            pty_command_override: None,
            pty_max_duration: DEFAULT_PTY_MAX_DURATION,
            proc_root: config.proc_root.clone(),
            os_release_path: config.os_release_path.clone(),
            os_page_size: config.os_page_size,
            stream_hub: LogStreamHub::new(telemetry.clone()),
            telemetry,
            slab,
            log_sources,
            allowed_systemd_units: config.allowed_systemd_units.clone(),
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
        }
    }

    /// Overrides the backup runtime configuration (used by isolated integration tests).
    pub fn with_backup_config(mut self, backup_cfg: BackupRuntimeConfig) -> Self {
        self.backup_cfg = backup_cfg;
        self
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
                code: ErrorCode::InvalidInput,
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
            } => {
                self.docker
                    .exec_container(
                        stream_id,
                        ExecContainerOpts {
                            container_id: &container_id,
                            cmd: exec_cmd,
                            cols,
                            rows,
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
            } => {
                execute_query_logs(
                    self.slab.as_ref(),
                    &self.log_sources,
                    &self.hostname,
                    source,
                    query,
                    limit,
                )
                .await
            }
            AgentCommand::QueryLogHistogram {
                source,
                query,
                window_secs,
                bucket_secs,
            } => {
                let buckets = match self.slab {
                    Some(ref slab) => {
                        let guard = slab.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.histogram(
                            source.as_deref(),
                            query.as_deref(),
                            window_secs,
                            bucket_secs,
                            Utc::now(),
                        )
                    }
                    None => Vec::new(),
                };
                AgentResponse::LogHistogramResult { buckets }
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
            } => {
                execute_backup_cmd(
                    &self.backup_cfg,
                    &self.backup_sem,
                    RunBackupInput {
                        run_id,
                        policy_id,
                        driver,
                        target_path_or_db,
                        secret_ref,
                        x25519_public_key,
                        dest_kind,
                        dest_uri,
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
            } => {
                execute_restore_cmd(
                    &self.backup_cfg,
                    &self.backup_sem,
                    RunRestoreInput {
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
                )
                .await
            }
        }
    }

    fn on_stream_close(&self, stream_id: u64) {
        self.stream_hub.cancel_stream(stream_id);
    }
}
