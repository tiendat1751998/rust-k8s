//! Edge agent command dispatch (`InspectHost`, host ops, Docker/Swarm, PTY, logs) and backoff math.

mod stream_registry;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem, LogLevel, TunnelFrame,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use stream_registry::StreamRegistry;

use crate::config::AgentConfig;
use crate::docker_ops::{DockerOps, ExecContainerOpts};
use crate::health::AgentTelemetryState;
use crate::host_ops;
use crate::logs_coalesce::LogStreamHub;
use crate::logs_query::execute_query_logs;
use crate::logs_ring::LogRingSlab;
use crate::logs_watcher::{LogProducer, LogSourceSpec, spawn_log_watcher};
use crate::pty_session::{self, DEFAULT_PTY_MAX_DURATION, PtyCommandSpec, PtyOpenOpts};

pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_SERVER_SILENCE_TIMEOUT: Duration = Duration::from_secs(45);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BACKOFF_SECS: u64 = 30;

/// Timing configuration governing agent keep-alive pings and reconnect checks.
#[derive(Debug, Clone, Copy)]
pub struct TunnelClientConfig {
    pub heartbeat_interval: Duration,
    pub silence_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Default for TunnelClientConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            silence_timeout: DEFAULT_SERVER_SILENCE_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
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
    pub pty_command_override: Option<PtyCommandSpec>,
    pub pty_max_duration: Duration,
    telemetry: Arc<AgentTelemetryState>,
    slab: Option<Arc<Mutex<LogRingSlab>>>,
    log_sources: Vec<LogSourceSpec>,
    stream_hub: LogStreamHub,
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
        Self {
            hostname: config.hostname.clone(),
            host_shell_enabled: config.enable_host_shell,
            docker,
            started_at: Instant::now(),
            pty_command_override: None,
            pty_max_duration: DEFAULT_PTY_MAX_DURATION,
            stream_hub: LogStreamHub::new(telemetry.clone()),
            telemetry,
            slab,
            log_sources: Vec::new(),
        }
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
        Ok(Self {
            hostname: config.hostname.clone(),
            host_shell_enabled: config.enable_host_shell,
            docker,
            started_at: Instant::now(),
            pty_command_override: None,
            pty_max_duration: DEFAULT_PTY_MAX_DURATION,
            stream_hub: LogStreamHub::new(telemetry.clone()),
            telemetry,
            slab: Some(slab),
            log_sources,
        })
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
                    self.started_at,
                    docker_available,
                    swarm_active,
                    self.host_shell_enabled,
                )
                .await
            }
            AgentCommand::ReadJournal { unit, lines } => host_ops::read_journal(&unit, lines).await,
            AgentCommand::SystemdOp { unit, action } => host_ops::systemd_op(&unit, action).await,
            AgentCommand::ListHostDisks {} => host_ops::list_host_disks().await,
            AgentCommand::ListHostProcesses { limit } => host_ops::list_host_processes(limit).await,
            AgentCommand::OpenHostPty { cols, rows } => {
                pty_session::open_host_pty(
                    stream_id,
                    PtyOpenOpts {
                        host_shell_enabled: self.host_shell_enabled,
                        cols,
                        rows,
                        max_duration: self.pty_max_duration,
                        cmd_override: self.pty_command_override.as_ref(),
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
            other => {
                tracing::debug!(?other, "unsupported agent command received");
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "ERR_UNSUPPORTED_COMMAND: command is not enabled on this agent"
                        .to_owned(),
                }
            }
        }
    }

    fn on_stream_close(&self, stream_id: u64) {
        self.stream_hub.cancel_stream(stream_id);
    }
}

/// Reason a single outbound tunnel session ended cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEndReason {
    Shutdown,
    RemoteClosed,
    HeartbeatTimeout,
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
    let base_secs = 1u64.checked_shl(attempt.min(5)).unwrap_or(MAX_BACKOFF_SECS);
    let capped_secs = base_secs.min(MAX_BACKOFF_SECS);
    let base_ms = capped_secs.saturating_mul(1000) as f64;
    let clamped = jitter_unit.clamp(0.0, 1.0);
    let jittered_ms = (base_ms * (0.5 + 0.5 * clamped)).round() as u64;
    Duration::from_millis(jittered_ms.clamp(500, MAX_BACKOFF_SECS * 1000))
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
    }

    #[tokio::test]
    async fn dispatcher_handles_inspect_and_rejects_unsupported_commands() {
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
                },
                tx.clone(),
            )
            .await;
        assert!(matches!(logs, AgentResponse::LogQueryResult { .. }));

        let unsupported = dispatcher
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
                },
                tx,
            )
            .await;
        match unsupported {
            AgentResponse::Error { code, message } => {
                assert_eq!(code, ErrorCode::InvalidInput);
                assert!(message.contains("ERR_UNSUPPORTED_COMMAND"));
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
