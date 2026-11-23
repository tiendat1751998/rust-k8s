//! Edge agent command dispatch contract, backoff math, and reconnect configuration.

use std::future::Future;
use std::time::{Duration, Instant};

use common::{AgentCommand, AgentResponse, ErrorCode, HostInspectInfo, TunnelFrame};
use tokio::sync::mpsc;

use crate::config::AgentConfig;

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
}

/// Default Phase 1 `AgentCommand` router handling `InspectHost` and rejecting unimplemented variants cleanly.
#[derive(Debug, Clone)]
pub struct AgentDispatcher {
    pub hostname: String,
    pub host_shell_enabled: bool,
    pub docker_available: bool,
    pub swarm_active: bool,
    pub started_at: Instant,
}

impl AgentDispatcher {
    pub fn from_config(config: &AgentConfig) -> Self {
        Self {
            hostname: config.hostname.clone(),
            host_shell_enabled: config.enable_host_shell,
            docker_available: false,
            swarm_active: false,
            started_at: Instant::now(),
        }
    }
}

impl CommandHandler for AgentDispatcher {
    async fn handle_command(
        &self,
        _stream_id: u64,
        cmd: AgentCommand,
        _outbound: mpsc::Sender<TunnelFrame>,
    ) -> AgentResponse {
        match cmd {
            AgentCommand::InspectHost {} => AgentResponse::HostInspect(HostInspectInfo {
                hostname: self.hostname.clone(),
                os_name: std::env::consts::OS.to_owned(),
                os_arch: std::env::consts::ARCH.to_owned(),
                kernel_version: String::new(),
                uptime_secs: self.started_at.elapsed().as_secs(),
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                docker_available: self.docker_available,
                swarm_active: self.swarm_active,
                host_shell_enabled: self.host_shell_enabled,
            }),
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

        let unsupported = dispatcher
            .handle_command(
                0,
                AgentCommand::DrainNode {
                    target_node: "n1".into(),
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
