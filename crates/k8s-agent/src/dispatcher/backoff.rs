//! Tunnel reconnect backoff and session-end classification for the edge agent.

use std::time::Duration;

const MAX_BACKOFF_SECS: u64 = 30;

/// Reason a single outbound tunnel session ended cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEndReason {
    Shutdown,
    RemoteClosed,
    ServerDraining,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::super::*;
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
