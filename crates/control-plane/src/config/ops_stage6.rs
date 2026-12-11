//! Stage 6 operational settings: bounded streaming RPC bridge, SSE keepalive, and incremental DB flush.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::time::Duration;

use super::parse_range;

pub const DEFAULT_STREAM_SSE_HEARTBEAT_SECS: u64 = 15;
pub const MIN_STREAM_SSE_HEARTBEAT_SECS: u64 = 5;
pub const MAX_STREAM_SSE_HEARTBEAT_SECS: u64 = 60;

pub const DEFAULT_STREAM_DB_FLUSH_INTERVAL_MS: u64 = 1_000;
pub const MIN_STREAM_DB_FLUSH_INTERVAL_MS: u64 = 200;
pub const MAX_STREAM_DB_FLUSH_INTERVAL_MS: u64 = 10_000;

pub const DEFAULT_STREAM_DB_FLUSH_BYTES: usize = 16_384;
pub const MIN_STREAM_DB_FLUSH_BYTES: usize = 1_024;
pub const MAX_STREAM_DB_FLUSH_BYTES: usize = 262_144;

pub const DEFAULT_STREAM_BROADCAST_CAP: usize = 256;
pub const MIN_STREAM_BROADCAST_CAP: usize = 32;
pub const MAX_STREAM_BROADCAST_CAP: usize = 2_048;

pub const DEFAULT_STREAM_MAX_ACTIVE_BRIDGES: usize = 64;
pub const MIN_STREAM_MAX_ACTIVE_BRIDGES: usize = 4;
pub const MAX_STREAM_MAX_ACTIVE_BRIDGES: usize = 512;

pub const DEFAULT_STREAM_MAX_READ_STREAMS: usize = 128;
pub const MIN_STREAM_MAX_READ_STREAMS: usize = 2;
pub const MAX_STREAM_MAX_READ_STREAMS: usize = 1_024;

pub const DEFAULT_STREAM_MAX_PER_USER: usize = 8;
pub const MIN_STREAM_MAX_PER_USER: usize = 1;
pub const MAX_STREAM_MAX_PER_USER: usize = 64;

pub const DEFAULT_STREAM_MAX_PER_WORKSPACE: usize = 16;
pub const MIN_STREAM_MAX_PER_WORKSPACE: usize = 1;
pub const MAX_STREAM_MAX_PER_WORKSPACE: usize = 256;

pub const DEFAULT_STREAM_IDLE_TIMEOUT_SECS: u64 = 600;
pub const MIN_STREAM_IDLE_TIMEOUT_SECS: u64 = 30;
pub const MAX_STREAM_IDLE_TIMEOUT_SECS: u64 = 3_600;

pub const DEFAULT_STREAM_MAX_DURATION_SECS: u64 = 1_800;
pub const MIN_STREAM_MAX_DURATION_SECS: u64 = 5;
pub const MAX_STREAM_MAX_DURATION_SECS: u64 = 14_400;

pub const DEFAULT_STREAM_MAX_MUTATION_DURATION_SECS: u64 = 3_600;
pub const MIN_STREAM_MAX_MUTATION_DURATION_SECS: u64 = 10;
pub const MAX_STREAM_MAX_MUTATION_DURATION_SECS: u64 = 14_400;

/// RFC 5321 per-operation network timeout for pure-Rust STARTTLS/SMTPS alert delivery.
pub const DEFAULT_SMTP_OP_TIMEOUT: Duration = Duration::from_secs(15);
/// Background polling scheduler tick for `http_uptime_probes` (`FOR UPDATE SKIP LOCKED`).
pub const DEFAULT_UPTIME_POLLER_TICK: Duration = Duration::from_secs(10);
/// Default & clamped TTL bounds for PG `ephemeral_tokens` staged DB restore target bindings.
pub const DEFAULT_DB_RESTORE_BINDING_TTL: Duration = Duration::from_secs(900);
pub const MIN_DB_RESTORE_BINDING_TTL: Duration = Duration::from_secs(60);
pub const MAX_DB_RESTORE_BINDING_TTL: Duration = Duration::from_secs(3_600);
/// Official Slack Incoming Webhook URL prefix.
pub const SLACK_WEBHOOK_URL_PREFIX: &str = "https://hooks.slack.com/services/";
/// Official Discord Incoming Webhook URL prefixes.
pub const DISCORD_WEBHOOK_URL_PREFIX: &str = "https://discord.com/api/webhooks/";
pub const DISCORD_LEGACY_WEBHOOK_URL_PREFIX: &str = "https://discordapp.com/api/webhooks/";

/// Validated streaming RPC bridge, isolated read/mutation quota caps, SSE keepalive, and DB persistence cadence settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBridgeConfig {
    pub sse_heartbeat: Duration,
    pub db_flush_interval: Duration,
    pub db_flush_bytes: usize,
    pub broadcast_cap: usize,
    /// Global concurrency cap for the isolated mutation/background stream pool.
    pub max_active_bridges: usize,
    /// Global concurrency cap for the isolated read/replay/tail SSE stream pool.
    pub max_read_streams: usize,
    /// Per-user concurrent stream cap enforced independently per pool.
    pub max_per_user: usize,
    /// Per-workspace concurrent stream cap enforced independently per pool.
    pub max_per_workspace: usize,
    pub idle_timeout: Duration,
    /// Hard non-resetting maximum wall-time ceiling for read/tail SSE streams.
    pub max_read_duration: Duration,
    /// Hard non-resetting maximum wall-time ceiling for mutating SSE streams.
    pub max_mutation_duration: Duration,
}

pub(super) fn parse_stream_bridge_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<StreamBridgeConfig> {
    let sse_heartbeat = Duration::from_secs(parse_range(
        map,
        "STREAM_SSE_HEARTBEAT_SECS",
        DEFAULT_STREAM_SSE_HEARTBEAT_SECS,
        MIN_STREAM_SSE_HEARTBEAT_SECS,
        MAX_STREAM_SSE_HEARTBEAT_SECS,
    )?);
    let db_flush_interval = Duration::from_millis(parse_range(
        map,
        "STREAM_DB_FLUSH_INTERVAL_MS",
        DEFAULT_STREAM_DB_FLUSH_INTERVAL_MS,
        MIN_STREAM_DB_FLUSH_INTERVAL_MS,
        MAX_STREAM_DB_FLUSH_INTERVAL_MS,
    )?);
    let db_flush_bytes = parse_range(
        map,
        "STREAM_DB_FLUSH_BYTES",
        DEFAULT_STREAM_DB_FLUSH_BYTES,
        MIN_STREAM_DB_FLUSH_BYTES,
        MAX_STREAM_DB_FLUSH_BYTES,
    )?;
    let broadcast_cap = parse_range(
        map,
        "STREAM_BROADCAST_CAP",
        DEFAULT_STREAM_BROADCAST_CAP,
        MIN_STREAM_BROADCAST_CAP,
        MAX_STREAM_BROADCAST_CAP,
    )?;
    let max_active_bridges = parse_range(
        map,
        "STREAM_MAX_ACTIVE_BRIDGES",
        DEFAULT_STREAM_MAX_ACTIVE_BRIDGES,
        MIN_STREAM_MAX_ACTIVE_BRIDGES,
        MAX_STREAM_MAX_ACTIVE_BRIDGES,
    )?;
    let max_read_streams = parse_range(
        map,
        "STREAM_MAX_READ_STREAMS",
        DEFAULT_STREAM_MAX_READ_STREAMS,
        MIN_STREAM_MAX_READ_STREAMS,
        MAX_STREAM_MAX_READ_STREAMS,
    )?;
    let max_per_user = parse_range(
        map,
        "STREAM_MAX_PER_USER",
        DEFAULT_STREAM_MAX_PER_USER,
        MIN_STREAM_MAX_PER_USER,
        MAX_STREAM_MAX_PER_USER,
    )?;
    let max_per_workspace = parse_range(
        map,
        "STREAM_MAX_PER_WORKSPACE",
        DEFAULT_STREAM_MAX_PER_WORKSPACE,
        MIN_STREAM_MAX_PER_WORKSPACE,
        MAX_STREAM_MAX_PER_WORKSPACE,
    )?;
    let idle_timeout = Duration::from_secs(parse_range(
        map,
        "STREAM_IDLE_TIMEOUT_SECS",
        DEFAULT_STREAM_IDLE_TIMEOUT_SECS,
        MIN_STREAM_IDLE_TIMEOUT_SECS,
        MAX_STREAM_IDLE_TIMEOUT_SECS,
    )?);
    let max_read_duration = Duration::from_secs(parse_range(
        map,
        "STREAM_MAX_DURATION_SECS",
        DEFAULT_STREAM_MAX_DURATION_SECS,
        MIN_STREAM_MAX_DURATION_SECS,
        MAX_STREAM_MAX_DURATION_SECS,
    )?);
    let max_mutation_duration = Duration::from_secs(parse_range(
        map,
        "STREAM_MAX_MUTATION_DURATION_SECS",
        DEFAULT_STREAM_MAX_MUTATION_DURATION_SECS,
        MIN_STREAM_MAX_MUTATION_DURATION_SECS,
        MAX_STREAM_MAX_MUTATION_DURATION_SECS,
    )?);

    Ok(StreamBridgeConfig {
        sse_heartbeat,
        db_flush_interval,
        db_flush_bytes,
        broadcast_cap,
        max_active_bridges,
        max_read_streams,
        max_per_user,
        max_per_workspace,
        idle_timeout,
        max_read_duration,
        max_mutation_duration,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn stream_bridge_config_enforces_defaults_custom_values_and_bounds() {
        let def = parse_stream_bridge_config(&mut HashMap::new()).unwrap();
        assert_eq!(def.sse_heartbeat, Duration::from_secs(15));
        assert_eq!(def.db_flush_interval, Duration::from_millis(1_000));
        assert_eq!(def.db_flush_bytes, 16_384);
        assert_eq!(def.broadcast_cap, 256);
        assert_eq!(def.max_active_bridges, 64);
        assert_eq!(def.max_read_streams, 128);
        assert_eq!(def.max_per_user, 8);
        assert_eq!(def.max_per_workspace, 16);
        assert_eq!(def.idle_timeout, Duration::from_secs(600));
        assert_eq!(def.max_read_duration, Duration::from_secs(1_800));
        assert_eq!(def.max_mutation_duration, Duration::from_secs(3_600));

        let mut custom = HashMap::from([
            ("STREAM_SSE_HEARTBEAT_SECS".to_owned(), "20".to_owned()),
            ("STREAM_DB_FLUSH_INTERVAL_MS".to_owned(), "500".to_owned()),
            ("STREAM_DB_FLUSH_BYTES".to_owned(), "8192".to_owned()),
            ("STREAM_BROADCAST_CAP".to_owned(), "512".to_owned()),
            ("STREAM_MAX_ACTIVE_BRIDGES".to_owned(), "128".to_owned()),
            ("STREAM_MAX_READ_STREAMS".to_owned(), "256".to_owned()),
            ("STREAM_MAX_PER_USER".to_owned(), "4".to_owned()),
            ("STREAM_MAX_PER_WORKSPACE".to_owned(), "12".to_owned()),
            ("STREAM_IDLE_TIMEOUT_SECS".to_owned(), "900".to_owned()),
            ("STREAM_MAX_DURATION_SECS".to_owned(), "1200".to_owned()),
            (
                "STREAM_MAX_MUTATION_DURATION_SECS".to_owned(),
                "2400".to_owned(),
            ),
        ]);
        let parsed = parse_stream_bridge_config(&mut custom).unwrap();
        assert_eq!(parsed.sse_heartbeat, Duration::from_secs(20));
        assert_eq!(parsed.db_flush_interval, Duration::from_millis(500));
        assert_eq!(parsed.db_flush_bytes, 8_192);
        assert_eq!(parsed.broadcast_cap, 512);
        assert_eq!(parsed.max_active_bridges, 128);
        assert_eq!(parsed.max_read_streams, 256);
        assert_eq!(parsed.max_per_user, 4);
        assert_eq!(parsed.max_per_workspace, 12);
        assert_eq!(parsed.idle_timeout, Duration::from_secs(900));
        assert_eq!(parsed.max_read_duration, Duration::from_secs(1_200));
        assert_eq!(parsed.max_mutation_duration, Duration::from_secs(2_400));

        for (k, v) in [
            ("STREAM_SSE_HEARTBEAT_SECS", "4"),
            ("STREAM_SSE_HEARTBEAT_SECS", "61"),
            ("STREAM_DB_FLUSH_INTERVAL_MS", "199"),
            ("STREAM_DB_FLUSH_INTERVAL_MS", "10001"),
            ("STREAM_DB_FLUSH_BYTES", "1023"),
            ("STREAM_DB_FLUSH_BYTES", "262145"),
            ("STREAM_BROADCAST_CAP", "31"),
            ("STREAM_BROADCAST_CAP", "2049"),
            ("STREAM_MAX_ACTIVE_BRIDGES", "3"),
            ("STREAM_MAX_ACTIVE_BRIDGES", "513"),
            ("STREAM_MAX_READ_STREAMS", "1"),
            ("STREAM_MAX_READ_STREAMS", "1025"),
            ("STREAM_MAX_PER_USER", "0"),
            ("STREAM_MAX_PER_USER", "65"),
            ("STREAM_MAX_PER_WORKSPACE", "0"),
            ("STREAM_MAX_PER_WORKSPACE", "257"),
            ("STREAM_IDLE_TIMEOUT_SECS", "29"),
            ("STREAM_IDLE_TIMEOUT_SECS", "3601"),
            ("STREAM_MAX_DURATION_SECS", "4"),
            ("STREAM_MAX_DURATION_SECS", "14401"),
            ("STREAM_MAX_MUTATION_DURATION_SECS", "9"),
            ("STREAM_MAX_MUTATION_DURATION_SECS", "14401"),
            ("STREAM_SSE_HEARTBEAT_SECS", "not-a-number"),
        ] {
            let mut bad = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(
                parse_stream_bridge_config(&mut bad).is_err(),
                "{k}={v} must fail fast"
            );
        }
    }
}
