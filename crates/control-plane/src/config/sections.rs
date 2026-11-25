//! Strongly-typed `AppConfig` subsections (`db_pool`, `security`, `bootstrap`, `retention`, `slo`, `timings`).

use core::fmt;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use axum::http::HeaderValue;
use secrecy::SecretString;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MASTER_KEY_BYTES: usize = 32;
const MASTER_KEY_HEX_LEN: usize = MASTER_KEY_BYTES * 2;

/// Parsed IPv4/IPv6 CIDR block used for `ALLOW_PRIVATE_WEBHOOK_CIDRS` SSRF exceptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    /// Parses `"10.0.0.0/8"` or bare `"10.1.2.3"` (normalized to `/32` or `/128`).
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        let (addr_part, prefix_part) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let addr: IpAddr = addr_part
            .parse()
            .with_context(|| format!("invalid IP address in CIDR '{trimmed}'"))?;
        let max_prefix: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix_len = match prefix_part {
            Some(p) => p
                .parse::<u8>()
                .with_context(|| format!("invalid prefix length in CIDR '{trimmed}'"))?,
            None => max_prefix,
        };
        ensure!(
            prefix_len <= max_prefix,
            "CIDR prefix length {prefix_len} exceeds max {max_prefix} in '{trimmed}'"
        );
        Ok(Self { addr, prefix_len })
    }

    /// Returns true if `ip` (including IPv4-mapped IPv6 addresses) falls within this CIDR.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, normalized) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                let mask = if self.prefix_len == 0 {
                    0_u32
                } else {
                    !0_u32 << (32 - u32::from(self.prefix_len))
                };
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                let mask = if self.prefix_len == 0 {
                    0_u128
                } else {
                    !0_u128 << (128 - u32::from(self.prefix_len))
                };
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

/// 32-byte AES-256-GCM master key zeroized on drop and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterEncryptionKey([u8; MASTER_KEY_BYTES]);

impl MasterEncryptionKey {
    /// Parses an exact 64-character hexadecimal string into a 32-byte encryption key.
    pub fn parse_hex(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        ensure!(
            trimmed.len() == MASTER_KEY_HEX_LEN,
            "MASTER_ENCRYPTION_KEY must be exactly {MASTER_KEY_HEX_LEN} hex characters"
        );
        let mut bytes = [0u8; MASTER_KEY_BYTES];
        if hex::decode_to_slice(trimmed, &mut bytes).is_err() {
            bytes.zeroize();
            bail!("MASTER_ENCRYPTION_KEY must contain valid hexadecimal characters");
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; MASTER_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for MasterEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// PostgreSQL 16 runtime and migrator connection pool configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabasePoolConfig {
    pub min_connections: u32,
    pub max_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub migrator_max_connections: u32,
}

/// Cookie, HSTS, and CORS origin security settings.
#[derive(Debug, Clone)]
pub struct TransportSecurityConfig {
    pub cookie_secure: bool,
    pub hsts_enabled: bool,
    pub cors_origins: Vec<HeaderValue>,
}

/// JWT signing/verification and TOTP issuer configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtAndTotpConfig {
    pub jwt_issuer: String,
    pub totp_issuer: String,
    pub access_ttl_secs: i64,
    pub refresh_ttl_secs: i64,
    pub refresh_remember_ttl_secs: i64,
}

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
}
