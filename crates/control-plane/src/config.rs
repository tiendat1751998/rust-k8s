//! Fail-fast environment configuration and secret-redacting wrappers.

use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{Context, bail, ensure};
use axum::http::HeaderValue;
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, ZeroizeOnDrop};

const MIN_JWT_SECRET_BYTES: usize = 32;
const MASTER_KEY_BYTES: usize = 32;
const MASTER_KEY_HEX_LEN: usize = MASTER_KEY_BYTES * 2;
const DEFAULT_CORS_ORIGINS: [&str; 2] = ["http://localhost:3000", "http://127.0.0.1:8080"];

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

/// Validated runtime configuration for `crates/control-plane`.
#[derive(Clone)]
pub struct AppConfig {
    pub database_url: SecretString,
    pub control_plane_addr: SocketAddr,
    pub jwt_secret: SecretString,
    pub master_encryption_key: MasterEncryptionKey,
    pub cors_origins: Vec<HeaderValue>,
    pub allow_private_webhook_cidrs: Vec<IpCidr>,
    pub s3_auditor_access_key_id: Option<SecretString>,
    pub s3_auditor_secret_access_key: Option<SecretString>,
    pub s3_auditor_endpoint_url: Option<String>,
    pub s3_auditor_region: Option<String>,
    /// Integration-test-only toggle (never parsed from environment; always `false` in production).
    #[doc(hidden)]
    pub allow_insecure_s3_for_tests: bool,
}

impl AppConfig {
    /// Loads and validates configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_vars(std::env::vars())
    }

    /// Loads and validates configuration from an arbitrary `(key, value)` iterator.
    pub fn from_vars<I, K, V>(vars: I) -> anyhow::Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut map: HashMap<String, String> = vars
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();

        let database_url = parse_database_url(map.remove("DATABASE_URL"))?;
        let control_plane_addr = parse_bind_addr(map.remove("CONTROL_PLANE_ADDR"))?;
        let jwt_secret = parse_jwt_secret(map.remove("JWT_SECRET"))?;
        let master_encryption_key = parse_master_key(map.remove("MASTER_ENCRYPTION_KEY"))?;
        let cors_origins = parse_cors_origins(map.remove("APP_CORS_ORIGINS"))?;
        let allow_private_webhook_cidrs =
            parse_private_webhook_cidrs(map.remove("ALLOW_PRIVATE_WEBHOOK_CIDRS"))?;
        let s3_auditor_access_key_id =
            parse_optional_secret(map.remove("S3_AUDITOR_ACCESS_KEY_ID"));
        let s3_auditor_secret_access_key =
            parse_optional_secret(map.remove("S3_AUDITOR_SECRET_ACCESS_KEY"));
        let s3_auditor_endpoint_url = parse_optional_trimmed(map.remove("S3_AUDITOR_ENDPOINT_URL"));
        let s3_auditor_region = parse_optional_trimmed(map.remove("S3_AUDITOR_REGION"));

        for mut leftover in map.into_values() {
            leftover.zeroize();
        }

        ensure!(
            s3_auditor_access_key_id.is_some() == s3_auditor_secret_access_key.is_some(),
            "S3_AUDITOR_ACCESS_KEY_ID and S3_AUDITOR_SECRET_ACCESS_KEY must either both be set or both be omitted"
        );

        Ok(Self {
            database_url,
            control_plane_addr,
            jwt_secret,
            master_encryption_key,
            cors_origins,
            allow_private_webhook_cidrs,
            s3_auditor_access_key_id,
            s3_auditor_secret_access_key,
            s3_auditor_endpoint_url,
            s3_auditor_region,
            allow_insecure_s3_for_tests: false,
        })
    }

    pub fn database_url(&self) -> &str {
        self.database_url.expose_secret()
    }

    pub fn jwt_secret(&self) -> &str {
        self.jwt_secret.expose_secret()
    }

    pub const fn master_encryption_key(&self) -> &[u8; MASTER_KEY_BYTES] {
        self.master_encryption_key.as_bytes()
    }

    pub fn cors_origins(&self) -> &[HeaderValue] {
        &self.cors_origins
    }
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("database_url", &"[REDACTED]")
            .field("control_plane_addr", &self.control_plane_addr)
            .field("jwt_secret", &"[REDACTED]")
            .field("master_encryption_key", &self.master_encryption_key)
            .field("cors_origins", &self.cors_origins)
            .field(
                "allow_private_webhook_cidrs",
                &self.allow_private_webhook_cidrs,
            )
            .field(
                "s3_auditor_access_key_id",
                &self.s3_auditor_access_key_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "s3_auditor_secret_access_key",
                &self
                    .s3_auditor_secret_access_key
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("s3_auditor_endpoint_url", &self.s3_auditor_endpoint_url)
            .field("s3_auditor_region", &self.s3_auditor_region)
            .finish()
    }
}

fn parse_database_url(raw: Option<String>) -> anyhow::Result<SecretString> {
    let mut val = raw.context("DATABASE_URL is required")?;
    let trimmed = val.trim();
    if trimmed.is_empty()
        || (!trimmed.starts_with("postgres://") && !trimmed.starts_with("postgresql://"))
    {
        val.zeroize();
        bail!("DATABASE_URL must be a non-empty postgres:// or postgresql:// URI");
    }
    if trimmed.len() == val.len() {
        Ok(SecretString::from(val))
    } else {
        let owned = trimmed.to_owned();
        val.zeroize();
        Ok(SecretString::from(owned))
    }
}

fn parse_bind_addr(raw: Option<String>) -> anyhow::Result<SocketAddr> {
    match raw {
        Some(val) if !val.trim().is_empty() => val
            .trim()
            .parse::<SocketAddr>()
            .context("CONTROL_PLANE_ADDR must be a valid host:port socket address"),
        _ => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080)),
    }
}

fn parse_jwt_secret(raw: Option<String>) -> anyhow::Result<SecretString> {
    let mut val = raw.context("JWT_SECRET is required")?;
    let trimmed = val.trim();
    if trimmed.len() < MIN_JWT_SECRET_BYTES {
        val.zeroize();
        bail!("JWT_SECRET must be at least {MIN_JWT_SECRET_BYTES} bytes");
    }
    if trimmed.len() == val.len() {
        Ok(SecretString::from(val))
    } else {
        let owned = trimmed.to_owned();
        val.zeroize();
        Ok(SecretString::from(owned))
    }
}

fn parse_master_key(raw: Option<String>) -> anyhow::Result<MasterEncryptionKey> {
    let mut val = raw.context("MASTER_ENCRYPTION_KEY is required")?;
    let res = MasterEncryptionKey::parse_hex(&val);
    val.zeroize();
    res
}

fn parse_cors_origins(raw: Option<String>) -> anyhow::Result<Vec<HeaderValue>> {
    let Some(val) = raw else {
        return Ok(DEFAULT_CORS_ORIGINS
            .into_iter()
            .map(HeaderValue::from_static)
            .collect());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut origins = Vec::new();
    for segment in trimmed.split(',') {
        let origin = segment.trim();
        ensure!(
            !origin.is_empty(),
            "APP_CORS_ORIGINS must not contain empty origin entries"
        );
        ensure!(
            origin != "*",
            "APP_CORS_ORIGINS cannot contain wildcard '*' when credentials are allowed"
        );
        ensure!(
            origin.starts_with("http://") || origin.starts_with("https://"),
            "APP_CORS_ORIGINS entry '{origin}' must start with http:// or https://"
        );
        let header_val = HeaderValue::from_str(origin)
            .with_context(|| format!("invalid header value in APP_CORS_ORIGINS: '{origin}'"))?;
        origins.push(header_val);
    }
    Ok(origins)
}

fn parse_private_webhook_cidrs(raw: Option<String>) -> anyhow::Result<Vec<IpCidr>> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    trimmed
        .split(',')
        .map(IpCidr::parse)
        .collect::<anyhow::Result<Vec<_>>>()
}

fn parse_optional_secret(raw: Option<String>) -> Option<SecretString> {
    let mut val = raw?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        val.zeroize();
        return None;
    }
    if trimmed.len() == val.len() {
        Some(SecretString::from(val))
    } else {
        let owned = trimmed.to_owned();
        val.zeroize();
        Some(SecretString::from(owned))
    }
}

fn parse_optional_trimmed(raw: Option<String>) -> Option<String> {
    let val = raw?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn valid_env() -> Vec<(&'static str, &'static str)> {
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
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("S3_AUDITOR_ACCESS_KEY_ID", "AKIATESTAUDITORKEY12"),
            (
                "S3_AUDITOR_SECRET_ACCESS_KEY",
                "top-secret-auditor-key-value",
            ),
        ]
    }

    #[test]
    fn validates_defaults_decodes_master_key_and_redacts_debug() {
        let cfg = AppConfig::from_vars(valid_env()).unwrap();
        assert_eq!(cfg.control_plane_addr.to_string(), "127.0.0.1:8080");
        assert_eq!(cfg.master_encryption_key()[0], 0x00);
        assert_eq!(cfg.master_encryption_key()[31], 0xff);
        assert_eq!(cfg.cors_origins().len(), 1);

        let debug_str = format!("{cfg:?}");
        assert!(debug_str.contains("[REDACTED]"));
        for secret in [
            "super-secret-db-pass",
            "jwt-secret-must-be-at-least-32-bytes-long",
            "00112233445566778899aabbccddeeff",
            "AKIATESTAUDITORKEY12",
            "top-secret-auditor-key-value",
        ] {
            assert!(!debug_str.contains(secret), "leaked {secret} in Debug");
        }

        let minimal = valid_env().into_iter().filter(|(k, _)| {
            !matches!(
                *k,
                "CONTROL_PLANE_ADDR"
                    | "APP_CORS_ORIGINS"
                    | "S3_AUDITOR_ACCESS_KEY_ID"
                    | "S3_AUDITOR_SECRET_ACCESS_KEY"
            )
        });
        let defaults = AppConfig::from_vars(minimal).unwrap();
        assert_eq!(defaults.control_plane_addr.to_string(), "0.0.0.0:8080");
        assert_eq!(defaults.cors_origins().len(), 2);
        assert!(defaults.s3_auditor_access_key_id.is_none());
    }

    #[test]
    fn rejects_missing_or_malformed_inputs_and_wildcard_cors() {
        let without_db = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "DATABASE_URL");
        assert!(AppConfig::from_vars(without_db).is_err());

        let short_jwt = valid_env().into_iter().map(|(k, v)| {
            if k == "JWT_SECRET" {
                (k, "too-short-31-bytes-secret-value")
            } else {
                (k, v)
            }
        });
        assert!(AppConfig::from_vars(short_jwt).is_err());

        for bad_key in [
            "00112233",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            let bad = valid_env().into_iter().map(move |(k, v)| {
                if k == "MASTER_ENCRYPTION_KEY" {
                    (k, bad_key)
                } else {
                    (k, v)
                }
            });
            assert!(AppConfig::from_vars(bad).is_err());
        }

        let wildcard_cors = valid_env().into_iter().map(|(k, v)| {
            if k == "APP_CORS_ORIGINS" {
                (k, "https://console.example.com, *")
            } else {
                (k, v)
            }
        });
        assert!(AppConfig::from_vars(wildcard_cors).is_err());

        let only_s3_id = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "S3_AUDITOR_SECRET_ACCESS_KEY");
        assert!(AppConfig::from_vars(only_s3_id).is_err());

        let only_s3_secret = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "S3_AUDITOR_ACCESS_KEY_ID");
        assert!(AppConfig::from_vars(only_s3_secret).is_err());

        let blank_s3_secret = valid_env().into_iter().map(|(k, v)| {
            if k == "S3_AUDITOR_SECRET_ACCESS_KEY" {
                (k, "   ")
            } else {
                (k, v)
            }
        });
        assert!(AppConfig::from_vars(blank_s3_secret).is_err());

        let cfg = AppConfig::from_vars(valid_env()).unwrap();
        assert!(cfg.s3_auditor_access_key_id.is_some());
        assert!(cfg.s3_auditor_secret_access_key.is_some());
    }
}
