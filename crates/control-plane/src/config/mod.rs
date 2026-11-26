//! Fail-fast environment configuration centralizing all `std::env` reads and secret redaction.

pub mod auth_ext;
pub mod aws;
pub mod ha;
pub mod migrator_cli;
pub mod mtls_obs;
mod parsers;
pub mod sections;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_mtls;

use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use axum::http::HeaderValue;
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub use auth_ext::{JwtKeyConfig, OidcProviderConfig};
pub use aws::{AwsEnvConfig, CryptoBackend, CryptoConfig};
pub use ha::{HaConfig, HaMode};
pub use migrator_cli::MigratorCliConfig;
pub use mtls_obs::{
    AgentMtlsProxyHeaderMode, AgentPkiConfig, K8sSecurityConfig, LogFormat, ObservabilityConfig,
    RdsAuthMode, RdsConfig, TerminalConfig,
};
pub use sections::{
    BootstrapConfig, DatabasePoolConfig, IpCidr, JwtAndTotpConfig, MasterEncryptionKey,
    RetentionConfig, SloConfig, TimingsConfig, TransportSecurityConfig,
};

use crate::auth::RateLimitConfig;
use crate::inventory::HeartbeatTiming;

pub const DEFAULT_LOG_FILTER: &str = "info,control_plane=info";
pub const DEFAULT_TELEGRAM_API_BASE_URL: &str = "https://api.telegram.org";
const MIN_JWT_SECRET_BYTES: usize = 32;
const MASTER_KEY_BYTES: usize = 32;

/// Validated runtime configuration for `crates/control-plane`.
#[derive(Clone)]
pub struct AppConfig {
    pub log_filter: String,
    pub database_url: SecretString,
    pub migrator_database_url: Option<SecretString>,
    pub control_plane_addr: SocketAddr,
    pub jwt_secret: Option<SecretString>,
    pub jwt_keys: JwtKeyConfig,
    pub crypto: CryptoConfig,
    pub aws: AwsEnvConfig,
    pub db_pool: DatabasePoolConfig,
    pub security: TransportSecurityConfig,
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    pub oidc_providers: Vec<OidcProviderConfig>,
    pub ha: HaConfig,
    pub public_control_plane_url: Option<String>,
    pub telegram_api_base_url: String,
    pub jwt_and_totp: JwtAndTotpConfig,
    pub auth_rate_limit: RateLimitConfig,
    pub bootstrap: BootstrapConfig,
    pub retention: RetentionConfig,
    pub slo: SloConfig,
    pub timings: TimingsConfig,
    pub allow_private_webhook_cidrs: Vec<IpCidr>,
    pub s3_auditor_access_key_id: Option<SecretString>,
    pub s3_auditor_secret_access_key: Option<SecretString>,
    pub s3_auditor_endpoint_url: Option<String>,
    pub s3_auditor_region: Option<String>,
    pub require_four_eyes_default: bool,
    pub metrics_scrape_token: Option<SecretString>,
    pub metrics_public_allow: bool,
    pub audit_siem_s3_uri: Option<String>,
    pub audit_siem_endpoint_url: Option<String>,
    pub audit_siem_flush_interval: Duration,
    pub audit_chain_hmac_key: Option<MasterEncryptionKey>,
    pub agent_pki: AgentPkiConfig,
    pub terminal: TerminalConfig,
    pub rds: RdsConfig,
    pub k8s: K8sSecurityConfig,
    pub observability: ObservabilityConfig,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_insecure_s3_for_tests: bool,
}

impl AppConfig {
    /// Loads and validates configuration from process env, applying optional AWS Secrets Manager overlay.
    pub async fn load_from_env() -> anyhow::Result<Self> {
        let mut map: HashMap<String, String> = std::env::vars().collect();
        let overlay_res = async {
            let aws_peek = aws::peek_aws_env_config(&map)?;
            if let Some(ref secret_id) = aws_peek.secrets_manager_secret_id {
                crate::aws::secrets_manager::load_boot_secret_overlay(
                    &aws_peek, secret_id, &mut map,
                )
                .await?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(err) = overlay_res {
            for mut leftover in map.into_values() {
                leftover.zeroize();
            }
            return Err(err);
        }
        Self::from_vars(map)
    }

    /// Loads and validates configuration synchronously from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_vars(std::env::vars())
    }

    /// Parses only `CONTROL_PLANE_ADDR` from env for `--healthcheck` without requiring DB/JWT secrets.
    pub fn parse_healthcheck_addr_from_env() -> anyhow::Result<SocketAddr> {
        parse_bind_addr(std::env::var("CONTROL_PLANE_ADDR").ok())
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
        let result = parsers::parse_all(&mut map);
        for mut leftover in map.into_values() {
            leftover.zeroize();
        }
        result
    }

    pub fn database_url(&self) -> &str {
        self.database_url.expose_secret()
    }

    pub fn migrator_database_url(&self) -> Option<&str> {
        self.migrator_database_url
            .as_ref()
            .map(ExposeSecret::expose_secret)
    }

    pub fn jwt_secret(&self) -> Option<&str> {
        self.jwt_secret.as_ref().map(ExposeSecret::expose_secret)
    }

    pub fn master_encryption_key(&self) -> Option<&[u8; MASTER_KEY_BYTES]> {
        self.crypto
            .master_encryption_key
            .as_ref()
            .map(MasterEncryptionKey::as_bytes)
    }

    pub fn cors_origins(&self) -> &[HeaderValue] {
        &self.security.cors_origins
    }

    pub const fn heartbeat_timing(&self) -> HeartbeatTiming {
        HeartbeatTiming {
            ping_interval: self.timings.heartbeat_ping_interval,
            degraded_after: self.timings.heartbeat_degraded_after,
            offline_after: self.timings.heartbeat_offline_after,
        }
    }

    pub fn metrics_scrape_token(&self) -> Option<&str> {
        self.metrics_scrape_token
            .as_ref()
            .map(ExposeSecret::expose_secret)
    }

    /// Derives a 32-byte HMAC-SHA256 audit hash-chain key via HKDF-SHA256 from `AUDIT_CHAIN_HMAC_KEY`,
    /// local master/keyring key, JWT signing material, or KMS key identity fallback.
    pub fn derive_audit_chain_key(&self) -> [u8; 32] {
        if let Some(ref explicit) = self.audit_chain_hmac_key {
            return *explicit.as_bytes();
        }
        let ikm: Zeroizing<Vec<u8>> =
            Zeroizing::new(if let Some(mk) = self.master_encryption_key() {
                mk.to_vec()
            } else if let Some(k) = self
                .crypto
                .local_key_for_version(self.crypto.active_key_version)
            {
                k.as_bytes().to_vec()
            } else if let Some(sec) = self.jwt_secret() {
                sec.as_bytes().to_vec()
            } else if let Some(ref pem) = self.jwt_keys.signing_key_pem {
                pem.expose_secret().as_bytes().to_vec()
            } else {
                self.crypto
                    .kms_key_id
                    .as_deref()
                    .unwrap_or("k8sagents-audit-chain-kms")
                    .as_bytes()
                    .to_vec()
            });
        let hk = Hkdf::<Sha256>::new(Some(b"k8sagents-audit-chain-salt-v1"), &ikm);
        let mut out = [0u8; 32];
        if hk
            .expand(b"k8sagents-audit-chain-hmac-sha256-v1", &mut out)
            .is_err()
        {
            tracing::error!("HKDF expand unexpectedly failed for audit chain key");
        }
        out
    }
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("log_filter", &self.log_filter)
            .field("database_url", &"[REDACTED]")
            .field(
                "migrator_database_url",
                &self.migrator_database_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("control_plane_addr", &self.control_plane_addr)
            .field(
                "jwt_secret",
                &self.jwt_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("jwt_keys", &self.jwt_keys)
            .field("crypto", &self.crypto)
            .field("aws", &self.aws)
            .field("db_pool", &self.db_pool)
            .field("security", &self.security)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field("oidc_providers", &self.oidc_providers)
            .field("ha", &self.ha)
            .field("public_control_plane_url", &self.public_control_plane_url)
            .field("telegram_api_base_url", &self.telegram_api_base_url)
            .field("jwt_and_totp", &self.jwt_and_totp)
            .field("auth_rate_limit", &self.auth_rate_limit)
            .field("bootstrap", &self.bootstrap)
            .field("retention", &self.retention)
            .field("slo", &self.slo)
            .field("timings", &self.timings)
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
            .field("require_four_eyes_default", &self.require_four_eyes_default)
            .field(
                "metrics_scrape_token",
                &self.metrics_scrape_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("metrics_public_allow", &self.metrics_public_allow)
            .field("audit_siem_s3_uri", &self.audit_siem_s3_uri)
            .field("audit_siem_endpoint_url", &self.audit_siem_endpoint_url)
            .field("audit_siem_flush_interval", &self.audit_siem_flush_interval)
            .field(
                "audit_chain_hmac_key",
                &self.audit_chain_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("agent_pki", &self.agent_pki)
            .field("terminal", &self.terminal)
            .field("rds", &self.rds)
            .field("k8s", &self.k8s)
            .field("observability", &self.observability)
            .finish()
    }
}

pub(super) fn parse_pg_url(raw: Option<String>, key: &str) -> anyhow::Result<SecretString> {
    let mut val = raw.with_context(|| format!("{key} is required"))?;
    let trimmed = val.trim();
    if trimmed.is_empty()
        || (!trimmed.starts_with("postgres://") && !trimmed.starts_with("postgresql://"))
    {
        val.zeroize();
        bail!("{key} must be a non-empty postgres:// or postgresql:// URI");
    }
    parsers::trim_to_secret(val).with_context(|| format!("{key} must be non-empty"))
}

pub(super) fn parse_optional_pg_url(raw: Option<String>) -> anyhow::Result<Option<SecretString>> {
    let Some(mut val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        val.zeroize();
        return Ok(None);
    }
    parse_pg_url(Some(val), "MIGRATOR_DATABASE_URL").map(Some)
}

pub(super) fn parse_bind_addr(raw: Option<String>) -> anyhow::Result<SocketAddr> {
    match parsers::parse_optional_trimmed(raw) {
        Some(val) => val
            .parse::<SocketAddr>()
            .context("CONTROL_PLANE_ADDR must be host:port"),
        None => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080)),
    }
}

pub(super) fn parse_optional_jwt_secret(
    raw: Option<String>,
) -> anyhow::Result<Option<SecretString>> {
    let Some(mut val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        val.zeroize();
        return Ok(None);
    }
    if val.trim().len() < MIN_JWT_SECRET_BYTES {
        val.zeroize();
        bail!("JWT_SECRET must be at least {MIN_JWT_SECRET_BYTES} bytes");
    }
    Ok(parsers::trim_to_secret(val))
}

pub(super) fn parse_cors_origins(raw: Option<String>) -> anyhow::Result<Vec<HeaderValue>> {
    let Some(trimmed) = parsers::parse_optional_trimmed(raw) else {
        return Ok(Vec::new());
    };
    trimmed
        .split(',')
        .map(|seg| {
            let o = seg.trim();
            ensure!(
                !o.is_empty(),
                "APP_CORS_ORIGINS must not contain empty origin entries"
            );
            ensure!(o != "*", "APP_CORS_ORIGINS cannot contain wildcard '*'");
            ensure!(
                o.starts_with("http://") || o.starts_with("https://"),
                "APP_CORS_ORIGINS '{o}' invalid scheme"
            );
            HeaderValue::from_str(o)
                .with_context(|| format!("invalid APP_CORS_ORIGINS entry '{o}'"))
        })
        .collect()
}

fn ensure_clean_base_url(parsed: &Url, raw: &str, name: &str) -> anyhow::Result<()> {
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{name} must not contain userinfo credentials"
    );
    ensure!(
        parsed.query().is_none()
            && parsed.fragment().is_none()
            && !raw.contains('?')
            && !raw.contains('#'),
        "{name} must not contain query or fragment"
    );
    Ok(())
}

pub(super) fn parse_public_control_plane_url(
    raw: Option<String>,
) -> anyhow::Result<Option<String>> {
    let Some(trimmed) = parsers::parse_optional_trimmed(raw) else {
        return Ok(None);
    };
    let parsed = Url::parse(&trimmed).context("PUBLIC_CONTROL_PLANE_URL must be a valid URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") && parsed.has_host(),
        "PUBLIC_CONTROL_PLANE_URL must use http(s):// or ws(s):// with a valid host"
    );
    ensure_clean_base_url(&parsed, &trimmed, "PUBLIC_CONTROL_PLANE_URL")?;
    Ok(Some(trimmed.trim_end_matches('/').to_owned()))
}

pub(super) fn parse_telegram_api_base_url(raw: Option<String>) -> anyhow::Result<String> {
    let Some(trimmed) = parsers::parse_optional_trimmed(raw) else {
        return Ok(DEFAULT_TELEGRAM_API_BASE_URL.to_owned());
    };
    let parsed = Url::parse(&trimmed).context("TELEGRAM_API_BASE_URL must be a valid URL")?;
    #[cfg(feature = "test-support")]
    let scheme_ok = matches!(parsed.scheme(), "https" | "http");
    #[cfg(not(feature = "test-support"))]
    let scheme_ok = parsed.scheme() == "https";
    ensure!(
        scheme_ok && parsed.has_host(),
        "TELEGRAM_API_BASE_URL must use https:// with a valid host"
    );
    ensure_clean_base_url(&parsed, &trimmed, "TELEGRAM_API_BASE_URL")?;
    Ok(trimmed.trim_end_matches('/').to_owned())
}

pub(super) fn parse_private_webhook_cidrs(raw: Option<String>) -> anyhow::Result<Vec<IpCidr>> {
    let Some(trimmed) = parsers::parse_optional_trimmed(raw) else {
        return Ok(Vec::new());
    };
    trimmed
        .split(',')
        .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
        .collect()
}

pub(super) type S3AuditorFields = (
    Option<SecretString>,
    Option<SecretString>,
    Option<String>,
    Option<String>,
);

pub(super) fn parse_s3_auditor(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<S3AuditorFields> {
    let id = map
        .remove("S3_AUDITOR_ACCESS_KEY_ID")
        .and_then(parsers::trim_to_secret);
    let secret = map
        .remove("S3_AUDITOR_SECRET_ACCESS_KEY")
        .and_then(parsers::trim_to_secret);
    let endpoint = parsers::parse_optional_trimmed(map.remove("S3_AUDITOR_ENDPOINT_URL"));
    if let Some(ref ep) = endpoint {
        let parsed = Url::parse(ep).context("S3_AUDITOR_ENDPOINT_URL must be a valid URL")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.has_host(),
            "S3_AUDITOR_ENDPOINT_URL must use http(s):// with a valid host"
        );
        ensure_clean_base_url(&parsed, ep, "S3_AUDITOR_ENDPOINT_URL")?;
    }
    let region = parsers::parse_optional_trimmed(map.remove("S3_AUDITOR_REGION"));
    match (id, secret) {
        (None, None) => Ok((None, None, endpoint, region)),
        (Some(k), Some(s)) => {
            let reg = region.context(
                "S3_AUDITOR_REGION is required when S3_AUDITOR_ACCESS_KEY_ID and S3_AUDITOR_SECRET_ACCESS_KEY are set",
            )?;
            Ok((Some(k), Some(s), endpoint, Some(reg)))
        }
        _ => bail!(
            "S3_AUDITOR_ACCESS_KEY_ID and S3_AUDITOR_SECRET_ACCESS_KEY must both be set or both omitted"
        ),
    }
}
