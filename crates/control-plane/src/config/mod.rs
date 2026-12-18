//! Fail-fast environment configuration centralizing all `std::env` reads and secret redaction.

pub mod auth;
pub mod aws;
pub mod ha;
pub mod migrator_cli;
pub mod ops;
pub mod ops_stage6;

use core::fmt;
use core::fmt::Display;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use axum::http::HeaderValue;
pub use common::IpCidr;
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use auth::{
    AuthConfig, INGRESS_RATE_LIMIT_WINDOW, JwtAndTotpConfig, JwtKeyConfig, OidcProviderConfig,
    SECURITY_INCIDENT_DISPATCH_TIMEOUT,
};
pub use aws::{AwsEnvConfig, CryptoBackend, CryptoConfig};
pub use ha::{HaConfig, HaMode};
pub use migrator_cli::MigratorCliConfig;
pub use ops::{
    AgentMtlsProxyHeaderMode, AgentPkiConfig, BootstrapConfig, CertRadarConfig, DeployConfig,
    K8sSecurityConfig, LlmRcaConfig, LogFormat, ObservabilityConfig, RdsAuthMode, RdsConfig,
    RetentionConfig, ScriptRunnerConfig, SloConfig, TerminalConfig, TimingsConfig,
    WorkspaceDefaultsConfig,
};
pub use ops_stage6::{
    DEFAULT_DB_RESTORE_BINDING_TTL, DEFAULT_SMTP_OP_TIMEOUT, DEFAULT_UPTIME_POLLER_TICK,
    DISCORD_LEGACY_WEBHOOK_URL_PREFIX, DISCORD_WEBHOOK_URL_PREFIX, MAX_DB_RESTORE_BINDING_TTL,
    MIN_DB_RESTORE_BINDING_TTL, SLACK_WEBHOOK_URL_PREFIX, StreamBridgeConfig,
};

use crate::auth::RateLimitConfig;
use crate::inventory::HeartbeatTiming;

pub const DEFAULT_LOG_FILTER: &str = "info,control_plane=info";
pub const DEFAULT_TELEGRAM_API_BASE_URL: &str = "https://api.telegram.org";
pub const DEFAULT_PAGERDUTY_EVENTS_API_URL: &str = "https://events.pagerduty.com/v2/enqueue";
pub const DEFAULT_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS: u64 = 900;
pub const MIN_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS: u64 = 60;
pub const MAX_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS: u64 = 3_600;
pub const DEFAULT_AUTO_MAINTENANCE_DRAIN_DURATION_SECS: u64 = 3_600;
pub const MIN_AUTO_MAINTENANCE_DRAIN_DURATION_SECS: u64 = 300;
pub const MAX_AUTO_MAINTENANCE_DRAIN_DURATION_SECS: u64 = 14_400;
pub const DEFAULT_SCRIPT_SCHEDULER_TICK_SECS: u64 = 15;
pub const MIN_SCRIPT_SCHEDULER_TICK_SECS: u64 = 5;
pub const MAX_SCRIPT_SCHEDULER_TICK_SECS: u64 = 300;
pub const GITOPS_WEBHOOK_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MASTER_KEY_BYTES: usize = 32;
const MASTER_KEY_HEX_LEN: usize = MASTER_KEY_BYTES * 2;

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

    pub const fn from_bytes(bytes: [u8; MASTER_KEY_BYTES]) -> Self {
        Self(bytes)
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

impl DatabasePoolConfig {
    pub const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 3;
    pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
    pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 1800;
    pub const DEFAULT_MIGRATOR_MAX_CONNECTIONS: u32 = 2;

    /// Constructs a [`DatabasePoolConfig`] reusing canonical default pool timeouts.
    pub const fn with_default_timeouts(min_connections: u32, max_connections: u32) -> Self {
        Self {
            min_connections,
            max_connections,
            acquire_timeout: Duration::from_secs(Self::DEFAULT_ACQUIRE_TIMEOUT_SECS),
            idle_timeout: Duration::from_secs(Self::DEFAULT_IDLE_TIMEOUT_SECS),
            max_lifetime: Duration::from_secs(Self::DEFAULT_MAX_LIFETIME_SECS),
            migrator_max_connections: Self::DEFAULT_MIGRATOR_MAX_CONNECTIONS,
        }
    }
}

/// Cookie, HSTS, and CORS origin security settings.
#[derive(Debug, Clone)]
pub struct TransportSecurityConfig {
    pub cookie_secure: bool,
    pub hsts_enabled: bool,
    pub cors_origins: Vec<HeaderValue>,
}

/// Validated runtime configuration for `crates/control-plane`.
#[derive(Clone)]
pub struct AppConfig {
    pub log_filter: String,
    pub database_url: SecretString,
    pub migrator_database_url: Option<SecretString>,
    pub control_plane_addr: SocketAddr,
    pub jwt_secret: Option<SecretString>,
    pub jwt_keys: JwtKeyConfig,
    pub auth: AuthConfig,
    pub crypto: CryptoConfig,
    pub aws: AwsEnvConfig,
    pub db_pool: DatabasePoolConfig,
    pub security: TransportSecurityConfig,
    pub trusted_proxy_cidrs: Vec<IpCidr>,
    pub oidc_providers: Vec<OidcProviderConfig>,
    pub ha: HaConfig,
    pub public_control_plane_url: Option<String>,
    pub telegram_api_base_url: String,
    pub pagerduty_events_api_url: String,
    pub auto_maintenance_deploy_duration: Duration,
    pub auto_maintenance_drain_duration: Duration,
    pub script_scheduler_tick: Duration,
    pub jwt_and_totp: JwtAndTotpConfig,
    pub auth_rate_limit: RateLimitConfig,
    pub bootstrap: BootstrapConfig,
    pub retention: RetentionConfig,
    pub slo: SloConfig,
    pub timings: TimingsConfig,
    pub workspace_defaults: WorkspaceDefaultsConfig,
    pub cert_radar: CertRadarConfig,
    pub allow_private_webhook_cidrs: Vec<IpCidr>,
    pub allow_private_helm_repo_cidrs: Vec<IpCidr>,
    pub helm_bin_path: Option<PathBuf>,
    pub s3_auditor_access_key_id: Option<SecretString>,
    pub s3_auditor_secret_access_key: Option<SecretString>,
    pub s3_auditor_endpoint_url: Option<String>,
    pub s3_auditor_region: Option<String>,
    pub log_archive_s3_uri: Option<String>,
    pub require_four_eyes_default: bool,
    pub metrics_scrape_token: Option<SecretString>,
    pub metrics_public_allow: bool,
    pub audit_siem_s3_uri: Option<String>,
    pub audit_siem_endpoint_url: Option<String>,
    pub audit_siem_flush_interval: Duration,
    pub audit_chain_hmac_key: Option<MasterEncryptionKey>,
    pub cp_command_signing_key: Option<MasterEncryptionKey>,
    pub agent_pki: AgentPkiConfig,
    pub terminal: TerminalConfig,
    pub rds: RdsConfig,
    pub k8s: K8sSecurityConfig,
    pub observability: ObservabilityConfig,
    pub llm_rca: LlmRcaConfig,
    pub script_runner: ScriptRunnerConfig,
    pub deploy: DeployConfig,
    pub stream_bridge: StreamBridgeConfig,
    pub telegram_webhook_secret_token: Option<SecretString>,
    pub gitops_webhook_rate_limit_per_min: u32,
    pub gitops_webhook_replay_ttl: Duration,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_insecure_s3_for_tests: bool,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback_k8s_http_for_tests: bool,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback_helm_repo_for_tests: bool,
    #[cfg(any(test, feature = "test-support"))]
    pub allow_loopback_git_http_for_tests: bool,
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
        let result = parse_all(&mut map);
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

    /// Derives the deterministic HA Ed25519 command-signing key from explicit `CP_COMMAND_SIGNING_KEY`
    /// or `HKDF-SHA256(MASTER_ENCRYPTION_KEY, info = b"k8sagents.cp-ed25519-cmd-key.v1")` so all
    /// replicas in cluster mode produce identical command & capability-lease signatures.
    /// Fails closed if no cryptographic key material is configured (never derives from public KMS IDs).
    pub fn derive_command_signing_key(&self) -> anyhow::Result<ed25519_dalek::SigningKey> {
        if let Some(ref explicit) = self.cp_command_signing_key {
            return Ok(ed25519_dalek::SigningKey::from_bytes(explicit.as_bytes()));
        }
        let ikm_bytes = if let Some(mk) = self.master_encryption_key() {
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
            return Err(anyhow::anyhow!(
                "CP_COMMAND_SIGNING_KEY or local master/JWT signing key material is required to derive the Ed25519 command signing key"
            ));
        };
        let ikm: Zeroizing<Vec<u8>> = Zeroizing::new(ikm_bytes);
        let hk = Hkdf::<Sha256>::new(None, &ikm);
        let mut seed = Zeroizing::new([0u8; 32]);
        hk.expand(b"k8sagents.cp-ed25519-cmd-key.v1", seed.as_mut())
            .map_err(|_| anyhow::anyhow!("HKDF expand failed for command signing key"))?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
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
            .field("auth", &self.auth)
            .field("crypto", &self.crypto)
            .field("aws", &self.aws)
            .field("db_pool", &self.db_pool)
            .field("security", &self.security)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field("oidc_providers", &self.oidc_providers)
            .field("ha", &self.ha)
            .field("public_control_plane_url", &self.public_control_plane_url)
            .field("telegram_api_base_url", &self.telegram_api_base_url)
            .field("pagerduty_events_api_url", &self.pagerduty_events_api_url)
            .field(
                "auto_maintenance_deploy_duration",
                &self.auto_maintenance_deploy_duration,
            )
            .field(
                "auto_maintenance_drain_duration",
                &self.auto_maintenance_drain_duration,
            )
            .field("script_scheduler_tick", &self.script_scheduler_tick)
            .field("jwt_and_totp", &self.jwt_and_totp)
            .field("auth_rate_limit", &self.auth_rate_limit)
            .field("bootstrap", &self.bootstrap)
            .field("retention", &self.retention)
            .field("slo", &self.slo)
            .field("timings", &self.timings)
            .field("workspace_defaults", &self.workspace_defaults)
            .field("cert_radar", &self.cert_radar)
            .field(
                "allow_private_webhook_cidrs",
                &self.allow_private_webhook_cidrs,
            )
            .field(
                "allow_private_helm_repo_cidrs",
                &self.allow_private_helm_repo_cidrs,
            )
            .field("helm_bin_path", &self.helm_bin_path)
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
            .field("log_archive_s3_uri", &self.log_archive_s3_uri)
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
                "gitops_webhook_rate_limit_per_min",
                &self.gitops_webhook_rate_limit_per_min,
            )
            .field("gitops_webhook_replay_ttl", &self.gitops_webhook_replay_ttl)
            .field(
                "audit_chain_hmac_key",
                &self.audit_chain_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "cp_command_signing_key",
                &self.cp_command_signing_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("agent_pki", &self.agent_pki)
            .field("terminal", &self.terminal)
            .field("rds", &self.rds)
            .field("k8s", &self.k8s)
            .field("observability", &self.observability)
            .field("llm_rca", &self.llm_rca)
            .field("script_runner", &self.script_runner)
            .field("deploy", &self.deploy)
            .field("stream_bridge", &self.stream_bridge)
            .field(
                "telegram_webhook_secret_token",
                &self
                    .telegram_webhook_secret_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn parse_all(map: &mut HashMap<String, String>) -> anyhow::Result<AppConfig> {
    let (id, secret, endpoint, region) = ops::parse_s3_auditor(map)?;
    let jwt_secret = auth::parse_optional_jwt_secret(map.remove("JWT_SECRET"))?;
    let jwt_keys = auth::parse_jwt_key_config(map, jwt_secret.as_ref())?;
    let auth_cfg = auth::parse_auth_config(map)?;
    let crypto = aws::parse_crypto_config(map)?;
    let aws = aws::parse_aws_env_config(map)?;
    if crypto.backend == CryptoBackend::Kms {
        ensure!(
            aws.region.is_some(),
            "AWS_REGION (or AWS_DEFAULT_REGION) is required when CRYPTO_BACKEND=kms"
        );
    }
    let trusted_proxy_cidrs = auth::parse_trusted_proxy_cidrs(map.remove("TRUSTED_PROXY_CIDRS"))?;
    let oidc_providers = auth::parse_oidc_providers(map.remove("OIDC_PROVIDERS_JSON"))?;
    let public_control_plane_url =
        parse_public_control_plane_url(map.remove("PUBLIC_CONTROL_PLANE_URL"))?;
    #[cfg(not(any(test, feature = "test-support")))]
    if !oidc_providers.is_empty() {
        ensure!(
            public_control_plane_url.is_some(),
            "PUBLIC_CONTROL_PLANE_URL is required when OIDC_PROVIDERS_JSON is configured"
        );
    }
    let ha = ha::parse_ha_config(map)?;
    let metrics_scrape_token = map.remove("METRICS_SCRAPE_TOKEN").and_then(trim_to_secret);
    let metrics_public_allow = parse_bool_default(map, "METRICS_PUBLIC_ALLOW", false)?;
    let require_four_eyes_default =
        parse_bool_default(map, "APP_REQUIRE_FOUR_EYES_DEFAULT", false)?;
    let (audit_siem_s3_uri, audit_siem_endpoint_url) =
        ops::parse_audit_siem(map, aws.region.as_deref())?;
    let log_archive_s3_uri = ops::parse_log_archive_s3_uri(map)?;
    let audit_siem_flush_interval = parse_secs(map, "AUDIT_SIEM_FLUSH_INTERVAL_SECS", 10, 3_600)?;
    let audit_chain_hmac_key = parse_optional_hex_key(
        map.remove("AUDIT_CHAIN_HMAC_KEY"),
        "AUDIT_CHAIN_HMAC_KEY",
        false,
    )?;
    let cp_command_signing_key = parse_optional_hex_key(
        map.remove("CP_COMMAND_SIGNING_KEY"),
        "CP_COMMAND_SIGNING_KEY",
        true,
    )?;
    let agent_pki = ops::parse_agent_pki(map)?;
    if agent_pki.proxy_header_mode != AgentMtlsProxyHeaderMode::Off {
        ensure!(
            !trusted_proxy_cidrs.is_empty(),
            "AGENT_MTLS_PROXY_HEADER_MODE requires non-empty TRUSTED_PROXY_CIDRS"
        );
    }
    let terminal = ops::parse_terminal_config(map, aws.region.as_deref())?;
    let rds = ops::parse_rds_config(map, aws.region.as_deref())?;
    let k8s = ops::parse_k8s_security(map)?;
    let observability = ops::parse_observability(map)?;
    let allow_private_webhook_cidrs =
        parse_private_webhook_cidrs(map.remove("ALLOW_PRIVATE_WEBHOOK_CIDRS"))?;
    let allow_private_helm_repo_cidrs = ops::parse_private_helm_repo_cidrs(map)?;
    let helm_bin_path = ops::parse_helm_bin_path(map)?;
    let llm_rca = ops::parse_llm_rca(map, &allow_private_webhook_cidrs)?;
    let script_runner = ops::parse_script_runner(map)?;
    let deploy = ops::parse_deploy_config(map)?;
    let stream_bridge = ops_stage6::parse_stream_bridge_config(map)?;
    let telegram_webhook_secret_token = map
        .remove("TELEGRAM_WEBHOOK_SECRET_TOKEN")
        .and_then(trim_to_secret);
    if let Some(ref secret) = telegram_webhook_secret_token {
        let raw = secret.expose_secret();
        ensure!(
            raw.len() <= 256 && !raw.chars().any(char::is_control),
            "TELEGRAM_WEBHOOK_SECRET_TOKEN must be 1..=256 printable characters"
        );
    }
    let gitops_webhook_rate_limit_per_min =
        parse_range(map, "GITOPS_WEBHOOK_RATE_LIMIT_PER_MIN", 30_u32, 1, 600)?;
    let gitops_webhook_replay_ttl = Duration::from_secs(parse_range(
        map,
        "GITOPS_WEBHOOK_REPLAY_TTL_SECS",
        600_u64,
        60,
        86_400,
    )?);
    let pagerduty_events_api_url = parse_pagerduty_events_api_url(
        map.remove("PAGERDUTY_EVENTS_API_URL"),
        &allow_private_webhook_cidrs,
    )?;
    let auto_maintenance_deploy_duration = Duration::from_secs(parse_range(
        map,
        "AUTO_MAINTENANCE_DEPLOY_DURATION_SECS",
        DEFAULT_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS,
        MIN_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS,
        MAX_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS,
    )?);
    let auto_maintenance_drain_duration = Duration::from_secs(parse_range(
        map,
        "AUTO_MAINTENANCE_DRAIN_DURATION_SECS",
        DEFAULT_AUTO_MAINTENANCE_DRAIN_DURATION_SECS,
        MIN_AUTO_MAINTENANCE_DRAIN_DURATION_SECS,
        MAX_AUTO_MAINTENANCE_DRAIN_DURATION_SECS,
    )?);
    let script_scheduler_tick = Duration::from_secs(parse_range(
        map,
        "SCRIPT_SCHEDULER_TICK_SECS",
        DEFAULT_SCRIPT_SCHEDULER_TICK_SECS,
        MIN_SCRIPT_SCHEDULER_TICK_SECS,
        MAX_SCRIPT_SCHEDULER_TICK_SECS,
    )?);

    Ok(AppConfig {
        log_filter: parse_non_empty_default(map, "RUST_LOG", DEFAULT_LOG_FILTER),
        database_url: parse_pg_url(map.remove("DATABASE_URL"), "DATABASE_URL")?,
        migrator_database_url: parse_optional_pg_url(map.remove("MIGRATOR_DATABASE_URL"))?,
        control_plane_addr: parse_bind_addr(map.remove("CONTROL_PLANE_ADDR"))?,
        jwt_secret,
        jwt_keys,
        auth: auth_cfg,
        crypto,
        aws,
        db_pool: parse_db_pool(map)?,
        security: TransportSecurityConfig {
            cookie_secure: parse_bool_default(map, "APP_COOKIE_SECURE", true)?,
            hsts_enabled: parse_bool_default(map, "APP_HSTS_ENABLED", true)?,
            cors_origins: parse_cors_origins(map.remove("APP_CORS_ORIGINS"))?,
        },
        trusted_proxy_cidrs,
        oidc_providers,
        ha,
        public_control_plane_url,
        telegram_api_base_url: parse_telegram_api_base_url(map.remove("TELEGRAM_API_BASE_URL"))?,
        pagerduty_events_api_url,
        auto_maintenance_deploy_duration,
        auto_maintenance_drain_duration,
        script_scheduler_tick,
        jwt_and_totp: auth::parse_jwt_totp(map)?,
        auth_rate_limit: auth::parse_rate_limit(map)?,
        bootstrap: ops::parse_bootstrap(map)?,
        retention: ops::parse_retention(map)?,
        slo: ops::parse_slo(map)?,
        timings: ops::parse_timings(map)?,
        workspace_defaults: ops::parse_workspace_defaults(map)?,
        cert_radar: ops::parse_cert_radar(map)?,
        allow_private_webhook_cidrs,
        allow_private_helm_repo_cidrs,
        helm_bin_path,
        s3_auditor_access_key_id: id,
        s3_auditor_secret_access_key: secret,
        s3_auditor_endpoint_url: endpoint,
        s3_auditor_region: region,
        log_archive_s3_uri,
        require_four_eyes_default,
        metrics_scrape_token,
        metrics_public_allow,
        audit_siem_s3_uri,
        audit_siem_endpoint_url,
        audit_siem_flush_interval,
        audit_chain_hmac_key,
        cp_command_signing_key,
        agent_pki,
        terminal,
        rds,
        k8s,
        observability,
        llm_rca,
        script_runner,
        deploy,
        stream_bridge,
        telegram_webhook_secret_token,
        gitops_webhook_rate_limit_per_min,
        gitops_webhook_replay_ttl,
        #[cfg(any(test, feature = "test-support"))]
        allow_insecure_s3_for_tests: false,
        #[cfg(any(test, feature = "test-support"))]
        allow_loopback_k8s_http_for_tests: false,
        #[cfg(any(test, feature = "test-support"))]
        allow_loopback_helm_repo_for_tests: false,
        #[cfg(any(test, feature = "test-support"))]
        allow_loopback_git_http_for_tests: false,
    })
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
    trim_to_secret(val).with_context(|| format!("{key} must be non-empty"))
}

fn parse_optional_pg_url(raw: Option<String>) -> anyhow::Result<Option<SecretString>> {
    let Some(mut val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        val.zeroize();
        return Ok(None);
    }
    parse_pg_url(Some(val), "MIGRATOR_DATABASE_URL").map(Some)
}

fn parse_bind_addr(raw: Option<String>) -> anyhow::Result<SocketAddr> {
    match parse_optional_trimmed(raw) {
        Some(val) => val
            .parse::<SocketAddr>()
            .context("CONTROL_PLANE_ADDR must be host:port"),
        None => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080)),
    }
}

fn parse_cors_origins(raw: Option<String>) -> anyhow::Result<Vec<HeaderValue>> {
    let Some(trimmed) = parse_optional_trimmed(raw) else {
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

pub(super) fn ensure_clean_base_url(parsed: &Url, raw: &str, name: &str) -> anyhow::Result<()> {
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

fn parse_public_control_plane_url(raw: Option<String>) -> anyhow::Result<Option<String>> {
    let Some(trimmed) = parse_optional_trimmed(raw) else {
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

fn parse_telegram_api_base_url(raw: Option<String>) -> anyhow::Result<String> {
    let Some(trimmed) = parse_optional_trimmed(raw) else {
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

#[cfg(any(test, not(feature = "test-support")))]
fn parse_pagerduty_events_api_url_strict(
    trimmed: &str,
    allow_private_webhook_cidrs: &[IpCidr],
) -> anyhow::Result<Url> {
    let validated = common::ssrf::validate_https_url_with_allowed_private(
        trimmed,
        None,
        allow_private_webhook_cidrs,
    )
    .map_err(|err| anyhow::anyhow!("PAGERDUTY_EVENTS_API_URL rejected: {err}"))?;
    ensure_clean_base_url(&validated.url, trimmed, "PAGERDUTY_EVENTS_API_URL")?;
    Ok(validated.url)
}

fn parse_pagerduty_events_api_url(
    raw: Option<String>,
    allow_private_webhook_cidrs: &[IpCidr],
) -> anyhow::Result<String> {
    let Some(trimmed) = parse_optional_trimmed(raw) else {
        return Ok(DEFAULT_PAGERDUTY_EVENTS_API_URL.to_owned());
    };
    #[cfg(not(feature = "test-support"))]
    let _validated = parse_pagerduty_events_api_url_strict(&trimmed, allow_private_webhook_cidrs)?;
    #[cfg(feature = "test-support")]
    {
        let validated = common::ssrf::validate_url_allowing_http_loopback_for_test(
            &trimmed,
            None,
            allow_private_webhook_cidrs,
        )
        .map_err(|err| anyhow::anyhow!("PAGERDUTY_EVENTS_API_URL rejected: {err}"))?;
        ensure_clean_base_url(&validated.url, &trimmed, "PAGERDUTY_EVENTS_API_URL")?;
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn parse_private_webhook_cidrs(raw: Option<String>) -> anyhow::Result<Vec<IpCidr>> {
    let Some(trimmed) = parse_optional_trimmed(raw) else {
        return Ok(Vec::new());
    };
    trimmed
        .split(',')
        .map(|part| IpCidr::parse(part).map_err(anyhow::Error::msg))
        .collect()
}

fn parse_optional_hex_key(
    raw: Option<String>,
    env_name: &str,
    require_lowercase: bool,
) -> anyhow::Result<Option<MasterEncryptionKey>> {
    let Some(mut val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        val.zeroize();
        return Ok(None);
    }
    if require_lowercase && trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        val.zeroize();
        bail!("{env_name} must be 64 lowercase hex characters (32 bytes)");
    }
    let parsed = MasterEncryptionKey::parse_hex(trimmed)
        .map_err(|_| anyhow::anyhow!("{env_name} must be 64 hex characters (32 bytes)"));
    val.zeroize();
    parsed.map(Some)
}

pub(super) fn parse_db_pool(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<DatabasePoolConfig> {
    let min_connections = parse_range(map, "DB_POOL_MIN_CONNECTIONS", 5_u32, 1, 500)?;
    let max_connections = parse_range(map, "DB_POOL_MAX_CONNECTIONS", 25_u32, 1, 1000)?;
    ensure!(
        max_connections >= min_connections,
        "DB_POOL_MAX_CONNECTIONS must be >= MIN"
    );
    Ok(DatabasePoolConfig {
        min_connections,
        max_connections,
        acquire_timeout: parse_secs(
            map,
            "DB_POOL_ACQUIRE_TIMEOUT_SECS",
            DatabasePoolConfig::DEFAULT_ACQUIRE_TIMEOUT_SECS,
            300,
        )?,
        idle_timeout: parse_secs(
            map,
            "DB_POOL_IDLE_TIMEOUT_SECS",
            DatabasePoolConfig::DEFAULT_IDLE_TIMEOUT_SECS,
            86_400,
        )?,
        max_lifetime: parse_secs(
            map,
            "DB_POOL_MAX_LIFETIME_SECS",
            DatabasePoolConfig::DEFAULT_MAX_LIFETIME_SECS,
            86_400,
        )?,
        migrator_max_connections: parse_range(
            map,
            "DB_MIGRATOR_MAX_CONNECTIONS",
            DatabasePoolConfig::DEFAULT_MIGRATOR_MAX_CONNECTIONS,
            1,
            32,
        )?,
    })
}

pub(super) fn parse_range<T: FromStr + PartialOrd + Display + Copy>(
    map: &mut HashMap<String, String>,
    key: &str,
    default: T,
    min: T,
    max: T,
) -> anyhow::Result<T> {
    let Some(raw) = parse_optional_trimmed(map.remove(key)) else {
        return Ok(default);
    };
    let val: T = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("{key} must be a valid integer"))?;
    ensure!(
        val >= min && val <= max,
        "{key} must be between {min} and {max} (got {val})"
    );
    Ok(val)
}

pub(super) fn parse_secs(
    map: &mut HashMap<String, String>,
    key: &str,
    default_secs: u64,
    max_secs: u64,
) -> anyhow::Result<Duration> {
    Ok(Duration::from_secs(parse_range(
        map,
        key,
        default_secs,
        1,
        max_secs,
    )?))
}

pub(super) fn parse_bool_default(
    map: &mut HashMap<String, String>,
    key: &str,
    default: bool,
) -> anyhow::Result<bool> {
    let Some(raw) = parse_optional_trimmed(map.remove(key)) else {
        return Ok(default);
    };
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => bail!("{key} must be a boolean ('true' or 'false')"),
    }
}

pub(super) fn parse_non_empty_default(
    map: &mut HashMap<String, String>,
    key: &str,
    default: &str,
) -> String {
    parse_optional_trimmed(map.remove(key)).unwrap_or_else(|| default.to_owned())
}

pub(super) fn trim_to_secret(mut val: String) -> Option<SecretString> {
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

pub(super) fn parse_optional_trimmed(raw: Option<String>) -> Option<String> {
    let val = raw?;
    let trimmed = val.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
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
            ("S3_AUDITOR_REGION", "us-east-1"),
        ]
    }

    fn with_override(key: &'static str, val: &'static str) -> Vec<(&'static str, &'static str)> {
        let mut vars: Vec<(&'static str, &'static str)> =
            valid_env().into_iter().filter(|(k, _)| *k != key).collect();
        vars.push((key, val));
        vars
    }

    #[test]
    fn validates_secure_defaults_empty_cors_and_redacts_secrets() {
        let minimal = valid_env().into_iter().filter(|(k, _)| {
            !matches!(
                *k,
                "CONTROL_PLANE_ADDR"
                    | "APP_CORS_ORIGINS"
                    | "S3_AUDITOR_ACCESS_KEY_ID"
                    | "S3_AUDITOR_SECRET_ACCESS_KEY"
                    | "S3_AUDITOR_REGION"
            )
        });
        let defaults = AppConfig::from_vars(minimal).unwrap();
        assert_eq!(defaults.control_plane_addr.to_string(), "0.0.0.0:8080");
        assert_eq!(defaults.log_filter, "info,control_plane=info");
        assert!(defaults.cors_origins().is_empty());
        assert!(defaults.security.cookie_secure);
        assert!(defaults.security.hsts_enabled);
        assert_eq!(defaults.telegram_api_base_url, "https://api.telegram.org");
        assert!(defaults.public_control_plane_url.is_none());
        assert_eq!(defaults.jwt_and_totp.jwt_issuer, "k8sagents-control-plane");
        assert_eq!(defaults.jwt_and_totp.totp_issuer, "k8sagents-rust");
        assert_eq!(defaults.jwt_and_totp.access_ttl_secs, 900);
        assert_eq!(defaults.jwt_and_totp.refresh_ttl_secs, 86_400);
        assert_eq!(defaults.jwt_and_totp.refresh_remember_ttl_secs, 2_592_000);
        assert_eq!(defaults.auth.lockout_threshold, 5);
        assert_eq!(defaults.auth.lockout_duration_secs, 900);
        assert_eq!(defaults.auth.oidc_state_ttl_secs, 600);
        assert_eq!(defaults.auth.oidc_http_timeout, Duration::from_secs(8));
        assert_eq!(defaults.auth.api_key_max_ttl_days, 365);
        assert_eq!(defaults.auth.step_up_ttl_secs, 30);
        assert_eq!(defaults.gitops_webhook_rate_limit_per_min, 30);
        assert_eq!(defaults.gitops_webhook_replay_ttl, Duration::from_secs(600));
        assert!(
            AppConfig::from_vars(with_override("GITOPS_WEBHOOK_RATE_LIMIT_PER_MIN", "0")).is_err()
        );
        assert!(
            AppConfig::from_vars(with_override("GITOPS_WEBHOOK_RATE_LIMIT_PER_MIN", "601"))
                .is_err()
        );
        assert!(
            AppConfig::from_vars(with_override("GITOPS_WEBHOOK_REPLAY_TTL_SECS", "59")).is_err()
        );
        assert!(
            AppConfig::from_vars(with_override("GITOPS_WEBHOOK_REPLAY_TTL_SECS", "86401")).is_err()
        );
        let custom_rl =
            AppConfig::from_vars(with_override("GITOPS_WEBHOOK_RATE_LIMIT_PER_MIN", "12")).unwrap();
        assert_eq!(custom_rl.gitops_webhook_rate_limit_per_min, 12);
        let custom_ttl =
            AppConfig::from_vars(with_override("GITOPS_WEBHOOK_REPLAY_TTL_SECS", "900")).unwrap();
        assert_eq!(
            custom_ttl.gitops_webhook_replay_ttl,
            Duration::from_secs(900)
        );
        assert_eq!(defaults.auth.ws_ticket_ttl_secs, 30);
        assert_eq!(defaults.auth.mfa_challenge_ttl_secs, 300);
        assert_eq!(defaults.auth.mfa_enroll_ttl_secs, 600);
        assert_eq!(defaults.auth.api_key_default_ttl_days, 90);
        assert_eq!(defaults.workspace_defaults.enroll_token_ttl_secs, 900);
        assert_eq!(defaults.workspace_defaults.approval_default_ttl_secs, 900);
        assert_eq!(defaults.workspace_defaults.invite_default_ttl_secs, 604_800);
        assert_eq!(
            defaults.workspace_defaults.playbook_default_cooldown_secs,
            300
        );
        assert_eq!(defaults.db_pool.min_connections, 5);
        assert_eq!(defaults.db_pool.max_connections, 25);
        assert_eq!(defaults.retention.raw_metrics_days, 7);
        assert_eq!(defaults.retention.metrics_1m_days, 90);
        assert_eq!(defaults.retention.audit_events_days, 365);
        assert!((defaults.slo.default_target_pct - 99.9).abs() < f64::EPSILON);
        assert_eq!(defaults.slo.window_days, 30);
        assert_eq!(defaults.timings.rca_sweep_interval, Duration::from_secs(10));
        assert_eq!(defaults.timings.rca_llm_timeout, Duration::from_secs(15));
        assert_eq!(
            defaults.timings.pg_ha_inspect_timeout,
            Duration::from_secs(15)
        );
        assert_eq!(defaults.bootstrap.workspace_slug, "default");
        assert!(defaults.s3_auditor_access_key_id.is_none());

        let mut full = valid_env();
        full.push((
            "MIGRATOR_DATABASE_URL",
            "postgres://k8sagents_migrator:mig-secret-999@127.0.0.1:5432/k8sagents",
        ));
        full.push(("BOOTSTRAP_ADMIN_EMAIL", "Admin@Example.COM"));
        full.push(("BOOTSTRAP_ADMIN_PASSWORD", "BootstrapPass123!"));
        full.push(("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com:8443/"));
        full.push(("APP_COOKIE_SECURE", "false"));
        full.push(("APP_HSTS_ENABLED", "false"));

        let cfg = AppConfig::from_vars(full).unwrap();
        assert_eq!(cfg.cors_origins().len(), 1);
        assert!(!cfg.security.cookie_secure);
        assert!(!cfg.security.hsts_enabled);
        assert_eq!(
            cfg.public_control_plane_url.as_deref(),
            Some("https://cp.example.com:8443")
        );
        assert_eq!(
            cfg.bootstrap.admin_email.as_deref(),
            Some("admin@example.com")
        );

        let debug_str = format!("{cfg:?}");
        for secret in [
            "super-secret-db-pass",
            "mig-secret-999",
            "jwt-secret-must-be-at-least-32-bytes-long",
            "00112233445566778899aabbccddeeff",
            "AKIATESTAUDITORKEY12",
            "top-secret-auditor-key-value",
            "BootstrapPass123!",
        ] {
            assert!(!debug_str.contains(secret), "leaked {secret} in Debug");
        }
    }

    #[test]
    fn s3_auditor_requires_region_and_matching_keys() {
        let missing_region = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "S3_AUDITOR_REGION");
        assert!(AppConfig::from_vars(missing_region).is_err());

        let blank_region = with_override("S3_AUDITOR_REGION", "   ");
        assert!(AppConfig::from_vars(blank_region).is_err());

        let only_id = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "S3_AUDITOR_SECRET_ACCESS_KEY");
        assert!(AppConfig::from_vars(only_id).is_err());

        let only_secret = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "S3_AUDITOR_ACCESS_KEY_ID");
        assert!(AppConfig::from_vars(only_secret).is_err());
    }

    #[test]
    fn rejects_invalid_security_bounds_and_redacts_bad_migrator_url() {
        for missing in ["DATABASE_URL", "JWT_SECRET", "MASTER_ENCRYPTION_KEY"] {
            let vars = valid_env().into_iter().filter(|(k, _)| *k != missing);
            assert!(AppConfig::from_vars(vars).is_err());
        }

        assert!(AppConfig::from_vars(with_override("JWT_SECRET", "too-short")).is_err());
        assert!(AppConfig::from_vars(with_override("MASTER_ENCRYPTION_KEY", "abcd")).is_err());
        assert!(AppConfig::from_vars(with_override("APP_CORS_ORIGINS", "*")).is_err());
        assert!(AppConfig::from_vars(with_override("JWT_ACCESS_TTL_SECS", "59")).is_err());
        assert!(AppConfig::from_vars(with_override("SLO_DEFAULT_TARGET_PCT", "0")).is_err());
        assert!(AppConfig::from_vars(with_override("SLO_DEFAULT_TARGET_PCT", "100.1")).is_err());
        assert!(AppConfig::from_vars(with_override("SLO_WINDOW_DAYS", "366")).is_err());
        assert!(
            AppConfig::from_vars(with_override(
                "PUBLIC_CONTROL_PLANE_URL",
                "ftp://cp.internal"
            ))
            .is_err()
        );
        assert!(
            AppConfig::from_vars(with_override("HEARTBEAT_DEGRADED_AFTER_SECS", "15")).is_err()
        );

        let mut min_gt_max = valid_env();
        min_gt_max.push(("DB_POOL_MIN_CONNECTIONS", "30"));
        min_gt_max.push(("DB_POOL_MAX_CONNECTIONS", "10"));
        assert!(AppConfig::from_vars(min_gt_max).is_err());

        let mut partial_boot = valid_env();
        partial_boot.push(("BOOTSTRAP_ADMIN_EMAIL", "admin@example.com"));
        assert!(AppConfig::from_vars(partial_boot).is_err());

        let bad_mig = with_override(
            "MIGRATOR_DATABASE_URL",
            "://k8sagents_migrator:MigSecretValue_99@127.0.0.1/k8sagents",
        );
        let err = AppConfig::from_vars(bad_mig).unwrap_err();
        assert!(!err.to_string().contains("MigSecretValue_99"));
    }

    #[test]
    fn telegram_api_base_url_enforces_https_unless_test_support() {
        let http_res = AppConfig::from_vars(with_override(
            "TELEGRAM_API_BASE_URL",
            "http://127.0.0.1:9999/",
        ));
        #[cfg(feature = "test-support")]
        assert_eq!(
            http_res.unwrap().telegram_api_base_url,
            "http://127.0.0.1:9999"
        );
        #[cfg(not(feature = "test-support"))]
        assert!(http_res.is_err());

        let https_res = AppConfig::from_vars(with_override(
            "TELEGRAM_API_BASE_URL",
            "https://tg-proxy.example.com/",
        ))
        .unwrap();
        assert_eq!(
            https_res.telegram_api_base_url,
            "https://tg-proxy.example.com"
        );
    }

    #[test]
    fn rejects_query_fragment_and_userinfo_in_base_urls() {
        let base = [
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
        ];
        for (key, bad_urls) in [
            (
                "TELEGRAM_API_BASE_URL",
                [
                    "https://api.telegram.org?token=abc",
                    "https://api.telegram.org#frag",
                    "https://user:pass@api.telegram.org",
                ],
            ),
            (
                "PUBLIC_CONTROL_PLANE_URL",
                [
                    "https://cp.example.com?x=1",
                    "https://cp.example.com#section",
                    "https://user@cp.example.com",
                ],
            ),
            (
                "S3_AUDITOR_ENDPOINT_URL",
                [
                    "https://s3.example.com?x=1",
                    "https://s3.example.com#frag",
                    "https://user:pass@s3.example.com",
                ],
            ),
        ] {
            for bad in bad_urls {
                let mut vars: Vec<(&str, &str)> = base.to_vec();
                vars.push((key, bad));
                assert!(
                    AppConfig::from_vars(vars).is_err(),
                    "{key}={bad} should fail validation"
                );
            }
        }
    }

    #[test]
    fn parses_kms_keyring_trusted_proxies_eddsa_pem_and_oidc_configs() {
        use ed25519_dalek::SigningKey;
        use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};

        let kms_missing = with_override("CRYPTO_BACKEND", "kms");
        assert!(AppConfig::from_vars(kms_missing).is_err());

        let mut kms_ok = with_override("CRYPTO_BACKEND", "kms");
        kms_ok.push(("KMS_KEY_ID", "alias/k8sagents-prod"));
        kms_ok.push(("AWS_REGION", "ap-southeast-1"));
        let kms_cfg = AppConfig::from_vars(kms_ok).unwrap();
        assert_eq!(kms_cfg.crypto.backend, CryptoBackend::Kms);
        assert_eq!(
            kms_cfg.crypto.kms_key_id.as_deref(),
            Some("alias/k8sagents-prod")
        );

        let mut ring_vars = valid_env();
        let k2 = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let ring_json = format!(r#"{{"2": "{k2}"}}"#);
        ring_vars.push(("ENCRYPTION_KEYRING_JSON", &ring_json));
        ring_vars.push(("ENCRYPTION_ACTIVE_KEY_VERSION", "2"));
        let ring_cfg = AppConfig::from_vars(ring_vars).unwrap();
        assert_eq!(ring_cfg.crypto.active_key_version, 2);
        assert!(ring_cfg.crypto.local_key_for_version(1).is_some());
        assert!(ring_cfg.crypto.local_key_for_version(2).is_some());

        let mut bad_active = valid_env();
        bad_active.push(("ENCRYPTION_ACTIVE_KEY_VERSION", "99"));
        assert!(AppConfig::from_vars(bad_active).is_err());

        let mut proxy_vars = valid_env();
        proxy_vars.push(("TRUSTED_PROXY_CIDRS", "10.0.0.0/8, fd00::/8"));
        let proxy_cfg = AppConfig::from_vars(proxy_vars).unwrap();
        assert_eq!(proxy_cfg.trusted_proxy_cidrs.len(), 2);
        assert!(AppConfig::from_vars(with_override("TRUSTED_PROXY_CIDRS", "not-a-cidr")).is_err());

        let sk = SigningKey::from_bytes(&[0x19u8; 32]);
        let old_vk = SigningKey::from_bytes(&[0x2Au8; 32]).verifying_key();
        let pem = sk.to_pkcs8_pem(Default::default()).unwrap();
        let old_spki = old_vk.to_public_key_pem(Default::default()).unwrap();
        let vk_json = serde_json::json!({ "old-k1": old_spki }).to_string();

        let mut ed_vars: Vec<(&str, &str)> = valid_env()
            .into_iter()
            .filter(|(k, _)| *k != "JWT_SECRET")
            .collect();
        ed_vars.push(("JWT_SIGNING_KEY_PEM", pem.as_str()));
        ed_vars.push(("JWT_SIGNING_KID", "active-k2"));
        ed_vars.push(("JWT_VERIFYING_KEYS_JSON", &vk_json));
        let ed_cfg = AppConfig::from_vars(ed_vars).unwrap();
        assert!(ed_cfg.jwt_secret().is_none());
        assert_eq!(ed_cfg.jwt_keys.signing_kid.as_deref(), Some("active-k2"));
        assert!(ed_cfg.jwt_keys.verifying_keys_pem.contains_key("old-k1"));
        assert!(!format!("{ed_cfg:?}").contains("BEGIN PRIVATE KEY"));

        let oidc_json = serde_json::json!([{
            "slug": "okta-prod",
            "display_name": "Okta SSO",
            "issuer_url": "https://sso.example.com/oauth2/default/",
            "client_id": "client-123",
            "client_secret": "super-secret-oidc-val",
            "scopes": ["profile", "email"]
        }])
        .to_string();
        let mut oidc_vars = valid_env();
        oidc_vars.push(("OIDC_PROVIDERS_JSON", &oidc_json));
        let oidc_cfg = AppConfig::from_vars(oidc_vars).unwrap();
        assert_eq!(oidc_cfg.oidc_providers.len(), 1);
        assert_eq!(
            oidc_cfg.oidc_providers[0].issuer_url,
            "https://sso.example.com/oauth2/default"
        );
        assert_eq!(
            oidc_cfg.oidc_providers[0].scopes,
            vec!["openid", "profile", "email"]
        );
        assert!(!format!("{oidc_cfg:?}").contains("super-secret-oidc-val"));

        let dup_oidc = serde_json::json!([
            {"slug": "idp", "display_name": "A", "issuer_url": "https://a.example.com", "client_id": "1", "client_secret": "s1"},
            {"slug": "idp", "display_name": "B", "issuer_url": "https://b.example.com", "client_id": "2", "client_secret": "s2"}
        ])
        .to_string();
        let mut dup_vars = valid_env();
        dup_vars.push(("OIDC_PROVIDERS_JSON", &dup_oidc));
        assert!(AppConfig::from_vars(dup_vars).is_err());

        let mut kms_no_region = with_override("CRYPTO_BACKEND", "kms");
        kms_no_region.push(("KMS_KEY_ID", "alias/k8sagents-prod"));
        assert!(AppConfig::from_vars(kms_no_region).is_err());

        assert!(!oidc_cfg.oidc_providers[0].allow_email_linking);
        let link_oidc = serde_json::json!([{
            "slug": "okta-link",
            "display_name": "Okta Link",
            "issuer_url": "https://sso.example.com/oauth2/link",
            "client_id": "client-456",
            "client_secret": "super-secret-link-val",
            "allow_email_linking": true
        }])
        .to_string();
        let mut link_vars = valid_env();
        link_vars.push(("OIDC_PROVIDERS_JSON", &link_oidc));
        let link_cfg = AppConfig::from_vars(link_vars).unwrap();
        assert!(link_cfg.oidc_providers[0].allow_email_linking);
    }

    #[test]
    fn parses_wave13b_governance_metrics_and_siem_configs() {
        let base_cfg = AppConfig::from_vars(valid_env()).unwrap();
        assert!(!base_cfg.require_four_eyes_default);
        assert!(!base_cfg.metrics_public_allow);
        assert!(base_cfg.metrics_scrape_token().is_none());
        assert!(base_cfg.audit_siem_s3_uri.is_none());
        assert!(base_cfg.log_archive_s3_uri.is_none());

        let mut gov_vars = valid_env();
        gov_vars.push(("APP_REQUIRE_FOUR_EYES_DEFAULT", "true"));
        gov_vars.push(("METRICS_SCRAPE_TOKEN", "prom-scrape-secret-9981"));
        gov_vars.push(("METRICS_PUBLIC_ALLOW", "false"));
        gov_vars.push(("AUDIT_SIEM_S3_URI", "s3://audit-worm-bucket/prefix/"));
        gov_vars.push(("LOG_ARCHIVE_S3_URI", "s3://logs-archive-bucket/prod/"));
        gov_vars.push(("AWS_REGION", "ap-southeast-1"));
        gov_vars.push(("AUDIT_SIEM_FLUSH_INTERVAL_SECS", "30"));
        let gov_cfg = AppConfig::from_vars(gov_vars).unwrap();
        assert!(gov_cfg.require_four_eyes_default);
        assert!(!gov_cfg.metrics_public_allow);
        assert_eq!(
            gov_cfg.metrics_scrape_token(),
            Some("prom-scrape-secret-9981")
        );
        assert_eq!(
            gov_cfg.audit_siem_s3_uri.as_deref(),
            Some("s3://audit-worm-bucket/prefix")
        );
        assert_eq!(
            gov_cfg.log_archive_s3_uri.as_deref(),
            Some("s3://logs-archive-bucket/prod")
        );
        assert_eq!(gov_cfg.audit_siem_flush_interval.as_secs(), 30);
        assert!(!format!("{gov_cfg:?}").contains("prom-scrape-secret-9981"));

        let mut bad_archive_uri = valid_env();
        bad_archive_uri.push(("LOG_ARCHIVE_S3_URI", "https://not-s3/bucket"));
        assert!(AppConfig::from_vars(bad_archive_uri).is_err());

        let mut bad_siem = valid_env();
        bad_siem.push(("AUDIT_SIEM_S3_URI", "https://not-s3-uri/bucket"));
        bad_siem.push(("AWS_REGION", "us-east-1"));
        assert!(AppConfig::from_vars(bad_siem).is_err());

        let mut missing_region = valid_env();
        missing_region.push(("AUDIT_SIEM_S3_URI", "s3://audit-worm-bucket/prefix"));
        assert!(AppConfig::from_vars(missing_region).is_err());
    }

    #[test]
    fn parses_and_validates_wave14b_mtls_terminal_rds_k8s_and_obs_config() {
        use common::pki::generate_ca_cert;

        let ca = generate_ca_cert("test-ca", 365).unwrap();
        let ca_key_marker = "BEGIN PRIVATE KEY";
        let mut vars = valid_env();
        vars.push(("AGENT_CA_CERT_PEM", &ca.cert_pem));
        vars.push(("AGENT_CA_KEY_PEM", ca.key_pem.as_str()));
        vars.push(("AGENT_REQUIRE_MTLS", "true"));
        vars.push(("AGENT_CERT_TTL_DAYS", "14"));
        vars.push(("TERMINAL_IDLE_TIMEOUT_SECS", "900"));
        vars.push(("TERMINAL_RECORDINGS_S3_URI", "s3://term-rec/prefix/"));
        vars.push(("TERMINAL_RECORDINGS_REGION", "ap-southeast-1"));
        vars.push(("RDS_AUTH_MODE", "iam"));
        vars.push(("AWS_REGION", "ap-southeast-1"));
        vars.push(("ALLOW_PRIVATE_K8S_CIDRS", "10.0.0.0/8,192.168.1.0/24"));
        vars.push(("ALLOW_INSECURE_K8S_TLS", "true"));
        vars.push(("LOG_FORMAT", "json"));
        vars.push(("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318/"));

        let cfg = AppConfig::from_vars(vars).unwrap();
        assert!(cfg.agent_pki.require_mtls);
        assert_eq!(cfg.agent_pki.cert_ttl_days, 14);
        assert_eq!(
            cfg.agent_pki.proxy_header_mode,
            AgentMtlsProxyHeaderMode::Off
        );
        assert_eq!(cfg.terminal.idle_timeout.as_secs(), 900);
        assert_eq!(cfg.terminal.max_duration.as_secs(), 1_800);
        assert_eq!(
            cfg.terminal.recordings_s3_uri.as_deref(),
            Some("s3://term-rec/prefix")
        );
        assert_eq!(cfg.rds.auth_mode, RdsAuthMode::Iam);
        assert_eq!(cfg.k8s.allow_private_cidrs.len(), 2);
        assert!(cfg.k8s.allow_insecure_tls);
        assert_eq!(cfg.observability.log_format, LogFormat::Json);
        assert_eq!(
            cfg.observability.otlp_endpoint.as_deref(),
            Some("http://127.0.0.1:4318")
        );
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(ca_key_marker));

        assert!(AppConfig::from_vars(with_override("AGENT_REQUIRE_MTLS", "true")).is_err());
        assert!(AppConfig::from_vars(with_override("AGENT_CERT_TTL_DAYS", "0")).is_err());
        assert!(AppConfig::from_vars(with_override("AGENT_CERT_TTL_DAYS", "31")).is_err());
        assert!(AppConfig::from_vars(with_override("TERMINAL_IDLE_TIMEOUT_SECS", "29")).is_err());
        assert!(AppConfig::from_vars(with_override("RDS_AUTH_MODE", "iam")).is_err());
        assert!(
            AppConfig::from_vars(with_override(
                "RDS_CA_BUNDLE_PATH",
                "/nonexistent/rds-ca.pem"
            ))
            .is_err()
        );
        assert!(AppConfig::from_vars(with_override("LOG_FORMAT", "yaml")).is_err());
    }

    #[test]
    fn stage9_tier2_config_enforces_defaults_overrides_and_bounds() {
        let def = AppConfig::from_vars(valid_env()).unwrap();
        assert_eq!(
            def.pagerduty_events_api_url,
            "https://events.pagerduty.com/v2/enqueue"
        );
        assert_eq!(
            def.auto_maintenance_deploy_duration,
            Duration::from_secs(900)
        );
        assert_eq!(
            def.auto_maintenance_drain_duration,
            Duration::from_secs(3_600)
        );
        assert_eq!(def.script_scheduler_tick, Duration::from_secs(15));

        let mut custom = valid_env();
        custom.push((
            "PAGERDUTY_EVENTS_API_URL",
            "https://events.eu.pagerduty.com/v2/enqueue/",
        ));
        custom.push(("AUTO_MAINTENANCE_DEPLOY_DURATION_SECS", "1200"));
        custom.push(("AUTO_MAINTENANCE_DRAIN_DURATION_SECS", "7200"));
        custom.push(("SCRIPT_SCHEDULER_TICK_SECS", "30"));
        let parsed = AppConfig::from_vars(custom).unwrap();
        assert_eq!(
            parsed.pagerduty_events_api_url,
            "https://events.eu.pagerduty.com/v2/enqueue"
        );
        assert_eq!(
            parsed.auto_maintenance_deploy_duration,
            Duration::from_secs(1_200)
        );
        assert_eq!(
            parsed.auto_maintenance_drain_duration,
            Duration::from_secs(7_200)
        );
        assert_eq!(parsed.script_scheduler_tick, Duration::from_secs(30));

        for (k, v) in [
            ("AUTO_MAINTENANCE_DEPLOY_DURATION_SECS", "59"),
            ("AUTO_MAINTENANCE_DEPLOY_DURATION_SECS", "3601"),
            ("AUTO_MAINTENANCE_DRAIN_DURATION_SECS", "299"),
            ("AUTO_MAINTENANCE_DRAIN_DURATION_SECS", "14401"),
            ("SCRIPT_SCHEDULER_TICK_SECS", "4"),
            ("SCRIPT_SCHEDULER_TICK_SECS", "301"),
            ("PAGERDUTY_EVENTS_API_URL", "ftp://events.pagerduty.com/v2"),
            (
                "PAGERDUTY_EVENTS_API_URL",
                "http://events.pagerduty.com/v2/enqueue",
            ),
            (
                "PAGERDUTY_EVENTS_API_URL",
                "https://169.254.169.254/v2/enqueue",
            ),
            ("PAGERDUTY_EVENTS_API_URL", "https://10.20.0.5/v2/enqueue"),
            (
                "PAGERDUTY_EVENTS_API_URL",
                "https://events.pagerduty.com/v2/enqueue?x=1",
            ),
            (
                "PAGERDUTY_EVENTS_API_URL",
                "https://events.pagerduty.com/v2/enqueue#frag",
            ),
        ] {
            assert!(
                AppConfig::from_vars(with_override(k, v)).is_err(),
                "{k}={v} must be rejected"
            );
        }

        // Strict production SSRF validator MUST reject localhost/loopback URLs.
        assert!(
            parse_pagerduty_events_api_url_strict("https://localhost/v2/enqueue", &[]).is_err()
        );
        #[cfg(not(feature = "test-support"))]
        assert!(
            AppConfig::from_vars(with_override(
                "PAGERDUTY_EVENTS_API_URL",
                "https://localhost/v2/enqueue"
            ))
            .is_err()
        );

        // Private CIDR override allows operator-allowlisted private PagerDuty proxy.
        let mut private_ok = valid_env();
        private_ok.push(("ALLOW_PRIVATE_WEBHOOK_CIDRS", "10.20.0.0/16"));
        private_ok.push(("PAGERDUTY_EVENTS_API_URL", "https://10.20.0.5/v2/enqueue"));
        assert_eq!(
            AppConfig::from_vars(private_ok)
                .unwrap()
                .pagerduty_events_api_url,
            "https://10.20.0.5/v2/enqueue"
        );

        let userinfo_url = format!(
            "{}://{}:{}@events.pagerduty.com/v2/enqueue",
            "https", "pduser", "synthetic_cred"
        );
        let mut bad_userinfo: Vec<(String, String)> = valid_env()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        bad_userinfo.push(("PAGERDUTY_EVENTS_API_URL".to_owned(), userinfo_url));
        assert!(AppConfig::from_vars(bad_userinfo).is_err());
    }
}
