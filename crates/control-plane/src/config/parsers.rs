//! Environment parsers and fail-fast validation helpers for [`super::AppConfig`].

use core::fmt::Display;
use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use super::auth_ext::{parse_jwt_key_config, parse_oidc_providers, parse_trusted_proxy_cidrs};
use super::aws::{parse_aws_env_config, parse_crypto_config};
use super::sections::{
    BootstrapConfig, DatabasePoolConfig, JwtAndTotpConfig, RetentionConfig, SloConfig,
    TimingsConfig, TransportSecurityConfig,
};
use super::{
    AppConfig, DEFAULT_LOG_FILTER, parse_bind_addr, parse_cors_origins, parse_optional_jwt_secret,
    parse_optional_pg_url, parse_pg_url, parse_private_webhook_cidrs,
    parse_public_control_plane_url, parse_s3_auditor, parse_telegram_api_base_url,
};
use crate::auth::RateLimitConfig;

const MIN_BOOTSTRAP_PASSWORD_LEN: usize = 12;

pub(super) fn parse_all(map: &mut HashMap<String, String>) -> anyhow::Result<AppConfig> {
    let (id, secret, endpoint, region) = parse_s3_auditor(map)?;
    let jwt_secret = parse_optional_jwt_secret(map.remove("JWT_SECRET"))?;
    let jwt_keys = parse_jwt_key_config(map, jwt_secret.as_ref())?;
    let crypto = parse_crypto_config(map)?;
    let aws = parse_aws_env_config(map)?;
    if crypto.backend == super::aws::CryptoBackend::Kms {
        ensure!(
            aws.region.is_some(),
            "AWS_REGION (or AWS_DEFAULT_REGION) is required when CRYPTO_BACKEND=kms"
        );
    }
    let trusted_proxy_cidrs = parse_trusted_proxy_cidrs(map.remove("TRUSTED_PROXY_CIDRS"))?;
    let oidc_providers = parse_oidc_providers(map.remove("OIDC_PROVIDERS_JSON"))?;
    let public_control_plane_url =
        parse_public_control_plane_url(map.remove("PUBLIC_CONTROL_PLANE_URL"))?;
    #[cfg(not(any(test, feature = "test-support")))]
    if !oidc_providers.is_empty() {
        ensure!(
            public_control_plane_url.is_some(),
            "PUBLIC_CONTROL_PLANE_URL is required when OIDC_PROVIDERS_JSON is configured"
        );
    }
    let ha = super::ha::parse_ha_config(map)?;
    let metrics_scrape_token = map.remove("METRICS_SCRAPE_TOKEN").and_then(trim_to_secret);
    let metrics_public_allow = parse_bool_default(map, "METRICS_PUBLIC_ALLOW", false)?;
    let require_four_eyes_default =
        parse_bool_default(map, "APP_REQUIRE_FOUR_EYES_DEFAULT", false)?;
    let (audit_siem_s3_uri, audit_siem_endpoint_url) =
        parse_audit_siem(map, aws.region.as_deref())?;
    let audit_siem_flush_interval = parse_secs(map, "AUDIT_SIEM_FLUSH_INTERVAL_SECS", 10, 3_600)?;
    let audit_chain_hmac_key = parse_optional_hex_key(map.remove("AUDIT_CHAIN_HMAC_KEY"))?;
    let agent_pki = super::mtls_obs::parse_agent_pki(map)?;
    if agent_pki.proxy_header_mode != super::mtls_obs::AgentMtlsProxyHeaderMode::Off {
        ensure!(
            !trusted_proxy_cidrs.is_empty(),
            "AGENT_MTLS_PROXY_HEADER_MODE requires non-empty TRUSTED_PROXY_CIDRS"
        );
    }
    let terminal = super::mtls_obs::parse_terminal_config(map, aws.region.as_deref())?;
    let rds = super::mtls_obs::parse_rds_config(map, aws.region.as_deref())?;
    let k8s = super::mtls_obs::parse_k8s_security(map)?;
    let observability = super::mtls_obs::parse_observability(map)?;

    Ok(AppConfig {
        log_filter: parse_non_empty_default(map, "RUST_LOG", DEFAULT_LOG_FILTER),
        database_url: parse_pg_url(map.remove("DATABASE_URL"), "DATABASE_URL")?,
        migrator_database_url: parse_optional_pg_url(map.remove("MIGRATOR_DATABASE_URL"))?,
        control_plane_addr: parse_bind_addr(map.remove("CONTROL_PLANE_ADDR"))?,
        jwt_secret,
        jwt_keys,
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
        jwt_and_totp: parse_jwt_totp(map)?,
        auth_rate_limit: parse_rate_limit(map)?,
        bootstrap: parse_bootstrap(map)?,
        retention: parse_retention(map)?,
        slo: parse_slo(map)?,
        timings: parse_timings(map)?,
        allow_private_webhook_cidrs: parse_private_webhook_cidrs(
            map.remove("ALLOW_PRIVATE_WEBHOOK_CIDRS"),
        )?,
        s3_auditor_access_key_id: id,
        s3_auditor_secret_access_key: secret,
        s3_auditor_endpoint_url: endpoint,
        s3_auditor_region: region,
        require_four_eyes_default,
        metrics_scrape_token,
        metrics_public_allow,
        audit_siem_s3_uri,
        audit_siem_endpoint_url,
        audit_siem_flush_interval,
        audit_chain_hmac_key,
        agent_pki,
        terminal,
        rds,
        k8s,
        observability,
        #[cfg(any(test, feature = "test-support"))]
        allow_insecure_s3_for_tests: false,
    })
}

fn parse_audit_siem(
    map: &mut HashMap<String, String>,
    aws_region: Option<&str>,
) -> anyhow::Result<(Option<String>, Option<String>)> {
    let s3_uri = parse_optional_trimmed(map.remove("AUDIT_SIEM_S3_URI"));
    if let Some(ref uri) = s3_uri {
        common::parse_s3_uri_parts(uri, false)
            .map_err(|msg| anyhow::anyhow!("AUDIT_SIEM_S3_URI invalid: {msg}"))?;
        ensure!(
            aws_region.is_some_and(|r| !r.trim().is_empty()),
            "AWS_REGION (or AWS_DEFAULT_REGION) is required when AUDIT_SIEM_S3_URI is configured"
        );
    }
    let endpoint = parse_optional_trimmed(map.remove("AUDIT_SIEM_ENDPOINT_URL"));
    if let Some(ref ep) = endpoint {
        let parsed = url::Url::parse(ep).context("AUDIT_SIEM_ENDPOINT_URL must be a valid URL")?;
        #[cfg(any(test, feature = "test-support"))]
        let scheme_ok = matches!(parsed.scheme(), "https" | "http");
        #[cfg(not(any(test, feature = "test-support")))]
        let scheme_ok = parsed.scheme() == "https";
        ensure!(
            scheme_ok && parsed.has_host(),
            "AUDIT_SIEM_ENDPOINT_URL must use https:// with a valid host"
        );
        ensure!(
            parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "AUDIT_SIEM_ENDPOINT_URL must not contain userinfo, query, or fragment"
        );
    }
    Ok((
        s3_uri.map(|u| u.trim_end_matches('/').to_owned()),
        endpoint.map(|e| e.trim_end_matches('/').to_owned()),
    ))
}

fn parse_optional_hex_key(
    raw: Option<String>,
) -> anyhow::Result<Option<super::sections::MasterEncryptionKey>> {
    let Some(mut val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        val.zeroize();
        return Ok(None);
    }
    let parsed = super::sections::MasterEncryptionKey::parse_hex(&val)
        .map_err(|_| anyhow::anyhow!("AUDIT_CHAIN_HMAC_KEY must be 64 hex characters (32 bytes)"));
    val.zeroize();
    parsed.map(Some)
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

fn parse_secs(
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
        acquire_timeout: parse_secs(map, "DB_POOL_ACQUIRE_TIMEOUT_SECS", 3, 300)?,
        idle_timeout: parse_secs(map, "DB_POOL_IDLE_TIMEOUT_SECS", 600, 86_400)?,
        max_lifetime: parse_secs(map, "DB_POOL_MAX_LIFETIME_SECS", 1800, 86_400)?,
        migrator_max_connections: parse_range(map, "DB_MIGRATOR_MAX_CONNECTIONS", 2_u32, 1, 32)?,
    })
}

fn parse_jwt_totp(map: &mut HashMap<String, String>) -> anyhow::Result<JwtAndTotpConfig> {
    let access_ttl_secs = parse_range(map, "JWT_ACCESS_TTL_SECS", 900_i64, 60, 86_400)?;
    let refresh_ttl_secs = parse_range(map, "JWT_REFRESH_TTL_SECS", 86_400_i64, 60, 31_536_000)?;
    let refresh_remember_ttl_secs = parse_range(
        map,
        "JWT_REFRESH_REMEMBER_TTL_SECS",
        2_592_000_i64,
        60,
        63_072_000,
    )?;
    ensure!(
        refresh_remember_ttl_secs >= refresh_ttl_secs,
        "JWT_REFRESH_REMEMBER_TTL_SECS must be >= JWT_REFRESH_TTL_SECS"
    );
    Ok(JwtAndTotpConfig {
        jwt_issuer: parse_non_empty_default(map, "JWT_ISSUER", "k8sagents-control-plane"),
        totp_issuer: parse_non_empty_default(map, "TOTP_ISSUER", "k8sagents-rust"),
        access_ttl_secs,
        refresh_ttl_secs,
        refresh_remember_ttl_secs,
    })
}

fn parse_rate_limit(map: &mut HashMap<String, String>) -> anyhow::Result<RateLimitConfig> {
    Ok(RateLimitConfig {
        login_ip_max: parse_range(map, "AUTH_RATE_LIMIT_LOGIN_IP_MAX", 20_u32, 1, 10_000)?,
        login_email_max: parse_range(map, "AUTH_RATE_LIMIT_LOGIN_EMAIL_MAX", 10_u32, 1, 10_000)?,
        mfa_max: parse_range(map, "AUTH_RATE_LIMIT_MFA_MAX", 6_u32, 1, 1_000)?,
        step_up_max: parse_range(map, "AUTH_RATE_LIMIT_STEP_UP_MAX", 6_u32, 1, 1_000)?,
        window: parse_secs(map, "AUTH_RATE_LIMIT_WINDOW_SECS", 60, 86_400)?,
    })
}

fn parse_bootstrap(map: &mut HashMap<String, String>) -> anyhow::Result<BootstrapConfig> {
    let admin_email =
        parse_optional_trimmed(map.remove("BOOTSTRAP_ADMIN_EMAIL")).map(|s| s.to_ascii_lowercase());
    let admin_password = map.remove("BOOTSTRAP_ADMIN_PASSWORD").and_then(|mut raw| {
        if raw.trim().is_empty() {
            raw.zeroize();
            None
        } else {
            Some(SecretString::from(raw))
        }
    });
    match (&admin_email, &admin_password) {
        (None, None) => {}
        (Some(email), Some(pw)) => {
            ensure!(
                email.contains('@') && email.len() <= 254,
                "invalid BOOTSTRAP_ADMIN_EMAIL"
            );
            ensure!(
                pw.expose_secret().len() >= MIN_BOOTSTRAP_PASSWORD_LEN,
                "BOOTSTRAP_ADMIN_PASSWORD must be at least {MIN_BOOTSTRAP_PASSWORD_LEN} characters"
            );
        }
        _ => {
            bail!("BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must both be set or omitted")
        }
    }
    let workspace_slug = parse_non_empty_default(map, "BOOTSTRAP_WORKSPACE_SLUG", "default");
    ensure!(
        workspace_slug.len() <= 64
            && workspace_slug
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "BOOTSTRAP_WORKSPACE_SLUG must be 1..=64 ASCII alphanumeric, '-', or '_' characters"
    );
    Ok(BootstrapConfig {
        admin_email,
        admin_password,
        admin_name: parse_non_empty_default(map, "BOOTSTRAP_ADMIN_NAME", "Platform Administrator"),
        workspace_slug,
        workspace_name: parse_non_empty_default(
            map,
            "BOOTSTRAP_WORKSPACE_NAME",
            "Default Workspace",
        ),
    })
}

pub(super) fn parse_retention(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<RetentionConfig> {
    Ok(RetentionConfig {
        raw_metrics_days: parse_range(map, "METRICS_RAW_RETENTION_DAYS", 7_i64, 1, 3_650)?,
        metrics_1m_days: parse_range(map, "METRICS_1M_RETENTION_DAYS", 90_i64, 1, 3_650)?,
        audit_events_days: parse_range(map, "AUDIT_RETENTION_DAYS", 365_i64, 1, 3_650)?,
        raw_upcoming_days: parse_range(map, "PARTITION_RAW_UPCOMING_DAYS", 3_u64, 1, 90)?,
        monthly_upcoming_months: parse_range(
            map,
            "PARTITION_MONTHLY_UPCOMING_MONTHS",
            2_u32,
            1,
            24,
        )?,
    })
}

fn parse_slo(map: &mut HashMap<String, String>) -> anyhow::Result<SloConfig> {
    let default_target_pct = match parse_optional_trimmed(map.remove("SLO_DEFAULT_TARGET_PCT")) {
        Some(raw) => {
            let val: f64 = raw
                .parse()
                .context("SLO_DEFAULT_TARGET_PCT must be a finite number")?;
            ensure!(
                val.is_finite() && val > 0.0 && val <= 100.0,
                "SLO_DEFAULT_TARGET_PCT out of range"
            );
            val
        }
        None => 99.9,
    };
    Ok(SloConfig {
        default_target_pct,
        window_days: parse_range(map, "SLO_WINDOW_DAYS", 30_i64, 1, 365)?,
    })
}

fn parse_timings(map: &mut HashMap<String, String>) -> anyhow::Result<TimingsConfig> {
    let ping = parse_secs(map, "HEARTBEAT_PING_INTERVAL_SECS", 15, 3_600)?;
    let degraded = parse_secs(map, "HEARTBEAT_DEGRADED_AFTER_SECS", 30, 86_400)?;
    let offline = parse_secs(map, "HEARTBEAT_OFFLINE_AFTER_SECS", 45, 86_400)?;
    ensure!(
        degraded > ping,
        "HEARTBEAT_DEGRADED_AFTER_SECS must be > HEARTBEAT_PING_INTERVAL_SECS"
    );
    ensure!(
        offline > degraded,
        "HEARTBEAT_OFFLINE_AFTER_SECS must be > HEARTBEAT_DEGRADED_AFTER_SECS"
    );
    Ok(TimingsConfig {
        http_request_timeout: parse_secs(map, "HTTP_REQUEST_TIMEOUT_SECS", 15, 3_600)?,
        http_long_ops_timeout: parse_secs(map, "HTTP_LONG_OPS_TIMEOUT_SECS", 300, 86_400)?,
        readiness_probe_interval: parse_secs(map, "READINESS_PROBE_INTERVAL_SECS", 10, 3_600)?,
        heartbeat_ping_interval: ping,
        heartbeat_degraded_after: degraded,
        heartbeat_offline_after: offline,
        metrics_rollup_interval: parse_secs(map, "METRICS_ROLLUP_INTERVAL_SECS", 60, 86_400)?,
        partition_maintenance_interval: parse_secs(
            map,
            "PARTITION_MAINTENANCE_INTERVAL_SECS",
            3_600,
            604_800,
        )?,
        alert_evaluation_interval: parse_secs(map, "ALERT_EVALUATION_INTERVAL_SECS", 15, 3_600)?,
        backup_scheduler_interval: parse_secs(map, "BACKUP_SCHEDULER_INTERVAL_SECS", 30, 86_400)?,
        automation_runner_interval: parse_secs(map, "AUTOMATION_RUNNER_INTERVAL_SECS", 15, 3_600)?,
    })
}
