//! Authentication, lockout, JWT key ring, OIDC provider, and auth rate-limit configuration.

use core::fmt;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use common::{IpCidr, WorkspaceId};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use secrecy::SecretString;
use serde::Deserialize;
#[cfg(any(test, feature = "test-support"))]
use url::Host;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use super::{
    parse_non_empty_default, parse_optional_trimmed, parse_range, parse_secs, trim_to_secret,
};
use crate::auth::RateLimitConfig;

const MAX_KID_LEN: usize = 128;
const MIN_JWT_SECRET_BYTES: usize = 32;

/// Fixed 60-second sliding/fixed window for pre-DB per-replica ingress flood shedding.
pub const INGRESS_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
/// Upper bound per outbound real-time critical security incident delivery batch.
pub const SECURITY_INCIDENT_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Pre-workspace auth guardrails and Tier-2 workspace auth policy defaults (`AUTH_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthConfig {
    pub lockout_threshold: i32,
    pub lockout_duration_secs: i64,
    pub oidc_state_ttl_secs: u64,
    pub oidc_http_timeout: Duration,
    pub api_key_max_ttl_days: i64,
    pub step_up_ttl_secs: u64,
    pub ws_ticket_ttl_secs: u64,
    pub mfa_challenge_ttl_secs: i64,
    pub mfa_enroll_ttl_secs: i64,
    pub api_key_default_ttl_days: i64,
    pub max_active_refresh_sessions: i64,
    pub ingress_rl_agent_enroll_per_min: u32,
    pub ingress_rl_auth_refresh_per_min: u32,
    pub ingress_rl_telegram_webhook_per_min: u32,
    pub security_incident_notify_cooldown_secs: i64,
}

#[cfg(any(test, feature = "test-support"))]
impl AuthConfig {
    pub const fn for_test() -> Self {
        Self {
            lockout_threshold: 5,
            lockout_duration_secs: 900,
            oidc_state_ttl_secs: 600,
            oidc_http_timeout: Duration::from_secs(8),
            api_key_max_ttl_days: 365,
            step_up_ttl_secs: 30,
            ws_ticket_ttl_secs: 30,
            mfa_challenge_ttl_secs: 300,
            mfa_enroll_ttl_secs: 600,
            api_key_default_ttl_days: 90,
            max_active_refresh_sessions: 16,
            ingress_rl_agent_enroll_per_min: 20,
            ingress_rl_auth_refresh_per_min: 60,
            ingress_rl_telegram_webhook_per_min: 60,
            security_incident_notify_cooldown_secs: 300,
        }
    }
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

/// Asymmetric `EdDSA` signing/verification key configuration parsed from environment.
#[derive(Clone, Default)]
pub struct JwtKeyConfig {
    pub signing_key_pem: Option<SecretString>,
    pub signing_kid: Option<String>,
    pub verifying_keys_pem: BTreeMap<String, String>,
}

impl fmt::Debug for JwtKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.verifying_keys_pem.keys().map(String::as_str).collect();
        f.debug_struct("JwtKeyConfig")
            .field("has_signing_key_pem", &self.signing_key_pem.is_some())
            .field("signing_kid", &self.signing_kid)
            .field("verifying_kids", &kids)
            .finish()
    }
}

/// Validated OIDC Relying Party configuration parsed from `OIDC_PROVIDERS_JSON`.
#[derive(Clone)]
pub struct OidcProviderConfig {
    pub slug: String,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: SecretString,
    pub scopes: Vec<String>,
    pub auto_provision_workspace_id: Option<WorkspaceId>,
    pub allow_email_linking: bool,
}

impl fmt::Debug for OidcProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProviderConfig")
            .field("slug", &self.slug)
            .field("display_name", &self.display_name)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field(
                "auto_provision_workspace_id",
                &self.auto_provision_workspace_id,
            )
            .field("allow_email_linking", &self.allow_email_linking)
            .finish()
    }
}

pub(super) fn parse_auth_config(map: &mut HashMap<String, String>) -> anyhow::Result<AuthConfig> {
    let lockout_threshold = parse_range(map, "AUTH_LOCKOUT_THRESHOLD", 5_i32, 1, 100)?;
    let lockout_duration_secs =
        parse_range(map, "AUTH_LOCKOUT_DURATION_SECS", 900_i64, 60, 86_400)?;
    let oidc_state_ttl_secs = parse_range(map, "AUTH_OIDC_STATE_TTL_SECS", 600_u64, 60, 3_600)?;
    let oidc_http_timeout = Duration::from_secs(parse_range(
        map,
        "AUTH_OIDC_HTTP_TIMEOUT_SECS",
        8_u64,
        2,
        60,
    )?);
    let api_key_max_ttl_days = parse_range(map, "AUTH_API_KEY_MAX_TTL_DAYS", 365_i64, 1, 3_650)?;
    let step_up_ttl_secs = parse_range(map, "AUTH_STEP_UP_TTL_SECS", 30_u64, 15, 900)?;
    let ws_ticket_ttl_secs = parse_range(map, "AUTH_WS_TICKET_TTL_SECS", 30_u64, 10, 300)?;
    let mfa_challenge_ttl_secs = parse_range(map, "AUTH_MFA_CHALLENGE_TTL_SECS", 300_i64, 60, 900)?;
    let mfa_enroll_ttl_secs = parse_range(map, "AUTH_MFA_ENROLL_TTL_SECS", 600_i64, 60, 3_600)?;
    let api_key_default_ttl_days =
        parse_range(map, "AUTH_API_KEY_DEFAULT_TTL_DAYS", 90_i64, 1, 3_650)?;
    ensure!(
        api_key_default_ttl_days <= api_key_max_ttl_days,
        "AUTH_API_KEY_DEFAULT_TTL_DAYS ({api_key_default_ttl_days}) must be <= AUTH_API_KEY_MAX_TTL_DAYS ({api_key_max_ttl_days})"
    );
    let max_active_refresh_sessions =
        parse_range(map, "AUTH_MAX_ACTIVE_REFRESH_SESSIONS", 16_i64, 1, 64)?;
    let ingress_rl_agent_enroll_per_min =
        parse_range(map, "INGRESS_RL_AGENT_ENROLL_PER_MIN", 20_u32, 1, 600)?;
    let ingress_rl_auth_refresh_per_min =
        parse_range(map, "INGRESS_RL_AUTH_REFRESH_PER_MIN", 60_u32, 1, 1_200)?;
    let ingress_rl_telegram_webhook_per_min =
        parse_range(map, "INGRESS_RL_TELEGRAM_WEBHOOK_PER_MIN", 60_u32, 1, 1_200)?;
    let security_incident_notify_cooldown_secs = parse_range(
        map,
        "SECURITY_INCIDENT_NOTIFY_COOLDOWN_SECS",
        300_i64,
        30,
        86_400,
    )?;
    Ok(AuthConfig {
        lockout_threshold,
        lockout_duration_secs,
        oidc_state_ttl_secs,
        oidc_http_timeout,
        api_key_max_ttl_days,
        step_up_ttl_secs,
        ws_ticket_ttl_secs,
        mfa_challenge_ttl_secs,
        mfa_enroll_ttl_secs,
        api_key_default_ttl_days,
        max_active_refresh_sessions,
        ingress_rl_agent_enroll_per_min,
        ingress_rl_auth_refresh_per_min,
        ingress_rl_telegram_webhook_per_min,
        security_incident_notify_cooldown_secs,
    })
}

pub(super) fn parse_jwt_totp(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<JwtAndTotpConfig> {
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

pub(super) fn parse_rate_limit(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<RateLimitConfig> {
    Ok(RateLimitConfig {
        login_ip_max: parse_range(map, "AUTH_RATE_LIMIT_LOGIN_IP_MAX", 20_u32, 1, 10_000)?,
        login_email_max: parse_range(map, "AUTH_RATE_LIMIT_LOGIN_EMAIL_MAX", 10_u32, 1, 10_000)?,
        mfa_max: parse_range(map, "AUTH_RATE_LIMIT_MFA_MAX", 6_u32, 1, 1_000)?,
        step_up_max: parse_range(map, "AUTH_RATE_LIMIT_STEP_UP_MAX", 6_u32, 1, 1_000)?,
        window: parse_secs(map, "AUTH_RATE_LIMIT_WINDOW_SECS", 60, 86_400)?,
    })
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
    Ok(trim_to_secret(val))
}

pub(super) fn parse_trusted_proxy_cidrs(raw: Option<String>) -> anyhow::Result<Vec<IpCidr>> {
    let Some(trimmed) = parse_optional_trimmed(raw) else {
        return Ok(Vec::new());
    };
    trimmed
        .split(',')
        .map(|seg| IpCidr::parse(seg).map_err(anyhow::Error::msg))
        .collect()
}

pub(super) fn normalize_pem_newlines(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains('\n') {
        trimmed.to_owned()
    } else {
        trimmed.replace("\\n", "\n")
    }
}

fn validate_kid(kid: &str, field: &str) -> anyhow::Result<()> {
    ensure!(
        !kid.is_empty()
            && kid.len() <= MAX_KID_LEN
            && kid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')),
        "{field} must be 1..={MAX_KID_LEN} characters of [A-Za-z0-9._:-]"
    );
    Ok(())
}

pub(super) fn parse_jwt_key_config(
    map: &mut HashMap<String, String>,
    jwt_secret: Option<&SecretString>,
) -> anyhow::Result<JwtKeyConfig> {
    let signing_key_pem = match map.remove("JWT_SIGNING_KEY_PEM") {
        Some(mut raw) => {
            if raw.trim().is_empty() {
                raw.zeroize();
                None
            } else {
                let normalized = normalize_pem_newlines(&raw);
                raw.zeroize();
                SigningKey::from_pkcs8_pem(&normalized).context(
                    "JWT_SIGNING_KEY_PEM must be a valid Ed25519 PKCS#8 PEM private key",
                )?;
                Some(SecretString::from(normalized))
            }
        }
        None => None,
    };

    ensure!(
        signing_key_pem.is_some() || jwt_secret.is_some(),
        "JWT_SIGNING_KEY_PEM or JWT_SECRET (>= 32 bytes) is required"
    );

    let signing_kid = parse_optional_trimmed(map.remove("JWT_SIGNING_KID"));
    if let Some(ref kid) = signing_kid {
        validate_kid(kid, "JWT_SIGNING_KID")?;
    }

    let mut verifying_keys_pem = BTreeMap::new();
    if let Some(mut raw_json_in) = map.remove("JWT_VERIFYING_KEYS_JSON") {
        let raw_json = Zeroizing::new(raw_json_in.trim().to_owned());
        raw_json_in.zeroize();
        if !raw_json.is_empty() {
            let parsed: BTreeMap<String, String> = serde_json::from_str(&raw_json)
                .context("JWT_VERIFYING_KEYS_JSON must be a JSON object of kid -> SPKI PEM")?;
            for (kid, pem_raw) in parsed {
                validate_kid(&kid, "JWT_VERIFYING_KEYS_JSON key")?;
                let normalized = normalize_pem_newlines(&pem_raw);
                VerifyingKey::from_public_key_pem(&normalized).with_context(|| {
                    format!("JWT_VERIFYING_KEYS_JSON['{kid}'] must be a valid Ed25519 SPKI PEM")
                })?;
                verifying_keys_pem.insert(kid, normalized);
            }
        }
    }

    Ok(JwtKeyConfig {
        signing_key_pem,
        signing_kid,
        verifying_keys_pem,
    })
}

#[derive(Deserialize)]
struct RawOidcProvider {
    slug: String,
    display_name: String,
    issuer_url: String,
    client_id: String,
    client_secret: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    auto_provision_workspace_id: Option<WorkspaceId>,
    #[serde(default)]
    allow_email_linking: bool,
}

pub(super) fn parse_oidc_providers(raw: Option<String>) -> anyhow::Result<Vec<OidcProviderConfig>> {
    let Some(mut raw_str) = raw else {
        return Ok(Vec::new());
    };
    let trimmed = Zeroizing::new(raw_str.trim().to_owned());
    raw_str.zeroize();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed_list: Vec<RawOidcProvider> = serde_json::from_str(&trimmed)
        .context("OIDC_PROVIDERS_JSON must be a JSON array of provider configs")?;
    let res = parse_oidc_providers_inner(&mut parsed_list);
    for item in &mut parsed_list {
        item.client_secret.zeroize();
    }
    res
}

fn parse_oidc_providers_inner(
    parsed_list: &mut Vec<RawOidcProvider>,
) -> anyhow::Result<Vec<OidcProviderConfig>> {
    let mut seen_slugs = HashSet::new();
    let mut out = Vec::with_capacity(parsed_list.len());

    for mut item in parsed_list.drain(..) {
        let client_secret_trimmed = item.client_secret.trim().to_owned();
        item.client_secret.zeroize();
        let client_secret = SecretString::from(client_secret_trimmed);

        let slug = item.slug.trim().to_ascii_lowercase();
        ensure!(
            !slug.is_empty()
                && slug.len() <= 64
                && slug.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'_'),
            "OIDC provider slug '{slug}' must be 1..=64 [a-z0-9_-] characters"
        );
        ensure!(
            seen_slugs.insert(slug.clone()),
            "duplicate OIDC provider slug '{slug}'"
        );
        let display_name = item.display_name.trim().to_owned();
        ensure!(!display_name.is_empty(), "OIDC display_name required");

        let issuer_raw = item.issuer_url.trim().trim_end_matches('/').to_owned();
        let issuer_url = Url::parse(&issuer_raw)
            .with_context(|| format!("invalid OIDC issuer_url '{issuer_raw}'"))?;
        validate_oidc_issuer_url(&issuer_url, &issuer_raw)?;

        let client_id = item.client_id.trim().to_owned();
        ensure!(
            !client_id.is_empty(),
            "OIDC client_id required for '{slug}'"
        );
        ensure!(
            !secrecy::ExposeSecret::expose_secret(&client_secret).is_empty(),
            "OIDC client_secret required for '{slug}'"
        );

        let mut scopes: Vec<String> = if item.scopes.is_empty() {
            vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ]
        } else {
            item.scopes
                .into_iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        };
        if !scopes.iter().any(|s| s == "openid") {
            scopes.insert(0, "openid".to_owned());
        }

        out.push(OidcProviderConfig {
            slug,
            display_name,
            issuer_url: issuer_raw,
            client_id,
            client_secret,
            scopes,
            auto_provision_workspace_id: item.auto_provision_workspace_id,
            allow_email_linking: item.allow_email_linking,
        });
    }
    Ok(out)
}

fn validate_oidc_issuer_url(url: &Url, raw: &str) -> anyhow::Result<()> {
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && !raw.contains('?')
            && !raw.contains('#'),
        "OIDC issuer_url must not contain userinfo, query, or fragment"
    );
    if url.scheme() == "https" && url.has_host() {
        return Ok(());
    }
    #[cfg(any(test, feature = "test-support"))]
    if url.scheme() == "http" {
        let is_loopback = match url.host() {
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(v4)) => v4.is_loopback(),
            Some(Host::Ipv6(v6)) => v6.is_loopback(),
            None => false,
        };
        if is_loopback {
            return Ok(());
        }
    }
    bail!("OIDC issuer_url must use https:// with a valid host")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn map_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn auth_config_parses_tier2_defaults_and_enforces_bounds() {
        let defaults = parse_auth_config(&mut HashMap::new()).unwrap();
        assert_eq!(defaults, AuthConfig::for_test());

        let custom = parse_auth_config(&mut map_from(&[
            ("AUTH_LOCKOUT_THRESHOLD", "10"),
            ("AUTH_LOCKOUT_DURATION_SECS", "1200"),
            ("AUTH_OIDC_STATE_TTL_SECS", "900"),
            ("AUTH_OIDC_HTTP_TIMEOUT_SECS", "15"),
            ("AUTH_API_KEY_MAX_TTL_DAYS", "730"),
            ("AUTH_STEP_UP_TTL_SECS", "60"),
            ("AUTH_WS_TICKET_TTL_SECS", "45"),
            ("AUTH_MFA_CHALLENGE_TTL_SECS", "180"),
            ("AUTH_MFA_ENROLL_TTL_SECS", "900"),
            ("AUTH_API_KEY_DEFAULT_TTL_DAYS", "180"),
            ("AUTH_MAX_ACTIVE_REFRESH_SESSIONS", "24"),
            ("INGRESS_RL_AGENT_ENROLL_PER_MIN", "30"),
            ("INGRESS_RL_AUTH_REFRESH_PER_MIN", "120"),
            ("INGRESS_RL_TELEGRAM_WEBHOOK_PER_MIN", "90"),
            ("SECURITY_INCIDENT_NOTIFY_COOLDOWN_SECS", "600"),
        ]))
        .unwrap();
        assert_eq!(custom.lockout_threshold, 10);
        assert_eq!(custom.lockout_duration_secs, 1200);
        assert_eq!(custom.oidc_state_ttl_secs, 900);
        assert_eq!(custom.oidc_http_timeout, Duration::from_secs(15));
        assert_eq!(custom.api_key_max_ttl_days, 730);
        assert_eq!(custom.step_up_ttl_secs, 60);
        assert_eq!(custom.ws_ticket_ttl_secs, 45);
        assert_eq!(custom.mfa_challenge_ttl_secs, 180);
        assert_eq!(custom.mfa_enroll_ttl_secs, 900);
        assert_eq!(custom.api_key_default_ttl_days, 180);
        assert_eq!(custom.max_active_refresh_sessions, 24);
        assert_eq!(custom.ingress_rl_agent_enroll_per_min, 30);
        assert_eq!(custom.ingress_rl_auth_refresh_per_min, 120);
        assert_eq!(custom.ingress_rl_telegram_webhook_per_min, 90);
        assert_eq!(custom.security_incident_notify_cooldown_secs, 600);

        for (k, v) in [
            ("AUTH_LOCKOUT_THRESHOLD", "0"),
            ("AUTH_LOCKOUT_THRESHOLD", "101"),
            ("AUTH_LOCKOUT_DURATION_SECS", "59"),
            ("AUTH_LOCKOUT_DURATION_SECS", "86401"),
            ("AUTH_OIDC_STATE_TTL_SECS", "59"),
            ("AUTH_OIDC_STATE_TTL_SECS", "3601"),
            ("AUTH_OIDC_HTTP_TIMEOUT_SECS", "1"),
            ("AUTH_OIDC_HTTP_TIMEOUT_SECS", "61"),
            ("AUTH_API_KEY_MAX_TTL_DAYS", "0"),
            ("AUTH_API_KEY_MAX_TTL_DAYS", "3651"),
            ("AUTH_STEP_UP_TTL_SECS", "14"),
            ("AUTH_STEP_UP_TTL_SECS", "901"),
            ("AUTH_WS_TICKET_TTL_SECS", "9"),
            ("AUTH_WS_TICKET_TTL_SECS", "301"),
            ("AUTH_MFA_CHALLENGE_TTL_SECS", "59"),
            ("AUTH_MFA_CHALLENGE_TTL_SECS", "901"),
            ("AUTH_MFA_ENROLL_TTL_SECS", "59"),
            ("AUTH_MFA_ENROLL_TTL_SECS", "3601"),
            ("AUTH_API_KEY_DEFAULT_TTL_DAYS", "0"),
            ("AUTH_API_KEY_DEFAULT_TTL_DAYS", "366"),
            ("AUTH_MAX_ACTIVE_REFRESH_SESSIONS", "0"),
            ("AUTH_MAX_ACTIVE_REFRESH_SESSIONS", "65"),
            ("INGRESS_RL_AGENT_ENROLL_PER_MIN", "0"),
            ("INGRESS_RL_AGENT_ENROLL_PER_MIN", "601"),
            ("INGRESS_RL_AUTH_REFRESH_PER_MIN", "0"),
            ("INGRESS_RL_AUTH_REFRESH_PER_MIN", "1201"),
            ("INGRESS_RL_TELEGRAM_WEBHOOK_PER_MIN", "0"),
            ("INGRESS_RL_TELEGRAM_WEBHOOK_PER_MIN", "1201"),
            ("SECURITY_INCIDENT_NOTIFY_COOLDOWN_SECS", "29"),
            ("SECURITY_INCIDENT_NOTIFY_COOLDOWN_SECS", "86401"),
        ] {
            assert!(
                parse_auth_config(&mut map_from(&[(k, v)])).is_err(),
                "{k}={v} must fail fast"
            );
        }

        // Cross-field invariant: default_ttl <= max_ttl
        assert!(
            parse_auth_config(&mut map_from(&[
                ("AUTH_API_KEY_MAX_TTL_DAYS", "30"),
                ("AUTH_API_KEY_DEFAULT_TTL_DAYS", "31"),
            ]))
            .is_err()
        );
        assert!(parse_auth_config(&mut map_from(&[("AUTH_API_KEY_MAX_TTL_DAYS", "30"),])).is_err());
        assert!(
            parse_auth_config(&mut map_from(&[
                ("AUTH_API_KEY_MAX_TTL_DAYS", "30"),
                ("AUTH_API_KEY_DEFAULT_TTL_DAYS", "30"),
            ]))
            .is_ok()
        );
    }
}
