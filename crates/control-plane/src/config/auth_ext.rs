//! Trusted proxy CIDRs, EdDSA JWT key rings, and OIDC provider configuration parsers.

use core::fmt;
use std::collections::{BTreeMap, HashMap, HashSet};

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

use super::parsers;

const MAX_KID_LEN: usize = 128;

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

pub(super) fn parse_trusted_proxy_cidrs(raw: Option<String>) -> anyhow::Result<Vec<IpCidr>> {
    let Some(trimmed) = parsers::parse_optional_trimmed(raw) else {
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

    let signing_kid = parsers::parse_optional_trimmed(map.remove("JWT_SIGNING_KID"));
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
