//! Structured Nginx Reverse Proxy Wizard renderer (guaranteed SEC-P0-1 AST-compliant) and Certbot TLS wire contracts.

#![forbid(unsafe_code)]

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

use super::{
    ALLOWED_NGINX_CERT_INSPECT_ROOTS, ALLOWED_NGINX_KEY_ROOTS, check_sysops_json_frame_bound,
    is_confined_nginx_posix_path, validate_nginx_vhost_content, validate_nginx_vhost_name,
    validate_output_block,
};

pub const DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB: u16 = 64;
pub const MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB: u16 = 1;
pub const MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB: u16 = 1024;
pub const MAX_NGINX_SERVER_NAMES: usize = 16;
pub const MIN_NGINX_RATE_LIMIT_RPS: u32 = 1;
pub const MAX_NGINX_RATE_LIMIT_RPS: u32 = 100_000;

const fn default_client_max_body_size_mb() -> u16 {
    DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB
}

const fn default_true() -> bool {
    true
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

/// Reserved/local TLDs rejected in public FQDN validation (RFC 2606 / RFC 6761 / internal hosts).
const RESERVED_LOCAL_TLDS: &[&str] = &[
    "localhost",
    "localdomain",
    "local",
    "internal",
    "arpa",
    "invalid",
    "test",
];

/// Validates a strict RFC 1123 public FQDN (`example.com`, `api-1.prod.example.com`) with zero shell metachars,
/// zero whitespace/control chars, no leading `-`, no wildcards, no IP literals, no punycode `xn--`, and no local/reserved TLDs.
pub fn validate_rfc_fqdn(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw.starts_with('-')
        || raw.ends_with('-')
        || raw.starts_with('.')
        || raw.ends_with('.')
        || !raw.contains('.')
        || raw.parse::<IpAddr>().is_ok()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in(format!("invalid FQDN domain '{raw}'")));
    }
    for label in raw.split('.') {
        let b = label.as_bytes();
        if b.is_empty()
            || b.len() > 63
            || !b[0].is_ascii_alphanumeric()
            || !b[b.len() - 1].is_ascii_alphanumeric()
            || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            || label.to_ascii_lowercase().starts_with("xn--")
        {
            return Err(bad_in(format!("invalid DNS label '{label}' in '{raw}'")));
        }
    }
    let tld = raw.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    if tld.len() < 2
        || tld.bytes().all(|b| b.is_ascii_digit())
        || RESERVED_LOCAL_TLDS.contains(&tld.as_str())
    {
        return Err(bad_in(format!(
            "invalid or reserved top-level domain in '{raw}'"
        )));
    }
    Ok(())
}

/// Validates an Nginx `server_name` domain entry (FQDN or single-level wildcard `*.example.com`).
pub fn validate_nginx_server_name(raw: &str) -> Result<(), DomainError> {
    if let Some(rest) = raw.strip_prefix("*.") {
        return validate_rfc_fqdn(rest);
    }
    validate_rfc_fqdn(raw)
}

/// Validates a strict Certbot contact email (`local@fqdn`, no leading `-`, no whitespace/shell metachars).
pub fn validate_certbot_email(raw: &str) -> Result<(), DomainError> {
    if !(3..=254).contains(&raw.len())
        || raw.starts_with('-')
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_in("invalid contact email"));
    }
    let Some((local, domain)) = raw.split_once('@') else {
        return Err(bad_in("contact email must contain '@'"));
    };
    if domain.contains('@') {
        return Err(bad_in("contact email must contain exactly one '@'"));
    }
    let lb = local.as_bytes();
    if lb.is_empty()
        || lb.len() > 64
        || lb[0] == b'.'
        || lb[0] == b'-'
        || lb[lb.len() - 1] == b'.'
        || local.contains("..")
        || !lb
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(bad_in("invalid contact email local part"));
    }
    validate_rfc_fqdn(domain)
}

/// Structured Reverse Proxy Wizard specification whose rendered vhost is guaranteed to pass SEC-P0-1 AST validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxReverseProxySpec {
    pub vhost_filename: String,
    pub server_names: Vec<String>,
    pub upstream_url: String,
    #[serde(default)]
    pub enable_websocket: bool,
    #[serde(default = "default_client_max_body_size_mb")]
    pub client_max_body_size_mb: u16,
    #[serde(default)]
    pub force_https_redirect: bool,
    #[serde(default)]
    pub enable_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_key_path: Option<String>,
    #[serde(default = "default_true")]
    pub extra_security_headers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_rps: Option<u32>,
}

impl NginxReverseProxySpec {
    /// Validates every field fail-closed against Nginx naming, RFC domain, TLS confinement, and proxy SSRF rules.
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_name(&self.vhost_filename)?;
        if self.server_names.is_empty() || self.server_names.len() > MAX_NGINX_SERVER_NAMES {
            return Err(bad_in(format!(
                "server_names must contain 1..={MAX_NGINX_SERVER_NAMES} domains"
            )));
        }
        for name in &self.server_names {
            validate_nginx_server_name(name)?;
        }
        if self.upstream_url.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, ';' | '{' | '}' | '#' | '"' | '\'')
        }) {
            return Err(bad_in("upstream_url contains forbidden characters"));
        }
        super::nginx_validate::validate_proxy_pass_target(&self.upstream_url)?;
        if !(MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB..=MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB)
            .contains(&self.client_max_body_size_mb)
        {
            return Err(bad_in(format!(
                "client_max_body_size_mb must be within {MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB}..={MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB}"
            )));
        }
        if self.force_https_redirect && !self.enable_tls {
            return Err(bad_in("force_https_redirect requires enable_tls=true"));
        }
        if let Some(ref cert) = self.ssl_cert_path
            && !is_confined_nginx_posix_path(cert, ALLOWED_NGINX_CERT_INSPECT_ROOTS)
        {
            return Err(bad_in(
                "ssl_cert_path must be a normalized [A-Za-z0-9._/-] path inside an allowed TLS certificate root",
            ));
        }
        if let Some(ref key) = self.ssl_key_path
            && !is_confined_nginx_posix_path(key, ALLOWED_NGINX_KEY_ROOTS)
        {
            return Err(bad_in(
                "ssl_key_path must be a normalized [A-Za-z0-9._/-] path inside an allowed TLS key root",
            ));
        }
        if self.enable_tls {
            let (cert, key) = self.resolved_tls_paths()?;
            if !is_confined_nginx_posix_path(&cert, ALLOWED_NGINX_CERT_INSPECT_ROOTS) {
                return Err(bad_in(
                    "ssl_cert_path must be a normalized [A-Za-z0-9._/-] path inside an allowed TLS certificate root",
                ));
            }
            if !is_confined_nginx_posix_path(&key, ALLOWED_NGINX_KEY_ROOTS) {
                return Err(bad_in(
                    "ssl_key_path must be a normalized [A-Za-z0-9._/-] path inside an allowed TLS key root",
                ));
            }
        }
        if let Some(rps) = self.rate_limit_rps
            && !(MIN_NGINX_RATE_LIMIT_RPS..=MAX_NGINX_RATE_LIMIT_RPS).contains(&rps)
        {
            return Err(bad_in(format!(
                "rate_limit_rps must be within {MIN_NGINX_RATE_LIMIT_RPS}..={MAX_NGINX_RATE_LIMIT_RPS}"
            )));
        }
        Ok(())
    }

    fn resolved_tls_paths(&self) -> Result<(String, String), DomainError> {
        let primary = self
            .server_names
            .first()
            .ok_or_else(|| bad_in("server_names must not be empty"))?;
        let base_domain = primary.strip_prefix("*.").unwrap_or(primary);
        let cert = self
            .ssl_cert_path
            .clone()
            .unwrap_or_else(|| format!("/etc/letsencrypt/live/{base_domain}/fullchain.pem"));
        let key = self
            .ssl_key_path
            .clone()
            .unwrap_or_else(|| format!("/etc/letsencrypt/live/{base_domain}/privkey.pem"));
        Ok((cert, key))
    }

    fn rate_limit_zone_name(&self) -> String {
        let mut suffix = String::with_capacity(32);
        for b in self.vhost_filename.bytes() {
            if suffix.len() >= 32 {
                break;
            }
            if b.is_ascii_alphanumeric() {
                suffix.push(char::from(b.to_ascii_lowercase()));
            } else {
                suffix.push('_');
            }
        }
        let clean = suffix.trim_matches('_');
        if clean.is_empty() {
            "k8sagents_rl_default".to_owned()
        } else {
            format!("k8sagents_rl_{clean}")
        }
    }

    /// Deterministically renders an Nginx reverse proxy vhost guaranteed to pass SEC-P0-1 AST validation.
    pub fn render_nginx_vhost(&self) -> Result<String, DomainError> {
        self.validate()?;

        let names_joined = self.server_names.join(" ");
        let mut out = String::with_capacity(1024);

        let rl_zone = self.rate_limit_rps.map(|rps| {
            let zone = self.rate_limit_zone_name();
            out.push_str(&format!(
                "limit_req_zone $binary_remote_addr zone={zone}:1m rate={rps}r/s;\n\n"
            ));
            (zone, rps)
        });

        if self.enable_tls && self.force_https_redirect {
            out.push_str("server {\n");
            out.push_str("    listen 80;\n");
            out.push_str("    listen [::]:80;\n");
            out.push_str(&format!("    server_name {names_joined};\n"));
            out.push_str("    return 301 https://$host$request_uri;\n");
            out.push_str("}\n\n");
        }

        out.push_str("server {\n");
        if self.enable_tls {
            out.push_str("    listen 443 ssl http2;\n");
            out.push_str("    listen [::]:443 ssl http2;\n");
        } else {
            out.push_str("    listen 80;\n");
            out.push_str("    listen [::]:80;\n");
        }
        out.push_str(&format!("    server_name {names_joined};\n\n"));

        if self.enable_tls {
            let (cert, key) = self.resolved_tls_paths()?;
            out.push_str(&format!("    ssl_certificate {cert};\n"));
            out.push_str(&format!("    ssl_certificate_key {key};\n"));
            out.push_str("    ssl_protocols TLSv1.2 TLSv1.3;\n");
            out.push_str("    ssl_prefer_server_ciphers on;\n");
            out.push_str("    ssl_session_timeout 1d;\n");
            out.push_str("    ssl_session_cache shared:SSL:10m;\n");
            out.push_str("    ssl_session_tickets off;\n\n");
        }

        out.push_str(&format!(
            "    client_max_body_size {}m;\n",
            self.client_max_body_size_mb
        ));

        if self.extra_security_headers {
            out.push_str("    add_header X-Frame-Options \"SAMEORIGIN\" always;\n");
            out.push_str("    add_header X-Content-Type-Options \"nosniff\" always;\n");
            out.push_str(
                "    add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n",
            );
            if self.enable_tls {
                out.push_str("    add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains\" always;\n");
            }
        }

        out.push_str("\n    location / {\n");
        out.push_str(&format!("        proxy_pass {};\n", self.upstream_url));
        out.push_str("        proxy_http_version 1.1;\n");
        out.push_str("        proxy_set_header Host $host;\n");
        out.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
        out.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
        out.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
        if self.enable_websocket {
            out.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            out.push_str("        proxy_set_header Connection \"upgrade\";\n");
        }
        out.push_str("        proxy_read_timeout 60s;\n");
        out.push_str("        proxy_connect_timeout 5s;\n");
        out.push_str("        proxy_send_timeout 60s;\n");
        out.push_str("        proxy_redirect off;\n");
        if let Some((zone, rps)) = rl_zone {
            let burst = rps.clamp(1, 10_000);
            out.push_str(&format!(
                "        limit_req zone={zone} burst={burst} nodelay;\n"
            ));
            out.push_str("        limit_req_status 429;\n");
        }
        out.push_str("    }\n");
        out.push_str("}\n");

        validate_nginx_vhost_content(&out)?;
        Ok(out)
    }
}

/// Request payload for `AgentCommand::IssueNginxTlsCert` (fail-closed behind `AGENT_ALLOW_CERTBOT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueNginxTlsCertRequest {
    pub domain: String,
    pub email: String,
    #[serde(default)]
    pub staging: bool,
}

impl IssueNginxTlsCertRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_rfc_fqdn(&self.domain)?;
        validate_certbot_email(&self.email)
    }
}

/// Result returned by `AgentCommand::IssueNginxTlsCert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueNginxTlsCertResult {
    pub domain: String,
    pub cert_path: String,
    pub key_path: String,
    pub output: String,
    pub renewed: bool,
}

impl IssueNginxTlsCertResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_rfc_fqdn(&self.domain)?;
        if !is_confined_nginx_posix_path(&self.cert_path, ALLOWED_NGINX_CERT_INSPECT_ROOTS) {
            return Err(bad_in(
                "cert_path must be a normalized path inside an allowed TLS certificate root",
            ));
        }
        if !is_confined_nginx_posix_path(&self.key_path, ALLOWED_NGINX_KEY_ROOTS) {
            return Err(bad_in(
                "key_path must be a normalized path inside an allowed TLS key root",
            ));
        }
        validate_output_block("output", &self.output)?;
        check_sysops_json_frame_bound(self)
    }
}
