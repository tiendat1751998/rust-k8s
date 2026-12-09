//! Pure Nginx version/directive parser and public-PEM-only X.509 SSL certificate health scanner.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use chrono::{DateTime, Utc};
use common::{
    InStreamRedactor, NginxCertHealthStatus, NginxCertStatusDto, inspect_pem_certificates,
};

use crate::config::sysops::{NGINX_CERT_CRITICAL_DAYS, NGINX_CERT_MAX_BYTES, NGINX_CERT_WARN_DAYS};

use super::sanitize_single_line;

/// Parsed non-secret directive summary extracted from a single Nginx vhost file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedNginxDirectives {
    pub server_names: Vec<String>,
    pub listens: Vec<String>,
    pub proxy_passes: Vec<String>,
    pub ssl_cert_paths: Vec<String>,
}

/// Parses `nginx version: nginx/1.24.0 (...)` from `nginx -v` stderr.
pub fn parse_nginx_version(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nginx version:") {
            let v = sanitize_single_line(rest, 256);
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Parses `server_name`, `listen`, scrubbed `proxy_pass`, and public `ssl_certificate` paths (NEVER `ssl_certificate_key`!).
pub fn parse_nginx_vhost_directives(content: &str) -> ParsedNginxDirectives {
    let mut out = ParsedNginxDirectives::default();

    for raw_line in content.lines() {
        let stripped = strip_nginx_comment(raw_line);
        for stmt in stripped.split([';', '{', '}']) {
            let tokens: Vec<&str> = stmt.split_whitespace().collect();
            if tokens.len() < 2 {
                continue;
            }
            let directive = tokens[0];
            let args = &tokens[1..];
            match directive {
                "server_name" => {
                    for &tok in args {
                        let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                        if !clean.is_empty() && out.server_names.len() < 32 {
                            let sanitized = sanitize_single_line(clean, 256);
                            if !sanitized.is_empty()
                                && !out.server_names.iter().any(|s| s == &sanitized)
                            {
                                out.server_names.push(sanitized);
                            }
                        }
                    }
                }
                "listen" => {
                    let joined = args
                        .iter()
                        .map(|t| t.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}')))
                        .filter(|t| !t.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !joined.is_empty() && out.listens.len() < 16 {
                        let sanitized = sanitize_single_line(&joined, 128);
                        if !sanitized.is_empty() && !out.listens.iter().any(|l| l == &sanitized) {
                            out.listens.push(sanitized);
                        }
                    }
                }
                "proxy_pass" => {
                    let target = args[0].trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                    if !target.is_empty() && out.proxy_passes.len() < 32 {
                        let scrubbed = InStreamRedactor::redact_str(target);
                        let cleaned = sanitize_single_line(&scrubbed, 256);
                        if !cleaned.is_empty() && !out.proxy_passes.iter().any(|p| p == &cleaned) {
                            out.proxy_passes.push(cleaned);
                        }
                    }
                }
                "ssl_certificate" => {
                    // Strictly `ssl_certificate` ONLY — NEVER `ssl_certificate_key`.
                    let cert_path = args[0].trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                    if !cert_path.is_empty() && out.ssl_cert_paths.len() < 8 {
                        let sanitized = sanitize_single_line(cert_path, 512);
                        if !sanitized.is_empty()
                            && !out.ssl_cert_paths.iter().any(|p| p == &sanitized)
                        {
                            out.ssl_cert_paths.push(sanitized);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    out
}

fn strip_nginx_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Inspects a public PEM certificate referenced by `ssl_certificate` via `common::inspect_pem_certificates`,
/// refusing any file containing private key material or exceeding `64 KiB`.
pub fn inspect_ssl_cert_pem_path(cert_path: &str, now: DateTime<Utc>) -> NginxCertStatusDto {
    let clean_path = sanitize_single_line(cert_path, 512);
    let path = Path::new(cert_path);
    let abs_ok = cert_path.starts_with('/') || path.is_absolute();
    if !abs_ok || cert_path.contains('\0') || cert_path.split(['/', '\\']).any(|seg| seg == "..") {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return invalid_cert_dto(clean_path, NginxCertHealthStatus::Missing);
        }
        Err(_) => return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid),
    };
    if !meta.is_file() || meta.len() > NGINX_CERT_MAX_BYTES {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    let Ok(file) = File::open(path) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    let mut buf = Vec::new();
    if file
        .take(NGINX_CERT_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > NGINX_CERT_MAX_BYTES
    {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }
    // Never inspect files that contain private key material.
    let pem_text = String::from_utf8_lossy(&buf);
    if pem_text.contains("PRIVATE KEY-----") {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    let Ok(certs) = inspect_pem_certificates(&buf) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    let Some(leaf) = certs.into_iter().min_by_key(|c| c.not_after) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    let days = (leaf.not_after - now).num_seconds().div_euclid(86_400);
    let health = if days < 0 {
        NginxCertHealthStatus::Expired
    } else if days <= NGINX_CERT_CRITICAL_DAYS {
        NginxCertHealthStatus::Critical
    } else if days <= NGINX_CERT_WARN_DAYS {
        NginxCertHealthStatus::ExpiringSoon
    } else {
        NginxCertHealthStatus::Ok
    };

    NginxCertStatusDto {
        cert_path: clean_path,
        subject: Some(sanitize_single_line(&leaf.subject, 512)),
        not_after: Some(leaf.not_after),
        days_remaining: Some(days),
        status: health,
    }
}

fn invalid_cert_dto(cert_path: String, status: NginxCertHealthStatus) -> NginxCertStatusDto {
    NginxCertStatusDto {
        cert_path,
        subject: None,
        not_after: None,
        days_remaining: None,
        status,
    }
}
