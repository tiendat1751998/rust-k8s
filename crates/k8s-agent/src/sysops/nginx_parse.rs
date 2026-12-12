//! Pure Nginx version/directive parser and public-PEM-only X.509 SSL certificate health scanner.

use std::fs::{self, File};
use std::io::Read;
#[cfg(any(test, feature = "test-support"))]
use std::path::Component;
use std::path::Path;

use chrono::{DateTime, Utc};
use common::{
    ALLOWED_NGINX_CERT_CANONICAL_ROOTS, ALLOWED_NGINX_CERT_INSPECT_ROOTS, InStreamRedactor,
    NginxCertHealthStatus, NginxCertStatusDto, inspect_pem_certificates,
    is_confined_nginx_posix_path,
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
    pub access_log_paths: Vec<String>,
    pub error_log_paths: Vec<String>,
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
                "access_log" | "error_log" => {
                    let log_target = args[0].trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                    let lower = log_target.to_ascii_lowercase();
                    if !log_target.is_empty()
                        && lower != "off"
                        && !lower.starts_with("syslog:")
                        && !log_target.contains('$')
                    {
                        let sanitized = sanitize_single_line(log_target, 512);
                        let dest = if directive == "access_log" {
                            &mut out.access_log_paths
                        } else {
                            &mut out.error_log_paths
                        };
                        if !sanitized.is_empty()
                            && dest.len() < 8
                            && !dest.iter().any(|p| p == &sanitized)
                        {
                            dest.push(sanitized);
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
    let mut prev_delim = true;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            prev_delim = false;
            continue;
        }
        if ch == '\\' && (in_single || in_double) {
            escaped = true;
            prev_delim = false;
            continue;
        }
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                prev_delim = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_delim = false;
            }
            '#' if !in_single && !in_double && prev_delim => return &line[..idx],
            c if !in_single
                && !in_double
                && (c.is_ascii_whitespace() || matches!(c, ';' | '{' | '}')) =>
            {
                prev_delim = true;
            }
            _ => {
                prev_delim = false;
            }
        }
    }
    line
}

/// Filters `nginx -t` stderr/stdout so only lines referencing the staged target vhost path
/// (or its `sites-enabled` link) or standard `nginx: configuration file ... (syntax is ok|test is successful|test failed)`
/// summary lines pass through, dropping any non-vhost file diagnostics.
pub fn filter_nginx_test_stderr(
    raw: &str,
    staged_target_path: &Path,
    enabled_path: Option<&Path>,
) -> String {
    let mut allowed_needles: Vec<String> = Vec::new();
    for p in std::iter::once(staged_target_path).chain(enabled_path) {
        let s = p.to_string_lossy().into_owned();
        if !s.is_empty() {
            let slash = s.replace('\\', "/");
            if !allowed_needles.contains(&s) {
                allowed_needles.push(s);
            }
            if !allowed_needles.contains(&slash) {
                allowed_needles.push(slash);
            }
        }
        if let Ok(canon) = fs::canonicalize(p) {
            let cs = canon.to_string_lossy().into_owned();
            if !cs.is_empty() && !allowed_needles.contains(&cs) {
                allowed_needles.push(cs);
            }
        }
    }

    let mut kept = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_std_summary = (trimmed.starts_with("nginx: configuration file ")
            || trimmed.starts_with("nginx: the configuration file "))
            && (trimmed.ends_with(" syntax is ok")
                || trimmed.ends_with(" test is successful")
                || trimmed.ends_with(" test failed"));
        let refs_staged = allowed_needles
            .iter()
            .any(|needle| trimmed.contains(needle));
        if is_std_summary || refs_staged {
            kept.push(line);
        }
    }

    if kept.is_empty() && !raw.trim().is_empty() {
        "nginx -t failed (non-vhost diagnostic lines redacted)".to_owned()
    } else {
        kept.join("\n")
    }
}

/// Inspects a public PEM certificate referenced by `ssl_certificate` via `common::inspect_pem_certificates`,
/// strictly jailed to [`ALLOWED_NGINX_CERT_INSPECT_ROOTS`] / [`ALLOWED_NGINX_CERT_CANONICAL_ROOTS`]
/// with TOCTOU-safe `O_NOFOLLOW` open on Unix and uniform `Invalid` on out-of-root/error (zero existence oracle).
pub fn inspect_ssl_cert_pem_path(cert_path: &str, now: DateTime<Utc>) -> NginxCertStatusDto {
    let clean_path = sanitize_single_line(cert_path, 512);
    if !is_confined_nginx_posix_path(cert_path, ALLOWED_NGINX_CERT_INSPECT_ROOTS) {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }
    inspect_ssl_cert_canonical_jailed(cert_path, clean_path, now, &[], true)
}

/// Test-only helper permitting injectable lexical and canonical certificate root directories
/// so tempdir integration tests can verify symlink confinement and ephemeral `rcgen` certs on Unix & Windows.
#[cfg(any(test, feature = "test-support"))]
pub fn inspect_ssl_cert_pem_path_in_roots(
    cert_path: &str,
    now: DateTime<Utc>,
    lexical_roots: &[&Path],
    canonical_roots: &[&Path],
) -> NginxCertStatusDto {
    let clean_path = sanitize_single_line(cert_path, 512);
    if cert_path.is_empty()
        || cert_path.contains('\0')
        || cert_path.chars().any(char::is_control)
        || cert_path.split(['/', '\\']).any(|seg| seg == "..")
    {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }
    let path = Path::new(cert_path);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }
    let in_lexical = lexical_roots
        .iter()
        .any(|root| path.starts_with(root) && path != *root);
    if !in_lexical {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }
    inspect_ssl_cert_canonical_jailed(cert_path, clean_path, now, canonical_roots, false)
}

fn inspect_ssl_cert_canonical_jailed(
    cert_path: &str,
    clean_path: String,
    now: DateTime<Utc>,
    canonical_roots: &[&Path],
    strict_posix_canonical: bool,
) -> NginxCertStatusDto {
    let Ok(canonical) = fs::canonicalize(Path::new(cert_path)) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };

    let in_canonical_root = if strict_posix_canonical {
        canonical.to_str().is_some_and(|cstr| {
            ALLOWED_NGINX_CERT_CANONICAL_ROOTS
                .iter()
                .any(|root| cstr.starts_with(root) && cstr.len() > root.len())
        })
    } else {
        canonical_roots.iter().any(|root| {
            let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            canonical.starts_with(&resolved_root) && canonical != resolved_root
        })
    };
    if !in_canonical_root {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let Ok(fd) = rustix::fs::open(
            &canonical,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) else {
            return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
        };
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = {
        let Ok(lmeta) = fs::symlink_metadata(&canonical) else {
            return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
        };
        if lmeta.file_type().is_symlink() || !lmeta.is_file() || lmeta.len() > NGINX_CERT_MAX_BYTES
        {
            return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
        }
        let Ok(f) = File::open(&canonical) else {
            return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
        };
        f
    };

    let Ok(meta) = file.metadata() else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    if !meta.is_file() || meta.len() > NGINX_CERT_MAX_BYTES {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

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
