//! SSRF IP/domain allowlisting and S3/`local_nfs` artifact URI containment guards.

use std::net::IpAddr;
use std::path::{Component, Path};

use common::ssrf::is_ssrf_blocked_ip;
use common::{BackupDestKind, ErrorCode};
use reqwest::Url;
use subtle::ConstantTimeEq;

use crate::backups::s3_auditor::{BACKUP_HEADER_LEN, ENVELOPE_MAGIC, EXPECTED_CHUNK_SIZE};
use crate::error::AppError;

pub(crate) fn check_ip_public(ip: IpAddr) -> Result<(), AppError> {
    if is_ssrf_blocked_ip(ip, &[]) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor resolved IP is private/loopback/link-local",
        ));
    }
    Ok(())
}

pub(crate) fn is_blocked_domain(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
}

/// Strictly parses `s3://bucket/key`, rejecting forbidden characters and invalid bucket names.
pub fn parse_strict_s3_uri(raw: &str, require_key: bool) -> Result<(String, String), AppError> {
    common::parse_s3_uri_parts(raw, require_key)
        .map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))
}

/// Verifies `artifact_uri` is safely contained within `dest_uri` for `dest_kind`.
pub fn validate_contained_artifact_uri(
    dest_kind: BackupDestKind,
    dest_uri: &str,
    artifact_uri: &str,
) -> Result<(), AppError> {
    let art = artifact_uri.trim();
    if art.is_empty()
        || art.contains('\0')
        || art.contains('?')
        || art.contains('#')
        || art.contains('@')
        || art.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "artifact_uri contains forbidden characters",
        ));
    }
    match dest_kind {
        BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
            let (p_bucket, p_prefix) = parse_strict_s3_uri(dest_uri, false)?;
            let (a_bucket, a_key) = parse_strict_s3_uri(art, true)?;
            if a_bucket != p_bucket {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "artifact_uri bucket escapes policy dest_uri bucket",
                ));
            }
            if !p_prefix.is_empty()
                && a_key != p_prefix
                && !a_key.starts_with(&format!("{p_prefix}/"))
            {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "artifact_uri prefix escapes policy dest_uri prefix",
                ));
            }
            Ok(())
        }
        BackupDestKind::LocalNfs => {
            if art.contains("://") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "local_nfs artifact_uri must not use a URL scheme",
                ));
            }
            let base = Path::new(dest_uri.trim());
            let target = Path::new(art);
            if base.components().any(|c| matches!(c, Component::ParentDir))
                || target
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "local_nfs path must not contain '..'",
                ));
            }
            if !target.starts_with(base) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "local_nfs artifact_uri escapes policy dest_uri",
                ));
            }
            Ok(())
        }
    }
}

pub(crate) fn verify_k8sbk1_header(
    bytes: &[u8],
    expected_recipient_pubkey: &[u8; 32],
) -> Result<(), AppError> {
    if bytes.len() < BACKUP_HEADER_LEN || &bytes[0..8] != ENVELOPE_MAGIC {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "invalid or missing K8SBK1 backup envelope header",
        ));
    }
    if bytes[9..12] != [0, 0, 0] || !matches!(bytes[8], 0..=2) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "corrupted backup envelope codec/reserved flags",
        ));
    }
    let chunk_size = u32::from_be_bytes([bytes[148], bytes[149], bytes[150], bytes[151]]);
    if chunk_size != EXPECTED_CHUNK_SIZE {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "unexpected backup envelope chunk size",
        ));
    }
    if !bool::from(bytes[44..76].ct_eq(expected_recipient_pubkey)) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup header X25519 recipient public key mismatch",
        ));
    }
    Ok(())
}

pub(crate) fn verify_sha256_ct(expected_hex: &str, actual_hex: &str) -> Result<(), AppError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !bool::from(expected.as_bytes().ct_eq(actual_hex.as_bytes())) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup artifact SHA-256 manifest mismatch",
        ));
    }
    Ok(())
}

pub(crate) fn validate_auditor_endpoint(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<Url, AppError> {
    let url = Url::parse(raw)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid S3 auditor endpoint URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint URL must not contain embedded credentials",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() || raw.contains('?') || raw.contains('#') {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint URL must not contain query or fragment",
        ));
    }
    if allow_insecure_http {
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "S3 auditor endpoint scheme must be http or https",
            ));
        }
        return Ok(url);
    }
    if url.scheme() != "https" {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint must use https://",
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        AppError::new(ErrorCode::InvalidInput, "S3 auditor endpoint missing host")
    })?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        check_ip_public(ip)?;
    } else if is_blocked_domain(host) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor endpoint domain is blocked by SSRF guard",
        ));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::validate_auditor_endpoint;

    #[test]
    fn rejects_query_fragment_and_userinfo_in_auditor_endpoint() {
        assert!(validate_auditor_endpoint("https://s3.example.com?foo=bar", false).is_err());
        assert!(validate_auditor_endpoint("https://s3.example.com#frag", false).is_err());
        assert!(validate_auditor_endpoint("https://user:pass@s3.example.com", false).is_err());
        assert!(validate_auditor_endpoint("https://s3.example.com/custom", false).is_ok());
    }
}
