//! SSRF IP/domain allowlisting and S3/`local_nfs` artifact URI containment guards.

use std::net::IpAddr;
use std::path::{Component, Path};

use common::ssrf::is_ssrf_blocked_ip;
use common::{BackupDestKind, ErrorCode};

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
        BackupDestKind::S3Worm => {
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
