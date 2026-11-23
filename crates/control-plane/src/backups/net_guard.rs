//! SSRF IP/domain allowlisting and S3/`local_nfs` artifact URI containment guards.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path};

use common::{BackupDestKind, ErrorCode};

use crate::error::AppError;

pub(crate) fn check_ip_public(ip: IpAddr) -> Result<(), AppError> {
    let blocked = match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    };
    if blocked {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 auditor resolved IP is private/loopback/link-local",
        ));
    }
    Ok(())
}

const fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segs = ip.segments();
    if (segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1))
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0])
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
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
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("s3://")
        .ok_or_else(|| AppError::new(ErrorCode::InvalidInput, "S3 URI must start with s3://"))?;
    if rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains(':')
        || rest.contains('\0')
        || rest.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 URI contains forbidden query, fragment, port, userinfo, or control bytes",
        ));
    }
    let (bucket, key_raw) = rest.split_once('/').unwrap_or((rest, ""));
    let b = bucket.as_bytes();
    let valid_bucket = (3..=63).contains(&b.len())
        && !bucket.contains("..")
        && b.first()
            .is_some_and(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        && b.last()
            .is_some_and(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'));
    if !valid_bucket {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 bucket name is invalid",
        ));
    }
    let key = key_raw.trim_matches('/');
    if key.split('/').any(|seg| seg == "..") || (require_key && key.is_empty()) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "S3 URI object key is empty or contains '..'",
        ));
    }
    Ok((bucket.to_owned(), key.to_owned()))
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
