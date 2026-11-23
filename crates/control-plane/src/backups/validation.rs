//! Boundary input validators, `X25519` key parsers, and 5-field UTC cron schedule evaluator.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use common::{BackupDestKind, BackupDriver, ErrorCode};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AppError;

pub fn validate_policy_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 || trimmed.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "policy name must be 1..=120 non-control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_target_path_or_db(driver: BackupDriver, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_path_or_db must be a non-empty valid identifier or path",
        ));
    }
    match driver {
        BackupDriver::Postgres => {
            if trimmed.starts_with('-')
                || trimmed.contains("://")
                || trimmed
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "postgres target_path_or_db must be a database name (use secret_ref env:VAR for DSN)",
                ));
            }
        }
        BackupDriver::VolumeDir => {
            if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must not contain '..' path traversal",
                ));
            }
        }
    }
    Ok(trimmed.to_owned())
}

pub fn validate_dest_uri(dest_kind: BackupDestKind, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "dest_uri must be a non-empty destination URI or path",
        ));
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "dest_uri must not contain '..' segments",
        ));
    }
    match dest_kind {
        BackupDestKind::S3Worm => {
            let rest = trimmed.strip_prefix("s3://").ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "s3_worm dest_uri must start with s3://",
                )
            })?;
            let (bucket, _) = rest.split_once('/').unwrap_or((rest, ""));
            if bucket.len() < 3
                || bucket.len() > 63
                || !bucket
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "s3_worm dest_uri bucket name is invalid",
                ));
            }
        }
        BackupDestKind::LocalNfs => {
            if trimmed.contains("://") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "local_nfs dest_uri must be a filesystem directory path, not a URL",
                ));
            }
        }
    }
    Ok(trimmed.to_owned())
}

/// Validates a recipient `X25519` public key (rejects PEM private keys) and returns canonical hex.
pub fn validate_x25519_public_key(raw: &str) -> Result<String, AppError> {
    let bytes = parse_x25519_key_b32(raw, "x25519_public_key")?;
    Ok(hex::encode(*bytes))
}

/// Decodes a 32-byte `X25519` key from 64-char hex or base64 into `Zeroizing<[u8; 32]>`.
pub fn parse_x25519_key_b32(raw: &str, field_name: &str) -> Result<Zeroizing<[u8; 32]>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("BEGIN")
        || trimmed.contains("PRIVATE KEY")
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must be a raw 32-byte hex or base64 X25519 key"),
        ));
    }

    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|_| {
            AppError::new(ErrorCode::InvalidInput, format!("invalid hex {field_name}"))
        })?
    } else if let Ok(bytes) = B64_STD.decode(trimmed) {
        bytes
    } else {
        B64_URL.decode(trimmed).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("{field_name} must be 32-byte hex or base64"),
            )
        })?
    };

    if decoded.len() != 32 {
        let mut wiped = decoded;
        wiped.iter_mut().for_each(|b| *b = 0);
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must decode to exactly 32 bytes"),
        ));
    }

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    let zeros = [0u8; 32];
    if bool::from(out.ct_eq(&zeros)) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("{field_name} must not be all-zero"),
        ));
    }
    Ok(out)
}

/// Parsed 5-field UTC cron schedule (`minute hour dom month dow`).
#[derive(Debug, Clone)]
pub struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    dom: [bool; 32],
    dom_wildcard: bool,
    month: [bool; 13],
    dow: [bool; 7],
    dow_wildcard: bool,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, AppError> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cron_expr must have exactly 5 whitespace-separated fields",
            ));
        }

        let mut minutes = [false; 60];
        let _min_wild = parse_cron_field(parts[0], 0, 59, &mut minutes)?;
        let mut hours = [false; 24];
        let _hour_wild = parse_cron_field(parts[1], 0, 23, &mut hours)?;
        let mut dom = [false; 32];
        let dom_wildcard = parse_cron_field(parts[2], 1, 31, &mut dom)?;
        let mut month = [false; 13];
        let _month_wild = parse_cron_field(parts[3], 1, 12, &mut month)?;
        let mut dow_raw = [false; 8];
        let dow_wildcard = parse_cron_field(parts[4], 0, 7, &mut dow_raw)?;
        let mut dow = [false; 7];
        dow.copy_from_slice(&dow_raw[..7]);
        dow[0] |= dow_raw[7];

        Ok(Self {
            minutes,
            hours,
            dom,
            dom_wildcard,
            month,
            dow,
            dow_wildcard,
        })
    }

    pub fn next_after(&self, after: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
        let mut cur = after
            .with_second(0)
            .and_then(|dt| dt.with_nanosecond(0))
            .unwrap_or(after)
            + Duration::minutes(1);

        for _day_step in 0..1500 {
            let m = cur.month() as usize;
            let d = cur.day() as usize;
            let wd = cur.weekday().num_days_from_sunday() as usize;
            let day_ok = self.month[m]
                && if !self.dom_wildcard && !self.dow_wildcard {
                    self.dom[d] || self.dow[wd]
                } else {
                    self.dom[d] && self.dow[wd]
                };

            if day_ok {
                let start_h = cur.hour() as usize;
                let mut start_min = cur.minute() as usize;
                for h in start_h..24 {
                    if !self.hours[h] {
                        start_min = 0;
                        continue;
                    }
                    for (min, &enabled) in self.minutes.iter().enumerate().skip(start_min) {
                        if enabled {
                            return cur
                                .date_naive()
                                .and_hms_opt(h as u32, min as u32, 0)
                                .map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc))
                                .ok_or_else(|| {
                                    AppError::new(ErrorCode::InternalError, "cron time overflow")
                                });
                        }
                    }
                    start_min = 0;
                }
            }

            cur = (cur + Duration::days(1))
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc))
                .ok_or_else(|| AppError::new(ErrorCode::InternalError, "cron calendar overflow"))?;
        }

        Err(AppError::new(
            ErrorCode::InvalidInput,
            "cron_expr does not fire within 1500 days",
        ))
    }
}

fn parse_cron_field(
    field: &str,
    min: usize,
    max: usize,
    out: &mut [bool],
) -> Result<bool, AppError> {
    let trimmed = field.trim();
    if trimmed == "*" {
        out[min..=max].fill(true);
        return Ok(true);
    }

    for part in trimmed.split(',') {
        let (range_str, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step = s.parse::<usize>().map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "invalid cron step value")
                })?;
                if step == 0 {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "cron step must be >= 1",
                    ));
                }
                (r, step)
            }
            None => (part, 1),
        };

        let (start, end) = if range_str == "*" {
            (min, max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let start = parse_cron_num(a, min, max)?;
            let end = parse_cron_num(b, min, max)?;
            if start > end {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron range start exceeds end",
                ));
            }
            (start, end)
        } else {
            let val = parse_cron_num(range_str, min, max)?;
            (val, val)
        };

        let mut cur = start;
        while cur <= end {
            out[cur] = true;
            cur += step;
        }
    }

    if !out[min..=max].iter().any(|&v| v) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cron field selects no valid values",
        ));
    }
    Ok(false)
}

fn parse_cron_num(raw: &str, min: usize, max: usize) -> Result<usize, AppError> {
    let v = raw
        .parse::<usize>()
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid cron numeric field"))?;
    if v < min || v > max {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("cron value {v} out of range {min}..={max}"),
        ));
    }
    Ok(v)
}

pub fn validate_cron_expr(raw: &str) -> Result<CronSchedule, AppError> {
    CronSchedule::parse(raw)
}

pub fn next_cron_after(raw: &str, after: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
    CronSchedule::parse(raw)?.next_after(after)
}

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
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

pub(crate) fn is_blocked_domain(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
}
