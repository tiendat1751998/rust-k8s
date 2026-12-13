//! Pure API-boundary validators for backup policy targets, destinations, Docker volumes, and `X25519` keys.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use common::{BackupDestKind, BackupDriver, ErrorCode};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AppError;

/// Validates a Docker named volume identifier (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`, no `..`).
pub fn validate_docker_volume_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 128
        && !trimmed.contains("..")
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !valid {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "docker_volume_name must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$ without '..'",
        ));
    }
    Ok(trimmed.to_owned())
}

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

fn has_shell_metacharacters(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            ';' | '&'
                | '|'
                | '$'
                | '`'
                | '<'
                | '>'
                | '('
                | ')'
                | '{'
                | '}'
                | '*'
                | '?'
                | '\''
                | '"'
        )
    })
}

fn is_valid_host_abs_path(path: &str) -> bool {
    if path.starts_with('/') {
        return true;
    }
    #[cfg(windows)]
    {
        if std::path::Path::new(path).is_absolute() {
            return true;
        }
    }
    false
}

fn validate_container_name(container: &str) -> Result<(), AppError> {
    if container.is_empty()
        || container.len() > 128
        || container.starts_with('-')
        || container.starts_with('.')
        || container.contains("..")
        || !container
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "docker container name must be 1..=128 valid identifier characters",
        ));
    }
    Ok(())
}

fn validate_systemd_unit(unit: &str) -> Result<(), AppError> {
    if unit.is_empty()
        || unit.len() > 128
        || unit.starts_with('-')
        || unit.starts_with('.')
        || unit.contains("..")
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "systemd unit name must be 1..=128 valid unit characters",
        ));
    }
    Ok(())
}

fn validate_db_identifier(driver: BackupDriver, db: &str) -> Result<(), AppError> {
    if db.is_empty()
        || db.len() > 256
        || db.starts_with('-')
        || db.contains("://")
        || db.contains("..")
        || !db
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "{} database target must be a valid database name or docker:<container>/<db> (use secret_ref env:VAR for DSN)",
                driver.as_str()
            ),
        ));
    }
    Ok(())
}

pub fn validate_target_path_or_db(driver: BackupDriver, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || has_shell_metacharacters(trimmed)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_path_or_db must be a non-empty valid identifier or path without shell metacharacters",
        ));
    }
    match driver {
        BackupDriver::Postgres | BackupDriver::Mysql | BackupDriver::Mongodb => {
            if let Some(rest) = trimmed.strip_prefix("docker:") {
                let (container, db) = rest.split_once('/').ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "docker target must use format docker:<container>/<database>",
                    )
                })?;
                validate_container_name(container)?;
                validate_db_identifier(driver, db)?;
            } else {
                validate_db_identifier(driver, trimmed)?;
            }
        }
        BackupDriver::VolumeDir => {
            if trimmed.starts_with("docker:") || trimmed.contains("://") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must be an absolute host directory path",
                ));
            }
            if !is_valid_host_abs_path(trimmed) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must be an absolute directory path",
                ));
            }
            if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must not contain '..' path traversal",
                ));
            }
            if is_forbidden_system_dir(trimmed) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "volume_dir target_path_or_db must not target protected system directories (/etc, /usr, /bin, /sbin, /boot, /root, /proc, /sys)",
                ));
            }
        }
        BackupDriver::Valkey => {
            if trimmed.contains("://")
                || trimmed.chars().any(char::is_whitespace)
                || trimmed.split(['/', '\\']).any(|seg| seg == "..")
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "valkey target_path_or_db must not contain URLs, whitespace, or '..' traversal",
                ));
            }
            if let Some(rest) = trimmed.strip_prefix("docker:") {
                let (container, rdb_path) = rest.split_once(':').ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "valkey docker target must use format docker:<container>:</abs/dump.rdb>",
                    )
                })?;
                validate_container_name(container)?;
                if !rdb_path.starts_with('/') || rdb_path.contains('\\') {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "valkey docker RDB path must start with '/'",
                    ));
                }
                if is_forbidden_system_dir(rdb_path) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "valkey docker RDB path must not target protected system directories",
                    ));
                }
            } else if let Some(rest) = trimmed.strip_prefix("systemd:") {
                let (unit, host_path) = rest.split_once(':').ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "valkey systemd target must use format systemd:<unit>:<abs_path>",
                    )
                })?;
                validate_systemd_unit(unit)?;
                if !is_valid_host_abs_path(host_path) || is_forbidden_system_dir(host_path) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "valkey systemd target path must be an allowed absolute RDB path",
                    ));
                }
            } else if !is_valid_host_abs_path(trimmed) || is_forbidden_system_dir(trimmed) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "valkey target_path_or_db must be an allowed absolute RDB path",
                ));
            }
        }
        BackupDriver::Etcd => {
            if trimmed.chars().any(char::is_whitespace) || trimmed.contains("..") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "etcd target_path_or_db must be a clean https:// endpoint URL",
                ));
            }
            let parsed = url::Url::parse(trimmed).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "etcd target_path_or_db must be a valid https:// endpoint URL",
                )
            })?;
            if parsed.scheme() != "https"
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.query().is_some()
                || parsed.fragment().is_some()
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "etcd target_path_or_db must use https:// without credentials, query, or fragment",
                ));
            }
            if parsed.port() == Some(0) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "etcd target_path_or_db port must be between 1 and 65535",
                ));
            }
            let allowed_ip = |ip: std::net::IpAddr| -> bool {
                match ip {
                    std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
                    std::net::IpAddr::V6(v6) => {
                        v6.is_loopback()
                            || v6
                                .to_ipv4_mapped()
                                .is_some_and(|v4| v4.is_loopback() || v4.is_private())
                    }
                }
            };
            // Strict parity with k8s-agent `config/etcd_backup.rs::is_allowed_etcd_host`:
            // allow ONLY exact `localhost` or loopback/RFC1918 IPv4 / `::1` / IPv4-mapped IPv6.
            let host_allowed = match parsed.host() {
                Some(url::Host::Ipv4(v4)) => allowed_ip(std::net::IpAddr::V4(v4)),
                Some(url::Host::Ipv6(v6)) => allowed_ip(std::net::IpAddr::V6(v6)),
                Some(url::Host::Domain(dom)) => {
                    if dom.eq_ignore_ascii_case("localhost") {
                        true
                    } else if let Ok(ip) = dom.parse::<std::net::IpAddr>() {
                        allowed_ip(ip)
                    } else {
                        false
                    }
                }
                None => false,
            };
            if !host_allowed {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "etcd target_path_or_db host must be localhost, loopback (127.0.0.0/8, ::1), or an RFC1918 private IPv4 address",
                ));
            }
        }
    }
    Ok(trimmed.to_owned())
}

fn is_forbidden_system_dir(raw: &str) -> bool {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let without_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };
    let mut segs = without_drive
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".");
    let Some(first) = segs.next() else {
        return true;
    };
    let lower = first.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "etc"
            | "usr"
            | "bin"
            | "sbin"
            | "boot"
            | "root"
            | "proc"
            | "sys"
            | "dev"
            | "lib"
            | "lib64"
            | "run"
            | "windows"
    ) {
        return true;
    }
    lower == "var"
        && segs
            .next()
            .is_some_and(|second| second.eq_ignore_ascii_case("run"))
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
        BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
            let rest = trimmed.strip_prefix("s3://").ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "s3 dest_uri must start with s3://")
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
                    "s3 dest_uri bucket name is invalid",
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
            if is_forbidden_system_dir(trimmed) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "local_nfs dest_uri must not target root or protected system directories",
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

    let decoded = Zeroizing::new(
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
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
        },
    );

    if decoded.len() != 32 {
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
