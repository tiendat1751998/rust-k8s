use common::{ErrorCode, ValidatedUnitName};

const SYSTEMD_UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".socket",
    ".timer",
    ".mount",
    ".automount",
    ".path",
    ".target",
    ".slice",
    ".scope",
    ".swap",
    ".device",
];

const PERMANENT_DENYLIST: &[&str] = &[
    "k8s-agent",
    "sshd",
    "ssh",
    "openssh",
    "openssh-server",
    "dbus",
    "reboot",
    "poweroff",
    "shutdown",
    "halt",
];

pub(super) fn strip_systemd_type(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains('/') || lower.contains('\\') || lower.contains("..") {
        return None;
    }
    let without_type = SYSTEMD_UNIT_SUFFIXES
        .iter()
        .find_map(|suffix| lower.strip_suffix(suffix))
        .unwrap_or(lower.as_str())
        .trim();
    if without_type.is_empty() {
        return None;
    }
    Some(without_type.to_owned())
}

pub(super) fn normalize_unit_stem(raw: &str) -> Option<String> {
    let without_type = strip_systemd_type(raw)?;
    let stem = without_type
        .split('@')
        .next()
        .unwrap_or(&without_type)
        .trim();
    if stem.is_empty() {
        return None;
    }
    Some(stem.to_owned())
}

/// Enforces permanent denylist (`k8s-agent`, `sshd`, `ssh`, `openssh*`, `dbus`, reboot/power units,
/// and `systemd-*`) across all unit types and template instances, plus optional allowlist.
pub fn validate_systemd_unit_policy(
    unit: &ValidatedUnitName,
    allowed_units: &[String],
) -> Result<(), (ErrorCode, String)> {
    let Some(unit_without_type) = strip_systemd_type(unit.as_str()) else {
        return Err((
            ErrorCode::InvalidInput,
            format!("invalid systemd unit name `{}`", unit.as_str()),
        ));
    };
    let Some(denylist_stem) = normalize_unit_stem(unit.as_str()) else {
        return Err((
            ErrorCode::InvalidInput,
            format!("invalid systemd unit name `{}`", unit.as_str()),
        ));
    };
    if PERMANENT_DENYLIST.contains(&denylist_stem.as_str()) || denylist_stem.starts_with("systemd-")
    {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "systemd operations on `{}` are permanently forbidden",
                unit.as_str()
            ),
        ));
    }
    if !allowed_units.is_empty()
        && !allowed_units.iter().any(|allowed| {
            let Some(allowed_norm) = strip_systemd_type(allowed) else {
                return false;
            };
            allowed_norm == unit_without_type
                || (allowed_norm.ends_with('@') && unit_without_type.starts_with(&allowed_norm))
        })
    {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "systemd unit `{}` is not listed in AGENT_ALLOWED_SYSTEMD_UNITS",
                unit.as_str()
            ),
        ));
    }
    Ok(())
}
