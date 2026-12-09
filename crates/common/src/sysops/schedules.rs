//! Host systemd timers and managed `/etc/cron.d/k8sagents-<slug>` schedule contracts.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::host_files::validate_sha256_hex;

use super::{
    MAX_CRON_JOBS, MAX_SYSTEMD_TIMERS, check_sysops_json_frame_bound, validate_single_line_field,
};

/// Mandatory filename prefix for agent-managed files inside `/etc/cron.d/`.
pub const MANAGED_CRON_FILE_PREFIX: &str = "k8sagents-";

const fn default_true() -> bool {
    true
}

/// Validates a managed cron job slug strictly matching `^[a-z0-9][a-z0-9-]{0,47}$` (NO dots `.` because Debian `cron` ignores dotted `/etc/cron.d/*` files).
pub fn validate_managed_cron_slug(raw: &str) -> Result<(), DomainError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 48
        || !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(DomainError::InvalidInput(format!(
            "managed cron slug `{raw}` must match ^[a-z0-9][a-z0-9-]{{0,47}}$ (no dots)"
        )));
    }
    Ok(())
}

/// Validates a POSIX username strictly matching `^[a-z_][a-z0-9_-]{0,31}$`.
pub fn validate_cron_username(raw: &str) -> Result<(), DomainError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 32
        || !matches!(bytes[0], b'a'..=b'z' | b'_')
        || !bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(DomainError::InvalidInput(format!(
            "cron username `{raw}` must match ^[a-z_][a-z0-9_-]{{0,31}}$"
        )));
    }
    Ok(())
}

/// Validates a cron command (`1..=1024` bytes, no `\r`/`\n`/`\0`/control chars, and no unescaped `%`).
pub fn validate_cron_command(raw: &str) -> Result<(), DomainError> {
    if raw.trim().is_empty() || raw.len() > 1024 {
        return Err(DomainError::InvalidInput(
            "cron command must be 1..=1024 non-blank bytes".to_owned(),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(
            "cron command must not contain newlines, NUL, or control characters".to_owned(),
        ));
    }
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '%' {
            return Err(DomainError::InvalidInput(
                "cron command must escape '%' as '\\%'".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Strictly validates a standard 5-field cron schedule (`minute hour dom month dow`).
pub fn validate_cron_schedule(raw: &str) -> Result<(), DomainError> {
    if raw.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(
            "cron schedule must not contain newlines, NUL, or control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DomainError::InvalidInput(
            "cron schedule must be 1..=128 printable single-line bytes".to_owned(),
        ));
    }
    let fields: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    if fields.len() != 5 {
        return Err(DomainError::InvalidInput(
            "cron schedule must have exactly 5 fields (minute hour dom month dow)".to_owned(),
        ));
    }
    validate_cron_field(fields[0], 0, 59, CronFieldKind::Numeric)?;
    validate_cron_field(fields[1], 0, 23, CronFieldKind::Numeric)?;
    validate_cron_field(fields[2], 1, 31, CronFieldKind::Numeric)?;
    validate_cron_field(fields[3], 1, 12, CronFieldKind::Month)?;
    validate_cron_field(fields[4], 0, 7, CronFieldKind::DayOfWeek)?;
    Ok(())
}

#[derive(Clone, Copy)]
enum CronFieldKind {
    Numeric,
    Month,
    DayOfWeek,
}

fn validate_cron_field(
    field: &str,
    min: u8,
    max: u8,
    kind: CronFieldKind,
) -> Result<(), DomainError> {
    let items: Vec<&str> = field.split(',').collect();
    if items.is_empty() || items.len() > 32 {
        return Err(DomainError::InvalidInput(format!(
            "cron field `{field}` has invalid item count"
        )));
    }
    let max_step = max.saturating_sub(min).saturating_add(1);
    for item in items {
        if item.is_empty() {
            return Err(DomainError::InvalidInput(format!(
                "cron field `{field}` contains empty list item"
            )));
        }
        let (base, step_opt) = match item.split_once('/') {
            Some((b, s)) => (b, Some(s)),
            None => (item, None),
        };
        if let Some(step_str) = step_opt {
            if step_str.is_empty() || !step_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DomainError::InvalidInput(format!(
                    "invalid step in cron field `{field}`"
                )));
            }
            let step: u8 = step_str.parse().map_err(|_| {
                DomainError::InvalidInput(format!("step out of range in cron field `{field}`"))
            })?;
            if step == 0 || step > max_step {
                return Err(DomainError::InvalidInput(format!(
                    "step {step} out of range 1..={max_step} in cron field `{field}`"
                )));
            }
        }
        if base == "*" {
            continue;
        }
        if let Some((start_s, end_s)) = base.split_once('-') {
            if end_s.contains('-') {
                return Err(DomainError::InvalidInput(format!(
                    "invalid range in cron field `{field}`"
                )));
            }
            let start = parse_cron_atom(start_s, min, max, kind)?;
            let end = parse_cron_atom(end_s, min, max, kind)?;
            if start > end {
                return Err(DomainError::InvalidInput(format!(
                    "reversed range `{base}` in cron field `{field}`"
                )));
            }
        } else {
            if step_opt.is_some() {
                return Err(DomainError::InvalidInput(format!(
                    "cron step requires '*' or range 'a-b' in `{item}`"
                )));
            }
            let _ = parse_cron_atom(base, min, max, kind)?;
        }
    }
    Ok(())
}

fn parse_cron_atom(atom: &str, min: u8, max: u8, kind: CronFieldKind) -> Result<u8, DomainError> {
    if atom.is_empty() {
        return Err(DomainError::InvalidInput("empty cron atom".to_owned()));
    }
    if atom.bytes().all(|b| b.is_ascii_digit()) {
        let val: u8 = atom
            .parse()
            .map_err(|_| DomainError::InvalidInput(format!("invalid cron value `{atom}`")))?;
        if val < min || val > max {
            return Err(DomainError::InvalidInput(format!(
                "cron value {val} outside {min}..={max}"
            )));
        }
        return Ok(val);
    }
    match kind {
        CronFieldKind::Month => match atom.to_ascii_lowercase().as_str() {
            "jan" => Ok(1),
            "feb" => Ok(2),
            "mar" => Ok(3),
            "apr" => Ok(4),
            "may" => Ok(5),
            "jun" => Ok(6),
            "jul" => Ok(7),
            "aug" => Ok(8),
            "sep" => Ok(9),
            "oct" => Ok(10),
            "nov" => Ok(11),
            "dec" => Ok(12),
            _ => Err(DomainError::InvalidInput(format!(
                "invalid cron month `{atom}`"
            ))),
        },
        CronFieldKind::DayOfWeek => match atom.to_ascii_lowercase().as_str() {
            "sun" => Ok(0),
            "mon" => Ok(1),
            "tue" => Ok(2),
            "wed" => Ok(3),
            "thu" => Ok(4),
            "fri" => Ok(5),
            "sat" => Ok(6),
            _ => Err(DomainError::InvalidInput(format!(
                "invalid cron day-of-week `{atom}`"
            ))),
        },
        CronFieldKind::Numeric => Err(DomainError::InvalidInput(format!(
            "invalid numeric cron value `{atom}`"
        ))),
    }
}

/// Summary of one `systemd` timer parsed from `systemctl list-timers --all --no-pager --no-legend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdTimerDto {
    pub unit: String,
    pub activates: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<String>,
}

impl SystemdTimerDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("unit", &self.unit, 1, 256)?;
        validate_single_line_field("activates", &self.activates, 0, 256)?;
        if let Some(ref v) = self.next_run {
            validate_single_line_field("next_run", v, 1, 128)?;
        }
        if let Some(ref v) = self.left {
            validate_single_line_field("left", v, 1, 128)?;
        }
        if let Some(ref v) = self.last_run {
            validate_single_line_field("last_run", v, 1, 128)?;
        }
        if let Some(ref v) = self.passed {
            validate_single_line_field("passed", v, 1, 128)?;
        }
        Ok(())
    }
}

/// Parsed cron job entry from `/etc/crontab` or `/etc/cron.d/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronJobDto {
    pub source_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    pub managed: bool,
    pub enabled: bool,
    pub schedule: String,
    pub user: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl CronJobDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("source_file", &self.source_file, 1, 512)?;
        if let Some(ref slug) = self.slug {
            validate_managed_cron_slug(slug)?;
        }
        validate_single_line_field("schedule", &self.schedule, 1, 128)?;
        validate_single_line_field("user", &self.user, 1, 64)?;
        validate_single_line_field("command", &self.command, 1, 2048)?;
        if let Some(ref comment) = self.comment {
            validate_single_line_field("comment", comment, 1, 256)?;
        }
        Ok(())
    }
}

/// Request to list systemd timers and cron entries on a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListHostSchedulesRequest {}

impl ListHostSchedulesRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Combined bounded snapshot of host systemd timers and cron jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSchedulesSnapshot {
    pub checked_at: DateTime<Utc>,
    #[serde(default)]
    pub timers: Vec<SystemdTimerDto>,
    #[serde(default)]
    pub cron_jobs: Vec<CronJobDto>,
    #[serde(default)]
    pub timers_truncated: bool,
    #[serde(default)]
    pub cron_truncated: bool,
}

impl HostSchedulesSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.timers.len() > MAX_SYSTEMD_TIMERS {
            return Err(DomainError::InvalidInput(format!(
                "timers count {} exceeds maximum {MAX_SYSTEMD_TIMERS}",
                self.timers.len()
            )));
        }
        for t in &self.timers {
            t.validate()?;
        }
        if self.cron_jobs.len() > MAX_CRON_JOBS {
            return Err(DomainError::InvalidInput(format!(
                "cron_jobs count {} exceeds maximum {MAX_CRON_JOBS}",
                self.cron_jobs.len()
            )));
        }
        for c in &self.cron_jobs {
            c.validate()?;
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Request to atomically create or update `/etc/cron.d/k8sagents-<slug>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertManagedCronJobRequest {
    pub slug: String,
    pub schedule: String,
    pub user: String,
    pub command: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl UpsertManagedCronJobRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_managed_cron_slug(&self.slug)?;
        validate_cron_schedule(&self.schedule)?;
        validate_cron_username(&self.user)?;
        validate_cron_command(&self.command)?;
        if let Some(ref comment) = self.comment {
            validate_single_line_field("comment", comment, 1, 256)?;
        }
        Ok(())
    }
}

/// Request to delete `/etc/cron.d/k8sagents-<slug>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteManagedCronJobRequest {
    pub slug: String,
}

impl DeleteManagedCronJobRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_managed_cron_slug(&self.slug)
    }
}

/// Metadata returned after upserting a managed `/etc/cron.d/k8sagents-<slug>` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedCronJobDto {
    pub slug: String,
    pub file_path: String,
    pub schedule: String,
    pub user: String,
    pub command: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub sha256: String,
    pub updated_at: DateTime<Utc>,
}

impl ManagedCronJobDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_managed_cron_slug(&self.slug)?;
        validate_single_line_field("file_path", &self.file_path, 1, 512)?;
        validate_cron_schedule(&self.schedule)?;
        validate_cron_username(&self.user)?;
        validate_single_line_field("command", &self.command, 1, 2048)?;
        if let Some(ref comment) = self.comment {
            validate_single_line_field("comment", comment, 1, 256)?;
        }
        validate_sha256_hex(&self.sha256)?;
        check_sysops_json_frame_bound(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn cron_validators_enforce_slug_user_schedule_and_escape_rules() {
        assert!(validate_managed_cron_slug("a").is_ok());
        assert!(validate_managed_cron_slug("db-backup-01").is_ok());
        let max_slug = "a".repeat(48);
        assert!(validate_managed_cron_slug(&max_slug).is_ok());
        let too_long_slug = "a".repeat(49);
        for bad in [
            "",
            "-a",
            "a.b",
            "a_b",
            "A",
            "a/b",
            "../x",
            too_long_slug.as_str(),
        ] {
            assert!(validate_managed_cron_slug(bad).is_err(), "slug={bad}");
        }

        assert!(validate_cron_username("root").is_ok());
        assert!(validate_cron_username("www-data").is_ok());
        assert!(validate_cron_username("_systemd").is_ok());
        let too_long_user = "a".repeat(33);
        for bad in ["", "1user", "Root", "-u", "root:0", too_long_user.as_str()] {
            assert!(validate_cron_username(bad).is_err(), "user={bad}");
        }

        assert!(validate_cron_command(r"/usr/bin/date +\%F").is_ok());
        assert!(validate_cron_command(r"echo \\ ok").is_ok());
        let too_long_cmd = "x".repeat(1025);
        for bad in [
            "",
            "   ",
            "echo 50%",
            r"echo \\%",
            "echo a\nb",
            "echo a\rb",
            "echo a\0b",
            too_long_cmd.as_str(),
        ] {
            assert!(validate_cron_command(bad).is_err(), "cmd={bad}");
        }

        for ok in [
            "* * * * *",
            "*/15 0-23/2 1,15 jan-dec mon-fri",
            "0 3 * * 0,7",
            "59 23 31 12 sun",
        ] {
            assert!(validate_cron_schedule(ok).is_ok(), "sched={ok}");
        }
        for bad in [
            "",
            "@reboot",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5/15 * * * *",
            "10-5 * * * *",
            "1,,2 * * * *",
            "* * * * *\n",
        ] {
            assert!(validate_cron_schedule(bad).is_err(), "sched={bad}");
        }
    }
}
