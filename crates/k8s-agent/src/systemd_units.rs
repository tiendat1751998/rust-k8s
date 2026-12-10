//! Shell-free Linux systemd service unit discovery (`ListSystemdUnits`) with denylist & allowlist annotations.

#![forbid(unsafe_code)]

use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, ListSystemdUnitsRequest,
    MAX_SYSTEMD_UNITS_JSON_BYTES, MAX_SYSTEMD_UNITS_LIMIT, SystemdUnitSummaryDto,
    SystemdUnitsSnapshot, ValidatedUnitName, is_permanently_denied_systemd_unit,
};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::host_ops;

const SYSTEMCTL_LIST_TIMEOUT: Duration = Duration::from_secs(5); // hardcode-allow: fixed timeout for read-only systemctl list-units
const SYSTEMCTL_LIST_MAX_BYTES: usize = 256 * 1024;
const MAX_UNIT_JSON_HEADROOM_BYTES: usize = 240 * 1024;

/// Parses `systemctl list-units --type=service --all --no-legend --no-pager --plain` stdout into
/// bounded, annotated [`SystemdUnitSummaryDto`] entries.
pub fn parse_systemctl_list_units(
    raw: &str,
    search: Option<&str>,
    limit: u16,
    allowed_units: &[String],
) -> (Vec<SystemdUnitSummaryDto>, u32, bool) {
    let needle = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let max_items = usize::from(limit.clamp(1, MAX_SYSTEMD_UNITS_LIMIT));

    let mut out = Vec::new();
    let mut total_matched = 0_u32;
    let mut approx_bytes = 0_usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let clean_line = trimmed
            .strip_prefix('●')
            .or_else(|| trimmed.strip_prefix('*'))
            .map_or(trimmed, str::trim_start);

        let Some((unit, load_state, active_state, sub_state, description)) =
            split_systemctl_unit_line(clean_line)
        else {
            continue;
        };

        if let Some(ref q) = needle
            && !unit.to_ascii_lowercase().contains(q)
            && !description.to_ascii_lowercase().contains(q)
        {
            continue;
        }

        total_matched = total_matched.saturating_add(1);
        if out.len() >= max_items {
            continue;
        }

        let validated = ValidatedUnitName::parse(&unit).ok();
        let denied = validated
            .as_ref()
            .is_some_and(is_permanently_denied_systemd_unit);
        let mutation_allowed = !denied
            && validated
                .as_ref()
                .is_some_and(|v| host_ops::validate_systemd_unit_policy(v, allowed_units).is_ok());

        let dto = SystemdUnitSummaryDto {
            unit: sanitize_single_line(&unit, 256),
            load_state: sanitize_single_line(&load_state, 64),
            active_state: sanitize_single_line(&active_state, 64),
            sub_state: sanitize_single_line(&sub_state, 64),
            description: sanitize_single_line(&description, 512),
            denied,
            mutation_allowed,
        };
        let entry_est = dto.unit.len()
            + dto.load_state.len()
            + dto.active_state.len()
            + dto.sub_state.len()
            + dto.description.len()
            + 128;
        if approx_bytes.saturating_add(entry_est) > MAX_UNIT_JSON_HEADROOM_BYTES
            || approx_bytes.saturating_add(entry_est) > MAX_SYSTEMD_UNITS_JSON_BYTES
        {
            continue;
        }
        approx_bytes = approx_bytes.saturating_add(entry_est);
        out.push(dto);
    }

    let truncated = (total_matched as usize) > out.len();
    (out, total_matched, truncated)
}

fn split_systemctl_unit_line(line: &str) -> Option<(String, String, String, String, String)> {
    let mut parts = line.split_whitespace();
    let unit = parts.next()?.to_owned();
    let load = parts.next()?.to_owned();
    let active = parts.next()?.to_owned();
    let sub = parts.next()?.to_owned();
    let description = parts.collect::<Vec<_>>().join(" ");
    Some((unit, load, active, sub, description))
}

fn sanitize_single_line(raw: &str, max_len: usize) -> String {
    let redacted = InStreamRedactor::redact_str(raw);
    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_len {
        return trimmed.to_owned();
    }
    let mut end = max_len;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

/// Executes shell-free `systemctl list-units --type=service --all --no-legend --no-pager --plain`
/// (`5s` timeout, `256 KiB` cap) and returns an annotated [`SystemdUnitsSnapshot`].
pub async fn list_systemd_units(
    req: ListSystemdUnitsRequest,
    allowed_units: &[String],
) -> AgentResponse {
    list_systemd_units_with_program("systemctl", req, allowed_units).await
}

pub(crate) async fn list_systemd_units_with_program(
    program: &str,
    req: ListSystemdUnitsRequest,
    allowed_units: &[String],
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    let args = [
        "list-units",
        "--type=service",
        "--all",
        "--no-legend",
        "--no-pager",
        "--plain",
    ];
    let stdout = match run_bounded_systemctl(program, &args).await {
        Ok(out) => out,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };

    let (units, total_matched, truncated) =
        parse_systemctl_list_units(&stdout, req.search.as_deref(), req.limit, allowed_units);
    let mut snap = SystemdUnitsSnapshot {
        checked_at: Utc::now(),
        total_matched,
        truncated,
        units,
    };
    snap.redact_in_place();
    match snap.validate() {
        Ok(()) => AgentResponse::SystemdUnitsList(snap),
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("systemd units snapshot validation failed: {err}"),
        },
    }
}

async fn run_bounded_systemctl(
    program: &str,
    args: &[&str],
) -> Result<String, (ErrorCode, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args).env_clear();
    for (k, v) in crate::config::collect_minimal_systemd_env() {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err((
                ErrorCode::AgentUnreachable,
                format!("RUNTIME_UNAVAILABLE: {program} is not installed"),
            ));
        }
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                format!("failed to spawn {program}: {err}"),
            ));
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let exec_fut = async {
        let out_task = tokio::spawn(read_bounded_pipe(stdout_pipe, SYSTEMCTL_LIST_MAX_BYTES));
        let err_task = tokio::spawn(read_bounded_pipe(stderr_pipe, 16 * 1024));
        let status = child.wait().await?;
        let out = out_task.await.unwrap_or_default();
        let err = err_task.await.unwrap_or_default();
        Ok::<_, std::io::Error>((status, out, err))
    };

    let (status, out_raw, err_raw) =
        match tokio::time::timeout(SYSTEMCTL_LIST_TIMEOUT, exec_fut).await {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                return Err((
                    ErrorCode::InternalError,
                    format!("{program} wait error: {err}"),
                ));
            }
            Err(_) => {
                if let Err(err) = child.kill().await {
                    tracing::debug!(program, error = %err, "failed to kill timed-out systemctl");
                }
                if let Err(err) = child.wait().await {
                    tracing::debug!(program, error = %err, "failed to reap timed-out systemctl");
                }
                return Err((
                    ErrorCode::UpstreamTimeout,
                    format!(
                        "{program} list-units timed out after {}s",
                        SYSTEMCTL_LIST_TIMEOUT.as_secs()
                    ),
                ));
            }
        };

    if status.success() {
        Ok(out_raw)
    } else {
        let detail = if err_raw.trim().is_empty() {
            &out_raw
        } else {
            &err_raw
        };
        let scrubbed = sanitize_single_line(detail, 512);
        Err((
            ErrorCode::InternalError,
            format!(
                "{program} list-units exited with code {}: {scrubbed}",
                status.code().unwrap_or(-1)
            ),
        ))
    }
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    max_bytes: usize,
) -> String {
    let Some(reader) = pipe else {
        return String::new();
    };
    let mut limited = reader.take(max_bytes as u64);
    let mut buf = Vec::new();
    if let Err(err) = limited.read_to_end(&mut buf).await {
        tracing::debug!(error = %err, "systemctl pipe read error");
    }
    String::from_utf8_lossy(&buf).into_owned()
}
