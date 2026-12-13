//! Shell-free bounded `journalctl` kernel (`-k`) & syslog priority (`0..=7`) log reader.

use chrono::{TimeZone, Utc};
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, KernelPriorityJournalRequest,
    MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES, MAX_KERNEL_JOURNAL_LINES, ValidatedUnitName,
    is_permanently_denied_systemd_unit,
};
use serde_json::Value;

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::JOURNAL_EXT_CMD_TIMEOUT;
use crate::host_ops::validate_systemd_unit_denylist_only;
use crate::sysops::{run_sysops_command, truncate_utf8_bytes};

const MAX_JOURNAL_MESSAGE_BYTES: usize = MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES - 8 * 1024;
const MAX_SINGLE_ENTRY_BYTES: usize = 4_096;

/// Reads bounded kernel (`-k`) or unit/priority (`0..=7`) logs via shell-free `journalctl -o json`.
pub(super) async fn read_kernel_and_priority_journal(
    cfg: &SysOpsAgentConfig,
    req: KernelPriorityJournalRequest,
    journalctl_bin: &str,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    if let Some(ref unit) = req.unit
        && let Err((code, message)) = validate_systemd_unit_denylist_only(unit)
    {
        return AgentResponse::Error { code, message };
    }

    let args = build_kernel_journal_args(&req);
    let result =
        match run_sysops_command(cfg, journalctl_bin, &args, &[], JOURNAL_EXT_CMD_TIMEOUT).await {
            Ok(res) => res,
            Err(err) => return err.into_response(journalctl_bin),
        };

    if !result.success {
        let detail = if result.stderr.trim().is_empty() {
            result.stdout.trim()
        } else {
            result.stderr.trim()
        };
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!(
                "journalctl exited with code {}: {}",
                result.exit_code,
                truncate_utf8_bytes(detail, 1_024)
            ),
        };
    }

    let (entries, formatted_lines, truncated) =
        parse_and_filter_journal_output(&result.stdout, None, usize::from(req.lines));
    let message = truncate_utf8_bytes(&formatted_lines.join("\n"), MAX_JOURNAL_MESSAGE_BYTES);

    AgentResponse::CommandOk {
        message: Some(message),
        detail: Some(serde_json::json!({
            "kernel_only": req.kernel_only,
            "max_priority": req.max_priority,
            "unit": req.unit.as_ref().map(|u| u.as_str()),
            "lines": req.lines,
            "since_secs": req.since_secs,
            "entry_count": entries.len(),
            "truncated": truncated || result.truncated,
            "entries": entries,
        })),
    }
}

/// Builds shell-free `journalctl` argument array (`--no-pager -o json -n <1..=500>`).
pub(crate) fn build_kernel_journal_args(req: &KernelPriorityJournalRequest) -> Vec<String> {
    let limit = req.lines.clamp(1, MAX_KERNEL_JOURNAL_LINES);
    let mut args = vec![
        "--no-pager".to_owned(),
        "-o".to_owned(),
        "json".to_owned(),
        "-n".to_owned(),
        limit.to_string(),
    ];
    if req.kernel_only {
        args.push("-k".to_owned());
    }
    if let Some(prio) = req.max_priority {
        args.push("-p".to_owned());
        args.push(prio.min(7).to_string());
    }
    if let Some(ref unit) = req.unit {
        args.push("-u".to_owned());
        args.push(unit.as_str().to_owned());
    }
    if let Some(secs) = req.since_secs {
        let since_epoch = Utc::now().timestamp().saturating_sub(i64::from(secs));
        args.push("--since".to_owned());
        args.push(format!("@{since_epoch}"));
    }
    args
}

/// Pure-Rust case-insensitive substring matcher (zero regex ReDoS surface).
pub(crate) fn matches_case_insensitive_substring(haystack: &str, needle: Option<&str>) -> bool {
    let Some(n) = needle.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    haystack
        .to_ascii_lowercase()
        .contains(&n.to_ascii_lowercase())
}

pub(crate) fn parse_and_filter_journal_output(
    raw_stdout: &str,
    grep: Option<&str>,
    max_lines: usize,
) -> (Vec<Value>, Vec<String>, bool) {
    let mut entries = Vec::new();
    let mut lines = Vec::new();
    let mut approx_bytes: usize = 0;
    let mut truncated = false;

    for raw_line in raw_stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if entries.len() >= max_lines || approx_bytes >= MAX_JOURNAL_MESSAGE_BYTES {
            truncated = true;
            break;
        }

        let (ts, priority, unit, msg) = if let Ok(obj) = serde_json::from_str::<Value>(trimmed)
            && obj.is_object()
        {
            if is_denied_journal_record(&obj) {
                continue;
            }
            let ts = obj
                .get("__REALTIME_TIMESTAMP")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(|us| Utc.timestamp_micros(us).single())
                .map(|dt| dt.to_rfc3339());
            let priority = obj
                .get("PRIORITY")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u8>().ok());
            let unit = obj
                .get("_SYSTEMD_UNIT")
                .or_else(|| obj.get("UNIT"))
                .or_else(|| obj.get("SYSLOG_IDENTIFIER"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let msg = extract_journal_message(&obj);
            (ts, priority, unit, msg)
        } else {
            (None, None, None, trimmed.to_owned())
        };

        let scrubbed_msg = truncate_utf8_bytes(
            &InStreamRedactor::redact_str(&msg).replace('\0', ""),
            MAX_SINGLE_ENTRY_BYTES,
        );
        if !matches_case_insensitive_substring(&scrubbed_msg, grep) {
            continue;
        }

        let formatted = match (&ts, priority, &unit) {
            (Some(t), Some(p), Some(u)) => format!("{t} [p{p}] {u}: {scrubbed_msg}"),
            (Some(t), Some(p), None) => format!("{t} [p{p}] {scrubbed_msg}"),
            (Some(t), None, Some(u)) => format!("{t} {u}: {scrubbed_msg}"),
            (Some(t), None, None) => format!("{t} {scrubbed_msg}"),
            (None, _, Some(u)) => format!("{u}: {scrubbed_msg}"),
            (None, _, None) => scrubbed_msg.clone(),
        };

        approx_bytes = approx_bytes.saturating_add(formatted.len() + 64);
        lines.push(formatted);
        entries.push(serde_json::json!({
            "timestamp": ts,
            "priority": priority,
            "unit": unit,
            "message": scrubbed_msg,
        }));
    }

    (entries, lines, truncated)
}

fn is_denied_journal_record(obj: &Value) -> bool {
    for key in ["_SYSTEMD_UNIT", "UNIT", "SYSLOG_IDENTIFIER"] {
        if let Some(raw) = obj.get(key).and_then(Value::as_str)
            && is_denied_journal_identifier(raw)
        {
            return true;
        }
    }
    false
}

fn is_denied_journal_identifier(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(unit) = ValidatedUnitName::parse(trimmed)
        && is_permanently_denied_systemd_unit(&unit)
    {
        return true;
    }
    // Normalize syslog identifiers such as `/usr/sbin/sshd`, `sshd[1234]`, `sshd: root@pts/0`,
    // `/usr/sbin/sshd: deploy@pts/1`, or `ssh@1-10.0.0.1:22-10.0.0.2:54321.service`.
    let head = trimmed
        .split(['[', ':', ' '])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let stem = head.rsplit('/').next().unwrap_or(head).trim();
    if !stem.is_empty()
        && let Ok(unit) = ValidatedUnitName::parse(stem)
        && is_permanently_denied_systemd_unit(&unit)
    {
        return true;
    }
    false
}

fn extract_journal_message(obj: &Value) -> String {
    match obj.get("MESSAGE") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => {
            let bytes: Vec<u8> = arr
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_entries_applies_case_insensitive_grep_and_redacts_secrets() {
        let synthetic_tok = format!(
            "{}{}",
            concat!("gh", "p_"),
            "0123456789abcdef0123456789abcdef0123"
        );
        let sample = format!(
            concat!(
                "{{\"__REALTIME_TIMESTAMP\":\"1734000000000000\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"kernel\",\"MESSAGE\":\"OOM killer invoked token={}\"}}\n",
                "{{\"__REALTIME_TIMESTAMP\":\"1734000001000000\",\"PRIORITY\":\"6\",\"_SYSTEMD_UNIT\":\"nginx.service\",\"MESSAGE\":\"steady state ok\"}}\n"
            ),
            synthetic_tok
        );

        let (entries, lines, truncated) = parse_and_filter_journal_output(&sample, Some("oom"), 50);
        assert!(!truncated);
        assert_eq!(entries.len(), 1);
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains(&synthetic_tok));
        assert!(lines[0].contains("OOM killer"));
    }

    #[test]
    fn denies_sshd_tty_path_and_socket_activated_unit_identifiers() {
        for denied in [
            "sshd: root@pts/0",
            "/usr/sbin/sshd: deploy@pts/1",
            "ssh@1-10.0.0.1:22-10.0.0.2:54321.service",
            "sshd[1234]",
            "/usr/sbin/sshd",
        ] {
            assert!(
                is_denied_journal_identifier(denied),
                "expected `{denied}` to be denied"
            );
        }
        for allowed in ["nginx.service", "kernel", "/usr/sbin/nginx"] {
            assert!(
                !is_denied_journal_identifier(allowed),
                "expected `{allowed}` to be allowed"
            );
        }
    }
}
