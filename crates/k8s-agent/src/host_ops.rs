//! Allowlisted zero-SSH host operations: `InspectHost`, `ReadJournal`, `SystemdOp`, disk, and process scans.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub use common::ValidatedUnitName;
use common::{
    AgentResponse, ErrorCode, HostDiskInfo, HostInspectInfo, HostProcessInfo, InStreamRedactor,
    SystemdAction, is_permanently_denied_systemd_unit,
};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const CMD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CMD_BYTES: usize = 512 * 1024;
const MAX_ENTRIES: usize = 200;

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

fn strip_systemd_type(raw: &str) -> Option<String> {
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

fn normalize_unit_stem(raw: &str) -> Option<String> {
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

/// Enforces the shared permanent systemd denylist across all unit types and template instances
/// (used for read-only inspection such as `ReadJournal`, `ListSystemdUnits`, and `SystemdAction::Status`).
pub fn validate_systemd_unit_denylist_only(
    unit: &ValidatedUnitName,
) -> Result<(), (ErrorCode, String)> {
    if strip_systemd_type(unit.as_str()).is_none() || normalize_unit_stem(unit.as_str()).is_none() {
        return Err((
            ErrorCode::InvalidInput,
            format!("invalid systemd unit name `{}`", unit.as_str()),
        ));
    }
    if is_permanently_denied_systemd_unit(unit) {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "systemd operations on `{}` are permanently forbidden",
                unit.as_str()
            ),
        ));
    }
    Ok(())
}

fn normalize_unit_with_type(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains('/') || lower.contains('\\') || lower.contains("..") {
        return None;
    }
    let (base, suffix) = SYSTEMD_UNIT_SUFFIXES
        .iter()
        .find_map(|&sfx| lower.strip_suffix(sfx).map(|b| (b.trim(), sfx)))
        .unwrap_or((lower.as_str(), ".service"));
    let stem = base.split('@').next().unwrap_or(base).trim();
    if base.is_empty() || stem.is_empty() {
        return None;
    }
    Some(format!("{base}{suffix}"))
}

fn allowed_entry_matches_unit(allowed_norm: &str, unit_norm: &str) -> bool {
    if allowed_norm == unit_norm {
        return true;
    }
    if let Some((prefix, suffix)) = allowed_norm.split_once("@.") {
        let required_prefix = format!("{prefix}@");
        let required_suffix = format!(".{suffix}");
        return unit_norm.starts_with(&required_prefix)
            && unit_norm.ends_with(&required_suffix)
            && unit_norm.len() > required_prefix.len() + required_suffix.len();
    }
    false
}

/// Enforces the shared permanent denylist AND fail-closed `AGENT_ALLOWED_SYSTEMD_UNITS` allowlist
/// for all mutating systemd operations (`Start`, `Stop`, `Restart`). When `allowed_units` is empty,
/// ALL mutations are rejected with `Forbidden`. Exact unit type suffixes are preserved (bare `"nginx"`
/// normalizes to `"nginx.service"` and does NOT match `"nginx.socket"` or `"nginx.timer"`).
pub fn validate_systemd_unit_policy(
    unit: &ValidatedUnitName,
    allowed_units: &[String],
) -> Result<(), (ErrorCode, String)> {
    validate_systemd_unit_denylist_only(unit)?;
    let Some(unit_norm) = normalize_unit_with_type(unit.as_str()) else {
        return Err((
            ErrorCode::InvalidInput,
            format!("invalid systemd unit name `{}`", unit.as_str()),
        ));
    };
    if allowed_units.is_empty() {
        return Err((
            ErrorCode::Forbidden,
            "AGENT_ALLOWED_SYSTEMD_UNITS is empty; systemd mutations are disabled fail-closed"
                .to_owned(),
        ));
    }
    if !allowed_units.iter().any(|allowed| {
        let Some(allowed_norm) = normalize_unit_with_type(allowed) else {
            return false;
        };
        allowed_entry_matches_unit(&allowed_norm, &unit_norm)
    }) {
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

/// Builds bounded non-shell arguments for `journalctl`.
pub fn build_journalctl_args(unit: &ValidatedUnitName, lines: u16) -> Vec<String> {
    let clamped = lines.clamp(1, 200);
    vec![
        "-u".to_owned(),
        unit.as_str().to_owned(),
        "-n".to_owned(),
        clamped.to_string(),
        "--no-pager".to_owned(),
    ]
}

/// Builds bounded non-shell arguments for `systemctl`.
pub fn build_systemctl_args(unit: &ValidatedUnitName, action: SystemdAction) -> [&str; 2] {
    let op = match action {
        SystemdAction::Start => "start",
        SystemdAction::Stop => "stop",
        SystemdAction::Restart => "restart",
        SystemdAction::Status => "status",
    };
    [op, unit.as_str()]
}

/// Parses `PRETTY_NAME` or `NAME`+`VERSION_ID` from Linux `/etc/os-release`.
pub fn parse_os_release(raw: &str) -> Option<String> {
    let mut pretty = None;
    let mut name = None;
    let mut version = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').to_owned();
            match k.trim() {
                "PRETTY_NAME" if !val.is_empty() => pretty = Some(val),
                "NAME" if !val.is_empty() => name = Some(val),
                "VERSION_ID" if !val.is_empty() => version = Some(val),
                _ => {}
            }
        }
    }

    pretty.or_else(|| match (name, version) {
        (Some(n), Some(v)) => Some(format!("{n} {v}")),
        (Some(n), None) => Some(n),
        _ => None,
    })
}

/// Parses whole uptime seconds from `/proc/uptime`.
pub fn parse_proc_uptime(raw: &str) -> u64 {
    raw.split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<f64>().ok())
        .filter(|secs| secs.is_finite() && *secs >= 0.0)
        .map(|secs| secs as u64)
        .unwrap_or(0)
}

/// Parses one `/proc/<pid>/stat` line (handling spaces/parentheses inside process `comm`).
pub fn parse_proc_stat_line(line: &str, page_size_bytes: u64) -> Option<HostProcessInfo> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    if close <= open {
        return None;
    }

    let pid: u32 = line[..open].trim().parse().ok()?;
    let name = line[open + 1..close].to_owned();
    let rest: Vec<&str> = line[close + 1..].split_whitespace().collect();
    // Fields after `(comm)`: index 0 is `state` (field 3), index 19 is `starttime` (field 22), index 21 is `rss` pages (field 24).
    let state = (*rest.first()?).to_owned();
    let start_time_ticks: Option<u64> = rest.get(19).and_then(|s| s.parse().ok());
    let rss_pages: u64 = rest.get(21).and_then(|s| s.parse().ok()).unwrap_or(0);

    Some(HostProcessInfo {
        pid,
        name,
        state,
        rss_bytes: rss_pages.saturating_mul(page_size_bytes),
        cpu_pct: None,
        start_time_ticks,
    })
}

/// Parses POSIX `df -B1 -P` (or scaled) table output into bounded [`HostDiskInfo`] entries (`<= 200`).
pub fn parse_df_output(raw: &str, fs_types: &HashMap<String, String>) -> Vec<HostDiskInfo> {
    parse_df_with_scale(raw, fs_types, 1)
}

fn parse_df_with_scale(
    raw: &str,
    fs_types: &HashMap<String, String>,
    unit_bytes: u64,
) -> Vec<HostDiskInfo> {
    let mut disks = Vec::new();
    for line in raw.lines().skip(1) {
        if disks.len() >= MAX_ENTRIES {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let total = cols[1]
            .parse::<u64>()
            .unwrap_or(0)
            .saturating_mul(unit_bytes);
        let used = cols[2]
            .parse::<u64>()
            .unwrap_or(0)
            .saturating_mul(unit_bytes);
        let avail = cols[3]
            .parse::<u64>()
            .unwrap_or(0)
            .saturating_mul(unit_bytes);
        let mount_point = cols[5..].join(" ");
        let fs_type = fs_types
            .get(&mount_point)
            .cloned()
            .unwrap_or_else(|| cols[0].to_owned());
        disks.push(HostDiskInfo {
            mount_point,
            fs_type,
            total_bytes: total,
            used_bytes: used,
            available_bytes: avail,
        });
    }
    disks
}

/// Read-only host OS/kernel/uptime inspection (offloaded to `spawn_blocking`, zero subprocesses).
pub async fn inspect_host(
    hostname: String,
    proc_root: PathBuf,
    os_release_path: PathBuf,
    started_at: Instant,
    docker_available: bool,
    swarm_active: bool,
    host_shell_enabled: bool,
) -> AgentResponse {
    let fallback_uptime = started_at.elapsed().as_secs();
    let inspected = tokio::task::spawn_blocking(move || {
        let os_name = std::fs::read_to_string(&os_release_path)
            .ok()
            .and_then(|raw| parse_os_release(&raw))
            .unwrap_or_else(|| std::env::consts::OS.to_owned());
        let kernel_version = std::fs::read_to_string(proc_root.join("sys/kernel/osrelease"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        let uptime_secs = std::fs::read_to_string(proc_root.join("uptime"))
            .ok()
            .map(|raw| parse_proc_uptime(&raw))
            .filter(|secs| *secs > 0)
            .unwrap_or(fallback_uptime);

        HostInspectInfo {
            hostname,
            os_name,
            os_arch: std::env::consts::ARCH.to_owned(),
            kernel_version,
            uptime_secs,
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            docker_available,
            swarm_active,
            host_shell_enabled,
        }
    })
    .await;

    match inspected {
        Ok(info) => AgentResponse::HostInspect(info),
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("host inspection join failure: {err}"),
        },
    }
}

pub async fn read_journal(unit: &ValidatedUnitName, lines: u16) -> AgentResponse {
    read_journal_with_allowlist(unit, lines, &[]).await
}

pub async fn read_journal_with_allowlist(
    unit: &ValidatedUnitName,
    lines: u16,
    _allowed_units: &[String],
) -> AgentResponse {
    if let Err((code, message)) = validate_systemd_unit_denylist_only(unit) {
        return AgentResponse::Error { code, message };
    }
    let args = build_journalctl_args(unit, lines);
    match run_allowlisted_cmd("journalctl", &args).await {
        Ok(output) => AgentResponse::CommandOk {
            message: Some(output),
            detail: Some(serde_json::json!({
                "unit": unit.as_str(),
                "lines": lines.clamp(1, 200),
            })),
        },
        Err((code, message)) => AgentResponse::Error { code, message },
    }
}

pub async fn systemd_op(unit: &ValidatedUnitName, action: SystemdAction) -> AgentResponse {
    systemd_op_with_allowlist(unit, action, &[]).await
}

pub async fn systemd_op_with_allowlist(
    unit: &ValidatedUnitName,
    action: SystemdAction,
    allowed_units: &[String],
) -> AgentResponse {
    systemd_op_with_allowlist_and_lease(unit, action, allowed_units, false).await
}

/// Executes a systemd operation honoring an optional signed `SystemdMutate` lease while
/// ALWAYS enforcing the immutable permanent denylist (`ssh`, `sshd`, `openssh*`, `k8s-agent`, etc.).
pub async fn systemd_op_with_allowlist_and_lease(
    unit: &ValidatedUnitName,
    action: SystemdAction,
    allowed_units: &[String],
    lease_granted: bool,
) -> AgentResponse {
    let policy_res = match action {
        SystemdAction::Status => validate_systemd_unit_denylist_only(unit),
        SystemdAction::Start | SystemdAction::Stop | SystemdAction::Restart => {
            if lease_granted {
                validate_systemd_unit_denylist_only(unit)
            } else {
                validate_systemd_unit_policy(unit, allowed_units)
            }
        }
    };
    if let Err((code, message)) = policy_res {
        return AgentResponse::Error { code, message };
    }
    let arg_refs = build_systemctl_args(unit, action);
    let args = [arg_refs[0].to_owned(), arg_refs[1].to_owned()];
    match run_allowlisted_cmd("systemctl", &args).await {
        Ok(output) => AgentResponse::CommandOk {
            message: Some(output),
            detail: Some(serde_json::json!({
                "unit": unit.as_str(),
                "action": arg_refs[0],
            })),
        },
        Err((code, message)) => AgentResponse::Error { code, message },
    }
}

pub async fn list_host_disks(proc_root: PathBuf) -> AgentResponse {
    let fs_types = tokio::task::spawn_blocking(move || read_proc_mounts(&proc_root))
        .await
        .unwrap_or_default();

    let args_bytes = [
        "-B1".to_owned(),
        "-P".to_owned(),
        "-x".to_owned(),
        "tmpfs".to_owned(),
        "-x".to_owned(),
        "devtmpfs".to_owned(),
        "-x".to_owned(),
        "squashfs".to_owned(),
    ];
    match run_allowlisted_cmd("df", &args_bytes).await {
        Ok(raw) => AgentResponse::DisksList {
            disks: parse_df_with_scale(&raw, &fs_types, 1),
        },
        Err((ErrorCode::AgentUnreachable, _)) => AgentResponse::DisksList { disks: Vec::new() },
        Err(_) => match run_allowlisted_cmd("df", &["-k".to_owned(), "-P".to_owned()]).await {
            Ok(raw) => AgentResponse::DisksList {
                disks: parse_df_with_scale(&raw, &fs_types, 1024),
            },
            Err((ErrorCode::AgentUnreachable, _)) => AgentResponse::DisksList { disks: Vec::new() },
            Err((code, message)) => AgentResponse::Error { code, message },
        },
    }
}

pub async fn list_host_processes(
    proc_root: PathBuf,
    page_size_bytes: u64,
    limit: u16,
) -> AgentResponse {
    let clamped = (limit as usize).clamp(1, MAX_ENTRIES);
    let res = tokio::task::spawn_blocking(move || {
        scan_proc_processes(&proc_root, page_size_bytes, clamped)
    })
    .await;
    match res {
        Ok(processes) => AgentResponse::ProcessesList { processes },
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("process scan failed: {err}"),
        },
    }
}

fn read_proc_mounts(proc_root: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(raw) = std::fs::read_to_string(proc_root.join("mounts")) else {
        return map;
    };
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        if let (Some(mount), Some(fs)) = (parts.next(), parts.next()) {
            map.insert(mount.to_owned(), fs.to_owned());
        }
    }
    map
}

fn scan_proc_processes(
    proc_root: &Path,
    page_size_bytes: u64,
    limit: usize,
) -> Vec<HostProcessInfo> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut processes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let stat_path = entry.path().join("stat");
        let Ok(raw) = std::fs::read_to_string(stat_path) else {
            continue;
        };
        if let Some(proc_info) = parse_proc_stat_line(&raw, page_size_bytes) {
            processes.push(proc_info);
        }
    }
    processes.sort_by(|a, b| b.rss_bytes.cmp(&a.rss_bytes).then(a.pid.cmp(&b.pid)));
    processes.truncate(limit);
    processes
}

async fn run_allowlisted_cmd(
    program: &str,
    args: &[String],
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
        let stdout_task = tokio::spawn(read_bounded_pipe(stdout_pipe));
        let stderr_task = tokio::spawn(read_bounded_pipe(stderr_pipe));
        let status = child.wait().await?;
        let out = stdout_task.await.unwrap_or_default();
        let err = stderr_task.await.unwrap_or_default();
        Ok::<_, std::io::Error>((status, out, err))
    };

    let (status, out_raw, err_raw) = match tokio::time::timeout(CMD_TIMEOUT, exec_fut).await {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            return Err((
                ErrorCode::InternalError,
                format!("{program} wait error: {err}"),
            ));
        }
        Err(_) => {
            if let Err(err) = child.kill().await {
                tracing::debug!(program, error = %err, "failed to kill timed-out command");
            }
            if let Err(err) = child.wait().await {
                tracing::debug!(program, error = %err, "failed to reap timed-out command");
            }
            return Err((
                ErrorCode::UpstreamTimeout,
                format!("{program} timed out after {}s", CMD_TIMEOUT.as_secs()),
            ));
        }
    };

    let scrubbed_out = InStreamRedactor::redact_str(&out_raw);
    let scrubbed_err = InStreamRedactor::redact_str(&err_raw);
    if status.success() {
        Ok(scrubbed_out)
    } else {
        let detail = if scrubbed_err.trim().is_empty() {
            scrubbed_out
        } else {
            scrubbed_err
        };
        let capped: String = detail.chars().take(1024).collect();
        Err((
            ErrorCode::InternalError,
            format!(
                "{program} exited with code {}: {}",
                status.code().unwrap_or(-1),
                capped.trim()
            ),
        ))
    }
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>) -> String {
    let Some(reader) = pipe else {
        return String::new();
    };
    let mut limited = reader.take(MAX_CMD_BYTES as u64);
    let mut buf = Vec::new();
    if let Err(err) = limited.read_to_end(&mut buf).await {
        tracing::debug!(error = %err, "command pipe read error");
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn inspect_and_process_list_use_configured_proc_os_release_and_page_size() {
        let dir = std::env::temp_dir().join(format!("host-ops-cfg-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("sys/kernel")).unwrap();
        std::fs::create_dir_all(dir.join("421")).unwrap();
        let os_release = dir.join("custom-os-release");
        std::fs::write(&os_release, "PRETTY_NAME=\"Custom Linux 9.4\"\n").unwrap();
        std::fs::write(dir.join("sys/kernel/osrelease"), "6.8.12-custom\n").unwrap();
        std::fs::write(dir.join("uptime"), "987.65 1200.00\n").unwrap();
        std::fs::write(
            dir.join("421/stat"),
            "421 (worker-proc) S 1 421 421 0 -1 0 0 0 0 0 1 2 0 0 20 0 1 0 10 1024 10 0",
        )
        .unwrap();

        let resp = inspect_host(
            "node-x".into(),
            dir.clone(),
            os_release,
            Instant::now(),
            false,
            false,
            false,
        )
        .await;
        match resp {
            AgentResponse::HostInspect(info) => {
                assert_eq!(info.os_name, "Custom Linux 9.4");
                assert_eq!(info.kernel_version, "6.8.12-custom");
                assert_eq!(info.uptime_secs, 987);
            }
            other => panic!("unexpected inspect_host response: {other:?}"),
        }

        let procs = list_host_processes(dir.clone(), 16384, 10).await;
        match procs {
            AgentResponse::ProcessesList { processes } => {
                assert_eq!(processes.len(), 1);
                assert_eq!(processes[0].pid, 421);
                assert_eq!(processes[0].rss_bytes, 10 * 16384);
            }
            other => panic!("unexpected list_host_processes response: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn systemd_stem_normalization_rejects_empty_traversal_and_strips_types_and_instances() {
        for bad in [
            "",
            "   ",
            "nginx/evil.service",
            "nginx\\evil.service",
            "../sshd.service",
            ".service",
            "@0.service",
        ] {
            assert_eq!(
                normalize_unit_stem(bad),
                None,
                "expected invalid rejection for `{bad}`"
            );
        }

        assert_eq!(
            normalize_unit_stem("SSHD@0.SOCKET").as_deref(),
            Some("sshd")
        );
        assert_eq!(
            normalize_unit_stem("OpenSSH-Server@prod.Device").as_deref(),
            Some("openssh-server")
        );
        assert_eq!(
            strip_systemd_type("Worker@1.Service").as_deref(),
            Some("worker@1")
        );

        let worker1 = ValidatedUnitName::parse("worker@1.service").unwrap();
        let worker2 = ValidatedUnitName::parse("worker@2.service").unwrap();
        assert!(validate_systemd_unit_policy(&worker1, &["worker@1.service".to_owned()]).is_ok());
        assert!(validate_systemd_unit_policy(&worker2, &["worker@1.service".to_owned()]).is_err());
        assert!(validate_systemd_unit_policy(&worker2, &["worker@.service".to_owned()]).is_ok());

        for denied in ["openssh-daemon.service", "OpenSSH-Server@0.socket"] {
            let unit = ValidatedUnitName::parse(denied).unwrap();
            let err = validate_systemd_unit_policy(&unit, &[]).unwrap_err();
            assert_eq!(
                err.0,
                ErrorCode::Forbidden,
                "expected Forbidden for {denied}"
            );
        }
    }
}
