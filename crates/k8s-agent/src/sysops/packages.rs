//! Non-interactive Debian/Ubuntu APT package inspection, index refresh, and bounded upgrades.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use common::{
    AgentResponse, AptUpgradeMode, ErrorCode, HostPackageUpdateDto, HostPackagesOpResult,
    HostPackagesSnapshot, MAX_APT_LIST_PACKAGES, MAX_APT_UPGRADE_PACKAGES,
    MAX_SYSOPS_RESPONSE_FRAME_BYTES, UpgradeHostPackagesRequest, validate_debian_package_name,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::DPKG_LOCK_TIMEOUT_ARG;
use crate::process_guard::{
    ChildEnvMode, StreamEmitter, StreamingCommandSpec, run_streaming_command,
};

use super::{
    SysOpsCmdError, busy_err, combine_bounded_output, run_sysops_command, sanitize_single_line,
    truncate_utf8_bytes,
};

const APT_ANTI_BRICK_EXACT_DENYLIST: &[&str] = &["ssh"];
const APT_ANTI_BRICK_PREFIX_DENYLIST: &[&str] = &[
    "k8s-agent",
    "k8s-control-plane",
    "openssh",
    "sshd",
    "systemd",
    "ufw",
    "iptables",
    "nftables",
    "dbus",
];

fn is_anti_brick_denied_pkg(pkg: &str) -> bool {
    let base = pkg
        .split(':')
        .next()
        .unwrap_or(pkg)
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    APT_ANTI_BRICK_EXACT_DENYLIST.contains(&base.as_str())
        || APT_ANTI_BRICK_PREFIX_DENYLIST
            .iter()
            .any(|prefix| base.starts_with(prefix))
}

const APT_NONINTERACTIVE_ENV: &[(&str, &str)] = &[
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("NEEDRESTART_MODE", "l"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
];

fn apt_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.apt_bin {
        return b.as_str();
    }
    let _ = cfg;
    "apt"
}

fn apt_get_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.apt_get_bin {
        return b.as_str();
    }
    let _ = cfg;
    "apt-get"
}

/// Lists upgradable APT packages and checks `/var/run/reboot-required` (+ `.pkgs`).
pub async fn list_host_packages(cfg: &SysOpsAgentConfig) -> AgentResponse {
    match collect_packages_snapshot(cfg).await {
        Ok(snap) => AgentResponse::HostPackagesSnapshot(snap),
        Err((code, message)) => AgentResponse::Error { code, message },
    }
}

/// Runs shell-free `apt-get update` under `apt_sem(1)` with non-interactive env and dpkg lock 409 mapping.
pub async fn refresh_apt_index(cfg: &SysOpsAgentConfig, apt_sem: &Arc<Semaphore>) -> AgentResponse {
    let Ok(_permit) = apt_sem.try_acquire() else {
        return busy_err("apt");
    };
    let started = Instant::now();
    let apt_get = apt_get_program(cfg);
    let args = vec![
        "update".to_owned(),
        "-o".to_owned(),
        DPKG_LOCK_TIMEOUT_ARG.to_owned(),
    ];
    let cmd_res = match run_sysops_command(
        cfg,
        apt_get,
        &args,
        APT_NONINTERACTIVE_ENV,
        cfg.apt_timeout,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return err.into_response(apt_get),
    };
    let (output, combined_trunc) = combine_bounded_output(&cmd_res.stdout, &cmd_res.stderr);
    if !cmd_res.success {
        return map_apt_failure("apt-get update", cmd_res.exit_code, &output);
    }

    let snapshot = match collect_packages_snapshot(cfg).await {
        Ok(s) => s,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };
    let mut op = HostPackagesOpResult {
        mode: None,
        upgraded_packages: Vec::new(),
        exit_code: cmd_res.exit_code,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        output,
        output_truncated: cmd_res.truncated || combined_trunc,
        reboot_required: snapshot.reboot_required,
        snapshot,
    };
    bound_packages_op(&mut op);
    AgentResponse::HostPackagesOpResult(op)
}

enum ResolvedUpgradeTargets {
    Packages(Vec<String>),
    AlreadyUpToDate(HostPackagesOpResult),
}

async fn resolve_upgrade_targets(
    cfg: &SysOpsAgentConfig,
    req: &UpgradeHostPackagesRequest,
    started: Instant,
) -> Result<ResolvedUpgradeTargets, (ErrorCode, String)> {
    match req.mode {
        AptUpgradeMode::SelectedPackages => {
            let mut seen = HashSet::new();
            let mut deduped = Vec::new();
            for pkg in &req.packages {
                validate_debian_package_name(pkg)
                    .map_err(|err| (err.error_code(), err.to_string()))?;
                if is_anti_brick_denied_pkg(pkg) {
                    return Err((
                        ErrorCode::Forbidden,
                        format!(
                            "anti-brick denylist forbids upgrading package `{pkg}` via remote APT"
                        ),
                    ));
                }
                if seen.insert(pkg.clone()) {
                    deduped.push(pkg.clone());
                }
            }
            Ok(ResolvedUpgradeTargets::Packages(deduped))
        }
        AptUpgradeMode::SecurityOnly => {
            let pre_snap = collect_packages_snapshot(cfg).await?;
            if !pre_snap.apt_available {
                return Err((
                    ErrorCode::AgentUnreachable,
                    "RUNTIME_UNAVAILABLE: apt is not installed on this host".to_owned(),
                ));
            }
            let mut sec_pkgs = Vec::new();
            let mut seen = HashSet::new();
            for item in &pre_snap.upgradable {
                if item.is_security
                    && !is_anti_brick_denied_pkg(&item.name)
                    && validate_debian_package_name(&item.name).is_ok()
                    && seen.insert(item.name.clone())
                {
                    sec_pkgs.push(item.name.clone());
                    if sec_pkgs.len() >= MAX_APT_UPGRADE_PACKAGES {
                        break;
                    }
                }
            }
            if sec_pkgs.is_empty() {
                let mut op = HostPackagesOpResult {
                    mode: Some(req.mode),
                    upgraded_packages: Vec::new(),
                    exit_code: 0,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    output: "no security package upgrades available".to_owned(),
                    output_truncated: false,
                    reboot_required: pre_snap.reboot_required,
                    snapshot: pre_snap,
                };
                bound_packages_op(&mut op);
                return Ok(ResolvedUpgradeTargets::AlreadyUpToDate(op));
            }
            Ok(ResolvedUpgradeTargets::Packages(sec_pkgs))
        }
    }
}

fn build_apt_upgrade_args(target_pkgs: &[String]) -> Vec<String> {
    let mut args = vec![
        "install".to_owned(),
        "--only-upgrade".to_owned(),
        "-y".to_owned(),
        "-o".to_owned(),
        DPKG_LOCK_TIMEOUT_ARG.to_owned(),
        "-o".to_owned(),
        "Dpkg::Options::=--force-confdef".to_owned(),
        "-o".to_owned(),
        "Dpkg::Options::=--force-confold".to_owned(),
        "--".to_owned(),
    ];
    args.extend(target_pkgs.iter().cloned());
    args
}

/// Runs bounded shell-free `apt-get install --only-upgrade -y ... -- <validated pkgs>` under `apt_sem(1)`.
pub async fn upgrade_host_packages(
    cfg: &SysOpsAgentConfig,
    apt_sem: &Arc<Semaphore>,
    req: UpgradeHostPackagesRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = apt_sem.try_acquire() else {
        return busy_err("apt");
    };
    let started = Instant::now();

    let target_pkgs = match resolve_upgrade_targets(cfg, &req, started).await {
        Ok(ResolvedUpgradeTargets::Packages(pkgs)) => pkgs,
        Ok(ResolvedUpgradeTargets::AlreadyUpToDate(op)) => {
            return AgentResponse::HostPackagesOpResult(op);
        }
        Err((code, message)) => return AgentResponse::Error { code, message },
    };

    let args = build_apt_upgrade_args(&target_pkgs);
    let apt_get = apt_get_program(cfg);
    let cmd_res = match run_sysops_command(
        cfg,
        apt_get,
        &args,
        APT_NONINTERACTIVE_ENV,
        cfg.apt_timeout,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return err.into_response(apt_get),
    };
    let (output, combined_trunc) = combine_bounded_output(&cmd_res.stdout, &cmd_res.stderr);
    if !cmd_res.success {
        return map_apt_failure("apt-get install --only-upgrade", cmd_res.exit_code, &output);
    }

    let snapshot = match collect_packages_snapshot(cfg).await {
        Ok(s) => s,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };
    let mut op = HostPackagesOpResult {
        mode: Some(req.mode),
        upgraded_packages: target_pkgs,
        exit_code: cmd_res.exit_code,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        output,
        output_truncated: cmd_res.truncated || combined_trunc,
        reboot_required: snapshot.reboot_required,
        snapshot,
    };
    bound_packages_op(&mut op);
    AgentResponse::HostPackagesOpResult(op)
}

/// Streaming variant of [`upgrade_host_packages`]: acquires `apt_sem(1)` and streams live scrubbed
/// `apt-get install --only-upgrade` stdout/stderr chunks + phases over `emitter`, ending with `Done`/`Error`.
pub async fn upgrade_host_packages_stream(
    cfg: &SysOpsAgentConfig,
    apt_sem: &Arc<Semaphore>,
    req: UpgradeHostPackagesRequest,
    emitter: &StreamEmitter,
    cancel: &CancellationToken,
) {
    if let Err(err) = req.validate() {
        emitter
            .finish_error(err.error_code(), err.to_string())
            .await;
        return;
    }

    let Ok(_permit) = apt_sem.try_acquire() else {
        emitter
            .finish_error(
                ErrorCode::Conflict,
                "another `apt` operation is already in progress on this host",
            )
            .await;
        return;
    };

    let started = Instant::now();
    if emitter
        .emit_phase("resolve", "Resolving target APT packages for upgrade")
        .await
        .is_err()
    {
        return;
    }

    let target_pkgs = match resolve_upgrade_targets(cfg, &req, started).await {
        Ok(ResolvedUpgradeTargets::Packages(pkgs)) => pkgs,
        Ok(ResolvedUpgradeTargets::AlreadyUpToDate(op)) => {
            emitter.finish_done(0, serde_json::to_value(&op).ok()).await;
            return;
        }
        Err((code, message)) => {
            emitter.finish_error(code, message).await;
            return;
        }
    };

    if emitter
        .emit_phase(
            "upgrade",
            format!(
                "Running apt-get install --only-upgrade for {} package(s)",
                target_pkgs.len()
            ),
        )
        .await
        .is_err()
    {
        return;
    }

    let args = build_apt_upgrade_args(&target_pkgs);

    let extra_env: Vec<(String, Zeroizing<String>)> = APT_NONINTERACTIVE_ENV
        .iter()
        .map(|&(k, v)| (k.to_owned(), Zeroizing::new(v.to_owned())))
        .collect();
    let spec = StreamingCommandSpec {
        program: apt_get_program(cfg).to_owned(),
        args,
        cwd: None,
        env_mode: ChildEnvMode::MinimalSystemd,
        extra_env,
        timeout: cfg.apt_timeout,
        capture_tail_bytes: common::MAX_SYSOPS_OUTPUT_BYTES,
    };

    let outcome = match run_streaming_command(&spec, emitter, cancel).await {
        Ok(o) => o,
        Err(err) => {
            let (code, message) = err.into_error_pair();
            emitter.finish_error(code, message).await;
            return;
        }
    };

    if outcome.stalled {
        return;
    }
    if outcome.cancelled {
        emitter.finish_done(-1, None).await;
        return;
    }
    if outcome.timed_out {
        emitter
            .finish_error(
                ErrorCode::UpstreamTimeout,
                format!("apt-get timed out after {}s", cfg.apt_timeout.as_secs()),
            )
            .await;
        return;
    }
    if !outcome.success {
        let (code, message) = map_apt_failure_err(
            "apt-get install --only-upgrade",
            outcome.exit_code,
            &outcome.captured_output,
        );
        emitter.finish_error(code, message).await;
        return;
    }

    if emitter
        .emit_phase("refresh", "Collecting post-upgrade package snapshot")
        .await
        .is_err()
    {
        return;
    }
    let snapshot = match collect_packages_snapshot(cfg).await {
        Ok(s) => s,
        Err((code, message)) => {
            emitter.finish_error(code, message).await;
            return;
        }
    };
    let mut op = HostPackagesOpResult {
        mode: Some(req.mode),
        upgraded_packages: target_pkgs,
        exit_code: outcome.exit_code,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        output: outcome.captured_output,
        output_truncated: outcome.captured_truncated,
        reboot_required: snapshot.reboot_required,
        snapshot,
    };
    bound_packages_op(&mut op);
    emitter
        .finish_done(op.exit_code, serde_json::to_value(&op).ok())
        .await;
}

pub(crate) async fn collect_packages_snapshot(
    cfg: &SysOpsAgentConfig,
) -> Result<HostPackagesSnapshot, (ErrorCode, String)> {
    let reboot_path = cfg.reboot_required_path.clone();
    let (reboot_required, reboot_required_pkgs) =
        tokio::task::spawn_blocking(move || read_reboot_required(&reboot_path))
            .await
            .unwrap_or((false, Vec::new()));

    let apt = apt_program(cfg);
    let args = vec!["list".to_owned(), "--upgradable".to_owned()];
    match run_sysops_command(cfg, apt, &args, APT_NONINTERACTIVE_ENV, cfg.fast_timeout).await {
        Ok(res) if res.success => {
            let (upgradable, total_upgradable, security_upgradable, truncated) =
                parse_apt_upgradable(&res.stdout);
            let mut snap = HostPackagesSnapshot {
                checked_at: Utc::now(),
                apt_available: true,
                upgradable,
                total_upgradable,
                security_upgradable,
                truncated: truncated || res.truncated,
                reboot_required,
                reboot_required_pkgs,
            };
            bound_packages_snapshot(&mut snap);
            Ok(snap)
        }
        Err(SysOpsCmdError::NotFound(_)) => Ok(HostPackagesSnapshot {
            checked_at: Utc::now(),
            apt_available: false,
            upgradable: Vec::new(),
            total_upgradable: 0,
            security_upgradable: 0,
            truncated: false,
            reboot_required,
            reboot_required_pkgs,
        }),
        Ok(res) => {
            let (detail, _) = combine_bounded_output(&res.stdout, &res.stderr);
            Err(map_apt_failure_err(
                "apt list --upgradable",
                res.exit_code,
                &detail,
            ))
        }
        Err(err) => Err(err.into_err(apt)),
    }
}

const MAX_REBOOT_PKGS_BYTES: u64 = 64 * 1024;

/// Parses and deduplicates `/var/run/reboot-required.pkgs` lines preserving first-seen order.
pub fn parse_reboot_required_pkgs(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut pkgs = Vec::new();
    for line in raw.lines() {
        let clean = sanitize_single_line(line, 128);
        if clean.is_empty() {
            continue;
        }
        if seen.insert(clean.clone()) {
            pkgs.push(clean);
            if pkgs.len() >= MAX_APT_LIST_PACKAGES {
                break;
            }
        }
    }
    pkgs
}

fn read_reboot_required(reboot_path: &Path) -> (bool, Vec<String>) {
    let exists = std::fs::symlink_metadata(reboot_path).is_ok();
    if !exists {
        return (false, Vec::new());
    }
    let pkgs_path = Path::new(&format!("{}.pkgs", reboot_path.display())).to_path_buf();
    let Some(raw) = read_bounded_regular_text(&pkgs_path, MAX_REBOOT_PKGS_BYTES) else {
        return (true, Vec::new());
    };
    (true, parse_reboot_required_pkgs(&raw))
}

fn read_bounded_regular_text(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;

    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

        let parent = path.parent()?;
        let name = path.file_name()?;
        // Allow symlinked parent dirs (Ubuntu 24.04 / Debian 13 symlink `/var/run -> /run`),
        // while keeping `OFlags::NOFOLLOW` + `fstat` RegularFile check on the leaf file below.
        let dir_fd = openat(
            CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .ok()?;
        let st = fstat(&fd).ok()?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return None;
        }
        let file = std::fs::File::from(fd);
        let mut buf = Vec::new();
        file.take(max_bytes).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        let file = std::fs::File::open(path).ok()?;
        let mut buf = Vec::new();
        file.take(max_bytes).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Parses `apt list --upgradable` output into `(packages, total_upgradable, security_upgradable, truncated)`,
/// deduplicating by `(name, arch)` while preserving first-seen order and upgrading `is_security` to `true`
/// if any duplicate suite line is a `-security` pocket.
pub fn parse_apt_upgradable(raw: &str) -> (Vec<HostPackageUpdateDto>, u32, u32, bool) {
    let mut pkgs: Vec<HostPackageUpdateDto> = Vec::new();
    let mut seen: HashMap<(String, String), (Option<usize>, bool)> = HashMap::new();
    let mut total: u32 = 0;
    let mut security: u32 = 0;
    let mut truncated = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Listing")
            || trimmed.starts_with("WARNING:")
            || !trimmed.contains('/')
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name_suite) = parts.next() else {
            continue;
        };
        let Some((name, suite)) = name_suite.split_once('/') else {
            continue;
        };
        let Some(candidate) = parts.next() else {
            continue;
        };
        let Some(arch) = parts.next() else {
            continue;
        };
        let clean_name = sanitize_single_line(name, 128);
        let clean_arch = sanitize_single_line(arch, 32);
        if clean_name.is_empty() {
            continue;
        }
        let clean_suite = sanitize_single_line(suite, 128);
        let is_security = suite.to_ascii_lowercase().contains("-security");
        let key = (clean_name.clone(), clean_arch.clone());

        if let Some((maybe_idx, was_security)) = seen.get_mut(&key) {
            if is_security && !*was_security {
                *was_security = true;
                security = security.saturating_add(1);
                if let Some(idx) = *maybe_idx {
                    pkgs[idx].is_security = true;
                    pkgs[idx].suite = clean_suite;
                }
            }
            continue;
        }

        let current = extract_upgradable_from(trimmed).unwrap_or_else(|| "unknown".to_owned());
        total = total.saturating_add(1);
        if is_security {
            security = security.saturating_add(1);
        }
        let pkg_idx = if pkgs.len() < MAX_APT_LIST_PACKAGES {
            let idx = pkgs.len();
            pkgs.push(HostPackageUpdateDto {
                name: clean_name,
                current_version: sanitize_single_line(&current, 128),
                candidate_version: sanitize_single_line(candidate, 128),
                arch: clean_arch,
                suite: clean_suite,
                is_security,
            });
            Some(idx)
        } else {
            truncated = true;
            None
        };
        seen.insert(key, (pkg_idx, is_security));
    }

    (pkgs, total, security, truncated)
}

fn extract_upgradable_from(line: &str) -> Option<String> {
    let marker = "[upgradable from:";
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
    let end = rest.find(']')?;
    let val = rest[..end].trim();
    (!val.is_empty()).then(|| val.to_owned())
}

fn is_dpkg_lock_error(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("could not get lock")
        || lower.contains("frontend lock")
        || lower.contains("unable to acquire the dpkg")
        || lower.contains("is another process using it")
}

fn map_apt_failure_err(op: &str, exit_code: i32, output: &str) -> (ErrorCode, String) {
    if is_dpkg_lock_error(output) {
        return (
            ErrorCode::Conflict,
            format!(
                "{op} blocked by concurrent dpkg/apt lock: {}",
                sanitize_single_line(output, 512)
            ),
        );
    }
    (
        ErrorCode::InternalError,
        format!(
            "{op} failed (exit {exit_code}): {}",
            sanitize_single_line(output, 512)
        ),
    )
}

fn map_apt_failure(op: &str, exit_code: i32, output: &str) -> AgentResponse {
    let (code, message) = map_apt_failure_err(op, exit_code, output);
    AgentResponse::Error { code, message }
}

fn bound_packages_snapshot(snap: &mut HostPackagesSnapshot) {
    while serde_json::to_vec(snap).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if snap.upgradable.len() > 1 {
            let next_len = snap.upgradable.len() / 2;
            snap.upgradable.truncate(next_len);
            snap.truncated = true;
        } else {
            break;
        }
    }
}

fn bound_packages_op(op: &mut HostPackagesOpResult) {
    while serde_json::to_vec(op).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if op.output.len() > 1024 {
            let next_len = op.output.len() / 2;
            op.output = truncate_utf8_bytes(&op.output, next_len);
            op.output_truncated = true;
            continue;
        }
        if op.snapshot.upgradable.len() > 1 {
            let next_len = op.snapshot.upgradable.len() / 2;
            op.snapshot.upgradable.truncate(next_len);
            op.snapshot.truncated = true;
        } else {
            break;
        }
    }
}
