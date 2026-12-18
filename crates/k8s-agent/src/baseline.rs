//! Read-only host baseline & HIDS/FIM collection (`kernel_release`, fixed `/proc/sys` allowlist,
//! allowlisted `systemctl`, zero-content SHA-256 FIM watchlist, wildcard TCP listeners, Docker metadata & privileged containers).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentResponse, CaptureHostBaselineRequest, ErrorCode, FimFileDigest, HostBaselineSnapshot,
    InStreamRedactor, MAX_HOST_BASELINE_SYSCTL_KEYS, MAX_HOST_BASELINE_SYSTEMD_UNITS,
    MAX_HOST_BASELINE_WILDCARD_LISTENERS, ValidatedUnitName,
};
use futures_util::future::join_all;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::docker_ops::DockerOps;

const MAX_SYSCTL_READ_BYTES: u64 = 256;
const MAX_KERNEL_RELEASE_CHARS: usize = 128;
const MAX_SYSTEMCTL_STDOUT_BYTES: u64 = 256;
const MAX_FIM_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROC_NET_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROC_NET_LINES: usize = 32_768;
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(3);
const SYSTEMCTL_CONCURRENCY: usize = 4;

/// Fixed high-value POSIX identity & SSH integrity watchlist hashed strictly zero-content (SHA-256 + metadata ONLY).
pub const FIM_WATCHLIST_PATHS: [&str; 5] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/root/.ssh/authorized_keys",
];

/// Compiled read-only `/proc/sys/...` allowlist captured by [`capture_host_baseline`].
pub const BASELINE_SYSCTL_ALLOWLIST: &[(&str, &str)] = &[
    ("kernel.randomize_va_space", "sys/kernel/randomize_va_space"),
    ("kernel.kptr_restrict", "sys/kernel/kptr_restrict"),
    ("kernel.dmesg_restrict", "sys/kernel/dmesg_restrict"),
    (
        "kernel.perf_event_paranoid",
        "sys/kernel/perf_event_paranoid",
    ),
    (
        "kernel.unprivileged_bpf_disabled",
        "sys/kernel/unprivileged_bpf_disabled",
    ),
    ("net.ipv4.ip_forward", "sys/net/ipv4/ip_forward"),
    (
        "net.ipv4.conf.all.rp_filter",
        "sys/net/ipv4/conf/all/rp_filter",
    ),
    ("net.ipv4.tcp_syncookies", "sys/net/ipv4/tcp_syncookies"),
    ("vm.swappiness", "sys/vm/swappiness"),
    ("vm.overcommit_memory", "sys/vm/overcommit_memory"),
    ("fs.file-max", "sys/fs/file-max"),
    ("fs.suid_dumpable", "sys/fs/suid_dumpable"),
];

/// Captures a bounded, deterministic, read-only [`HostBaselineSnapshot`] with zero shell invocation.
pub async fn capture_host_baseline(
    req: CaptureHostBaselineRequest,
    proc_root: PathBuf,
    root_mount: PathBuf,
    allowed_systemd_units: &[String],
    docker: &DockerOps,
) -> AgentResponse {
    capture_host_baseline_internal(
        req,
        proc_root,
        root_mount,
        allowed_systemd_units,
        docker,
        None,
    )
    .await
}

/// Test-only entrypoint permitting an explicit `systemctl` binary path without mutating process `PATH`.
#[cfg(any(test, feature = "test-support"))]
pub async fn capture_host_baseline_with_systemctl_override(
    req: CaptureHostBaselineRequest,
    proc_root: PathBuf,
    root_mount: PathBuf,
    allowed_systemd_units: &[String],
    docker: &DockerOps,
    systemctl_override: Option<&str>,
) -> AgentResponse {
    capture_host_baseline_internal(
        req,
        proc_root,
        root_mount,
        allowed_systemd_units,
        docker,
        systemctl_override,
    )
    .await
}

async fn capture_host_baseline_internal(
    req: CaptureHostBaselineRequest,
    proc_root: PathBuf,
    root_mount: PathBuf,
    allowed_systemd_units: &[String],
    docker: &DockerOps,
    systemctl_override: Option<&str>,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: InStreamRedactor::redact_str(&err.to_string()),
        };
    }

    let proc_res = tokio::task::spawn_blocking(move || {
        collect_proc_and_hids_baseline(&proc_root, &root_mount)
    })
    .await;
    let (kernel_release, sysctl, fim_files, wildcard_listeners) = match proc_res {
        Ok(res) => res,
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: InStreamRedactor::redact_str(&format!(
                    "host baseline procfs/FIM scan failed: {err}"
                )),
            };
        }
    };

    let systemd_units = collect_systemd_units(allowed_systemd_units, systemctl_override).await;

    let (
        (docker_server_version, docker_storage_driver, docker_cgroup_driver),
        privileged_containers,
    ) = if req.include_docker {
        let meta = docker.baseline_metadata().await;
        let priv_list = docker.list_privileged_running_containers().await;
        (meta, priv_list)
    } else {
        ((None, None, None), Vec::new())
    };

    let snapshot = HostBaselineSnapshot {
        kernel_release,
        os_arch: std::env::consts::ARCH.to_owned(),
        sysctl,
        systemd_units,
        docker_server_version,
        docker_storage_driver,
        docker_cgroup_driver,
        fim_files,
        wildcard_listeners,
        privileged_containers,
        captured_at: Utc::now(),
    };

    if let Err(err) = snapshot.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: InStreamRedactor::redact_str(&format!(
                "host baseline snapshot validation failed: {err}"
            )),
        };
    }

    AgentResponse::HostBaseline(snapshot)
}

fn collect_proc_and_hids_baseline(
    proc_root: &Path,
    root_mount: &Path,
) -> (
    String,
    BTreeMap<String, String>,
    BTreeMap<String, FimFileDigest>,
    Vec<String>,
) {
    let kernel_release = read_bounded_proc_entry(&proc_root.join("sys/kernel/osrelease"))
        .map(|val| {
            val.chars()
                .take(MAX_KERNEL_RELEASE_CHARS)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_owned());

    let mut sysctl = BTreeMap::new();
    for &(key, rel_path) in BASELINE_SYSCTL_ALLOWLIST
        .iter()
        .take(MAX_HOST_BASELINE_SYSCTL_KEYS)
    {
        if let Some(val) = read_bounded_proc_entry(&proc_root.join(rel_path)) {
            sysctl.insert(key.to_owned(), val);
        }
    }

    let fim_files = collect_fim_digests(root_mount);
    let wildcard_listeners = collect_wildcard_tcp_listeners(proc_root);

    (kernel_release, sysctl, fim_files, wildcard_listeners)
}

/// Computes zero-content SHA-256 + ownership/mode metadata for [`FIM_WATCHLIST_PATHS`] under `root_mount`.
/// Strictly rejects symlinks (including intermediate path components) and non-regular files (FIFOs/devices).
pub fn collect_fim_digests(root_mount: &Path) -> BTreeMap<String, FimFileDigest> {
    let mut out = BTreeMap::new();
    for &abs_path in &FIM_WATCHLIST_PATHS {
        let digest = hash_fim_target(root_mount, abs_path);
        out.insert(abs_path.to_owned(), digest);
    }
    out
}

fn absent_fim_digest() -> FimFileDigest {
    FimFileDigest {
        present: false,
        sha256: None,
        uid: None,
        gid: None,
        mode_octal: None,
        size_bytes: None,
    }
}

#[cfg(unix)]
fn hash_fim_target(root_mount: &Path, abs_path: &str) -> FimFileDigest {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

    let rel = abs_path.trim_start_matches('/');
    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return absent_fim_digest();
    }

    let mut dir_fd = match openat(
        CWD,
        root_mount,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return absent_fim_digest(),
    };

    for &seg in &segments[..segments.len() - 1] {
        dir_fd = match openat(
            &dir_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => return absent_fim_digest(),
        };
    }

    let file_name = segments[segments.len() - 1];
    let file_fd = match openat(
        &dir_fd,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return absent_fim_digest(),
    };

    let Ok(st) = fstat(&file_fd) else {
        return absent_fim_digest();
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return absent_fim_digest();
    }

    let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
    let uid = Some(st.st_uid);
    let gid = Some(st.st_gid);
    let mode_octal = Some(format!("{:04o}", st.st_mode & 0o7777));

    if size_bytes > MAX_FIM_FILE_BYTES {
        return FimFileDigest {
            present: true,
            sha256: None,
            uid,
            gid,
            mode_octal,
            size_bytes: Some(size_bytes),
        };
    }

    let file = File::from(file_fd);
    let sha256 = stream_sha256_bounded(file);
    FimFileDigest {
        present: true,
        sha256,
        uid,
        gid,
        mode_octal,
        size_bytes: Some(size_bytes),
    }
}

#[cfg(not(unix))]
fn hash_fim_target(root_mount: &Path, abs_path: &str) -> FimFileDigest {
    let rel = abs_path.trim_start_matches('/');
    let mut cur = root_mount.to_path_buf();
    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return absent_fim_digest();
    }

    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return absent_fim_digest();
        };
        if meta.file_type().is_symlink() {
            return absent_fim_digest();
        }
        let is_last = idx + 1 == segments.len();
        if is_last && !meta.is_file() {
            return absent_fim_digest();
        }
        if !is_last && !meta.is_dir() {
            return absent_fim_digest();
        }
    }

    let Ok(file) = File::open(&cur) else {
        return absent_fim_digest();
    };
    let Ok(meta) = file.metadata() else {
        return absent_fim_digest();
    };
    if !meta.is_file() {
        return absent_fim_digest();
    }
    let size_bytes = meta.len();
    let sha256 = if size_bytes > MAX_FIM_FILE_BYTES {
        None
    } else {
        stream_sha256_bounded(file)
    };
    FimFileDigest {
        present: true,
        sha256,
        uid: None,
        gid: None,
        mode_octal: None,
        size_bytes: Some(size_bytes),
    }
}

fn stream_sha256_bounded(file: File) -> Option<String> {
    let mut reader = file.take(MAX_FIM_FILE_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FIM_FILE_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Parses `{proc_root}/net/tcp` and `{proc_root}/net/tcp6` `LISTEN` (`0A`) entries bound to wildcard
/// (`0.0.0.0` or `::`), returning a sorted, deduplicated bounded list (`0.0.0.0:<port>/tcp`, `[::]:<port>/tcp`).
pub fn collect_wildcard_tcp_listeners(proc_root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut remaining = MAX_PROC_NET_LINES;

    for (rel, is_ipv6) in [("net/tcp", false), ("net/tcp6", true)] {
        if remaining == 0 {
            break;
        }
        let path = proc_root.join(rel);
        let Some(file) = open_proc_regular_non_symlink(&path) else {
            continue;
        };
        let reader = BufReader::new(file.take(MAX_PROC_NET_BYTES));
        parse_proc_net_wildcards(reader, is_ipv6, &mut found, &mut remaining);
    }

    found
        .into_iter()
        .take(MAX_HOST_BASELINE_WILDCARD_LISTENERS)
        .collect()
}

fn parse_proc_net_wildcards<R: BufRead>(
    reader: R,
    is_ipv6: bool,
    out: &mut BTreeSet<String>,
    remaining_lines: &mut usize,
) {
    let mut lines = reader.lines();
    if lines.next().is_none() {
        return;
    }
    for line_res in lines {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        if *remaining_lines == 0 {
            break;
        }
        *remaining_lines -= 1;

        let mut cols = line.split_whitespace();
        let _sl = cols.next();
        let Some(local_col) = cols.next() else {
            continue;
        };
        let _rem = cols.next();
        let Some(state_hex) = cols.next() else {
            continue;
        };
        if !state_hex.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((ip, port)) = parse_proc_local_addr_for_wildcard(local_col, is_ipv6) else {
            continue;
        };
        match ip {
            IpAddr::V4(v4) if v4.is_unspecified() => {
                out.insert(format!("{}:{port}/tcp", Ipv4Addr::UNSPECIFIED));
            }
            IpAddr::V6(v6) if v6.is_unspecified() => {
                out.insert(format!("[{}]:{port}/tcp", Ipv6Addr::UNSPECIFIED));
            }
            _ => {}
        }
    }
}

fn parse_proc_local_addr_for_wildcard(col: &str, is_ipv6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = col.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        return Some((IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())), port));
    }
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (idx, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let start = idx * 8;
        let word = u32::from_str_radix(&ip_hex[start..start + 8], 16).ok()?;
        *chunk = word.to_ne_bytes();
    }
    let v6 = Ipv6Addr::from(bytes);
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return Some((IpAddr::V4(mapped), port));
    }
    Some((IpAddr::V6(v6), port))
}

#[cfg(unix)]
fn open_proc_regular_non_symlink(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(file)
}

#[cfg(not(unix))]
fn open_proc_regular_non_symlink(path: &Path) -> Option<File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    File::open(path).ok()
}

fn read_bounded_proc_entry(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }

    let file = File::open(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    let post_meta = fs::symlink_metadata(path).ok()?;
    if post_meta.file_type().is_symlink() || !fd_meta.is_file() {
        return None;
    }

    let mut buf = Vec::new();
    file.take(MAX_SYSCTL_READ_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let lossy = String::from_utf8_lossy(&buf);
    let redacted = InStreamRedactor::redact_str(lossy.trim());
    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    Some(trimmed.chars().take(256).collect())
}

async fn collect_systemd_units(
    allowed_systemd_units: &[String],
    systemctl_override: Option<&str>,
) -> BTreeMap<String, String> {
    if allowed_systemd_units.is_empty() {
        return BTreeMap::new();
    }

    let mut seen = HashSet::new();
    let mut validated_units = Vec::new();
    for raw in allowed_systemd_units {
        if validated_units.len() >= MAX_HOST_BASELINE_SYSTEMD_UNITS {
            break;
        }
        let Ok(unit) = ValidatedUnitName::parse(raw.trim()) else {
            continue;
        };
        if seen.insert(unit.as_str().to_owned()) {
            validated_units.push(unit);
        }
    }

    if validated_units.is_empty() {
        return BTreeMap::new();
    }

    #[cfg(target_os = "linux")]
    let systemctl_program: Option<&str> = systemctl_override.or(Some("systemctl"));
    #[cfg(not(target_os = "linux"))]
    let systemctl_program: Option<&str> = systemctl_override;

    let Some(program) = systemctl_program else {
        return validated_units
            .into_iter()
            .map(|u| (u.as_str().to_owned(), "unknown".to_owned()))
            .collect();
    };

    let sem = Arc::new(Semaphore::new(SYSTEMCTL_CONCURRENCY));
    let futures = validated_units.into_iter().map(|unit| {
        let sem = Arc::clone(&sem);
        async move {
            let Ok(_permit) = sem.acquire().await else {
                return (unit.as_str().to_owned(), "unknown".to_owned());
            };
            let state = query_systemctl_is_active(program, &unit).await;
            (unit.as_str().to_owned(), state)
        }
    });

    join_all(futures).await.into_iter().collect()
}

async fn query_systemctl_is_active(program: &str, unit: &ValidatedUnitName) -> String {
    let mut cmd = Command::new(program);
    cmd.args(["is-active", "--", unit.as_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(unit = %unit, error = %err, "systemctl is-active spawn skipped/failed");
            return "unknown".to_owned();
        }
    };

    let stdout_pipe = child.stdout.take();
    let exec_fut = async {
        let mut out_buf = Vec::new();
        if let Some(pipe) = stdout_pipe
            && let Err(err) = pipe
                .take(MAX_SYSTEMCTL_STDOUT_BYTES)
                .read_to_end(&mut out_buf)
                .await
        {
            tracing::debug!(unit = %unit, error = %err, "systemctl stdout read error");
        }
        let _status = child.wait().await?;
        Ok::<Vec<u8>, std::io::Error>(out_buf)
    };

    match tokio::time::timeout(SYSTEMCTL_TIMEOUT, exec_fut).await {
        Ok(Ok(bytes)) => {
            let raw = String::from_utf8_lossy(&bytes);
            match raw.trim().to_ascii_lowercase().as_str() {
                "active" => "active".to_owned(),
                "inactive" => "inactive".to_owned(),
                "failed" => "failed".to_owned(),
                _ => "unknown".to_owned(),
            }
        }
        Ok(Err(err)) => {
            tracing::debug!(unit = %unit, error = %err, "systemctl wait error");
            "unknown".to_owned()
        }
        Err(_) => {
            if let Err(err) = child.kill().await {
                tracing::debug!(unit = %unit, error = %err, "failed killing timed-out systemctl");
            }
            if let Err(err) = child.wait().await {
                tracing::debug!(unit = %unit, error = %err, "failed reaping timed-out systemctl");
            }
            "unknown".to_owned()
        }
    }
}
