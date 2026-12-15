//! Bounded `/proc/sys` inspection and fail-closed atomic `99-k8sagents-managed.conf` drop-in writes with rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use common::{
    AgentResponse, ApplySysctlDropInRequest, ApplySysctlDropInResponse, ErrorCode,
    InspectSysctlRequest, InspectSysctlResponse, MANAGED_SYSCTL_FILENAME, MAX_SYSCTL_ENTRIES,
    MAX_SYSCTL_VALUE_LEN, SysctlEntry, validate_sysctl_response_key,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::{SYSCTL_APPLY_TIMEOUT, SYSOPS_DEFAULT_FILE_MODE};
use crate::sysops::{SysOpsCmdError, busy_err, run_sysops_command, truncate_utf8_bytes};

const INSPECT_SUBTREES: [&str; 4] = ["net", "vm", "fs", "kernel"];
const WRITABLE_PREFIXES: [&str; 3] = ["net.", "vm.", "fs."];

/// Security-sensitive sysctl keys permanently denied from remote mutation even when `AGENT_ALLOW_SYSCTL_WRITE=true`.
const DENYLISTED_WRITABLE_KEYS: &[&str] = &[
    "fs.suid_dumpable",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "fs.protected_fifos",
    "fs.protected_regular",
    "vm.mmap_min_addr",
    "vm.unprivileged_userfaultfd",
    "net.core.bpf_jit_harden",
    "net.core.bpf_jit_enable",
    "net.core.bpf_jit_kallsyms",
];

/// Read-only `/proc/sys` key prefixes/segments skipped during inspection.
const SKIP_READ_PREFIXES: &[&str] = &["kernel.random."];
const MAX_MANAGED_FILE_BYTES: u64 = 64 * 1024;
const SYSCTL_TMP_PREFIX: &str = ".k8sagents-sysctl-tmp-";

/// Returns `true` iff `key` is permitted for remote mutation under the `net.`/`vm.`/`fs.` allowlist
/// and passes the permanent security denylist (`kernel.*` is ALWAYS rejected).
pub(crate) fn is_writable_sysctl_key(key: &str) -> bool {
    if !WRITABLE_PREFIXES.iter().any(|p| key.starts_with(p)) {
        return false;
    }
    !DENYLISTED_WRITABLE_KEYS.contains(&key)
}

/// Inspects `/proc/sys/{net,vm,fs,kernel}` safely (`O_NOFOLLOW`, `<= 256` entries, `<= 256B` value),
/// honoring an optional signed `SysctlWrite` lease for `writable` reporting.
pub(super) async fn inspect_sysctl_with_lease(
    proc_root: &Path,
    cfg: &SysOpsAgentConfig,
    req: InspectSysctlRequest,
    lease_granted: bool,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    let proc_root = proc_root.to_path_buf();
    let dropin_dir = cfg.sysctl_dropin_dir.clone();
    let allow_write = cfg.allow_sysctl_write || lease_granted;

    let res = tokio::task::spawn_blocking(move || {
        inspect_sysctl_blocking(&proc_root, &dropin_dir, allow_write, &req)
    })
    .await;

    match res {
        Ok(Ok(resp)) => {
            if let Err(err) = resp.validate() {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("inspect sysctl response failed validation: {err}"),
                };
            }
            AgentResponse::SysctlInspection(resp)
        }
        Ok(Err((code, message))) => AgentResponse::Error { code, message },
        Err(join_err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("inspect sysctl task failed: {join_err}"),
        },
    }
}

/// Applies validated `sysctl` entries atomically to `99-k8sagents-managed.conf` with full file + live
/// kernel rollback on failure, honoring an optional signed `SysctlWrite` lease, Debian `/usr/sbin/sysctl`
/// PATH search, and direct `/proc/sys` fallback when `sysctl` binary is absent.
pub(super) async fn apply_sysctl_dropin_with_lease(
    proc_root: &Path,
    cfg: &SysOpsAgentConfig,
    sysctl_sem: &Arc<Semaphore>,
    req: ApplySysctlDropInRequest,
    sysctl_bin: &str,
    lease_granted: bool,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }

    if !cfg.allow_sysctl_write && !lease_granted {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message:
                "sysctl mutations require a signed SysctlWrite lease or AGENT_ALLOW_SYSCTL_WRITE=true"
                    .to_owned(),
        };
    }

    for kv in &req.entries {
        if !is_writable_sysctl_key(&kv.key) {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: format!(
                    "sysctl key `{}` is forbidden (only non-denylisted net.*/vm.*/fs.* keys are writable)",
                    kv.key
                ),
            };
        }
    }

    let Ok(_permit) = Arc::clone(sysctl_sem).try_acquire_owned() else {
        return busy_err("sysctl");
    };

    let resolved_sysctl = resolve_sysctl_binary(sysctl_bin);
    let dropin_path = cfg.sysctl_dropin_dir.join(MANAGED_SYSCTL_FILENAME);
    let dropin_path_str = dropin_path.to_string_lossy().into_owned();

    // Capture live `/proc/sys` values pre-apply so partial multi-key mutations roll back cleanly.
    let proc_snap_root = proc_root.to_path_buf();
    let keys_to_snap: Vec<String> = req.entries.iter().map(|kv| kv.key.clone()).collect();
    let live_snapshot = tokio::task::spawn_blocking(move || {
        snapshot_live_sysctl_values(&proc_snap_root, &keys_to_snap)
    })
    .await
    .unwrap_or_default();

    if !req.persist {
        let mut args = Vec::with_capacity(req.entries.len() + 1);
        args.push("-w".to_owned());
        for kv in &req.entries {
            args.push(format!("{}={}", kv.key, kv.value));
        }
        return match run_sysops_command(cfg, &resolved_sysctl, &args, &[], SYSCTL_APPLY_TIMEOUT)
            .await
        {
            Ok(out) if out.success => finish_apply_response(req.entries, dropin_path_str, false),
            Err(SysOpsCmdError::NotFound(_)) => {
                let proc_w = proc_root.to_path_buf();
                let entries_w = req.entries.clone();
                let fallback_res = tokio::task::spawn_blocking(move || {
                    write_live_sysctl_values_to_proc(&proc_w, &entries_w)
                })
                .await;
                match fallback_res {
                    Ok(Ok(())) => finish_apply_response(req.entries, dropin_path_str, false),
                    Ok(Err(err_msg)) => {
                        let live_note = if !live_snapshot.is_empty() {
                            restore_live_sysctl_values(
                                proc_root,
                                cfg,
                                &resolved_sysctl,
                                &live_snapshot,
                            )
                            .await
                        } else {
                            String::new()
                        };
                        AgentResponse::Error {
                            code: ErrorCode::InternalError,
                            message: format!(
                                "direct /proc/sys fallback failed: {err_msg}{live_note}"
                            ),
                        }
                    }
                    Err(join_err) => AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!("direct /proc/sys fallback task failed: {join_err}"),
                    },
                }
            }
            other => {
                let live_note = if req.entries.len() > 1 && !live_snapshot.is_empty() {
                    restore_live_sysctl_values(proc_root, cfg, &resolved_sysctl, &live_snapshot)
                        .await
                } else {
                    String::new()
                };
                match other {
                    Ok(out) => AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "sysctl -w failed (exit {}): {}{live_note}",
                            out.exit_code,
                            truncate_utf8_bytes(pick_err_text(&out.stderr, &out.stdout), 768)
                        ),
                    },
                    Err(err) => {
                        let (code, msg) = err.into_err(&resolved_sysctl);
                        AgentResponse::Error {
                            code,
                            message: format!("{msg}{live_note}"),
                        }
                    }
                }
            }
        };
    }

    let dir_clone = cfg.sysctl_dropin_dir.clone();
    let entries_clone = req.entries.clone();
    let staged = match tokio::task::spawn_blocking(move || {
        stage_managed_dropin_blocking(&dir_clone, &entries_clone)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err((code, message))) => return AgentResponse::Error { code, message },
        Err(join_err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("sysctl drop-in staging task failed: {join_err}"),
            };
        }
    };

    let apply_args = vec!["-p".to_owned(), dropin_path_str.clone()];
    let apply_res = run_sysops_command(
        cfg,
        &resolved_sysctl,
        &apply_args,
        &[],
        SYSCTL_APPLY_TIMEOUT,
    )
    .await;

    match apply_res {
        Ok(out) if out.success => finish_apply_response(req.entries, dropin_path_str, true),
        Err(SysOpsCmdError::NotFound(_)) => {
            let proc_w = proc_root.to_path_buf();
            let entries_w = req.entries.clone();
            let fallback_res = tokio::task::spawn_blocking(move || {
                write_live_sysctl_values_to_proc(&proc_w, &entries_w)
            })
            .await;
            match fallback_res {
                Ok(Ok(())) => finish_apply_response(req.entries, dropin_path_str, true),
                Ok(Err(err_msg)) => {
                    let dir_rb = cfg.sysctl_dropin_dir.clone();
                    let rb_res = tokio::task::spawn_blocking(move || {
                        rollback_managed_dropin_blocking(&dir_rb, staged)
                    })
                    .await;
                    let mut rollback_note = match rb_res {
                        Ok(Ok(())) => "managed drop-in atomically rolled back".to_owned(),
                        Ok(Err(e)) => format!("rollback file restore failed: {e}"),
                        Err(e) => format!("rollback task panicked: {e}"),
                    };
                    if !live_snapshot.is_empty() {
                        rollback_note.push_str(
                            &restore_live_sysctl_values(
                                proc_root,
                                cfg,
                                &resolved_sysctl,
                                &live_snapshot,
                            )
                            .await,
                        );
                    }
                    AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!(
                            "direct /proc/sys fallback failed: {err_msg} ({rollback_note})"
                        ),
                    }
                }
                Err(join_err) => AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("direct /proc/sys fallback task failed: {join_err}"),
                },
            }
        }
        other => {
            let had_prior = staged.prior_bytes.is_some();
            let dir_rb = cfg.sysctl_dropin_dir.clone();
            let rb_res = tokio::task::spawn_blocking(move || {
                rollback_managed_dropin_blocking(&dir_rb, staged)
            })
            .await;

            let mut rollback_note = match rb_res {
                Ok(Ok(())) => "managed drop-in atomically rolled back".to_owned(),
                Ok(Err(e)) => format!("rollback file restore failed: {e}"),
                Err(e) => format!("rollback task panicked: {e}"),
            };

            if had_prior {
                match run_sysops_command(
                    cfg,
                    &resolved_sysctl,
                    &apply_args,
                    &[],
                    SYSCTL_APPLY_TIMEOUT,
                )
                .await
                {
                    Ok(re) if re.success => {
                        rollback_note.push_str("; prior sysctl profile re-applied");
                    }
                    Ok(re) => {
                        rollback_note.push_str(&format!(
                            "; warning: re-applying prior drop-in exited with code {}",
                            re.exit_code
                        ));
                    }
                    Err(_) => {
                        rollback_note.push_str("; warning: re-applying prior drop-in failed");
                    }
                }
            }

            if !live_snapshot.is_empty() {
                rollback_note.push_str(
                    &restore_live_sysctl_values(proc_root, cfg, &resolved_sysctl, &live_snapshot)
                        .await,
                );
            }

            match other {
                Ok(out) => AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!(
                        "sysctl -p failed (exit {}): {} ({rollback_note})",
                        out.exit_code,
                        truncate_utf8_bytes(pick_err_text(&out.stderr, &out.stdout), 768)
                    ),
                },
                Err(err) => {
                    let (code, msg) = err.into_err(&resolved_sysctl);
                    AgentResponse::Error {
                        code,
                        message: format!("{msg} ({rollback_note})"),
                    }
                }
            }
        }
    }
}

/// Resolves Debian/Linux `sysctl` binary path (`/usr/sbin/sysctl` -> `/sbin/sysctl` -> `/usr/bin/sysctl` -> `/bin/sysctl` -> fallback).
pub(crate) fn resolve_sysctl_binary(requested: &str) -> String {
    if requested != "sysctl" {
        return requested.to_owned();
    }
    for candidate in [
        "/usr/sbin/sysctl",
        "/sbin/sysctl",
        "/usr/bin/sysctl",
        "/bin/sysctl",
    ] {
        if Path::new(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    requested.to_owned()
}

fn write_live_sysctl_values_to_proc(
    proc_root: &Path,
    entries: &[common::SysctlKeyValue],
) -> Result<(), String> {
    let sys_root = proc_root.join("sys");
    for kv in entries {
        let rel_path: PathBuf = kv.key.split('.').collect();
        let full_path = sys_root.join(rel_path);
        let mut file = open_regular_write_nofollow(&full_path).map_err(|err| {
            format!(
                "opening `{}` for sysctl key `{}` failed: {err}",
                full_path.display(),
                kv.key
            )
        })?;
        file.write_all(format!("{}\n", kv.value).as_bytes())
            .map_err(|err| format!("writing sysctl key `{}` failed: {err}", kv.key))?;
    }
    Ok(())
}

#[cfg(unix)]
fn open_regular_write_nofollow(path: &Path) -> io::Result<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    let st = fstat(&fd).map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular_write_nofollow(path: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular non-symlink file",
        ));
    }
    fs::OpenOptions::new().write(true).truncate(true).open(path)
}

fn snapshot_live_sysctl_values(proc_root: &Path, keys: &[String]) -> Vec<common::SysctlKeyValue> {
    let sys_root = proc_root.join("sys");
    let mut out = Vec::new();
    for key in keys {
        let rel_path: PathBuf = key.split('.').collect();
        let full_path = sys_root.join(rel_path);
        if let Some(val) = read_sysctl_value_bounded(&full_path) {
            let kv = common::SysctlKeyValue {
                key: key.clone(),
                value: val,
            };
            if kv.validate().is_ok() {
                out.push(kv);
            }
        }
    }
    out
}

async fn restore_live_sysctl_values(
    proc_root: &Path,
    cfg: &SysOpsAgentConfig,
    sysctl_bin: &str,
    snapshot: &[common::SysctlKeyValue],
) -> String {
    let mut args = Vec::with_capacity(snapshot.len() + 1);
    args.push("-w".to_owned());
    for kv in snapshot {
        args.push(format!("{}={}", kv.key, kv.value));
    }
    match run_sysops_command(cfg, sysctl_bin, &args, &[], SYSCTL_APPLY_TIMEOUT).await {
        Ok(res) if res.success => "; live kernel values restored".to_owned(),
        Err(SysOpsCmdError::NotFound(_)) => {
            let root = proc_root.to_path_buf();
            let snap = snapshot.to_vec();
            match tokio::task::spawn_blocking(move || {
                write_live_sysctl_values_to_proc(&root, &snap)
            })
            .await
            {
                Ok(Ok(())) => "; live kernel values restored via /proc/sys".to_owned(),
                _ => "; warning: restoring live kernel values via /proc/sys failed".to_owned(),
            }
        }
        Ok(res) => format!(
            "; warning: restoring live kernel values exited with code {}",
            res.exit_code
        ),
        Err(_) => "; warning: restoring live kernel values failed".to_owned(),
    }
}

fn finish_apply_response(
    applied: Vec<common::SysctlKeyValue>,
    drop_in_path: String,
    persisted: bool,
) -> AgentResponse {
    let resp = ApplySysctlDropInResponse {
        applied,
        drop_in_path,
        persisted,
        applied_at: Utc::now(),
    };
    if let Err(err) = resp.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("apply sysctl response failed validation: {err}"),
        };
    }
    AgentResponse::SysctlDropInApplied(resp)
}

fn pick_err_text<'a>(stderr: &'a str, stdout: &'a str) -> &'a str {
    if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    }
}

fn inspect_sysctl_blocking(
    proc_root: &Path,
    dropin_dir: &Path,
    allow_write: bool,
    req: &InspectSysctlRequest,
) -> Result<InspectSysctlResponse, (ErrorCode, String)> {
    let sys_root = proc_root.join("sys");
    let dropin_path = dropin_dir.join(MANAGED_SYSCTL_FILENAME);
    let managed_keys = read_managed_keys(&dropin_path);

    let mut entries = Vec::new();
    let mut truncated = false;

    if !req.keys.is_empty() {
        let mut unique_keys = BTreeSet::new();
        for key in &req.keys {
            if let Some(ref prefix) = req.prefix
                && !key.starts_with(prefix)
            {
                continue;
            }
            if !unique_keys.insert(key.as_str()) {
                continue;
            }
            if SKIP_READ_PREFIXES.iter().any(|p| key.starts_with(p)) {
                continue;
            }
            let rel_path: PathBuf = key.split('.').collect();
            let full_path = sys_root.join(rel_path);
            if let Some(val) = read_sysctl_value_bounded(&full_path) {
                entries.push(SysctlEntry {
                    managed: managed_keys.contains(key),
                    writable: allow_write && is_writable_sysctl_key(key),
                    key: key.clone(),
                    value: val,
                });
            }
        }
    } else {
        let mut stack: Vec<(PathBuf, String)> = Vec::new();
        for subtree in INSPECT_SUBTREES.iter().rev() {
            if let Some(ref prefix) = req.prefix {
                let matches_sub = prefix.starts_with(&format!("{subtree}."))
                    || prefix == subtree
                    || subtree.starts_with(prefix.as_str());
                if !matches_sub {
                    continue;
                }
            }
            let sub_path = sys_root.join(subtree);
            if sub_path.is_dir() {
                stack.push((sub_path, (*subtree).to_owned()));
            }
        }

        while let Some((dir_path, key_prefix)) = stack.pop() {
            let Ok(read_dir) = fs::read_dir(&dir_path) else {
                continue;
            };
            let mut children: Vec<(String, PathBuf)> = Vec::new();
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || name.contains('\0') {
                    continue;
                }
                children.push((name, entry.path()));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));

            let mut subdirs = Vec::new();
            for (name, child_path) in children {
                let full_key = format!("{key_prefix}.{name}");
                let Ok(meta) = fs::symlink_metadata(&child_path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if let Some(ref prefix) = req.prefix {
                        let branch_can_match = prefix.starts_with(&format!("{full_key}."))
                            || full_key.starts_with(prefix.as_str())
                            || prefix == &full_key;
                        if !branch_can_match {
                            continue;
                        }
                    }
                    subdirs.push((child_path, full_key));
                } else if meta.is_file() {
                    if let Some(ref prefix) = req.prefix
                        && !full_key.starts_with(prefix.as_str())
                    {
                        continue;
                    }
                    if SKIP_READ_PREFIXES.iter().any(|p| full_key.starts_with(p)) {
                        continue;
                    }
                    if validate_sysctl_response_key(&full_key).is_err() {
                        continue;
                    }
                    let Some(value) = read_sysctl_value_bounded(&child_path) else {
                        continue;
                    };
                    if entries.len() >= MAX_SYSCTL_ENTRIES {
                        truncated = true;
                        break;
                    }
                    entries.push(SysctlEntry {
                        managed: managed_keys.contains(&full_key),
                        writable: allow_write && is_writable_sysctl_key(&full_key),
                        key: full_key,
                        value,
                    });
                }
            }

            if truncated {
                break;
            }
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }
    }

    Ok(InspectSysctlResponse {
        entries,
        managed_file: dropin_path.to_string_lossy().into_owned(),
        truncated,
        collected_at: Utc::now(),
    })
}

fn read_sysctl_value_bounded(path: &Path) -> Option<String> {
    let file = open_regular_readonly_nofollow(path)?;
    let mut buf = Vec::with_capacity(MAX_SYSCTL_VALUE_LEN + 2);
    let mut limited = file.take((MAX_SYSCTL_VALUE_LEN + 2) as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return None;
    }
    if buf.contains(&0) {
        return None;
    }
    let raw = String::from_utf8(buf).ok()?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let normalized = trimmed.replace('\t', " ");
    let clean = normalized.trim();
    if clean.len() > MAX_SYSCTL_VALUE_LEN || clean.chars().any(char::is_control) {
        return None;
    }
    Some(clean.to_owned())
}

fn read_managed_keys(path: &Path) -> BTreeSet<String> {
    parse_managed_dropin_map(path).into_keys().collect()
}

fn parse_managed_dropin_map(path: &Path) -> BTreeMap<String, String> {
    let Some(file) = open_regular_readonly_nofollow(path) else {
        return BTreeMap::new();
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_MANAGED_FILE_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return BTreeMap::new();
    }
    parse_managed_dropin_bytes(&bytes)
}

fn parse_managed_dropin_bytes(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let text = String::from_utf8_lossy(bytes);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.is_empty() {
                out.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    out
}

struct DropInSnapshot {
    target_path: PathBuf,
    prior_bytes: Option<Vec<u8>>,
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup temp sysctl file failed");
        }
    }
}

fn stage_managed_dropin_blocking(
    dropin_dir: &Path,
    entries: &[common::SysctlKeyValue],
) -> Result<DropInSnapshot, (ErrorCode, String)> {
    ensure_dir_not_symlink(dropin_dir)?;
    let target_path = dropin_dir.join(MANAGED_SYSCTL_FILENAME);
    let prior_bytes = read_optional_regular_bytes(&target_path)?;

    let mut merged = prior_bytes
        .as_deref()
        .map(parse_managed_dropin_bytes)
        .unwrap_or_default();
    for kv in entries {
        merged.insert(kv.key.clone(), kv.value.clone());
    }

    let mut rendered = String::from("# Managed by k8sagents-agent (do not edit manually)\n");
    for (k, v) in &merged {
        rendered.push_str(k);
        rendered.push_str(" = ");
        rendered.push_str(v);
        rendered.push('\n');
    }

    atomic_write_dropin(dropin_dir, &target_path, rendered.as_bytes())?;
    Ok(DropInSnapshot {
        target_path,
        prior_bytes,
    })
}

fn rollback_managed_dropin_blocking(
    dropin_dir: &Path,
    snapshot: DropInSnapshot,
) -> Result<(), String> {
    match snapshot.prior_bytes {
        Some(bytes) => {
            atomic_write_dropin(dropin_dir, &snapshot.target_path, &bytes).map_err(|(_, msg)| msg)
        }
        None => match fs::remove_file(&snapshot.target_path) {
            Ok(()) => {
                sync_dir_best_effort(dropin_dir);
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!(
                "failed to unlink newly created drop-in {}: {err}",
                snapshot.target_path.display()
            )),
        },
    }
}

fn ensure_dir_not_symlink(dir: &Path) -> Result<(), (ErrorCode, String)> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "sysctl drop-in directory `{}` must not be a symlink",
                        dir.display()
                    ),
                ));
            }
            if !meta.is_dir() {
                return Err((
                    ErrorCode::InvalidInput,
                    format!("sysctl drop-in path `{}` is not a directory", dir.display()),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir_all(dir).map_err(|e| {
            (
                ErrorCode::InternalError,
                format!(
                    "failed to create sysctl drop-in dir `{}`: {e}",
                    dir.display()
                ),
            )
        }),
        Err(err) => Err((
            ErrorCode::InternalError,
            format!(
                "failed to stat sysctl drop-in dir `{}`: {err}",
                dir.display()
            ),
        )),
    }
}

fn read_optional_regular_bytes(path: &Path) -> Result<Option<Vec<u8>>, (ErrorCode, String)> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "managed sysctl drop-in `{}` must not be a symlink",
                        path.display()
                    ),
                ));
            }
            if !meta.is_file() {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "managed sysctl drop-in `{}` is not a regular file",
                        path.display()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                format!("failed to stat `{}`: {err}", path.display()),
            ));
        }
    }

    let Some(file) = open_regular_readonly_nofollow(path) else {
        return Err((
            ErrorCode::Forbidden,
            format!("failed to safely open `{}` with O_NOFOLLOW", path.display()),
        ));
    };
    let mut bytes = Vec::new();
    file.take(MAX_MANAGED_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed to read `{}`: {err}", path.display()),
            )
        })?;
    if bytes.len() as u64 > MAX_MANAGED_FILE_BYTES {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "existing `{}` exceeds {MAX_MANAGED_FILE_BYTES} byte limit",
                path.display()
            ),
        ));
    }
    Ok(Some(bytes))
}

fn atomic_write_dropin(
    dropin_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
) -> Result<(), (ErrorCode, String)> {
    let tmp_path = dropin_dir.join(format!("{SYSCTL_TMP_PREFIX}{}", Uuid::new_v4()));
    let mut guard = TempFileGuard::new(tmp_path.clone());
    let mut file = create_exclusive_temp_file(&tmp_path).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!(
                "failed creating temp sysctl drop-in `{}`: {err}",
                tmp_path.display()
            ),
        )
    })?;
    file.write_all(bytes).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("failed writing temp sysctl drop-in: {err}"),
        )
    })?;
    file.sync_all().map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("failed fsyncing temp sysctl drop-in: {err}"),
        )
    })?;
    drop(file);

    fs::rename(&tmp_path, target_path).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!(
                "failed atomically renaming sysctl drop-in `{}`: {err}",
                target_path.display()
            ),
        )
    })?;
    guard.disarm();
    sync_dir_best_effort(dropin_dir);
    Ok(())
}

#[cfg(unix)]
fn open_regular_readonly_nofollow(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    Some(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular_readonly_nofollow(path: &Path) -> Option<File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    File::open(path).ok()
}

#[cfg(unix)]
fn create_exclusive_temp_file(path: &Path) -> io::Result<File> {
    use rustix::fs::{CWD, OFlags, openat};
    let mode = crate::sysops::mode_from_u32(SYSOPS_DEFAULT_FILE_MODE);
    let fd = openat(
        CWD,
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn create_exclusive_temp_file(path: &Path) -> io::Result<File> {
    let _ = SYSOPS_DEFAULT_FILE_MODE;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path) {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    if let Ok(fd) = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let dir_file = File::from(fd);
        if let Err(err) = dir_file.sync_all() {
            tracing::debug!(dir = %dir.display(), error = %err, "sysctl dir fsync failed");
        }
    }
}

#[cfg(not(unix))]
fn sync_dir_best_effort(_dir: &Path) {}
