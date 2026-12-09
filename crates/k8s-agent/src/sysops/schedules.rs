//! Host systemd timer inspection and atomic `/etc/cron.d/k8sagents-<slug>` cron job management.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use common::{
    AgentResponse, CronJobDto, DeleteManagedCronJobRequest, ErrorCode, HostSchedulesSnapshot,
    InStreamRedactor, MANAGED_CRON_FILE_PREFIX, MAX_CRON_JOBS, MAX_SYSOPS_RESPONSE_FRAME_BYTES,
    MAX_SYSTEMD_TIMERS, ManagedCronJobDto, SystemdTimerDto, UpsertManagedCronJobRequest,
    sha256_hex, validate_managed_cron_slug,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::config::SysOpsAgentConfig;
#[cfg(unix)]
use crate::config::sysops::SYSOPS_DEFAULT_FILE_MODE;

use super::{busy_err, run_sysops_command, sanitize_single_line};

const MAX_CRON_FILE_READ_BYTES: u64 = 256 * 1024;
const CRON_TMP_PREFIX: &str = ".k8sagents-tmp-";
const DISABLED_CRON_MARKER: &str = "#DISABLED# ";

struct CronTempGuard(Option<PathBuf>);

impl CronTempGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CronTempGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup temp cron file failed");
        }
    }
}

fn systemctl_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.systemctl_bin {
        return b.as_str();
    }
    let _ = cfg;
    "systemctl"
}

/// Lists systemd timers and cron jobs (`/etc/crontab` + `/etc/cron.d/*`) with redacted commands.
pub async fn list_host_schedules(cfg: &SysOpsAgentConfig) -> AgentResponse {
    let systemctl = systemctl_program(cfg);
    let timer_args = vec![
        "list-timers".to_owned(),
        "--all".to_owned(),
        "--no-pager".to_owned(),
        "--no-legend".to_owned(),
    ];
    let (timers, timers_truncated) =
        match run_sysops_command(cfg, systemctl, &timer_args, &[], cfg.fast_timeout).await {
            Ok(res) if res.success => parse_systemctl_timers(&res.stdout),
            _ => (Vec::new(), false),
        };

    let crontab_path = cfg.crontab_path.clone();
    let cron_d_dir = cfg.cron_d_dir.clone();
    let cron_res =
        tokio::task::spawn_blocking(move || scan_cron_files_blocking(&crontab_path, &cron_d_dir))
            .await;
    let (cron_jobs, cron_truncated) = match cron_res {
        Ok(pair) => pair,
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("cron scan task join failed: {err}"),
            };
        }
    };

    let mut snap = HostSchedulesSnapshot {
        checked_at: Utc::now(),
        timers,
        cron_jobs,
        timers_truncated,
        cron_truncated,
    };
    bound_schedules_snapshot(&mut snap);
    AgentResponse::HostSchedulesSnapshot(snap)
}

/// Atomically upserts `/etc/cron.d/k8sagents-<slug>` under `cron_sem(1)` after verifying `user` in `passwd_path`.
pub async fn upsert_managed_cron(
    cfg: &SysOpsAgentConfig,
    cron_sem: &Arc<Semaphore>,
    req: UpsertManagedCronJobRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = cron_sem.try_acquire() else {
        return busy_err("cron");
    };

    let cron_d_dir = cfg.cron_d_dir.clone();
    let passwd_path = cfg.passwd_path.clone();
    let res = tokio::task::spawn_blocking(move || {
        upsert_managed_cron_blocking(&cron_d_dir, &passwd_path, &req)
    })
    .await;

    match res {
        Ok(Ok(dto)) => AgentResponse::ManagedCronJobDto(dto),
        Ok(Err((code, message))) => AgentResponse::Error { code, message },
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("cron upsert task join failed: {err}"),
        },
    }
}

/// Deletes ONLY a managed `/etc/cron.d/k8sagents-<slug>` file (`O_NOFOLLOW`/`unlinkat`) under `cron_sem(1)`.
pub async fn delete_managed_cron(
    cfg: &SysOpsAgentConfig,
    cron_sem: &Arc<Semaphore>,
    req: DeleteManagedCronJobRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = cron_sem.try_acquire() else {
        return busy_err("cron");
    };

    let cron_d_dir = cfg.cron_d_dir.clone();
    let slug = req.slug.clone();
    let res =
        tokio::task::spawn_blocking(move || delete_managed_cron_blocking(&cron_d_dir, &slug)).await;

    match res {
        Ok(Ok(path)) => AgentResponse::CommandOk {
            message: Some("managed cron job deleted".to_owned()),
            detail: Some(serde_json::json!({
                "slug": req.slug,
                "file_path": path,
            })),
        },
        Ok(Err((code, message))) => AgentResponse::Error { code, message },
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("cron delete task join failed: {err}"),
        },
    }
}

fn verify_user_in_passwd(passwd_path: &Path, username: &str) -> Result<(), (ErrorCode, String)> {
    let raw = fs::read_to_string(passwd_path).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!(
                "unable to read passwd file {}: {err}",
                passwd_path.display()
            ),
        )
    })?;
    let found = raw
        .lines()
        .filter_map(|line| line.split(':').next())
        .any(|user| user == username);
    if !found {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "cron user `{username}` does not exist in {}",
                passwd_path.display()
            ),
        ));
    }
    Ok(())
}

fn render_managed_cron_file(req: &UpsertManagedCronJobRequest) -> String {
    let mut out = format!("# Managed by k8sagents-rust (slug: {})\n", req.slug);
    if let Some(ref comment) = req.comment {
        let trimmed = comment.trim();
        if !trimmed.is_empty() {
            out.push_str(&format!("# Comment: {trimmed}\n"));
        }
    }
    let line = format!(
        "{} {} {}\n",
        req.schedule.trim(),
        req.user.trim(),
        req.command.trim()
    );
    if req.enabled {
        out.push_str(&line);
    } else {
        out.push_str(DISABLED_CRON_MARKER);
        out.push_str(&line);
    }
    out
}

fn upsert_managed_cron_blocking(
    cron_d_dir: &Path,
    passwd_path: &Path,
    req: &UpsertManagedCronJobRequest,
) -> Result<ManagedCronJobDto, (ErrorCode, String)> {
    verify_user_in_passwd(passwd_path, &req.user)?;
    let target_name = format!("{MANAGED_CRON_FILE_PREFIX}{}", req.slug);
    let content = render_managed_cron_file(req);
    let sha = sha256_hex(content.as_bytes());
    let target_path = cron_d_dir.join(&target_name);
    let tmp_name = format!("{CRON_TMP_PREFIX}{}", Uuid::new_v4());
    let tmp_path = cron_d_dir.join(&tmp_name);

    #[cfg(unix)]
    {
        use rustix::fs::{
            AtFlags, CWD, FileType, Mode, OFlags, fchmod, fsync, openat, renameat, statat,
        };
        use rustix::io::Errno;

        let dir_fd = openat(
            CWD,
            cron_d_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            (
                if err == Errno::NOENT {
                    ErrorCode::NotFound
                } else {
                    ErrorCode::Forbidden
                },
                format!("cannot open cron directory {}: {err}", cron_d_dir.display()),
            )
        })?;

        if let Ok(st) = statat(&dir_fd, &target_name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "refusing to overwrite symlink or non-regular cron file `{}`",
                    target_path.display()
                ),
            ));
        }

        let mut guard = CronTempGuard::new(tmp_path.clone());
        let mode = super::mode_from_u32(SYSOPS_DEFAULT_FILE_MODE);
        let fd = openat(
            &dir_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed creating temp cron file: {err}"),
            )
        })?;
        fchmod(&fd, mode).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed setting 0644 mode on temp cron file: {err}"),
            )
        })?;
        let mut file = File::from(fd);
        file.write_all(content.as_bytes()).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed writing temp cron file: {err}"),
            )
        })?;
        file.sync_all().map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing temp cron file: {err}"),
            )
        })?;
        drop(file);

        renameat(&dir_fd, &tmp_name, &dir_fd, &target_name).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed atomically installing cron file: {err}"),
            )
        })?;
        guard.disarm();
        fsync(&dir_fd).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing cron directory: {err}"),
            )
        })?;
    }

    #[cfg(not(unix))]
    {
        if !cron_d_dir.is_dir() {
            return Err((
                ErrorCode::NotFound,
                format!("cron directory {} does not exist", cron_d_dir.display()),
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(&target_path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "refusing to overwrite symlink or non-regular cron file `{}`",
                    target_path.display()
                ),
            ));
        }
        let mut guard = CronTempGuard::new(tmp_path.clone());
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed creating temp cron file: {err}"),
                )
            })?;
        file.write_all(content.as_bytes()).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed writing temp cron file: {err}"),
            )
        })?;
        file.sync_all().map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing temp cron file: {err}"),
            )
        })?;
        drop(file);
        fs::rename(&tmp_path, &target_path).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed atomically installing cron file: {err}"),
            )
        })?;
        guard.disarm();
    }

    Ok(ManagedCronJobDto {
        slug: req.slug.clone(),
        file_path: target_path.to_string_lossy().into_owned(),
        schedule: req.schedule.trim().to_owned(),
        user: req.user.trim().to_owned(),
        command: InStreamRedactor::redact_str(req.command.trim()),
        enabled: req.enabled,
        comment: req
            .comment
            .as_deref()
            .map(|c| sanitize_single_line(c, 256))
            .filter(|c| !c.is_empty()),
        sha256: sha,
        updated_at: Utc::now(),
    })
}

fn delete_managed_cron_blocking(
    cron_d_dir: &Path,
    slug: &str,
) -> Result<String, (ErrorCode, String)> {
    validate_managed_cron_slug(slug).map_err(|e| (e.error_code(), e.to_string()))?;
    let target_name = format!("{MANAGED_CRON_FILE_PREFIX}{slug}");
    let target_path = cron_d_dir.join(&target_name);

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fsync, openat, statat, unlinkat};
        use rustix::io::Errno;

        let dir_fd = openat(
            CWD,
            cron_d_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            (
                if err == Errno::NOENT {
                    ErrorCode::NotFound
                } else {
                    ErrorCode::Forbidden
                },
                format!("cannot open cron directory {}: {err}", cron_d_dir.display()),
            )
        })?;
        let st = statat(&dir_fd, &target_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
            if err == Errno::NOENT {
                (
                    ErrorCode::NotFound,
                    format!("managed cron job `{slug}` not found"),
                )
            } else {
                (
                    ErrorCode::InternalError,
                    format!("failed inspecting cron file `{target_name}`: {err}"),
                )
            }
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err((
                ErrorCode::Forbidden,
                format!("refusing to delete symlink or non-regular cron file `{target_name}`"),
            ));
        }
        unlinkat(&dir_fd, &target_name, AtFlags::empty()).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed deleting cron file `{target_name}`: {err}"),
            )
        })?;
        fsync(&dir_fd).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing cron directory: {err}"),
            )
        })?;
    }

    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(&target_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                (
                    ErrorCode::NotFound,
                    format!("managed cron job `{slug}` not found"),
                )
            } else {
                (
                    ErrorCode::InternalError,
                    format!("failed inspecting cron file: {err}"),
                )
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err((
                ErrorCode::Forbidden,
                format!("refusing to delete symlink or non-regular cron file `{target_name}`"),
            ));
        }
        fs::remove_file(&target_path).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed deleting cron file: {err}"),
            )
        })?;
    }

    Ok(target_path.to_string_lossy().into_owned())
}

fn scan_cron_files_blocking(crontab_path: &Path, cron_d_dir: &Path) -> (Vec<CronJobDto>, bool) {
    let mut jobs = Vec::new();
    let mut truncated = false;

    if let Some(raw) = read_bounded_regular_text(crontab_path) {
        let src = crontab_path.to_string_lossy().into_owned();
        for job in parse_cron_file(&src, None, &raw) {
            if jobs.len() >= MAX_CRON_JOBS {
                truncated = true;
                break;
            }
            jobs.push(job);
        }
    }

    if let Ok(entries) = fs::read_dir(cron_d_dir) {
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name.starts_with(CRON_TMP_PREFIX) {
                continue;
            }
            files.push((name, entry.path()));
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in files {
            let Some(raw) = read_bounded_regular_text(&path) else {
                continue;
            };
            let slug = name
                .strip_prefix(MANAGED_CRON_FILE_PREFIX)
                .filter(|s| validate_managed_cron_slug(s).is_ok());
            let src = path.to_string_lossy().into_owned();
            for job in parse_cron_file(&src, slug, &raw) {
                if jobs.len() >= MAX_CRON_JOBS {
                    truncated = true;
                    break;
                }
                jobs.push(job);
            }
            if truncated {
                break;
            }
        }
    }

    (jobs, truncated)
}

fn read_bounded_regular_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CRON_FILE_READ_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_CRON_FILE_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_CRON_FILE_READ_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Parses cron entries from `/etc/crontab` or `/etc/cron.d/*`, redacting secrets in command lines.
pub fn parse_cron_file(
    source_file: &str,
    managed_slug: Option<&str>,
    raw: &str,
) -> Vec<CronJobDto> {
    let mut out = Vec::new();
    let mut pending_comment: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix("# Comment:") {
            let cleaned = sanitize_single_line(comment, 256);
            if !cleaned.is_empty() {
                pending_comment = Some(cleaned);
            }
            continue;
        }
        let (enabled, effective) = if managed_slug.is_some()
            && let Some(rest) = trimmed.strip_prefix(DISABLED_CRON_MARKER)
        {
            (false, rest.trim())
        } else {
            (true, trimmed)
        };
        if effective.starts_with('#') {
            continue;
        }
        // Skip cron environment variable assignments like `SHELL=/bin/sh` or `PATH=...`.
        if let Some((lhs, _)) = effective.split_once('=')
            && !lhs.contains(char::is_whitespace)
            && !effective.starts_with('@')
        {
            continue;
        }

        let Some((schedule, user, command)) = parse_system_cron_line(effective) else {
            continue;
        };
        out.push(CronJobDto {
            source_file: sanitize_single_line(source_file, 512),
            slug: managed_slug.map(ToOwned::to_owned),
            managed: managed_slug.is_some(),
            enabled,
            schedule: sanitize_single_line(&schedule, 128),
            user: sanitize_single_line(&user, 64),
            command: sanitize_single_line(&command, 2048),
            comment: pending_comment.take(),
        });
    }
    out
}

fn parse_system_cron_line(line: &str) -> Option<(String, String, String)> {
    if line.starts_with('@') {
        let mut parts = line.splitn(3, |c: char| c.is_ascii_whitespace());
        let sched = parts.next()?.trim();
        let rest1 = parts.next()?.trim_start();
        let (user, cmd) = split_first_word_and_rest(rest1)?;
        return Some((sched.to_owned(), user.to_owned(), cmd.to_owned()));
    }
    let mut rest = line;
    let mut fields = Vec::with_capacity(5);
    for _ in 0..5 {
        let (tok, next) = split_first_word_and_rest(rest)?;
        fields.push(tok);
        rest = next;
    }
    let (user, cmd) = split_first_word_and_rest(rest)?;
    Some((fields.join(" "), user.to_owned(), cmd.to_owned()))
}

fn split_first_word_and_rest(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let idx = trimmed.find(|c: char| c.is_ascii_whitespace())?;
    let word = &trimmed[..idx];
    let rest = trimmed[idx..].trim_start();
    if word.is_empty() || rest.is_empty() {
        None
    } else {
        Some((word, rest))
    }
}

/// Parses `systemctl list-timers --all --no-pager --no-legend` output into bounded [`SystemdTimerDto`] rows.
pub fn parse_systemctl_timers(raw: &str) -> (Vec<SystemdTimerDto>, bool) {
    let mut timers = Vec::new();
    let mut truncated = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let Some(timer_idx) = tokens.iter().rposition(|t| t.ends_with(".timer")) else {
            continue;
        };
        if timers.len() >= MAX_SYSTEMD_TIMERS {
            truncated = true;
            continue;
        }
        let unit = sanitize_single_line(tokens[timer_idx], 256);
        let activates = tokens
            .get(timer_idx + 1)
            .copied()
            .filter(|s| *s != "-" && *s != "n/a")
            .map(|s| sanitize_single_line(s, 256))
            .unwrap_or_default();

        let prefix = &tokens[..timer_idx];
        let (next_run, left, last_run, passed) = parse_timer_time_columns(prefix);
        timers.push(SystemdTimerDto {
            unit,
            activates,
            next_run,
            left,
            last_run,
            passed,
        });
    }

    (timers, truncated)
}

fn parse_timer_time_columns(
    tokens: &[&str],
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    if tokens.is_empty() {
        return (None, None, None, None);
    }
    let left_idx = tokens.iter().position(|&t| t == "left");
    let ago_idx = tokens.iter().rposition(|&t| t == "ago");

    let (next_slice, after_left) = match left_idx {
        Some(idx) => (&tokens[..=idx], &tokens[idx + 1..]),
        None => {
            if tokens.len() >= 2 && matches!(tokens[0], "-" | "n/a") {
                (&tokens[..2], &tokens[2..])
            } else {
                (&tokens[..0], tokens)
            }
        }
    };

    let (next_run, left) = split_timer_pair(next_slice, "left");
    let (last_run, passed) = match ago_idx {
        Some(abs_ago) => {
            let offset = tokens.len().saturating_sub(after_left.len());
            if abs_ago >= offset {
                split_timer_pair(&after_left[..=abs_ago - offset], "ago")
            } else {
                (None, None)
            }
        }
        None => split_timer_pair(after_left, "ago"),
    };

    (next_run, left, last_run, passed)
}

fn split_timer_pair(slice: &[&str], suffix_word: &str) -> (Option<String>, Option<String>) {
    if slice.is_empty() {
        return (None, None);
    }
    if slice.iter().all(|&t| t == "-" || t == "n/a") {
        return (None, None);
    }
    // Standard systemd timestamp format: `Thu 2026-12-10 00:00:00 UTC` (4 tokens) followed by relative delta.
    if slice.len() >= 4 && slice[1].contains('-') && slice[2].contains(':') {
        let ts = sanitize_single_line(&slice[..4].join(" "), 128);
        let rel = if slice.len() > 4 {
            Some(sanitize_single_line(&slice[4..].join(" "), 128))
        } else {
            None
        };
        return (Some(ts), rel);
    }
    if slice.last() == Some(&suffix_word) {
        return (None, Some(sanitize_single_line(&slice.join(" "), 128)));
    }
    (Some(sanitize_single_line(&slice.join(" "), 128)), None)
}

fn bound_schedules_snapshot(snap: &mut HostSchedulesSnapshot) {
    while serde_json::to_vec(snap).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if snap.timers.len() > snap.cron_jobs.len() && snap.timers.len() > 1 {
            let next_len = snap.timers.len() / 2;
            snap.timers.truncate(next_len);
            snap.timers_truncated = true;
        } else if snap.cron_jobs.len() > 1 {
            let next_len = snap.cron_jobs.len() / 2;
            snap.cron_jobs.truncate(next_len);
            snap.cron_truncated = true;
        } else {
            break;
        }
    }
}
