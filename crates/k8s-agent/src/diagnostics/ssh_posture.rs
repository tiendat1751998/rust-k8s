//! Read-only host SSH daemon, local login accounts, `authorized_keys` SHA-256 fingerprints, and `sudoers` NOPASSWD posture audit.
//!
//! Security invariants:
//! - NEVER opens `/etc/shadow`, `/etc/gshadow`, or any SSH private key (`id_*`, `*.pem`, `*.key`).
//! - Uses `O_NOFOLLOW` + regular-file checks + `<= 256 KiB` bounded reads on every file.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use chrono::Utc;
use common::{
    AgentResponse, AuthorizedKeySummary, ErrorCode, HostSshPostureReport, InStreamRedactor,
    LoginUserSummary, MAX_SSH_AUTHORIZED_KEYS, MAX_SSH_LOGIN_USERS, MAX_SSH_POSTURE_WARNINGS,
    MAX_SSH_SUDO_NOPASSWD, SudoNopasswdSummary,
};
use sha2::{Digest, Sha256};

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::SSH_POSTURE_SYSTEMCTL_TIMEOUT;
use crate::sysops::{run_sysops_command, sanitize_single_line};

const MAX_POSTURE_FILE_BYTES: u64 = 256 * 1024;
const MAX_SSHD_DROPIN_FILES: usize = 64;
const MAX_SUDOERS_DROPIN_FILES: usize = 64;

const SUDO_GROUP_NAMES: [&str; 3] = ["sudo", "wheel", "admin"];

const RECOGNIZED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
];

/// Audits read-only SSH daemon posture, login accounts, `authorized_keys` fingerprints, and `NOPASSWD` sudo rules.
pub(super) async fn audit_host_ssh_and_users(
    etc_root: &Path,
    cfg: &SysOpsAgentConfig,
    systemctl_bin: &str,
) -> AgentResponse {
    let sshd_active = check_sshd_active(cfg, systemctl_bin).await;
    let etc_owned = etc_root.to_path_buf();

    let report_res =
        tokio::task::spawn_blocking(move || build_ssh_posture_report(&etc_owned, sshd_active))
            .await;

    match report_res {
        Ok(report) => {
            if let Err(err) = report.validate() {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("ssh posture report failed validation: {err}"),
                };
            }
            AgentResponse::HostSshPosture(Box::new(report))
        }
        Err(join_err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("ssh posture audit task failed: {join_err}"),
        },
    }
}

async fn check_sshd_active(cfg: &SysOpsAgentConfig, systemctl_bin: &str) -> bool {
    for unit in ["sshd", "ssh"] {
        let args = vec!["is-active".to_owned(), unit.to_owned()];
        if let Ok(out) = run_sysops_command(
            cfg,
            systemctl_bin,
            &args,
            &[],
            SSH_POSTURE_SYSTEMCTL_TIMEOUT,
        )
        .await
            && out.success
            && out.stdout.trim().eq_ignore_ascii_case("active")
        {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct SshdEffectiveConfig {
    permit_root_login: Option<String>,
    password_authentication: Option<bool>,
    pubkey_authentication: Option<bool>,
    ssh_port: Option<u16>,
    included_dropins: bool,
}

pub(crate) fn build_ssh_posture_report(etc_root: &Path, sshd_active: bool) -> HostSshPostureReport {
    let ssh_dir = etc_root.join("ssh");
    let sshd_config_path = ssh_dir.join("sshd_config");
    let sshd_installed = sshd_config_path.is_file()
        || Path::new("/usr/sbin/sshd").is_file()
        || Path::new("/sbin/sshd").is_file()
        || sshd_active;

    let sshd_cfg = parse_sshd_config_tree(etc_root, &sshd_config_path);
    let (sudo_users, sudo_gids) = parse_sudo_groups(&etc_root.join("group"));
    let (mut login_users, authorized_keys) =
        parse_passwd_and_authorized_keys(&etc_root.join("passwd"), &sudo_users, &sudo_gids);
    login_users.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.username.cmp(&b.username)));

    let sudo_nopasswd = parse_sudoers_nopasswd(etc_root);
    let warnings = build_posture_warnings(&sshd_cfg, &login_users, &sudo_nopasswd);

    HostSshPostureReport {
        sshd_installed,
        sshd_active,
        permit_root_login: sshd_cfg.permit_root_login,
        password_authentication: sshd_cfg.password_authentication,
        pubkey_authentication: sshd_cfg.pubkey_authentication,
        ssh_port: sshd_cfg.ssh_port,
        login_users,
        authorized_keys,
        sudo_nopasswd,
        warnings,
        collected_at: Utc::now(),
    }
}

fn parse_sshd_config_tree(etc_root: &Path, sshd_config_path: &Path) -> SshdEffectiveConfig {
    let mut eff = SshdEffectiveConfig::default();
    if let Some(content) = read_bounded_utf8_nofollow(sshd_config_path) {
        parse_sshd_config_text(etc_root, &content, &mut eff, true);
    }
    if !eff.included_dropins {
        let dropin_dir = etc_root.join("ssh").join("sshd_config.d");
        parse_sshd_dropin_dir(etc_root, &dropin_dir, &mut eff);
    }
    eff
}

fn parse_sshd_config_text(
    etc_root: &Path,
    content: &str,
    eff: &mut SshdEffectiveConfig,
    allow_include: bool,
) {
    for raw_line in content.lines() {
        let stripped = strip_inline_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((directive, value)) = split_sshd_directive(stripped) else {
            continue;
        };
        if directive.eq_ignore_ascii_case("Match") {
            // Stop parsing global options once a conditional Match block begins.
            break;
        }
        if allow_include && directive.eq_ignore_ascii_case("Include") {
            eff.included_dropins = true;
            for pattern in value.split_whitespace() {
                if pattern.contains("sshd_config.d") {
                    let dropin_dir = etc_root.join("ssh").join("sshd_config.d");
                    parse_sshd_dropin_dir(etc_root, &dropin_dir, eff);
                }
            }
            continue;
        }
        apply_sshd_directive_first_wins(directive, value, eff);
    }
}

fn parse_sshd_dropin_dir(etc_root: &Path, dropin_dir: &Path, eff: &mut SshdEffectiveConfig) {
    let Ok(read_dir) = fs::read_dir(dropin_dir) else {
        return;
    };
    let mut conf_files: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !name.ends_with(".conf") {
            continue;
        }
        conf_files.push((name, entry.path()));
    }
    conf_files.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, path) in conf_files.into_iter().take(MAX_SSHD_DROPIN_FILES) {
        if let Some(content) = read_bounded_utf8_nofollow(&path) {
            parse_sshd_config_text(etc_root, &content, eff, false);
        }
    }
}

fn apply_sshd_directive_first_wins(directive: &str, value: &str, eff: &mut SshdEffectiveConfig) {
    let first_tok = value.split_whitespace().next().unwrap_or("");
    if first_tok.is_empty() {
        return;
    }
    if directive.eq_ignore_ascii_case("PermitRootLogin") {
        if eff.permit_root_login.is_none() {
            eff.permit_root_login = Some(first_tok.to_ascii_lowercase());
        }
    } else if directive.eq_ignore_ascii_case("PasswordAuthentication") {
        if eff.password_authentication.is_none() {
            eff.password_authentication = parse_sshd_yes_no(first_tok);
        }
    } else if directive.eq_ignore_ascii_case("PubkeyAuthentication") {
        if eff.pubkey_authentication.is_none() {
            eff.pubkey_authentication = parse_sshd_yes_no(first_tok);
        }
    } else if directive.eq_ignore_ascii_case("Port")
        && eff.ssh_port.is_none()
        && let Ok(port) = first_tok.parse::<u16>()
        && port > 0
    {
        eff.ssh_port = Some(port);
    }
}

fn parse_sshd_yes_no(tok: &str) -> Option<bool> {
    if tok.eq_ignore_ascii_case("yes") {
        Some(true)
    } else if tok.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

fn split_sshd_directive(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = line[..idx].trim();
    let rest = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    let val = rest.trim().trim_matches('"');
    if key.is_empty() || val.is_empty() {
        return None;
    }
    Some((key, val))
}

fn strip_inline_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

fn parse_sudo_groups(group_path: &Path) -> (BTreeSet<String>, BTreeSet<u32>) {
    let mut users = BTreeSet::new();
    let mut gids = BTreeSet::new();
    let Some(text) = read_bounded_utf8_nofollow(group_path) else {
        return (users, gids);
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(name) = parts.next() else {
            continue;
        };
        let _pw = parts.next();
        let Some(gid_str) = parts.next() else {
            continue;
        };
        let members = parts.next().unwrap_or("");
        if !SUDO_GROUP_NAMES.contains(&name) {
            continue;
        }
        if let Ok(gid) = gid_str.parse::<u32>() {
            gids.insert(gid);
        }
        for member in members.split(',') {
            let m = member.trim();
            if !m.is_empty() {
                users.insert(m.to_owned());
            }
        }
    }
    (users, gids)
}

fn parse_passwd_and_authorized_keys(
    passwd_path: &Path,
    sudo_users: &BTreeSet<String>,
    sudo_gids: &BTreeSet<u32>,
) -> (Vec<LoginUserSummary>, Vec<AuthorizedKeySummary>) {
    let mut login_users = Vec::new();
    let mut authorized_keys = Vec::new();
    let Some(text) = read_bounded_utf8_nofollow(passwd_path) else {
        return (login_users, authorized_keys);
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let username = parts[0].trim();
        let pw_field = parts[1].trim();
        let Ok(uid) = parts[2].trim().parse::<u32>() else {
            continue;
        };
        let Ok(gid) = parts[3].trim().parse::<u32>() else {
            continue;
        };
        let (home_dir_owned, shell) = {
            #[cfg(windows)]
            {
                if parts.len() == 8 && parts[5].trim().len() == 1 {
                    (
                        format!("{}:{}", parts[5].trim(), parts[6].trim()),
                        parts[7].trim(),
                    )
                } else {
                    (parts[5].trim().to_owned(), parts[6].trim())
                }
            }
            #[cfg(not(windows))]
            {
                (parts[5].trim().to_owned(), parts[6].trim())
            }
        };
        let home_dir = home_dir_owned.as_str();

        if username.is_empty() {
            continue;
        }
        if uid != 0 && !is_login_shell(shell) {
            continue;
        }
        if login_users.len() >= MAX_SSH_LOGIN_USERS {
            break;
        }

        // Never open /etc/shadow; check passwd field marker only (`!`, `*`, `!*`, `!!`).
        let is_locked = pw_field.starts_with('!') || pw_field == "*";
        let has_sudo_group = uid == 0 || sudo_users.contains(username) || sudo_gids.contains(&gid);

        let user_key_count =
            collect_user_authorized_keys(username, uid, home_dir, &mut authorized_keys);

        login_users.push(LoginUserSummary {
            username: username.to_owned(),
            uid,
            gid,
            home_dir: home_dir.to_owned(),
            shell: shell.to_owned(),
            is_locked,
            has_sudo_group,
            authorized_keys_count: user_key_count,
        });
    }

    (login_users, authorized_keys)
}

fn is_login_shell(shell: &str) -> bool {
    if shell.is_empty() {
        return false;
    }
    let lower = shell.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    !matches!(base, "nologin" | "false" | "sync" | "halt" | "shutdown")
}

/// Opens strictly `<home_dir>/.ssh/authorized_keys` (and `authorized_keys2`) via step-by-step
/// `openat` + `O_NOFOLLOW | O_DIRECTORY` + ownership (`st_uid == uid || st_uid == 0`) + `O_NONBLOCK`.
/// Never lists `.ssh/` and never opens `id_*` private key files.
fn collect_user_authorized_keys(
    username: &str,
    uid: u32,
    home_dir: &str,
    out: &mut Vec<AuthorizedKeySummary>,
) -> u32 {
    if home_dir.is_empty() || home_dir.contains('\0') {
        return 0;
    }
    let home_path = Path::new(home_dir);
    let mut count: u32 = 0;

    for filename in ["authorized_keys", "authorized_keys2"] {
        let Some(text) = read_user_authorized_keys_nofollow(home_path, uid, filename) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(entry) = parse_authorized_key_line(username, trimmed) {
                count = count.saturating_add(1);
                if out.len() < MAX_SSH_AUTHORIZED_KEYS {
                    out.push(entry);
                }
            }
        }
    }
    count
}

#[cfg(unix)]
fn read_user_authorized_keys_nofollow(
    home_path: &Path,
    uid: u32,
    filename: &str,
) -> Option<String> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let home_fd = openat(
        CWD,
        home_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let home_st = fstat(&home_fd).ok()?;
    if FileType::from_raw_mode(home_st.st_mode) != FileType::Directory
        || (home_st.st_uid != uid && home_st.st_uid != 0)
    {
        return None;
    }

    let ssh_fd = openat(
        &home_fd,
        ".ssh",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let ssh_st = fstat(&ssh_fd).ok()?;
    if FileType::from_raw_mode(ssh_st.st_mode) != FileType::Directory
        || (ssh_st.st_uid != uid && ssh_st.st_uid != 0)
    {
        return None;
    }

    let key_fd = openat(
        &ssh_fd,
        filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .ok()?;
    let key_st = fstat(&key_fd).ok()?;
    if FileType::from_raw_mode(key_st.st_mode) != FileType::RegularFile
        || (key_st.st_uid != uid && key_st.st_uid != 0)
    {
        return None;
    }

    read_bounded_utf8_file(File::from(key_fd))
}

#[cfg(not(unix))]
fn read_user_authorized_keys_nofollow(
    home_path: &Path,
    _uid: u32,
    filename: &str,
) -> Option<String> {
    let home_meta = fs::symlink_metadata(home_path).ok()?;
    if home_meta.file_type().is_symlink() || !home_meta.is_dir() {
        return None;
    }
    let ssh_dir = home_path.join(".ssh");
    let ssh_meta = fs::symlink_metadata(&ssh_dir).ok()?;
    if ssh_meta.file_type().is_symlink() || !ssh_meta.is_dir() {
        return None;
    }
    read_bounded_utf8_nofollow(&ssh_dir.join(filename))
}

/// Parses one OpenSSH `authorized_keys` line (handling quoted options before the key type) and
/// computes its canonical `SHA256:<base64_no_pad>` fingerprint without retaining raw key blobs.
pub(crate) fn parse_authorized_key_line(
    username: &str,
    line: &str,
) -> Option<AuthorizedKeySummary> {
    let tokens = split_authorized_key_tokens(line);
    let (key_idx, key_type) = tokens
        .iter()
        .enumerate()
        .find(|(_, tok)| RECOGNIZED_SSH_KEY_TYPES.contains(&tok.as_str()))?;
    let blob_b64 = tokens.get(key_idx + 1)?;
    let decoded = STANDARD.decode(blob_b64.as_bytes()).ok()?;
    if decoded.is_empty() {
        return None;
    }
    let digest = Sha256::digest(&decoded);
    let fingerprint_sha256 = format!("SHA256:{}", STANDARD_NO_PAD.encode(digest));
    let has_options = key_idx > 0;
    let comment = if tokens.len() > key_idx + 2 {
        let joined = tokens[key_idx + 2..].join(" ");
        let clean = sanitize_single_line(&joined, 128);
        if clean.is_empty() { None } else { Some(clean) }
    } else {
        None
    };

    Some(AuthorizedKeySummary {
        username: username.to_owned(),
        key_type: key_type.clone(),
        fingerprint_sha256,
        comment,
        has_options,
    })
}

fn split_authorized_key_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            current.push(ch);
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn parse_sudoers_nopasswd(etc_root: &Path) -> Vec<SudoNopasswdSummary> {
    let mut out = Vec::new();
    let main_sudoers = etc_root.join("sudoers");
    scan_sudoers_file(&main_sudoers, "/etc/sudoers", &mut out);

    let sudoers_d = etc_root.join("sudoers.d");
    if let Ok(read_dir) = fs::read_dir(&sudoers_d) {
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // sudo(8) ignores filenames containing '.' or ending in '~'.
            if name.is_empty() || name.contains('.') || name.ends_with('~') {
                continue;
            }
            files.push((name, entry.path()));
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in files.into_iter().take(MAX_SUDOERS_DROPIN_FILES) {
            if out.len() >= MAX_SSH_SUDO_NOPASSWD {
                break;
            }
            let display_source = format!("/etc/sudoers.d/{name}");
            scan_sudoers_file(&path, &display_source, &mut out);
        }
    }
    out
}

fn scan_sudoers_file(path: &Path, display_source: &str, out: &mut Vec<SudoNopasswdSummary>) {
    let Some(text) = read_bounded_utf8_nofollow(path) else {
        return;
    };
    for line in text.lines() {
        if out.len() >= MAX_SSH_SUDO_NOPASSWD {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("Defaults")
            || trimmed.starts_with("Cmnd_Alias")
            || trimmed.starts_with("User_Alias")
            || trimmed.starts_with("Host_Alias")
            || trimmed.starts_with("Runas_Alias")
        {
            continue;
        }
        if !trimmed.contains("NOPASSWD:") {
            continue;
        }
        let Some(principal) = trimmed.split_whitespace().next() else {
            continue;
        };
        let summary = sanitize_single_line(&InStreamRedactor::redact_str(trimmed), 256);
        out.push(SudoNopasswdSummary {
            source_file: display_source.to_owned(),
            principal: sanitize_single_line(principal, 128),
            rule_summary: summary,
        });
    }
}

fn build_posture_warnings(
    sshd_cfg: &SshdEffectiveConfig,
    login_users: &[LoginUserSummary],
    sudo_nopasswd: &[SudoNopasswdSummary],
) -> Vec<String> {
    let mut warnings = Vec::new();
    if sshd_cfg.permit_root_login.as_deref() == Some("yes") {
        warnings.push("sshd PermitRootLogin is set to 'yes'".to_owned());
    }
    if sshd_cfg.password_authentication == Some(true) {
        warnings.push("sshd PasswordAuthentication is enabled".to_owned());
    }
    let extra_uid0: Vec<&str> = login_users
        .iter()
        .filter(|u| u.uid == 0 && u.username != "root")
        .map(|u| u.username.as_str())
        .collect();
    if !extra_uid0.is_empty() {
        warnings.push(format!(
            "non-root UID 0 account(s) detected: {}",
            extra_uid0.join(", ")
        ));
    }
    if !sudo_nopasswd.is_empty() {
        let mut by_principal: BTreeMap<&str, usize> = BTreeMap::new();
        for rule in sudo_nopasswd {
            *by_principal.entry(rule.principal.as_str()).or_insert(0) += 1;
        }
        warnings.push(format!(
            "{} NOPASSWD sudo rule(s) active across {} principal(s)",
            sudo_nopasswd.len(),
            by_principal.len()
        ));
    }
    warnings.truncate(MAX_SSH_POSTURE_WARNINGS);
    warnings
}

fn read_bounded_utf8_nofollow(path: &Path) -> Option<String> {
    let file = open_regular_readonly_nofollow(path)?;
    read_bounded_utf8_file(file)
}

fn read_bounded_utf8_file(file: File) -> Option<String> {
    let mut bytes = Vec::new();
    file.take(MAX_POSTURE_FILE_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(unix)]
fn open_regular_readonly_nofollow(path: &Path) -> Option<File> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn computes_canonical_openssh_sha256_fingerprint_with_quoted_options() {
        let key_bytes = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 0123456789abcdef0123456789abcdef";
        let b64 = STANDARD.encode(key_bytes);
        let expected_fp = format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(key_bytes))
        );

        let line = format!(
            "command=\"/usr/local/bin/backup --flag\",no-port-forwarding ssh-ed25519 {b64} ops@prod"
        );
        let parsed = parse_authorized_key_line("ops", &line).unwrap();
        assert_eq!(parsed.username, "ops");
        assert_eq!(parsed.key_type, "ssh-ed25519");
        assert_eq!(parsed.fingerprint_sha256, expected_fp);
        assert!(parsed.has_options);
        assert_eq!(parsed.comment.as_deref(), Some("ops@prod"));
    }
}
