//! Canonical root confinement, unconditional secret/system denylist, and Unix `openat`/`O_NOFOLLOW` TOCTOU defense.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use common::{ErrorCode, validate_host_file_path};
use thiserror::Error;

use crate::config::AgentConfig;
use crate::config::zero_ssh::LEASED_DEFAULT_HOST_FILE_ROOTS;

#[cfg(unix)]
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat, fstat, openat, statat};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use std::os::fd::OwnedFd;

/// Internal prefix used for atomic sibling temp files (hidden from listings and direct access).
pub(crate) const TEMP_FILE_PREFIX: &str = ".k8sagents-tmp-";

/// Unconditional permanent path denylist enforced regardless of `AGENT_ALLOWED_FILE_ROOTS`.
const PERMANENT_DENIED_PATHS: &[&str] = &[
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/run/secrets",
    "/var/run/secrets",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/k8s-agent",
    "/var/lib/k8s-agent",
    "/root/.ssh",
    "/etc/cron.d",
    "/etc/crontab",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/systemd/system",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/profile.d",
    "/etc/profile",
    "/etc/pam.d",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/kubernetes",
    "/etc/ssl/private",
    "/var/spool/cron",
    "/etc/init.d",
    "/lib/systemd/system",
];

/// Glob-prefix permanent denylist blocking backup/temp siblings (e.g. `/etc/shadow.bak`, `/etc/crontab~`, `/etc/ssh/sshd_config.rpmsave`).
const PERMANENT_DENIED_PATH_PREFIXES: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/ld.so.preload",
    "/etc/ssh/sshd_config",
];

/// Backup/editor suffixes stripped iteratively before secret/key filename matching.
const DENIED_BACKUP_SUFFIXES: &[&str] = &[
    ".bak",
    ".old",
    ".orig",
    "~",
    ".swp",
    ".swo",
    ".tmp",
    ".rpmsave",
    ".rpmnew",
    ".1",
    ".backup",
    ".dpkg-old",
];

#[cfg(windows)]
const WINDOWS_DENIED_PATHS: &[&str] = &[
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
];

#[derive(Debug, Error)]
pub enum HostFileError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    RateLimited(String),
    #[error("host file I/O error: {0}")]
    Io(#[from] io::Error),
}

impl HostFileError {
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput(_) => ErrorCode::InvalidInput,
            Self::Forbidden(_) => ErrorCode::Forbidden,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Conflict(_) => ErrorCode::Conflict,
            Self::RateLimited(_) => ErrorCode::RateLimited,
            Self::Io(err) => match err.kind() {
                io::ErrorKind::NotFound => ErrorCode::NotFound,
                io::ErrorKind::PermissionDenied => ErrorCode::Forbidden,
                io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty => {
                    ErrorCode::Conflict
                }
                io::ErrorKind::InvalidInput => ErrorCode::InvalidInput,
                _ => ErrorCode::InternalError,
            },
        }
    }
}

/// Validated, root-confined path metadata.
#[derive(Debug, Clone)]
pub struct ResolvedJailPath {
    pub canon_root: PathBuf,
    pub rel_path: PathBuf,
    pub canon_path: PathBuf,
}

/// Root-confinement and permanent + dynamic secret denylist guard for the Host File Manager.
#[derive(Debug, Clone)]
pub struct HostFileJail {
    allowed_roots: Vec<PathBuf>,
    dynamic_denied_paths: Vec<PathBuf>,
    allow_k8s_manifests_subroot: bool,
}

impl HostFileJail {
    /// Builds a jail directly from validated [`AgentConfig`] allowlists and sensitive daemon paths.
    pub fn from_agent_config(config: &AgentConfig) -> Self {
        let mut dynamic_denied = Vec::new();
        if let Some(ref p) = config.token_file {
            dynamic_denied.push(p.clone());
        }
        if let Some(ref p) = config.secrets_env_path {
            dynamic_denied.push(p.clone());
        }
        dynamic_denied.push(config.mtls_cert_dir.clone());
        if let Some(ref p) = config.ca_cert_path {
            dynamic_denied.push(p.clone());
        }
        if let Some(ref p) = config.aws_creds.web_identity_token_file {
            dynamic_denied.push(p.clone());
        }
        if let Some(ref p) = config.aws_creds.container_authorization_token_file {
            dynamic_denied.push(p.clone());
        }
        dynamic_denied.push(config.k8s_sa_dir.clone());
        dynamic_denied.push(config.etcd_backup.scratch_dir.clone());
        if let Some(ref p) = config.etcd_backup.key_path {
            dynamic_denied.push(p.clone());
        }
        dynamic_denied.push(config.zero_ssh.state_dir.clone());
        dynamic_denied.push(config.zero_ssh.admin_kubeconfig_path.clone());

        Self {
            allowed_roots: config.host_files.allowed_roots.clone(),
            dynamic_denied_paths: dynamic_denied,
            allow_k8s_manifests_subroot: false,
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.allowed_roots.is_empty()
    }

    /// Returns a per-RPC jail clone honoring a verified `HostFilesMutate` capability lease.
    ///
    /// When `AGENT_ALLOWED_FILE_ROOTS` is empty, unlocks safe operational roots
    /// `["/var/log", "/opt", "/srv", "/etc/nginx", "/etc/kubernetes/manifests"]` while
    /// keeping ALL permanent anti-brick & secret denylists (`/etc/shadow`, `/etc/gshadow`,
    /// `/etc/sudoers*`, `/root/.ssh`, `/boot`, `/var/lib/k8s-agent`, `/etc/kubernetes/pki`,
    /// `/etc/kubernetes/*.conf`, etc.) strictly enforced!
    pub fn with_leased_host_files_mutate(&self) -> Self {
        let mut next = self.clone();
        if next.allowed_roots.is_empty() {
            next.allowed_roots = LEASED_DEFAULT_HOST_FILE_ROOTS
                .iter()
                .map(PathBuf::from)
                .collect();
            next.allow_k8s_manifests_subroot = true;
        } else if next
            .allowed_roots
            .iter()
            .any(|r| normalize_slash_str(&r.to_string_lossy()) == "/etc/kubernetes/manifests")
        {
            next.allow_k8s_manifests_subroot = true;
        }
        next
    }

    /// Builds a read-only jail confined strictly to a single configured root (e.g. `/var/log/nginx`),
    /// enforcing canonical root confinement, permanent secret denylists, and `O_NOFOLLOW` + `fstat` checks.
    pub fn from_fixed_readonly_root(root: PathBuf) -> Self {
        Self {
            allowed_roots: vec![root],
            dynamic_denied_paths: Vec::new(),
            allow_k8s_manifests_subroot: false,
        }
    }

    /// Resolves and validates `raw` against allowed roots, permanent/dynamic denylists, and symlinks.
    pub fn resolve_path(
        &self,
        raw: &str,
        for_delete: bool,
    ) -> Result<ResolvedJailPath, HostFileError> {
        validate_host_file_path(raw).map_err(|err| match err.error_code() {
            ErrorCode::Forbidden => HostFileError::Forbidden(err.to_string()),
            _ => HostFileError::InvalidInput(err.to_string()),
        })?;

        if self.allowed_roots.is_empty() {
            return Err(HostFileError::Forbidden(
                "host file manager is disabled (AGENT_ALLOWED_FILE_ROOTS is empty/none)".to_owned(),
            ));
        }

        let raw_path = Path::new(raw);
        self.check_lexical_denylist(raw, for_delete)?;

        let canon_target = canonicalize_with_ancestor(raw_path)?;
        let norm_target = normalize_for_compare(&canon_target);
        self.check_canonical_denylist(&norm_target, for_delete)?;

        let mut matched: Option<(PathBuf, PathBuf)> = None;
        let mut saw_canonical_only_match = false;
        for root in &self.allowed_roots {
            let Ok(canon_root) = canonicalize_with_ancestor(root) else {
                continue;
            };
            let norm_root = normalize_for_compare(&canon_root);
            if path_is_within(&norm_target, &norm_root) {
                if for_delete && paths_equal(&norm_target, &norm_root) {
                    return Err(HostFileError::Forbidden(format!(
                        "refusing to delete configured allowed root `{}`",
                        root.display()
                    )));
                }
                let rel = strip_prefix_norm(&norm_target, &norm_root).ok_or_else(|| {
                    HostFileError::Forbidden(format!("path `{raw}` escapes allowed root"))
                })?;

                // Ensure raw lexical path also stayed beneath this root (no outside symlink hop).
                // If an earlier root overlaps canonically with a later symlinked root, keep checking remaining roots.
                let norm_raw = normalize_for_compare(raw_path);
                let norm_raw_root = normalize_for_compare(root);
                let Some(lexical_rel) = strip_prefix_norm(&norm_raw, &norm_raw_root)
                    .or_else(|| strip_prefix_norm(&norm_raw, &norm_root))
                else {
                    saw_canonical_only_match = true;
                    continue;
                };

                check_no_denied_components(&lexical_rel)?;
                check_no_denied_components(&rel)?;
                verify_no_symlink_components_on_disk(&norm_root, &lexical_rel)?;

                matched = Some((norm_root, rel));
                break;
            }
        }

        let Some((canon_root, rel_path)) = matched else {
            return Err(HostFileError::Forbidden(if saw_canonical_only_match {
                format!("path `{raw}` traversed symlink outside configured root")
            } else {
                format!("path `{raw}` escapes configured AGENT_ALLOWED_FILE_ROOTS")
            }));
        };

        if for_delete {
            for root in &self.allowed_roots {
                if let Ok(canon_root_other) = canonicalize_with_ancestor(root) {
                    let norm_other = normalize_for_compare(&canon_root_other);
                    if path_is_within(&norm_other, &norm_target) {
                        return Err(HostFileError::Forbidden(format!(
                            "refusing to delete configured allowed root or ancestor `{}`",
                            root.display()
                        )));
                    }
                }
            }
        }

        Ok(ResolvedJailPath {
            canon_path: canon_root.join(&rel_path),
            canon_root,
            rel_path,
        })
    }

    /// Validates a script `working_dir`: must stay inside jail, pass denylist, exist, and be a real dir.
    pub fn validate_working_dir(&self, raw: &str) -> Result<PathBuf, HostFileError> {
        let resolved = self.resolve_path(raw, false)?;
        #[cfg(unix)]
        {
            let _fd = open_dir_from_root_unix(&resolved.canon_root, &resolved.rel_path)?;
            Ok(resolved.canon_path)
        }
        #[cfg(not(unix))]
        {
            let meta = fs::symlink_metadata(&resolved.canon_path).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    HostFileError::NotFound(format!("working_dir `{raw}` does not exist"))
                } else {
                    HostFileError::Io(err)
                }
            })?;
            if is_symlink_or_reparse(&meta) {
                return Err(HostFileError::Forbidden(format!(
                    "working_dir `{raw}` must not be a symlink"
                )));
            }
            if !meta.is_dir() {
                return Err(HostFileError::InvalidInput(format!(
                    "working_dir `{raw}` is not a directory"
                )));
            }
            Ok(resolved.canon_path)
        }
    }

    /// Opens an existing directory strictly inside the jail without following symlinks.
    #[cfg(unix)]
    pub(crate) fn open_dir_jailed(&self, raw: &str) -> Result<(PathBuf, OwnedFd), HostFileError> {
        let resolved = self.resolve_path(raw, false)?;
        let fd = open_dir_from_root_unix(&resolved.canon_root, &resolved.rel_path)?;
        Ok((resolved.canon_path, fd))
    }

    /// Validates an existing non-symlink directory strictly inside the jail on non-Unix platforms.
    #[cfg(not(unix))]
    pub(crate) fn open_dir_jailed_path(&self, raw: &str) -> Result<PathBuf, HostFileError> {
        let resolved = self.resolve_path(raw, false)?;
        let meta = fs::symlink_metadata(&resolved.canon_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!("directory `{raw}` not found"))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if is_symlink_or_reparse(&meta) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to open symlink directory `{raw}`"
            )));
        }
        if !meta.is_dir() {
            return Err(HostFileError::InvalidInput(format!(
                "`{raw}` is not a directory"
            )));
        }
        Ok(resolved.canon_path)
    }

    /// Opens an existing regular file for reading with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + `fstat`.
    #[cfg(unix)]
    pub(crate) fn open_regular_file_read(
        &self,
        raw: &str,
    ) -> Result<(PathBuf, File, Stat), HostFileError> {
        let resolved = self.resolve_path(raw, false)?;
        let (parent_rel, file_name) = split_rel_parent_and_name(&resolved.rel_path)?;
        let parent_fd = open_dir_from_root_unix(&resolved.canon_root, parent_rel)?;
        let fd = openat(
            &parent_fd,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|err| map_errno(err, &resolved.canon_path))?;
        let st = fstat(&fd).map_err(|err| map_errno(err, &resolved.canon_path))?;
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Directory {
            return Err(HostFileError::InvalidInput(format!(
                "`{raw}` is a directory, not a regular file"
            )));
        }
        if ft != FileType::RegularFile {
            return Err(HostFileError::Forbidden(format!(
                "refusing to open special file `{raw}` (FIFO, socket, device, or symlink)"
            )));
        }
        Ok((resolved.canon_path, File::from(fd), st))
    }

    /// Opens an existing regular file for reading on non-Unix targets after jail + symlink checks.
    #[cfg(not(unix))]
    pub(crate) fn open_regular_file_read(
        &self,
        raw: &str,
    ) -> Result<(PathBuf, File, fs::Metadata), HostFileError> {
        let resolved = self.resolve_path(raw, false)?;
        let pre = fs::symlink_metadata(&resolved.canon_path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!("file `{raw}` not found"))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if is_symlink_or_reparse(&pre) {
            return Err(HostFileError::Forbidden(format!(
                "refusing to read symlink `{raw}`"
            )));
        }
        if pre.is_dir() {
            return Err(HostFileError::InvalidInput(format!(
                "`{raw}` is a directory, not a regular file"
            )));
        }
        if !pre.is_file() {
            return Err(HostFileError::Forbidden(format!(
                "refusing to read non-regular file `{raw}`"
            )));
        }
        let file = File::open(&resolved.canon_path)?;
        let fd_meta = file.metadata()?;
        if !fd_meta.is_file() {
            return Err(HostFileError::Forbidden(format!(
                "target `{raw}` violated regular-file check on open"
            )));
        }
        Ok((resolved.canon_path, file, fd_meta))
    }

    /// Opens the parent directory of `raw` inside the jail (`O_NOFOLLOW`) and returns `(canon_target, target_name, parent_fd)`.
    #[cfg(unix)]
    pub(crate) fn open_parent_dir_jailed(
        &self,
        raw: &str,
        for_delete: bool,
    ) -> Result<(PathBuf, OsString, OwnedFd), HostFileError> {
        let resolved = self.resolve_path(raw, for_delete)?;
        let (parent_rel, file_name) = split_rel_parent_and_name(&resolved.rel_path)?;
        let parent_fd = open_dir_from_root_unix(&resolved.canon_root, parent_rel)?;
        Ok((resolved.canon_path, file_name, parent_fd))
    }

    /// Validates the parent directory of `raw` inside the jail on non-Unix targets.
    #[cfg(not(unix))]
    pub(crate) fn open_parent_dir_jailed_path(
        &self,
        raw: &str,
        for_delete: bool,
    ) -> Result<(PathBuf, PathBuf, OsString), HostFileError> {
        let resolved = self.resolve_path(raw, for_delete)?;
        let (parent_rel, file_name) = split_rel_parent_and_name(&resolved.rel_path)?;
        let parent_dir = resolved.canon_root.join(parent_rel);
        let pmeta = fs::symlink_metadata(&parent_dir).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                HostFileError::NotFound(format!(
                    "parent directory `{}` does not exist",
                    parent_dir.display()
                ))
            } else {
                HostFileError::Io(err)
            }
        })?;
        if is_symlink_or_reparse(&pmeta) || !pmeta.is_dir() {
            return Err(HostFileError::Forbidden(format!(
                "parent directory `{}` must be a real non-symlink directory",
                parent_dir.display()
            )));
        }
        Ok((resolved.canon_path, parent_dir, file_name))
    }

    /// Checks whether `name` is blocked by permanent secret filename patterns.
    pub(crate) fn is_denied_entry_name(name: &str) -> bool {
        is_denied_filename(name)
    }

    /// Checks whether a candidate child path inside a recursive delete hits any permanent or dynamic denylist.
    pub(crate) fn check_child_allowed_for_delete(&self, child: &Path) -> Result<(), HostFileError> {
        if let Some(name) = child.file_name().and_then(|n| n.to_str())
            && is_denied_filename(name)
        {
            return Err(HostFileError::Forbidden(format!(
                "path `{}` matches permanently denied secret file pattern",
                child.display()
            )));
        }
        let norm = normalize_for_compare(child);
        self.check_canonical_denylist(&norm, true)
    }

    /// Checks whether a candidate child path inside a traversal, copy, search, or archive hits any denylist.
    pub(crate) fn check_child_allowed_for_read(&self, child: &Path) -> Result<(), HostFileError> {
        if let Some(name) = child.file_name().and_then(|n| n.to_str())
            && is_denied_filename(name)
        {
            return Err(HostFileError::Forbidden(format!(
                "path `{}` matches permanently denied secret file pattern",
                child.display()
            )));
        }
        let norm = normalize_for_compare(child);
        self.check_canonical_denylist(&norm, false)
    }

    fn check_lexical_denylist(&self, raw: &str, for_delete: bool) -> Result<(), HostFileError> {
        let norm = normalize_slash_str(raw);
        if norm.is_empty() || norm == "/" {
            return Err(HostFileError::Forbidden(
                "filesystem root is permanently forbidden".to_owned(),
            ));
        }
        for denied in PERMANENT_DENIED_PATHS {
            if *denied == "/etc/kubernetes"
                && self.allow_k8s_manifests_subroot
                && slash_path_matches_prefix(&norm, "/etc/kubernetes/manifests")
            {
                continue;
            }
            if slash_path_matches_prefix(&norm, denied)
                || (for_delete && slash_path_matches_prefix(denied, &norm))
            {
                return Err(HostFileError::Forbidden(format!(
                    "path `{raw}` is permanently forbidden"
                )));
            }
        }
        for prefix in PERMANENT_DENIED_PATH_PREFIXES {
            if slash_path_matches_glob_prefix(&norm, prefix)
                || (for_delete && slash_path_matches_prefix(prefix, &norm))
            {
                return Err(HostFileError::Forbidden(format!(
                    "path `{raw}` matches permanently forbidden prefix `{prefix}*`"
                )));
            }
        }
        #[cfg(windows)]
        {
            let lower = norm.to_ascii_lowercase();
            if lower.len() == 2 && lower.ends_with(':') {
                return Err(HostFileError::Forbidden(
                    "filesystem root is permanently forbidden".to_owned(),
                ));
            }
            for denied in WINDOWS_DENIED_PATHS {
                if slash_path_matches_prefix(&lower, denied)
                    || (for_delete && slash_path_matches_prefix(denied, &lower))
                {
                    return Err(HostFileError::Forbidden(format!(
                        "Windows system path `{raw}` is permanently forbidden"
                    )));
                }
            }
        }
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            if is_denied_filename(seg) {
                return Err(HostFileError::Forbidden(format!(
                    "path `{raw}` matches permanently denied secret filename `{seg}`"
                )));
            }
        }
        self.check_dynamic_denylist_norm(&norm, for_delete)
    }

    fn check_canonical_denylist(
        &self,
        norm_path: &Path,
        for_delete: bool,
    ) -> Result<(), HostFileError> {
        if norm_path.parent().is_none() {
            return Err(HostFileError::Forbidden(
                "filesystem root is permanently forbidden".to_owned(),
            ));
        }
        let norm_str = normalize_slash_str(&norm_path.to_string_lossy());
        for denied in PERMANENT_DENIED_PATHS {
            if *denied == "/etc/kubernetes"
                && self.allow_k8s_manifests_subroot
                && slash_path_matches_prefix(&norm_str, "/etc/kubernetes/manifests")
            {
                continue;
            }
            let denied_path = Path::new(denied);
            let denied_canon = canonicalize_with_ancestor(denied_path)
                .map(|p| normalize_slash_str(&normalize_for_compare(&p).to_string_lossy()))
                .unwrap_or_else(|_| (*denied).to_owned());
            for d in [*denied, denied_canon.as_str()] {
                if slash_path_matches_prefix(&norm_str, d)
                    || (for_delete && slash_path_matches_prefix(d, &norm_str))
                {
                    return Err(HostFileError::Forbidden(format!(
                        "path `{}` is permanently forbidden",
                        norm_path.display()
                    )));
                }
            }
        }
        for prefix in PERMANENT_DENIED_PATH_PREFIXES {
            let prefix_path = Path::new(prefix);
            let prefix_canon = canonicalize_with_ancestor(prefix_path)
                .map(|p| normalize_slash_str(&normalize_for_compare(&p).to_string_lossy()))
                .unwrap_or_else(|_| (*prefix).to_owned());
            for d in [*prefix, prefix_canon.as_str()] {
                if slash_path_matches_glob_prefix(&norm_str, d)
                    || (for_delete && slash_path_matches_prefix(d, &norm_str))
                {
                    return Err(HostFileError::Forbidden(format!(
                        "path `{}` matches permanently forbidden prefix `{prefix}*`",
                        norm_path.display()
                    )));
                }
            }
        }
        #[cfg(windows)]
        {
            let lower = norm_str.to_ascii_lowercase();
            for denied in WINDOWS_DENIED_PATHS {
                if slash_path_matches_prefix(&lower, denied)
                    || (for_delete && slash_path_matches_prefix(denied, &lower))
                {
                    return Err(HostFileError::Forbidden(format!(
                        "Windows system path `{}` is permanently forbidden",
                        norm_path.display()
                    )));
                }
            }
        }
        for comp in norm_path.components() {
            if let Component::Normal(seg) = comp
                && let Some(s) = seg.to_str()
                && is_denied_filename(s)
            {
                return Err(HostFileError::Forbidden(format!(
                    "path `{}` matches permanently denied secret filename `{s}`",
                    norm_path.display()
                )));
            }
        }
        self.check_dynamic_denylist_norm(&norm_str, for_delete)
    }

    fn check_dynamic_denylist_norm(
        &self,
        norm_str: &str,
        for_delete: bool,
    ) -> Result<(), HostFileError> {
        for dyn_path in &self.dynamic_denied_paths {
            let raw_dyn = normalize_slash_str(&normalize_for_compare(dyn_path).to_string_lossy());
            let canon_dyn = canonicalize_with_ancestor(dyn_path)
                .map(|p| normalize_slash_str(&normalize_for_compare(&p).to_string_lossy()))
                .ok();
            let candidates = [Some(raw_dyn.as_str()), canon_dyn.as_deref()];
            for denied in candidates.into_iter().flatten() {
                if denied.is_empty() || denied == "/" {
                    continue;
                }
                if slash_path_matches_prefix(norm_str, denied)
                    || (for_delete && slash_path_matches_prefix(denied, norm_str))
                {
                    return Err(HostFileError::Forbidden(
                        "access to agent-managed credential or certificate path is permanently forbidden"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn is_denied_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(TEMP_FILE_PREFIX) {
        return true;
    }
    let mut stem = lower.as_str();
    let mut stripped_vim_swap = false;
    loop {
        let mut stripped = false;
        for suffix in DENIED_BACKUP_SUFFIXES {
            if let Some(next) = stem.strip_suffix(suffix) {
                if matches!(*suffix, ".swp" | ".swo") {
                    stripped_vim_swap = true;
                }
                stem = next;
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    if matches_denied_secret_stem(stem) {
        return true;
    }
    if stripped_vim_swap
        && let Some(unprefixed) = stem.strip_prefix('.')
        && matches_denied_secret_stem(unprefixed)
    {
        return true;
    }
    false
}

fn matches_denied_secret_stem(stem: &str) -> bool {
    stem == "secrets.env"
        || stem == ".env"
        || stem.starts_with(".env.")
        || stem == "admin.conf"
        || stem == "kubeconfig"
        || stem == "authorized_keys"
        || stem == ".pgpass"
        || stem == ".netrc"
        || stem.ends_with(".pem")
        || stem.ends_with(".key")
        || stem.ends_with(".p12")
        || stem.ends_with(".pfx")
        || (stem.starts_with("ssh_host_") && stem.ends_with("_key"))
        || stem.starts_with("id_rsa")
        || stem.starts_with("id_ed25519")
        || stem.starts_with("id_ecdsa")
        || stem.starts_with("id_dsa")
}

fn check_no_denied_components(rel: &Path) -> Result<(), HostFileError> {
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                if let Some(s) = seg.to_str()
                    && is_denied_filename(s)
                {
                    return Err(HostFileError::Forbidden(format!(
                        "filename `{s}` is permanently forbidden"
                    )));
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(HostFileError::Forbidden(
                    "invalid path component inside jailed root".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn split_rel_parent_and_name(rel: &Path) -> Result<(&Path, OsString), HostFileError> {
    let Some(name) = rel.file_name() else {
        return Err(HostFileError::InvalidInput(
            "path must reference an entry inside an allowed root".to_owned(),
        ));
    };
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, name.to_owned()))
}

fn verify_no_symlink_components_on_disk(
    canon_root: &Path,
    rel: &Path,
) -> Result<(), HostFileError> {
    let mut cur = canon_root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(HostFileError::Forbidden(format!(
                        "symlink traversal at `{}` is forbidden",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(HostFileError::Io(err)),
        }
    }
    Ok(())
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub(crate) fn canonicalize_with_ancestor(raw: &Path) -> Result<PathBuf, HostFileError> {
    let mut probe = raw.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    let canon_base = loop {
        match fs::symlink_metadata(&probe) {
            Ok(_) => break fs::canonicalize(&probe)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(name) = probe.file_name().map(ToOwned::to_owned) else {
                    return Err(HostFileError::Forbidden(format!(
                        "path `{}` has no reachable ancestor root",
                        raw.display()
                    )));
                };
                tail.push(name);
                let Some(parent) = probe.parent() else {
                    return Err(HostFileError::Forbidden(format!(
                        "path `{}` reached root without existing ancestor",
                        raw.display()
                    )));
                };
                probe = parent.to_path_buf();
            }
            Err(err) => return Err(HostFileError::Io(err)),
        }
    };

    let mut out = canon_base;
    for part in tail.into_iter().rev() {
        out.push(part);
    }
    Ok(out)
}

pub(crate) fn normalize_for_compare(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix("\\\\?\\UNC\\") {
            return PathBuf::from(format!("\\\\{stripped}"));
        }
        if let Some(stripped) = s.strip_prefix("\\\\?\\") {
            return PathBuf::from(stripped);
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn normalize_slash_str(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let leading_slash = replaced.starts_with('/');
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        return if leading_slash {
            "/".to_owned()
        } else {
            String::new()
        };
    }

    let joined = parts.join("/");
    #[cfg(windows)]
    if raw.starts_with("\\\\") {
        return format!("//{joined}");
    }
    if leading_slash {
        format!("/{joined}")
    } else {
        joined
    }
}

fn slash_path_matches_prefix(candidate: &str, prefix: &str) -> bool {
    #[cfg(windows)]
    {
        let c = candidate.to_ascii_lowercase();
        let p = prefix.to_ascii_lowercase();
        c == p || c.strip_prefix(&p).is_some_and(|rest| rest.starts_with('/'))
    }
    #[cfg(not(windows))]
    {
        candidate == prefix
            || candidate
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn slash_path_matches_glob_prefix(candidate: &str, prefix: &str) -> bool {
    #[cfg(windows)]
    {
        candidate
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        candidate.starts_with(prefix)
    }
}

pub(crate) fn paths_equal(a: &Path, b: &Path) -> bool {
    let sa = normalize_slash_str(&a.to_string_lossy());
    let sb = normalize_slash_str(&b.to_string_lossy());
    #[cfg(windows)]
    {
        sa.eq_ignore_ascii_case(&sb)
    }
    #[cfg(not(windows))]
    {
        sa == sb
    }
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    let sc = normalize_slash_str(&candidate.to_string_lossy());
    let sr = normalize_slash_str(&root.to_string_lossy());
    slash_path_matches_prefix(&sc, &sr)
}

fn strip_prefix_norm(candidate: &Path, root: &Path) -> Option<PathBuf> {
    let sc = normalize_slash_str(&candidate.to_string_lossy());
    let sr = normalize_slash_str(&root.to_string_lossy());
    if !slash_path_matches_prefix(&sc, &sr) {
        return None;
    }
    if sc.len() == sr.len() {
        return Some(PathBuf::new());
    }
    let rest = sc.get(sr.len() + 1..)?;
    if rest.is_empty() {
        Some(PathBuf::new())
    } else {
        Some(PathBuf::from(rest))
    }
}

#[cfg(unix)]
pub(crate) fn open_dir_from_root_unix(
    canon_root: &Path,
    rel_path: &Path,
) -> Result<OwnedFd, HostFileError> {
    let mut cur = openat(
        CWD,
        canon_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| map_errno(err, canon_root))?;

    for comp in rel_path.components() {
        let Component::Normal(seg) = comp else {
            return Err(HostFileError::Forbidden(
                "invalid path component during jailed open".to_owned(),
            ));
        };
        cur = openat(
            &cur,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| map_errno(err, &canon_root.join(rel_path)))?;
    }

    let st = fstat(&cur).map_err(|err| map_errno(err, &canon_root.join(rel_path)))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(HostFileError::InvalidInput(
            "target is not a directory".to_owned(),
        ));
    }
    Ok(cur)
}

#[cfg(unix)]
pub(crate) fn map_errno(err: Errno, path: &Path) -> HostFileError {
    if err == Errno::LOOP {
        HostFileError::Forbidden(format!(
            "symlink traversal rejected at `{}`",
            path.display()
        ))
    } else if err == Errno::NOENT {
        HostFileError::NotFound(format!("path `{}` not found", path.display()))
    } else if err == Errno::NOTDIR {
        HostFileError::InvalidInput(format!("path `{}` is not a directory", path.display()))
    } else if err == Errno::ACCESS || err == Errno::PERM {
        HostFileError::Forbidden(format!("permission denied for `{}`", path.display()))
    } else if err == Errno::EXIST {
        HostFileError::Conflict(format!("path `{}` already exists", path.display()))
    } else if err == Errno::NOTEMPTY {
        HostFileError::Conflict(format!(
            "directory `{}` is not empty; pass recursive=true to delete",
            path.display()
        ))
    } else {
        HostFileError::Io(io::Error::from(err))
    }
}

#[cfg(unix)]
pub(crate) fn statat_nofollow(
    dirfd: &OwnedFd,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<Option<Stat>, HostFileError> {
    match statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(st)),
        Err(err) if err == Errno::NOENT => Ok(None),
        Err(err) => Err(map_errno(err, path)),
    }
}
