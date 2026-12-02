//! Fail-closed `AGENT_TOKEN_FILE` path validation, symlink/system-path guards, and bounded token loading.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use common::InStreamRedactor;
use secrecy::SecretString;
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_TOKEN_FILE_BYTES: u64 = 4096;
pub const MIN_AGENT_TOKEN_LEN: usize = 16;
pub const MAX_AGENT_TOKEN_LEN: usize = 256;

const UNIX_FORBIDDEN_DIRS: &[&str] = &[
    "/bin", "/sbin", "/usr", "/proc", "/sys", "/dev", "/boot", "/lib", "/lib64",
];

const UNIX_FORBIDDEN_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/group",
    "/etc/sudoers",
];

#[cfg(windows)]
const WINDOWS_FORBIDDEN_DIRS: &[&str] =
    &["c:/windows", "c:/program files", "c:/program files (x86)"];

#[derive(Debug, Error)]
pub enum TokenFileError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("token file I/O error: {0}")]
    Io(#[from] io::Error),
}

impl TokenFileError {
    pub fn scrubbed_message(&self) -> String {
        InStreamRedactor::redact_str(&self.to_string())
    }
}

/// Validates an agent Bearer token (`k8sa_...`, `16..=256` printable non-whitespace ASCII bytes).
pub fn validate_agent_bearer_token(raw: &str) -> Result<(), String> {
    if !raw.starts_with("k8sa_") {
        return Err("agent bearer token must start with 'k8sa_'".to_owned());
    }
    if !(MIN_AGENT_TOKEN_LEN..=MAX_AGENT_TOKEN_LEN).contains(&raw.len()) {
        return Err(format!(
            "agent bearer token length must be {MIN_AGENT_TOKEN_LEN}..={MAX_AGENT_TOKEN_LEN} bytes"
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "agent bearer token must contain strictly printable non-whitespace ASCII bytes"
                .to_owned(),
        );
    }
    Ok(())
}

/// Parses optional `AGENT_TOKEN_FILE` from environment variables and validates path safety.
pub(crate) fn parse_token_file_path(raw: Option<String>) -> anyhow::Result<Option<PathBuf>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        anyhow::bail!("AGENT_TOKEN_FILE must be a non-empty absolute path when set");
    }
    let validated = validate_token_file_path(Path::new(trimmed))?;
    Ok(Some(validated))
}

/// Validates `AGENT_TOKEN_FILE`: non-empty absolute path, non-root, non-system-binary, non-symlink.
pub fn validate_token_file_path(path: &Path) -> Result<PathBuf, TokenFileError> {
    let raw_str = path.to_string_lossy();
    if raw_str.trim().is_empty() || raw_str.contains('\0') {
        return Err(TokenFileError::InvalidInput(
            "AGENT_TOKEN_FILE must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    if raw_str.starts_with("\\\\?\\")
        || raw_str.starts_with("//?/")
        || raw_str.starts_with("\\\\?/")
        || raw_str.starts_with("//?\\")
    {
        return Err(TokenFileError::Forbidden(
            "verbatim path prefixes are forbidden for AGENT_TOKEN_FILE".to_owned(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(TokenFileError::Forbidden(
            "path traversal ('..') is forbidden for AGENT_TOKEN_FILE".to_owned(),
        ));
    }
    if !path.is_absolute() {
        return Err(TokenFileError::InvalidInput(format!(
            "AGENT_TOKEN_FILE `{}` must be an absolute path",
            path.display()
        )));
    }
    let Some(parent) = path.parent() else {
        return Err(TokenFileError::Forbidden(
            "AGENT_TOKEN_FILE cannot point to filesystem root".to_owned(),
        ));
    };
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(TokenFileError::InvalidInput(
            "AGENT_TOKEN_FILE must include a valid UTF-8 filename".to_owned(),
        ));
    };
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(TokenFileError::InvalidInput(
            "AGENT_TOKEN_FILE has an invalid filename".to_owned(),
        ));
    }

    check_lexical_denylist(&raw_str)?;

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(TokenFileError::Forbidden(format!(
                    "AGENT_TOKEN_FILE `{}` must be a regular non-symlink file",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(TokenFileError::Io(err)),
    }

    match fs::symlink_metadata(parent) {
        Ok(pmeta) => {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(TokenFileError::Forbidden(format!(
                    "AGENT_TOKEN_FILE parent `{}` must be a real non-symlink directory",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(TokenFileError::Io(err)),
    }

    check_canonical_ancestor_denylist(parent, file_name)?;
    Ok(path.to_path_buf())
}

/// Loads & validates persisted `k8sa_...` token from `path` if it exists (`<= 4096` bytes, non-symlink).
pub fn read_persisted_token_if_exists(path: &Path) -> Result<Option<SecretString>, TokenFileError> {
    validate_token_file_path(path)?;

    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(TokenFileError::Io(err)),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(TokenFileError::Forbidden(format!(
            "AGENT_TOKEN_FILE `{}` must be a regular non-symlink file",
            path.display()
        )));
    }
    if pre_meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(TokenFileError::InvalidInput(format!(
            "AGENT_TOKEN_FILE `{}` exceeds {MAX_TOKEN_FILE_BYTES} byte safety limit",
            path.display()
        )));
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(TokenFileError::Io(err)),
    };
    let fd_meta = file.metadata()?;
    let post_meta = fs::symlink_metadata(path)?;
    if post_meta.file_type().is_symlink() || !fd_meta.is_file() {
        return Err(TokenFileError::Forbidden(format!(
            "AGENT_TOKEN_FILE `{}` violated non-symlink regular-file check on open",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.dev(), fd_meta.ino()) != (post_meta.dev(), post_meta.ino()) {
            return Err(TokenFileError::Forbidden(format!(
                "AGENT_TOKEN_FILE `{}` changed inode during open",
                path.display()
            )));
        }
    }

    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(TokenFileError::InvalidInput(format!(
            "AGENT_TOKEN_FILE `{}` exceeds {MAX_TOKEN_FILE_BYTES} byte safety limit",
            path.display()
        )));
    }

    let raw_str = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| {
        TokenFileError::InvalidInput(format!(
            "AGENT_TOKEN_FILE `{}` must contain valid UTF-8",
            path.display()
        ))
    })?);
    let trimmed = raw_str.trim();
    validate_agent_bearer_token(trimmed).map_err(|msg| {
        TokenFileError::InvalidInput(format!("invalid token in AGENT_TOKEN_FILE: {msg}"))
    })?;
    Ok(Some(SecretString::from(trimmed.to_owned())))
}

fn check_lexical_denylist(raw_str: &str) -> Result<(), TokenFileError> {
    let slash_norm = normalize_slash_path(raw_str);
    if is_forbidden_norm_path(&slash_norm) {
        return Err(TokenFileError::Forbidden(format!(
            "AGENT_TOKEN_FILE `{raw_str}` targets forbidden root or system path"
        )));
    }
    Ok(())
}

fn check_canonical_ancestor_denylist(parent: &Path, file_name: &str) -> Result<(), TokenFileError> {
    let mut probe = parent.to_path_buf();
    let mut tail = Vec::new();
    let canon_base = loop {
        match fs::symlink_metadata(&probe) {
            Ok(_) => break fs::canonicalize(&probe)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(seg) = probe.file_name().map(ToOwned::to_owned) else {
                    break probe;
                };
                tail.push(seg);
                let Some(next) = probe.parent() else {
                    break probe;
                };
                probe = next.to_path_buf();
            }
            Err(err) => return Err(TokenFileError::Io(err)),
        }
    };

    let mut rebuilt = strip_verbatim_prefix(&canon_base);
    for seg in tail.into_iter().rev() {
        rebuilt.push(seg);
    }
    rebuilt.push(file_name);
    let norm = normalize_slash_path(&rebuilt.to_string_lossy());
    if is_forbidden_norm_path(&norm) {
        return Err(TokenFileError::Forbidden(
            "AGENT_TOKEN_FILE resolves to forbidden root or system path".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_slash_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    if replaced == "/" {
        "/".to_owned()
    } else {
        replaced.trim_end_matches('/').to_owned()
    }
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix("\\\\?\\UNC\\") {
            return PathBuf::from(format!("\\\\{stripped}"));
        }
        if let Some(stripped) = s.strip_prefix("\\\\?\\") {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

fn is_forbidden_norm_path(norm: &str) -> bool {
    if norm.is_empty() || norm == "/" {
        return true;
    }
    if UNIX_FORBIDDEN_DIRS
        .iter()
        .chain(UNIX_FORBIDDEN_FILES.iter())
        .any(|denied| path_matches_prefix(norm, denied))
    {
        return true;
    }
    #[cfg(windows)]
    {
        let lower = norm.to_ascii_lowercase();
        if lower.len() == 2 && lower.ends_with(':') {
            return true;
        }
        if WINDOWS_FORBIDDEN_DIRS
            .iter()
            .any(|denied| path_matches_prefix(&lower, denied))
        {
            return true;
        }
    }
    false
}

fn path_matches_prefix(candidate: &str, prefix: &str) -> bool {
    candidate == prefix
        || candidate
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}
