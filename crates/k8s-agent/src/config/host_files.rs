//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 5 M1 Host File Manager.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::ensure;

/// Default allowed directory roots for the Zero-SSH Host File Manager.
pub const DEFAULT_ALLOWED_FILE_ROOTS: [&str; 7] = [
    "/etc", "/opt", "/var/log", "/srv", "/home", "/tmp", "/var/www",
];

/// Idle TTL before an uncommitted staged file upload session is evicted and unlinked.
pub const STAGED_FILE_TTL: Duration = Duration::from_secs(common::STAGED_FILE_TTL_SECS);
/// Hard wall-clock deadline for bounded recursive host file searches (`5s`).
pub const HOST_SEARCH_DEADLINE: Duration = Duration::from_secs(common::HOST_SEARCH_DEADLINE_SECS);
/// Hard wall-clock deadline for bounded host disk usage scans (`3s`).
pub const HOST_DU_SCAN_DEADLINE: Duration = Duration::from_secs(3);

/// Default permission mode applied when creating a new host file without an explicit mode.
pub const DEFAULT_HOST_FILE_MODE: u32 = 0o644;

/// Default permission mode applied when creating a new host directory without an explicit mode.
pub const DEFAULT_HOST_DIR_MODE: u32 = 0o755;

/// Validated agent-local configuration for the Host File Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFilesAgentConfig {
    pub allowed_roots: Vec<PathBuf>,
}

impl HostFilesAgentConfig {
    /// Returns `true` when at least one allowed file root is configured.
    pub fn is_enabled(&self) -> bool {
        !self.allowed_roots.is_empty()
    }
}

/// Parses Stage 5 M1 Host File Manager env vars from `map`.
pub(crate) fn parse_host_files_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<HostFilesAgentConfig> {
    let allowed_roots = parse_allowed_file_roots(map.remove("AGENT_ALLOWED_FILE_ROOTS"))?;
    Ok(HostFilesAgentConfig { allowed_roots })
}

/// Parses `AGENT_ALLOWED_FILE_ROOTS`:
/// - Unset defaults to `/etc,/opt,/var/log,/srv,/home,/tmp,/var/www`.
/// - `none` (case-insensitive) or empty `""` disables the file manager fail-closed (`[]`).
pub fn parse_allowed_file_roots(raw: Option<String>) -> anyhow::Result<Vec<PathBuf>> {
    let Some(val) = raw else {
        return Ok(DEFAULT_ALLOWED_FILE_ROOTS
            .into_iter()
            .map(PathBuf::from)
            .collect());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }

    let mut roots = Vec::new();
    for segment in trimmed.split(',') {
        let entry = segment.trim();
        ensure!(
            !entry.is_empty(),
            "AGENT_ALLOWED_FILE_ROOTS must not contain empty entries"
        );
        ensure!(
            !entry.contains('\0') && !entry.chars().any(char::is_control),
            "AGENT_ALLOWED_FILE_ROOTS must not contain NUL or control characters"
        );
        ensure!(
            !entry.contains('*') && !entry.contains('?'),
            "AGENT_ALLOWED_FILE_ROOTS must not contain glob wildcards"
        );
        ensure!(
            !entry.starts_with("\\\\?\\")
                && !entry.starts_with("//?/")
                && !entry.starts_with("\\\\?/")
                && !entry.starts_with("//?\\"),
            "AGENT_ALLOWED_FILE_ROOTS must not use verbatim path prefixes"
        );
        let path = Path::new(entry);
        ensure!(
            !entry.split(['/', '\\']).any(|seg| seg == "..")
                && !path.components().any(|c| matches!(c, Component::ParentDir)),
            "AGENT_ALLOWED_FILE_ROOTS must not contain '..' path traversal"
        );
        #[cfg(unix)]
        ensure!(
            path.is_absolute(),
            "AGENT_ALLOWED_FILE_ROOTS entry `{entry}` must be an absolute path"
        );
        #[cfg(not(unix))]
        ensure!(
            entry.starts_with('/') || path.is_absolute(),
            "AGENT_ALLOWED_FILE_ROOTS entry `{entry}` must be an absolute path"
        );
        let slash_norm = entry.replace('\\', "/");
        let stripped = slash_norm.trim_end_matches('/');
        ensure!(
            !(stripped.is_empty() || (stripped.len() == 2 && stripped.ends_with(':'))),
            "AGENT_ALLOWED_FILE_ROOTS must not allow filesystem root `{entry}`"
        );
        roots.push(PathBuf::from(entry));
    }
    Ok(roots)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_none_custom_and_rejects_invalid_file_roots() {
        let mut empty = HashMap::new();
        let def = parse_host_files_config(&mut empty).unwrap();
        assert!(def.is_enabled());
        assert_eq!(def.allowed_roots.len(), DEFAULT_ALLOWED_FILE_ROOTS.len());
        assert_eq!(def.allowed_roots[0], PathBuf::from("/etc"));
        assert_eq!(def.allowed_roots[6], PathBuf::from("/var/www"));

        for disabled in ["none", "NONE", " None ", "", "   "] {
            let roots = parse_allowed_file_roots(Some(disabled.to_owned())).unwrap();
            assert!(roots.is_empty(), "expected disabled for `{disabled}`");
        }

        let custom = parse_allowed_file_roots(Some("/srv/app, /var/www/site".to_owned())).unwrap();
        assert_eq!(
            custom,
            vec![PathBuf::from("/srv/app"), PathBuf::from("/var/www/site")]
        );

        for bad in [
            "/",
            "///",
            "relative/dir",
            "/etc, , /tmp",
            "/etc/../tmp",
            "/etc/*",
            "/etc/a\0b",
            "/etc/a\nb",
            "\\\\?\\C:\\tmp",
        ] {
            assert!(
                parse_allowed_file_roots(Some(bad.to_owned())).is_err(),
                "expected invalid root `{bad}` to fail"
            );
        }
    }
}
