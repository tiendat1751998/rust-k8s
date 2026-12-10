//! Tier-1 constants and Tier-2 fail-fast env parsing for Stage 5 M3 shell-free `docker compose` v2 runner.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};

/// Default root directory where materialized Compose v2 stacks are stored (`0700`).
pub const DEFAULT_COMPOSE_STACKS_DIR: &str = "/var/lib/k8s-agent/stacks";
/// Default timeout for a single `docker compose` v2 invocation (`180s`).
pub const DEFAULT_COMPOSE_TIMEOUT_SECS: u64 = 180;
/// Minimum clamped timeout for `AGENT_COMPOSE_TIMEOUT_SECS`.
pub const MIN_COMPOSE_TIMEOUT_SECS: u64 = 15;
/// Maximum clamped timeout for `AGENT_COMPOSE_TIMEOUT_SECS`.
pub const MAX_COMPOSE_TIMEOUT_SECS: u64 = 270;
/// Default maximum concurrent `docker compose` v2 operations per agent.
pub const DEFAULT_COMPOSE_MAX_CONCURRENCY: usize = 2;
/// Minimum clamped concurrency for `AGENT_COMPOSE_MAX_CONCURRENCY`.
pub const MIN_COMPOSE_MAX_CONCURRENCY: usize = 1;
/// Maximum clamped concurrency for `AGENT_COMPOSE_MAX_CONCURRENCY`.
pub const MAX_COMPOSE_MAX_CONCURRENCY: usize = 4;
/// Maximum active per-stack mutex entries held by `DockerComposeRunner`.
pub const MAX_STACK_LOCKS: usize = 64;
/// Default Docker CLI binary name resolved via minimal safe `PATH`.
pub const DEFAULT_DOCKER_BIN: &str = "docker";
/// Minimal safe `PATH` exported to `docker compose` child processes on Unix after `.env_clear()`.
pub const COMPOSE_SAFE_PATH_UNIX: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Deterministic locale exported to `docker compose` child processes.
pub const COMPOSE_SAFE_LC_ALL: &str = "C";

const UNIX_FORBIDDEN_ROOTS: &[&str] = &[
    "/etc", "/bin", "/sbin", "/usr", "/proc", "/sys", "/dev", "/boot", "/lib", "/lib64", "/root",
];

#[cfg(windows)]
const WINDOWS_FORBIDDEN_ROOTS: &[&str] = &[
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
];

#[cfg(windows)]
const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = r"C:\Windows";

/// Validated agent-local configuration for Stage 5 M3 shell-free `docker compose` v2 operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerComposeAgentConfig {
    pub stacks_dir: PathBuf,
    pub timeout: Duration,
    pub max_concurrency: usize,
    #[cfg(windows)]
    pub windows_system_root: PathBuf,
    #[cfg(any(test, feature = "test-support"))]
    pub docker_bin_override: Option<String>,
}

/// Parses `AGENT_COMPOSE_STACKS_DIR`, `AGENT_COMPOSE_TIMEOUT_SECS`, and `AGENT_COMPOSE_MAX_CONCURRENCY`.
pub(crate) fn parse_docker_compose_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<DockerComposeAgentConfig> {
    let stacks_dir = parse_stacks_dir(map.remove("AGENT_COMPOSE_STACKS_DIR"))?;
    let timeout = parse_clamped_timeout(map.remove("AGENT_COMPOSE_TIMEOUT_SECS"))?;
    let max_concurrency = parse_clamped_concurrency(map.remove("AGENT_COMPOSE_MAX_CONCURRENCY"))?;

    #[cfg(windows)]
    let windows_system_root = map
        .get("SYSTEMROOT")
        .or_else(|| map.get("SystemRoot"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT));

    #[cfg(any(test, feature = "test-support"))]
    let docker_bin_override = parse_optional_bin(
        map.remove("AGENT_COMPOSE_DOCKER_BIN"),
        "AGENT_COMPOSE_DOCKER_BIN",
    )?;

    Ok(DockerComposeAgentConfig {
        stacks_dir,
        timeout,
        max_concurrency,
        #[cfg(windows)]
        windows_system_root,
        #[cfg(any(test, feature = "test-support"))]
        docker_bin_override,
    })
}

fn parse_stacks_dir(raw: Option<String>) -> anyhow::Result<PathBuf> {
    let val = match raw {
        Some(v) if !v.trim().is_empty() => v.trim().to_owned(),
        _ => DEFAULT_COMPOSE_STACKS_DIR.to_owned(),
    };
    validate_compose_stacks_dir(Path::new(&val))
}

/// Validates `AGENT_COMPOSE_STACKS_DIR`: absolute, non-root, traversal-free, non-system, symlink-free.
pub fn validate_compose_stacks_dir(path: &Path) -> anyhow::Result<PathBuf> {
    validate_jailed_agent_dir(path, "AGENT_COMPOSE_STACKS_DIR")
}

/// Validates an agent state directory: absolute, non-root, traversal-free, non-system, symlink-free.
pub(crate) fn validate_jailed_agent_dir(path: &Path, var_name: &str) -> anyhow::Result<PathBuf> {
    let raw = path.to_string_lossy();
    ensure!(
        !raw.trim().is_empty() && !raw.contains('\0') && !raw.chars().any(char::is_control),
        "{var_name} must be a non-empty printable path without NUL bytes"
    );
    ensure!(
        !raw.starts_with("\\\\?\\")
            && !raw.starts_with("//?/")
            && !raw.starts_with("\\\\?/")
            && !raw.starts_with("//?\\"),
        "{var_name} must not use verbatim path prefixes"
    );
    ensure!(
        !raw.split(['/', '\\']).any(|seg| seg == "..")
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "{var_name} must not contain '..' path traversal"
    );
    #[cfg(unix)]
    ensure!(path.is_absolute(), "{var_name} must be an absolute path");
    #[cfg(not(unix))]
    ensure!(
        raw.starts_with('/') || path.is_absolute(),
        "{var_name} must be an absolute path"
    );

    let norm_slash = raw.replace('\\', "/");
    let trimmed_slash = norm_slash.trim_end_matches('/');
    ensure!(
        !trimmed_slash.is_empty() && path.parent().is_some(),
        "{var_name} must not point to filesystem root"
    );
    #[cfg(windows)]
    {
        let lower = trimmed_slash.to_ascii_lowercase();
        ensure!(
            !(lower.len() == 2 && lower.ends_with(':')),
            "{var_name} must not point to a Windows drive root"
        );
        for denied in WINDOWS_FORBIDDEN_ROOTS {
            ensure!(
                lower != *denied && !lower.starts_with(&format!("{denied}/")),
                "{var_name} targets forbidden Windows system directory"
            );
        }
    }
    let lower_unix = trimmed_slash.to_ascii_lowercase();
    for denied in UNIX_FORBIDDEN_ROOTS {
        ensure!(
            lower_unix != *denied && !lower_unix.starts_with(&format!("{denied}/")),
            "{var_name} targets forbidden system directory '{denied}'"
        );
    }

    verify_existing_ancestors_symlink_free_labeled(path, var_name)?;
    Ok(path.to_path_buf())
}

/// Walks every existing path prefix from root downward and rejects any symlink or non-directory component.
pub(crate) fn verify_existing_ancestors_symlink_free(path: &Path) -> anyhow::Result<()> {
    verify_existing_ancestors_symlink_free_labeled(path, "AGENT_COMPOSE_STACKS_DIR")
}

pub(crate) fn verify_existing_ancestors_symlink_free_labeled(
    path: &Path,
    var_name: &str,
) -> anyhow::Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "{var_name} component `{}` must not be a symlink",
                        cur.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "{var_name} component `{}` exists and is not a directory",
                        cur.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("inspecting {var_name} component `{}`", cur.display())
                });
            }
        }
    }
    Ok(())
}

fn parse_clamped_timeout(raw: Option<String>) -> anyhow::Result<Duration> {
    let secs = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v
            .parse::<u64>()
            .with_context(|| format!("AGENT_COMPOSE_TIMEOUT_SECS must be an integer, got '{v}'"))?,
        None => DEFAULT_COMPOSE_TIMEOUT_SECS,
    };
    Ok(Duration::from_secs(
        secs.clamp(MIN_COMPOSE_TIMEOUT_SECS, MAX_COMPOSE_TIMEOUT_SECS),
    ))
}

fn parse_clamped_concurrency(raw: Option<String>) -> anyhow::Result<usize> {
    let val = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v.parse::<usize>().with_context(|| {
            format!("AGENT_COMPOSE_MAX_CONCURRENCY must be an integer, got '{v}'")
        })?,
        None => DEFAULT_COMPOSE_MAX_CONCURRENCY,
    };
    Ok(val.clamp(MIN_COMPOSE_MAX_CONCURRENCY, MAX_COMPOSE_MAX_CONCURRENCY))
}

#[cfg(any(test, feature = "test-support"))]
fn parse_optional_bin(raw: Option<String>, var_name: &str) -> anyhow::Result<Option<String>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ensure!(
        !val.contains('\0') && !val.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    Ok(Some(val))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_clamps_bounds_and_rejects_invalid_values() {
        let mut empty = HashMap::new();
        let def = parse_docker_compose_config(&mut empty).unwrap();
        assert_eq!(def.stacks_dir, PathBuf::from(DEFAULT_COMPOSE_STACKS_DIR));
        assert_eq!(def.timeout, Duration::from_secs(180));
        assert_eq!(def.max_concurrency, 2);

        let mut low = HashMap::from([
            ("AGENT_COMPOSE_TIMEOUT_SECS".to_owned(), "1".to_owned()),
            ("AGENT_COMPOSE_MAX_CONCURRENCY".to_owned(), "0".to_owned()),
        ]);
        let clamped_low = parse_docker_compose_config(&mut low).unwrap();
        assert_eq!(clamped_low.timeout, Duration::from_secs(15));
        assert_eq!(clamped_low.max_concurrency, 1);

        let mut high = HashMap::from([
            ("AGENT_COMPOSE_TIMEOUT_SECS".to_owned(), "600".to_owned()),
            ("AGENT_COMPOSE_MAX_CONCURRENCY".to_owned(), "99".to_owned()),
        ]);
        let clamped_high = parse_docker_compose_config(&mut high).unwrap();
        assert_eq!(clamped_high.timeout, Duration::from_secs(270));
        assert_eq!(clamped_high.max_concurrency, 4);

        for bad_dir in ["/", "stacks", "/var/lib/../etc", "/etc/compose", "/proc/1"] {
            assert!(
                validate_compose_stacks_dir(Path::new(bad_dir)).is_err(),
                "expected '{bad_dir}' rejected"
            );
        }
    }
}
