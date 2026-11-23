//! Agent-local `^env:[A-Z0-9_]+$` secret resolution with Unix `0600` `/etc/k8s-agent/secrets.env` enforcement.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use common::SecretRefName;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::BackupExecError;

/// Verifies a Unix file mode has zero group/world permissions (`(mode & 0o077) == 0`).
pub fn check_unix_mode(mode: u32) -> Result<(), BackupExecError> {
    if (mode & 0o077) != 0 {
        return Err(BackupExecError::InsecureSecretsFile(format!(
            "secrets.env permissions {:04o} allow group/world access; require 0600",
            mode & 0o777
        )));
    }
    Ok(())
}

/// Checks `/etc/k8s-agent/secrets.env` permissions when present on Unix (`!is_symlink` + `(mode & 0o077) == 0`).
pub fn check_secrets_env_permissions(path: &Path) -> Result<(), BackupExecError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupExecError::InsecureSecretsFile(format!(
                    "{} must not be a symlink",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                check_unix_mode(meta.permissions().mode())?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BackupExecError::InsecureSecretsFile(format!(
            "cannot stat {}: {err}",
            path.display()
        ))),
    }
}

/// Resolves an `env:VAR` secret strictly inside agent memory after verifying `secrets.env` mode `0600`.
pub fn resolve_agent_secret(
    secret_ref: &SecretRefName,
    secrets_env_path: Option<&Path>,
    overrides: Option<&HashMap<String, SecretString>>,
) -> Result<Zeroizing<String>, BackupExecError> {
    if let Some(path) = secrets_env_path {
        check_secrets_env_permissions(path)?;
    }
    let var_name = secret_ref.env_var_name();
    if let Some(map) = overrides
        && let Some(val) = map.get(var_name)
    {
        let trimmed = val.expose_secret().trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
    }
    if let Ok(val) = std::env::var(var_name) {
        let mut raw = Zeroizing::new(val);
        let trimmed = raw.trim().to_owned();
        if !trimmed.is_empty() {
            *raw = trimmed;
            return Ok(raw);
        }
    }
    if let Some(path) = secrets_env_path
        && path.exists()
    {
        let contents = Zeroizing::new(fs::read_to_string(path)?);
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == var_name
            {
                let unquoted = strip_matching_quotes(v.trim());
                if !unquoted.is_empty() {
                    return Ok(Zeroizing::new(unquoted.to_owned()));
                }
            }
        }
    }
    Err(BackupExecError::SecretMissing(
        secret_ref.as_str().to_owned(),
    ))
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}
