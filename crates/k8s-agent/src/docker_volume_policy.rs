//! Unified SEC-P1-2 named Docker volume verification across Create, Recreate, Stack Deploy, and Compose CLI.

use std::collections::BTreeSet;
#[cfg(any(unix, test, feature = "test-support"))]
use std::collections::HashMap;

#[cfg(any(unix, test, feature = "test-support"))]
use common::InStreamRedactor;
use common::{ComposeNamedVolumeRef, ErrorCode};

use crate::docker_ops::DockerOps;

#[cfg(any(unix, test, feature = "test-support"))]
const DOCKER_LOCAL_VOLUME_DRIVER: &str = "local";
#[cfg(any(unix, test, feature = "test-support"))]
const LABEL_MANAGED: &str = "com.k8sagents.managed";
#[cfg(any(unix, test, feature = "test-support"))]
const LABEL_STACK: &str = "com.k8sagents.stack";
#[cfg(any(unix, test, feature = "test-support"))]
const LABEL_COMPOSE_PROJECT: &str = "com.docker.compose.project";
#[cfg(any(unix, test, feature = "test-support"))]
const LABEL_DOCKER_ANONYMOUS: &str = "com.docker.volume.anonymous";

/// Verification mode differentiating fresh volume creation (`404 -> OK`) from live container recreate (`404 -> Forbidden`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NamedVolumeVerifyMode {
    /// `CreateContainer`, `DeployDockerStack`, and `docker compose` CLI:
    /// `404` -> OK (fresh local volume); `200` -> must be `local` + empty options + (opt-in or stack-owned).
    CreateOrDeploy,
    /// `RecreateContainer`:
    /// `404` -> Forbidden (`could not be inspected`); `200` -> must be `local` + empty options +
    /// (opt-in or 64-char hex anonymous volume or stack-owned).
    #[cfg(any(unix, test, feature = "test-support"))]
    Recreate,
}

/// Resolves the effective Docker volume names referenced by a Compose report for a given `stack_name`.
pub(crate) fn resolve_compose_volume_names(
    stack_name: &str,
    refs: &[ComposeNamedVolumeRef],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for v in refs {
        let name = if let Some(ref explicit) = v.explicit_name {
            explicit.clone()
        } else if v.is_external {
            v.key.clone()
        } else {
            format!("{stack_name}_{}", v.key)
        };
        out.insert(name);
    }
    out
}

/// Extracts the owning stack/compose project name from container labels, if present.
#[cfg(any(unix, test, feature = "test-support"))]
pub(crate) fn extract_owned_stack_from_labels(
    labels: Option<&HashMap<String, String>>,
) -> Option<String> {
    let map = labels?;
    if map.get(LABEL_MANAGED).map(String::as_str) == Some("true")
        && let Some(stack) = map.get(LABEL_STACK).filter(|s| !s.is_empty())
    {
        return Some(stack.clone());
    }
    map.get(LABEL_COMPOSE_PROJECT)
        .filter(|s| !s.is_empty())
        .cloned()
}

/// Returns `true` for Docker's 64-character lowercase hexadecimal anonymous volume names.
#[cfg(any(unix, test, feature = "test-support"))]
pub(crate) fn is_anonymous_hex_volume(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(any(unix, test, feature = "test-support"))]
fn is_reserved_ownership_label(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.starts_with("com.k8sagents.") || lower.starts_with("com.docker.compose.")
}

#[cfg(any(unix, test, feature = "test-support"))]
fn is_verified_anonymous_volume(vol_name: &str, labels: &HashMap<String, String>) -> bool {
    is_anonymous_hex_volume(vol_name)
        && labels.keys().all(|k| !is_reserved_ownership_label(k))
        && (labels.is_empty() || (labels.len() == 1 && labels.contains_key(LABEL_DOCKER_ANONYMOUS)))
}

#[cfg(any(unix, test, feature = "test-support"))]
fn volume_owned_by_stack(labels: &HashMap<String, String>, stack_name: &str) -> bool {
    (labels.get(LABEL_MANAGED).map(String::as_str) == Some("true")
        && labels.get(LABEL_STACK).map(String::as_str) == Some(stack_name))
        || labels.get(LABEL_COMPOSE_PROJECT).map(String::as_str) == Some(stack_name)
}

/// Verifies every named volume against Docker Engine via `inspect_volume`.
#[cfg(any(unix, test, feature = "test-support"))]
pub(crate) async fn verify_named_volumes_policy(
    docker: &bollard::Docker,
    volume_names: &BTreeSet<String>,
    allow_existing_volumes: bool,
    owned_stack_name: Option<&str>,
    mode: NamedVolumeVerifyMode,
) -> Result<(), (ErrorCode, String)> {
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    for vol_name in volume_names {
        let vol = match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_volume(vol_name)).await
        {
            Ok(Ok(v)) => v,
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            })) => match mode {
                NamedVolumeVerifyMode::CreateOrDeploy => continue,
                NamedVolumeVerifyMode::Recreate => {
                    return Err((
                        ErrorCode::Forbidden,
                        format!("named volume '{vol_name}' could not be inspected (not found)"),
                    ));
                }
            },
            Ok(Err(err)) => {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "named volume '{vol_name}' could not be inspected ({})",
                        InStreamRedactor::redact_str(&err.to_string())
                    ),
                ));
            }
            Err(_) => {
                return Err((
                    ErrorCode::Forbidden,
                    format!("timed out inspecting named volume '{vol_name}'"),
                ));
            }
        };

        if vol.driver != DOCKER_LOCAL_VOLUME_DRIVER {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "named volume '{vol_name}' uses non-local driver '{}' which is forbidden",
                    vol.driver
                ),
            ));
        }
        if !vol.options.is_empty() {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "named volume '{vol_name}' defines custom driver options which are forbidden"
                ),
            ));
        }

        if !allow_existing_volumes {
            let owned_by_stack =
                owned_stack_name.is_some_and(|s| volume_owned_by_stack(&vol.labels, s));
            let anon_allowed = mode == NamedVolumeVerifyMode::Recreate
                && is_verified_anonymous_volume(vol_name, &vol.labels);
            if !owned_by_stack && !anon_allowed {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "pre-existing named volume '{vol_name}' requires explicit allow_existing_volumes=true"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Platform-safe wrapper used by [`crate::docker_compose_cli::DockerComposeRunner`]:
/// fails closed whenever named volumes exist and the Docker daemon client is unavailable.
pub(crate) async fn verify_named_volumes_with_docker_ops(
    docker_ops: Option<&DockerOps>,
    volume_names: &BTreeSet<String>,
    allow_existing_volumes: bool,
    owned_stack_name: Option<&str>,
    mode: NamedVolumeVerifyMode,
) -> Result<(), (ErrorCode, String)> {
    if volume_names.is_empty() {
        return Ok(());
    }
    #[cfg(any(unix, test, feature = "test-support"))]
    {
        let Some(client) = docker_ops.and_then(DockerOps::client) else {
            return Err((
                ErrorCode::Forbidden,
                "named volumes require Docker daemon inspection, but Docker client is unavailable"
                    .to_owned(),
            ));
        };
        verify_named_volumes_policy(
            client,
            volume_names,
            allow_existing_volumes,
            owned_stack_name,
            mode,
        )
        .await
    }
    #[cfg(not(any(unix, test, feature = "test-support")))]
    {
        let _ = (docker_ops, allow_existing_volumes, owned_stack_name, mode);
        Err((
            ErrorCode::Forbidden,
            "named volumes require Docker daemon inspection, which is unavailable on this platform"
                .to_owned(),
        ))
    }
}
