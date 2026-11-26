//! Zero-trust agent config parsers: enroll tokens, allowlist paths/systemd units, and mTLS cert fallback.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use common::{
    P256SigningKey, ValidatedUnitName, WorkspaceId, extract_cert_metadata, parse_enroll_token,
    parse_node_spiffe_uri,
};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use super::parsers::parse_workspace_from_token;

pub const DEFAULT_MTLS_CERT_DIR: &str = "/var/lib/k8s-agent/certs";

pub(super) struct ResolvedAgentAuth {
    pub auth_token: Option<SecretString>,
    pub enroll_token: Option<SecretString>,
    pub workspace_id: WorkspaceId,
}

pub(super) fn resolve_agent_auth(
    raw_auth: Option<String>,
    raw_enroll: Option<String>,
    mtls_cert_dir: &Path,
) -> anyhow::Result<ResolvedAgentAuth> {
    let auth_token = trim_secret(raw_auth);
    let enroll_token = trim_secret(raw_enroll);

    let auth_ws = auth_token
        .as_ref()
        .map(|tok| parse_workspace_from_token(tok.expose_secret()))
        .transpose()?;

    let enroll_ws = enroll_token
        .as_ref()
        .map(|tok| {
            parse_enroll_token(tok.expose_secret())
                .map_err(|err| anyhow::anyhow!("AGENT_ENROLL_TOKEN invalid: {err}"))
        })
        .transpose()?;

    match (auth_ws, enroll_ws) {
        (Some(a), Some(e)) => {
            ensure!(
                a == e,
                "AGENT_AUTH_TOKEN and AGENT_ENROLL_TOKEN belong to different workspace UUIDs ({a} vs {e})"
            );
            Ok(ResolvedAgentAuth {
                auth_token,
                enroll_token,
                workspace_id: a,
            })
        }
        (Some(ws), None) | (None, Some(ws)) => Ok(ResolvedAgentAuth {
            auth_token,
            enroll_token,
            workspace_id: ws,
        }),
        (None, None) => {
            let ws = workspace_from_persisted_cert(mtls_cert_dir)?;
            Ok(ResolvedAgentAuth {
                auth_token: None,
                enroll_token: None,
                workspace_id: ws,
            })
        }
    }
}

fn workspace_from_persisted_cert(cert_dir: &Path) -> anyhow::Result<WorkspaceId> {
    let cert_path = cert_dir.join("client.crt");
    let key_path = cert_dir.join("client.key");
    if !cert_path.is_file() || !key_path.is_file() {
        bail!(
            "AGENT_AUTH_TOKEN, AGENT_ENROLL_TOKEN, or enrolled mTLS certificate/key in {} is required",
            cert_dir.display()
        );
    }
    let key_pem = fs::read_to_string(&key_path).with_context(|| {
        format!(
            "failed reading persisted client key at {}",
            key_path.display()
        )
    })?;
    let _ = P256SigningKey::from_pkcs8_pem(&key_pem)
        .map_err(|err| anyhow::anyhow!("invalid persisted client key: {err}"))?;
    drop(key_pem);

    let cert_pem = fs::read_to_string(&cert_path).with_context(|| {
        format!(
            "failed reading persisted client certificate at {}",
            cert_path.display()
        )
    })?;
    let meta = extract_cert_metadata(&cert_pem)
        .map_err(|err| anyhow::anyhow!("invalid persisted client certificate: {err}"))?;
    for spiffe in &meta.spiffe_ids {
        if let Ok((ws_id, _node_id)) = parse_node_spiffe_uri(spiffe) {
            return Ok(ws_id);
        }
    }
    bail!(
        "persisted client certificate at {} lacks a valid node SPIFFE SAN URI",
        cert_path.display()
    )
}

pub(super) fn parse_optional_path(
    raw: Option<String>,
    var_name: &str,
) -> anyhow::Result<Option<PathBuf>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ensure!(!val.contains('\0'), "{var_name} must not contain NUL bytes");
    Ok(Some(PathBuf::from(val)))
}

pub(super) fn parse_path_list(raw: Option<String>, var_name: &str) -> anyhow::Result<Vec<PathBuf>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in val.split(',') {
        let trimmed = part.trim();
        ensure!(!trimmed.is_empty(), "{var_name} contains empty list entry");
        ensure!(
            !trimmed.contains('\0'),
            "{var_name} must not contain NUL bytes"
        );
        out.push(PathBuf::from(trimmed));
    }
    Ok(out)
}

pub(super) fn parse_allowed_systemd_units(raw: Option<String>) -> anyhow::Result<Vec<String>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut units = Vec::new();
    for entry in val.split(',') {
        let trimmed = entry.trim();
        let validated = ValidatedUnitName::parse(trimmed).map_err(|err| {
            anyhow::anyhow!("invalid entry `{trimmed}` in AGENT_ALLOWED_SYSTEMD_UNITS: {err}")
        })?;
        units.push(validated.as_str().to_owned());
    }
    Ok(units)
}

fn trim_secret(raw: Option<String>) -> Option<SecretString> {
    let mut val = raw?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        val.zeroize();
        return None;
    }
    if trimmed.len() == val.len() {
        Some(SecretString::from(val))
    } else {
        let owned = trimmed.to_owned();
        val.zeroize();
        Some(SecretString::from(owned))
    }
}
