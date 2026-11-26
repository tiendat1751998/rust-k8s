//! mTLS X.509 bootstrap enrollment, `0600` key/cert persistence, 50% TTL renewal, and `rustls` config.

mod tls;

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use chrono::{DateTime, Utc};
use common::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, ApiEnvelope, NodeId,
    P256SigningKey, WorkspaceId, extract_cert_metadata, format_enroll_spiffe_uri,
    format_node_spiffe_uri, generate_agent_csr, parse_node_spiffe_uri, verify_cert_matches_key,
};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use secrecy::ExposeSecret;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{AgentConfig, read_private_key_0600, read_regular_cert_pem};

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub use tls::{build_rustls_client_config, build_rustls_client_config_from_pem};

const RENEW_RETRY_FLOOR: Duration = Duration::from_secs(5);
const RENEW_RETRY_CAP: Duration = Duration::from_secs(60);

/// Persisted mTLS leaf certificate, P-256 keypair, and trust bundle held by an enrolled agent.
#[derive(Clone)]
pub struct MtlsIdentity {
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub cert_pem: String,
    pub key_pem: Zeroizing<String>,
    pub ca_chain_pem: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

impl fmt::Debug for MtlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsIdentity")
            .field("node_id", &self.node_id)
            .field("workspace_id", &self.workspace_id)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Converts `ws://`/`wss://` tunnel URL into control-plane HTTP base + `endpoint_path`.
pub fn derive_control_plane_http_url(ws_url: &str, endpoint_path: &str) -> anyhow::Result<String> {
    let mut parsed = Url::parse(ws_url).context("invalid CONTROL_PLANE_URL")?;
    let http_scheme = match parsed.scheme() {
        "wss" => "https",
        "ws" => "http",
        other => bail!("unsupported control-plane scheme `{other}`"),
    };
    parsed
        .set_scheme(http_scheme)
        .map_err(|()| anyhow::anyhow!("failed setting HTTP scheme on control-plane URL"))?;
    parsed.set_path(endpoint_path);
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.into())
}

/// Computes remaining sleep duration until 50% of `[not_before, not_after]` TTL has elapsed.
pub fn compute_renewal_wait(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Duration {
    let total = not_after.signed_duration_since(not_before);
    if total.num_seconds() <= 0 {
        return Duration::from_secs(1);
    }
    let renew_at = not_before + (total / 2);
    let remaining = renew_at.signed_duration_since(now);
    if remaining.num_seconds() <= 0 {
        Duration::from_secs(1)
    } else {
        remaining.to_std().unwrap_or(Duration::from_secs(1))
    }
}

/// Loads persisted `client.crt` + `client.key` from `mtls_cert_dir`, or enrolls using `AGENT_ENROLL_TOKEN`.
pub async fn bootstrap_mtls_identity(config: &AgentConfig) -> anyhow::Result<Option<MtlsIdentity>> {
    let cert_dir = config.mtls_cert_dir.clone();
    let expected_ws = config.workspace_id;
    let cert_path = cert_dir.join("client.crt");
    let key_path = cert_dir.join("client.key");

    if fs::symlink_metadata(&cert_path).is_ok() && fs::symlink_metadata(&key_path).is_ok() {
        let ca_path_fallback = config.ca_cert_path.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            load_identity_from_disk(&cert_dir, ca_path_fallback.as_deref(), expected_ws)
        })
        .await
        .context("loading mTLS identity join failed")??;
        return Ok(Some(loaded));
    }

    let Some(ref enroll_tok) = config.enroll_token else {
        return Ok(None);
    };

    let key =
        P256SigningKey::generate().map_err(|e| anyhow::anyhow!("P-256 keygen failed: {e}"))?;
    let key_pem = key
        .to_pkcs8_pem()
        .map_err(|e| anyhow::anyhow!("PKCS#8 encode failed: {e}"))?;
    let spiffe_uri = format_enroll_spiffe_uri(config.workspace_id, &config.hostname)
        .map_err(|e| anyhow::anyhow!("enroll SPIFFE URI failed: {e}"))?;
    let csr_pem = generate_agent_csr(&key, &config.hostname, &spiffe_uri)
        .map_err(|e| anyhow::anyhow!("CSR generation failed: {e}"))?;

    let enroll_url =
        derive_control_plane_http_url(&config.control_plane_url, "/api/v1/agents/enroll")?;
    let client = tls::build_http_client(config.ca_cert_path.as_deref(), None).await?;
    let auth_hdr = HeaderValue::from_str(&format!("Bearer {}", enroll_tok.expose_secret()))
        .context("invalid enroll token header")?;
    let payload = AgentEnrollRequest {
        hostname: config.hostname.clone(),
        csr_pem,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
    };

    let resp = client
        .post(&enroll_url)
        .header(AUTHORIZATION, auth_hdr)
        .json(&payload)
        .send()
        .await
        .context("POST /api/v1/agents/enroll failed")?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "agent enrollment rejected with HTTP {}: {}",
            status.as_u16(),
            body.chars().take(256).collect::<String>()
        );
    }
    let env: ApiEnvelope<AgentEnrollResponse> =
        resp.json().await.context("decoding AgentEnrollResponse")?;
    let identity = validate_and_persist_response(
        &config.mtls_cert_dir,
        config.workspace_id,
        env.data,
        &key,
        key_pem,
    )
    .await?;
    tracing::info!(
        node_id = %identity.node_id,
        workspace_id = %identity.workspace_id,
        not_after = %identity.not_after,
        "agent mTLS client certificate enrolled and persisted"
    );
    Ok(Some(identity))
}

/// Performs one mTLS-authenticated certificate rotation against `POST /api/v1/agents/renew`.
pub async fn renew_once(
    config: &AgentConfig,
    state: &Arc<RwLock<Option<MtlsIdentity>>>,
) -> anyhow::Result<()> {
    let current = {
        let guard = state.read().await;
        guard
            .clone()
            .context("renew_once called without active mTLS identity")?
    };

    let new_key =
        P256SigningKey::generate().map_err(|e| anyhow::anyhow!("P-256 keygen failed: {e}"))?;
    let new_key_pem = new_key
        .to_pkcs8_pem()
        .map_err(|e| anyhow::anyhow!("PKCS#8 encode failed: {e}"))?;
    let spiffe_uri = format_node_spiffe_uri(current.workspace_id, current.node_id);
    let csr_pem = generate_agent_csr(&new_key, &config.hostname, &spiffe_uri)
        .map_err(|e| anyhow::anyhow!("renewal CSR generation failed: {e}"))?;

    let renew_url =
        derive_control_plane_http_url(&config.control_plane_url, "/api/v1/agents/renew")?;
    let client = tls::build_http_client(config.ca_cert_path.as_deref(), Some(&current)).await?;
    let resp = client
        .post(&renew_url)
        .json(&AgentRenewRequest { csr_pem })
        .send()
        .await
        .context("POST /api/v1/agents/renew failed")?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "agent certificate renewal rejected with HTTP {}: {}",
            status.as_u16(),
            body.chars().take(256).collect::<String>()
        );
    }
    let env: ApiEnvelope<AgentEnrollResponse> =
        resp.json().await.context("decoding AgentEnrollResponse")?;
    let renewed = validate_and_persist_response(
        &config.mtls_cert_dir,
        config.workspace_id,
        env.data,
        &new_key,
        new_key_pem,
    )
    .await?;
    tracing::info!(
        node_id = %renewed.node_id,
        not_after = %renewed.not_after,
        "agent mTLS client certificate renewed"
    );
    *state.write().await = Some(renewed);
    Ok(())
}

/// Spawns a background renewal loop waking at 50% certificate TTL until `shutdown` cancels.
pub fn spawn_renewal_task(
    config: Arc<AgentConfig>,
    state: Arc<RwLock<Option<MtlsIdentity>>>,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let wait = {
                let guard = state.read().await;
                match *guard {
                    Some(ref id) => compute_renewal_wait(id.not_before, id.not_after, Utc::now()),
                    None => break,
                }
            };
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(wait) => {}
            }
            if shutdown.is_cancelled() {
                break;
            }
            if let Err(err) = renew_once(&config, &state).await {
                tracing::warn!(error = %err, "mTLS background renewal attempt failed; retrying");
                let retry = RENEW_RETRY_FLOOR.max(RENEW_RETRY_CAP.min(wait.max(RENEW_RETRY_FLOOR)));
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(retry) => {}
                }
            }
        }
    })
}

async fn validate_and_persist_response(
    cert_dir: &Path,
    expected_ws: WorkspaceId,
    resp: AgentEnrollResponse,
    expected_key: &P256SigningKey,
    key_pem: Zeroizing<String>,
) -> anyhow::Result<MtlsIdentity> {
    ensure!(
        resp.workspace_id == expected_ws,
        "control-plane returned workspace {} != expected {}",
        resp.workspace_id,
        expected_ws
    );
    verify_cert_matches_key(&resp.cert_pem, expected_key)
        .map_err(|e| anyhow::anyhow!("issued leaf certificate SPKI mismatch: {e}"))?;
    let meta = extract_cert_metadata(&resp.cert_pem)
        .map_err(|e| anyhow::anyhow!("invalid issued leaf certificate: {e}"))?;
    ensure!(
        meta.spiffe_ids.len() == 1,
        "issued leaf certificate must contain exactly 1 SPIFFE SAN URI"
    );
    ensure!(
        parse_node_spiffe_uri(&meta.spiffe_ids[0]) == Ok((resp.workspace_id, resp.node_id)),
        "issued leaf certificate missing expected SPIFFE node URI"
    );

    let dir_owned = cert_dir.to_path_buf();
    let cert_clone = resp.cert_pem.clone();
    let key_clone = key_pem.clone();
    let ca_clone = resp.ca_chain_pem.clone();
    tokio::task::spawn_blocking(move || {
        persist_bundle_0600(&dir_owned, &cert_clone, &key_clone, &ca_clone)
    })
    .await
    .context("persist mTLS cert bundle join failed")??;

    Ok(MtlsIdentity {
        node_id: resp.node_id,
        workspace_id: resp.workspace_id,
        cert_pem: resp.cert_pem,
        key_pem,
        ca_chain_pem: resp.ca_chain_pem,
        not_before: meta.not_before,
        not_after: meta.not_after,
    })
}

fn load_identity_from_disk(
    cert_dir: &Path,
    ca_path_fallback: Option<&Path>,
    expected_ws: WorkspaceId,
) -> anyhow::Result<MtlsIdentity> {
    let cert_pem = read_regular_cert_pem(&cert_dir.join("client.crt"))?;
    let key_pem = read_private_key_0600(&cert_dir.join("client.key"))?;
    let signing_key = P256SigningKey::from_pkcs8_pem(&key_pem)
        .map_err(|e| anyhow::anyhow!("invalid persisted client.key: {e}"))?;
    verify_cert_matches_key(&cert_pem, &signing_key)
        .map_err(|e| anyhow::anyhow!("persisted client.key/client.crt SPKI mismatch: {e}"))?;

    let meta = extract_cert_metadata(&cert_pem)
        .map_err(|e| anyhow::anyhow!("invalid persisted client.crt: {e}"))?;
    ensure!(
        meta.spiffe_ids.len() == 1,
        "persisted client.crt must contain exactly 1 SPIFFE SAN URI"
    );
    let (ws, node_id) = parse_node_spiffe_uri(&meta.spiffe_ids[0]).map_err(|e| {
        anyhow::anyhow!("persisted client.crt lacks valid node SPIFFE SAN URI: {e}")
    })?;
    ensure!(
        ws == expected_ws,
        "persisted client.crt workspace {ws} != configured {expected_ws}"
    );

    let ca_chain_pem = if cert_dir.join("ca.crt").is_file() {
        fs::read_to_string(cert_dir.join("ca.crt")).context("reading persisted ca.crt")?
    } else if let Some(path) = ca_path_fallback {
        fs::read_to_string(path).context("reading AGENT_CA_CERT_PATH")?
    } else {
        String::new()
    };

    Ok(MtlsIdentity {
        node_id,
        workspace_id: ws,
        cert_pem,
        key_pem,
        ca_chain_pem,
        not_before: meta.not_before,
        not_after: meta.not_after,
    })
}

fn persist_bundle_0600(
    cert_dir: &Path,
    cert_pem: &str,
    key_pem: &str,
    ca_chain_pem: &str,
) -> io::Result<()> {
    fs::create_dir_all(cert_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(cert_dir, fs::Permissions::from_mode(0o700))?;
    }
    write_atomic_file(&cert_dir.join("client.key"), key_pem.as_bytes(), true)?;
    write_atomic_file(&cert_dir.join("client.crt"), cert_pem.as_bytes(), false)?;
    if !ca_chain_pem.trim().is_empty() {
        write_atomic_file(&cert_dir.join("ca.crt"), ca_chain_pem.as_bytes(), false)?;
    }
    Ok(())
}

struct TempFileGuard(Option<PathBuf>);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup temp mTLS file failed");
        }
    }
}

pub(crate) fn write_atomic_file(path: &Path, bytes: &[u8], secret_0600: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path lacks parent"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp.{}", Uuid::new_v4()));
    let mut guard = TempFileGuard(Some(tmp.clone()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if secret_0600 { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret_0600;
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    guard.0 = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_file_cleans_up_temp_file_on_rename_error() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("mtls_atomic_cleanup_{}", Uuid::new_v4()));
        fs::create_dir_all(dir.join("existing_dir_target"))?;
        let res = write_atomic_file(&dir.join("existing_dir_target"), b"secret", true);
        assert!(res.is_err(), "renaming temp file onto directory must fail");
        let leftovers: Vec<_> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
