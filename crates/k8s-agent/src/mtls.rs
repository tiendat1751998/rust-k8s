//! mTLS X.509 bootstrap enrollment, `0600` key/cert persistence, 50% TTL renewal, and `rustls` config.

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use chrono::{DateTime, Utc};
use common::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, ApiEnvelope, NodeId,
    P256SigningKey, WorkspaceId, extract_cert_metadata, format_enroll_spiffe_uri,
    format_node_spiffe_uri, generate_agent_csr, parse_node_spiffe_uri,
};
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use secrecy::ExposeSecret;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::AgentConfig;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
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

    if cert_path.is_file() && key_path.is_file() {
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
    let client = build_http_client(config.ca_cert_path.as_deref(), None)?;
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
    let client = build_http_client(config.ca_cert_path.as_deref(), Some(&current))?;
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
    key_pem: Zeroizing<String>,
) -> anyhow::Result<MtlsIdentity> {
    ensure!(
        resp.workspace_id == expected_ws,
        "control-plane returned workspace {} != expected {}",
        resp.workspace_id,
        expected_ws
    );
    let meta = extract_cert_metadata(&resp.cert_pem)
        .map_err(|e| anyhow::anyhow!("invalid issued leaf certificate: {e}"))?;
    let spiffe_ok = meta
        .spiffe_ids
        .iter()
        .any(|uri| parse_node_spiffe_uri(uri) == Ok((resp.workspace_id, resp.node_id)));
    ensure!(
        spiffe_ok,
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
    let cert_pem =
        fs::read_to_string(cert_dir.join("client.crt")).context("reading persisted client.crt")?;
    let key_pem = Zeroizing::new(
        fs::read_to_string(cert_dir.join("client.key")).context("reading persisted client.key")?,
    );
    let _ = P256SigningKey::from_pkcs8_pem(&key_pem)
        .map_err(|e| anyhow::anyhow!("invalid persisted client.key: {e}"))?;
    let meta = extract_cert_metadata(&cert_pem)
        .map_err(|e| anyhow::anyhow!("invalid persisted client.crt: {e}"))?;

    let (ws, node_id) = meta
        .spiffe_ids
        .iter()
        .find_map(|s| parse_node_spiffe_uri(s).ok())
        .context("persisted client.crt lacks node SPIFFE SAN URI")?;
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

fn write_atomic_file(path: &Path, bytes: &[u8], secret_0600: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path lacks parent"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp.{}", Uuid::new_v4()));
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
    Ok(())
}

fn build_http_client(
    _ca_cert_path: Option<&Path>,
    _identity: Option<&MtlsIdentity>,
) -> anyhow::Result<Client> {
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT);
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let builder = {
        let tls_cfg = build_rustls_client_config(_ca_cert_path, _identity)?;
        builder.use_preconfigured_tls(tls_cfg)
    };
    builder.build().context("building mTLS HTTP client")
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub fn build_rustls_client_config(
    ca_cert_path: Option<&Path>,
    identity: Option<&MtlsIdentity>,
) -> anyhow::Result<rustls::ClientConfig> {
    use rustls::RootCertStore;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use x509_parser::pem::Pem;

    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(ca_path) = ca_cert_path {
        let pem_bytes = fs::read(ca_path)
            .with_context(|| format!("reading AGENT_CA_CERT_PATH at {}", ca_path.display()))?;
        add_ca_certs_from_pem(&mut roots, &pem_bytes)?;
    }
    if let Some(id) = identity
        && !id.ca_chain_pem.trim().is_empty()
    {
        add_ca_certs_from_pem(&mut roots, id.ca_chain_pem.as_bytes())?;
    }

    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configuring rustls protocol versions")?
    .with_root_certificates(roots);

    if let Some(id) = identity {
        let mut cert_chain = Vec::new();
        for item in Pem::iter_from_buffer(id.cert_pem.as_bytes()) {
            let pem = item.map_err(|e| anyhow::anyhow!("invalid client.crt PEM: {e}"))?;
            if pem.label == "CERTIFICATE" {
                cert_chain.push(CertificateDer::from(pem.contents));
            }
        }
        ensure!(!cert_chain.is_empty(), "client.crt contains no CERTIFICATE");

        let mut priv_key: Option<PrivateKeyDer<'static>> = None;
        for item in Pem::iter_from_buffer(id.key_pem.as_bytes()) {
            let pem = item.map_err(|e| anyhow::anyhow!("invalid client.key PEM: {e}"))?;
            if pem.label == "PRIVATE KEY" {
                priv_key = Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pem.contents)));
                break;
            }
        }
        let key_der = priv_key.context("client.key lacks PKCS#8 PRIVATE KEY")?;
        builder
            .with_client_auth_cert(cert_chain, key_der)
            .context("configuring mTLS client certificate")
    } else {
        Ok(builder.with_no_client_auth())
    }
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn add_ca_certs_from_pem(roots: &mut rustls::RootCertStore, bytes: &[u8]) -> anyhow::Result<()> {
    use rustls_pki_types::CertificateDer;
    use x509_parser::pem::Pem;

    for item in Pem::iter_from_buffer(bytes) {
        let pem = item.map_err(|e| anyhow::anyhow!("invalid CA PEM block: {e}"))?;
        if pem.label == "CERTIFICATE" {
            roots
                .add(CertificateDer::from(pem.contents))
                .context("adding CA certificate to root store")?;
        }
    }
    Ok(())
}
