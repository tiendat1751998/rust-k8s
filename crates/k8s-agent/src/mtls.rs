//! mTLS X.509 bootstrap enrollment, crash-safe `0600` key/cert persistence, configurable TTL renewal, and `rustls` config.

use core::fmt;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, ApiEnvelope, NodeId,
    P256SigningKey, WorkspaceId, extract_cert_metadata, format_enroll_spiffe_uri,
    format_node_spiffe_uri, generate_agent_csr, parse_node_spiffe_uri, verify_cert_matches_key,
};
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    AgentConfig, read_private_key_0600, read_regular_cert_pem, verify_or_pin_command_verify_pubkey,
};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;

pub const DEFAULT_MTLS_RENEW_RATIO_PCT: u8 = 50;
pub const MIN_MTLS_RENEW_RATIO_PCT: u8 = 10;
pub const MAX_MTLS_RENEW_RATIO_PCT: u8 = 90;

const RENEW_RETRY_FLOOR: Duration = Duration::from_secs(5);
const RENEW_RETRY_CAP: Duration = Duration::from_secs(60);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    pub command_verify_pubkey: Option<VerifyingKey>,
}

#[derive(Deserialize)]
struct EnrollResponseWire {
    #[serde(flatten)]
    enroll: AgentEnrollResponse,
    #[serde(default)]
    command_verify_pubkey_hex: Option<String>,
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

struct StagedBundle {
    key_pem: Zeroizing<String>,
    cert_pem: String,
    ca_pem: Option<String>,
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
    compute_renewal_wait_with_ratio(not_before, not_after, now, DEFAULT_MTLS_RENEW_RATIO_PCT)
}

/// Computes remaining sleep duration until `renew_ratio_pct`% (`10..=90`) of `[not_before, not_after]` TTL elapses.
pub fn compute_renewal_wait_with_ratio(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
    renew_ratio_pct: u8,
) -> Duration {
    let ratio =
        i64::from(renew_ratio_pct.clamp(MIN_MTLS_RENEW_RATIO_PCT, MAX_MTLS_RENEW_RATIO_PCT));
    let total_ms = not_after
        .signed_duration_since(not_before)
        .num_milliseconds();
    if total_ms <= 0 {
        return Duration::from_secs(1);
    }
    let renew_after_ms = total_ms.saturating_mul(ratio) / 100;
    let renew_at = not_before + ChronoDuration::milliseconds(renew_after_ms);
    let remaining = renew_at.signed_duration_since(now);
    if remaining.num_milliseconds() <= 0 {
        Duration::from_secs(1)
    } else {
        remaining.to_std().unwrap_or(Duration::from_secs(1))
    }
}

/// Formats deterministic SHA-256 integrity manifest written to `staging/READY` and `backup/READY`.
pub fn format_bundle_ready_manifest(
    key_pem: &[u8],
    cert_pem: &[u8],
    ca_pem: Option<&[u8]>,
) -> String {
    let mut out = format!(
        "client.key={}\nclient.crt={}\n",
        sha256_hex(key_pem),
        sha256_hex(cert_pem)
    );
    if let Some(ca) = ca_pem
        && !String::from_utf8_lossy(ca).trim().is_empty()
    {
        out.push_str(&format!("ca.crt={}\n", sha256_hex(ca)));
    }
    out
}

/// Loads persisted `client.crt` + `client.key` from `mtls_cert_dir`, or enrolls using `AGENT_ENROLL_TOKEN`.
pub async fn bootstrap_mtls_identity(config: &AgentConfig) -> anyhow::Result<Option<MtlsIdentity>> {
    let cert_dir = config.mtls_cert_dir.clone();
    let expected_ws = config.workspace_id;
    let ca_path_fallback = config.ca_cert_path.clone();

    let maybe_loaded =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<MtlsIdentity>> {
            recover_cert_dir_on_disk(&cert_dir)?;
            let cert_path = cert_dir.join("client.crt");
            let key_path = cert_dir.join("client.key");
            if fs::symlink_metadata(&cert_path).is_ok() && fs::symlink_metadata(&key_path).is_ok() {
                let loaded =
                    load_identity_from_disk(&cert_dir, ca_path_fallback.as_deref(), expected_ws)?;
                return Ok(Some(loaded));
            }
            Ok(None)
        })
        .await
        .context("loading mTLS identity join failed")??;
    if let Some(loaded) = maybe_loaded {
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
    let client = build_http_client(config.ca_cert_path.as_deref(), None).await?;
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
    let env: ApiEnvelope<EnrollResponseWire> =
        resp.json().await.context("decoding AgentEnrollResponse")?;
    let env_pinned_pubkey = if config.zero_ssh.command_verify_pubkey_from_env {
        config.zero_ssh.command_verify_pubkey
    } else {
        None
    };
    let identity = validate_and_persist_response(
        &config.mtls_cert_dir,
        &config.zero_ssh.state_dir,
        config.workspace_id,
        None,
        env.data.enroll,
        env.data.command_verify_pubkey_hex,
        env_pinned_pubkey,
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
    let client = build_http_client(config.ca_cert_path.as_deref(), Some(&current)).await?;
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
    let env: ApiEnvelope<EnrollResponseWire> =
        resp.json().await.context("decoding AgentEnrollResponse")?;
    let env_pinned_pubkey = if config.zero_ssh.command_verify_pubkey_from_env {
        config.zero_ssh.command_verify_pubkey
    } else {
        None
    };
    let renewed = validate_and_persist_response(
        &config.mtls_cert_dir,
        &config.zero_ssh.state_dir,
        config.workspace_id,
        Some(current.node_id),
        env.data.enroll,
        env.data.command_verify_pubkey_hex,
        env_pinned_pubkey,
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

/// Spawns a background renewal loop waking at `config.mtls_renew_ratio_pct`% certificate TTL until `shutdown` cancels.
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
                    Some(ref id) => compute_renewal_wait_with_ratio(
                        id.not_before,
                        id.not_after,
                        Utc::now(),
                        config.mtls_renew_ratio_pct,
                    ),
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

#[allow(clippy::too_many_arguments)]
async fn validate_and_persist_response(
    cert_dir: &Path,
    state_dir: &Path,
    expected_ws: WorkspaceId,
    expected_node_id: Option<NodeId>,
    resp: AgentEnrollResponse,
    command_verify_pubkey_hex: Option<String>,
    env_pinned_pubkey: Option<VerifyingKey>,
    expected_key: &P256SigningKey,
    key_pem: Zeroizing<String>,
) -> anyhow::Result<MtlsIdentity> {
    ensure!(
        resp.workspace_id == expected_ws,
        "control-plane returned workspace {} != expected {}",
        resp.workspace_id,
        expected_ws
    );
    if let Some(expected_nid) = expected_node_id {
        ensure!(
            resp.node_id == expected_nid,
            "control-plane renewal returned node_id {} != pinned {}",
            resp.node_id,
            expected_nid
        );
    }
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
    let state_dir_owned = state_dir.to_path_buf();
    let cert_clone = resp.cert_pem.clone();
    let key_clone = key_pem.clone();
    let ca_clone = resp.ca_chain_pem.clone();
    let pinned_pubkey =
        tokio::task::spawn_blocking(move || -> anyhow::Result<Option<VerifyingKey>> {
            // Verify strict TOFU / env pin BEFORE persisting rotated certificates so a key mismatch fails closed.
            let pinned = if let Some(ref pub_hex) = command_verify_pubkey_hex {
                let trimmed = pub_hex.trim();
                if !trimmed.is_empty() {
                    Some(verify_or_pin_command_verify_pubkey(
                        &state_dir_owned,
                        env_pinned_pubkey,
                        trimmed,
                    )?)
                } else {
                    None
                }
            } else {
                None
            };
            persist_bundle_0600(&dir_owned, &cert_clone, &key_clone, &ca_clone)?;
            Ok(pinned)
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
        command_verify_pubkey: pinned_pubkey,
    })
}

fn load_identity_from_disk(
    cert_dir: &Path,
    ca_path_fallback: Option<&Path>,
    expected_ws: WorkspaceId,
) -> anyhow::Result<MtlsIdentity> {
    recover_cert_dir_on_disk(cert_dir)?;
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

    let ca_chain_pem = if is_real_file(&cert_dir.join("ca.crt")) {
        read_regular_cert_pem(&cert_dir.join("ca.crt"))?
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
        command_verify_pubkey: None,
    })
}

/// Recovers torn `staging/` / `backup/` mTLS states and sweeps stale `*.tmp.*` files before reading live certs.
pub(crate) fn recover_cert_dir_on_disk(cert_dir: &Path) -> anyhow::Result<()> {
    if !cert_dir.is_dir() {
        return Ok(());
    }
    let staging = cert_dir.join("staging");
    let backup = cert_dir.join("backup");

    remove_stale_tmp_files(cert_dir)
        .with_context(|| format!("cleaning stale temp files in {}", cert_dir.display()))?;
    if is_real_dir(&staging) {
        remove_stale_tmp_files(&staging)
            .with_context(|| format!("cleaning stale temp files in {}", staging.display()))?;
    }
    if is_real_dir(&backup) {
        remove_stale_tmp_files(&backup)
            .with_context(|| format!("cleaning stale temp files in {}", backup.display()))?;
    }

    let committing = staging.join("COMMITTING");
    if is_real_dir(&staging) && is_real_file(&committing) {
        match load_verified_ready_dir(&staging) {
            Ok(staged) => {
                tracing::warn!(
                    cert_dir = %cert_dir.display(),
                    "detected incomplete mTLS commit (staging/COMMITTING); rolling forward"
                );
                write_bundle_to_live_dir(cert_dir, &staged).with_context(|| {
                    format!(
                        "rolling forward staged mTLS bundle in {}",
                        cert_dir.display()
                    )
                })?;
                remove_dir_if_exists(&staging)?;
                remove_dir_if_exists(&backup)?;
                sync_dir(cert_dir)?;
                return Ok(());
            }
            Err(err) => {
                tracing::warn!(
                    cert_dir = %cert_dir.display(),
                    error = %err,
                    "staging/COMMITTING exists but staging/READY verification failed; checking backup/ rollback"
                );
            }
        }
    }

    if !live_bundle_matches_key(cert_dir)
        && is_real_dir(&backup)
        && let Ok(bak) = load_verified_ready_dir(&backup)
    {
        tracing::warn!(
            cert_dir = %cert_dir.display(),
            "detected torn mTLS live bundle without valid staged commit; rolling back from backup/"
        );
        write_bundle_to_live_dir(cert_dir, &bak).with_context(|| {
            format!("rolling back backup mTLS bundle in {}", cert_dir.display())
        })?;
        remove_dir_if_exists(&staging)?;
        remove_dir_if_exists(&backup)?;
        sync_dir(cert_dir)?;
        return Ok(());
    }

    if fs::symlink_metadata(&staging).is_ok() || fs::symlink_metadata(&backup).is_ok() {
        remove_dir_if_exists(&staging)?;
        remove_dir_if_exists(&backup)?;
        sync_dir(cert_dir)?;
    }
    Ok(())
}

fn live_bundle_matches_key(cert_dir: &Path) -> bool {
    let Ok(cert_pem) = read_regular_cert_pem(&cert_dir.join("client.crt")) else {
        return false;
    };
    let Ok(key_pem) = read_private_key_0600(&cert_dir.join("client.key")) else {
        return false;
    };
    let Ok(signing_key) = P256SigningKey::from_pkcs8_pem(&key_pem) else {
        return false;
    };
    verify_cert_matches_key(&cert_pem, &signing_key).is_ok()
}

fn load_verified_ready_dir(dir: &Path) -> anyhow::Result<StagedBundle> {
    ensure!(
        is_real_dir(dir),
        "{} is not a non-symlink mTLS recovery directory",
        dir.display()
    );
    let ready_raw = read_regular_cert_pem(&dir.join("READY"))
        .with_context(|| format!("reading READY manifest in {}", dir.display()))?;
    let mut entries = HashMap::new();
    for line in ready_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed
            .split_once('=')
            .context("invalid READY manifest line")?;
        ensure!(
            matches!(k, "client.key" | "client.crt" | "ca.crt"),
            "unexpected READY manifest key `{k}`"
        );
        ensure!(
            entries.insert(k.to_owned(), v.trim().to_owned()).is_none(),
            "duplicate READY manifest key `{k}`"
        );
    }
    let expected_key_sha = entries
        .get("client.key")
        .context("READY manifest missing client.key digest")?;
    let expected_cert_sha = entries
        .get("client.crt")
        .context("READY manifest missing client.crt digest")?;

    let key_pem = read_private_key_0600(&dir.join("client.key"))?;
    let cert_pem = read_regular_cert_pem(&dir.join("client.crt"))?;
    ensure!(
        sha256_hex(key_pem.as_bytes()) == *expected_key_sha,
        "READY manifest SHA-256 mismatch for client.key"
    );
    ensure!(
        sha256_hex(cert_pem.as_bytes()) == *expected_cert_sha,
        "READY manifest SHA-256 mismatch for client.crt"
    );

    let ca_pem = if let Some(expected_ca_sha) = entries.get("ca.crt") {
        let ca = read_regular_cert_pem(&dir.join("ca.crt"))?;
        ensure!(
            sha256_hex(ca.as_bytes()) == *expected_ca_sha,
            "READY manifest SHA-256 mismatch for ca.crt"
        );
        Some(ca)
    } else {
        None
    };

    let signing_key = P256SigningKey::from_pkcs8_pem(&key_pem)
        .map_err(|e| anyhow::anyhow!("invalid staged client.key PEM: {e}"))?;
    verify_cert_matches_key(&cert_pem, &signing_key)
        .map_err(|e| anyhow::anyhow!("staged client.key/client.crt SPKI mismatch: {e}"))?;

    Ok(StagedBundle {
        key_pem,
        cert_pem,
        ca_pem,
    })
}

fn persist_bundle_0600(
    cert_dir: &Path,
    cert_pem: &str,
    key_pem: &str,
    ca_chain_pem: &str,
) -> io::Result<()> {
    ensure_private_dir(cert_dir)?;
    remove_stale_tmp_files(cert_dir)?;

    let staging = cert_dir.join("staging");
    let backup = cert_dir.join("backup");
    remove_dir_if_exists(&staging)?;
    remove_dir_if_exists(&backup)?;
    sync_dir(cert_dir)?;

    let ca_opt = (!ca_chain_pem.trim().is_empty()).then_some(ca_chain_pem.as_bytes());
    ensure_private_dir(&staging)?;
    write_atomic_file(&staging.join("client.key"), key_pem.as_bytes(), true)?;
    write_atomic_file(&staging.join("client.crt"), cert_pem.as_bytes(), false)?;
    if let Some(ca_bytes) = ca_opt {
        write_atomic_file(&staging.join("ca.crt"), ca_bytes, false)?;
    }
    let staged_ready =
        format_bundle_ready_manifest(key_pem.as_bytes(), cert_pem.as_bytes(), ca_opt);
    write_atomic_file(&staging.join("READY"), staged_ready.as_bytes(), false)?;
    sync_dir(&staging)?;

    if let Some(existing) = read_valid_live_bundle_for_backup(cert_dir) {
        ensure_private_dir(&backup)?;
        write_atomic_file(
            &backup.join("client.key"),
            existing.key_pem.as_bytes(),
            true,
        )?;
        write_atomic_file(
            &backup.join("client.crt"),
            existing.cert_pem.as_bytes(),
            false,
        )?;
        let existing_ca = existing.ca_pem.as_deref().map(str::as_bytes);
        if let Some(ca_bytes) = existing_ca {
            write_atomic_file(&backup.join("ca.crt"), ca_bytes, false)?;
        }
        let backup_ready = format_bundle_ready_manifest(
            existing.key_pem.as_bytes(),
            existing.cert_pem.as_bytes(),
            existing_ca,
        );
        write_atomic_file(&backup.join("READY"), backup_ready.as_bytes(), false)?;
        sync_dir(&backup)?;
    }
    sync_dir(cert_dir)?;

    write_atomic_file(&staging.join("COMMITTING"), b"1", false)?;
    sync_dir(&staging)?;

    let next_bundle = StagedBundle {
        key_pem: Zeroizing::new(key_pem.to_owned()),
        cert_pem: cert_pem.to_owned(),
        ca_pem: (!ca_chain_pem.trim().is_empty()).then(|| ca_chain_pem.to_owned()),
    };
    write_bundle_to_live_dir(cert_dir, &next_bundle)?;

    remove_dir_if_exists(&staging)?;
    remove_dir_if_exists(&backup)?;
    sync_dir(cert_dir)?;
    Ok(())
}

fn read_valid_live_bundle_for_backup(cert_dir: &Path) -> Option<StagedBundle> {
    let cert_pem = read_regular_cert_pem(&cert_dir.join("client.crt")).ok()?;
    let key_pem = read_private_key_0600(&cert_dir.join("client.key")).ok()?;
    let signing_key = P256SigningKey::from_pkcs8_pem(&key_pem).ok()?;
    verify_cert_matches_key(&cert_pem, &signing_key).ok()?;
    let ca_path = cert_dir.join("ca.crt");
    let ca_pem = if is_real_file(&ca_path) {
        read_regular_cert_pem(&ca_path).ok()
    } else {
        None
    };
    Some(StagedBundle {
        key_pem,
        cert_pem,
        ca_pem,
    })
}

fn write_bundle_to_live_dir(cert_dir: &Path, bundle: &StagedBundle) -> io::Result<()> {
    ensure_private_dir(cert_dir)?;
    write_atomic_file(
        &cert_dir.join("client.key"),
        bundle.key_pem.as_bytes(),
        true,
    )?;
    write_atomic_file(
        &cert_dir.join("client.crt"),
        bundle.cert_pem.as_bytes(),
        false,
    )?;
    if let Some(ref ca_pem) = bundle.ca_pem
        && !ca_pem.trim().is_empty()
    {
        write_atomic_file(&cert_dir.join("ca.crt"), ca_pem.as_bytes(), false)?;
    }
    sync_dir(cert_dir)?;
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn remove_dir_if_exists(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_file() => match fs::remove_file(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
        Ok(_) => match fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_stale_tmp_files(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if entry.file_name().to_string_lossy().contains(".tmp.") {
            match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        OpenOptions::new().read(true).open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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
    sync_dir(parent)?;
    guard.0 = None;
    Ok(())
}

async fn read_ca_pem_async(ca_cert_path: Option<&Path>) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(path) = ca_cert_path.map(Path::to_path_buf) else {
        return Ok(None);
    };
    let bytes = tokio::task::spawn_blocking(move || {
        fs::read(&path).with_context(|| format!("reading AGENT_CA_CERT_PATH at {}", path.display()))
    })
    .await
    .context("reading AGENT_CA_CERT_PATH join failed")??;
    Ok(Some(bytes))
}

async fn build_http_client(
    ca_cert_path: Option<&Path>,
    _identity: Option<&MtlsIdentity>,
) -> anyhow::Result<Client> {
    let _ca_bytes = read_ca_pem_async(ca_cert_path).await?;
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(HTTP_REQUEST_TIMEOUT);
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let builder = {
        let tls_cfg = build_rustls_client_config_from_pem(_ca_bytes.as_deref(), _identity)?;
        builder.use_preconfigured_tls(tls_cfg)
    };
    builder.build().context("building mTLS HTTP client")
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub async fn build_rustls_client_config(
    ca_cert_path: Option<&Path>,
    identity: Option<&MtlsIdentity>,
) -> anyhow::Result<rustls::ClientConfig> {
    let ca_bytes = read_ca_pem_async(ca_cert_path).await?;
    build_rustls_client_config_from_pem(ca_bytes.as_deref(), identity)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
pub fn build_rustls_client_config_from_pem(
    ca_pem_bytes: Option<&[u8]>,
    identity: Option<&MtlsIdentity>,
) -> anyhow::Result<rustls::ClientConfig> {
    use rustls::RootCertStore;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use x509_parser::pem::Pem;

    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem_bytes) = ca_pem_bytes {
        add_ca_certs_from_pem(&mut roots, pem_bytes)?;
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

    #[test]
    fn ready_manifest_and_ratio_wait_boundaries() {
        let manifest = format_bundle_ready_manifest(b"k", b"c", Some(b"ca"));
        assert!(manifest.contains("client.key="));
        assert!(manifest.contains("client.crt="));
        assert!(manifest.contains("ca.crt="));

        let no_ca = format_bundle_ready_manifest(b"k", b"c", Some(b"   "));
        assert!(!no_ca.contains("ca.crt="));

        let nb = Utc::now();
        let na = nb + ChronoDuration::seconds(100);
        let w20 = compute_renewal_wait_with_ratio(nb, na, nb, 20);
        assert_eq!(w20, Duration::from_secs(20));
        let w_expired = compute_renewal_wait_with_ratio(nb, nb, nb, 50);
        assert_eq!(w_expired, Duration::from_secs(1));
    }
}
