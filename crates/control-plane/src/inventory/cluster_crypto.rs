//! `AES-256-GCM` cluster credential encryption, error scrubbing, and `10s` background probe loop.

use core::fmt;
use core::str::FromStr;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use chrono::{DateTime, Utc};
use common::{ClusterId, DomainError, ErrorCode, InStreamRedactor, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::crypto::{EnvelopeCipher, SealedEnvelope};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::workloads::k8s_client::{K8sClient, K8sEndpointPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterKind {
    Kubernetes,
    DockerSwarm,
}

impl ClusterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kubernetes => "kubernetes",
            Self::DockerSwarm => "docker_swarm",
        }
    }
}

impl FromStr for ClusterKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "kubernetes" => Ok(Self::Kubernetes),
            "docker_swarm" => Ok(Self::DockerSwarm),
            other => Err(DomainError::InvalidInput(format!(
                "invalid cluster kind '{other}'; expected kubernetes or docker_swarm"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterStatus {
    Healthy,
    Degraded,
    Unreachable,
    Unknown,
}

impl ClusterStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }
}

impl FromStr for ClusterStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "healthy" => Ok(Self::Healthy),
            "degraded" => Ok(Self::Degraded),
            "unreachable" => Ok(Self::Unreachable),
            "unknown" => Ok(Self::Unknown),
            other => Err(DomainError::InvalidInput(format!(
                "invalid cluster status '{other}'"
            ))),
        }
    }
}

/// Public cluster DTO (`has_credentials: bool` only; NEVER exposes `kubeconfig_enc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSummary {
    pub id: ClusterId,
    pub name: String,
    pub kind: ClusterKind,
    pub api_endpoint: Option<String>,
    pub has_credentials: bool,
    pub status: ClusterStatus,
    pub checked_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListClustersQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClusterRequest {
    pub name: String,
    pub kind: ClusterKind,
    #[serde(default)]
    pub api_endpoint: Option<String>,
    #[serde(default)]
    pub kubeconfig: Option<SecretString>,
    #[serde(default)]
    pub bearer_token: Option<SecretString>,
}

impl fmt::Debug for CreateClusterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateClusterRequest")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("api_endpoint", &self.api_endpoint)
            .field("has_kubeconfig", &self.kubeconfig.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .finish()
    }
}

const AES_GCM_NONCE_BYTES: usize = 12;
const AES_GCM_TAG_BYTES: usize = 16;
const MAX_ERROR_LEN: usize = 256;

fn build_aad(workspace_id: WorkspaceId, cluster_id: ClusterId) -> [u8; 32] {
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(workspace_id.as_uuid().as_bytes());
    aad[16..].copy_from_slice(cluster_id.as_uuid().as_bytes());
    aad
}

/// Encrypts `kubeconfig` / credentials via `AES-256-GCM` with fresh 96-bit `OsRng` nonce and AAD `workspace_id || cluster_id`.
#[tracing::instrument(skip(master_key, plaintext), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub fn encrypt_kubeconfig(
    master_key: &[u8; 32],
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    plaintext: &[u8],
) -> Result<Vec<u8>, AppError> {
    if plaintext.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig credentials must not be empty",
        ));
    }
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = build_aad(workspace_id, cluster_id);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "failed to encrypt cluster credentials",
            )
        })?;

    let mut blob = Vec::with_capacity(AES_GCM_NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypts `clusters.kubeconfig_enc` inside transient [`Zeroizing<Vec<u8>>`] after verifying `workspace_id || cluster_id` AAD.
#[tracing::instrument(skip(master_key, encrypted), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub fn decrypt_kubeconfig(
    master_key: &[u8; 32],
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if encrypted.len() <= AES_GCM_NONCE_BYTES + AES_GCM_TAG_BYTES {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "stored cluster credentials are malformed",
        ));
    }
    let (nonce_bytes, ciphertext) = encrypted.split_at(AES_GCM_NONCE_BYTES);
    let aad = build_aad(workspace_id, cluster_id);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "failed to decrypt cluster credentials",
            )
        })?;
    Ok(Zeroizing::new(plaintext))
}

/// Encrypts `kubeconfig` via `v2` [`EnvelopeCipher`] bound to `ws:<workspace_id>:cluster:<cluster_id>:kubeconfig`.
#[tracing::instrument(skip(cipher, plaintext), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub async fn encrypt_kubeconfig_with_cipher(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    plaintext: &[u8],
) -> Result<SealedEnvelope, AppError> {
    if plaintext.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig credentials must not be empty",
        ));
    }
    let purpose = format!("cluster:{cluster_id}:kubeconfig");
    cipher.encrypt(workspace_id, &purpose, plaintext).await
}

/// Decrypts `clusters.kubeconfig_enc` (`v2` envelope with transparent `v1` legacy fallback).
#[tracing::instrument(skip(cipher, encrypted), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub async fn decrypt_kubeconfig_with_cipher(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let purpose = format!("cluster:{cluster_id}:kubeconfig");
    let v1_aad = build_aad(workspace_id, cluster_id);
    cipher
        .decrypt_with_v1_fallback(workspace_id, &purpose, encrypted, &v1_aad)
        .await
}

pub fn sanitize_cluster_error(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    let trimmed = scrubbed.trim();
    if trimmed.len() <= MAX_ERROR_LEN {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(MAX_ERROR_LEN).collect()
    }
}

pub(crate) async fn probe_cluster_outside_tx(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    kind: ClusterKind,
    api_endpoint: Option<&str>,
    kubeconfig_enc: Option<&[u8]>,
    policy: K8sEndpointPolicy,
) -> Result<String, AppError> {
    if kind != ClusterKind::Kubernetes {
        return Ok("docker_swarm".to_owned());
    }
    let dec: Option<Zeroizing<Vec<u8>>> = match kubeconfig_enc {
        Some(enc) => {
            Some(decrypt_kubeconfig_with_cipher(cipher, workspace_id, cluster_id, enc).await?)
        }
        None => None,
    };
    let client =
        K8sClient::from_kubeconfig_bytes(api_endpoint, dec.as_deref().map(Vec::as_slice), policy)?;
    client.probe_version().await
}

/// Maps cluster probe error codes consistently across manual `POST /test` and background probes.
pub const fn status_for_probe_error(code: ErrorCode) -> ClusterStatus {
    match code {
        ErrorCode::UpstreamTimeout | ErrorCode::AgentUnreachable | ErrorCode::InvalidInput => {
            ClusterStatus::Unreachable
        }
        _ => ClusterStatus::Degraded,
    }
}

/// Probes all Kubernetes clusters outside open DB transactions; preserves `nodes.cluster_id` on timeout.
pub async fn probe_kubernetes_clusters_once(
    pool: &PgPool,
    cipher: &EnvelopeCipher,
    override_policy: Option<K8sEndpointPolicy>,
) -> Result<u64, AppError> {
    let policy = override_policy.unwrap_or(K8sEndpointPolicy::StrictProduction);
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(pool)
        .await?;

    let mut probed = 0_u64;
    for ws_uuid in ws_ids {
        let ws = WorkspaceId::from_uuid(ws_uuid);
        let mut tx = begin_workspace_tx(pool, ws).await?;
        let rows = sqlx::query(
            "SELECT id, api_endpoint, kubeconfig_enc FROM clusters \
             WHERE workspace_id = $1 AND kind = 'kubernetes' AND api_endpoint IS NOT NULL",
        )
        .bind(ws.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        for row in rows {
            let cid = ClusterId::from_uuid(row.try_get::<Uuid, _>("id")?);
            let api_endpoint: Option<String> = row.try_get("api_endpoint")?;
            let kubeconfig_enc: Option<Vec<u8>> = row.try_get("kubeconfig_enc")?;

            let res = probe_cluster_outside_tx(
                cipher,
                ws,
                cid,
                ClusterKind::Kubernetes,
                api_endpoint.as_deref(),
                kubeconfig_enc.as_deref(),
                policy,
            )
            .await;

            let (status, last_err) = match res {
                Ok(_) => (ClusterStatus::Healthy, None),
                Err(err) => {
                    let st = status_for_probe_error(err.code());
                    (
                        st,
                        Some(sanitize_cluster_error(&format!(
                            "{}: {}",
                            err.code(),
                            err.message()
                        ))),
                    )
                }
            };

            let mut upd_tx = begin_workspace_tx(pool, ws).await?;
            sqlx::query(
                "UPDATE clusters \
                 SET status = $3, checked_at = now(), last_error = $4, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(cid.as_uuid())
            .bind(ws.as_uuid())
            .bind(status.as_str())
            .bind(last_err.as_deref())
            .execute(&mut *upd_tx)
            .await?;
            upd_tx.commit().await?;
            probed += 1;
        }
    }
    Ok(probed)
}

/// Spawns the configured background Kubernetes cluster probe worker listening to `CancellationToken`.
pub fn spawn_cluster_probe_worker(state: &AppState) -> JoinHandle<()> {
    let pool = state.pool.clone();
    let cipher = state.crypto.clone();
    let probe_interval = state.config.timings.readiness_probe_interval;
    let leader = std::sync::Arc::clone(&state.advisory_leader);
    let shutdown = state.shutdown.child_token();

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(probe_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("cluster probe worker shutting down");
                    break;
                }
                _ = tick.tick() => {
                    if !leader.is_leader(crate::ha::advisory_leader::LOCK_CLUSTER_PROBE) {
                        continue;
                    }
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => break,
                        res = probe_kubernetes_clusters_once(&pool, &cipher, None) => {
                            if let Err(err) = res {
                                tracing::warn!(error = ?err, "cluster background probe cycle failed");
                            }
                        }
                    }
                }
            }
        }
    })
}
