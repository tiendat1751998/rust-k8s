//! `AES-256-GCM` cluster credential encryption, error scrubbing, and `10s` background probe loop.

use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use chrono::{DateTime, Utc};
use common::{ClusterId, DomainError, ErrorCode, InStreamRedactor, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aws::AwsCredentialProvider;
use crate::config::{AwsEnvConfig, K8sSecurityConfig};
use crate::crypto::{EnvelopeCipher, SealedEnvelope};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::inventory::cluster_eks::{ClusterClientParams, build_pooled_k8s_client};
use crate::workloads::k8s_client::K8sEndpointPolicy;
use crate::workloads::k8s_pool::K8sClientPool;

pub use crate::inventory::cluster_eks::ClusterAuthMode;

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
    #[serde(default)]
    pub auth_mode: ClusterAuthMode,
    #[serde(default)]
    pub eks_cluster_name: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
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
    pub auth_mode: ClusterAuthMode,
    #[serde(default)]
    pub api_endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub kubeconfig: Option<SecretString>,
    #[serde(default)]
    pub bearer_token: Option<SecretString>,
    #[serde(default)]
    pub eks_cluster_name: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub eks_assume_role_arn: Option<String>,
    #[serde(default)]
    pub eks_external_id: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

impl fmt::Debug for CreateClusterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateClusterRequest")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("auth_mode", &self.auth_mode)
            .field("api_endpoint", &self.api_endpoint)
            .field("endpoint_url", &self.endpoint_url)
            .field("eks_cluster_name", &self.eks_cluster_name)
            .field("aws_region", &self.aws_region)
            .field("has_kubeconfig", &self.kubeconfig.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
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

pub(crate) struct ProbeClusterParams<'a> {
    pub workspace_id: WorkspaceId,
    pub cluster_id: ClusterId,
    pub kind: ClusterKind,
    pub auth_mode: ClusterAuthMode,
    pub api_endpoint: Option<&'a str>,
    pub eks_cluster_name: Option<&'a str>,
    pub aws_region: Option<&'a str>,
    pub eks_assume_role_arn: Option<&'a str>,
    pub eks_external_id: Option<&'a str>,
    pub kubeconfig_enc: Option<&'a [u8]>,
    pub policy: K8sEndpointPolicy,
    pub aws_provider: &'a Arc<AwsCredentialProvider>,
}

pub(crate) async fn probe_cluster_outside_tx_with_config(
    cipher: &EnvelopeCipher,
    params: ProbeClusterParams<'_>,
    k8s_cfg: &K8sSecurityConfig,
    aws_cfg: &AwsEnvConfig,
    k8s_pool: &K8sClientPool,
) -> Result<String, AppError> {
    if params.kind != ClusterKind::Kubernetes {
        return Ok("docker_swarm".to_owned());
    }
    let dec: Option<Zeroizing<Vec<u8>>> = match params.kubeconfig_enc {
        Some(enc) => Some(
            decrypt_kubeconfig_with_cipher(cipher, params.workspace_id, params.cluster_id, enc)
                .await?,
        ),
        None => None,
    };
    let client = build_pooled_k8s_client(
        ClusterClientParams {
            workspace_id: params.workspace_id,
            cluster_id: params.cluster_id,
            api_endpoint: params.api_endpoint,
            auth_mode: params.auth_mode,
            eks_cluster_name: params.eks_cluster_name,
            aws_region: params.aws_region,
            eks_assume_role_arn: params.eks_assume_role_arn,
            eks_external_id: params.eks_external_id,
            kubeconfig_bytes: dec.as_deref().map(Vec::as_slice),
            policy: params.policy,
            aws_provider: params.aws_provider,
        },
        k8s_cfg,
        aws_cfg,
        k8s_pool,
    )?;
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
    let k8s_cfg = K8sSecurityConfig {
        allow_private_cidrs: Vec::new(),
        allow_insecure_tls: false,
    };
    let empty_pool = K8sClientPool::new();
    let aws_cfg = AwsEnvConfig::empty_defaults();
    let aws_provider = Arc::new(
        AwsCredentialProvider::new(aws_cfg.clone())
            .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()))?,
    );
    probe_kubernetes_clusters_once_with_config(
        pool,
        cipher,
        override_policy,
        &k8s_cfg,
        &aws_cfg,
        &aws_provider,
        &empty_pool,
    )
    .await
}

pub(crate) async fn probe_kubernetes_clusters_once_with_config(
    pool: &PgPool,
    cipher: &EnvelopeCipher,
    override_policy: Option<K8sEndpointPolicy>,
    k8s_cfg: &K8sSecurityConfig,
    aws_cfg: &AwsEnvConfig,
    aws_provider: &Arc<AwsCredentialProvider>,
    k8s_pool: &K8sClientPool,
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
            "SELECT id, api_endpoint, kubeconfig_enc, auth_mode, eks_cluster_name, \
                    aws_region, eks_assume_role_arn, eks_external_id \
             FROM clusters \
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
            let auth_mode: ClusterAuthMode = row.try_get::<String, _>("auth_mode")?.parse()?;
            let eks_cluster_name: Option<String> = row.try_get("eks_cluster_name")?;
            let aws_region: Option<String> = row.try_get("aws_region")?;
            let eks_assume_role_arn: Option<String> = row.try_get("eks_assume_role_arn")?;
            let eks_external_id: Option<String> = row.try_get("eks_external_id")?;

            let res = probe_cluster_outside_tx_with_config(
                cipher,
                ProbeClusterParams {
                    workspace_id: ws,
                    cluster_id: cid,
                    kind: ClusterKind::Kubernetes,
                    auth_mode,
                    api_endpoint: api_endpoint.as_deref(),
                    eks_cluster_name: eks_cluster_name.as_deref(),
                    aws_region: aws_region.as_deref(),
                    eks_assume_role_arn: eks_assume_role_arn.as_deref(),
                    eks_external_id: eks_external_id.as_deref(),
                    kubeconfig_enc: kubeconfig_enc.as_deref(),
                    policy,
                    aws_provider,
                },
                k8s_cfg,
                aws_cfg,
                k8s_pool,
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

pub use crate::inventory::cluster_eks::spawn_cluster_probe_worker;
