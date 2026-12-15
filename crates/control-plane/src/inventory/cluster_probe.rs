//! Kubernetes cluster health probing outside open PostgreSQL transactions.

#![forbid(unsafe_code)]

use std::sync::Arc;

use common::{ClusterId, ErrorCode, NodeId, WorkspaceId};
use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::aws::AwsCredentialProvider;
use crate::config::{AwsEnvConfig, K8sSecurityConfig};
use crate::crypto::EnvelopeCipher;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::inventory::TunnelHub;
use crate::inventory::cluster_eks::{
    ClusterAuthMode, ClusterClientParams, ClusterConnectionMode, build_pooled_k8s_client,
};
use crate::inventory::clusters::{
    ClusterKind, ClusterStatus, decrypt_kubeconfig_with_cipher, sanitize_cluster_error,
};
use crate::workloads::k8s_client::K8sEndpointPolicy;
use crate::workloads::k8s_pool::K8sClientPool;

pub(crate) struct ProbeClusterParams<'a> {
    pub workspace_id: WorkspaceId,
    pub cluster_id: ClusterId,
    pub kind: ClusterKind,
    pub auth_mode: ClusterAuthMode,
    pub connection_mode: ClusterConnectionMode,
    pub relay_node_id: Option<NodeId>,
    pub api_endpoint: Option<&'a str>,
    pub eks_cluster_name: Option<&'a str>,
    pub aws_region: Option<&'a str>,
    pub eks_assume_role_arn: Option<&'a str>,
    pub eks_external_id: Option<&'a str>,
    pub kubeconfig_enc: Option<&'a [u8]>,
    pub policy: K8sEndpointPolicy,
    pub aws_provider: &'a Arc<AwsCredentialProvider>,
    pub tunnel_hub: Option<&'a Arc<TunnelHub>>,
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
            connection_mode: params.connection_mode,
            relay_node_id: params.relay_node_id,
            eks_cluster_name: params.eks_cluster_name,
            aws_region: params.aws_region,
            eks_assume_role_arn: params.eks_assume_role_arn,
            eks_external_id: params.eks_external_id,
            kubeconfig_bytes: dec.as_deref().map(Vec::as_slice),
            policy: params.policy,
            aws_provider: params.aws_provider,
            tunnel_hub: params.tunnel_hub,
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
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn probe_kubernetes_clusters_once_with_config(
    pool: &PgPool,
    cipher: &EnvelopeCipher,
    override_policy: Option<K8sEndpointPolicy>,
    k8s_cfg: &K8sSecurityConfig,
    aws_cfg: &AwsEnvConfig,
    aws_provider: &Arc<AwsCredentialProvider>,
    k8s_pool: &K8sClientPool,
    tunnel_hub: Option<&Arc<TunnelHub>>,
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
            "SELECT id, api_endpoint, kubeconfig_enc, auth_mode, connection_mode, relay_node_id, \
                    eks_cluster_name, aws_region, eks_assume_role_arn, eks_external_id \
             FROM clusters \
             WHERE workspace_id = $1 AND kind = 'kubernetes' \
               AND (api_endpoint IS NOT NULL OR (connection_mode = 'agent_tunnel' AND auth_mode IN ('in_cluster_sa', 'host_local_kubeconfig')))",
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
            let connection_mode: ClusterConnectionMode =
                row.try_get::<String, _>("connection_mode")?.parse()?;
            let relay_node_id = row
                .try_get::<Option<Uuid>, _>("relay_node_id")?
                .map(NodeId::from_uuid);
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
                    connection_mode,
                    relay_node_id,
                    api_endpoint: api_endpoint.as_deref(),
                    eks_cluster_name: eks_cluster_name.as_deref(),
                    aws_region: aws_region.as_deref(),
                    eks_assume_role_arn: eks_assume_role_arn.as_deref(),
                    eks_external_id: eks_external_id.as_deref(),
                    kubeconfig_enc: kubeconfig_enc.as_deref(),
                    policy,
                    aws_provider,
                    tunnel_hub,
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
