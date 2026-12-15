//! EKS STS (`k8s-aws-v1.`) cluster authentication mode validation and pooled `K8sClient` factory.

use core::str::FromStr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{ClusterId, DomainError, ErrorCode, NodeId, WorkspaceId};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::AppState;
use crate::aws::AwsCredentialProvider;
use crate::config::aws::validate_role_arn;
use crate::config::{AwsEnvConfig, K8sSecurityConfig};
use crate::error::AppError;
use crate::inventory::TunnelHub;
use crate::inventory::clusters::{
    ClusterKind, CreateClusterRequest, probe_kubernetes_clusters_once_with_config,
};
use crate::workloads::k8s_client::{
    K8sClient, K8sEndpointPolicy, KubeconfigCredentials, validate_api_endpoint_for_mode,
};
use crate::workloads::k8s_pool::{
    EksStsAuthConfig, EndpointHashKey, K8sClientPool, compute_cluster_endpoint_hash,
};

/// Transport topology stored in `clusters.connection_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterConnectionMode {
    #[default]
    Direct,
    AgentTunnel,
}

impl ClusterConnectionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::AgentTunnel => "agent_tunnel",
        }
    }
}

impl FromStr for ClusterConnectionMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "direct" => Ok(Self::Direct),
            "agent_tunnel" => Ok(Self::AgentTunnel),
            other => Err(DomainError::InvalidInput(format!(
                "invalid cluster connection_mode '{other}'; expected direct or agent_tunnel"
            ))),
        }
    }
}

/// Authentication mode stored in `clusters.auth_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterAuthMode {
    #[default]
    Kubeconfig,
    EksSts,
    InClusterSa,
    HostLocalKubeconfig,
}

impl ClusterAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kubeconfig => "kubeconfig",
            Self::EksSts => "eks_sts",
            Self::InClusterSa => "in_cluster_sa",
            Self::HostLocalKubeconfig => "host_local_kubeconfig",
        }
    }
}

impl FromStr for ClusterAuthMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "kubeconfig" => Ok(Self::Kubeconfig),
            "eks_sts" => Ok(Self::EksSts),
            "in_cluster_sa" => Ok(Self::InClusterSa),
            "host_local_kubeconfig" => Ok(Self::HostLocalKubeconfig),
            other => Err(DomainError::InvalidInput(format!(
                "invalid cluster auth_mode '{other}'; expected kubeconfig, eks_sts, in_cluster_sa, or host_local_kubeconfig"
            ))),
        }
    }
}

pub(crate) struct PreparedClusterSpec {
    pub normalized_ep: Option<String>,
    pub raw_creds: Option<Zeroizing<Vec<u8>>>,
    pub auth_mode: ClusterAuthMode,
    pub eks_cluster_name: Option<String>,
    pub aws_region: Option<String>,
    pub eks_assume_role_arn: Option<String>,
    pub eks_external_id: Option<String>,
}

/// Validates [`CreateClusterRequest`] across `kubeconfig` and `eks_sts` modes, SSRF CIDRs, and TLS policy.
pub(crate) fn prepare_create_cluster(
    payload: &CreateClusterRequest,
    k8s_cfg: &K8sSecurityConfig,
    policy: K8sEndpointPolicy,
) -> Result<PreparedClusterSpec, AppError> {
    use secrecy::ExposeSecret as _;

    let api_ep_opt = payload
        .api_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ep_url_opt = payload
        .endpoint_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (api_ep_opt, ep_url_opt)
        && a != b
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint and endpoint_url conflict",
        ));
    }
    let explicit_ep = api_ep_opt.or(ep_url_opt).map(str::to_owned);

    if payload.kind == ClusterKind::DockerSwarm {
        if payload.auth_mode != ClusterAuthMode::Kubeconfig {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Docker Swarm clusters only support kubeconfig auth_mode",
            ));
        }
        if payload.connection_mode != ClusterConnectionMode::Direct
            || payload.relay_node_id.is_some()
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "Docker Swarm clusters cannot use agent_tunnel connection_mode or relay_node_id",
            ));
        }
        return Ok(PreparedClusterSpec {
            normalized_ep: explicit_ep,
            raw_creds: None,
            auth_mode: ClusterAuthMode::Kubeconfig,
            eks_cluster_name: None,
            aws_region: None,
            eks_assume_role_arn: None,
            eks_external_id: None,
        });
    }

    match payload.connection_mode {
        ClusterConnectionMode::Direct => {
            if payload.relay_node_id.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "relay_node_id is only allowed when connection_mode='agent_tunnel'",
                ));
            }
            if matches!(
                payload.auth_mode,
                ClusterAuthMode::InClusterSa | ClusterAuthMode::HostLocalKubeconfig
            ) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "auth_mode='{}' is only valid when connection_mode='agent_tunnel'",
                        payload.auth_mode.as_str()
                    ),
                ));
            }
        }
        ClusterConnectionMode::AgentTunnel => {
            if payload.relay_node_id.is_none() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "relay_node_id is required when connection_mode='agent_tunnel'",
                ));
            }
        }
    }
    let allow_in_cluster_k8s = payload.connection_mode == ClusterConnectionMode::AgentTunnel;

    match payload.auth_mode {
        ClusterAuthMode::Kubeconfig => {
            if payload.eks_cluster_name.is_some()
                || payload.eks_assume_role_arn.is_some()
                || payload.eks_external_id.is_some()
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "eks_* fields are only valid when auth_mode='eks_sts'",
                ));
            }
            let mut parsed_server: Option<String> = None;
            let raw_creds = match (&payload.kubeconfig, &payload.bearer_token) {
                (Some(kc), _) => {
                    let trimmed = kc.expose_secret().trim();
                    if trimmed.is_empty() {
                        return Err(AppError::new(
                            ErrorCode::InvalidInput,
                            "kubeconfig must not be empty",
                        ));
                    }
                    let parsed = KubeconfigCredentials::parse_bytes(trimmed.as_bytes())?;
                    if parsed.insecure_skip_tls_verify
                        && (allow_in_cluster_k8s || !k8s_cfg.allow_insecure_tls)
                    {
                        return Err(AppError::new(
                            ErrorCode::InvalidInput,
                            if allow_in_cluster_k8s {
                                "kubeconfig insecure-skip-tls-verify is disallowed in agent_tunnel mode"
                            } else {
                                "kubeconfig insecure-skip-tls-verify is disallowed when ALLOW_INSECURE_K8S_TLS=false"
                            },
                        ));
                    }
                    parsed_server = parsed.parsed_server;
                    Some(Zeroizing::new(trimmed.as_bytes().to_vec()))
                }
                (None, Some(tok)) => {
                    let trimmed = tok.expose_secret().trim();
                    if trimmed.is_empty() {
                        return Err(AppError::new(
                            ErrorCode::InvalidInput,
                            "bearer_token must not be empty",
                        ));
                    }
                    let mut cred_doc = serde_json::json!({ "bearer_token": trimmed });
                    if let Some(ca_pem) = payload
                        .ca_cert_pem
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        common::validate_public_ca_pem_only(ca_pem)?;
                        cred_doc["ca_cert_pem"] = serde_json::Value::String(ca_pem.to_owned());
                    }
                    let bytes = serde_json::to_vec(&cred_doc).map_err(|_| {
                        AppError::new(ErrorCode::InternalError, "failed to encode bearer token")
                    })?;
                    Some(Zeroizing::new(bytes))
                }
                (None, None) => None,
            };

            let raw_ep = explicit_ep.or(parsed_server).ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "Kubernetes cluster requires api_endpoint or kubeconfig server",
                )
            })?;
            let valid = validate_api_endpoint_for_mode(
                &raw_ep,
                policy,
                &k8s_cfg.allow_private_cidrs,
                6443,
                allow_in_cluster_k8s,
            )?;
            let scheme = if valid.scheme_https { "https" } else { "http" };
            Ok(PreparedClusterSpec {
                normalized_ep: Some(format!("{scheme}://{}{}", valid.authority, valid.base_path)),
                raw_creds,
                auth_mode: ClusterAuthMode::Kubeconfig,
                eks_cluster_name: None,
                aws_region: None,
                eks_assume_role_arn: None,
                eks_external_id: None,
            })
        }
        ClusterAuthMode::EksSts => {
            prepare_eks_sts_cluster(payload, explicit_ep, k8s_cfg, policy, allow_in_cluster_k8s)
        }
        ClusterAuthMode::InClusterSa => {
            if payload.kubeconfig.is_some()
                || payload.bearer_token.is_some()
                || payload.eks_cluster_name.is_some()
                || payload.eks_assume_role_arn.is_some()
                || payload.eks_external_id.is_some()
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "auth_mode='in_cluster_sa' must not supply kubeconfig, bearer_token, or eks_* fields",
                ));
            }
            let raw_ep = explicit_ep.unwrap_or_else(|| "https://kubernetes.default.svc".to_owned());
            let valid = validate_api_endpoint_for_mode(
                &raw_ep,
                policy,
                &k8s_cfg.allow_private_cidrs,
                443,
                true,
            )?;
            let scheme = if valid.scheme_https { "https" } else { "http" };
            let normalized_ep = format!("{scheme}://{}{}", valid.authority, valid.base_path);
            let raw_creds =
                encode_optional_ca_kubeconfig(payload.ca_cert_pem.as_deref(), &normalized_ep)?;
            Ok(PreparedClusterSpec {
                normalized_ep: Some(normalized_ep),
                raw_creds,
                auth_mode: ClusterAuthMode::InClusterSa,
                eks_cluster_name: None,
                aws_region: None,
                eks_assume_role_arn: None,
                eks_external_id: None,
            })
        }
        ClusterAuthMode::HostLocalKubeconfig => {
            if payload.kubeconfig.is_some()
                || payload.bearer_token.is_some()
                || payload.ca_cert_pem.is_some()
                || payload.eks_cluster_name.is_some()
                || payload.eks_assume_role_arn.is_some()
                || payload.eks_external_id.is_some()
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "auth_mode='host_local_kubeconfig' must not supply kubeconfig, bearer_token, ca_cert_pem, or eks_* fields",
                ));
            }
            let normalized_ep = match explicit_ep {
                Some(ep) => {
                    let valid = validate_api_endpoint_for_mode(
                        &ep,
                        policy,
                        &k8s_cfg.allow_private_cidrs,
                        6443,
                        true,
                    )?;
                    let scheme = if valid.scheme_https { "https" } else { "http" };
                    Some(format!("{scheme}://{}{}", valid.authority, valid.base_path))
                }
                None => None,
            };
            Ok(PreparedClusterSpec {
                normalized_ep,
                raw_creds: None,
                auth_mode: ClusterAuthMode::HostLocalKubeconfig,
                eks_cluster_name: None,
                aws_region: None,
                eks_assume_role_arn: None,
                eks_external_id: None,
            })
        }
    }
}

fn encode_optional_ca_kubeconfig(
    ca_cert_pem: Option<&str>,
    normalized_ep: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, AppError> {
    match ca_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ca_pem) => {
            if !ca_pem.contains("-----BEGIN CERTIFICATE-----") {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "ca_cert_pem must contain a valid PEM CERTIFICATE block",
                ));
            }
            let doc = serde_json::json!({
                "clusters": [{
                    "name": "k8s",
                    "cluster": {
                        "server": normalized_ep,
                        "certificate-authority-data": B64.encode(ca_pem.as_bytes()),
                    }
                }],
                "contexts": [{ "name": "k8s", "context": { "cluster": "k8s" } }],
                "current-context": "k8s",
            });
            let bytes = serde_json::to_vec(&doc).map_err(|_| {
                AppError::new(ErrorCode::InternalError, "failed to encode CA kubeconfig")
            })?;
            Ok(Some(Zeroizing::new(bytes)))
        }
        None => Ok(None),
    }
}

fn prepare_eks_sts_cluster(
    payload: &CreateClusterRequest,
    explicit_ep: Option<String>,
    k8s_cfg: &K8sSecurityConfig,
    policy: K8sEndpointPolicy,
    allow_in_cluster_k8s: bool,
) -> Result<PreparedClusterSpec, AppError> {
    if payload.kubeconfig.is_some() || payload.bearer_token.is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "eks_sts auth_mode must not supply static kubeconfig or bearer_token",
        ));
    }
    let cluster_name = payload
        .eks_cluster_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "eks_cluster_name is required for auth_mode='eks_sts'",
            )
        })?;
    if cluster_name.len() > 100
        || !cluster_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "eks_cluster_name must be 1..=100 ASCII [A-Za-z0-9-_] characters",
        ));
    }
    let aws_region = payload
        .aws_region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "aws_region is required for auth_mode='eks_sts'",
            )
        })?;
    if aws_region.len() > 32
        || !aws_region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "aws_region must be a valid AWS region identifier",
        ));
    }
    let assume_role_arn = match payload
        .eks_assume_role_arn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(arn) => {
            validate_role_arn(arn).map_err(|msg| AppError::new(ErrorCode::InvalidInput, msg))?;
            Some(arn.to_owned())
        }
        None => None,
    };
    let external_id = payload
        .eks_external_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if assume_role_arn.is_some() && external_id.is_none() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "eks_external_id is required when eks_assume_role_arn is set",
        ));
    }
    if let Some(ref ext) = external_id
        && (ext.len() < 2 || ext.len() > 1224)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "eks_external_id must be 2..=1224 characters",
        ));
    }

    let raw_ep = explicit_ep.ok_or_else(|| {
        AppError::new(
            ErrorCode::InvalidInput,
            "endpoint_url (or api_endpoint) is required for auth_mode='eks_sts'",
        )
    })?;
    let valid = validate_api_endpoint_for_mode(
        &raw_ep,
        policy,
        &k8s_cfg.allow_private_cidrs,
        443,
        allow_in_cluster_k8s,
    )?;
    let scheme = if valid.scheme_https { "https" } else { "http" };
    let normalized_ep = format!("{scheme}://{}{}", valid.authority, valid.base_path);

    let raw_creds = encode_optional_ca_kubeconfig(payload.ca_cert_pem.as_deref(), &normalized_ep)?;

    Ok(PreparedClusterSpec {
        normalized_ep: Some(normalized_ep),
        raw_creds,
        auth_mode: ClusterAuthMode::EksSts,
        eks_cluster_name: Some(cluster_name.to_owned()),
        aws_region: Some(aws_region.to_owned()),
        eks_assume_role_arn: assume_role_arn,
        eks_external_id: external_id,
    })
}

pub(crate) struct ClusterClientParams<'a> {
    pub workspace_id: WorkspaceId,
    pub cluster_id: ClusterId,
    pub api_endpoint: Option<&'a str>,
    pub auth_mode: ClusterAuthMode,
    pub connection_mode: ClusterConnectionMode,
    pub relay_node_id: Option<NodeId>,
    pub eks_cluster_name: Option<&'a str>,
    pub aws_region: Option<&'a str>,
    pub eks_assume_role_arn: Option<&'a str>,
    pub eks_external_id: Option<&'a str>,
    pub kubeconfig_bytes: Option<&'a [u8]>,
    pub policy: K8sEndpointPolicy,
    pub aws_provider: &'a Arc<AwsCredentialProvider>,
    pub tunnel_hub: Option<&'a Arc<TunnelHub>>,
}

/// Constructs a pooled [`K8sClient`] supporting `direct` (`kubeconfig`, `eks_sts`) and `agent_tunnel` (`in_cluster_sa`, `kubeconfig`, `eks_sts`) modes.
pub(crate) fn build_pooled_k8s_client(
    params: ClusterClientParams<'_>,
    k8s_cfg: &K8sSecurityConfig,
    aws_cfg: &AwsEnvConfig,
    k8s_pool: &K8sClientPool,
) -> Result<K8sClient, AppError> {
    let eks_cfg = match params.auth_mode {
        ClusterAuthMode::Kubeconfig => None,
        ClusterAuthMode::InClusterSa | ClusterAuthMode::HostLocalKubeconfig => {
            if params.connection_mode != ClusterConnectionMode::AgentTunnel {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "auth_mode='{}' requires connection_mode='agent_tunnel'",
                        params.auth_mode.as_str()
                    ),
                ));
            }
            None
        }
        ClusterAuthMode::EksSts => {
            let name = params
                .eks_cluster_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "EKS cluster row missing eks_cluster_name",
                    )
                })?;
            let region = params
                .aws_region
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "EKS cluster row missing aws_region",
                    )
                })?;
            Some(EksStsAuthConfig {
                workspace_id: params.workspace_id,
                cluster_id: params.cluster_id,
                cluster_name: name.to_owned(),
                aws_region: region.to_owned(),
                assume_role_arn: params.eks_assume_role_arn.map(str::to_owned),
                external_id: params.eks_external_id.map(str::to_owned),
                aws_cfg: aws_cfg.clone(),
                aws_provider: Arc::clone(params.aws_provider),
            })
        }
    };
    let relay_str = params.relay_node_id.map(|id| id.to_string());
    let ep_hash = compute_cluster_endpoint_hash(&EndpointHashKey {
        api_endpoint: params.api_endpoint.unwrap_or(""),
        auth_mode: params.auth_mode.as_str(),
        connection_mode: params.connection_mode.as_str(),
        relay_node_id: relay_str.as_deref(),
        eks_cluster_name: params.eks_cluster_name,
        aws_region: params.aws_region,
        assume_role_arn: params.eks_assume_role_arn,
        external_id: params.eks_external_id,
        kubeconfig_bytes: params.kubeconfig_bytes,
        allow_insecure_tls: k8s_cfg.allow_insecure_tls,
    });
    let (transport, eks_auth) =
        k8s_pool.get_or_create_cluster_bundle(params.cluster_id, ep_hash, eks_cfg);

    match params.connection_mode {
        ClusterConnectionMode::Direct => K8sClient::from_cluster_spec(
            params.api_endpoint,
            params.kubeconfig_bytes,
            params.policy,
            &k8s_cfg.allow_private_cidrs,
            k8s_cfg.allow_insecure_tls,
            eks_auth,
            Some(transport),
        ),
        ClusterConnectionMode::AgentTunnel => {
            let relay_node_id = params.relay_node_id.ok_or_else(|| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "cluster tunnel relay node is unassigned or was deleted",
                )
            })?;
            let tunnel_hub = params.tunnel_hub.ok_or_else(|| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "tunnel hub unavailable for agent_tunnel cluster",
                )
            })?;
            let relay_auth_mode = match params.auth_mode {
                ClusterAuthMode::InClusterSa => {
                    crate::workloads::k8s_client::TunnelRelayAuthMode::InClusterSa
                }
                ClusterAuthMode::HostLocalKubeconfig => {
                    crate::workloads::k8s_client::TunnelRelayAuthMode::HostLocalKubeconfig
                }
                ClusterAuthMode::Kubeconfig | ClusterAuthMode::EksSts => {
                    crate::workloads::k8s_client::TunnelRelayAuthMode::Explicit
                }
            };
            K8sClient::from_tunnel_relay_spec(
                params.api_endpoint,
                params.kubeconfig_bytes,
                params.policy,
                &k8s_cfg.allow_private_cidrs,
                eks_auth,
                Arc::clone(tunnel_hub),
                params.workspace_id,
                relay_node_id,
                relay_auth_mode,
            )
        }
    }
}

/// Spawns the configured background Kubernetes cluster probe worker listening to `CancellationToken`.
pub fn spawn_cluster_probe_worker(state: &AppState) -> JoinHandle<()> {
    let pool = state.pool.clone();
    let cipher = state.crypto.clone();
    let probe_interval = state.config.timings.readiness_probe_interval;
    let k8s_cfg = state.config.k8s.clone();
    let aws_cfg = state.config.aws.clone();
    let aws_provider = Arc::clone(&state.aws_provider);
    let k8s_pool = Arc::clone(&state.k8s_pool);
    let tunnel_hub = Arc::clone(&state.tunnel_hub);
    let leader = Arc::clone(&state.advisory_leader);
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
                        res = probe_kubernetes_clusters_once_with_config(
                            &pool, &cipher, None, &k8s_cfg, &aws_cfg, &aws_provider, &k8s_pool, Some(&tunnel_hub),
                        ) => {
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
