//! Bounded HTTP/1.1 + HTTP/2 TLS connection pool for Kubernetes API servers and live EKS STS auth.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chrono::Utc;
use common::ssrf::IpCidr;
use common::{ClusterId, ErrorCode, WorkspaceId};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::client::conn::http1;
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use hyper::client::conn::http2;
#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
use secrecy::SecretString;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::aws::{AwsCredentialProvider, StsClient, generate_eks_token};
use crate::config::AwsEnvConfig;
use crate::error::AppError;
use crate::workloads::k8s_client::{
    K8sEndpointPolicy, KubeconfigCredentials, NegotiatedProto, ValidatedEndpoint,
    connect_pinned_stream_with_options,
};

const MAX_POOLED_CLUSTERS: usize = 64;
const MAX_IDLE_H1_PER_CLUSTER: usize = 8;
const MAX_K8S_JSON_BYTES: usize = 4 * 1024 * 1024;
const EKS_TOKEN_CACHE_TTL: Duration = Duration::from_secs(45);

/// Parameters constructing an [`EksStsAuth`] bound to a shared [`AwsCredentialProvider`].
#[derive(Clone)]
pub struct EksStsAuthConfig {
    pub workspace_id: WorkspaceId,
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub aws_region: String,
    pub assume_role_arn: Option<String>,
    pub external_id: Option<String>,
    pub aws_cfg: AwsEnvConfig,
    pub aws_provider: Arc<AwsCredentialProvider>,
}

/// Live AWS EKS STS (`k8s-aws-v1.`) bearer token generator with 45s TTL cache and optional `AssumeRole`.
#[derive(Clone, Debug)]
pub struct EksStsAuth {
    pub workspace_id: WorkspaceId,
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub aws_region: String,
    pub assume_role_arn: Option<String>,
    pub external_id: Option<String>,
    pub aws_cfg: AwsEnvConfig,
    aws_provider: Arc<AwsCredentialProvider>,
    cache: Arc<tokio::sync::Mutex<Option<(SecretString, Instant)>>>,
}

impl EksStsAuth {
    pub fn new(cfg: EksStsAuthConfig) -> Self {
        Self {
            workspace_id: cfg.workspace_id,
            cluster_id: cfg.cluster_id,
            cluster_name: cfg.cluster_name,
            aws_region: cfg.aws_region,
            assume_role_arn: cfg.assume_role_arn,
            external_id: cfg.external_id,
            aws_cfg: cfg.aws_cfg,
            aws_provider: cfg.aws_provider,
            cache: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub async fn bearer_token(&self) -> Result<SecretString, AppError> {
        {
            let guard = self.cache.lock().await;
            if let Some((ref tok, exp)) = *guard
                && Instant::now() < exp
            {
                return Ok(tok.clone());
            }
        }

        let effective = if let Some(ref role_arn) = self.assume_role_arn {
            let sts = StsClient::for_region(
                Arc::clone(&self.aws_provider),
                &self.aws_region,
                &self.aws_cfg,
            )
            .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()))?;
            let ws_tag = URL_SAFE_NO_PAD.encode(self.workspace_id.as_uuid().as_bytes());
            let cid_tag = URL_SAFE_NO_PAD.encode(self.cluster_id.as_uuid().as_bytes());
            let sess = format!("k8sagents-{ws_tag}-{cid_tag}");
            sts.assume_role(role_arn, &sess, self.external_id.as_deref())
                .await
                .map_err(|err| AppError::new(ErrorCode::AgentUnreachable, err.to_string()))?
                .creds
        } else {
            self.aws_provider
                .resolve_credentials()
                .await
                .map_err(|err| AppError::new(ErrorCode::AgentUnreachable, err.to_string()))?
        };

        let token =
            generate_eks_token(&effective, &self.cluster_name, &self.aws_region, Utc::now())
                .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
        let mut guard = self.cache.lock().await;
        *guard = Some((token.clone(), Instant::now() + EKS_TOKEN_CACHE_TTL));
        Ok(token)
    }
}

/// Reusable HTTP/1.1 + HTTP/2 TLS transport for one `(ClusterId, endpoint_hash)`.
#[derive(Default)]
pub struct PooledHttpTransport {
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    h2: tokio::sync::Mutex<Option<http2::SendRequest<Full<Bytes>>>>,
    h1_idle: Mutex<Vec<http1::SendRequest<Full<Bytes>>>>,
}

impl core::fmt::Debug for PooledHttpTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PooledHttpTransport")
            .finish_non_exhaustive()
    }
}

pub(crate) struct PooledSendParams<'a> {
    pub endpoint: &'a ValidatedEndpoint,
    pub policy: K8sEndpointPolicy,
    pub allowed_private: &'a [IpCidr],
    pub creds: &'a KubeconfigCredentials,
    pub allow_insecure_tls: bool,
    pub connect_timeout: Duration,
    pub rpc_timeout: Duration,
}

impl PooledHttpTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn send_json_request(
        &self,
        params: PooledSendParams<'_>,
        req: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, Value), AppError> {
        let PooledSendParams {
            endpoint,
            policy,
            allowed_private,
            creds,
            allow_insecure_tls,
            connect_timeout,
            rpc_timeout,
        } = params;
        tokio::time::timeout(rpc_timeout, async move {
            // Fast path 1: existing multiplexed HTTP/2 connection
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            {
                let cached_h2 = {
                    let mut guard = self.h2.lock().await;
                    match guard.as_ref() {
                        Some(s) if !s.is_closed() => Some(s.clone()),
                        Some(_) => {
                            *guard = None;
                            None
                        }
                        None => None,
                    }
                };
                if let Some(mut sender) = cached_h2
                    && sender.ready().await.is_ok()
                {
                    match sender.send_request(req.clone()).await {
                        Ok(resp) => return read_limited_json_resp(resp).await,
                        Err(_) => {
                            *self.h2.lock().await = None;
                        }
                    }
                }
            }

            // Fast path 2: idle HTTP/1.1 keep-alive connection
            let cached_h1 = self.pop_live_h1();
            if let Some(mut sender) = cached_h1
                && sender.ready().await.is_ok()
            {
                match sender.send_request(req.clone()).await {
                    Ok(resp) => {
                        let out = read_limited_json_resp(resp).await?;
                        self.push_h1(sender);
                        return Ok(out);
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "reconnecting stale pooled k8s http1 socket");
                    }
                }
            }

            // Slow path: fresh pinned TCP + TLS + ALPN handshake
            let (stream, proto) = connect_pinned_stream_with_options(
                endpoint,
                policy,
                allowed_private,
                creds,
                allow_insecure_tls,
                true,
                connect_timeout,
            )
            .await?;

            match proto {
                #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
                NegotiatedProto::Http2 => {
                    let (mut sender, conn) =
                        http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                            .await
                            .map_err(|err| {
                                tracing::warn!(error = %err, "k8s http2 handshake failed");
                                AppError::new(
                                    ErrorCode::AgentUnreachable,
                                    "Kubernetes API HTTP/2 handshake failed",
                                )
                            })?;
                    tokio::spawn(async move {
                        if let Err(err) = conn.await {
                            tracing::debug!(error = %err, "k8s http2 pooled connection closed");
                        }
                    });
                    *self.h2.lock().await = Some(sender.clone());
                    let resp = sender.send_request(req).await.map_err(|err| {
                        tracing::warn!(error = %err, "k8s http2 request failed");
                        AppError::new(ErrorCode::AgentUnreachable, "Kubernetes API request failed")
                    })?;
                    read_limited_json_resp(resp).await
                }
                NegotiatedProto::Http1 => {
                    let (mut sender, conn) =
                        http1::handshake(TokioIo::new(stream))
                            .await
                            .map_err(|err| {
                                tracing::warn!(error = %err, "k8s http1 handshake failed");
                                AppError::new(
                                    ErrorCode::AgentUnreachable,
                                    "Kubernetes API HTTP/1.1 handshake failed",
                                )
                            })?;
                    tokio::spawn(async move {
                        if let Err(err) = conn.await {
                            tracing::debug!(error = %err, "k8s http1 pooled connection closed");
                        }
                    });
                    let resp = sender.send_request(req).await.map_err(|err| {
                        tracing::warn!(error = %err, "k8s http1 request failed");
                        AppError::new(ErrorCode::AgentUnreachable, "Kubernetes API request failed")
                    })?;
                    let out = read_limited_json_resp(resp).await?;
                    self.push_h1(sender);
                    Ok(out)
                }
            }
        })
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "Kubernetes API request exceeded 5s deadline",
            )
        })?
    }

    fn pop_live_h1(&self) -> Option<http1::SendRequest<Full<Bytes>>> {
        let mut guard = self
            .h1_idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Some(sender) = guard.pop() {
            if !sender.is_closed() {
                return Some(sender);
            }
        }
        None
    }

    fn push_h1(&self, sender: http1::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let mut guard = self
            .h1_idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() < MAX_IDLE_H1_PER_CLUSTER {
            guard.push(sender);
        }
    }
}

async fn read_limited_json_resp(
    resp: hyper::Response<hyper::body::Incoming>,
) -> Result<(StatusCode, Value), AppError> {
    let status = resp.status();
    let collected = Limited::new(resp.into_body(), MAX_K8S_JSON_BYTES)
        .collect()
        .await
        .map_err(|err| {
            if err.is::<LengthLimitError>() {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "Kubernetes API response exceeded 4 MiB safety limit",
                )
            } else {
                tracing::warn!(error = %err, "k8s response body read failed");
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "Kubernetes API response read failed",
                )
            }
        })?;
    let bytes = collected.to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status, json))
}

struct PoolEntry {
    transport: Arc<PooledHttpTransport>,
    eks_auth: Option<Arc<EksStsAuth>>,
    last_used: u64,
}

/// Bounded (`<= 64` clusters) transport + EKS auth pool keyed by `(ClusterId, endpoint_hash)` on `AppState`.
#[derive(Default)]
pub struct K8sClientPool {
    entries: Mutex<HashMap<(ClusterId, u64), PoolEntry>>,
    seq: AtomicU64,
}

impl K8sClientPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_create_transport(
        &self,
        cluster_id: ClusterId,
        endpoint_hash: u64,
    ) -> Arc<PooledHttpTransport> {
        self.get_or_create_cluster_bundle(cluster_id, endpoint_hash, None)
            .0
    }

    pub fn get_or_create_cluster_bundle(
        &self,
        cluster_id: ClusterId,
        endpoint_hash: u64,
        eks_cfg: Option<EksStsAuthConfig>,
    ) -> (Arc<PooledHttpTransport>, Option<Arc<EksStsAuth>>) {
        let tick = self.seq.fetch_add(1, Ordering::Relaxed);
        let key = (cluster_id, endpoint_hash);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = guard.get_mut(&key) {
            entry.last_used = tick;
            if entry.eks_auth.is_none()
                && let Some(cfg) = eks_cfg
            {
                entry.eks_auth = Some(Arc::new(EksStsAuth::new(cfg)));
            }
            return (Arc::clone(&entry.transport), entry.eks_auth.clone());
        }
        if guard.len() >= MAX_POOLED_CLUSTERS
            && let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| *k)
        {
            guard.remove(&evict_key);
        }
        let transport = Arc::new(PooledHttpTransport::new());
        let eks_auth = eks_cfg.map(|cfg| Arc::new(EksStsAuth::new(cfg)));
        guard.insert(
            key,
            PoolEntry {
                transport: Arc::clone(&transport),
                eks_auth: eks_auth.clone(),
                last_used: tick,
            },
        );
        (transport, eks_auth)
    }

    pub fn evict_cluster(&self, cluster_id: ClusterId) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|(cid, _), _| *cid != cluster_id);
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Inputs hashed to key pooled HTTP/1+HTTP/2 TLS transports per `(ClusterId, endpoint_hash)`.
pub struct EndpointHashKey<'a> {
    pub api_endpoint: &'a str,
    pub auth_mode: &'a str,
    pub connection_mode: &'a str,
    pub relay_node_id: Option<&'a str>,
    pub eks_cluster_name: Option<&'a str>,
    pub aws_region: Option<&'a str>,
    pub assume_role_arn: Option<&'a str>,
    pub external_id: Option<&'a str>,
    pub kubeconfig_bytes: Option<&'a [u8]>,
    pub allow_insecure_tls: bool,
}

/// Computes a deterministic hash over cluster endpoint, auth config, credentials bytes, and security flags.
pub fn compute_cluster_endpoint_hash(key: &EndpointHashKey<'_>) -> u64 {
    let mut h = Sha256::new();
    for s in [
        key.api_endpoint,
        key.auth_mode,
        key.connection_mode,
        key.relay_node_id.unwrap_or(""),
        key.eks_cluster_name.unwrap_or(""),
        key.aws_region.unwrap_or(""),
        key.assume_role_arn.unwrap_or(""),
        key.external_id.unwrap_or(""),
    ] {
        h.update(s.as_bytes());
        h.update([0]);
    }
    if let Some(kb) = key.kubeconfig_bytes {
        h.update(kb);
    }
    h.update([u8::from(key.allow_insecure_tls)]);
    let digest = h.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}
