//! Agent-tunnel Kubernetes API NAT relay transport (`AgentCommand::K8sApiProxy`) supporting
//! explicit kubeconfig, in-cluster ServiceAccount, and Stage 10 `host_local_kubeconfig` modes.

#![forbid(unsafe_code)]

use std::io::{Cursor, Read as _};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, ErrorCode, K8sApiProxyRequest, MAX_K8S_PROXY_REQUEST_BODY_BYTES,
    NodeId, WorkspaceId,
};
use flate2::read::GzDecoder;
use http::{Method, StatusCode};
use secrecy::ExposeSecret;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::inventory::TunnelHub;
use crate::workloads::k8s_client::{KubeconfigCredentials, ValidatedEndpoint};
use crate::workloads::k8s_pool::EksStsAuth;

const MAX_K8S_RELAY_INFLATED_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const K8S_IN_CLUSTER_API_URL: &str = "https://kubernetes.default.svc"; // hardcode-allow: fixed Kubernetes in-cluster ServiceAccount API DNS URI

/// Authentication strategy applied on the edge agent for `agent_tunnel` Kubernetes relay calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRelayAuthMode {
    Explicit,
    InClusterSa,
    HostLocalKubeconfig,
}

/// Inputs required to forward a single Kubernetes API HTTP request over an edge agent tunnel.
pub(crate) struct TunnelRelayRequestParams<'a> {
    pub endpoint: &'a ValidatedEndpoint,
    pub creds: &'a KubeconfigCredentials,
    pub eks_auth: Option<&'a EksStsAuth>,
    pub tunnel_hub: &'a TunnelHub,
    pub workspace_id: WorkspaceId,
    pub relay_node_id: NodeId,
    pub relay_auth_mode: TunnelRelayAuthMode,
    pub rpc_timeout: Duration,
}

/// Forwards a Kubernetes REST API call via `AgentCommand::K8sApiProxy` with bounded 4 MiB gzip inflation.
pub(crate) async fn send_tunnel_relay_request(
    params: TunnelRelayRequestParams<'_>,
    method: Method,
    path_and_query: &str,
    content_type: Option<&str>,
    body: Option<Vec<u8>>,
) -> Result<(StatusCode, Value), AppError> {
    let full_path = format!("{}{}", params.endpoint.base_path, path_and_query);
    let body_b64 = match body {
        Some(bytes) if !bytes.is_empty() => {
            if bytes.len() > MAX_K8S_PROXY_REQUEST_BODY_BYTES {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "Kubernetes API request body exceeds 512 KiB tunnel proxy limit",
                ));
            }
            Some(B64.encode(&bytes))
        }
        _ => None,
    };
    let use_in_cluster_sa = params.relay_auth_mode == TunnelRelayAuthMode::InClusterSa;
    let use_host_local_kubeconfig =
        params.relay_auth_mode == TunnelRelayAuthMode::HostLocalKubeconfig;
    let ca_pem = if use_host_local_kubeconfig {
        None
    } else {
        params
            .creds
            .ca_pem
            .as_deref()
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| AppError::new(ErrorCode::InvalidInput, "ca_pem is not valid UTF-8"))?
            .map(str::to_owned)
    };
    let (bearer_token, client_cert_pem, client_key_pem) =
        if use_in_cluster_sa || use_host_local_kubeconfig {
            (None, None, None)
        } else {
            let token = if let Some(eks) = params.eks_auth {
                Some(Zeroizing::new(
                    eks.bearer_token().await?.expose_secret().to_owned(),
                ))
            } else {
                params
                    .creds
                    .bearer_token
                    .as_ref()
                    .map(|t| Zeroizing::new(t.expose_secret().to_owned()))
            };
            let cert = params
                .creds
                .client_cert_pem
                .as_deref()
                .map(std::str::from_utf8)
                .transpose()
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "client_cert_pem is not valid UTF-8",
                    )
                })?
                .map(str::to_owned);
            let key = params
                .creds
                .client_key_pem
                .as_ref()
                .map(|k| std::str::from_utf8(k.as_slice()))
                .transpose()
                .map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "client_key_pem is not valid UTF-8")
                })?
                .map(|s| Zeroizing::new(s.to_owned()));
            (token, cert, key)
        };
    let api_server_url = if use_host_local_kubeconfig || params.endpoint.authority.is_empty() {
        String::new()
    } else {
        format!(
            "{}://{}",
            if params.endpoint.scheme_https {
                "https"
            } else {
                "http"
            },
            params.endpoint.authority
        )
    };
    let proxy_req = K8sApiProxyRequest {
        method: method.as_str().to_owned(),
        path_and_query: full_path,
        content_type: content_type.map(str::to_owned),
        accept: Some("application/json".to_owned()),
        body_b64,
        api_server_url,
        ca_pem,
        bearer_token,
        client_cert_pem,
        client_key_pem,
        use_in_cluster_sa,
        use_host_local_kubeconfig,
    };
    let resp = params
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            params.workspace_id,
            params.relay_node_id,
            AgentCommand::K8sApiProxy(proxy_req),
            params.rpc_timeout,
        )
        .await?;
    let proxy_resp = match resp {
        AgentResponse::K8sApiProxied(p) => p,
        AgentResponse::Error { code, message } => return Err(AppError::new(code, message)),
        other => {
            tracing::warn!(?other, "unexpected agent response variant for K8sApiProxy");
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "agent returned unexpected response for Kubernetes API proxy",
            ));
        }
    };
    proxy_resp.validate().map_err(AppError::from)?;
    let decoded = if proxy_resp.body_b64.is_empty() {
        Vec::new()
    } else {
        B64.decode(&proxy_resp.body_b64).map_err(|_| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                "invalid base64 payload from Kubernetes tunnel relay",
            )
        })?
    };
    let raw_json_bytes = if proxy_resp.is_gzip && !decoded.is_empty() {
        let mut decoder =
            GzDecoder::new(Cursor::new(decoded)).take(MAX_K8S_RELAY_INFLATED_BYTES as u64 + 1);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("failed to inflate gzipped Kubernetes proxy response: {err}"),
            )
        })?;
        if out.len() > MAX_K8S_RELAY_INFLATED_BYTES {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "Kubernetes tunnel relay gzip response exceeded 4 MiB safety limit",
            ));
        }
        out
    } else {
        decoded
    };
    let status = StatusCode::from_u16(proxy_resp.status).map_err(|_| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "invalid HTTP status from Kubernetes tunnel relay",
        )
    })?;
    let val = serde_json::from_slice(&raw_json_bytes).unwrap_or(Value::Null);
    Ok((status, val))
}
