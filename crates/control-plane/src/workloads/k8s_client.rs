//! Direct LAN / EKS Kubernetes HTTP/WS client enforcing SSRF pinning, TLS policy, pooled connections, and `5s` RPC deadlines.

use core::fmt;
use std::io::{Cursor, Read as _};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use common::ssrf::{IpCidr, is_blocked_domain, is_in_cluster_k8s_host};
use common::{
    AgentCommand, AgentResponse, ErrorCode, K8sApiProxyRequest, MAX_K8S_PROXY_REQUEST_BODY_BYTES,
    NodeId, WorkspaceId,
};
use flate2::read::GzDecoder;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

use crate::error::AppError;
use crate::inventory::TunnelHub;
use crate::workloads::k8s_pool::{EksStsAuth, PooledHttpTransport, PooledSendParams};
use crate::workloads::yaml_subset::parse_yaml_or_json;

pub const K8S_RPC_TIMEOUT: Duration = Duration::from_secs(5);
pub const K8S_RELAY_RPC_TIMEOUT: Duration = Duration::from_secs(10);
pub const K8S_RELAY_MUTATION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_K8S_RELAY_INFLATED_BYTES: usize = 4 * 1024 * 1024;
const K8S_IN_CLUSTER_API_URL: &str = "https://kubernetes.default.svc"; // hardcode-allow: fixed Kubernetes in-cluster ServiceAccount API DNS URI

/// Authentication strategy applied on the edge agent for `agent_tunnel` Kubernetes relay calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRelayAuthMode {
    Explicit,
    InClusterSa,
    HostLocalKubeconfig,
}

#[derive(Clone)]
enum K8sTransportMode {
    Direct(Arc<PooledHttpTransport>),
    TunnelRelay {
        tunnel_hub: Arc<TunnelHub>,
        workspace_id: WorkspaceId,
        relay_node_id: NodeId,
        relay_auth_mode: TunnelRelayAuthMode,
    },
}

impl fmt::Debug for K8sTransportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct(_) => f.write_str("Direct"),
            Self::TunnelRelay {
                workspace_id,
                relay_node_id,
                relay_auth_mode,
                ..
            } => f
                .debug_struct("TunnelRelay")
                .field("workspace_id", workspace_id)
                .field("relay_node_id", relay_node_id)
                .field("relay_auth_mode", relay_auth_mode)
                .finish(),
        }
    }
}

/// Query parameters for Kubernetes pod log streaming (`GET .../pods/{pod}/log`).
#[derive(Debug, Clone, Copy)]
pub struct K8sPodLogOptions<'a> {
    pub container: Option<&'a str>,
    pub tail_lines: u16,
    pub follow: bool,
    pub previous: bool,
    pub timestamps: bool,
}

/// DNS-pinned Kubernetes API client supporting pooled HTTP/1+HTTP/2 TLS reuse, live EKS STS auth, and agent tunnel NAT relay.
#[derive(Clone, Debug)]
pub struct K8sClient {
    endpoint: ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    allowed_private_cidrs: Arc<[IpCidr]>,
    creds: Arc<KubeconfigCredentials>,
    allow_insecure_tls: bool,
    eks_auth: Option<Arc<EksStsAuth>>,
    transport_mode: K8sTransportMode,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl K8sClient {
    pub fn from_kubeconfig_bytes(
        api_endpoint: Option<&str>,
        kubeconfig_bytes: Option<&[u8]>,
        policy: K8sEndpointPolicy,
    ) -> Result<Self, AppError> {
        Self::from_cluster_spec(
            api_endpoint,
            kubeconfig_bytes,
            policy,
            &[],
            false,
            None,
            None,
        )
    }

    pub fn from_cluster_spec(
        api_endpoint: Option<&str>,
        kubeconfig_bytes: Option<&[u8]>,
        policy: K8sEndpointPolicy,
        allowed_private_cidrs: &[IpCidr],
        allow_insecure_tls: bool,
        eks_auth: Option<Arc<EksStsAuth>>,
        pooled_transport: Option<Arc<PooledHttpTransport>>,
    ) -> Result<Self, AppError> {
        let creds = match kubeconfig_bytes {
            Some(bytes) if !bytes.is_empty() => KubeconfigCredentials::parse_bytes(bytes)?,
            _ => KubeconfigCredentials::default(),
        };
        if creds.insecure_skip_tls_verify && !allow_insecure_tls {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "kubeconfig insecure-skip-tls-verify is disallowed (ALLOW_INSECURE_K8S_TLS=false)",
            ));
        }
        let raw_ep = api_endpoint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(creds.parsed_server.as_deref())
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "Kubernetes cluster requires api_endpoint or kubeconfig server",
                )
            })?;
        let endpoint = validate_api_endpoint_with_cidrs(raw_ep, policy, allowed_private_cidrs)?;
        Ok(Self {
            endpoint,
            policy,
            allowed_private_cidrs: Arc::from(allowed_private_cidrs),
            creds: Arc::new(creds),
            allow_insecure_tls,
            eks_auth,
            transport_mode: K8sTransportMode::Direct(
                pooled_transport.unwrap_or_else(|| Arc::new(PooledHttpTransport::new())),
            ),
            connect_timeout: K8S_CONNECT_TIMEOUT,
            rpc_timeout: K8S_RPC_TIMEOUT,
        })
    }

    /// Constructs a tunnel NAT-relayed Kubernetes API client forwarding requests over `AgentCommand::K8sApiProxy`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_tunnel_relay_spec(
        api_endpoint: Option<&str>,
        kubeconfig_bytes: Option<&[u8]>,
        policy: K8sEndpointPolicy,
        allowed_private_cidrs: &[IpCidr],
        eks_auth: Option<Arc<EksStsAuth>>,
        tunnel_hub: Arc<TunnelHub>,
        workspace_id: WorkspaceId,
        relay_node_id: NodeId,
        relay_auth_mode: TunnelRelayAuthMode,
    ) -> Result<Self, AppError> {
        let creds = match kubeconfig_bytes {
            Some(bytes) if !bytes.is_empty() => KubeconfigCredentials::parse_bytes(bytes)?,
            _ => KubeconfigCredentials::default(),
        };
        if creds.insecure_skip_tls_verify {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "kubeconfig insecure-skip-tls-verify is disallowed in agent_tunnel mode",
            ));
        }
        let default_in_cluster = match relay_auth_mode {
            TunnelRelayAuthMode::InClusterSa => Some(K8S_IN_CLUSTER_API_URL),
            TunnelRelayAuthMode::Explicit | TunnelRelayAuthMode::HostLocalKubeconfig => None,
        };
        let raw_ep_opt = api_endpoint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(creds.parsed_server.as_deref())
            .or(default_in_cluster);
        let endpoint = match (raw_ep_opt, relay_auth_mode) {
            (Some(raw_ep), _) => {
                validate_api_endpoint_for_mode(raw_ep, policy, allowed_private_cidrs, 6443, true)?
            }
            (None, TunnelRelayAuthMode::HostLocalKubeconfig) => ValidatedEndpoint {
                scheme_https: true,
                host: String::new(),
                port: 6443,
                base_path: String::new(),
                authority: String::new(),
            },
            (None, _) => {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "Kubernetes cluster requires api_endpoint or kubeconfig server",
                ));
            }
        };
        Ok(Self {
            endpoint,
            policy,
            allowed_private_cidrs: Arc::from(allowed_private_cidrs),
            creds: Arc::new(creds),
            allow_insecure_tls: false,
            eks_auth,
            transport_mode: K8sTransportMode::TunnelRelay {
                tunnel_hub,
                workspace_id,
                relay_node_id,
                relay_auth_mode,
            },
            connect_timeout: K8S_CONNECT_TIMEOUT,
            rpc_timeout: K8S_RELAY_RPC_TIMEOUT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn new_insecure_http_for_test(
        api_endpoint: &str,
        bearer_token: Option<&str>,
    ) -> Result<Self, AppError> {
        let policy = K8sEndpointPolicy::TestAllowLoopbackHttp;
        let endpoint = validate_api_endpoint(api_endpoint, policy)?;
        let creds = KubeconfigCredentials {
            bearer_token: bearer_token.map(|t| SecretString::from(t.to_owned())),
            ..Default::default()
        };
        Ok(Self {
            endpoint,
            policy,
            allowed_private_cidrs: Arc::from([]),
            creds: Arc::new(creds),
            allow_insecure_tls: false,
            eks_auth: None,
            transport_mode: K8sTransportMode::Direct(Arc::new(PooledHttpTransport::new())),
            connect_timeout: K8S_CONNECT_TIMEOUT,
            rpc_timeout: K8S_RPC_TIMEOUT,
        })
    }

    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, rpc_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.rpc_timeout = rpc_timeout;
        self
    }

    #[must_use]
    pub fn with_mutation_timeout(mut self) -> Self {
        self.rpc_timeout = self.rpc_timeout.max(K8S_RELAY_MUTATION_TIMEOUT);
        self
    }

    pub const fn is_tunnel_relay(&self) -> bool {
        matches!(self.transport_mode, K8sTransportMode::TunnelRelay { .. })
    }

    async fn resolve_auth_header(&self) -> Result<Option<HeaderValue>, AppError> {
        if let Some(ref eks) = self.eks_auth {
            let tok = eks.bearer_token().await?;
            let mut val = Zeroizing::new(format!("Bearer {}", tok.expose_secret()));
            let hdr = HeaderValue::from_str(&val)
                .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid EKS bearer token"))?;
            val.zeroize();
            return Ok(Some(hdr));
        }
        if let Some(ref tok) = self.creds.bearer_token {
            let mut val = Zeroizing::new(format!("Bearer {}", tok.expose_secret()));
            let hdr = HeaderValue::from_str(&val).map_err(|_| {
                AppError::new(ErrorCode::InvalidInput, "invalid Kubernetes bearer token")
            })?;
            val.zeroize();
            return Ok(Some(hdr));
        }
        Ok(None)
    }

    async fn build_http_request(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<Request<Full<Bytes>>, AppError> {
        let full_path = format!("{}{}", self.endpoint.base_path, path_and_query);
        let mut builder = Request::builder()
            .method(method)
            .uri(&full_path)
            .header(http::header::HOST, &self.endpoint.authority)
            .header(http::header::ACCEPT, "application/json");
        if let Some(ct) = content_type {
            builder = builder.header(http::header::CONTENT_TYPE, ct);
        }
        if let Some(auth_hdr) = self.resolve_auth_header().await? {
            builder = builder.header(http::header::AUTHORIZATION, auth_hdr);
        }
        builder
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid Kubernetes request URI"))
    }

    pub async fn request_json(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Value), AppError> {
        match &self.transport_mode {
            K8sTransportMode::Direct(transport) => {
                let req = self
                    .build_http_request(method, path_and_query, content_type, body)
                    .await?;
                transport
                    .send_json_request(
                        PooledSendParams {
                            endpoint: &self.endpoint,
                            policy: self.policy,
                            allowed_private: &self.allowed_private_cidrs,
                            creds: &self.creds,
                            allow_insecure_tls: self.allow_insecure_tls,
                            connect_timeout: self.connect_timeout,
                            rpc_timeout: self.rpc_timeout,
                        },
                        req,
                    )
                    .await
            }
            K8sTransportMode::TunnelRelay {
                tunnel_hub,
                workspace_id,
                relay_node_id,
                relay_auth_mode,
            } => {
                self.send_tunnel_relay_request(
                    tunnel_hub,
                    *workspace_id,
                    *relay_node_id,
                    *relay_auth_mode,
                    method,
                    path_and_query,
                    content_type,
                    body,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_tunnel_relay_request(
        &self,
        tunnel_hub: &TunnelHub,
        workspace_id: WorkspaceId,
        relay_node_id: NodeId,
        relay_auth_mode: TunnelRelayAuthMode,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Value), AppError> {
        let full_path = format!("{}{}", self.endpoint.base_path, path_and_query);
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
        let use_in_cluster_sa = relay_auth_mode == TunnelRelayAuthMode::InClusterSa;
        let use_host_local_kubeconfig = relay_auth_mode == TunnelRelayAuthMode::HostLocalKubeconfig;
        let ca_pem = if use_host_local_kubeconfig {
            None
        } else {
            self.creds
                .ca_pem
                .as_deref()
                .map(|b| std::str::from_utf8(b))
                .transpose()
                .map_err(|_| AppError::new(ErrorCode::InvalidInput, "ca_pem is not valid UTF-8"))?
                .map(str::to_owned)
        };
        let (bearer_token, client_cert_pem, client_key_pem) =
            if use_in_cluster_sa || use_host_local_kubeconfig {
                (None, None, None)
            } else {
                let token = if let Some(ref eks) = self.eks_auth {
                    Some(Zeroizing::new(
                        eks.bearer_token().await?.expose_secret().to_owned(),
                    ))
                } else {
                    self.creds
                        .bearer_token
                        .as_ref()
                        .map(|t| Zeroizing::new(t.expose_secret().to_owned()))
                };
                let cert = self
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
                let key = self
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
        let api_server_url = if use_host_local_kubeconfig || self.endpoint.authority.is_empty() {
            String::new()
        } else {
            format!(
                "{}://{}",
                if self.endpoint.scheme_https {
                    "https"
                } else {
                    "http"
                },
                self.endpoint.authority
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
        let resp = tunnel_hub
            .dispatch_rpc_in_workspace(
                workspace_id,
                relay_node_id,
                AgentCommand::K8sApiProxy(proxy_req),
                self.rpc_timeout,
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

    pub async fn probe_version(&self) -> Result<String, AppError> {
        let (status, val) = self
            .request_json(Method::GET, "/version", None, None)
            .await?;
        if !status.is_success() {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("Kubernetes /version returned HTTP {}", status.as_u16()),
            ));
        }
        Ok(val
            .get("gitVersion")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned())
    }

    pub async fn open_log_stream(
        &self,
        ns: &str,
        pod: &str,
        container: Option<&str>,
        tail_lines: u16,
        follow: bool,
        cancel: CancellationToken,
    ) -> Result<Incoming, AppError> {
        self.open_log_stream_with_opts(
            ns,
            pod,
            K8sPodLogOptions {
                container,
                tail_lines,
                follow,
                previous: false,
                timestamps: true,
            },
            cancel,
        )
        .await
    }

    pub async fn open_log_stream_with_opts(
        &self,
        ns: &str,
        pod: &str,
        opts: K8sPodLogOptions<'_>,
        cancel: CancellationToken,
    ) -> Result<Incoming, AppError> {
        if self.is_tunnel_relay() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "pod log streaming over agent_tunnel is not yet available for this cluster",
            ));
        }
        let mut pq = format!(
            "/api/v1/namespaces/{ns}/pods/{pod}/log?follow={}&tailLines={}&timestamps={}",
            opts.follow, opts.tail_lines, opts.timestamps
        );
        if opts.previous {
            pq.push_str("&previous=true");
        }
        if let Some(c) = opts.container {
            pq.push_str(&format!("&container={c}"));
        }
        let req = self
            .build_http_request(Method::GET, &pq, None, None)
            .await?;
        let (stream, _) = connect_pinned_stream_with_options(
            &self.endpoint,
            self.policy,
            &self.allowed_private_cidrs,
            &self.creds,
            self.allow_insecure_tls,
            false,
            self.connect_timeout,
        )
        .await?;
        let conn_cancel = cancel.clone();

        let resp = tokio::time::timeout(self.rpc_timeout, async move {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::AgentUnreachable,
                        "Kubernetes log handshake failed",
                    )
                })?;
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    () = conn_cancel.cancelled() => {}
                    res = conn => {
                        if let Err(err) = res {
                            tracing::debug!(error = %err, "k8s log connection closed");
                        }
                    }
                }
            });
            sender.send_request(req).await.map_err(|_| {
                AppError::new(ErrorCode::AgentUnreachable, "Kubernetes log request failed")
            })
        })
        .await
        .map_err(|_| {
            cancel.cancel();
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "Kubernetes log stream timed out awaiting headers",
            )
        })??;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            cancel.cancel();
            return Err(AppError::new(ErrorCode::NotFound, "pod not found"));
        }
        if !status.is_success() {
            cancel.cancel();
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("Kubernetes log API returned HTTP {}", status.as_u16()),
            ));
        }
        Ok(resp.into_body())
    }

    pub async fn open_exec_ws(
        &self,
        ns: &str,
        pod: &str,
        container: Option<&str>,
        cmd: &[String],
    ) -> Result<WebSocketStream<PinnedStream>, AppError> {
        if self.is_tunnel_relay() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "pod exec streaming over agent_tunnel is not yet available for this cluster",
            ));
        }
        let ws_scheme = if self.endpoint.scheme_https {
            "wss"
        } else {
            "ws"
        };
        let mut uri = format!(
            "{ws_scheme}://{}{}/api/v1/namespaces/{ns}/pods/{pod}/exec?stdin=true&stdout=true&stderr=true&tty=true",
            self.endpoint.authority, self.endpoint.base_path
        );
        if let Some(c) = container {
            uri.push_str("&container=");
            uri.push_str(&url::form_urlencoded::byte_serialize(c.as_bytes()).collect::<String>());
        }
        for arg in cmd {
            uri.push_str("&command=");
            uri.push_str(&url::form_urlencoded::byte_serialize(arg.as_bytes()).collect::<String>());
        }

        let mut req =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(uri)
                .map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "invalid Kubernetes exec WS URI")
                })?;
        req.headers_mut().insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v4.channel.k8s.io"),
        );
        if let Some(auth_hdr) = self.resolve_auth_header().await? {
            req.headers_mut()
                .insert(http::header::AUTHORIZATION, auth_hdr);
        }

        let (stream, _) = connect_pinned_stream_with_options(
            &self.endpoint,
            self.policy,
            &self.allowed_private_cidrs,
            &self.creds,
            self.allow_insecure_tls,
            false,
            self.connect_timeout,
        )
        .await?;
        let (ws, _) = tokio::time::timeout(
            self.rpc_timeout,
            tokio_tungstenite::client_async(req, stream),
        )
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "Kubernetes pod exec handshake timed out",
            )
        })?
        .map_err(|err| {
            tracing::warn!(error = %err, "k8s pod exec WS handshake failed");
            AppError::new(
                ErrorCode::AgentUnreachable,
                "Kubernetes pod exec WS connection failed",
            )
        })?;
        Ok(ws)
    }
}

pub const K8S_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
pub const ALLOWED_K8S_API_PORTS: &[u16] = &[443, 6443, 8443, 10443];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum K8sEndpointPolicy {
    #[default]
    StrictProduction,
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    TestAllowLoopbackHttp,
}

impl K8sEndpointPolicy {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn allow_loopback_http_for_test() -> Self {
        Self::TestAllowLoopbackHttp
    }

    pub(crate) const fn allow_insecure_http(self) -> bool {
        match self {
            Self::StrictProduction => false,
            #[cfg(any(test, feature = "test-support"))]
            Self::TestAllowLoopbackHttp => true,
        }
    }

    pub(crate) const fn allow_loopback(self) -> bool {
        match self {
            Self::StrictProduction => false,
            #[cfg(any(test, feature = "test-support"))]
            Self::TestAllowLoopbackHttp => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    pub scheme_https: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub authority: String,
}

/// Returns `true` when `ip` is blocked by SSRF policy (`fd00:ec2::254`, ULA, NAT64, CGNAT, IMDS, unapproved RFC1918).
pub fn is_ssrf_blocked_ip(ip: IpAddr, allow_loopback_for_test: bool) -> bool {
    is_ssrf_blocked_ip_with_cidrs(ip, allow_loopback_for_test, &[])
}

/// Checks SSRF IP policy honoring configured `ALLOW_PRIVATE_K8S_CIDRS` for RFC1918 LAN clusters.
pub fn is_ssrf_blocked_ip_with_cidrs(
    ip: IpAddr,
    allow_loopback_for_test: bool,
    allowed_private: &[IpCidr],
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if allow_loopback_for_test {
        return common::ssrf::is_ssrf_blocked_ip_allowing_loopback_for_test(ip, allowed_private);
    }
    let _ = allow_loopback_for_test;
    common::ssrf::is_ssrf_blocked_ip(ip, allowed_private)
}

/// Validates a Kubernetes cluster API URL against scheme, port allowlist, query, and SSRF rules.
pub fn validate_api_endpoint(
    raw: &str,
    policy: K8sEndpointPolicy,
) -> Result<ValidatedEndpoint, AppError> {
    validate_api_endpoint_with_cidrs(raw, policy, &[])
}

/// Validates a Kubernetes cluster API URL honoring configured `ALLOW_PRIVATE_K8S_CIDRS`.
pub fn validate_api_endpoint_with_cidrs(
    raw: &str,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
) -> Result<ValidatedEndpoint, AppError> {
    validate_api_endpoint_with_default_port(raw, policy, allowed_private, 6443)
}

/// Validates a Kubernetes cluster API URL with explicit default HTTPS port (`6443` kubeadm, `443` EKS).
pub fn validate_api_endpoint_with_default_port(
    raw: &str,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
    default_https_port: u16,
) -> Result<ValidatedEndpoint, AppError> {
    validate_api_endpoint_for_mode(raw, policy, allowed_private, default_https_port, false)
}

/// Validates a Kubernetes cluster API URL, allowing `https://kubernetes.default.svc(.cluster.local)` (`:443`/`:6443`) ONLY when `allow_in_cluster_k8s` is `true` (`agent_tunnel` mode).
pub fn validate_api_endpoint_for_mode(
    raw: &str,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
    default_https_port: u16,
    allow_in_cluster_k8s: bool,
) -> Result<ValidatedEndpoint, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint must be between 1 and 1024 characters",
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "api_endpoint is not a valid URL"))?;
    let scheme_https = match parsed.scheme() {
        "https" => true,
        "http" if policy.allow_insecure_http() => false,
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "api_endpoint must use https://",
            ));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint must not contain URL credentials",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint must not contain query strings or fragments",
        ));
    }
    let Some(host_parsed) = parsed.host() else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint missing host",
        ));
    };
    let in_cluster_k8s_dom = match &host_parsed {
        Host::Domain(dom) => allow_in_cluster_k8s && is_in_cluster_k8s_host(dom),
        _ => false,
    };
    let port = parsed.port().unwrap_or(if scheme_https {
        if in_cluster_k8s_dom {
            443
        } else {
            default_https_port
        }
    } else {
        80
    });
    if port == 0 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint port must be in 1..=65535",
        ));
    }
    let is_loopback_target = match host_parsed {
        Host::Domain(dom) => {
            let l = dom.trim_end_matches('.').to_ascii_lowercase();
            l == "localhost" || l.ends_with(".localhost")
        }
        Host::Ipv4(v4) => v4.is_loopback(),
        Host::Ipv6(v6) => v6.is_loopback(),
    };
    if in_cluster_k8s_dom {
        if port != 443 && port != 6443 {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "in-cluster Kubernetes endpoint port must be 443 or 6443",
            ));
        }
    } else if !(ALLOWED_K8S_API_PORTS.contains(&port)
        || (policy.allow_loopback() && is_loopback_target))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "api_endpoint port must be one of 443, 6443, 8443, or 10443",
        ));
    }
    let host = match host_parsed {
        Host::Domain(dom) => {
            if !(in_cluster_k8s_dom || (policy.allow_loopback() && is_loopback_target))
                && is_blocked_domain(dom)
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "api_endpoint host is blocked by SSRF policy",
                ));
            }
            dom.to_owned()
        }
        Host::Ipv4(v4) => {
            if is_ssrf_blocked_ip_with_cidrs(
                IpAddr::V4(v4),
                policy.allow_loopback(),
                allowed_private,
            ) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "api_endpoint IP is blocked by SSRF policy",
                ));
            }
            v4.to_string()
        }
        Host::Ipv6(v6) => {
            if is_ssrf_blocked_ip_with_cidrs(
                IpAddr::V6(v6),
                policy.allow_loopback(),
                allowed_private,
            ) {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "api_endpoint IPv6 address is blocked by SSRF policy",
                ));
            }
            v6.to_string()
        }
    };
    let authority = match host_parsed {
        Host::Ipv6(_) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    };
    let base_path = parsed.path().trim_end_matches('/').to_owned();
    Ok(ValidatedEndpoint {
        scheme_https,
        host,
        port,
        base_path,
        authority,
    })
}

/// Resolves DNS hostnames upfront and pins validated non-SSRF [`SocketAddr`] targets.
pub async fn resolve_and_pin(
    endpoint: &ValidatedEndpoint,
    policy: K8sEndpointPolicy,
) -> Result<Vec<SocketAddr>, AppError> {
    resolve_and_pin_with_cidrs(endpoint, policy, &[]).await
}

/// Resolves DNS hostnames upfront and pins validated [`SocketAddr`] honoring `ALLOW_PRIVATE_K8S_CIDRS`.
pub async fn resolve_and_pin_with_cidrs(
    endpoint: &ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
) -> Result<Vec<SocketAddr>, AppError> {
    if let Ok(ip) = endpoint.host.parse::<IpAddr>() {
        if is_ssrf_blocked_ip_with_cidrs(ip, policy.allow_loopback(), allowed_private) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cluster endpoint IP is blocked by SSRF policy",
            ));
        }
        return Ok(vec![SocketAddr::new(ip, endpoint.port)]);
    }

    let lookup = tokio::time::timeout(
        K8S_CONNECT_TIMEOUT,
        tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| {
        AppError::new(
            ErrorCode::UpstreamTimeout,
            "DNS lookup for Kubernetes API endpoint timed out",
        )
    })?
    .map_err(|_| {
        AppError::new(
            ErrorCode::AgentUnreachable,
            "failed to resolve Kubernetes API hostname",
        )
    })?;

    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            "Kubernetes API hostname resolved to zero addresses",
        ));
    }
    for addr in &addrs {
        if is_ssrf_blocked_ip_with_cidrs(addr.ip(), policy.allow_loopback(), allowed_private) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "resolved cluster IP is blocked by SSRF policy",
            ));
        }
    }
    Ok(addrs)
}

#[derive(Clone, Default)]
pub struct KubeconfigCredentials {
    pub parsed_server: Option<String>,
    pub bearer_token: Option<SecretString>,
    pub ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Zeroizing<Vec<u8>>>,
    pub insecure_skip_tls_verify: bool,
}

impl fmt::Debug for KubeconfigCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeconfigCredentials")
            .field("parsed_server", &self.parsed_server)
            .field(
                "has_bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_ca_pem", &self.ca_pem.is_some())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field("insecure_skip_tls_verify", &self.insecure_skip_tls_verify)
            .finish()
    }
}

impl KubeconfigCredentials {
    /// Parses kubeconfig YAML/JSON or raw bearer token bytes without leaking secrets or touching disk paths.
    pub fn parse_bytes(raw_bytes: &[u8]) -> Result<Self, AppError> {
        let raw_str = std::str::from_utf8(raw_bytes).map_err(|_| {
            AppError::new(ErrorCode::InvalidInput, "kubeconfig must be valid UTF-8")
        })?;
        let trimmed = raw_str.trim();
        if trimmed.is_empty() {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "kubeconfig credentials must not be empty",
            ));
        }
        if !trimmed.contains('\n') && !trimmed.starts_with('{') && !trimmed.contains(':') {
            return Ok(Self {
                bearer_token: Some(SecretString::from(trimmed.to_owned())),
                ..Default::default()
            });
        }
        let doc = parse_yaml_or_json(trimmed)?;
        if let Some(tok) = doc.get("bearer_token").or_else(|| doc.get("token"))
            && let Some(tok_str) = tok.as_str()
        {
            let ca_pem = match doc
                .get("ca_cert_pem")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(pem) => {
                    common::validate_public_ca_pem_only(pem)?;
                    Some(pem.as_bytes().to_vec())
                }
                None => match doc
                    .get("certificate-authority-data")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(b64) => {
                        let decoded = B64.decode(b64).map_err(|_| {
                            AppError::new(
                                ErrorCode::InvalidInput,
                                "invalid base64 in certificate-authority-data",
                            )
                        })?;
                        let pem = std::str::from_utf8(&decoded).map_err(|_| {
                            AppError::new(
                                ErrorCode::InvalidInput,
                                "certificate-authority-data must be UTF-8 PEM",
                            )
                        })?;
                        common::validate_public_ca_pem_only(pem)?;
                        Some(decoded)
                    }
                    None => None,
                },
            };
            return Ok(Self {
                parsed_server: doc
                    .get("server")
                    .or_else(|| doc.get("api_endpoint"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                bearer_token: Some(SecretString::from(tok_str.trim().to_owned())),
                ca_pem,
                ..Default::default()
            });
        }

        let current_ctx = doc.get("current-context").and_then(Value::as_str);
        let ctx_entry = doc
            .get("contexts")
            .and_then(Value::as_array)
            .and_then(|arr| {
                current_ctx
                    .and_then(|name| {
                        arr.iter()
                            .find(|c| c.get("name").and_then(Value::as_str) == Some(name))
                    })
                    .or_else(|| arr.first())
            })
            .and_then(|c| c.get("context"));
        let cluster_name = ctx_entry
            .and_then(|c| c.get("cluster"))
            .and_then(Value::as_str);
        let user_name = ctx_entry
            .and_then(|c| c.get("user"))
            .and_then(Value::as_str);

        let cluster_obj = find_named_subobj(&doc, "clusters", "cluster", cluster_name);
        let user_obj = find_named_subobj(&doc, "users", "user", user_name);

        if let Some(c) = cluster_obj
            && c.get("certificate-authority").is_some()
        {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "kubeconfig file-path certificate-authority is disallowed; use certificate-authority-data",
            ));
        }
        if let Some(u) = user_obj {
            for forbidden in ["client-certificate", "client-key", "tokenFile", "exec"] {
                if u.get(forbidden).is_some() {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        format!("kubeconfig field '{forbidden}' is disallowed for security"),
                    ));
                }
            }
        }

        let parsed_server = cluster_obj
            .and_then(|c| c.get("server"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let insecure_skip_tls_verify = cluster_obj
            .and_then(|c| c.get("insecure-skip-tls-verify"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            parsed_server,
            bearer_token: user_obj
                .and_then(|u| u.get("token"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| SecretString::from(s.to_owned())),
            ca_pem: decode_opt_b64(
                "certificate-authority-data",
                cluster_obj.and_then(|c| c.get("certificate-authority-data")),
            )?,
            client_cert_pem: decode_opt_b64(
                "client-certificate-data",
                user_obj.and_then(|u| u.get("client-certificate-data")),
            )?,
            client_key_pem: decode_opt_b64(
                "client-key-data",
                user_obj.and_then(|u| u.get("client-key-data")),
            )?
            .map(Zeroizing::new),
            insecure_skip_tls_verify,
        })
    }
}

fn find_named_subobj<'a>(
    doc: &'a Value,
    list_key: &str,
    sub_key: &str,
    target_name: Option<&str>,
) -> Option<&'a Value> {
    doc.get(list_key)
        .and_then(Value::as_array)
        .and_then(|arr| {
            target_name
                .and_then(|n| {
                    arr.iter()
                        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(n))
                })
                .or_else(|| arr.first())
        })
        .and_then(|entry| entry.get(sub_key))
}

fn decode_opt_b64(field: &str, v: Option<&Value>) -> Result<Option<Vec<u8>>, AppError> {
    let Some(s) = v.and_then(Value::as_str).map(str::trim) else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(None);
    }
    B64.decode(s.as_bytes()).map(Some).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("kubeconfig {field} must be valid base64"),
        )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NegotiatedProto {
    Http1,
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    Http2,
}

pub enum PinnedStream {
    Plain(TcpStream),
    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for PinnedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PinnedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) async fn connect_pinned_stream_with_options(
    endpoint: &ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    allowed_private: &[IpCidr],
    creds: &KubeconfigCredentials,
    allow_insecure_tls: bool,
    enable_h2: bool,
    connect_timeout: Duration,
) -> Result<(PinnedStream, NegotiatedProto), AppError> {
    if creds.insecure_skip_tls_verify && !allow_insecure_tls {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig insecure-skip-tls-verify is disallowed (ALLOW_INSECURE_K8S_TLS=false)",
        ));
    }
    let addrs = resolve_and_pin_with_cidrs(endpoint, policy, allowed_private).await?;
    tokio::time::timeout(connect_timeout, async {
        let mut last_err: Option<std::io::Error> = None;
        let mut connected: Option<TcpStream> = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = connected.ok_or_else(|| {
            tracing::warn!(error = ?last_err, "k8s tcp connect failed");
            AppError::new(
                ErrorCode::AgentUnreachable,
                "Kubernetes API TCP connection failed",
            )
        })?;

        if !endpoint.scheme_https {
            return Ok((PinnedStream::Plain(tcp), NegotiatedProto::Http1));
        }
        #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
        {
            let tls_cfg = build_rustls_config(creds, allow_insecure_tls, enable_h2)?;
            let server_name = rustls_pki_types::ServerName::try_from(endpoint.host.clone())
                .map_err(|_| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "invalid Kubernetes TLS server name",
                    )
                })?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                tracing::warn!(error = %err, "k8s TLS handshake failed");
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    "Kubernetes API TLS handshake failed",
                )
            })?;
            let proto = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                NegotiatedProto::Http2
            } else {
                NegotiatedProto::Http1
            };
            Ok((PinnedStream::Tls(Box::new(tls)), proto))
        }
        #[cfg(all(target_os = "windows", target_env = "gnu"))]
        {
            let _unused = (tcp, creds, enable_h2);
            Err(AppError::new(
                ErrorCode::InternalError,
                "HTTPS TLS transport to Kubernetes requires non-windows-gnu build",
            ))
        }
    })
    .await
    .map_err(|_| {
        AppError::new(
            ErrorCode::UpstreamTimeout,
            "Kubernetes API TCP dial timed out after 800ms",
        )
    })?
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn parse_pem_blocks(pem: &[u8]) -> Result<Vec<(String, Vec<u8>)>, AppError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "PEM data must be UTF-8"))?;
    let mut blocks = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_b64 = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            cur_label = Some(label.trim().to_owned());
            cur_b64.clear();
        } else if let Some(rest) = line.strip_prefix("-----END ")
            && rest.ends_with("-----")
        {
            if let Some(label) = cur_label.take() {
                let der = B64.decode(cur_b64.as_bytes()).map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "invalid PEM base64 body")
                })?;
                blocks.push((label, der));
                cur_b64.clear();
            }
        } else if cur_label.is_some() {
            cur_b64.push_str(line);
        }
    }
    Ok(blocks)
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
#[derive(Debug)]
struct InsecureSkipVerifier;

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
impl rustls::client::danger::ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _msg: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
fn build_rustls_config(
    creds: &KubeconfigCredentials,
    allow_insecure_tls: bool,
    enable_h2: bool,
) -> Result<rustls::ClientConfig, AppError> {
    use rustls_pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };

    if creds.insecure_skip_tls_verify && !allow_insecure_tls {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig insecure-skip-tls-verify is forbidden when ALLOW_INSECURE_K8S_TLS=false",
        ));
    }

    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca) = &creds.ca_pem {
        for (label, der) in parse_pem_blocks(ca)? {
            if label == "CERTIFICATE"
                && let Err(err) = roots.add(CertificateDer::from(der))
            {
                tracing::warn!(error = %err, "ignoring invalid CA certificate in kubeconfig");
            }
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let base = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AppError::new(ErrorCode::InternalError, "TLS protocol init failed"))?;
    let wants_auth = if creds.insecure_skip_tls_verify {
        tracing::warn!("kubeconfig insecure-skip-tls-verify enabled for cluster");
        base.dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier))
    } else {
        base.with_root_certificates(roots)
    };
    let mut cfg =
        if let (Some(cert_pem), Some(key_pem)) = (&creds.client_cert_pem, &creds.client_key_pem) {
            let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(cert_pem)?
                .into_iter()
                .filter(|(l, _)| l == "CERTIFICATE")
                .map(|(_, d)| CertificateDer::from(d))
                .collect();
            let key = parse_pem_blocks(key_pem)?
                .into_iter()
                .find_map(|(l, d)| match l.as_str() {
                    "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d))),
                    "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(d))),
                    "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(d))),
                    _ => None,
                })
                .ok_or_else(|| {
                    AppError::new(
                        ErrorCode::InvalidInput,
                        "kubeconfig client-key-data missing valid private key",
                    )
                })?;
            wants_auth.with_client_auth_cert(certs, key).map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid kubeconfig client certificate/key pair",
                )
            })?
        } else {
            wants_auth.with_no_client_auth()
        };
    if enable_h2 {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    Ok(cfg)
}

#[cfg(all(test, not(all(target_os = "windows", target_env = "gnu"))))]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier as _;

    #[test]
    fn insecure_skip_verifier_and_rustls_config_gate_enforced() -> Result<(), AppError> {
        assert!(!InsecureSkipVerifier.supported_verify_schemes().is_empty());

        let creds = KubeconfigCredentials {
            parsed_server: None,
            bearer_token: None,
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            insecure_skip_tls_verify: true,
        };
        assert!(build_rustls_config(&creds, false, true).is_err());
        let cfg = build_rustls_config(&creds, true, true)?;
        assert_eq!(
            cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        Ok(())
    }
}
