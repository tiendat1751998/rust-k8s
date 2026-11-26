//! Direct LAN / EKS Kubernetes HTTP/WS client enforcing SSRF pinning, TLS policy, pooled connections, and `5s` RPC deadlines.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::ErrorCode;
use common::ssrf::IpCidr;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use secrecy::ExposeSecret;
#[cfg(any(test, feature = "test-support"))]
use secrecy::SecretString;
use serde_json::Value;
use tokio_tungstenite::WebSocketStream;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use crate::error::AppError;
use crate::workloads::k8s_pool::{EksStsAuth, PooledHttpTransport, PooledSendParams};
use crate::workloads::k8s_ssrf::validate_api_endpoint_with_cidrs;
use crate::workloads::k8s_tls::connect_pinned_stream_with_options;

pub use crate::workloads::k8s_ssrf::{
    K8S_CONNECT_TIMEOUT, K8sEndpointPolicy, KubeconfigCredentials, ValidatedEndpoint,
    is_ssrf_blocked_ip, is_ssrf_blocked_ip_with_cidrs, resolve_and_pin, resolve_and_pin_with_cidrs,
    validate_api_endpoint,
};
pub use crate::workloads::k8s_tls::PinnedStream;

pub const K8S_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// DNS-pinned Kubernetes API client supporting pooled HTTP/1+HTTP/2 TLS reuse and live EKS STS auth.
#[derive(Clone, Debug)]
pub struct K8sClient {
    endpoint: ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    allowed_private_cidrs: Arc<[IpCidr]>,
    creds: Arc<KubeconfigCredentials>,
    allow_insecure_tls: bool,
    eks_auth: Option<Arc<EksStsAuth>>,
    transport: Arc<PooledHttpTransport>,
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
            transport: pooled_transport.unwrap_or_else(|| Arc::new(PooledHttpTransport::new())),
            connect_timeout: K8S_CONNECT_TIMEOUT,
            rpc_timeout: K8S_RPC_TIMEOUT,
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
            transport: Arc::new(PooledHttpTransport::new()),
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
        let req = self
            .build_http_request(method, path_and_query, content_type, body)
            .await?;
        self.transport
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
        let mut pq = format!(
            "/api/v1/namespaces/{ns}/pods/{pod}/log?follow={follow}&tailLines={tail_lines}&timestamps=true"
        );
        if let Some(c) = container {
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
