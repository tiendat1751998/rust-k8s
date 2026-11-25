//! Direct LAN `:6443` Kubernetes HTTP/WS client enforcing `800 ms` dial timeout and `5s` RPC deadline.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::ErrorCode;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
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
use crate::workloads::k8s_tls::connect_pinned_stream;

pub use crate::workloads::k8s_ssrf::{
    K8S_CONNECT_TIMEOUT, K8sEndpointPolicy, KubeconfigCredentials, ValidatedEndpoint,
    is_ssrf_blocked_ip, resolve_and_pin, validate_api_endpoint,
};
pub use crate::workloads::k8s_tls::PinnedStream;

pub const K8S_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_K8S_JSON_BYTES: usize = 4 * 1024 * 1024;

/// DNS-pinned Kubernetes `:6443` client enforcing `800 ms` dial timeout, `5s` RPC deadline, and SSRF policy.
#[derive(Clone, Debug)]
pub struct K8sClient {
    endpoint: ValidatedEndpoint,
    policy: K8sEndpointPolicy,
    creds: Arc<KubeconfigCredentials>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl K8sClient {
    pub fn from_kubeconfig_bytes(
        api_endpoint: Option<&str>,
        kubeconfig_bytes: Option<&[u8]>,
        policy: K8sEndpointPolicy,
    ) -> Result<Self, AppError> {
        let creds = match kubeconfig_bytes {
            Some(bytes) if !bytes.is_empty() => KubeconfigCredentials::parse_bytes(bytes)?,
            _ => KubeconfigCredentials::default(),
        };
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
        let endpoint = validate_api_endpoint(raw_ep, policy)?;
        Ok(Self {
            endpoint,
            policy,
            creds: Arc::new(creds),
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
            creds: Arc::new(creds),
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

    fn build_http_request(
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
        if let Some(ref tok) = self.creds.bearer_token {
            let mut val = Zeroizing::new(format!("Bearer {}", tok.expose_secret()));
            let hdr = HeaderValue::from_str(&val).map_err(|_| {
                AppError::new(ErrorCode::InvalidInput, "invalid Kubernetes bearer token")
            })?;
            val.zeroize();
            builder = builder.header(http::header::AUTHORIZATION, hdr);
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
        let req = self.build_http_request(method, path_and_query, content_type, body)?;
        let stream = connect_pinned_stream(
            &self.endpoint,
            self.policy,
            &self.creds,
            self.connect_timeout,
        )
        .await?;
        let cancel = CancellationToken::new();
        let conn_cancel = cancel.clone();
        let req_cancel = cancel.clone();

        tokio::time::timeout(self.rpc_timeout, async move {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|err| {
                    tracing::warn!(error = %err, "k8s http1 handshake failed");
                    AppError::new(
                        ErrorCode::AgentUnreachable,
                        "Kubernetes API handshake failed",
                    )
                })?;
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    () = conn_cancel.cancelled() => {}
                    res = conn => {
                        if let Err(err) = res {
                            tracing::debug!(error = %err, "k8s http1 connection closed");
                        }
                    }
                }
            });
            let resp = sender.send_request(req).await.map_err(|err| {
                tracing::warn!(error = %err, "k8s API request failed");
                AppError::new(ErrorCode::AgentUnreachable, "Kubernetes API request failed")
            })?;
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
            req_cancel.cancel();
            let bytes = collected.to_bytes();
            let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            Ok((status, json))
        })
        .await
        .map_err(|_| {
            cancel.cancel();
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "Kubernetes API request exceeded 5s deadline",
            )
        })?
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
        let req = self.build_http_request(Method::GET, &pq, None, None)?;
        let stream = connect_pinned_stream(
            &self.endpoint,
            self.policy,
            &self.creds,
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
        if let Some(ref tok) = self.creds.bearer_token {
            let mut val = Zeroizing::new(format!("Bearer {}", tok.expose_secret()));
            let hdr = HeaderValue::from_str(&val).map_err(|_| {
                AppError::new(ErrorCode::InvalidInput, "invalid Kubernetes bearer token")
            })?;
            val.zeroize();
            req.headers_mut().insert(http::header::AUTHORIZATION, hdr);
        }

        let stream = connect_pinned_stream(
            &self.endpoint,
            self.policy,
            &self.creds,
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
