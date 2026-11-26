use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::Utc;
use common::tunnel::{AgentCommand, AgentResponse};
use common::{ErrorCode, FrameKind, MAX_TUNNEL_FRAME_BYTES, NodeId, TunnelFrame, WorkspaceId};
use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Bytes as WsBytes;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::{Message as WsMessage, WebSocketConfig};
use uuid::Uuid;

use crate::error::AppError;
use crate::http::ws_keepalive::WS_PING_SEND_TIMEOUT;
use crate::inventory::AgentStreamHandle;
use crate::inventory::node_state::StreamChunk;

use super::mesh::{
    HDR_INTERNAL_GENERATION, HDR_INTERNAL_NONCE, HDR_INTERNAL_SIG, HDR_INTERNAL_TS,
    HDR_INTERNAL_WORKSPACE_ID, InternalErrorPayload, InternalRpcRequest, InternalStreamAck,
    InternalStreamInit, SignedAuthHeaders, compute_hmac_tag, encode_wire_cmd_b64,
    validate_internal_base_url,
};

const MESH_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MESH_STREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MESH_RPC_MAX_TIMEOUT_MS: u128 = 600_000;
const MESH_STREAM_CHANNEL_CAP: usize = 64;

/// Client for signed `:8081` cross-replica RPC, WS stream forwarding, and fencing.
#[derive(Clone)]
pub struct MeshClient {
    secret: Option<SecretString>,
    http: reqwest::Client,
}

impl MeshClient {
    pub fn new(secret: Option<SecretString>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(MESH_CONNECT_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(30))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { secret, http })
    }

    pub async fn send_rpc(
        &self,
        internal_url: &str,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        generation: i64,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        let path_and_query = format!("/internal/v1/nodes/{node_id}/rpc");
        let url = build_internal_http_url(internal_url, &path_and_query)?;
        let timeout_ms = u64::try_from(timeout.as_millis().clamp(100, MESH_RPC_MAX_TIMEOUT_MS))
            .unwrap_or(600_000);
        let payload = InternalRpcRequest {
            cmd_frame_b64: encode_wire_cmd_b64(&cmd)?,
            timeout_ms,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("failed serializing mesh RPC request: {err}"),
            )
        })?;
        let signed = self.sign("POST", &path_and_query, workspace_id, generation, &body)?;

        let mut req = self.http.post(&url);
        req = apply_reqwest_auth_headers(req, &signed)?;
        let resp = tokio::time::timeout(
            timeout.saturating_add(Duration::from_secs(2)),
            req.header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
                .send(),
        )
        .await
        .map_err(|_| AppError::new(ErrorCode::UpstreamTimeout, "replica mesh RPC timed out"))?
        .map_err(|err| {
            tracing::warn!(url = %url, error = %err, "replica mesh RPC transport failed");
            AppError::new(ErrorCode::AgentUnreachable, "target replica unreachable")
        })?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("replica mesh RPC response read failed: {err}"),
            )
        })?;

        if status.is_success() {
            return serde_json::from_slice::<AgentResponse>(&bytes).map_err(|err| {
                AppError::new(
                    ErrorCode::InternalError,
                    format!("invalid replica mesh RPC response JSON: {err}"),
                )
            });
        }

        if let Ok(err_payload) = serde_json::from_slice::<InternalErrorPayload>(&bytes) {
            return Err(AppError::new(err_payload.code, err_payload.message));
        }
        Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!("replica mesh RPC returned HTTP {status}"),
        ))
    }

    pub async fn fence_node(
        &self,
        internal_url: &str,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        max_generation: i64,
    ) -> Result<(), AppError> {
        let path_and_query =
            format!("/internal/v1/nodes/{node_id}?max_generation={max_generation}");
        let url = build_internal_http_url(internal_url, &path_and_query)?;
        let signed = self.sign("DELETE", &path_and_query, workspace_id, max_generation, &[])?;

        let mut req = self.http.delete(&url);
        req = apply_reqwest_auth_headers(req, &signed)?;
        let resp = tokio::time::timeout(MESH_CONNECT_TIMEOUT, req.send())
            .await
            .map_err(|_| AppError::new(ErrorCode::UpstreamTimeout, "replica mesh fence timed out"))?
            .map_err(|err| {
                AppError::new(
                    ErrorCode::AgentUnreachable,
                    format!("replica mesh fence failed: {err}"),
                )
            })?;

        if !resp.status().is_success() {
            tracing::debug!(
                node_id = %node_id,
                max_generation = max_generation,
                status = %resp.status(),
                "remote node fence returned non-2xx"
            );
        }
        Ok(())
    }

    pub async fn open_stream(
        &self,
        internal_url: &str,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        generation: i64,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError> {
        cmd.validate()?;
        let path_and_query = format!("/internal/v1/nodes/{node_id}/stream");
        let ws_url = to_ws_url(internal_url, &path_and_query)?;
        let signed = self.sign("GET", &path_and_query, workspace_id, generation, &[])?;

        let mut req = ws_url.as_str().into_client_request().map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid replica mesh WS URL: {err}"),
            )
        })?;
        append_http_auth_headers(req.headers_mut(), &signed)?;

        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(MAX_TUNNEL_FRAME_BYTES))
            .max_frame_size(Some(MAX_TUNNEL_FRAME_BYTES));

        let (mut ws, _) = tokio::time::timeout(
            MESH_STREAM_HANDSHAKE_TIMEOUT,
            connect_async_with_config(req, Some(ws_cfg), false),
        )
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "replica mesh stream handshake timed out",
            )
        })?
        .map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("replica mesh stream connect failed: {err}"),
            )
        })?;

        let init_payload = InternalStreamInit {
            cmd_frame_b64: encode_wire_cmd_b64(&cmd)?,
        };
        let init_json = serde_json::to_string(&init_payload).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("failed serializing stream init: {err}"),
            )
        })?;
        tokio::time::timeout(
            MESH_STREAM_HANDSHAKE_TIMEOUT,
            ws.send(WsMessage::Text(init_json.into())),
        )
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "timed out sending mesh stream init",
            )
        })?
        .map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("failed sending mesh stream init: {err}"),
            )
        })?;

        let ack_msg = tokio::time::timeout(MESH_STREAM_HANDSHAKE_TIMEOUT, ws.next())
            .await
            .map_err(|_| {
                AppError::new(
                    ErrorCode::UpstreamTimeout,
                    "replica mesh stream ack timed out",
                )
            })?;

        let ack_text = match ack_msg {
            Some(Ok(WsMessage::Text(txt))) => txt,
            _ => {
                return Err(AppError::new(
                    ErrorCode::AgentUnreachable,
                    "replica mesh stream closed before ack",
                ));
            }
        };
        let ack: InternalStreamAck = serde_json::from_str(ack_text.as_str()).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid replica mesh stream ack: {err}"),
            )
        })?;
        if !ack.ok {
            return Err(AppError::new(
                ack.code.unwrap_or(ErrorCode::AgentUnreachable),
                ack.message
                    .unwrap_or_else(|| "remote stream rejected".to_owned()),
            ));
        }

        let (stream_tx, stream_rx) = mpsc::channel::<StreamChunk>(MESH_STREAM_CHANNEL_CAP);
        let (outbound_tx, outbound_rx) = mpsc::channel::<TunnelFrame>(MESH_STREAM_CHANNEL_CAP);
        let active_streams = Arc::new(StdMutex::new(HashMap::new()));
        let handle = AgentStreamHandle::new(node_id, 1, stream_rx, outbound_tx, active_streams);

        tokio::spawn(run_remote_stream_client_bridge(ws, stream_tx, outbound_rx));
        Ok(handle)
    }

    pub(crate) fn sign(
        &self,
        method: &str,
        path_and_query: &str,
        workspace_id: WorkspaceId,
        generation: i64,
        body: &[u8],
    ) -> Result<SignedAuthHeaders, AppError> {
        let Some(ref secret) = self.secret else {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "INTERNAL_MESH_SHARED_SECRET required for cluster mesh",
            ));
        };
        let ts = Utc::now().timestamp().to_string();
        let nonce = Uuid::new_v4().simple().to_string();
        let ws = workspace_id.to_string();
        let gen_str = generation.to_string();
        let body_hash = hex::encode(Sha256::digest(body));
        let tag = compute_hmac_tag(
            secret.expose_secret().as_bytes(),
            method,
            path_and_query,
            &ts,
            &nonce,
            &ws,
            &gen_str,
            &body_hash,
        )?;
        Ok(SignedAuthHeaders {
            ts,
            nonce,
            workspace_id: ws,
            generation: gen_str,
            sig: hex::encode(tag),
        })
    }
}

async fn run_remote_stream_client_bridge<S>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    stream_tx: mpsc::Sender<StreamChunk>,
    mut outbound_rx: mpsc::Receiver<TunnelFrame>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_write, mut ws_read) = ws.split();
    loop {
        tokio::select! {
            maybe_out = outbound_rx.recv() => match maybe_out {
                Some(frame) => {
                    let is_close = frame.kind == FrameKind::StreamClose;
                    match frame.encode() {
                        Ok(bytes) => {
                            if !matches!(
                                tokio::time::timeout(
                                    WS_PING_SEND_TIMEOUT,
                                    ws_write.send(WsMessage::Binary(WsBytes::from(bytes))),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                tracing::debug!("mesh WS client send failed or timed out");
                                break;
                            }
                            if is_close {
                                if let Ok(Err(err)) =
                                    tokio::time::timeout(Duration::from_secs(1), ws_write.close())
                                        .await
                                {
                                    tracing::debug!(error = %err, "mesh WS close ended");
                                }
                                break;
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "mesh WS client frame encode failed");
                            break;
                        }
                    }
                }
                None => {
                    if let Ok(Err(err)) =
                        tokio::time::timeout(Duration::from_secs(1), ws_write.close()).await
                    {
                        tracing::debug!(error = %err, "mesh WS close on drop ended");
                    }
                    break;
                }
            },
            maybe_in = ws_read.next() => match maybe_in {
                Some(Ok(WsMessage::Binary(bytes))) => {
                    let Ok(frame) = TunnelFrame::decode(&bytes) else {
                        break;
                    };
                    match frame.kind {
                        FrameKind::StreamData => {
                            if stream_tx.send(StreamChunk::Data(frame.payload)).await.is_err() {
                                break;
                            }
                        }
                        FrameKind::StreamClose => {
                            if let Err(err) = stream_tx.try_send(StreamChunk::Closed) {
                                tracing::debug!(error = %err, "mesh stream EOF notify skipped");
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                Some(Ok(WsMessage::Ping(p))) => {
                    if !matches!(
                        tokio::time::timeout(WS_PING_SEND_TIMEOUT, ws_write.send(WsMessage::Pong(p)))
                            .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                Some(Ok(WsMessage::Close(_))) | None => break,
                Some(Ok(_)) => {}
                Some(Err(err)) => {
                    tracing::debug!(error = %err, "mesh WS client read ended");
                    break;
                }
            }
        }
    }
}

fn apply_reqwest_auth_headers(
    mut req: reqwest::RequestBuilder,
    signed: &SignedAuthHeaders,
) -> Result<reqwest::RequestBuilder, AppError> {
    let pairs = [
        (HDR_INTERNAL_TS, signed.ts.as_str()),
        (HDR_INTERNAL_NONCE, signed.nonce.as_str()),
        (HDR_INTERNAL_SIG, signed.sig.as_str()),
        (HDR_INTERNAL_WORKSPACE_ID, signed.workspace_id.as_str()),
        (HDR_INTERNAL_GENERATION, signed.generation.as_str()),
    ];
    for (k, v) in pairs {
        let hv = HeaderValue::from_str(v).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid header value {k}: {err}"),
            )
        })?;
        req = req.header(k, hv);
    }
    Ok(req)
}

fn append_http_auth_headers(
    headers: &mut axum::http::HeaderMap,
    signed: &SignedAuthHeaders,
) -> Result<(), AppError> {
    let pairs = [
        (HDR_INTERNAL_TS, signed.ts.as_str()),
        (HDR_INTERNAL_NONCE, signed.nonce.as_str()),
        (HDR_INTERNAL_SIG, signed.sig.as_str()),
        (HDR_INTERNAL_WORKSPACE_ID, signed.workspace_id.as_str()),
        (HDR_INTERNAL_GENERATION, signed.generation.as_str()),
    ];
    for (k, v) in pairs {
        let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid header name {k}: {err}"),
            )
        })?;
        let hv = axum::http::HeaderValue::from_str(v).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid header value {k}: {err}"),
            )
        })?;
        headers.insert(hn, hv);
    }
    Ok(())
}

fn build_internal_http_url(internal_url: &str, path_and_query: &str) -> Result<String, AppError> {
    let url = validate_internal_base_url(internal_url)?;
    let base = url.as_str().trim_end_matches('/');
    Ok(format!("{base}{path_and_query}"))
}

fn to_ws_url(internal_url: &str, path_and_query: &str) -> Result<String, AppError> {
    let mut url = validate_internal_base_url(internal_url)?;
    let ws_scheme = match url.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => {
            return Err(AppError::new(
                ErrorCode::InternalError,
                format!("unsupported replica URL scheme: {other}"),
            ));
        }
    };
    url.set_scheme(ws_scheme).map_err(|()| {
        AppError::new(
            ErrorCode::InternalError,
            "failed switching internal URL to ws scheme",
        )
    })?;
    let base = url.as_str().trim_end_matches('/');
    Ok(format!("{base}{path_and_query}"))
}
