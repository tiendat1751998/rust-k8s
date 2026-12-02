use core::fmt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use common::tunnel::{AgentCommand, AgentResponse, RpcRequest};
use common::{
    ErrorCode, FrameKind, MAX_TUNNEL_FRAME_BYTES, NodeId, TUNNEL_PROTOCOL_VERSION, TunnelFrame,
    UserId, WorkspaceId,
};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Bytes as WsBytes;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::{Message as WsMessage, WebSocketConfig};
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::ActiveWsRegistry;
use crate::error::AppError;
use crate::http::server::serve_with_hardened_hyper_with_keepalive;
use crate::http::ws_keepalive::{WS_PING_SEND_TIMEOUT, WsKeepalive, WsKeepaliveAction};
use crate::inventory::node_state::StreamChunk;
use crate::inventory::{AgentStreamHandle, TunnelHub};

type HmacSha256 = Hmac<Sha256>;

pub const HDR_INTERNAL_TS: &str = "x-internal-ts";
pub const HDR_INTERNAL_NONCE: &str = "x-internal-nonce";
pub const HDR_INTERNAL_SIG: &str = "x-internal-sig";
pub const HDR_INTERNAL_WORKSPACE_ID: &str = "x-internal-workspace-id";
pub const HDR_INTERNAL_GENERATION: &str = "x-internal-generation";

const MAX_TS_SKEW_SECS: u64 = 30;
const NONCE_TTL_SECS: i64 = 65;
const MAX_NONCE_CACHE_ENTRIES: usize = 131_072;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalRpcRequest {
    pub cmd_frame_b64: String,
    pub timeout_ms: u64,
}

impl fmt::Debug for InternalRpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalRpcRequest")
            .field("cmd_frame_b64", &"[REDACTED]")
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalStreamInit {
    pub cmd_frame_b64: String,
}

impl fmt::Debug for InternalStreamInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalStreamInit")
            .field("cmd_frame_b64", &"[REDACTED]")
            .finish()
    }
}

pub(crate) fn encode_wire_cmd_b64(cmd: &AgentCommand) -> Result<String, AppError> {
    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::nil(),
        cmd: cmd.clone(),
    })?;
    let raw = frame.encode()?;
    Ok(BASE64_STANDARD.encode(raw))
}

pub(crate) fn decode_wire_cmd_b64(encoded: &str) -> Result<AgentCommand, AppError> {
    let raw = BASE64_STANDARD.decode(encoded.as_bytes()).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid internal command frame base64: {err}"),
        )
    })?;
    let frame = TunnelFrame::decode(&raw)?;
    let req = frame.decode_rpc_request()?;
    Ok(req.cmd)
}

pub(crate) fn validate_internal_base_url(raw: &str) -> Result<Url, AppError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid replica internal_url: {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must use http:// or https://",
        ));
    }
    if !parsed.has_authority() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must include a valid host",
        ));
    }
    if parsed.port() == Some(0) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must not use port 0",
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must not contain userinfo, query, or fragment",
        ));
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must not include a path",
        ));
    }
    Ok(parsed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalStreamAck {
    pub ok: bool,
    pub code: Option<ErrorCode>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SignedAuthHeaders {
    pub ts: String,
    pub nonce: String,
    pub workspace_id: String,
    pub generation: String,
    pub sig: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedInternalRequest {
    pub workspace_id: WorkspaceId,
    pub generation: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceCheck {
    Fresh,
    Replayed,
    CacheFull,
}

#[derive(Debug)]
struct NonceReplayCache {
    seen: HashSet<String>,
    order: VecDeque<(i64, String)>,
}

impl NonceReplayCache {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert_if_fresh(&mut self, now_ts: i64, nonce: String, max_entries: usize) -> NonceCheck {
        let cutoff = now_ts.saturating_sub(NONCE_TTL_SECS);
        while let Some((ts, _)) = self.order.front() {
            if *ts >= cutoff {
                break;
            }
            if let Some((_, expired)) = self.order.pop_front() {
                self.seen.remove(&expired);
            }
        }
        if self.seen.contains(&nonce) {
            return NonceCheck::Replayed;
        }
        if self.order.len() >= max_entries {
            return NonceCheck::CacheFull;
        }
        self.seen.insert(nonce.clone());
        self.order.push_back((now_ts, nonce));
        NonceCheck::Fresh
    }
}

/// Constant-time HMAC-SHA256 verifier with ±30s skew and bounded nonce replay rejection.
#[derive(Clone)]
pub struct MeshVerifier {
    secret: Option<SecretString>,
    nonces: Arc<Mutex<NonceReplayCache>>,
}

impl MeshVerifier {
    pub fn new(secret: Option<SecretString>) -> Self {
        Self {
            secret,
            nonces: Arc::new(Mutex::new(NonceReplayCache::new())),
        }
    }

    pub fn verify_headers(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<VerifiedInternalRequest, AppError> {
        let Some(ref secret) = self.secret else {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "internal mesh authentication disabled",
            ));
        };
        let ts_raw = header_str(headers, HDR_INTERNAL_TS)?;
        let nonce = header_str(headers, HDR_INTERNAL_NONCE)?;
        let sig_hex = header_str(headers, HDR_INTERNAL_SIG)?;
        let ws_raw = header_str(headers, HDR_INTERNAL_WORKSPACE_ID)?;
        let gen_raw = header_str(headers, HDR_INTERNAL_GENERATION)?;

        if nonce.is_empty() || nonce.len() > 64 || !nonce.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid internal nonce",
            ));
        }

        let ts: i64 = ts_raw
            .parse()
            .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid internal timestamp"))?;
        let now = Utc::now().timestamp();
        if now.abs_diff(ts) > MAX_TS_SKEW_SECS {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "internal request timestamp expired",
            ));
        }

        let workspace_uuid: Uuid = ws_raw.parse().map_err(|_| {
            AppError::new(ErrorCode::Unauthorized, "invalid internal workspace header")
        })?;
        let generation: i64 = gen_raw.parse().map_err(|_| {
            AppError::new(
                ErrorCode::Unauthorized,
                "invalid internal generation header",
            )
        })?;

        let provided_sig = hex::decode(sig_hex).map_err(|_| {
            AppError::new(ErrorCode::Unauthorized, "invalid internal signature hex")
        })?;
        let body_hash = hex::encode(Sha256::digest(body));
        let expected_sig = compute_hmac_tag(
            secret.expose_secret().as_bytes(),
            method,
            path_and_query,
            ts_raw,
            nonce,
            ws_raw,
            gen_raw,
            &body_hash,
        )?;
        if provided_sig.len() != expected_sig.len()
            || !bool::from(provided_sig.ct_eq(&expected_sig))
        {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid internal HMAC signature",
            ));
        }

        let outcome = {
            let mut guard = self
                .nonces
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert_if_fresh(now, nonce.to_owned(), MAX_NONCE_CACHE_ENTRIES)
        };
        match outcome {
            NonceCheck::Fresh => {}
            NonceCheck::Replayed => {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "replayed internal nonce",
                ));
            }
            NonceCheck::CacheFull => {
                return Err(AppError::rate_limited(5));
            }
        }

        Ok(VerifiedInternalRequest {
            workspace_id: WorkspaceId::from(workspace_uuid),
            generation,
        })
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, AppError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, format!("missing header {name}")))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_hmac_tag(
    secret: &[u8],
    method: &str,
    path_and_query: &str,
    ts: &str,
    nonce: &str,
    workspace_id: &str,
    generation: &str,
    body_hash_hex: &str,
) -> Result<[u8; 32], AppError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("invalid HMAC secret: {err}"),
        )
    })?;
    mac.update(method.as_bytes());
    mac.update(b"\n");
    mac.update(path_and_query.as_bytes());
    mac.update(b"\n");
    mac.update(ts.as_bytes());
    mac.update(b"\n");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(workspace_id.as_bytes());
    mac.update(b"\n");
    mac.update(generation.as_bytes());
    mac.update(b"\n");
    mac.update(body_hash_hex.as_bytes());

    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

const MESH_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const WS_TERMINATE_MESH_TIMEOUT: Duration = Duration::from_secs(2);
const MESH_STREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MESH_RPC_MAX_TIMEOUT_MS: u64 = 14_400_000;
const MESH_STREAM_CHANNEL_CAP: usize = 64;
const MAX_INTERNAL_RPC_BODY_BYTES: usize = 1024 * 1024;
const MAX_INTERNAL_STREAM_INIT_BYTES: usize = 64 * 1024;
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateWsStreamMeshReq {
    pub stream_id: Uuid,
    pub actor_user_id: UserId,
    pub is_superadmin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminateWsStreamMeshResp {
    pub terminated: bool,
    pub target_user_id: Option<UserId>,
}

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
        let timeout_ms = u64::try_from(
            timeout
                .as_millis()
                .clamp(100, u128::from(MESH_RPC_MAX_TIMEOUT_MS)),
        )
        .unwrap_or(MESH_RPC_MAX_TIMEOUT_MS);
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
        self.fence_node_with_bearer_digest(
            internal_url,
            workspace_id,
            node_id,
            max_generation,
            None,
        )
        .await
    }

    pub async fn fence_node_with_bearer_digest(
        &self,
        internal_url: &str,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        max_generation: i64,
        bearer_digest: Option<&str>,
    ) -> Result<(), AppError> {
        let path_and_query = match bearer_digest {
            Some(digest) => {
                if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "invalid bearer_digest format for replica mesh fence",
                    ));
                }
                format!(
                    "/internal/v1/nodes/{node_id}?max_generation={max_generation}&bearer_digest={digest}"
                )
            }
            None => format!("/internal/v1/nodes/{node_id}?max_generation={max_generation}"),
        };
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

    /// Terminates a live WebSocket stream hosted on a peer control-plane replica over `:8081`.
    pub async fn terminate_ws_stream(
        &self,
        internal_url: &str,
        workspace_id: WorkspaceId,
        payload: &TerminateWsStreamMeshReq,
    ) -> Result<TerminateWsStreamMeshResp, AppError> {
        let path_and_query = "/internal/ws/terminate";
        let url = build_internal_http_url(internal_url, path_and_query)?;
        let body = serde_json::to_vec(payload).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("failed serializing mesh WS terminate request: {err}"),
            )
        })?;
        let signed = self.sign("POST", path_and_query, workspace_id, 0, &body)?;

        let mut req = self.http.post(&url);
        req = apply_reqwest_auth_headers(req, &signed)?;
        let resp = tokio::time::timeout(
            WS_TERMINATE_MESH_TIMEOUT,
            req.header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body)
                .send(),
        )
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::UpstreamTimeout,
                "replica mesh WS terminate timed out",
            )
        })?
        .map_err(|err| {
            tracing::warn!(url = %url, error = %err, "replica mesh WS terminate transport failed");
            AppError::new(ErrorCode::AgentUnreachable, "target replica unreachable")
        })?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|err| {
            AppError::new(
                ErrorCode::AgentUnreachable,
                format!("replica mesh WS terminate response read failed: {err}"),
            )
        })?;
        if status.is_success() {
            return serde_json::from_slice::<TerminateWsStreamMeshResp>(&bytes).map_err(|err| {
                AppError::new(
                    ErrorCode::InternalError,
                    format!("invalid replica mesh WS terminate response JSON: {err}"),
                )
            });
        }
        if let Ok(err_payload) = serde_json::from_slice::<InternalErrorPayload>(&bytes) {
            return Err(AppError::new(err_payload.code, err_payload.message));
        }
        Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!("replica mesh WS terminate returned HTTP {status}"),
        ))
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
        let active_streams = Arc::new(Mutex::new(HashMap::new()));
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

#[derive(Clone)]
pub struct MeshServerState {
    pub tunnel_hub: Arc<TunnelHub>,
    pub active_ws: Arc<ActiveWsRegistry>,
    pub pool: PgPool,
    pub verifier: MeshVerifier,
    pub shutdown: CancellationToken,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceQuery {
    max_generation: i64,
    #[serde(default)]
    bearer_digest: Option<String>,
}

#[derive(Debug, Serialize)]
struct FenceResponse {
    fenced: bool,
}

/// Builds the `:8081` HMAC-authenticated internal replica mesh Axum router.
pub fn internal_mesh_router(state: MeshServerState) -> Router {
    Router::new()
        .route("/internal/v1/nodes/{node_id}/rpc", post(handle_rpc))
        .route("/internal/v1/nodes/{node_id}/stream", get(handle_stream))
        .route("/internal/v1/nodes/{node_id}", delete(handle_fence))
        .route("/internal/ws/terminate", post(handle_terminate_ws_stream))
        .layer(DefaultBodyLimit::max(MAX_INTERNAL_RPC_BODY_BYTES))
        .with_state(state)
}

async fn handle_terminate_ws_stream(
    State(state): State<MeshServerState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let verified = match state
        .verifier
        .verify_headers("POST", path_and_query, &headers, &body)
    {
        Ok(v) => v,
        Err(err) => return internal_error_response(err),
    };

    let req: TerminateWsStreamMeshReq = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return internal_error_response(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid internal WS terminate body: {err}"),
            ));
        }
    };

    let user_row = match sqlx::query("SELECT is_active, is_superadmin FROM users WHERE id = $1")
        .bind(req.actor_user_id.as_uuid())
        .fetch_optional(&state.pool)
        .await
    {
        Ok(r) => r,
        Err(err) => return internal_error_response(err.into()),
    };
    let Some(user_row) = user_row else {
        return internal_error_response(AppError::new(
            ErrorCode::Forbidden,
            "mesh WS terminate actor not found",
        ));
    };
    let is_active: bool = user_row.try_get("is_active").unwrap_or(false);
    let db_superadmin: bool = user_row.try_get("is_superadmin").unwrap_or(false);
    if !is_active {
        return internal_error_response(AppError::new(
            ErrorCode::Forbidden,
            "mesh WS terminate actor is inactive",
        ));
    }
    if req.is_superadmin && !db_superadmin {
        return internal_error_response(AppError::new(
            ErrorCode::Forbidden,
            "mesh WS terminate superadmin claim mismatch",
        ));
    }

    let member_role: Option<String> = match sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(verified.workspace_id.as_uuid())
    .bind(req.actor_user_id.as_uuid())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(err) => return internal_error_response(err.into()),
    };
    let superadmin_verified = req.is_superadmin && db_superadmin;
    if !superadmin_verified && member_role.is_none() {
        return internal_error_response(AppError::new(
            ErrorCode::Forbidden,
            "actor is not a member of target workspace",
        ));
    }
    let is_admin_or_superadmin = superadmin_verified || member_role.as_deref() == Some("admin");

    match state.active_ws.cancel_stream(
        verified.workspace_id,
        req.stream_id,
        req.actor_user_id,
        is_admin_or_superadmin,
    ) {
        Ok(target_user_id) => (
            StatusCode::OK,
            axum::Json(TerminateWsStreamMeshResp {
                terminated: target_user_id.is_some(),
                target_user_id,
            }),
        )
            .into_response(),
        Err(err) => internal_error_response(err),
    }
}

/// Binds the `:8081` internal mesh TCP listener and returns it plus its local address.
pub async fn bind_mesh_listener(addr: SocketAddr) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    Ok((listener, local_addr))
}

/// Serves the `:8081` internal replica mesh via hardened Hyper until `shutdown` is cancelled.
pub async fn serve_mesh(
    listener: TcpListener,
    state: MeshServerState,
    shutdown: CancellationToken,
    http_keepalive_timeout: Duration,
) -> anyhow::Result<()> {
    let app = internal_mesh_router(state);
    serve_with_hardened_hyper_with_keepalive(listener, app, shutdown, http_keepalive_timeout).await
}

async fn handle_rpc(
    State(state): State<MeshServerState>,
    Path(node_id): Path<NodeId>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let verified = match state
        .verifier
        .verify_headers("POST", path_and_query, &headers, &body)
    {
        Ok(v) => v,
        Err(err) => return internal_error_response(err),
    };

    let req: InternalRpcRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return internal_error_response(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid internal RPC body: {err}"),
            ));
        }
    };
    let cmd = match decode_wire_cmd_b64(&req.cmd_frame_b64) {
        Ok(c) => c,
        Err(err) => return internal_error_response(err),
    };

    let timeout = clamp_rpc_timeout(req.timeout_ms);
    match state
        .tunnel_hub
        .dispatch_local_rpc_in_workspace(
            verified.workspace_id,
            node_id,
            Some(verified.generation),
            cmd,
            timeout,
        )
        .await
    {
        Ok(resp) => (StatusCode::OK, axum::Json(resp)).into_response(),
        Err(err) => internal_error_response(err),
    }
}

async fn handle_fence(
    State(state): State<MeshServerState>,
    Path(node_id): Path<NodeId>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let verified = match state
        .verifier
        .verify_headers("DELETE", path_and_query, &headers, &[])
    {
        Ok(v) => v,
        Err(err) => return internal_error_response(err),
    };

    let Ok(Query(query)) = Query::<FenceQuery>::try_from_uri(&uri) else {
        return internal_error_response(AppError::new(
            ErrorCode::InvalidInput,
            "invalid fence query parameters",
        ));
    };
    if query.max_generation != verified.generation {
        return internal_error_response(AppError::new(
            ErrorCode::Unauthorized,
            "fence max_generation must match authenticated generation header",
        ));
    }

    let fenced = state
        .tunnel_hub
        .fence_local_node_if_matching(
            verified.workspace_id,
            node_id,
            query.max_generation,
            query.bearer_digest.as_deref(),
        )
        .await;
    (StatusCode::OK, axum::Json(FenceResponse { fenced })).into_response()
}

async fn handle_stream(
    ws: WebSocketUpgrade,
    State(state): State<MeshServerState>,
    Path(node_id): Path<NodeId>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str());
    let verified = match state
        .verifier
        .verify_headers("GET", path_and_query, &headers, &[])
    {
        Ok(v) => v,
        Err(err) => return internal_error_response(err),
    };

    ws.max_message_size(MAX_TUNNEL_FRAME_BYTES)
        .max_frame_size(MAX_TUNNEL_FRAME_BYTES)
        .on_upgrade(move |socket| {
            relay_internal_ws_stream(
                socket,
                state,
                verified.workspace_id,
                node_id,
                verified.generation,
            )
        })
}

async fn relay_internal_ws_stream(
    mut socket: WebSocket,
    state: MeshServerState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    expected_generation: i64,
) {
    let init_msg = match tokio::time::timeout(Duration::from_secs(5), socket.recv()).await {
        Ok(Some(Ok(Message::Text(txt)))) => txt,
        _ => return,
    };
    if init_msg.len() > MAX_INTERNAL_STREAM_INIT_BYTES {
        send_stream_ack(
            &mut socket,
            InternalStreamAck {
                ok: false,
                code: Some(ErrorCode::InvalidInput),
                message: Some("stream init payload exceeds 64 KiB".to_owned()),
            },
        )
        .await;
        return;
    }

    let init: InternalStreamInit = match serde_json::from_str(init_msg.as_str()) {
        Ok(parsed) => parsed,
        Err(err) => {
            send_stream_ack(
                &mut socket,
                InternalStreamAck {
                    ok: false,
                    code: Some(ErrorCode::InvalidInput),
                    message: Some(format!("invalid stream init payload: {err}")),
                },
            )
            .await;
            return;
        }
    };
    let cmd = match decode_wire_cmd_b64(&init.cmd_frame_b64) {
        Ok(c) => c,
        Err(err) => {
            send_stream_ack(
                &mut socket,
                InternalStreamAck {
                    ok: false,
                    code: Some(err.code()),
                    message: Some(err.message().to_owned()),
                },
            )
            .await;
            return;
        }
    };

    let handle = match state
        .tunnel_hub
        .open_local_stream_in_workspace(workspace_id, node_id, Some(expected_generation), cmd)
        .await
    {
        Ok(h) => h,
        Err(err) => {
            send_stream_ack(
                &mut socket,
                InternalStreamAck {
                    ok: false,
                    code: Some(err.code()),
                    message: Some(err.message().to_owned()),
                },
            )
            .await;
            return;
        }
    };

    if !send_stream_ack(
        &mut socket,
        InternalStreamAck {
            ok: true,
            code: None,
            message: None,
        },
    )
    .await
    {
        return;
    }

    bridge_socket_to_agent_handle(socket, handle, state.shutdown).await;
}

async fn send_stream_ack(socket: &mut WebSocket, ack: InternalStreamAck) -> bool {
    let Ok(json) = serde_json::to_string(&ack) else {
        return false;
    };
    send_ws_msg(socket, Message::Text(json.into()), WS_PING_SEND_TIMEOUT).await
}

async fn send_ws_msg<S>(sink: &mut S, msg: Message, timeout: Duration) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    matches!(
        tokio::time::timeout(timeout, sink.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn bridge_socket_to_agent_handle(
    socket: WebSocket,
    mut handle: AgentStreamHandle,
    shutdown: CancellationToken,
) {
    let stream_id = handle.stream_id();
    let (mut ws_write, mut ws_read) = socket.split();
    let mut keepalive = WsKeepalive::new();

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                if !send_ws_msg(&mut ws_write, Message::Close(None), WS_CLOSE_TIMEOUT).await {
                    tracing::debug!("mesh stream WS close on shutdown skipped");
                }
                break;
            }
            action = keepalive.next_action() => {
                match action {
                    WsKeepaliveAction::TimedOut => {
                        tracing::debug!("mesh stream WS pong timeout exceeded; dropping dead socket");
                        break;
                    }
                    WsKeepaliveAction::SendPing => {
                        if !send_ws_msg(&mut ws_write, WsKeepalive::ping_message(), WS_PING_SEND_TIMEOUT).await {
                            break;
                        }
                    }
                }
            }
            maybe_chunk = handle.recv() => match maybe_chunk {
                Some(StreamChunk::Data(payload)) => {
                    let frame = TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        stream_id,
                        kind: FrameKind::StreamData,
                        payload,
                    };
                    match frame.encode() {
                        Ok(bytes) => {
                            if !send_ws_msg(&mut ws_write, Message::Binary(Bytes::from(bytes)), WS_PING_SEND_TIMEOUT).await {
                                break;
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "mesh stream frame encode failed");
                            break;
                        }
                    }
                }
                Some(StreamChunk::Closed) => {
                    if let Ok(close_frame) = TunnelFrame::encode(&TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        stream_id,
                        kind: FrameKind::StreamClose,
                        payload: Vec::new(),
                    })
                        && !send_ws_msg(&mut ws_write, Message::Binary(Bytes::from(close_frame)), WS_PING_SEND_TIMEOUT).await
                    {
                        tracing::debug!("mesh stream close frame write ended");
                    }
                    break;
                }
                None => {
                    if !send_ws_msg(&mut ws_write, Message::Close(None), WS_CLOSE_TIMEOUT).await {
                        tracing::debug!("mesh stream WS close on EOF ended");
                    }
                    break;
                }
            },
            maybe_ws = ws_read.next() => match maybe_ws {
                Some(Ok(Message::Binary(bytes))) => {
                    let Ok(frame) = TunnelFrame::decode(&bytes) else {
                        break;
                    };
                    match frame.kind {
                        FrameKind::StreamData => {
                            match tokio::time::timeout(
                                WS_PING_SEND_TIMEOUT,
                                handle.send_data(frame.payload),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) | Err(_) => break,
                            }
                        }
                        FrameKind::StreamClose => {
                            if let Ok(Err(err)) =
                                tokio::time::timeout(WS_CLOSE_TIMEOUT, handle.close()).await
                            {
                                tracing::debug!(error = ?err, "mesh stream handle close ended");
                            }
                            return;
                        }
                        _ => {}
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    if !send_ws_msg(&mut ws_write, Message::Pong(p), WS_PING_SEND_TIMEOUT).await {
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => {
                    keepalive.record_pong();
                }
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(_)) => {}
                Some(Err(err)) => {
                    tracing::debug!(error = %err, "mesh stream server read error");
                    break;
                }
            }
        }
    }
    if let Ok(Err(err)) = tokio::time::timeout(WS_CLOSE_TIMEOUT, handle.close()).await {
        tracing::trace!(error = ?err, "mesh stream agent handle close skipped");
    }
}

fn clamp_rpc_timeout(timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms.clamp(100, MESH_RPC_MAX_TIMEOUT_MS))
}

fn internal_error_response(err: AppError) -> Response {
    let status = err.status();
    let code = err.code();
    let message = err.message().to_owned();
    (status, axum::Json(InternalErrorPayload { code, message })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_from_signed(s: &SignedAuthHeaders) -> anyhow::Result<HeaderMap> {
        let mut h = HeaderMap::new();
        for (k, v) in [
            (HDR_INTERNAL_TS, &s.ts),
            (HDR_INTERNAL_NONCE, &s.nonce),
            (HDR_INTERNAL_SIG, &s.sig),
            (HDR_INTERNAL_WORKSPACE_ID, &s.workspace_id),
            (HDR_INTERNAL_GENERATION, &s.generation),
        ] {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).map_err(|e| anyhow::anyhow!("{e}"))?,
                HeaderValue::from_str(v)?,
            );
        }
        Ok(h)
    }

    #[test]
    fn rpc_timeout_allows_4h_ceiling_for_multi_hour_backups() {
        assert_eq!(clamp_rpc_timeout(1), Duration::from_millis(100));
        assert_eq!(clamp_rpc_timeout(300_000), Duration::from_secs(300));
        assert_eq!(clamp_rpc_timeout(14_400_000), Duration::from_secs(14_400));
        assert_eq!(clamp_rpc_timeout(99_999_999), Duration::from_secs(14_400));
    }

    #[test]
    fn verifier_rejects_bad_hmac_expired_ts_and_replayed_nonce() -> anyhow::Result<()> {
        let secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
        let client = MeshClient::new(Some(secret.clone()))?;
        let verifier = MeshVerifier::new(Some(secret));
        let (ws, node, body) = (WorkspaceId::new_v4(), NodeId::new_v4(), b"{}");
        let path = format!("/internal/v1/nodes/{node}/rpc");

        let signed = client
            .sign("POST", &path, ws, 7, body)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let headers = headers_from_signed(&signed)?;
        assert!(
            verifier
                .verify_headers("POST", &path, &headers, body)
                .is_ok()
        );
        assert!(
            verifier
                .verify_headers("POST", &path, &headers, body)
                .is_err()
        );

        let mut bad_sig = headers_from_signed(
            &client
                .sign("POST", &path, ws, 7, body)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?,
        )?;
        bad_sig.insert(
            HDR_INTERNAL_SIG,
            HeaderValue::from_static(
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        );
        assert!(
            verifier
                .verify_headers("POST", &path, &bad_sig, body)
                .is_err()
        );

        let mut min_ts = headers;
        min_ts.insert(
            HDR_INTERNAL_TS,
            HeaderValue::from_static("-9223372036854775808"),
        );
        let Err(err) = verifier.verify_headers("POST", &path, &min_ts, body) else {
            anyhow::bail!("expected Unauthorized for i64::MIN timestamp");
        };
        assert_eq!(err.code(), ErrorCode::Unauthorized);
        Ok(())
    }

    #[test]
    fn nonce_cache_enforces_65s_ttl_and_rejects_when_full_without_eviction() {
        let mut cache = NonceReplayCache::new();
        for (ts, nonce, expected) in [
            (1000, "skewed-nonce", NonceCheck::Fresh),
            (1064, "skewed-nonce", NonceCheck::Replayed),
            (1001, "live-2", NonceCheck::Fresh),
            (1002, "new-3", NonceCheck::CacheFull),
            (1002, "skewed-nonce", NonceCheck::Replayed),
            (1067, "after-ttl", NonceCheck::Fresh),
        ] {
            assert_eq!(cache.insert_if_fresh(ts, nonce.into(), 2), expected);
        }
    }

    #[test]
    fn wire_cmd_preserves_run_restore_secrets_and_validates_urls() -> anyhow::Result<()> {
        use common::{BackupDestKind, BackupDriver, BackupRunId, SecretRefName};
        let cmd = AgentCommand::RunRestore {
            run_id: BackupRunId::new_v4(),
            source_run_id: BackupRunId::new_v4(),
            driver: BackupDriver::Postgres,
            target_path_or_db: "db".into(),
            secret_ref: SecretRefName::parse("env:PG_DSN")?,
            dest_kind: BackupDestKind::S3Worm,
            artifact_uri: "s3://b/k".into(),
            dry_run: true,
            x25519_private_key: SecretString::from("AGE-SECRET-KEY-1TESTPRIVATEKEY"),
            presigned_get_url: Some(SecretString::from("https://s3.example.com/obj?sig=1")),
            expected_sha256_manifest: Some("a".repeat(64)),
            bwlimit_kbps: None,
            timeout_secs: None,
            driver_options: Default::default(),
        };
        assert!(serde_json::to_string(&cmd)?.contains("[REDACTED]"));
        let raw = encode_wire_cmd_b64(&cmd).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let AgentCommand::RunRestore {
            x25519_private_key: k,
            presigned_get_url: p,
            ..
        } = decode_wire_cmd_b64(&raw).map_err(|e| anyhow::anyhow!("{e:?}"))?
        else {
            anyhow::bail!("expected RunRestore");
        };
        assert_eq!(k.expose_secret(), "AGE-SECRET-KEY-1TESTPRIVATEKEY");
        assert_eq!(
            p.as_ref().map(ExposeSecret::expose_secret),
            Some("https://s3.example.com/obj?sig=1")
        );
        assert!(validate_internal_base_url("http://10.0.1.5:8081").is_ok());
        for bad in [
            "https://u:p@h:8081",
            "http://h:8081/p",
            "http://h:8081?q=1",
            "http://h:0",
            "ftp://h:8081",
        ] {
            assert!(validate_internal_base_url(bad).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn terminate_ws_stream_mesh_enforces_hmac_and_strict_dto() -> anyhow::Result<()> {
        let server_secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
        let bad_json = r#"{"stream_id":"00000000-0000-0000-0000-000000000001","actor_user_id":"00000000-0000-0000-0000-000000000002","is_superadmin":false,"extra":1}"#;
        assert!(serde_json::from_str::<TerminateWsStreamMeshReq>(bad_json).is_err());

        let verifier = MeshVerifier::new(Some(server_secret));
        let wrong_client = MeshClient::new(Some(SecretString::from(
            "wrong-secret-00000000000000000000000".to_owned(),
        )))?;
        let ws = WorkspaceId::new_v4();
        let req_bytes = serde_json::to_vec(&TerminateWsStreamMeshReq {
            stream_id: Uuid::new_v4(),
            actor_user_id: UserId::new_v4(),
            is_superadmin: false,
        })?;
        let signed = wrong_client
            .sign("POST", "/internal/ws/terminate", ws, 0, &req_bytes)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let hdrs = headers_from_signed(&signed)?;

        match verifier.verify_headers("POST", "/internal/ws/terminate", &hdrs, &req_bytes) {
            Err(err) => assert_eq!(err.code(), ErrorCode::Unauthorized),
            Ok(_) => anyhow::bail!("expected forged mesh HMAC to fail with Unauthorized"),
        }
        Ok(())
    }
}
