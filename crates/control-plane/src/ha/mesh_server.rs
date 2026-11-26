use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use common::{ErrorCode, FrameKind, NodeId, TUNNEL_PROTOCOL_VERSION, TunnelFrame, WorkspaceId};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::error::AppError;
use crate::inventory::node_state::StreamChunk;
use crate::inventory::{AgentStreamHandle, TunnelHub};

use super::mesh::{
    InternalErrorPayload, InternalRpcRequest, InternalStreamAck, InternalStreamInit, MeshVerifier,
};

const MAX_INTERNAL_RPC_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
pub struct MeshServerState {
    pub tunnel_hub: Arc<TunnelHub>,
    pub verifier: MeshVerifier,
    pub shutdown: CancellationToken,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceQuery {
    max_generation: i64,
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
        .layer(DefaultBodyLimit::max(MAX_INTERNAL_RPC_BODY_BYTES))
        .with_state(state)
}

/// Binds the `:8081` internal mesh TCP listener and returns it plus its local address.
pub async fn bind_mesh_listener(addr: SocketAddr) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    Ok((listener, local_addr))
}

/// Serves the `:8081` internal replica mesh until `shutdown` is cancelled.
pub async fn serve_mesh(
    listener: TcpListener,
    state: MeshServerState,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let app = internal_mesh_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown.cancelled().await;
        })
        .await?;
    Ok(())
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

    let timeout = Duration::from_millis(req.timeout_ms.clamp(100, 60_000));
    match state
        .tunnel_hub
        .dispatch_local_rpc_in_workspace(
            verified.workspace_id,
            node_id,
            Some(verified.generation),
            req.cmd,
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
    Query(query): Query<FenceQuery>,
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

    let fenced = state
        .tunnel_hub
        .fence_local_node_if_generation_lte(verified.workspace_id, node_id, query.max_generation)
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

    ws.on_upgrade(move |socket| {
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

    let handle = match state
        .tunnel_hub
        .open_local_stream_in_workspace(workspace_id, node_id, Some(expected_generation), init.cmd)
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
    socket.send(Message::Text(json.into())).await.is_ok()
}

async fn bridge_socket_to_agent_handle(
    socket: WebSocket,
    mut handle: AgentStreamHandle,
    shutdown: CancellationToken,
) {
    let stream_id = handle.stream_id();
    let (mut ws_write, mut ws_read) = socket.split();

    loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                if let Err(err) = ws_write.send(Message::Close(None)).await {
                    tracing::debug!(error = %err, "mesh stream WS close on shutdown ended");
                }
                break;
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
                            if ws_write.send(Message::Binary(Bytes::from(bytes))).await.is_err() {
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
                    let close_frame = TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        stream_id,
                        kind: FrameKind::StreamClose,
                        payload: Vec::new(),
                    };
                    if let Ok(bytes) = close_frame.encode()
                        && ws_write.send(Message::Binary(Bytes::from(bytes))).await.is_err()
                    {
                        tracing::debug!("mesh stream close frame write ended");
                    }
                    break;
                }
                None => {
                    if let Err(err) = ws_write.send(Message::Close(None)).await {
                        tracing::debug!(error = %err, "mesh stream WS close on EOF ended");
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
                            if handle.send_data(frame.payload).await.is_err() {
                                break;
                            }
                        }
                        FrameKind::StreamClose => {
                            if let Err(err) = handle.close().await {
                                tracing::debug!(error = ?err, "mesh stream handle close ended");
                            }
                            return;
                        }
                        _ => {}
                    }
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
}

fn internal_error_response(err: AppError) -> Response {
    let status = err.status();
    let code = err.code();
    let message = err.message().to_owned();
    (status, axum::Json(InternalErrorPayload { code, message })).into_response()
}
