//! Persistent outbound WebSocket/WSS Keep-Alive client, multiplexed session I/O, and reconnect loop.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, FrameKind, InStreamRedactor, MAX_TUNNEL_FRAME_BYTES, NodeId,
    RpcResponse, TUNNEL_PROTOCOL_VERSION, TunnelFrame, TunnelHeartbeat, WorkspaceId,
};
use futures_util::{SinkExt, StreamExt};
use rand::Rng as _;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{RwLock, Semaphore, mpsc, watch};
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_util::sync::CancellationToken;

use crate::config::AgentConfig;
pub use crate::dispatcher::{
    AgentDispatcher, CommandHandler, DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_MAX_BACKOFF, DEFAULT_SERVER_SILENCE_TIMEOUT, SessionEndReason, StreamRegistry,
    TunnelClientConfig, TunnelConnectError, fast_reconnect_delay, next_backoff_duration,
    next_backoff_duration_with_max,
};
use crate::health::AgentTelemetryState;
use crate::mtls::MtlsIdentity;
use crate::telemetry_proc::encode_single_sample_frame;

pub const OUTBOUND_CHANNEL_CAPACITY: usize = 64;
const MAX_CONCURRENT_RPCS: usize = 64;
const MAX_FALLBACK_RPC_ERROR_BYTES: usize = 256;

enum OutboundWsItem {
    Frame(TunnelFrame),
    Ping(Bytes),
    Pong(Bytes),
    Close,
}

fn sample_backoff(attempt: u32, max_backoff: Duration) -> Duration {
    let jitter: f64 = rand::thread_rng().gen_range(0.0..=1.0);
    next_backoff_duration_with_max(attempt, jitter, max_backoff)
}

fn build_heartbeat_frame<H: CommandHandler>(
    config: &AgentConfig,
    telemetry: &AgentTelemetryState,
    handler: &H,
) -> Option<TunnelFrame> {
    let hb = TunnelHeartbeat {
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        os_arch: std::env::consts::ARCH.to_owned(),
        host_shell_enabled: config.enable_host_shell,
        dropped_logs_total: telemetry.dropped_logs_total(),
        sent_at_ms: Some(Utc::now().timestamp_millis()),
        docker_available: Some(telemetry.docker_available()),
        swarm_active: Some(telemetry.swarm_active()),
        script_runner_enabled: config.script_runner.enabled,
        file_manager_enabled: config.host_files.is_enabled(),
        sysops_enabled: config.sysops.is_any_enabled(),
        health_summary: telemetry.health_summary(),
        agent_x25519_pubkey_hex: handler.x25519_pubkey_hex(),
        discovered_capabilities: telemetry.discovered_capabilities(),
    };
    match TunnelFrame::encode_heartbeat(&hb) {
        Ok(frame) => Some(frame),
        Err(err) => {
            tracing::error!(error = %err, "failed to encode TunnelHeartbeat frame");
            None
        }
    }
}

/// Runs the persistent outbound WebSocket tunnel loop with jittered `1s -> 30s` backoff until cancelled.
pub async fn run_tunnel_client<H>(
    config: Arc<AgentConfig>,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    shutdown: CancellationToken,
) where
    H: CommandHandler + 'static,
{
    run_tunnel_client_with_mtls(config, telemetry, handler, client_cfg, None, shutdown).await;
}

/// Runs the persistent outbound WebSocket/WSS tunnel loop with mTLS support and `Close(1001)` fast reconnect.
pub async fn run_tunnel_client_with_mtls<H>(
    config: Arc<AgentConfig>,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    mtls_state: Option<Arc<RwLock<Option<MtlsIdentity>>>>,
    shutdown: CancellationToken,
) where
    H: CommandHandler + 'static,
{
    let mut attempt: u32 = 0;

    loop {
        if shutdown.is_cancelled() {
            break;
        }

        let mtls_snapshot = match mtls_state {
            Some(ref state) => state.read().await.clone(),
            None => None,
        };
        let connected_start = Instant::now();
        let mut draining = false;
        let mut rotated = false;
        match connect_once_with_mtls(
            &config,
            telemetry.clone(),
            handler.clone(),
            client_cfg,
            mtls_snapshot.as_ref(),
            shutdown.clone(),
        )
        .await
        {
            Ok(SessionEndReason::Shutdown) => break,
            Ok(SessionEndReason::ServerDraining) => {
                draining = true;
                attempt = 0;
            }
            Ok(SessionEndReason::TokenRotated) => {
                rotated = true;
                attempt = 0;
            }
            Ok(reason) => {
                tracing::info!(
                    ?reason,
                    "outbound tunnel session ended; scheduling reconnect"
                );
                if connected_start.elapsed() >= client_cfg.heartbeat_interval {
                    attempt = 0;
                }
            }
            Err(TunnelConnectError::HttpRejected { status, ref body }) => {
                tracing::warn!(status, body = %body, "control-plane rejected tunnel handshake");
            }
            Err(TunnelConnectError::Transport(ref msg)) => {
                tracing::warn!(error = %msg, attempt, "outbound tunnel connection error");
            }
        }

        if shutdown.is_cancelled() {
            break;
        }

        telemetry.inc_reconnects();
        if rotated {
            continue;
        }
        let delay = if draining {
            let jitter: f64 = rand::thread_rng().gen_range(0.0..=1.0);
            fast_reconnect_delay(jitter)
        } else {
            let d = sample_backoff(attempt, client_cfg.max_backoff);
            attempt = attempt.saturating_add(1);
            d
        };

        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Establishes a single authenticated outbound WebSocket session and runs it until close or error.
pub async fn connect_once<H>(
    config: &AgentConfig,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    shutdown: CancellationToken,
) -> Result<SessionEndReason, TunnelConnectError>
where
    H: CommandHandler + 'static,
{
    connect_once_with_mtls(config, telemetry, handler, client_cfg, None, shutdown).await
}

#[tracing::instrument(skip(config, telemetry, handler, mtls_identity), fields(url = %config.control_plane_url))]
pub async fn connect_once_with_mtls<H>(
    config: &AgentConfig,
    telemetry: Arc<AgentTelemetryState>,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    mtls_identity: Option<&MtlsIdentity>,
    shutdown: CancellationToken,
) -> Result<SessionEndReason, TunnelConnectError>
where
    H: CommandHandler + 'static,
{
    let mut request = config
        .control_plane_url
        .as_str()
        .into_client_request()
        .map_err(|err| TunnelConnectError::Transport(err.to_string()))?;
    let live_token = handler.live_auth_token();
    let reconnect_rx = live_token.as_ref().map(|live| live.subscribe_reconnect());
    let active_token: Option<SecretString> = match live_token {
        Some(live) if live.is_rotated() => {
            live.current_secret().or_else(|| config.auth_token.clone())
        }
        Some(live) => config.auth_token.clone().or_else(|| live.current_secret()),
        None => config.auth_token.clone(),
    };
    if let Some(ref token) = active_token {
        let auth_header = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
            .map_err(|err| TunnelConnectError::Transport(err.to_string()))?;
        request.headers_mut().insert(AUTHORIZATION, auth_header);
    }

    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_TUNNEL_FRAME_BYTES))
        .max_frame_size(Some(MAX_TUNNEL_FRAME_BYTES));

    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    let connect_fut = async {
        if config.control_plane_url.starts_with("wss://") {
            let rustls_cfg = crate::mtls::build_rustls_client_config(
                config.ca_cert_path.as_deref(),
                mtls_identity,
            )
            .await
            .map_err(|err| TunnelConnectError::Transport(err.to_string()))?;
            let connector = tokio_tungstenite::Connector::Rustls(Arc::new(rustls_cfg));
            tokio_tungstenite::connect_async_tls_with_config(
                request,
                Some(ws_cfg),
                true,
                Some(connector),
            )
            .await
            .map_err(map_ws_connect_error)
        } else {
            connect_async_with_config(request, Some(ws_cfg), true)
                .await
                .map_err(map_ws_connect_error)
        }
    };

    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    let connect_fut = async {
        let _ = mtls_identity;
        connect_async_with_config(request, Some(ws_cfg), true)
            .await
            .map_err(map_ws_connect_error)
    };

    let (ws_stream, resp) = tokio::time::timeout(client_cfg.connect_timeout, connect_fut)
        .await
        .map_err(|_| TunnelConnectError::Transport("WebSocket connect timed out".to_owned()))??;

    if let Some(hdr_ws_raw) = resp.headers().get("x-workspace-id") {
        let parsed_ws = hdr_ws_raw
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<WorkspaceId>().ok());
        match parsed_ws {
            Some(hdr_ws) if hdr_ws == config.workspace_id => {}
            _ => {
                return Err(TunnelConnectError::Transport(
                    "aborting tunnel handshake: mismatched or invalid x-workspace-id header"
                        .to_owned(),
                ));
            }
        }
    }

    if let Some(hdr_node_raw) = resp.headers().get("x-node-id") {
        let Some(node_id) = hdr_node_raw
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<NodeId>().ok())
        else {
            return Err(TunnelConnectError::Transport(
                "aborting tunnel handshake: malformed x-node-id header".to_owned(),
            ));
        };
        if let Some(mtls_id) = mtls_identity
            && mtls_id.node_id != node_id
        {
            return Err(TunnelConnectError::Transport(format!(
                "aborting tunnel handshake: x-node-id {node_id} mismatches pinned mTLS SPIFFE node_id {}",
                mtls_id.node_id
            )));
        }
        handler
            .on_tunnel_handshake(config.workspace_id, node_id)
            .map_err(|msg| {
                TunnelConnectError::Transport(format!("aborting tunnel handshake: {msg}"))
            })?;
    }

    telemetry.set_tunnel_connected(true);
    tracing::info!("outbound agent tunnel connected");

    let result = run_active_session(
        ws_stream,
        config,
        &telemetry,
        handler,
        client_cfg,
        reconnect_rx,
        shutdown,
    )
    .await;
    telemetry.set_tunnel_connected(false);
    result
}

fn map_ws_connect_error(err: WsError) -> TunnelConnectError {
    match err {
        WsError::Http(resp) => {
            let status = resp.status().as_u16();
            let body = resp
                .body()
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            TunnelConnectError::HttpRejected { status, body }
        }
        other => TunnelConnectError::Transport(other.to_string()),
    }
}

async fn run_active_session<S, H>(
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
    config: &AgentConfig,
    telemetry: &AgentTelemetryState,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    mut reconnect_rx: Option<watch::Receiver<u64>>,
    shutdown: CancellationToken,
) -> Result<SessionEndReason, TunnelConnectError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    H: CommandHandler + 'static,
{
    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundWsItem>(OUTBOUND_CHANNEL_CAPACITY);
    let (frame_tx, mut frame_rx) = mpsc::channel::<TunnelFrame>(OUTBOUND_CHANNEL_CAPACITY);

    if let Some(hello) = build_heartbeat_frame(config, telemetry, handler.as_ref())
        && let Err(err) = out_tx.send(OutboundWsItem::Frame(hello)).await
    {
        return Err(TunnelConnectError::Transport(format!(
            "enqueue initial heartbeat failed: {err}"
        )));
    }

    let writer_cancel = CancellationToken::new();
    let bridge_cancel = writer_cancel.child_token();

    let writer_task_cancel = writer_cancel.clone();
    let mut writer_handle = tokio::spawn(async move {
        loop {
            let item = tokio::select! {
                () = writer_task_cancel.cancelled() => break,
                maybe_item = out_rx.recv() => match maybe_item {
                    Some(item) => item,
                    None => break,
                }
            };
            let ws_msg = match item {
                OutboundWsItem::Frame(frame) => match frame.encode() {
                    Ok(bytes) => Message::Binary(Bytes::from(bytes)),
                    Err(err) => {
                        tracing::warn!(error = %err, "dropping invalid/oversize outbound TunnelFrame");
                        continue;
                    }
                },
                OutboundWsItem::Ping(data) => Message::Ping(data),
                OutboundWsItem::Pong(data) => Message::Pong(data),
                OutboundWsItem::Close => {
                    match tokio::time::timeout(
                        Duration::from_secs(1),
                        ws_write.send(Message::Close(None)),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            tracing::debug!(error = %err, "closing outbound tunnel writer");
                        }
                        Err(_) => {
                            tracing::debug!("outbound tunnel close frame send timed out");
                        }
                    }
                    break;
                }
            };
            tokio::select! {
                () = writer_task_cancel.cancelled() => break,
                send_res = ws_write.send(ws_msg) => {
                    if let Err(err) = send_res {
                        tracing::debug!(error = %err, "outbound tunnel writer error");
                        break;
                    }
                }
            }
        }
    });

    let bridge_tx = out_tx.clone();
    let bridge_task_cancel = bridge_cancel.clone();
    let bridge_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = bridge_task_cancel.cancelled() => {
                    while let Ok(frame) = frame_rx.try_recv() {
                        match bridge_tx.try_send(OutboundWsItem::Frame(frame)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(item)) => {
                                match tokio::time::timeout(
                                    Duration::from_millis(250),
                                    bridge_tx.send(item),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {}
                                    _ => break,
                                }
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                    break;
                }
                maybe_frame = frame_rx.recv() => match maybe_frame {
                    Some(frame) => {
                        if bridge_tx.send(OutboundWsItem::Frame(frame)).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    });

    handler.on_tunnel_connected(frame_tx.clone(), bridge_cancel.child_token());

    let rpc_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_RPCS));
    let session_cancel = CancellationToken::new();
    let active_streams = StreamRegistry::new(session_cancel);
    let mut last_server_activity = Instant::now();
    // Defer initial periodic Heartbeat + Ping by one period; `hello` already sends the initial Heartbeat.
    let mut hb_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + client_cfg.heartbeat_interval,
        client_cfg.heartbeat_interval,
    );
    hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut metrics_rx = telemetry.subscribe_metrics();
    let mut metrics_open = true;
    if let Some(latest) = metrics_rx.borrow_and_update().clone()
        && (Utc::now() - latest.recorded_at) <= chrono::Duration::seconds(30)
        && let Some(frame) = encode_single_sample_frame(latest)
        && let Err(err) = out_tx.try_send(OutboundWsItem::Frame(frame))
    {
        tracing::debug!(error = %err, "outbound tunnel saturated skipping initial MetricsBatch");
    }

    let end_res = loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                if let Err(err) = out_tx.try_send(OutboundWsItem::Close) {
                    tracing::debug!(error = %err, "failed to queue close frame on shutdown");
                }
                break Ok(SessionEndReason::Shutdown);
            }
            rotated = wait_for_reconnect_signal(&mut reconnect_rx), if reconnect_rx.is_some() => {
                if rotated {
                    tracing::info!("agent auth token rotated; flushing ack and reconnecting tunnel");
                    break Ok(SessionEndReason::TokenRotated);
                }
                reconnect_rx = None;
            }
            res = metrics_rx.changed(), if metrics_open => {
                match res {
                    Ok(()) => {
                        if let Some(sample) = metrics_rx.borrow_and_update().clone()
                            && let Some(frame) = encode_single_sample_frame(sample)
                            && let Err(err) = out_tx.try_send(OutboundWsItem::Frame(frame))
                        {
                            tracing::debug!(error = %err, "outbound tunnel saturated skipping MetricsBatch");
                        }
                    }
                    Err(_) => {
                        metrics_open = false;
                    }
                }
            }
            _ = hb_interval.tick() => {
                if last_server_activity.elapsed() > client_cfg.silence_timeout {
                    tracing::warn!(
                        silence_ms = last_server_activity.elapsed().as_millis(),
                        "control-plane heartbeat silence exceeded timeout"
                    );
                    if let Err(err) = out_tx.try_send(OutboundWsItem::Close) {
                        tracing::debug!(error = %err, "failed to queue close on heartbeat timeout");
                    }
                    break Ok(SessionEndReason::HeartbeatTimeout);
                }
                if let Some(hb_frame) = build_heartbeat_frame(config, telemetry, handler.as_ref())
                    && let Err(err) = out_tx.try_send(OutboundWsItem::Frame(hb_frame))
                {
                    tracing::debug!(error = %err, "outbound tunnel saturated skipping heartbeat frame");
                }
                let ping_bytes = Bytes::from(Utc::now().timestamp_millis().to_be_bytes().to_vec());
                if let Err(err) = out_tx.try_send(OutboundWsItem::Ping(ping_bytes)) {
                    tracing::debug!(error = %err, "outbound tunnel saturated skipping WS ping");
                }
            }
            incoming = ws_read.next() => {
                match incoming {
                    Some(Ok(Message::Binary(raw))) => {
                        last_server_activity = Instant::now();
                        if raw.len() > MAX_TUNNEL_FRAME_BYTES {
                            tracing::warn!(len = raw.len(), "dropping oversize inbound WS binary frame");
                            continue;
                        }
                        match TunnelFrame::decode(&raw) {
                            Ok(frame) => {
                                handle_inbound_frame(
                                    frame,
                                    &handler,
                                    &frame_tx,
                                    &rpc_sem,
                                    &active_streams,
                                );
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "invalid TunnelFrame received from control-plane");
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_server_activity = Instant::now();
                        if let Err(err) = out_tx.try_send(OutboundWsItem::Pong(payload)) {
                            tracing::debug!(error = %err, "failed to queue WS pong");
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Text(_))) => {
                        last_server_activity = Instant::now();
                    }
                    Some(Ok(Message::Close(Some(cf)))) if cf.code == CloseCode::Away => {
                        tracing::info!(
                            reason = %cf.reason,
                            "control-plane sent Close(1001 GoingAway); scheduling fast reconnect"
                        );
                        break Ok(SessionEndReason::ServerDraining);
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break Ok(SessionEndReason::RemoteClosed);
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(err)) => {
                        break Err(TunnelConnectError::Transport(err.to_string()));
                    }
                }
            }
        }
    };

    active_streams.close_all();
    handler.on_tunnel_disconnected();
    bridge_cancel.cancel();
    drop(frame_tx);
    if matches!(
        end_res,
        Ok(SessionEndReason::RemoteClosed | SessionEndReason::ServerDraining) | Err(_)
    ) {
        writer_cancel.cancel();
    }
    if let Err(err) = bridge_handle.await {
        tracing::debug!(error = %err, "tunnel bridge task join error");
    }
    if matches!(end_res, Ok(SessionEndReason::TokenRotated)) {
        match tokio::time::timeout(Duration::from_secs(1), out_tx.send(OutboundWsItem::Close)).await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "failed to queue close frame after token rotation");
            }
            Err(_) => {
                tracing::debug!("timed out queueing close frame after token rotation");
            }
        }
    }
    drop(out_tx);
    match tokio::time::timeout(Duration::from_secs(2), &mut writer_handle).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "tunnel writer task join error");
        }
        Err(_) => {
            writer_cancel.cancel();
            writer_handle.abort();
            tracing::debug!("tunnel writer task timed out on teardown; aborted");
        }
    }
    end_res
}

fn handle_inbound_frame<H>(
    frame: TunnelFrame,
    handler: &Arc<H>,
    frame_tx: &mpsc::Sender<TunnelFrame>,
    rpc_sem: &Arc<Semaphore>,
    active_streams: &StreamRegistry,
) where
    H: CommandHandler + 'static,
{
    match frame.kind {
        FrameKind::RpcRequest => {
            let stream_id = frame.stream_id;
            let req = match frame.decode_rpc_request() {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(error = %err, "invalid RpcRequest received");
                    return;
                }
            };
            let permit = match Arc::clone(rpc_sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    tracing::warn!(rpc_id = %req.id, "agent RPC concurrency limit reached");
                    let busy = RpcResponse {
                        id: req.id,
                        resp: AgentResponse::Error {
                            code: ErrorCode::RateLimited,
                            message: "agent RPC concurrency limit exceeded".to_owned(),
                        },
                    };
                    if let Ok(mut resp_frame) = TunnelFrame::encode_rpc_response(&busy) {
                        resp_frame.stream_id = stream_id;
                        if let Err(err) = frame_tx.try_send(resp_frame) {
                            tracing::debug!(error = %err, "failed to send busy RPC response");
                        }
                    }
                    return;
                }
            };
            let h = Arc::clone(handler);
            let tx = frame_tx.clone();
            let reg = active_streams.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let rpc_id = req.id;
                let resp = h.handle_rpc_request(stream_id, req, tx.clone(), &reg).await;
                let notify_token_rotated = matches!(
                    resp,
                    AgentResponse::AgentTokenRotated(ref ack) if ack.applied
                );
                let (resp_frame, primary_ok) =
                    encode_rpc_response_or_fallback(rpc_id, stream_id, resp);
                if let Some(resp_frame) = resp_frame {
                    if let Err(err) = tx.send(resp_frame).await {
                        tracing::debug!(error = %err, "tunnel closed before RPC response sent");
                    } else if primary_ok
                        && notify_token_rotated
                        && let Some(live) = h.live_auth_token()
                    {
                        live.notify_reconnect();
                    }
                }
            });
        }
        FrameKind::StreamData | FrameKind::StreamClose => {
            if frame.kind == FrameKind::StreamClose {
                handler.on_stream_close(frame.stream_id);
            }
            active_streams.dispatch_inbound(frame);
        }
        FrameKind::Heartbeat
        | FrameKind::MetricsBatch
        | FrameKind::LogBatch
        | FrameKind::RpcResponse
        | FrameKind::BackupProgress
        | FrameKind::LogArchiveManifest => {
            let _unused = TUNNEL_PROTOCOL_VERSION;
        }
    }
}

/// Zero-Silent-Drop encoder: always emits a bounded fallback `AgentResponse::Error` preserving
/// `req_id` and `stream_id` if primary `RpcResponse` encoding fails so control-plane never hangs.
fn encode_rpc_response_or_fallback(
    rpc_id: uuid::Uuid,
    stream_id: u64,
    resp: AgentResponse,
) -> (Option<TunnelFrame>, bool) {
    let rpc_resp = RpcResponse { id: rpc_id, resp };
    match TunnelFrame::encode_rpc_response(&rpc_resp) {
        Ok(mut frame) => {
            frame.stream_id = stream_id;
            (Some(frame), true)
        }
        Err(err) => {
            let raw_msg = format!("agent failed to encode RPC response: {err}");
            let scrubbed = InStreamRedactor::redact_str(&raw_msg);
            tracing::error!(
                req_id = %rpc_id,
                stream_id,
                error = %scrubbed,
                "failed to encode RpcResponse; sending bounded fallback Error frame"
            );
            let bounded_msg =
                crate::docker_ops::truncate_utf8_bytes(&scrubbed, MAX_FALLBACK_RPC_ERROR_BYTES);
            let fallback = RpcResponse {
                id: rpc_id,
                resp: AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: bounded_msg,
                },
            };
            match TunnelFrame::encode_rpc_response(&fallback) {
                Ok(mut frame) => {
                    frame.stream_id = stream_id;
                    (Some(frame), false)
                }
                Err(fallback_err) => {
                    let scrubbed_fallback = InStreamRedactor::redact_str(&fallback_err.to_string());
                    tracing::error!(
                        req_id = %rpc_id,
                        stream_id,
                        error = %scrubbed_fallback,
                        "failed to encode fallback RpcResponse error frame"
                    );
                    (None, false)
                }
            }
        }
    }
}

async fn wait_for_reconnect_signal(rx: &mut Option<watch::Receiver<u64>>) -> bool {
    match rx {
        Some(receiver) => receiver.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}
