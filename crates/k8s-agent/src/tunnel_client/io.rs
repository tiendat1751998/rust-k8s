use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, FrameKind, MAX_TUNNEL_FRAME_BYTES, RpcResponse,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{Semaphore, mpsc};
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_util::sync::CancellationToken;

use super::{
    CommandHandler, OUTBOUND_CHANNEL_CAPACITY, SessionEndReason, StreamRegistry,
    TunnelClientConfig, TunnelConnectError, build_heartbeat_frame,
};
use crate::config::AgentConfig;
use crate::health::AgentTelemetryState;
use crate::telemetry_proc::encode_single_sample_frame;

const MAX_CONCURRENT_RPCS: usize = 64;

enum OutboundWsItem {
    Frame(TunnelFrame),
    Ping(Bytes),
    Pong(Bytes),
    Close,
}

pub(super) async fn run_active_session<S, H>(
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
    config: &AgentConfig,
    telemetry: &AgentTelemetryState,
    handler: Arc<H>,
    client_cfg: TunnelClientConfig,
    shutdown: CancellationToken,
) -> Result<SessionEndReason, TunnelConnectError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    H: CommandHandler + 'static,
{
    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<OutboundWsItem>(OUTBOUND_CHANNEL_CAPACITY);
    let (frame_tx, mut frame_rx) = mpsc::channel::<TunnelFrame>(OUTBOUND_CHANNEL_CAPACITY);

    if let Some(hello) = build_heartbeat_frame(config, telemetry)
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
                () = bridge_task_cancel.cancelled() => break,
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

    let rpc_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_RPCS));
    let session_cancel = CancellationToken::new();
    let active_streams = StreamRegistry::new(session_cancel);
    let mut last_server_activity = Instant::now();
    // Defer initial periodic Heartbeat + Ping by one period; `hello` (L49) already sends the initial Heartbeat.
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
                if let Some(hb_frame) = build_heartbeat_frame(config, telemetry)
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

    bridge_cancel.cancel();
    active_streams.close_all();
    if matches!(
        end_res,
        Ok(SessionEndReason::RemoteClosed | SessionEndReason::ServerDraining) | Err(_)
    ) {
        writer_cancel.cancel();
    }
    drop(frame_tx);
    drop(out_tx);
    if let Err(err) = bridge_handle.await {
        tracing::debug!(error = %err, "tunnel bridge task join error");
    }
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
                let resp = h
                    .handle_command_with_context(stream_id, req.cmd, tx.clone(), &reg)
                    .await;
                let rpc_resp = RpcResponse { id: req.id, resp };
                match TunnelFrame::encode_rpc_response(&rpc_resp) {
                    Ok(mut resp_frame) => {
                        resp_frame.stream_id = stream_id;
                        if let Err(err) = tx.send(resp_frame).await {
                            tracing::debug!(error = %err, "tunnel closed before RPC response sent");
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "failed to encode RpcResponse");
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
        | FrameKind::RpcResponse => {
            let _unused = TUNNEL_PROTOCOL_VERSION;
        }
    }
}
