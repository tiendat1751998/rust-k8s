//! WebSocket bidirectional relay between browser WS and Kubernetes `v4.channel.k8s.io` Exec WS.

use std::time::{Duration, Instant};

use axum::extract::ws::{Message as AxumWsMsg, WebSocket};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{InStreamRedactor, MAX_TERMINAL_STDIN_B64_LEN, TerminalStreamFrame};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Bytes as TungBytes;
use tokio_tungstenite::tungstenite::protocol::Message as TungMsg;
use tokio_util::sync::CancellationToken;

use crate::http::ws_keepalive::{WS_PING_SEND_TIMEOUT, WsKeepalive, WsKeepaliveAction};
use crate::inventory::pty_recording::PtyRecorder;
use crate::terminal_relay::RelayOutcome;
use crate::workloads::k8s_client::PinnedStream;
use crate::ws_registry::{WsFencingTarget, check_ws_session_active};

const WS_DB_FENCING_INTERVAL: Duration = Duration::from_secs(15);

pub(crate) async fn relay_k8s_exec_ws(
    mut client_ws: WebSocket,
    mut k8s_ws: WebSocketStream<PinnedStream>,
    idle_timeout: Duration,
    hard_cap: Duration,
    shutdown: CancellationToken,
    mut recorder: Option<&mut PtyRecorder>,
    fencing: Option<WsFencingTarget>,
) -> RelayOutcome {
    let started = Instant::now();
    let mut exit_code = 0_i32;
    let mut redactor_out = InStreamRedactor::new();
    let mut redactor_err = InStreamRedactor::new();
    let idle_timer = tokio::time::sleep(idle_timeout);
    let hard_timer = tokio::time::sleep(hard_cap);
    tokio::pin!(idle_timer);
    tokio::pin!(hard_timer);
    let mut keepalive = WsKeepalive::new();
    let mut fencing_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + WS_DB_FENCING_INTERVAL,
        WS_DB_FENCING_INTERVAL,
    );
    fencing_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = &mut hard_timer => break,
            () = &mut idle_timer => break,
            _ = fencing_tick.tick(), if fencing.is_some() => {
                if let Some(ref target) = fencing {
                    match check_ws_session_active(target).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::info!(
                                workspace_id = %target.workspace_id,
                                user_id = %target.user_id,
                                "terminating k8s exec WS: PG16 session or membership revoked"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "transient DB error checking k8s exec WS fencing");
                        }
                    }
                }
            }
            action = keepalive.next_action() => {
                match action {
                    WsKeepaliveAction::TimedOut => {
                        tracing::debug!("k8s exec WS pong timeout exceeded; dropping dead socket");
                        break;
                    }
                    WsKeepaliveAction::SendPing => {
                        if !matches!(
                            tokio::time::timeout(
                                WS_PING_SEND_TIMEOUT,
                                client_ws.send(WsKeepalive::ping_message()),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                }
            }
            up_msg = k8s_ws.next() => {
                match up_msg {
                    Some(Ok(TungMsg::Binary(bytes))) if !bytes.is_empty() => {
                        idle_timer.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        let ch = bytes[0];
                        let body = &bytes[1..];
                        let frame_opt = match ch {
                            1 => {
                                let scrubbed = redactor_out.redact_chunk(body);
                                if let Some(ref mut rec) = recorder {
                                    rec.record_scrubbed_output(&scrubbed);
                                }
                                (!scrubbed.is_empty()).then(|| TerminalStreamFrame::Stdout {
                                    data_b64: B64.encode(&scrubbed),
                                })
                            }
                            2 => {
                                let scrubbed = redactor_err.redact_chunk(body);
                                if let Some(ref mut rec) = recorder {
                                    rec.record_scrubbed_output(&scrubbed);
                                }
                                (!scrubbed.is_empty()).then(|| TerminalStreamFrame::Stderr {
                                    data_b64: B64.encode(&scrubbed),
                                })
                            }
                            3 => {
                                let code = parse_k8s_exec_exit_code(body);
                                exit_code = code;
                                Some(TerminalStreamFrame::Exit { code })
                            }
                            _ => None,
                        };
                        if let Some(frame) = frame_opt
                            && let Ok(txt) = serde_json::to_string(&frame)
                            && !matches!(
                                tokio::time::timeout(
                                    WS_PING_SEND_TIMEOUT,
                                    client_ws.send(AxumWsMsg::Text(txt.into())),
                                )
                                .await,
                                Ok(Ok(()))
                            )
                        {
                            break;
                        }
                    }
                    Some(Ok(TungMsg::Ping(p))) => {
                        match tokio::time::timeout(
                            WS_PING_SEND_TIMEOUT,
                            k8s_ws.send(TungMsg::Pong(p)),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            _ => break,
                        }
                    }
                    Some(Ok(TungMsg::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
            cli_msg = client_ws.next() => {
                match cli_msg {
                    Some(Ok(AxumWsMsg::Text(txt))) => {
                        let Ok(frame) = serde_json::from_str::<TerminalStreamFrame>(&txt) else {
                            continue;
                        };
                        let payload_opt = match frame {
                            TerminalStreamFrame::Stdin { data_b64 } => {
                                if data_b64.len() <= MAX_TERMINAL_STDIN_B64_LEN
                                    && let Ok(raw) = B64.decode(data_b64.as_bytes())
                                    && raw.len() <= 64 * 1024
                                {
                                    let mut buf = Vec::with_capacity(1 + raw.len());
                                    buf.push(0);
                                    buf.extend_from_slice(&raw);
                                    Some(buf)
                                } else {
                                    None
                                }
                            }
                            TerminalStreamFrame::Resize { cols, rows } => {
                                let (c, r) = TerminalStreamFrame::clamped_dims(cols, rows);
                                if let Some(ref mut rec) = recorder {
                                    rec.set_size(c, r);
                                }
                                let resize_json = serde_json::to_vec(&json!({ "Width": c, "Height": r }))
                                    .unwrap_or_default();
                                let mut buf = Vec::with_capacity(1 + resize_json.len());
                                buf.push(4);
                                buf.extend_from_slice(&resize_json);
                                Some(buf)
                            }
                            _ => None,
                        };
                        if let Some(payload) = payload_opt {
                            idle_timer.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            if !matches!(
                                tokio::time::timeout(
                                    WS_PING_SEND_TIMEOUT,
                                    k8s_ws.send(TungMsg::Binary(TungBytes::from(payload))),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                    }
                    Some(Ok(AxumWsMsg::Ping(p))) => {
                        match tokio::time::timeout(
                            WS_PING_SEND_TIMEOUT,
                            client_ws.send(AxumWsMsg::Pong(p)),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            _ => break,
                        }
                    }
                    Some(Ok(AxumWsMsg::Pong(_))) => {
                        keepalive.record_pong();
                    }
                    Some(Ok(AxumWsMsg::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    for (is_err, tail) in [
        (false, redactor_out.finish()),
        (true, redactor_err.finish()),
    ] {
        if tail.is_empty() {
            continue;
        }
        if let Some(ref mut rec) = recorder {
            rec.record_scrubbed_output(&tail);
        }
        let data_b64 = B64.encode(&tail);
        let frame = if is_err {
            TerminalStreamFrame::Stderr { data_b64 }
        } else {
            TerminalStreamFrame::Stdout { data_b64 }
        };
        if let Ok(txt) = serde_json::to_string(&frame)
            && let Ok(Err(err)) = tokio::time::timeout(
                Duration::from_millis(250),
                client_ws.send(AxumWsMsg::Text(txt.into())),
            )
            .await
        {
            tracing::trace!(error = %err, "k8s exec trailing redacted tail send skipped");
        }
    }

    if let Ok(Err(err)) = tokio::time::timeout(
        Duration::from_secs(1),
        client_ws.send(AxumWsMsg::Close(None)),
    )
    .await
    {
        tracing::trace!(error = %err, "k8s exec browser ws close skipped");
    }
    if let Ok(Err(err)) = tokio::time::timeout(Duration::from_secs(1), k8s_ws.close(None)).await {
        tracing::trace!(error = %err, "k8s exec upstream ws close skipped");
    }
    RelayOutcome {
        duration_secs: started.elapsed().as_secs(),
        exit_code,
    }
}

fn parse_k8s_exec_exit_code(raw: &[u8]) -> i32 {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return 0;
    };
    if v.get("status").and_then(Value::as_str) == Some("Success") {
        return 0;
    }
    v.pointer("/details/causes")
        .and_then(Value::as_array)
        .and_then(|causes| {
            causes.iter().find_map(|c| {
                (c.get("reason").and_then(Value::as_str) == Some("ExitCode"))
                    .then(|| c.get("message").and_then(Value::as_str))
                    .flatten()
                    .and_then(|m| m.parse::<i32>().ok())
            })
        })
        .unwrap_or(1)
}
