//! Kubernetes Pod SSE log streaming (`InStreamRedactor` + `CancellationToken`) and Pod WS Exec (`v4.channel.k8s.io`).

use std::collections::VecDeque;
use std::convert::Infallible;
use std::time::Duration;

use axum::Router;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    ClusterId, ErrorCode, InStreamRedactor, MAX_TERMINAL_STDIN_B64_LEN, TerminalStreamFrame,
    WorkspaceId,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Bytes as TungBytes;
use tokio_tungstenite::tungstenite::protocol::Message as TungMsg;
use tokio_util::sync::CancellationToken;

use crate::AppState;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole, WsScope};
use crate::error::AppError;
use crate::terminal_relay::{
    OptionalWorkspaceContext, authenticate_ws_ticket_and_role, resolve_ws_workspace_id,
};
use crate::workloads::docker::DEFAULT_EXEC_IDLE_TIMEOUT;
use crate::workloads::k8s::{
    K8sResourceKind, K8sTestOverride, OptionalK8sOverride, parse_k8s_target,
    resolve_workspace_k8s_client, validate_k8s_ident,
};
use crate::workloads::k8s_client::PinnedStream;

const MAX_LOG_TAIL_LINES: u16 = 1000;
const DEFAULT_LOG_TAIL_LINES: u16 = 100;
const MAX_LINE_BUFFER_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
pub struct PodLogsQuery {
    pub container: Option<String>,
    pub tail_lines: Option<u16>,
    pub follow: Option<bool>,
    pub cluster_id: Option<ClusterId>,
}

#[derive(Debug, Deserialize)]
pub struct K8sExecWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub cluster_id: Option<ClusterId>,
    pub namespace: Option<String>,
    pub container: Option<String>,
    pub cmd: Option<String>,
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct PodLogSseState {
    body: Incoming,
    redactor: InStreamRedactor,
    pending: Vec<u8>,
    queued_lines: VecDeque<String>,
    finished: bool,
    cancel: CancellationToken,
    _guard: CancelOnDrop,
}

impl PodLogSseState {
    fn drain_complete_lines(&mut self) {
        while let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
            let line_bytes: Vec<u8> = self.pending.drain(..=pos).collect();
            let trimmed = line_bytes
                .strip_suffix(b"\n")
                .unwrap_or(&line_bytes)
                .strip_suffix(b"\r")
                .unwrap_or_else(|| line_bytes.strip_suffix(b"\n").unwrap_or(&line_bytes));
            let line = String::from_utf8_lossy(trimmed).into_owned();
            self.queued_lines.push_back(line);
        }
        if self.pending.len() >= MAX_LINE_BUFFER_BYTES {
            let chunk = core::mem::take(&mut self.pending);
            self.queued_lines
                .push_back(String::from_utf8_lossy(&chunk).into_owned());
        }
    }

    fn flush_remaining(&mut self) {
        let tail = self.redactor.finish();
        if !tail.is_empty() {
            self.pending.extend_from_slice(&tail);
        }
        self.drain_complete_lines();
        if !self.pending.is_empty() {
            let rest = core::mem::take(&mut self.pending);
            self.queued_lines
                .push_back(String::from_utf8_lossy(&rest).into_owned());
        }
    }
}

/// `GET /api/v1/workloads/k8s/pods/{ns}/{pod}/logs` (`viewer+`, SSE + `InStreamRedactor` + `CancellationToken`).
#[tracing::instrument(skip(state, test_override), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, ns = %raw_ns, pod = %raw_pod))]
pub async fn pod_logs_sse(
    State(state): State<AppState>,
    auth: AuthUser,
    ws: WorkspaceContext,
    OptionalK8sOverride(test_override): OptionalK8sOverride,
    Path((raw_ns, raw_pod)): Path<(String, String)>,
    Query(query): Query<PodLogsQuery>,
) -> Result<Response, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let pod = validate_k8s_ident(&raw_pod, "pod")?;
    let container = query
        .container
        .as_deref()
        .map(|c| validate_k8s_ident(c, "container"))
        .transpose()?;
    let tail_lines = query.tail_lines.unwrap_or(DEFAULT_LOG_TAIL_LINES);
    if tail_lines > MAX_LOG_TAIL_LINES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "tail_lines must be <= 1000",
        ));
    }
    let follow = query.follow.unwrap_or(true);
    let client = resolve_workspace_k8s_client(
        &state,
        ws.workspace_id,
        query.cluster_id,
        test_override.as_ref(),
    )
    .await?
    .ok_or_else(|| {
        AppError::new(
            ErrorCode::NotFound,
            "no Kubernetes cluster configured in workspace",
        )
    })?;

    let cancel = state.shutdown.child_token();
    let body = client
        .open_log_stream(
            &ns,
            &pod,
            container.as_deref(),
            tail_lines,
            follow,
            cancel.clone(),
        )
        .await?;

    let init = PodLogSseState {
        body,
        redactor: InStreamRedactor::new(),
        pending: Vec::new(),
        queued_lines: VecDeque::new(),
        finished: false,
        cancel: cancel.clone(),
        _guard: CancelOnDrop(cancel),
    };

    let sse_stream = futures_util::stream::unfold(init, |mut st| async move {
        loop {
            if let Some(line) = st.queued_lines.pop_front() {
                return Some((Ok::<Event, Infallible>(Event::default().data(line)), st));
            }
            if st.finished {
                return None;
            }
            let frame_res = tokio::select! {
                biased;
                () = st.cancel.cancelled() => {
                    return None;
                }
                next = st.body.frame() => next,
            };
            match frame_res {
                Some(Ok(frame)) => {
                    if let Some(chunk) = frame.data_ref() {
                        let scrubbed = st.redactor.redact_chunk(chunk);
                        if !scrubbed.is_empty() {
                            st.pending.extend_from_slice(&scrubbed);
                            st.drain_complete_lines();
                        }
                    }
                }
                Some(Err(err)) => {
                    tracing::debug!(error = %err, "k8s pod log stream ended with read error");
                    st.flush_remaining();
                    st.finished = true;
                }
                None => {
                    st.flush_remaining();
                    st.finished = true;
                }
            }
        }
    });

    Ok(Sse::new(sse_stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(5)))
        .into_response())
}

/// Configurable K8s Pod Exec WS router for deterministic sub-second idle timeout tests.
pub fn k8s_exec_stream_router_with_timeout(idle_timeout: Duration) -> Router<AppState> {
    Router::new().route(
        "/api/v1/workloads/k8s/{id}/exec",
        get(
            move |state: State<AppState>,
                  Path(raw_id): Path<String>,
                  Query(query): Query<K8sExecWsQuery>,
                  headers: HeaderMap,
                  OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
                  OptionalK8sOverride(k8s_ov): OptionalK8sOverride,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                exec_k8s_ws_with_timeout(
                    state.0,
                    raw_id,
                    query,
                    headers,
                    ext_ws,
                    k8s_ov,
                    ws,
                    idle_timeout,
                )
                .await
            },
        ),
    )
}

/// `GET /api/v1/workloads/k8s/{id}/exec` (`operator+`, `WsScope::Exec`, `15m` idle timeout).
pub async fn exec_k8s_ws(
    state: AppState,
    raw_id: String,
    query: K8sExecWsQuery,
    headers: HeaderMap,
    ext_ws: Option<WorkspaceContext>,
    k8s_ov: Option<K8sTestOverride>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    exec_k8s_ws_with_timeout(
        state,
        raw_id,
        query,
        headers,
        ext_ws,
        k8s_ov,
        ws,
        DEFAULT_EXEC_IDLE_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn exec_k8s_ws_with_timeout(
    state: AppState,
    raw_id: String,
    query: K8sExecWsQuery,
    headers: HeaderMap,
    ext_ws: Option<WorkspaceContext>,
    k8s_ov: Option<K8sTestOverride>,
    ws_res: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    idle_timeout: Duration,
) -> Result<Response, AppError> {
    let workspace_id = resolve_ws_workspace_id(query.workspace_id, &headers, ext_ws)?;
    let (_auth_user, role, _step_up) = authenticate_ws_ticket_and_role(
        &state,
        query.ticket.as_deref(),
        WsScope::Exec,
        workspace_id,
        ext_ws,
    )
    .await?;

    if !role.satisfies(WorkspaceRole::Operator) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "operator or admin role is required for pod exec",
        ));
    }

    let ws = ws_res
        .map_err(|rej| AppError::new(ErrorCode::InvalidInput, rej.body_text()))?
        .max_message_size(256 * 1024)
        .max_frame_size(256 * 1024);

    let target = parse_k8s_target(
        &raw_id,
        query.namespace.as_deref(),
        Some("pod"),
        K8sResourceKind::Pod,
    )?;
    let container = query
        .container
        .as_deref()
        .map(|c| validate_k8s_ident(c, "container"))
        .transpose()?;
    let cmd_vec: Vec<String> = match query
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw.split_whitespace().map(str::to_owned).collect(),
        None => vec!["/bin/sh".to_owned(), "-i".to_owned()],
    };

    let client =
        resolve_workspace_k8s_client(&state, workspace_id, query.cluster_id, k8s_ov.as_ref())
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "no Kubernetes cluster configured in workspace",
                )
            })?;

    let k8s_ws = client
        .open_exec_ws(
            &target.namespace,
            &target.name,
            container.as_deref(),
            &cmd_vec,
        )
        .await?;
    let cancel = state.shutdown.child_token();

    Ok(ws.on_upgrade(move |socket| relay_k8s_exec_ws(socket, k8s_ws, idle_timeout, cancel)))
}

async fn relay_k8s_exec_ws(
    mut client_ws: WebSocket,
    mut k8s_ws: WebSocketStream<PinnedStream>,
    idle_timeout: Duration,
    shutdown: CancellationToken,
) {
    let mut redactor_out = InStreamRedactor::new();
    let mut redactor_err = InStreamRedactor::new();
    let timer = tokio::time::sleep(idle_timeout);
    tokio::pin!(timer);

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = &mut timer => break,
            up_msg = k8s_ws.next() => {
                match up_msg {
                    Some(Ok(TungMsg::Binary(bytes))) if !bytes.is_empty() => {
                        timer.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        let ch = bytes[0];
                        let body = &bytes[1..];
                        let frame_opt = match ch {
                            1 => {
                                let scrubbed = redactor_out.redact_chunk(body);
                                (!scrubbed.is_empty()).then(|| TerminalStreamFrame::Stdout {
                                    data_b64: B64.encode(&scrubbed),
                                })
                            }
                            2 => {
                                let scrubbed = redactor_err.redact_chunk(body);
                                (!scrubbed.is_empty()).then(|| TerminalStreamFrame::Stderr {
                                    data_b64: B64.encode(&scrubbed),
                                })
                            }
                            3 => {
                                let code = parse_k8s_exec_exit_code(body);
                                Some(TerminalStreamFrame::Exit { code })
                            }
                            _ => None,
                        };
                        if let Some(frame) = frame_opt
                            && let Ok(txt) = serde_json::to_string(&frame)
                            && client_ws.send(AxumWsMsg::Text(txt.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(TungMsg::Ping(p))) => {
                        if k8s_ws.send(TungMsg::Pong(p)).await.is_err() {
                            break;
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
                            timer.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            if k8s_ws.send(TungMsg::Binary(TungBytes::from(payload))).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(AxumWsMsg::Ping(p))) => {
                        if client_ws.send(AxumWsMsg::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(AxumWsMsg::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    if let Err(err) = client_ws.send(AxumWsMsg::Close(None)).await {
        tracing::trace!(error = %err, "k8s exec browser ws close skipped");
    }
    if let Err(err) = k8s_ws.close(None).await {
        tracing::trace!(error = %err, "k8s exec upstream ws close skipped");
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
