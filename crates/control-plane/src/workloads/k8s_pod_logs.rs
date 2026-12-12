//! Kubernetes Pod SSE log streaming (`GET /api/v1/workloads/k8s/pods/{ns}/{pod}/logs`).

use std::collections::VecDeque;
use std::convert::Infallible;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::inventory::stream_bridge::bind_sse_revocation;
use crate::inventory::{StreamPoolKind, StreamQuotaPermit};
use crate::workloads::k8s::{
    resolve_workspace_k8s_client_pg, validate_k8s_dns_label, validate_k8s_ident,
};
use crate::workloads::rbac_scope::resolve_effective_k8s_cluster_id;
use crate::ws_registry::ActiveWsGuard;

const MAX_LOG_TAIL_LINES: u16 = 1000;
const DEFAULT_LOG_TAIL_LINES: u16 = 100;
const MAX_LINE_BUFFER_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
pub struct PodLogsQuery {
    pub container: Option<String>,
    pub tail_lines: Option<u16>,
    pub follow: Option<bool>,
    #[serde(default)]
    pub previous: Option<bool>,
    #[serde(default)]
    pub timestamps: Option<bool>,
    pub cluster_id: Option<ClusterId>,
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
    _ws_guard: ActiveWsGuard,
    _quota_permit: StreamQuotaPermit,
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
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, ns = %raw_ns, pod = %raw_pod))]
pub async fn pod_logs_sse(
    State(state): State<AppState>,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path((raw_ns, raw_pod)): Path<(String, String)>,
    Query(query): Query<PodLogsQuery>,
) -> Result<Response, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let opts = parse_pod_logs_params(&raw_ns, &raw_pod, &query)?;
    let resolved_cluster_id =
        resolve_effective_k8s_cluster_id(&state, ws.workspace_id, query.cluster_id).await?;
    policy.require_cluster(
        Capability::K8sRead,
        resolved_cluster_id,
        Some(&opts.ns),
        WorkspaceRole::Viewer,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ws.workspace_id, resolved_cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::ReadSse,
        ws.workspace_id,
        Some(auth.user_id),
    )?;
    let (cancel, ws_guard) = bind_sse_revocation(&state, ws.workspace_id, &auth);
    stream_pod_logs_response(state, client, opts, cancel, ws_guard, quota_permit).await
}

struct ParsedPodLogOpts {
    ns: String,
    pod: String,
    container: Option<String>,
    tail_lines: u16,
    follow: bool,
    previous: bool,
    timestamps: bool,
}

fn parse_pod_logs_params(
    raw_ns: &str,
    raw_pod: &str,
    query: &PodLogsQuery,
) -> Result<ParsedPodLogOpts, AppError> {
    let ns = validate_k8s_ident(raw_ns, "namespace")?;
    let pod = validate_k8s_ident(raw_pod, "pod")?;
    let container = query
        .container
        .as_deref()
        .map(|c| validate_k8s_dns_label(c, "container"))
        .transpose()?;
    let tail_lines = query.tail_lines.unwrap_or(DEFAULT_LOG_TAIL_LINES);
    if tail_lines > MAX_LOG_TAIL_LINES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "tail_lines must be <= 1000",
        ));
    }
    let previous = query.previous.unwrap_or(false);
    Ok(ParsedPodLogOpts {
        ns,
        pod,
        container,
        tail_lines,
        follow: query.follow.unwrap_or(!previous),
        previous,
        timestamps: query.timestamps.unwrap_or(true),
    })
}

async fn stream_pod_logs_response(
    state: AppState,
    client: crate::workloads::k8s_client::K8sClient,
    opts: ParsedPodLogOpts,
    cancel: CancellationToken,
    ws_guard: ActiveWsGuard,
    quota_permit: StreamQuotaPermit,
) -> Result<Response, AppError> {
    let body = client
        .open_log_stream_with_opts(
            &opts.ns,
            &opts.pod,
            crate::workloads::k8s_client::K8sPodLogOptions {
                container: opts.container.as_deref(),
                tail_lines: opts.tail_lines,
                follow: opts.follow,
                previous: opts.previous,
                timestamps: opts.timestamps,
            },
            cancel.clone(),
        )
        .await?;

    let heartbeat = state.config.stream_bridge.sse_heartbeat;
    let init = PodLogSseState {
        body,
        redactor: InStreamRedactor::new(),
        pending: Vec::new(),
        queued_lines: VecDeque::new(),
        finished: false,
        cancel: cancel.clone(),
        _guard: CancelOnDrop(cancel),
        _ws_guard: ws_guard,
        _quota_permit: quota_permit,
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
        .keep_alive(KeepAlive::new().interval(heartbeat))
        .into_response())
}
