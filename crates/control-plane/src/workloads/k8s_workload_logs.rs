//! Kubernetes Multi-Pod SSE Log Multiplexer (`GET /api/v1/workloads/k8s/workloads/{kind}/{ns}/{name}/logs`).
//!
//! Resolves a Deployment, StatefulSet, DaemonSet, or Job's `spec.selector` (`matchLabels` +
//! `matchExpressions`), prioritizes Running pods with started containers up to `MAX_MULTIPOD_LOG_STREAMS`
//! (`16`), fans lines through a bounded `mpsc::channel(256)` scrubbed by `InStreamRedactor`, and
//! cancels every child task immediately on client disconnect or session revocation.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::response::sse::Event;
use chrono::DateTime;
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor};
use http::Method;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::form_urlencoded;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::inventory::stream_bridge::{bind_sse_revocation, build_sse_response};
use crate::inventory::{StreamPoolKind, StreamQuotaPermit};
use crate::workloads::k8s::{
    resolve_workspace_k8s_client_pg, validate_k8s_dns_label, validate_k8s_ident,
};
use crate::workloads::k8s_client::{K8sClient, K8sPodLogOptions};
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::resolve_effective_k8s_cluster_id;
use crate::ws_registry::ActiveWsGuard;

pub const MAX_MULTIPOD_LOG_STREAMS: usize = 16;
pub const MULTIPOD_LOG_CHANNEL_CAP: usize = 256;
pub const MIN_MULTIPOD_TAIL_LINES: u16 = 10;
pub const MAX_MULTIPOD_TAIL_LINES: u16 = 500;
const DEFAULT_MULTIPOD_TAIL_LINES: u16 = 100;
const MAX_POD_LIST_LIMIT: u16 = 200;
const MAX_LINE_BUFFER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K8sLogWorkloadKind {
    Deployment,
    StatefulSet,
    DaemonSet,
    Job,
}

impl K8sLogWorkloadKind {
    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deployment" | "deployments" | "deploy" => Ok(Self::Deployment),
            "statefulset" | "stateful_set" | "statefulsets" | "sts" => Ok(Self::StatefulSet),
            "daemonset" | "daemon_set" | "daemonsets" | "ds" => Ok(Self::DaemonSet),
            "job" | "jobs" => Ok(Self::Job),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported workload log kind '{other}'; expected deployment, statefulset, daemonset, or job"
                ),
            )),
        }
    }

    pub fn item_path(self, ns: &str, name: &str) -> String {
        match self {
            Self::Deployment => format!("/apis/apps/v1/namespaces/{ns}/deployments/{name}"),
            Self::StatefulSet => format!("/apis/apps/v1/namespaces/{ns}/statefulsets/{name}"),
            Self::DaemonSet => format!("/apis/apps/v1/namespaces/{ns}/daemonsets/{name}"),
            Self::Job => format!("/apis/batch/v1/namespaces/{ns}/jobs/{name}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LabelSelectorOperator {
    In,
    NotIn,
    Exists,
    DoesNotExist,
}

impl LabelSelectorOperator {
    fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim() {
            "In" => Ok(Self::In),
            "NotIn" => Ok(Self::NotIn),
            "Exists" => Ok(Self::Exists),
            "DoesNotExist" => Ok(Self::DoesNotExist),
            other => Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("unsupported Kubernetes matchExpressions operator '{other}'"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PodLogPriority {
    RunningWithStarted = 0,
    Running = 1,
    Pending = 2,
    Succeeded = 3,
    Failed = 4,
    Unknown = 5,
}

impl PodLogPriority {
    fn classify(raw_phase: &str, has_started_container: bool) -> Self {
        match raw_phase.trim() {
            "Running" if has_started_container => Self::RunningWithStarted,
            "Running" => Self::Running,
            "Pending" => Self::Pending,
            "Succeeded" => Self::Succeeded,
            "Failed" => Self::Failed,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadLogsQuery {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub container: Option<String>,
    #[serde(default, alias = "tail")]
    pub tail_lines: Option<u16>,
    #[serde(default)]
    pub follow: Option<bool>,
    #[serde(default)]
    pub timestamps: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiplexPodDescriptor {
    pub name: String,
    pub phase: String,
    pub container: String,
    pub ready: bool,
    #[serde(skip)]
    pub stream_container: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiplexPodsHeaderEvent {
    pub matched_pods: usize,
    pub streaming_pods: usize,
    pub truncated: bool,
    pub pods: Vec<MultiplexPodDescriptor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MultiplexLogLineEvent {
    pub pod: String,
    pub container: String,
    pub ts: Option<String>,
    pub line: String,
}

struct SelectedPod {
    priority: PodLogPriority,
    created_at_sort: String,
    descriptor: MultiplexPodDescriptor,
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct MultiplexSseState {
    initial_header: Option<MultiplexPodsHeaderEvent>,
    rx: mpsc::Receiver<MultiplexLogLineEvent>,
    cancel: CancellationToken,
    idle_timeout: Duration,
    hard_deadline: Instant,
    _cancel_on_drop: CancelOnDrop,
    _ws_guard: ActiveWsGuard,
    _quota_permit: StreamQuotaPermit,
}

/// Compiles a Kubernetes workload `spec.selector` (`matchLabels` + `matchExpressions`) into a
/// canonical `labelSelector` query expression.
pub(crate) fn compile_workload_label_selector(
    kind: K8sLogWorkloadKind,
    workload_name: &str,
    workload_obj: &Value,
) -> Result<String, AppError> {
    let mut clauses: Vec<String> = Vec::new();
    if let Some(selector) = workload_obj.pointer("/spec/selector") {
        if let Some(match_labels) = selector.get("matchLabels").and_then(Value::as_object) {
            let sorted: BTreeMap<&str, &str> = match_labels
                .iter()
                .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
                .collect();
            for (k, v) in sorted {
                clauses.push(format!("{k}={v}"));
            }
        }
        if let Some(exprs) = selector.get("matchExpressions").and_then(Value::as_array) {
            for expr in exprs {
                let key = expr
                    .get("key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::new(
                            ErrorCode::InvalidInput,
                            "workload matchExpressions entry is missing key",
                        )
                    })?;
                let op_raw = expr
                    .get("operator")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        AppError::new(
                            ErrorCode::InvalidInput,
                            "workload matchExpressions entry is missing operator",
                        )
                    })?;
                let op = LabelSelectorOperator::parse(op_raw)?;
                let values: Vec<&str> = expr
                    .get("values")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                match op {
                    LabelSelectorOperator::In => {
                        if values.is_empty() {
                            return Err(AppError::new(
                                ErrorCode::InvalidInput,
                                "matchExpressions 'In' requires non-empty values",
                            ));
                        }
                        clauses.push(format!("{key} in ({})", values.join(",")));
                    }
                    LabelSelectorOperator::NotIn => {
                        if values.is_empty() {
                            return Err(AppError::new(
                                ErrorCode::InvalidInput,
                                "matchExpressions 'NotIn' requires non-empty values",
                            ));
                        }
                        clauses.push(format!("{key} notin ({})", values.join(",")));
                    }
                    LabelSelectorOperator::Exists => clauses.push(key.to_owned()),
                    LabelSelectorOperator::DoesNotExist => clauses.push(format!("!{key}")),
                }
            }
        }
    }

    if clauses.is_empty() {
        if kind == K8sLogWorkloadKind::Job {
            return Ok(format!("job-name={workload_name}"));
        }
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "workload spec.selector is empty; cannot resolve matching pods",
        ));
    }

    Ok(clauses.join(","))
}

fn pod_has_started_container(pod: &Value) -> bool {
    let statuses = pod
        .pointer("/status/containerStatuses")
        .and_then(Value::as_array);
    let Some(list) = statuses else {
        return false;
    };
    list.iter().any(|cs| {
        cs.get("started").and_then(Value::as_bool) == Some(true)
            || cs.pointer("/state/running").is_some()
            || cs.get("ready").and_then(Value::as_bool) == Some(true)
    })
}

fn pod_is_ready(pod: &Value) -> bool {
    let Some(statuses) = pod
        .pointer("/status/containerStatuses")
        .and_then(Value::as_array)
    else {
        return false;
    };
    !statuses.is_empty()
        && statuses
            .iter()
            .all(|cs| cs.get("ready").and_then(Value::as_bool) == Some(true))
}

fn pod_container_names(pod: &Value) -> (Vec<String>, Vec<String>) {
    let extract = |ptr: &str| -> Vec<String> {
        pod.pointer(ptr)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| c.get("name").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    (extract("/spec/containers"), extract("/spec/initContainers"))
}

/// Prioritizes matching pods (`Running` with started containers first) and caps fan-out at `MAX_MULTIPOD_LOG_STREAMS`.
pub(crate) fn select_pods_for_multiplex(
    pod_list: &Value,
    requested_container: Option<&str>,
) -> (usize, bool, Vec<MultiplexPodDescriptor>) {
    let mut selected: Vec<SelectedPod> = Vec::new();
    if let Some(items) = pod_list.get("items").and_then(Value::as_array) {
        for pod in items {
            let Some(raw_name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
                continue;
            };
            let Ok(name) = validate_k8s_ident(raw_name, "pod") else {
                continue;
            };
            let (regular_containers, init_containers) = pod_container_names(pod);
            let (target_container, stream_container) = match requested_container {
                Some(req_c) => {
                    let has_any = !regular_containers.is_empty() || !init_containers.is_empty();
                    let matches_any = regular_containers.iter().any(|c| c == req_c)
                        || init_containers.iter().any(|c| c == req_c);
                    if has_any && !matches_any {
                        continue;
                    }
                    (req_c.to_owned(), Some(req_c.to_owned()))
                }
                None => {
                    let first_valid = regular_containers
                        .first()
                        .or_else(|| init_containers.first())
                        .and_then(|c| validate_k8s_dns_label(c, "container").ok());
                    match first_valid {
                        Some(valid_c) => (valid_c.clone(), Some(valid_c)),
                        None => ("default".to_owned(), None),
                    }
                }
            };
            let phase = pod
                .pointer("/status/phase")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let priority = PodLogPriority::classify(&phase, pod_has_started_container(pod));
            let created_at_sort = pod
                .pointer("/metadata/creationTimestamp")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            selected.push(SelectedPod {
                priority,
                created_at_sort,
                descriptor: MultiplexPodDescriptor {
                    name,
                    phase,
                    container: target_container,
                    ready: pod_is_ready(pod),
                    stream_container,
                },
            });
        }
    }

    selected.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.created_at_sort.cmp(&a.created_at_sort))
            .then_with(|| a.descriptor.name.cmp(&b.descriptor.name))
    });

    let matched_pods = selected.len();
    let truncated = matched_pods > MAX_MULTIPOD_LOG_STREAMS;
    let pods = selected
        .into_iter()
        .take(MAX_MULTIPOD_LOG_STREAMS)
        .map(|s| s.descriptor)
        .collect();
    (matched_pods, truncated, pods)
}

/// Splits an optional leading RFC-3339 timestamp when `timestamps == true` and applies redaction.
pub(crate) fn split_timestamp_and_redact(
    raw_line: &str,
    timestamps: bool,
) -> (Option<String>, String) {
    if timestamps
        && let Some((head, tail)) = raw_line.split_once(' ')
        && DateTime::parse_from_rfc3339(head).is_ok()
    {
        return (Some(head.to_owned()), InStreamRedactor::redact_str(tail));
    }
    (None, InStreamRedactor::redact_str(raw_line))
}

async fn send_multiplex_line(
    tx: &mpsc::Sender<MultiplexLogLineEvent>,
    cancel: &CancellationToken,
    pod: &str,
    container: &str,
    raw_line: &str,
    timestamps: bool,
) -> bool {
    let (ts, line) = split_timestamp_and_redact(raw_line, timestamps);
    let event = MultiplexLogLineEvent {
        pod: pod.to_owned(),
        container: container.to_owned(),
        ts,
        line,
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        res = tx.send(event) => res.is_ok(),
    }
}

struct PodTaskParams {
    client: K8sClient,
    ns: String,
    pod_name: String,
    container_label: String,
    stream_container: Option<String>,
    tail_lines: u16,
    follow: bool,
    timestamps: bool,
    tx: mpsc::Sender<MultiplexLogLineEvent>,
    cancel: CancellationToken,
}

async fn run_pod_log_task(params: PodTaskParams) {
    let _task_cancel_guard = CancelOnDrop(params.cancel.clone());
    let open_res = tokio::select! {
        biased;
        () = params.cancel.cancelled() => return,
        res = params.client.open_log_stream_with_opts(
            &params.ns,
            &params.pod_name,
            K8sPodLogOptions {
                container: params.stream_container.as_deref(),
                tail_lines: params.tail_lines,
                follow: params.follow,
                previous: false,
                timestamps: params.timestamps,
            },
            params.cancel.clone(),
        ) => res,
    };

    let mut body = match open_res {
        Ok(b) => b,
        Err(err) => {
            tracing::debug!(
                pod = %params.pod_name,
                error = ?err,
                "k8s multi-pod log stream failed opening individual pod"
            );
            return;
        }
    };

    let mut redactor = InStreamRedactor::new();
    let mut pending: Vec<u8> = Vec::new();

    loop {
        let frame_res = tokio::select! {
            biased;
            () = params.cancel.cancelled() => return,
            next = body.frame() => next,
        };
        match frame_res {
            Some(Ok(frame)) => {
                if let Some(chunk) = frame.data_ref() {
                    let scrubbed = redactor.redact_chunk(chunk);
                    if !scrubbed.is_empty() {
                        pending.extend_from_slice(&scrubbed);
                        while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                            let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
                            let without_lf = line_bytes.strip_suffix(b"\n").unwrap_or(&line_bytes);
                            let trimmed = without_lf.strip_suffix(b"\r").unwrap_or(without_lf);
                            let raw_line = String::from_utf8_lossy(trimmed);
                            if !send_multiplex_line(
                                &params.tx,
                                &params.cancel,
                                &params.pod_name,
                                &params.container_label,
                                &raw_line,
                                params.timestamps,
                            )
                            .await
                            {
                                return;
                            }
                        }
                        if pending.len() >= MAX_LINE_BUFFER_BYTES {
                            let chunk_bytes = core::mem::take(&mut pending);
                            let raw_line = String::from_utf8_lossy(&chunk_bytes);
                            if !send_multiplex_line(
                                &params.tx,
                                &params.cancel,
                                &params.pod_name,
                                &params.container_label,
                                &raw_line,
                                params.timestamps,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    }
                }
            }
            Some(Err(err)) => {
                tracing::debug!(pod = %params.pod_name, error = %err, "k8s pod log chunk read ended");
                break;
            }
            None => break,
        }
    }

    let tail = redactor.finish();
    if !tail.is_empty() {
        pending.extend_from_slice(&tail);
    }
    while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
        let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
        let without_lf = line_bytes.strip_suffix(b"\n").unwrap_or(&line_bytes);
        let trimmed = without_lf.strip_suffix(b"\r").unwrap_or(without_lf);
        let raw_line = String::from_utf8_lossy(trimmed);
        if !send_multiplex_line(
            &params.tx,
            &params.cancel,
            &params.pod_name,
            &params.container_label,
            &raw_line,
            params.timestamps,
        )
        .await
        {
            return;
        }
    }
    if !pending.is_empty() {
        let raw_line = String::from_utf8_lossy(&pending);
        let _ = send_multiplex_line(
            &params.tx,
            &params.cancel,
            &params.pod_name,
            &params.container_label,
            &raw_line,
            params.timestamps,
        )
        .await;
    }
}

/// `GET /api/v1/workloads/k8s/workloads/{kind}/{ns}/{name}/logs` (`k8s:read`, `viewer+`, timeout-exempt SSE).
#[tracing::instrument(skip(state, query_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, kind = %raw_kind, ns = %raw_ns, name = %raw_name))]
pub async fn stream_k8s_workload_logs(
    State(state): State<AppState>,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path((raw_kind, raw_ns, raw_name)): Path<(String, String, String)>,
    query_res: Result<Query<WorkloadLogsQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
    let Query(query) = query_res.map_err(|rej| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid workload log stream query: {}", rej.body_text()),
        )
    })?;
    let kind = K8sLogWorkloadKind::parse(&raw_kind)?;
    let ns = validate_k8s_ident(&raw_ns, "namespace")?;
    let name = validate_k8s_ident(&raw_name, "workload name")?;
    let container = query
        .container
        .as_deref()
        .map(|c| validate_k8s_dns_label(c, "container"))
        .transpose()?;
    let tail_lines = query.tail_lines.unwrap_or(DEFAULT_MULTIPOD_TAIL_LINES);
    if !(MIN_MULTIPOD_TAIL_LINES..=MAX_MULTIPOD_TAIL_LINES).contains(&tail_lines) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "tail_lines must be between {MIN_MULTIPOD_TAIL_LINES} and {MAX_MULTIPOD_TAIL_LINES}"
            ),
        ));
    }
    let follow = query.follow.unwrap_or(true);
    let timestamps = query.timestamps.unwrap_or(true);

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ws.workspace_id, query.cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    policy.require_cluster(
        Capability::K8sRead,
        Some(cluster_id),
        Some(&ns),
        WorkspaceRole::Viewer,
    )?;

    let client = resolve_workspace_k8s_client_pg(&state, ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    if client.is_tunnel_relay() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "workload log streaming over agent_tunnel is not yet available for this cluster",
        ));
    }

    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::ReadSse,
        ws.workspace_id,
        Some(auth.user_id),
    )?;

    let (wk_st, wk_obj) = client
        .request_json(Method::GET, &kind.item_path(&ns, &name), None, None)
        .await?;
    if !wk_st.is_success() {
        return Err(map_k8s_http_status(wk_st, &wk_obj, "get workload for logs"));
    }

    let label_selector = compile_workload_label_selector(kind, &name, &wk_obj)?;
    let encoded_selector: String =
        form_urlencoded::byte_serialize(label_selector.as_bytes()).collect();
    let pods_path = format!(
        "/api/v1/namespaces/{ns}/pods?labelSelector={encoded_selector}&limit={MAX_POD_LIST_LIMIT}"
    );
    let (pods_st, pods_obj) = client
        .request_json(Method::GET, &pods_path, None, None)
        .await?;
    if !pods_st.is_success() {
        return Err(map_k8s_http_status(
            pods_st,
            &pods_obj,
            "list workload pods for logs",
        ));
    }

    let (matched_pods, truncated, selected_pods) =
        select_pods_for_multiplex(&pods_obj, container.as_deref());
    let header_event = MultiplexPodsHeaderEvent {
        matched_pods,
        streaming_pods: selected_pods.len(),
        truncated,
        pods: selected_pods.clone(),
    };

    let (rev_cancel, ws_guard) = bind_sse_revocation(&state, ws.workspace_id, &auth);
    let stream_cancel = rev_cancel.child_token();
    let (tx, rx) = mpsc::channel::<MultiplexLogLineEvent>(MULTIPOD_LOG_CHANNEL_CAP);

    for pod_desc in &selected_pods {
        let task_params = PodTaskParams {
            client: client.clone(),
            ns: ns.clone(),
            pod_name: pod_desc.name.clone(),
            container_label: pod_desc.container.clone(),
            stream_container: pod_desc.stream_container.clone(),
            tail_lines,
            follow,
            timestamps,
            tx: tx.clone(),
            cancel: stream_cancel.child_token(),
        };
        tokio::spawn(run_pod_log_task(task_params));
    }
    drop(tx);

    let cfg = state.config.stream_bridge;
    let init = MultiplexSseState {
        initial_header: Some(header_event),
        rx,
        cancel: stream_cancel.clone(),
        idle_timeout: cfg.idle_timeout,
        hard_deadline: Instant::now() + cfg.max_read_duration,
        _cancel_on_drop: CancelOnDrop(stream_cancel),
        _ws_guard: ws_guard,
        _quota_permit: quota_permit,
    };

    let sse_stream = futures_util::stream::unfold(init, |mut st| async move {
        if let Some(header_ev) = st.initial_header.take() {
            let payload = serde_json::to_string(&header_ev).unwrap_or_else(|_| {
                r#"{"matched_pods":0,"streaming_pods":0,"truncated":false,"pods":[]}"#.to_owned()
            });
            return Some((
                Ok::<Event, Infallible>(Event::default().event("pods").data(payload)),
                st,
            ));
        }

        let next = tokio::select! {
            biased;
            () = st.cancel.cancelled() => return None,
            () = tokio::time::sleep_until(st.hard_deadline) => return None,
            () = tokio::time::sleep(st.idle_timeout) => return None,
            line = st.rx.recv() => line,
        };
        let line_ev = next?;
        let payload = serde_json::to_string(&line_ev).unwrap_or_else(|_| {
            r#"{"pod":"unknown","container":"unknown","ts":null,"line":""}"#.to_owned()
        });
        Some((
            Ok::<Event, Infallible>(Event::default().event("log").data(payload)),
            st,
        ))
    });

    Ok(build_sse_response(sse_stream, cfg.sse_heartbeat))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn compiles_match_labels_and_match_expressions_deterministically() {
        let deploy = json!({
            "spec": {
                "selector": {
                    "matchLabels": { "tier": "web", "app": "billing" },
                    "matchExpressions": [
                        { "key": "env", "operator": "In", "values": ["prod", "staging"] },
                        { "key": "canary", "operator": "DoesNotExist" },
                        { "key": "region", "operator": "Exists" },
                        { "key": "zone", "operator": "NotIn", "values": ["z9"] }
                    ]
                }
            }
        });
        let sel =
            compile_workload_label_selector(K8sLogWorkloadKind::Deployment, "billing", &deploy)
                .unwrap();
        assert_eq!(
            sel,
            "app=billing,tier=web,env in (prod,staging),!canary,region,zone notin (z9)"
        );

        // Job without explicit spec.selector falls back to job-name=<name>.
        let job_sel =
            compile_workload_label_selector(K8sLogWorkloadKind::Job, "nightly-etl", &json!({}))
                .unwrap();
        assert_eq!(job_sel, "job-name=nightly-etl");
    }

    #[test]
    fn prioritizes_running_started_pods_and_caps_at_sixteen() {
        let mut items = Vec::new();
        for i in 0..20 {
            let (phase, started) = if i < 2 {
                ("Failed", false)
            } else if i < 4 {
                ("Pending", false)
            } else {
                ("Running", true)
            };
            items.push(json!({
                "metadata": {
                    "name": format!("pod-{i:02}"),
                    "creationTimestamp": format!("2026-12-13T10:{i:02}:00Z")
                },
                "spec": { "containers": [{ "name": "app" }] },
                "status": {
                    "phase": phase,
                    "containerStatuses": [{ "name": "app", "started": started, "ready": started }]
                }
            }));
        }
        let (matched, truncated, selected) =
            select_pods_for_multiplex(&json!({ "items": items }), None);
        assert_eq!(matched, 20);
        assert!(truncated);
        assert_eq!(selected.len(), MAX_MULTIPOD_LOG_STREAMS);
        assert!(selected.iter().all(|p| p.phase == "Running"));
        assert!(selected.iter().all(|p| p.ready));
    }

    #[test]
    fn splits_rfc3339_timestamp_and_redacts_secrets() {
        let tok = [concat!("ghp_", "0123456789"), "abcdefghijklmnopqrstuvwxyz"].concat();
        let (ts, line) =
            split_timestamp_and_redact(&format!("2026-12-13T12:00:00Z token={tok}"), true);
        assert_eq!(ts.as_deref(), Some("2026-12-13T12:00:00Z"));
        assert!(!line.contains(&tok));

        let (no_ts, plain) = split_timestamp_and_redact("not-a-timestamp hello", true);
        assert!(no_ts.is_none());
        assert_eq!(plain, "not-a-timestamp hello");
    }

    #[test]
    fn resolves_first_regular_container_for_multicontainer_pods_and_rejects_bad_pod_names() {
        let list = json!({
            "items": [
                {
                    "metadata": { "name": "../smuggled-pod" },
                    "spec": { "containers": [{ "name": "app" }] },
                    "status": { "phase": "Running" }
                },
                {
                    "metadata": { "name": "api-sidecar-0" },
                    "spec": {
                        "initContainers": [{ "name": "init-db" }],
                        "containers": [{ "name": "app" }, { "name": "envoy" }]
                    },
                    "status": {
                        "phase": "Running",
                        "containerStatuses": [{ "name": "app", "started": true, "ready": true }]
                    }
                }
            ]
        });
        let (matched, truncated, selected) = select_pods_for_multiplex(&list, None);
        assert_eq!(matched, 1);
        assert!(!truncated);
        assert_eq!(selected[0].name, "api-sidecar-0");
        assert_eq!(selected[0].container, "app");
        assert_eq!(selected[0].stream_container.as_deref(), Some("app"));
    }
}
