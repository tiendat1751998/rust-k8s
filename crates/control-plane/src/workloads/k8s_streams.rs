//! Kubernetes Pod WS Exec (`v4.channel.k8s.io`) and re-exported Pod SSE log streaming.

use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use axum::Router;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocketUpgrade};
#[cfg(any(test, feature = "test-support"))]
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
#[cfg(any(test, feature = "test-support"))]
use axum::routing::get;
use common::{ClusterId, ErrorCode, WorkspaceId};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
#[cfg(any(test, feature = "test-support"))]
use crate::auth::WorkspaceContext;
use crate::auth::{WorkspaceRole, WsScope};
use crate::automation::load_effective_workspace_policy_for_state;
use crate::error::AppError;
use crate::inventory::pty_proxy::PtyAuditMeta;
use crate::inventory::pty_recording::{
    PtyRecorder, attach_recording_metadata, finalize_and_upload_recording,
};
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::{
    OptionalWorkspaceContext, authenticate_ws_ticket_and_role, resolve_ws_workspace_id,
};
use crate::terminal_relay::{
    WS_SUBPROTOCOL_V1, extract_ws_protocol_ticket, verify_ws_ticket_target,
};
#[cfg(not(any(test, feature = "test-support")))]
use crate::terminal_relay::{authenticate_ws_ticket_and_role_pg, resolve_ws_workspace_id_strict};
#[cfg(not(any(test, feature = "test-support")))]
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s::{K8sResourceKind, parse_k8s_target, validate_k8s_ident};
#[cfg(any(test, feature = "test-support"))]
use crate::workloads::k8s::{K8sTestOverride, OptionalK8sOverride, resolve_workspace_k8s_client};
use crate::workloads::k8s_exec_relay::relay_k8s_exec_ws;
pub use crate::workloads::k8s_pod_logs::{PodLogsQuery, pod_logs_sse};
use crate::workloads::rbac_scope::{
    ExecWsAudit, check_k8s_cluster_scope, check_kube_system_four_eyes, load_member_rbac_scope,
    record_exec_ws_audit,
};

#[derive(Debug, Deserialize)]
pub struct K8sExecWsQuery {
    pub ticket: Option<String>,
    pub workspace_id: Option<WorkspaceId>,
    pub cluster_id: Option<ClusterId>,
    pub namespace: Option<String>,
    pub container: Option<String>,
    pub cmd: Option<String>,
}

/// Configurable K8s Pod Exec WS router for deterministic sub-second idle timeout tests.
#[cfg(any(test, feature = "test-support"))]
pub fn k8s_exec_stream_router_with_timeout(idle_timeout: Duration) -> Router<AppState> {
    Router::new().route(
        "/api/v1/workloads/k8s/{id}/exec",
        get(
            move |state: State<AppState>,
                  meta: PtyAuditMeta,
                  Path(raw_id): Path<String>,
                  Query(query): Query<K8sExecWsQuery>,
                  headers: HeaderMap,
                  OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
                  OptionalK8sOverride(k8s_ov): OptionalK8sOverride,
                  ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                exec_k8s_ws_with_timeout(
                    state.0,
                    meta,
                    raw_id,
                    query,
                    headers,
                    ext_ws,
                    k8s_ov,
                    ws,
                    Some(idle_timeout),
                )
                .await
            },
        ),
    )
}

/// `GET /api/v1/workloads/k8s/{id}/exec` (`operator+`, `WsScope::Exec`).
#[allow(clippy::too_many_arguments)]
pub async fn exec_k8s_ws(
    state: AppState,
    meta: PtyAuditMeta,
    raw_id: String,
    query: K8sExecWsQuery,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))] ext_ws: Option<WorkspaceContext>,
    #[cfg(any(test, feature = "test-support"))] k8s_ov: Option<K8sTestOverride>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    exec_k8s_ws_with_timeout(
        state,
        meta,
        raw_id,
        query,
        headers,
        #[cfg(any(test, feature = "test-support"))]
        ext_ws,
        #[cfg(any(test, feature = "test-support"))]
        k8s_ov,
        ws,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn exec_k8s_ws_with_timeout(
    state: AppState,
    meta: PtyAuditMeta,
    raw_id: String,
    query: K8sExecWsQuery,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))] ext_ws: Option<WorkspaceContext>,
    #[cfg(any(test, feature = "test-support"))] k8s_ov: Option<K8sTestOverride>,
    ws_res: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    idle_override: Option<Duration>,
) -> Result<Response, AppError> {
    let ticket = extract_ws_protocol_ticket(&headers, query.ticket.as_deref())?;
    #[cfg(any(test, feature = "test-support"))]
    let (workspace_id, (auth_user, role, step_up, ticket_target)) = {
        let workspace_id = resolve_ws_workspace_id(query.workspace_id, &headers, ext_ws)?;
        let res = authenticate_ws_ticket_and_role(
            &state,
            Some(ticket),
            WsScope::Exec,
            workspace_id,
            ext_ws,
        )
        .await?;
        (workspace_id, res)
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (workspace_id, (auth_user, role, step_up, ticket_target)) = {
        let workspace_id = resolve_ws_workspace_id_strict(query.workspace_id, &headers)?;
        let res =
            authenticate_ws_ticket_and_role_pg(&state, Some(ticket), WsScope::Exec, workspace_id)
                .await?;
        (workspace_id, res)
    };

    if !role.satisfies(WorkspaceRole::Operator) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "operator or admin role is required for pod exec",
        ));
    }
    if !step_up {
        return Err(AppError::new(
            ErrorCode::StepUpRequired,
            "recent Step-Up MFA verification is required for pod exec",
        ));
    }

    let target = parse_k8s_target(
        &raw_id,
        query.namespace.as_deref(),
        Some("pod"),
        K8sResourceKind::Pod,
    )?;
    let full_target_id = format!("pod:{}:{}", target.namespace, target.name);
    let short_target_id = format!("{}:{}", target.namespace, target.name);
    verify_ws_ticket_target(
        ticket_target.as_deref(),
        &[&full_target_id, &short_target_id],
    )?;

    let (idle_timeout, hard_cap) = match idle_override {
        Some(override_idle) => (override_idle, state.config.terminal.max_duration),
        None => {
            let policy = load_effective_workspace_policy_for_state(&state, workspace_id).await?;
            let max_dur = Duration::from_secs(policy.terminal_max_duration_secs);
            let idle_dur = Duration::from_secs(policy.terminal_idle_timeout_secs).min(max_dur);
            (idle_dur, max_dur)
        }
    };

    let ws = ws_res
        .map_err(|rej| AppError::new(ErrorCode::InvalidInput, rej.body_text()))?
        .max_message_size(128 * 1024)
        .max_frame_size(64 * 1024)
        .protocols([WS_SUBPROTOCOL_V1]);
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

    let scope = load_member_rbac_scope(&state, workspace_id, &auth_user).await?;
    scope.check_namespace(&target.namespace)?;
    let resolved_cluster_id =
        check_k8s_cluster_scope(&state, workspace_id, &scope, query.cluster_id).await?;
    check_kube_system_four_eyes(
        &state,
        workspace_id,
        auth_user.user_id,
        meta.request_id,
        meta.ip_addr,
        &headers,
        resolved_cluster_id,
        "pod",
        &target.namespace,
        &target.name,
        json!({ "action": "exec", "cmd": &cmd_vec, "container": &container }),
        step_up,
    )
    .await?;

    #[cfg(any(test, feature = "test-support"))]
    let client =
        resolve_workspace_k8s_client(&state, workspace_id, resolved_cluster_id, k8s_ov.as_ref())
            .await?;
    #[cfg(not(any(test, feature = "test-support")))]
    let client = resolve_workspace_k8s_client_pg(&state, workspace_id, resolved_cluster_id).await?;
    let client = client.ok_or_else(|| {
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
    let actor_uid = auth_user.user_id;
    let session_id = auth_user.ws_session_id();
    let (session_uuid, ws_guard) =
        state
            .active_ws
            .register_with_session(workspace_id, actor_uid, session_id, cancel.clone());
    let target_id = format!("pod:{}:{}", target.namespace, target.name);

    Ok(ws.on_upgrade(move |mut socket| async move {
        let _ws_guard = ws_guard;
        if let Err(err) = record_exec_ws_audit(
            &state,
            ExecWsAudit {
                workspace_id,
                actor_user_id: actor_uid,
                request_id: meta.request_id,
                ip_addr: meta.ip_addr,
                action: "exec.opened",
                target_id: &target_id,
                metadata: json!({
                    "runtime": "k8s",
                    "namespace": target.namespace,
                    "pod": target.name,
                    "container": container,
                }),
            },
        )
        .await
        {
            tracing::error!(error = ?err, target_id = %target_id, "aborting k8s exec: exec.opened audit failed");
            if let Err(ws_err) = socket.send(Message::Close(None)).await {
                tracing::trace!(error = %ws_err, "failed sending WS close after open audit failure");
            }
            return;
        }
        let mut recorder = state.config.terminal.recordings_s3_uri.as_ref().map(|_| {
            PtyRecorder::new(80, 24, format!("k8s-exec:{}:{}", target.namespace, target.name))
        });
        let outcome = relay_k8s_exec_ws(
            socket,
            k8s_ws,
            idle_timeout,
            hard_cap,
            cancel,
            recorder.as_mut(),
            Some(crate::ws_registry::WsFencingTarget {
                pool: state.pool.clone(),
                workspace_id,
                user_id: actor_uid,
                session_id,
                host_pty_node_id: None,
            }),
        )
        .await;
        let uploaded =
            finalize_and_upload_recording(&state, workspace_id, "k8s-exec", session_uuid, recorder)
                .await;
        let mut close_meta = json!({
            "runtime": "k8s",
            "namespace": target.namespace,
            "pod": target.name,
            "duration_secs": outcome.duration_secs,
            "exit_code": outcome.exit_code,
        });
        attach_recording_metadata(&mut close_meta, uploaded.as_ref());
        if let Err(err) = record_exec_ws_audit(
            &state,
            ExecWsAudit {
                workspace_id,
                actor_user_id: actor_uid,
                request_id: meta.request_id,
                ip_addr: meta.ip_addr,
                action: "exec.closed",
                target_id: &target_id,
                metadata: close_meta,
            },
        )
        .await
        {
            tracing::error!(error = ?err, target_id = %target_id, "failed to record k8s exec.closed audit");
        }
    }))
}
