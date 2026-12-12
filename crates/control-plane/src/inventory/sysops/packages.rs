//! Host APT package inspection, index refresh, and bounded upgrade REST handlers (`/api/v1/hosts/{id}/packages*`).
//!
//! Long-running `refresh` and `upgrade` mutations acquire a per-host PG16 `ephemeral_tokens` CAS lease
//! (`sysops_apt_lease:{ws}:{node}`) and execute inside a cancel-safe `tokio::spawn` task so HTTP client
//! disconnects never orphan the lease or omit completion/failure audits.

use std::convert::Infallible;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::sse::Event;
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, HostPackagesOpResult, InStreamRedactor,
    ListHostPackagesRequest, NodeId, RefreshAptIndexRequest, StreamOutputChunk,
    UpgradeHostPackagesRequest,
};
use serde_json::{Value, json};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_PACKAGES_MUTATE;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::stream_bridge::{
    BridgedAgentStream, bind_sse_revocation, build_sse_response, chunk_to_sse_event,
    decode_and_scrub_stream_chunk, open_bridged_agent_stream_with_permit,
};
use crate::inventory::{StreamChunk, StreamPoolKind};
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::ws_registry::ActiveWsGuard;

use super::{
    AcquiredSysOpsLease, AuditContextOwned, LeasedSysOpsSpec, SysOpsLeaseKind,
    begin_leased_sysops_mutation, load_authorized_sysops_node, map_sysops_agent_err,
    record_sysops_audit, release_sysops_lease_with_warn,
};

struct AptOpSpec {
    cmd: AgentCommand,
    approval_payload: Value,
    start_action: &'static str,
    ok_action: &'static str,
    err_action: &'static str,
    start_meta: Value,
}

/// `GET /api/v1/hosts/{id}/packages` (`viewer+` + RLS node verification, `rest_router`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_host_packages(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let cmd = AgentCommand::ListHostPackages(ListHostPackagesRequest {});
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.sysops_fast_rpc_timeout,
        )
        .await?;

    match resp {
        AgentResponse::HostPackagesSnapshot(snap) => Ok(ok_json(&ctx.req_id, snap)),
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/packages/refresh` (`admin`, `long_ops_router`, PG `sysops_apt_lease`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn refresh_apt_index(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;

    execute_leased_apt_op(
        &state,
        &ctx,
        node_id,
        AptOpSpec {
            cmd: AgentCommand::RefreshAptIndex(RefreshAptIndexRequest {}),
            approval_payload: json!({ "op": "refresh", "node_id": node_id }),
            start_action: "host.packages.refresh_started",
            ok_action: "host.packages.refreshed",
            err_action: "host.packages.refresh_failed",
            start_meta: json!({ "op": "refresh" }),
        },
    )
    .await
}

/// `POST /api/v1/hosts/{id}/packages/upgrade` (`admin`, `long_ops_router`, PG `sysops_apt_lease`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn upgrade_host_packages(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpgradeHostPackagesRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    let req = map_json_rejection(payload)?;
    req.validate()?;

    let approval_payload = json!({
        "op": "upgrade",
        "node_id": node_id,
        "mode": req.mode,
        "packages": &req.packages,
    });
    let start_meta = json!({
        "op": "upgrade",
        "mode": req.mode,
        "package_count": req.packages.len(),
    });
    let cmd = AgentCommand::UpgradeHostPackages(req);
    cmd.validate()?;

    execute_leased_apt_op(
        &state,
        &ctx,
        node_id,
        AptOpSpec {
            cmd,
            approval_payload,
            start_action: "host.packages.upgrade_started",
            ok_action: "host.packages.upgraded",
            err_action: "host.packages.upgrade_failed",
            start_meta,
        },
    )
    .await
}

async fn execute_leased_apt_op(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    spec: AptOpSpec,
) -> Result<Response, AppError> {
    let lease = begin_leased_sysops_mutation(
        state,
        ctx,
        LeasedSysOpsSpec {
            node_id,
            lease_kind: SysOpsLeaseKind::Apt,
            action_const: ACTION_HOST_PACKAGES_MUTATE,
            approval_payload: &spec.approval_payload,
            start_audit_action: spec.start_action,
            start_metadata: spec.start_meta.clone(),
        },
    )
    .await?;

    let AptOpSpec {
        cmd,
        ok_action,
        err_action,
        start_meta,
        ..
    } = spec;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(ctx);
    let req_id = ctx.req_id.clone();

    let handle = tokio::spawn(async move {
        let outcome: Result<HostPackagesOpResult, AppError> = async {
            let rpc_res = spawn_state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    audit_ctx.workspace_id,
                    node_id,
                    cmd,
                    spawn_state.config.timings.sysops_apt_rpc_timeout,
                )
                .await;

            let mapped = match rpc_res {
                Ok(AgentResponse::HostPackagesOpResult(op)) => Ok(op),
                Ok(AgentResponse::Error { code, message }) => {
                    Err(map_sysops_agent_err(code, &message))
                }
                Ok(other) => Err(unexpected_resp_err(other)),
                Err(err) => Err(err),
            };

            match mapped {
                Ok(op) => {
                    record_sysops_audit(
                        &spawn_state,
                        audit_ctx,
                        node_id,
                        lease.step_up_used,
                        ok_action,
                        json!({
                            "hostname": lease.hostname,
                            "mode": op.mode,
                            "upgraded_count": op.upgraded_packages.len(),
                            "exit_code": op.exit_code,
                            "duration_ms": op.duration_ms,
                            "reboot_required": op.reboot_required,
                            "total_upgradable_after": op.snapshot.total_upgradable,
                            "governance_mode": lease.governance_mode.as_str(),
                        }),
                    )
                    .await?;
                    Ok(op)
                }
                Err(err) => {
                    if let Err(audit_err) = record_sysops_audit(
                        &spawn_state,
                        audit_ctx,
                        node_id,
                        lease.step_up_used,
                        err_action,
                        json!({
                            "hostname": lease.hostname,
                            "request": start_meta,
                            "error_code": err.code(),
                            "error": InStreamRedactor::redact_str(err.message()),
                            "governance_mode": lease.governance_mode.as_str(),
                        }),
                    )
                    .await
                    {
                        tracing::warn!(error = ?audit_err, %node_id, action = err_action, "failed recording apt failure audit");
                    }
                    Err(err)
                }
            }
        }
        .await;

        release_sysops_lease_with_warn(&spawn_state.pool, &lease.lease_key, lease.lease_owner)
            .await;
        outcome.map(|op| ok_json(&req_id, op).into_response())
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("apt package operation task interrupted: {err}"),
        )
    })?
}

/// RAII Drop guard ensuring `sysops_apt_lease` is ALWAYS released and an audit event is recorded
/// even if the SSE browser client disconnects mid-upgrade (dropping the stream -> `StreamClose`).
struct AptStreamLeaseGuard {
    state: AppState,
    audit_ctx: AuditContextOwned,
    node_id: NodeId,
    lease: AcquiredSysOpsLease,
    start_meta: Value,
    completed: bool,
}

impl Drop for AptStreamLeaseGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let state = self.state.clone();
        let audit_ctx = self.audit_ctx;
        let node_id = self.node_id;
        let lease_key = self.lease.lease_key.clone();
        let lease_owner = self.lease.lease_owner;
        let step_up = self.lease.step_up_used;
        let hostname = self.lease.hostname.clone();
        let gov_mode = self.lease.governance_mode;
        let start_meta = self.start_meta.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = record_sysops_audit(
                    &state,
                    audit_ctx,
                    node_id,
                    step_up,
                    "host.packages.upgrade_stream_disconnected",
                    json!({
                        "hostname": hostname,
                        "request": start_meta,
                        "governance_mode": gov_mode.as_str(),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?err, %node_id, "failed recording apt stream disconnect audit");
                }
                release_sysops_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            });
        }
    }
}

/// `POST /api/v1/hosts/{id}/packages/upgrade/stream` (`admin` + Step-Up + 4-Eyes + PG `sysops_apt_lease`, timeout-exempt SSE).
/// Streams `StreamAptUpgrade` chunks live; dropping the SSE client sends `StreamClose` and releases the lease cleanly.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn upgrade_host_packages_stream(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpgradeHostPackagesRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    let req = map_json_rejection(payload)?;
    req.validate()?;

    let approval_payload = json!({
        "op": "upgrade",
        "node_id": node_id,
        "mode": req.mode,
        "packages": &req.packages,
    });
    let start_meta = json!({
        "op": "upgrade",
        "mode": req.mode,
        "package_count": req.packages.len(),
        "streaming": true,
    });
    let cmd = AgentCommand::StreamAptUpgrade(req);
    cmd.validate()?;

    // Acquire isolated Mutation stream quota permit BEFORE TX1 consumes single-use Step-Up/4-Eyes tokens!
    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::Mutation,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;

    let lease = begin_leased_sysops_mutation(
        &state,
        &ctx,
        LeasedSysOpsSpec {
            node_id,
            lease_kind: SysOpsLeaseKind::Apt,
            action_const: ACTION_HOST_PACKAGES_MUTATE,
            approval_payload: &approval_payload,
            start_audit_action: "host.packages.upgrade_started",
            start_metadata: start_meta.clone(),
        },
    )
    .await?;

    let audit_ctx = AuditContextOwned::from(&ctx);
    let bridged = match open_bridged_agent_stream_with_permit(
        &state,
        ctx.ws.workspace_id,
        node_id,
        cmd,
        quota_permit,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            if let Err(audit_err) = record_sysops_audit(
                &state,
                audit_ctx,
                node_id,
                lease.step_up_used,
                "host.packages.upgrade_failed",
                json!({
                    "hostname": lease.hostname,
                    "request": start_meta,
                    "error_code": err.code(),
                    "error": InStreamRedactor::redact_str(err.message()),
                    "governance_mode": lease.governance_mode.as_str(),
                }),
            )
            .await
            {
                tracing::warn!(error = ?audit_err, %node_id, "failed recording apt stream open failure audit");
            }
            release_sysops_lease_with_warn(&state.pool, &lease.lease_key, lease.lease_owner).await;
            return Err(err);
        }
    };

    let heartbeat = state.config.stream_bridge.sse_heartbeat;
    let max_wall = state
        .config
        .timings
        .sysops_apt_rpc_timeout
        .min(state.config.stream_bridge.max_mutation_duration);
    let deadline = tokio::time::Instant::now() + max_wall;
    let (cancel, ws_guard) = bind_sse_revocation(&state, ctx.ws.workspace_id, &ctx.auth);
    let guard = AptStreamLeaseGuard {
        state,
        audit_ctx,
        node_id,
        lease,
        start_meta,
        completed: false,
    };

    struct AptSseState {
        stream: Option<BridgedAgentStream>,
        guard: AptStreamLeaseGuard,
        cancel: tokio_util::sync::CancellationToken,
        _ws_guard: ActiveWsGuard,
        deadline: tokio::time::Instant,
        finished: bool,
    }

    let init = AptSseState {
        stream: Some(bridged),
        guard,
        cancel,
        _ws_guard: ws_guard,
        deadline,
        finished: false,
    };

    let sse = futures_util::stream::unfold(init, |mut st| async move {
        if st.finished {
            if let Some(s) = st.stream.take() {
                s.close().await;
            }
            return None;
        }
        let agent_stream = st.stream.as_mut()?;
        let next_frame = tokio::select! {
            biased;
            () = st.cancel.cancelled() => {
                if let Some(s) = st.stream.take() {
                    s.close().await;
                }
                return None;
            }
            () = tokio::time::sleep_until(st.deadline) => {
                st.finished = true;
                if let Some(s) = st.stream.take() {
                    s.close().await;
                }
                record_apt_stream_error_audit(&mut st.guard, ErrorCode::UpstreamTimeout, "apt upgrade stream timed out").await;
                let timeout_chunk = StreamOutputChunk::Error {
                    seq: 0,
                    code: ErrorCode::UpstreamTimeout,
                    message: "apt upgrade stream timed out".to_owned(),
                };
                return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&timeout_chunk)), st));
            }
            frame = agent_stream.recv() => frame,
        };
        match next_frame {
            Some(StreamChunk::Data(raw)) => match decode_and_scrub_stream_chunk(&raw, &[]) {
                Ok(chunk) => {
                    match &chunk {
                        StreamOutputChunk::Done {
                            exit_code,
                            summary_json,
                            ..
                        } => {
                            st.finished = true;
                            if let Some(s) = st.stream.take() {
                                s.close().await;
                            }
                            let parsed = summary_json.clone().and_then(|v| {
                                serde_json::from_value::<HostPackagesOpResult>(v).ok()
                            });
                            let meta = match parsed {
                                Some(op) => json!({
                                    "hostname": st.guard.lease.hostname,
                                    "mode": op.mode,
                                    "upgraded_count": op.upgraded_packages.len(),
                                    "exit_code": op.exit_code,
                                    "duration_ms": op.duration_ms,
                                    "reboot_required": op.reboot_required,
                                    "total_upgradable_after": op.snapshot.total_upgradable,
                                    "governance_mode": st.guard.lease.governance_mode.as_str(),
                                    "streaming": true,
                                }),
                                None => json!({
                                    "hostname": st.guard.lease.hostname,
                                    "exit_code": exit_code,
                                    "governance_mode": st.guard.lease.governance_mode.as_str(),
                                    "streaming": true,
                                }),
                            };
                            st.guard.completed = true;
                            if let Err(err) = record_sysops_audit(
                                &st.guard.state,
                                st.guard.audit_ctx,
                                st.guard.node_id,
                                st.guard.lease.step_up_used,
                                "host.packages.upgraded",
                                meta,
                            )
                            .await
                            {
                                tracing::warn!(error = ?err, node_id = %st.guard.node_id, "failed recording apt stream completion audit");
                            }
                            release_sysops_lease_with_warn(
                                &st.guard.state.pool,
                                &st.guard.lease.lease_key,
                                st.guard.lease.lease_owner,
                            )
                            .await;
                        }
                        StreamOutputChunk::Error { code, message, .. } => {
                            st.finished = true;
                            if let Some(s) = st.stream.take() {
                                s.close().await;
                            }
                            record_apt_stream_error_audit(&mut st.guard, *code, message).await;
                        }
                        _ => {}
                    }
                    Some((Ok::<Event, Infallible>(chunk_to_sse_event(&chunk)), st))
                }
                Err(err) => {
                    st.finished = true;
                    if let Some(s) = st.stream.take() {
                        s.close().await;
                    }
                    record_apt_stream_error_audit(&mut st.guard, err.code(), err.message()).await;
                    let err_chunk = StreamOutputChunk::Error {
                        seq: 0,
                        code: err.code(),
                        message: err.message().to_owned(),
                    };
                    Some((Ok::<Event, Infallible>(chunk_to_sse_event(&err_chunk)), st))
                }
            },
            Some(StreamChunk::Closed) | None => {
                if let Some(s) = st.stream.take() {
                    s.close().await;
                }
                if !st.guard.completed {
                    record_apt_stream_error_audit(
                        &mut st.guard,
                        ErrorCode::AgentUnreachable,
                        "apt upgrade stream closed before terminal completion",
                    )
                    .await;
                }
                None
            }
        }
    });

    Ok(build_sse_response(sse, heartbeat))
}

async fn record_apt_stream_error_audit(
    guard: &mut AptStreamLeaseGuard,
    code: ErrorCode,
    message: &str,
) {
    guard.completed = true;
    if let Err(err) = record_sysops_audit(
        &guard.state,
        guard.audit_ctx,
        guard.node_id,
        guard.lease.step_up_used,
        "host.packages.upgrade_failed",
        json!({
            "hostname": guard.lease.hostname,
            "request": guard.start_meta,
            "error_code": code,
            "error": InStreamRedactor::redact_str(message),
            "governance_mode": guard.lease.governance_mode.as_str(),
            "streaming": true,
        }),
    )
    .await
    {
        tracing::warn!(error = ?err, node_id = %guard.node_id, "failed recording apt stream error audit");
    }
    release_sysops_lease_with_warn(
        &guard.state.pool,
        &guard.lease.lease_key,
        guard.lease.lease_owner,
    )
    .await;
}
