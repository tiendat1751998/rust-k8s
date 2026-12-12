//! Host process signaling REST handler (`POST /api/v1/hosts/{id}/processes/{pid}/signal`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, HostProcessSignal, InStreamRedactor,
    NodeId, SignalHostProcessRequest,
};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_PROCESS_SIGNAL;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{
    AuditContextOwned, authorize_sysops_mutation, load_authorized_sysops_node,
    map_sysops_agent_err, record_sysops_audit,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalProcessHttpRequest {
    pub expected_start_time_ticks: u64,
    pub signal: HostProcessSignal,
}

fn parse_pid_param(raw_pid: &str) -> Result<u32, AppError> {
    raw_pid.trim().parse::<u32>().map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "pid path parameter must be a positive integer",
        )
    })
}

/// `POST /api/v1/hosts/{id}/processes/{pid}/signal` (`admin` + Step-Up + mandatory 4-Eyes / Solo parity).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, pid = %raw_pid))]
pub async fn signal_host_process(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, raw_pid)): Path<(String, String)>,
    payload: Result<Json<SignalProcessHttpRequest>, JsonRejection>,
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
    let pid = parse_pid_param(&raw_pid)?;
    let body = map_json_rejection(payload)?;

    let rpc_req = SignalHostProcessRequest {
        pid,
        expected_start_time_ticks: body.expected_start_time_ticks,
        signal: body.signal,
    };
    rpc_req.validate()?;
    let cmd = AgentCommand::SignalHostProcess(rpc_req);
    cmd.validate()?;

    let authz = authorize_sysops_mutation(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_PROCESS_SIGNAL,
        &json!({
            "op": "signal",
            "node_id": node_id,
            "pid": pid,
            "expected_start_time_ticks": body.expected_start_time_ticks,
            "signal": body.signal,
        }),
    )
    .await?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();
    let signal = body.signal;
    let expected_ticks = body.expected_start_time_ticks;

    let handle = tokio::spawn(async move {
        let rpc_res = spawn_state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                audit_ctx.workspace_id,
                node_id,
                cmd,
                spawn_state.config.timings.sysops_fast_rpc_timeout,
            )
            .await;

        let mapped = match rpc_res {
            Ok(AgentResponse::HostProcessSignaled(signaled)) => Ok(signaled),
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok(signaled) => {
                record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.process.signaled",
                    json!({
                        "hostname": authz.hostname,
                        "pid": signaled.pid,
                        "name": signaled.name,
                        "signal": signaled.signal,
                        "start_time_ticks": signaled.start_time_ticks,
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await?;
                Ok(ok_json(&req_id, signaled))
            }
            Err(err) => {
                if let Err(audit_err) = record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.process.signal_failed",
                    json!({
                        "hostname": authz.hostname,
                        "pid": pid,
                        "signal": signal,
                        "expected_start_time_ticks": expected_ticks,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, pid, "failed recording host.process.signal_failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("process signal task interrupted: {err}"),
        )
    })?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parse_pid_param_rejects_non_numeric_and_negative() {
        assert_eq!(parse_pid_param("421").unwrap(), 421);
        for bad in ["", "-1", "abc", "999999999999"] {
            assert_eq!(
                parse_pid_param(bad).unwrap_err().code(),
                ErrorCode::InvalidInput
            );
        }
    }
}
