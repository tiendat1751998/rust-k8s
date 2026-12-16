//! Direct Host Journal / Systemd REST handlers and Kubernetes Node Rescue orchestration.

use std::net::IpAddr;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use common::k8s_rescue::{
    InspectK8sNodeHealthRequest, K8sNodeHealthSnapshot, K8sNodeRemediationResult,
    K8sRemediationAction, RemediateK8sNodeRequest, is_permanently_denied_systemd_unit,
};
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, InStreamRedactor, NodeId, SystemdAction,
    ValidatedUnitName, WorkspaceId,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_K8S_ETCD_RECOVER, ACTION_HOST_SYSTEMD_STOP, ACTION_K8S_RESCUE_REMEDIATE,
    build_k8s_etcd_recover_approval_payload, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::{map_agent_err, unexpected_resp_err};
use crate::workloads::rbac_scope::RequestAuditCtx;

const ACTION_HOST_SYSTEMD_STEP_UP: &str = "host.systemd_op";
const DEFAULT_JOURNAL_LINES: u16 = 50;
const MAX_JOURNAL_LINES: u16 = 200;
const DEFAULT_STREAM_JOURNAL_LINES: u32 = 100;
const MAX_STREAM_JOURNAL_LINES: u32 = 2_000;
const MAX_K8S_RESCUE_ERR_CHARS: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadJournalQuery {
    pub unit: String,
    #[serde(default)]
    pub lines: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamJournalQuery {
    pub unit: String,
    #[serde(default)]
    pub lines: Option<u32>,
    #[serde(default)]
    pub follow: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSystemdOpRequest {
    pub unit: ValidatedUnitName,
    pub action: SystemdAction,
}

enum FourEyesMode<'a> {
    None,
    WorkspacePolicy {
        action_const: &'a str,
        payload_sha256: [u8; 32],
    },
    Mandatory {
        action_const: &'a str,
        payload_sha256: [u8; 32],
    },
}

struct AcquiredLease {
    hostname: String,
    lease_key: String,
    lease_owner: Uuid,
    step_up_used: bool,
}

#[derive(Clone, Copy)]
struct AuditContextOwned {
    workspace_id: WorkspaceId,
    actor_user_id: common::UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
}

impl From<&RequestAuditCtx> for AuditContextOwned {
    fn from(ctx: &RequestAuditCtx) -> Self {
        Self {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: ctx.auth.user_id,
            request_id: ctx.req_id.as_uuid(),
            ip_addr: ctx.ip_addr,
        }
    }
}

pub(crate) fn node_rescue_lease_key(workspace_id: WorkspaceId, node_id: NodeId) -> String {
    format!("k8s_rescue_lease:{workspace_id}:{node_id}")
}

pub(crate) async fn release_lease_with_warn(pool: &sqlx::PgPool, lease_key: &str, owner_id: Uuid) {
    if let Err(err) = release_lease_async(pool, lease_key, owner_id).await {
        tracing::warn!(
            error = ?err,
            lease_key = %lease_key,
            owner_id = %owner_id,
            "failed releasing k8s rescue node lease"
        );
    }
}

fn scrub_json_value(val: Value) -> Value {
    match val {
        Value::String(s) => Value::String(InStreamRedactor::redact_str(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(scrub_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, scrub_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

fn map_scrubbed_command_ok(resp: AgentResponse) -> Result<(String, Option<Value>), AppError> {
    match resp {
        AgentResponse::CommandOk { message, detail } => Ok((
            InStreamRedactor::redact_str(message.as_deref().unwrap_or_default()),
            detail.map(scrub_json_value),
        )),
        AgentResponse::Error { code, message } => {
            Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)))
        }
        other => Err(unexpected_resp_err(other)),
    }
}

/// Preserves bounded, already-redacted agent diagnostic text for K8s rescue remediation errors
/// (`UpstreamTimeout`, `UnprocessableEntity`, `Conflict`, `InternalError`) instead of collapsing
/// them into generic gateway messages.
fn map_k8s_rescue_agent_err(code: ErrorCode, redacted_msg: &str) -> AppError {
    let detail: String = redacted_msg
        .trim()
        .chars()
        .take(MAX_K8S_RESCUE_ERR_CHARS)
        .collect();
    if detail.is_empty() {
        return map_agent_err(code, redacted_msg);
    }
    match code {
        ErrorCode::UpstreamTimeout
        | ErrorCode::UnprocessableEntity
        | ErrorCode::Conflict
        | ErrorCode::InternalError => AppError::new(code, detail),
        _ => map_agent_err(code, &detail),
    }
}

async fn load_node_hostname_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<String, AppError> {
    let hostname: Option<String> =
        sqlx::query_scalar("SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    hostname.ok_or_else(|| AppError::new(ErrorCode::NotFound, "node not found"))
}

async fn load_node_hostname(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<String, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let hostname = load_node_hostname_in_tx(&mut tx, workspace_id, node_id).await?;
    tx.commit().await?;
    Ok(hostname)
}

async fn record_node_audit(
    state: &AppState,
    audit_ctx: AuditContextOwned,
    node_id: NodeId,
    step_up: bool,
    action: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, audit_ctx.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: audit_ctx.workspace_id,
            actor_user_id: Some(audit_ctx.actor_user_id),
            request_id: audit_ctx.request_id,
            step_up,
            action,
            target_type: "node",
            target_id: &node_id.to_string(),
            metadata,
            ip_addr: audit_ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn begin_leased_mutation_tx(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    step_up_action: &str,
    four_eyes_mode: FourEyesMode<'_>,
    start_audit_action: &str,
    start_metadata: Value,
) -> Result<AcquiredLease, AppError> {
    let node_str = node_id.to_string();
    let _ = load_node_hostname(state, ctx.ws.workspace_id, node_id).await?;
    let peeked = StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((step_up_action, &node_str)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let hostname = load_node_hostname_in_tx(&mut tx, ctx.ws.workspace_id, node_id).await?;

    let four_eyes_audit = match four_eyes_mode {
        FourEyesMode::None => None,
        FourEyesMode::WorkspacePolicy {
            action_const,
            payload_sha256,
        } => {
            consume_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                state,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                action_const,
                &node_str,
                &payload_sha256,
                peeked.used_totp,
            )
            .await?
        }
        FourEyesMode::Mandatory {
            action_const,
            payload_sha256,
        } => Some(
            consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                action_const,
                &node_str,
                &payload_sha256,
                peeked.used_totp,
            )
            .await?,
        ),
    };

    let lease_key = node_rescue_lease_key(ctx.ws.workspace_id, node_id);
    let lease_owner = Uuid::new_v4();
    let acquired = try_acquire_lease_async(
        &state.pool,
        &lease_key,
        lease_owner,
        state.config.timings.k8s_rescue_lease_ttl,
    )
    .await?;
    if !acquired {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "another node rescue or systemd mutation is currently in progress for this host",
        ));
    }

    let step_up = match StepUpVerified::consume_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((step_up_action, &node_str)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "rollback failed after step-up consume error");
            }
            release_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err);
        }
    };

    if let Some(audit) = four_eyes_audit
        && let Err(err) = audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await
    {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "rollback failed after 4-eyes audit error");
        }
        release_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
        return Err(err);
    }

    if let Err(err) = record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: start_audit_action,
            target_type: "node",
            target_id: &node_str,
            metadata: start_metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await
    {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "rollback failed after start audit error");
        }
        release_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
        return Err(err.into());
    }

    if let Err(err) = tx.commit().await {
        release_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
        return Err(err.into());
    }

    Ok(AcquiredLease {
        hostname,
        lease_key,
        lease_owner,
        step_up_used: step_up.used_totp,
    })
}

/// `GET /api/v1/hosts/{id}/journal?unit=<ValidatedUnitName>&lines=<1..=200>` (`viewer+`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn read_host_journal(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<ReadJournalQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::SysopsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let Query(query) = query_res.map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid journal query parameters: {err}"),
        )
    })?;
    let unit = ValidatedUnitName::parse(&query.unit)?;
    if is_permanently_denied_systemd_unit(&unit) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "systemd unit is permanently denied on the security denylist",
        ));
    }
    let lines = query.lines.unwrap_or(DEFAULT_JOURNAL_LINES);
    if !(1..=MAX_JOURNAL_LINES).contains(&lines) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("lines must be between 1 and {MAX_JOURNAL_LINES}"),
        ));
    }

    let hostname = load_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;
    let cmd = AgentCommand::ReadJournal {
        unit: unit.clone(),
        lines,
    };
    cmd.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    let (raw_output, detail) = map_scrubbed_command_ok(resp)?;
    let scrubbed_lines: Vec<String> = if raw_output.is_empty() {
        Vec::new()
    } else {
        raw_output
            .lines()
            .take(usize::from(lines))
            .map(ToOwned::to_owned)
            .collect()
    };
    let output = scrubbed_lines.join("\n");

    record_node_audit(
        &state,
        AuditContextOwned::from(&ctx),
        node_id,
        false,
        "host.journal.read",
        json!({
            "hostname": hostname,
            "unit": unit.as_str(),
            "requested_lines": lines,
            "returned_lines": scrubbed_lines.len(),
        }),
    )
    .await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({
            "node_id": node_id,
            "hostname": hostname,
            "unit": unit.as_str(),
            "requested_lines": lines,
            "lines": scrubbed_lines,
            "output": output,
            "detail": detail,
        }),
    ))
}

/// `GET /api/v1/hosts/{id}/journal/stream?unit=<ValidatedUnitName>&lines=100&follow=true` (`viewer+`, timeout-exempt SSE).
/// Permanently denied units (`openssh*`, `ssh*`) are rejected `403 Forbidden` BEFORE opening a tunnel stream.
/// Dropping the SSE client immediately propagates `FrameKind::StreamClose` to reap `journalctl`.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn stream_host_journal(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<StreamJournalQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::SysopsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let Query(query) = query_res.map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid journal stream query parameters: {err}"),
        )
    })?;
    let unit = ValidatedUnitName::parse(&query.unit)?;
    if is_permanently_denied_systemd_unit(&unit) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "systemd unit is permanently denied on the security denylist",
        ));
    }
    let lines = query.lines.unwrap_or(DEFAULT_STREAM_JOURNAL_LINES);
    if !(1..=MAX_STREAM_JOURNAL_LINES).contains(&lines) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("lines must be between 1 and {MAX_STREAM_JOURNAL_LINES}"),
        ));
    }
    let follow = query.follow.unwrap_or(true);
    let hostname = load_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;

    let cmd = AgentCommand::StreamHostJournal {
        unit: unit.clone(),
        lines,
        follow,
    };
    cmd.validate()?;
    let permit = state.stream_quota.try_acquire(
        crate::inventory::StreamPoolKind::ReadSse,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;
    record_node_audit(
        &state,
        AuditContextOwned::from(&ctx),
        node_id,
        false,
        "host.journal.stream_opened",
        json!({
            "hostname": hostname,
            "unit": unit.as_str(),
            "requested_lines": lines,
            "follow": follow,
        }),
    )
    .await?;
    crate::inventory::stream_bridge::bridge_ephemeral_command_sse_with_permit(
        &state,
        crate::inventory::stream_bridge::EphemeralStreamTarget {
            pool: crate::inventory::StreamPoolKind::ReadSse,
            workspace_id: ctx.ws.workspace_id,
            auth: &ctx.auth,
            node_id,
        },
        cmd,
        Vec::new(),
        permit,
    )
    .await
}

/// `POST /api/v1/hosts/{id}/systemd` (`operator+` for `status`, `admin` + Step-Up for `start|restart|stop` + mandatory 4-Eyes for `stop`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn host_systemd_op(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<axum::Json<HostSystemdOpRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::SysopsRead, WorkspaceRole::Operator),
        (Capability::SysopsWrite, WorkspaceRole::Admin),
    ])?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;

    if req.action == SystemdAction::Status {
        ctx.policy
            .require_node_lookup(
                &state,
                Capability::SysopsRead,
                node_id,
                WorkspaceRole::Operator,
            )
            .await?;
    } else {
        ctx.policy
            .require_node_lookup(
                &state,
                Capability::SysopsWrite,
                node_id,
                WorkspaceRole::Admin,
            )
            .await?;
    }
    if is_permanently_denied_systemd_unit(&req.unit) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "systemd unit is permanently denied on the security denylist",
        ));
    }

    let cmd = AgentCommand::SystemdOp {
        unit: req.unit.clone(),
        action: req.action,
    };
    cmd.validate()?;

    if req.action == SystemdAction::Status {
        let hostname = load_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;
        let resp = state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                ctx.ws.workspace_id,
                node_id,
                cmd,
                state.config.timings.host_ops_rpc_timeout(),
            )
            .await?;
        let (output, detail) = map_scrubbed_command_ok(resp)?;

        record_node_audit(
            &state,
            AuditContextOwned::from(&ctx),
            node_id,
            false,
            "host.systemd_op.status",
            json!({
                "hostname": hostname,
                "unit": req.unit.as_str(),
                "action": req.action,
            }),
        )
        .await?;

        return Ok(ok_json(
            &ctx.req_id,
            json!({
                "node_id": node_id,
                "hostname": hostname,
                "unit": req.unit.as_str(),
                "action": req.action,
                "output": output,
                "detail": detail,
            }),
        )
        .into_response());
    }

    let four_eyes = match req.action {
        SystemdAction::Stop => FourEyesMode::Mandatory {
            action_const: ACTION_HOST_SYSTEMD_STOP,
            payload_sha256: canonical_payload_sha256(&json!({
                "action": "stop",
                "node_id": node_id,
                "unit": req.unit.as_str(),
            })),
        },
        _ => FourEyesMode::None,
    };

    let lease = begin_leased_mutation_tx(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_SYSTEMD_STEP_UP,
        four_eyes,
        "host.systemd_op.started",
        json!({
            "unit": req.unit.as_str(),
            "action": req.action,
        }),
    )
    .await?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();
    let unit_str = req.unit.as_str().to_owned();
    let action = req.action;

    let handle = tokio::spawn(async move {
        let rpc_res = spawn_state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                audit_ctx.workspace_id,
                node_id,
                cmd,
                spawn_state.config.timings.host_ops_rpc_timeout(),
            )
            .await;
        release_lease_with_warn(&spawn_state.pool, &lease.lease_key, lease.lease_owner).await;

        let mapped = match rpc_res {
            Ok(resp) => map_scrubbed_command_ok(resp),
            Err(err) => Err(err),
        };

        match mapped {
            Ok((output, detail)) => {
                record_node_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    lease.step_up_used,
                    "host.systemd_op.completed",
                    json!({
                        "hostname": lease.hostname,
                        "unit": unit_str,
                        "action": action,
                    }),
                )
                .await?;
                Ok(ok_json(
                    &req_id,
                    json!({
                        "node_id": node_id,
                        "hostname": lease.hostname,
                        "unit": unit_str,
                        "action": action,
                        "output": output,
                        "detail": detail,
                    }),
                )
                .into_response())
            }
            Err(err) => {
                if let Err(audit_err) = record_node_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    lease.step_up_used,
                    "host.systemd_op.failed",
                    json!({
                        "hostname": lease.hostname,
                        "unit": unit_str,
                        "action": action,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, "failed recording host.systemd_op.failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("systemd operation task interrupted: {err}"),
        )
    })?
}

/// `POST /api/v1/hosts/{id}/k8s-rescue/inspect` (`viewer+`).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_k8s_node_health(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::SysopsRead,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let req: InspectK8sNodeHealthRequest =
        if raw_body.is_empty() || raw_body.iter().all(|b| b.is_ascii_whitespace()) {
            InspectK8sNodeHealthRequest::default()
        } else {
            serde_json::from_slice(&raw_body).map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid k8s rescue inspect payload: {err}"),
                )
            })?
        };
    req.validate()?;

    let hostname = load_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;
    let cmd = AgentCommand::InspectK8sNodeHealth(req);
    cmd.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.k8s_rescue_inspect_timeout,
        )
        .await?;

    let mut snapshot: K8sNodeHealthSnapshot = match resp {
        AgentResponse::K8sNodeHealth(snap) => snap,
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };
    snapshot.redact_in_place();
    snapshot.validate()?;

    record_node_audit(
        &state,
        AuditContextOwned::from(&ctx),
        node_id,
        false,
        "host.k8s_rescue.inspected",
        json!({
            "hostname": hostname,
            "findings_count": snapshot.findings.len(),
            "swap_active": snapshot.swap_active,
            "crictl_available": snapshot.crictl_available,
            "pki_dir_present": snapshot.pki_dir_present,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, snapshot))
}

/// `POST /api/v1/hosts/{id}/k8s-rescue/remediate` (`admin` + Step-Up + CAS lease + 4-Eyes gate).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn remediate_k8s_node(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<axum::Json<RemediateK8sNodeRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::SysopsWrite,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    let cmd = AgentCommand::RemediateK8sNode(req);
    cmd.validate()?;

    let (action_const, payload_sha256) = match req.action {
        K8sRemediationAction::RepairEtcdDataDir {
            allow_clean_rebootstrap_on_unrecoverable,
        } => {
            ctx.policy.require_workspace_admin()?;
            let canonical = build_k8s_etcd_recover_approval_payload(
                node_id,
                allow_clean_rebootstrap_on_unrecoverable,
            );
            (
                ACTION_HOST_K8S_ETCD_RECOVER,
                canonical_payload_sha256(&canonical),
            )
        }
        _ => (
            ACTION_K8S_RESCUE_REMEDIATE,
            canonical_payload_sha256(&json!({
                "action": &req.action,
                "node_id": node_id,
            })),
        ),
    };
    let four_eyes = if req.action.requires_four_eyes() {
        FourEyesMode::Mandatory {
            action_const,
            payload_sha256,
        }
    } else {
        FourEyesMode::WorkspacePolicy {
            action_const,
            payload_sha256,
        }
    };

    let lease = begin_leased_mutation_tx(
        &state,
        &ctx,
        node_id,
        action_const,
        four_eyes,
        "host.k8s_rescue.started",
        json!({
            "action": req.action,
            "allowlist_name": req.action.as_allowlist_name(),
        }),
    )
    .await?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();
    let action = req.action;

    let handle = tokio::spawn(async move {
        let rpc_res = spawn_state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                audit_ctx.workspace_id,
                node_id,
                cmd,
                spawn_state.config.timings.k8s_rescue_remediate_timeout,
            )
            .await;
        release_lease_with_warn(&spawn_state.pool, &lease.lease_key, lease.lease_owner).await;

        let mapped: Result<K8sNodeRemediationResult, AppError> = match rpc_res {
            Ok(AgentResponse::K8sNodeRemediation(mut result)) => {
                result.redact_in_place();
                result.validate().map_err(AppError::from).map(|()| result)
            }
            Ok(AgentResponse::Error { code, message }) => Err(map_k8s_rescue_agent_err(
                code,
                &InStreamRedactor::redact_str(&message),
            )),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok(result) => {
                record_node_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    lease.step_up_used,
                    "host.k8s_rescue.completed",
                    json!({
                        "hostname": lease.hostname,
                        "action": result.action,
                        "succeeded": result.succeeded,
                        "dry_run": result.dry_run,
                        "duration_ms": result.duration_ms,
                    }),
                )
                .await?;
                Ok(ok_json(&req_id, result).into_response())
            }
            Err(err) => {
                if let Err(audit_err) = record_node_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    lease.step_up_used,
                    "host.k8s_rescue.failed",
                    json!({
                        "hostname": lease.hostname,
                        "action": action,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, "failed recording host.k8s_rescue.failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("k8s rescue task interrupted: {err}"),
        )
    })?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn map_k8s_rescue_agent_err_preserves_redacted_diagnostics_and_clamps_512_chars() {
        for code in [
            ErrorCode::UpstreamTimeout,
            ErrorCode::UnprocessableEntity,
            ErrorCode::Conflict,
            ErrorCode::InternalError,
        ] {
            let msg = format!(
                "Tier 2 etcd repair detail: {code:?} — forensic backup at /var/lib/k8s-agent/quarantine"
            );
            let err = map_k8s_rescue_agent_err(code, &msg);
            assert_eq!(err.code(), code);
            assert_eq!(err.message(), msg);
        }

        // Clamps oversized diagnostic text cleanly at 512 chars.
        let long_msg = "x".repeat(800);
        let clamped = map_k8s_rescue_agent_err(ErrorCode::UpstreamTimeout, &long_msg);
        assert_eq!(clamped.code(), ErrorCode::UpstreamTimeout);
        assert_eq!(clamped.message().chars().count(), 512);

        // Empty or whitespace-only message delegates cleanly to map_agent_err.
        let empty_to = map_k8s_rescue_agent_err(ErrorCode::UpstreamTimeout, "   ");
        assert_eq!(empty_to.code(), ErrorCode::UpstreamTimeout);
        assert_eq!(empty_to.message(), "agent operation timed out");

        let empty_422 = map_k8s_rescue_agent_err(ErrorCode::UnprocessableEntity, "");
        assert_eq!(empty_422.code(), ErrorCode::AgentUnreachable);

        // Other codes delegate directly to map_agent_err without alteration.
        let forb = map_k8s_rescue_agent_err(ErrorCode::Forbidden, "denied by lease");
        assert_eq!(forb.code(), ErrorCode::Forbidden);
        assert_eq!(forb.message(), "denied by lease");

        let host_shell = map_k8s_rescue_agent_err(ErrorCode::HostShellDisabled, "ignored");
        assert_eq!(host_shell.code(), ErrorCode::HostShellDisabled);
        assert_eq!(host_shell.message(), "host shell is disabled on node");
    }
}
