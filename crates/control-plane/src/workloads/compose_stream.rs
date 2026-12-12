//! Streaming Docker Compose v2 actions (`POST /api/v1/workloads/docker/compose/{id}/stream`
//! and `POST /api/v1/workloads/docker/stacks/{id}/compose/{action}/stream`) with full RBAC,
//! Step-Up + 4-Eyes, `spec_sha256` CAS, PG lease, and RAII disconnect safety parity.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::convert::Infallible;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::response::sse::Event;
use common::{
    AgentCommand, AgentResponse, Capability, ComposeActionKind, ComposeDeployStatus,
    ComposeStackActionRequest, ComposeStackActionResult, DockerStackKind, ErrorCode,
    MAX_COMPOSE_DEPLOY_LOG_BYTES, NodeId, StreamOutputChunk, validate_compose_yaml_security,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use super::compose_env::{
    append_registry_scrub_literals, decrypt_optional_env_with_literals, scrub_compose_text,
};
use super::compose_store::{
    ComposeGovReq, ComposeMutationPanicGuard, FinalizeComposeArgs,
    commit_tx_with_gov_lease_and_audit, compose_action_str, finalize_compose_mutation,
    record_compose_audit,
};
use super::compose_studio::compose_lease_key;
use super::docker_exec::{OwnedAuditCtx, release_docker_lease_with_warn, rollback_with_warn};
use super::rbac_scope::RequestAuditCtx;
use super::registries::decrypt_registries_outside_tx;
use super::stacks::parse_stack_kind;
use crate::AppState;
use crate::approvals::{ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_DOCKER_STACK_REMOVE_VOLUMES};
use crate::auth::rbac::{StepUpVerified, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::ephemeral::try_acquire_lease_async;
use crate::error::AppError;
use crate::inventory::stream_bridge::{
    BridgedAgentStream, EphemeralStreamTarget, append_bounded_log, bind_sse_revocation,
    bridge_ephemeral_command_sse, build_sse_response, chunk_to_sse_event,
    decode_and_scrub_stream_chunk, open_bridged_agent_stream_with_permit,
};
use crate::inventory::{StreamChunk, StreamPoolKind};
use crate::ws_registry::ActiveWsGuard;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamComposeActionBody {
    #[serde(default = "default_compose_stream_action")]
    pub action: ComposeActionKind,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub tail_lines: Option<u16>,
    #[serde(default)]
    pub remove_volumes: bool,
    #[serde(default)]
    pub remove_files: bool,
    #[serde(default)]
    pub registry_ids: Vec<Uuid>,
}

const fn default_compose_stream_action() -> ComposeActionKind {
    ComposeActionKind::Up
}

impl Default for StreamComposeActionBody {
    fn default() -> Self {
        Self {
            action: ComposeActionKind::Up,
            service: None,
            tail_lines: None,
            remove_volumes: false,
            remove_files: false,
            registry_ids: Vec::new(),
        }
    }
}

fn parse_action_path(raw: &str) -> Result<ComposeActionKind, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "up" => Ok(ComposeActionKind::Up),
        "pull" => Ok(ComposeActionKind::Pull),
        "down" => Ok(ComposeActionKind::Down),
        "restart" => Ok(ComposeActionKind::Restart),
        "logs" => Ok(ComposeActionKind::Logs),
        "ps" => Ok(ComposeActionKind::Ps),
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "unsupported compose action '{other}'; expected up, pull, down, restart, logs, or ps"
            ),
        )),
    }
}

/// `POST /api/v1/workloads/docker/compose/{id}/stream` (timeout-exempt SSE, action in JSON body defaulting to `up`).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, stack_id = %id))]
pub async fn stream_compose_action(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Result<Response, AppError> {
    let req: StreamComposeActionBody = if body.iter().all(|b| b.is_ascii_whitespace()) {
        StreamComposeActionBody::default()
    } else {
        serde_json::from_slice(&body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid compose stream payload: {err}"),
            )
        })?
    };
    execute_stream_compose_action(state, ctx, id, req).await
}

/// `POST /api/v1/workloads/docker/stacks/{id}/compose/{action}/stream` (timeout-exempt SSE).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, stack_id = %id, action = %raw_action))]
pub async fn stream_compose_stack_action(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, raw_action)): Path<(Uuid, String)>,
    body: Bytes,
) -> Result<Response, AppError> {
    let action = parse_action_path(&raw_action)?;
    let mut req: StreamComposeActionBody = if body.iter().all(|b| b.is_ascii_whitespace()) {
        StreamComposeActionBody::default()
    } else {
        serde_json::from_slice(&body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid compose stream payload: {err}"),
            )
        })?
    };
    req.action = action;
    execute_stream_compose_action(state, ctx, id, req).await
}

async fn execute_stream_compose_action(
    state: AppState,
    ctx: RequestAuditCtx,
    id: Uuid,
    req: StreamComposeActionBody,
) -> Result<Response, AppError> {
    let action = req.action;
    if (req.remove_volumes || req.remove_files) && action != ComposeActionKind::Down {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "remove_volumes/remove_files only valid for 'down'",
        ));
    }
    let (cap, legacy_min_role) = match action {
        ComposeActionKind::Logs | ComposeActionKind::Ps => {
            (Capability::DockerRead, WorkspaceRole::Viewer)
        }
        ComposeActionKind::Down if req.remove_volumes => {
            (Capability::DockerWrite, WorkspaceRole::Admin)
        }
        _ => (Capability::DockerWrite, WorkspaceRole::Operator),
    };
    ctx.policy.require_any_scope(cap, legacy_min_role)?;
    if legacy_min_role == WorkspaceRole::Admin {
        ctx.policy.require_workspace_admin()?;
    }

    let (node_id, name, stack_kind, compose_yaml, spec_sha256, prev_status, env_enc, env_keys) = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT node_id, name, stack_kind, compose_yaml, spec_sha256, status, env_enc, env_keys \
             FROM docker_stacks WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *rtx)
        .await?;
        rtx.commit().await?;
        let Some(row) = row else {
            if !ctx.policy.allows(
                cap,
                crate::auth::policy::PolicyResource::Workspace,
                legacy_min_role,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for docker stack",
                ));
            }
            return Err(AppError::new(ErrorCode::NotFound, "docker stack not found"));
        };
        (
            NodeId::from_uuid(row.try_get("node_id")?),
            row.try_get::<String, _>("name")?,
            parse_stack_kind(&row.try_get::<String, _>("stack_kind")?)?,
            row.try_get::<String, _>("compose_yaml")?,
            row.try_get::<String, _>("spec_sha256")?,
            row.try_get::<String, _>("status")?,
            row.try_get::<Option<Vec<u8>>, _>("env_enc")?,
            row.try_get::<Vec<String>, _>("env_keys")?,
        )
    };
    if stack_kind != DockerStackKind::ComposeYaml {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "stack is a legacy structured stack; use /reconcile instead of compose stream",
        ));
    }

    let (up_bind_sources, up_has_ext_vols, up_has_priv_ports) = if action == ComposeActionKind::Up {
        let up_rep = validate_compose_yaml_security(&compose_yaml)?;
        let ext = up_rep.has_external_or_explicit_volumes();
        let priv_ports = up_rep.has_privileged_ports();
        (up_rep.bind_sources, ext, priv_ports)
    } else {
        (Vec::new(), false, false)
    };
    let up_has_binds = !up_bind_sources.is_empty();
    let up_requires_admin = up_has_binds || up_has_ext_vols || up_has_priv_ports;
    let effective_min_role = if up_requires_admin {
        WorkspaceRole::Admin
    } else {
        legacy_min_role
    };
    let stack_id_str = id.to_string();
    ctx.policy
        .require_docker_stack_lookup(&state, cap, &stack_id_str, node_id, effective_min_role)
        .await?;
    if effective_min_role == WorkspaceRole::Admin {
        ctx.policy.require_workspace_admin()?;
    }
    let gov_action = if action == ComposeActionKind::Down && req.remove_volumes {
        Some(ACTION_DOCKER_STACK_REMOVE_VOLUMES)
    } else if up_requires_admin {
        Some(ACTION_DOCKER_STACK_BIND_MOUNT)
    } else {
        None
    };

    let target_binding = id.to_string();
    let peek_totp = if let Some(act_const) = gov_action {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((act_const, target_binding.as_str())),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let (decrypted_dotenv, mut literals) = decrypt_optional_env_with_literals(
        &state,
        ctx.ws.workspace_id,
        node_id,
        &name,
        env_enc.as_deref(),
    )
    .await?;
    let need_regs = matches!(action, ComposeActionKind::Up | ComposeActionKind::Pull);
    let reg_ids: Vec<Uuid> = req
        .registry_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let registries = if need_regs && !reg_ids.is_empty() {
        decrypt_registries_outside_tx(&state, ctx.ws.workspace_id, &reg_ids).await?
    } else {
        Vec::new()
    };
    append_registry_scrub_literals(&mut literals, &registries);

    let service_opt = req.service.clone();
    let wire_req = match action {
        ComposeActionKind::Logs | ComposeActionKind::Ps => ComposeStackActionRequest {
            stack_name: name.clone(),
            action,
            compose_yaml: None,
            env_dotenv: None,
            clear_env: false,
            remove_volumes: false,
            remove_files: false,
            allow_existing_volumes: false,
            service: req.service,
            tail_lines: req.tail_lines,
            registries: Vec::new(),
        },
        ComposeActionKind::Up | ComposeActionKind::Pull | ComposeActionKind::Restart => {
            ComposeStackActionRequest {
                stack_name: name.clone(),
                action,
                compose_yaml: Some(compose_yaml),
                clear_env: decrypted_dotenv.is_none(),
                env_dotenv: decrypted_dotenv,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: action == ComposeActionKind::Up && up_has_ext_vols,
                service: req.service,
                tail_lines: None,
                registries,
            }
        }
        ComposeActionKind::Down => ComposeStackActionRequest {
            stack_name: name.clone(),
            action,
            compose_yaml: Some(compose_yaml),
            clear_env: true,
            env_dotenv: decrypted_dotenv,
            remove_volumes: req.remove_volumes,
            remove_files: req.remove_files,
            allow_existing_volumes: false,
            service: req.service,
            tail_lines: None,
            registries: Vec::new(),
        },
    };
    wire_req.validate()?;
    let cmd = AgentCommand::StreamComposeAction(Box::new(wire_req));
    cmd.validate()?;

    if matches!(action, ComposeActionKind::Logs | ComposeActionKind::Ps) {
        return bridge_ephemeral_command_sse(
            &state,
            EphemeralStreamTarget {
                pool: StreamPoolKind::ReadSse,
                workspace_id: ctx.ws.workspace_id,
                auth: &ctx.auth,
                node_id,
            },
            cmd,
            literals,
        )
        .await;
    }

    // Acquire isolated Mutation quota permit BEFORE acquiring PG lease or consuming Step-Up/4-Eyes in TX1!
    let quota_permit = state.stream_quota.try_acquire(
        StreamPoolKind::Mutation,
        ctx.ws.workspace_id,
        Some(ctx.auth.user_id),
    )?;

    let lease_ttl = state.config.timings.docker_compose_lease_ttl;
    let lease_key = compose_lease_key(ctx.ws.workspace_id, node_id, &name);
    let lease_owner = Uuid::new_v4();
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("stack '{name}' is already running an action"),
        ));
    }
    let mut tx1 = match begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await {
        Ok(t) => t,
        Err(err) => {
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err.into());
        }
    };
    let cas = sqlx::query_scalar::<_, Uuid>(
        "UPDATE docker_stacks SET status = 'reconciling', last_deploy_status = 'running', \
         locked_until = now() + make_interval(secs => $3), last_error = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND spec_sha256 = $4 AND stack_kind = 'compose_yaml' \
           AND (status <> 'reconciling' OR locked_until IS NULL OR locked_until < now()) RETURNING id",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(lease_ttl.as_secs() as f64)
    .bind(&spec_sha256)
    .fetch_optional(&mut *tx1)
    .await;
    match cas {
        Ok(Some(_)) => {}
        Ok(None) => {
            rollback_with_warn(tx1, "compose stream cas conflict").await;
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("stack '{name}' is already busy or its compose spec changed concurrently"),
            ));
        }
        Err(err) => {
            rollback_with_warn(tx1, "compose stream cas").await;
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err.into());
        }
    }

    let approval = json!({
        "node_id": node_id, "stack_id": id, "action": compose_action_str(action),
        "spec_sha256": &spec_sha256, "bind_sources": &up_bind_sources, "service": &service_opt,
        "remove_volumes": req.remove_volumes, "remove_files": req.remove_files, "registry_ids": &reg_ids,
    });
    let gov = gov_action.map(|action_const| ComposeGovReq {
        action_const,
        target_binding: &target_binding,
        approval_payload: &approval,
        peek_totp,
    });
    let start_audit_meta = json!({
        "node_id": node_id,
        "name": &name,
        "action": compose_action_str(action),
        "service": &service_opt,
        "remove_volumes": req.remove_volumes,
        "remove_files": req.remove_files,
        "streaming": true,
    });
    let used_totp = commit_tx_with_gov_lease_and_audit(
        tx1,
        &state,
        &ctx,
        gov,
        Some((&lease_key, lease_owner)),
        Some(("docker.compose.stream_started", id, start_audit_meta)),
    )
    .await?;

    let mut panic_guard = ComposeMutationPanicGuard::new(
        state.pool.clone(),
        ctx.ws.workspace_id,
        id,
        lease_key.clone(),
        lease_owner,
    );

    let audit_ctx = OwnedAuditCtx::from(&ctx);
    let fin = FinalizeComposeArgs {
        audit_ctx,
        used_totp,
        stack_id: id,
        node_id,
        stack_name: name.clone(),
        spec_sha256: Some(spec_sha256),
        prev_status,
        action,
        is_upsert_deploy: false,
        has_bind_mounts: up_has_binds,
        remove_volumes: req.remove_volumes,
        remove_files: req.remove_files,
        env_keys,
        literals,
    };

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
            let err_copy = AppError::new(err.code(), err.message().to_owned());
            if let Err(fin_err) = finalize_compose_mutation(&state, &fin, Err(err_copy)).await {
                tracing::warn!(error = ?fin_err, stack_id = %id, "failed finalizing compose stream open error");
            }
            panic_guard.disarm();
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err);
        }
    };

    let heartbeat = state.config.stream_bridge.sse_heartbeat;
    let max_wall = state
        .config
        .timings
        .docker_compose_rpc_timeout
        .min(state.config.stream_bridge.max_mutation_duration);
    let deadline = tokio::time::Instant::now() + max_wall;
    let (cancel, ws_guard) = bind_sse_revocation(&state, ctx.ws.workspace_id, &ctx.auth);

    /// RAII Drop guard emitting `"docker.compose.stream_disconnected"` whenever the SSE client
    /// disconnects (or session revocation cancels the stream) before terminal completion.
    struct ComposeStreamDisconnectGuard {
        state: AppState,
        audit_ctx: OwnedAuditCtx,
        stack_id: Uuid,
        node_id: NodeId,
        stack_name: String,
        action: ComposeActionKind,
        used_totp: bool,
        completed: bool,
    }

    impl Drop for ComposeStreamDisconnectGuard {
        fn drop(&mut self) {
            if self.completed {
                return;
            }
            let state = self.state.clone();
            let audit_ctx = self.audit_ctx;
            let stack_id = self.stack_id;
            let node_id = self.node_id;
            let stack_name = self.stack_name.clone();
            let action = self.action;
            let used_totp = self.used_totp;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Ok(mut tx) =
                        begin_workspace_tx(&state.pool, audit_ctx.workspace_id).await
                    {
                        let meta = json!({
                            "node_id": node_id,
                            "name": stack_name,
                            "action": compose_action_str(action),
                            "streaming": true,
                        });
                        if let Err(err) = record_compose_audit(
                            &mut tx,
                            &state,
                            audit_ctx,
                            used_totp,
                            "docker.compose.stream_disconnected",
                            stack_id,
                            meta,
                        )
                        .await
                        {
                            tracing::warn!(error = ?err, %stack_id, "failed recording compose stream disconnect audit");
                        } else if let Err(err) = tx.commit().await {
                            tracing::warn!(error = ?err, %stack_id, "failed committing compose stream disconnect audit");
                        }
                    }
                });
            }
        }
    }

    let disconnect_guard = ComposeStreamDisconnectGuard {
        state: state.clone(),
        audit_ctx,
        stack_id: id,
        node_id,
        stack_name: name,
        action,
        used_totp,
        completed: false,
    };

    struct ComposeSseState {
        state: AppState,
        stream: Option<BridgedAgentStream>,
        fin: FinalizeComposeArgs,
        lease_key: String,
        lease_owner: Uuid,
        panic_guard: ComposeMutationPanicGuard,
        disconnect_guard: ComposeStreamDisconnectGuard,
        accumulated_log: String,
        log_truncated: bool,
        started: std::time::Instant,
        cancel: tokio_util::sync::CancellationToken,
        _ws_guard: ActiveWsGuard,
        deadline: tokio::time::Instant,
        finished: bool,
    }

    let init = ComposeSseState {
        state,
        stream: Some(bridged),
        fin,
        lease_key,
        lease_owner,
        panic_guard,
        disconnect_guard,
        accumulated_log: String::new(),
        log_truncated: false,
        started: std::time::Instant::now(),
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
                st.disconnect_guard.completed = true;
                if let Some(s) = st.stream.take() {
                    s.close().await;
                }
                let err = AppError::new(ErrorCode::UpstreamTimeout, "compose action stream timed out");
                finalize_compose_sse_end(&mut st.state, &st.fin, &st.lease_key, st.lease_owner, &mut st.panic_guard, Err(err)).await;
                let timeout_chunk = StreamOutputChunk::Error {
                    seq: 0,
                    code: ErrorCode::UpstreamTimeout,
                    message: "compose action stream timed out".to_owned(),
                };
                return Some((Ok::<Event, Infallible>(chunk_to_sse_event(&timeout_chunk)), st));
            }
            frame = agent_stream.recv() => frame,
        };

        match next_frame {
            Some(StreamChunk::Data(raw)) => {
                match decode_and_scrub_stream_chunk(&raw, &st.fin.literals) {
                    Ok(chunk) => {
                        match &chunk {
                            StreamOutputChunk::Log { data, .. }
                                if append_bounded_log(
                                    &mut st.accumulated_log,
                                    data,
                                    MAX_COMPOSE_DEPLOY_LOG_BYTES,
                                ) =>
                            {
                                st.log_truncated = true;
                            }
                            StreamOutputChunk::Done {
                                exit_code,
                                summary_json,
                                ..
                            } => {
                                st.finished = true;
                                st.disconnect_guard.completed = true;
                                if let Some(s) = st.stream.take() {
                                    s.close().await;
                                }
                                let parsed = summary_json
                                    .clone()
                                    .and_then(|v| {
                                        serde_json::from_value::<ComposeStackActionResult>(v).ok()
                                    })
                                    .unwrap_or_else(|| ComposeStackActionResult {
                                        stack_name: st.fin.stack_name.clone(),
                                        action: st.fin.action,
                                        status: if *exit_code == 0 {
                                            ComposeDeployStatus::Succeeded
                                        } else {
                                            ComposeDeployStatus::Failed
                                        },
                                        exit_code: *exit_code,
                                        output: st.accumulated_log.clone(),
                                        truncated: st.log_truncated,
                                        duration_ms: u64::try_from(
                                            st.started.elapsed().as_millis(),
                                        )
                                        .unwrap_or(0),
                                        compose_sha256: st.fin.spec_sha256.clone(),
                                        services: Vec::new(),
                                    });
                                finalize_compose_sse_end(
                                    &mut st.state,
                                    &st.fin,
                                    &st.lease_key,
                                    st.lease_owner,
                                    &mut st.panic_guard,
                                    Ok(AgentResponse::ComposeStackResult(parsed)),
                                )
                                .await;
                            }
                            StreamOutputChunk::Error { code, message, .. } => {
                                st.finished = true;
                                st.disconnect_guard.completed = true;
                                if let Some(s) = st.stream.take() {
                                    s.close().await;
                                }
                                let err = AppError::new(*code, message.clone());
                                finalize_compose_sse_end(
                                    &mut st.state,
                                    &st.fin,
                                    &st.lease_key,
                                    st.lease_owner,
                                    &mut st.panic_guard,
                                    Err(err),
                                )
                                .await;
                            }
                            _ => {}
                        }
                        Some((Ok::<Event, Infallible>(chunk_to_sse_event(&chunk)), st))
                    }
                    Err(err) => {
                        st.finished = true;
                        st.disconnect_guard.completed = true;
                        if let Some(s) = st.stream.take() {
                            s.close().await;
                        }
                        let msg = scrub_compose_text(err.message(), &st.fin.literals);
                        let fin_err = AppError::new(err.code(), msg.clone());
                        finalize_compose_sse_end(
                            &mut st.state,
                            &st.fin,
                            &st.lease_key,
                            st.lease_owner,
                            &mut st.panic_guard,
                            Err(fin_err),
                        )
                        .await;
                        let err_chunk = StreamOutputChunk::Error {
                            seq: 0,
                            code: err.code(),
                            message: msg,
                        };
                        Some((Ok::<Event, Infallible>(chunk_to_sse_event(&err_chunk)), st))
                    }
                }
            }
            Some(StreamChunk::Closed) | None => {
                st.disconnect_guard.completed = true;
                if let Some(s) = st.stream.take() {
                    s.close().await;
                }
                finalize_compose_sse_end(
                    &mut st.state,
                    &st.fin,
                    &st.lease_key,
                    st.lease_owner,
                    &mut st.panic_guard,
                    Err(AppError::new(
                        ErrorCode::AgentUnreachable,
                        "compose stream closed before completion",
                    )),
                )
                .await;
                None
            }
        }
    });

    Ok(build_sse_response(sse, heartbeat))
}

async fn finalize_compose_sse_end(
    state: &mut AppState,
    fin: &FinalizeComposeArgs,
    lease_key: &str,
    lease_owner: Uuid,
    panic_guard: &mut ComposeMutationPanicGuard,
    rpc_res: Result<AgentResponse, AppError>,
) {
    if let Err(err) = finalize_compose_mutation(state, fin, rpc_res).await {
        tracing::warn!(error = ?err, stack_id = %fin.stack_id, "failed finalizing compose stream mutation");
    }
    panic_guard.disarm();
    release_docker_lease_with_warn(&state.pool, lease_key, lease_owner).await;
}
