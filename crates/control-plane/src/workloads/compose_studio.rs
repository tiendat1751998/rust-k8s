//! Stage 5 M3 Interactive Docker Compose v2 YAML Studio HTTP handlers & deploy-log API.

use std::collections::BTreeSet;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, Capability, ComposeActionKind, ComposeDeployStatus,
    ComposeEnvUpdateMode, ComposeStackActionRequest, ComposeStackActionResult, DockerStackKind,
    EphemeralRegistryAuth, ErrorCode, NodeId, WorkspaceId, sha256_hex,
    validate_compose_yaml_security,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use super::compose_env::{
    ComposeEnvEntryInput, ResolveComposeEnvArgs, append_registry_scrub_literals,
    decrypt_optional_env_with_literals, resolve_compose_env_outside_tx, scrub_action_result,
    scrub_compose_text,
};
use super::compose_spec::validate_compose_identifier;
use super::compose_store::{
    ComposeGovReq, FinalizeComposeArgs, UpsertComposeRowArgs, commit_tx_with_gov_and_lease,
    compose_action_str, spawn_compose_rpc_and_finalize, upsert_compose_row_in_tx,
};
pub(crate) use super::compose_store::{
    ComposeMutationPanicGuard, DeleteComposeStackArgs, delete_compose_stack_on_agent,
};
use super::docker_exec::{
    OwnedAuditCtx, map_docker_ops_agent_err, release_docker_lease_with_warn, rollback_with_warn,
    unexpected_resp_err,
};
use super::rbac_scope::RequestAuditCtx;
use super::registries::decrypt_registries_outside_tx;
use super::stacks::{
    DockerStackDto, ensure_node_exists_in_workspace, parse_deploy_status, parse_stack_kind,
};
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_DOCKER_STACK_REMOVE_VOLUMES};
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::ephemeral::try_acquire_lease_async;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertComposeStackRequest {
    pub node_id: NodeId,
    pub name: String,
    pub compose_yaml: String,
    #[serde(default)]
    pub env_mode: ComposeEnvUpdateMode,
    #[serde(default)]
    pub env_entries: Vec<ComposeEnvEntryInput>,
    #[serde(default)]
    pub deploy: bool,
    #[serde(default)]
    pub registry_ids: Vec<Uuid>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeStackActionHttpRequest {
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

#[derive(Debug, Clone, Serialize)]
pub struct ComposeValidationDto {
    pub service_names: Vec<String>,
    pub images: Vec<String>,
    pub bind_sources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ComposeStudioUpsertResponse {
    pub stack: DockerStackDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ComposeStackActionResult>,
    pub validation: ComposeValidationDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComposeDeployLogDto {
    pub id: Uuid,
    pub name: String,
    pub stack_kind: DockerStackKind,
    pub status: String,
    pub last_deploy_status: Option<ComposeDeployStatus>,
    pub last_deploy_log: Option<String>,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub env_keys: Vec<String>,
    pub has_env: bool,
}

pub(crate) fn compose_lease_key(ws: WorkspaceId, node_id: NodeId, slug: &str) -> String {
    format!("docker_compose_lease:{ws}:{node_id}:{slug}")
}

fn parse_compose_action(raw: &str) -> Result<ComposeActionKind, AppError> {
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

async fn peek_optional_gov(
    state: &AppState,
    ctx: &RequestAuditCtx,
    gov: Option<(&str, &str)>,
) -> Result<bool, AppError> {
    let Some(scope) = gov else {
        return Ok(false);
    };
    Ok(
        StepUpVerified::peek_with_governance(state, &ctx.headers, &ctx.auth, ctx.ws, Some(scope))
            .await?
            .used_totp,
    )
}

async fn decrypt_dedup_registries(
    state: &AppState,
    ws_id: WorkspaceId,
    ids: Vec<Uuid>,
    needed: bool,
) -> Result<(Vec<Uuid>, Vec<EphemeralRegistryAuth>), AppError> {
    let uniq: Vec<Uuid> = ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let creds = if needed && !uniq.is_empty() {
        decrypt_registries_outside_tx(state, ws_id, &uniq).await?
    } else {
        Vec::new()
    };
    Ok((uniq, creds))
}

async fn lock_and_check_existing_compose_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ws_id: WorkspaceId,
    node_id: NodeId,
    stack_name: &str,
    env_mode: ComposeEnvUpdateMode,
    new_spec_sha256: &str,
) -> Result<(bool, bool), AppError> {
    let row = sqlx::query(
        "SELECT stack_kind, compose_yaml, spec_sha256, (env_enc IS NOT NULL) AS has_env \
         FROM docker_stacks \
         WHERE workspace_id = $1 AND node_id = $2 AND name = $3 \
         FOR UPDATE",
    )
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(stack_name)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(r) = row else {
        return Ok((false, false));
    };
    let kind = parse_stack_kind(&r.try_get::<String, _>("stack_kind")?)?;
    if kind != DockerStackKind::ComposeYaml {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("stack '{stack_name}' already exists as a structured stack"),
        ));
    }
    let existing_yaml: String = r.try_get("compose_yaml")?;
    let existing_sha: String = r.try_get("spec_sha256")?;
    let has_env: bool = r.try_get("has_env")?;
    let existing_has_privileged_mounts = validate_compose_yaml_security(&existing_yaml)
        .map(|rep| {
            !rep.bind_sources.is_empty()
                || rep.has_external_or_explicit_volumes()
                || rep.has_privileged_ports()
        })
        .unwrap_or(true);
    let env_redirect =
        has_env && env_mode != ComposeEnvUpdateMode::Clear && new_spec_sha256 != existing_sha;
    Ok((existing_has_privileged_mounts, env_redirect))
}

/// `POST /api/v1/workloads/docker/stacks/compose` (`long_ops_router`, `512 KiB` body cap).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn upsert_compose_stack(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<UpsertComposeStackRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let req = map_json_rejection(payload)?;
    let stack_name = validate_compose_identifier("stack name", &req.name)?;
    if stack_name.contains("..") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "stack name must not contain '..'",
        ));
    }
    let report = validate_compose_yaml_security(&req.compose_yaml)?;
    let has_binds = !report.bind_sources.is_empty();
    let has_ext_vols = report.has_external_or_explicit_volumes();
    let has_priv_ports = report.has_privileged_ports();
    let spec_sha256 = sha256_hex(req.compose_yaml.as_bytes());
    let node_id = req.node_id;
    let init_min_role = if has_binds || has_ext_vols || has_priv_ports {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_node_lookup(&state, Capability::DockerWrite, node_id, init_min_role)
        .await?;
    if init_min_role == WorkspaceRole::Admin {
        ctx.policy.require_workspace_admin()?;
    }
    ensure_node_exists_in_workspace(&state, ctx.ws.workspace_id, node_id).await?;

    let (existing_env, pre_existing_priv, pre_env_redirect) = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT stack_kind, compose_yaml, spec_sha256, env_enc, env_key_version, env_keys \
             FROM docker_stacks \
             WHERE workspace_id = $1 AND node_id = $2 AND name = $3",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(node_id.as_uuid())
        .bind(&stack_name)
        .fetch_optional(&mut *rtx)
        .await?;
        rtx.commit().await?;
        match row {
            Some(r) => {
                let kind = parse_stack_kind(&r.try_get::<String, _>("stack_kind")?)?;
                if kind != DockerStackKind::ComposeYaml {
                    return Err(AppError::new(
                        ErrorCode::Conflict,
                        format!("stack '{stack_name}' already exists as a structured stack"),
                    ));
                }
                let existing_yaml: String = r.try_get("compose_yaml")?;
                let existing_sha: String = r.try_get("spec_sha256")?;
                let env_enc: Option<Vec<u8>> = r.try_get("env_enc")?;
                let env_key_version: i16 = r.try_get("env_key_version")?;
                let env_keys: Vec<String> = r.try_get("env_keys")?;
                let existing_priv = validate_compose_yaml_security(&existing_yaml)
                    .map(|rep| {
                        !rep.bind_sources.is_empty()
                            || rep.has_external_or_explicit_volumes()
                            || rep.has_privileged_ports()
                    })
                    .unwrap_or(true);
                let env_redirect = env_enc.is_some()
                    && req.env_mode != ComposeEnvUpdateMode::Clear
                    && spec_sha256 != existing_sha;
                (
                    Some((env_enc, env_key_version, env_keys)),
                    existing_priv,
                    env_redirect,
                )
            }
            None => (None, false, false),
        }
    };

    let pre_requires_gov =
        has_binds || has_ext_vols || has_priv_ports || pre_existing_priv || pre_env_redirect;
    if pre_requires_gov {
        ctx.policy
            .require_node_lookup(
                &state,
                Capability::DockerWrite,
                node_id,
                WorkspaceRole::Admin,
            )
            .await?;
        ctx.policy.require_workspace_admin()?;
    }

    let bind_target = format!("{node_id}:{stack_name}");
    let peek_totp = peek_optional_gov(
        &state,
        &ctx,
        pre_requires_gov.then_some((ACTION_DOCKER_STACK_BIND_MOUNT, bind_target.as_str())),
    )
    .await?;

    let mut resolved = resolve_compose_env_outside_tx(
        &state,
        ResolveComposeEnvArgs {
            ws_id: ctx.ws.workspace_id,
            node_id,
            stack_name: &stack_name,
            mode: req.env_mode,
            entries: &req.env_entries,
            existing: existing_env,
            need_plain: req.deploy,
        },
    )
    .await?;
    let (reg_ids, registries) =
        decrypt_dedup_registries(&state, ctx.ws.workspace_id, req.registry_ids, req.deploy).await?;
    append_registry_scrub_literals(&mut resolved.scrub_literals, &registries);

    let normalized_spec = json!({ "compose_studio": true, "services": &report.service_names });
    let services_count = i32::try_from(report.service_names.len()).unwrap_or(64);
    let validation = ComposeValidationDto {
        service_names: report.service_names,
        images: report.images,
        bind_sources: report.bind_sources,
    };
    let approval = json!({
        "node_id": node_id, "name": &stack_name, "spec_sha256": &spec_sha256,
        "bind_sources": &validation.bind_sources, "deploy": req.deploy, "registry_ids": &reg_ids,
    });

    if !req.deploy {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let (locked_priv, locked_env_redirect) = match lock_and_check_existing_compose_in_tx(
            &mut tx,
            ctx.ws.workspace_id,
            node_id,
            &stack_name,
            req.env_mode,
            &spec_sha256,
        )
        .await
        {
            Ok(flags) => flags,
            Err(err) => {
                rollback_with_warn(tx, "compose save lock").await;
                return Err(err);
            }
        };
        let locked_requires_gov =
            has_binds || has_ext_vols || has_priv_ports || locked_priv || locked_env_redirect;
        if locked_requires_gov
            && let Err(err) = ctx
                .policy
                .require_node_lookup(
                    &state,
                    Capability::DockerWrite,
                    node_id,
                    WorkspaceRole::Admin,
                )
                .await
                .and_then(|()| ctx.policy.require_workspace_admin())
        {
            rollback_with_warn(tx, "compose save rbac").await;
            return Err(err);
        }
        let gov = locked_requires_gov.then_some(ComposeGovReq {
            action_const: ACTION_DOCKER_STACK_BIND_MOUNT,
            target_binding: &bind_target,
            approval_payload: &approval,
            peek_totp,
        });
        let row_args = UpsertComposeRowArgs {
            ws_id: ctx.ws.workspace_id,
            node_id,
            name: &stack_name,
            compose_yaml: &req.compose_yaml,
            normalized_spec: &normalized_spec,
            spec_sha256: &spec_sha256,
            services_count,
            resolved: &resolved,
            deploy_lock_secs: None,
        };
        let Some(stack) = upsert_compose_row_in_tx(&mut tx, row_args).await? else {
            rollback_with_warn(tx, "compose save conflict").await;
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!(
                    "stack '{stack_name}' is currently deploying or uses a different stack kind"
                ),
            ));
        };
        let meta = json!({
            "node_id": node_id, "name": &stack_name, "spec_sha256": &spec_sha256,
            "services_count": services_count, "has_bind_mounts": has_binds,
            "has_external_volumes": has_ext_vols, "has_privileged_ports": has_priv_ports,
            "env_keys": &resolved.env_keys, "env_count": resolved.env_keys.len(),
        });
        let _used_totp =
            commit_tx_with_gov_and_lease(tx, &state, &ctx, gov, None, Some((stack.id, meta)))
                .await?;
        return Ok(ok_json(
            &ctx.req_id,
            ComposeStudioUpsertResponse {
                stack,
                result: None,
                validation,
            },
        )
        .into_response());
    }

    // Acquire PG16 ephemeral lease BEFORE opening TX1 to avoid holding 2 pool connections at once.
    let lease_ttl = state.config.timings.docker_compose_lease_ttl;
    let lease_key = compose_lease_key(ctx.ws.workspace_id, node_id, &stack_name);
    let lease_owner = Uuid::new_v4();
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("stack '{stack_name}' is already deploying"),
        ));
    }
    let mut tx1 = match begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await {
        Ok(t) => t,
        Err(err) => {
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err.into());
        }
    };
    let (locked_priv, locked_env_redirect) = match lock_and_check_existing_compose_in_tx(
        &mut tx1,
        ctx.ws.workspace_id,
        node_id,
        &stack_name,
        req.env_mode,
        &spec_sha256,
    )
    .await
    {
        Ok(flags) => flags,
        Err(err) => {
            rollback_with_warn(tx1, "compose deploy lock").await;
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err);
        }
    };
    let locked_requires_gov =
        has_binds || has_ext_vols || has_priv_ports || locked_priv || locked_env_redirect;
    if locked_requires_gov
        && let Err(err) = ctx
            .policy
            .require_node_lookup(
                &state,
                Capability::DockerWrite,
                node_id,
                WorkspaceRole::Admin,
            )
            .await
            .and_then(|()| ctx.policy.require_workspace_admin())
    {
        rollback_with_warn(tx1, "compose deploy rbac").await;
        release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
        return Err(err);
    }
    let gov = locked_requires_gov.then_some(ComposeGovReq {
        action_const: ACTION_DOCKER_STACK_BIND_MOUNT,
        target_binding: &bind_target,
        approval_payload: &approval,
        peek_totp,
    });
    let row_args = UpsertComposeRowArgs {
        ws_id: ctx.ws.workspace_id,
        node_id,
        name: &stack_name,
        compose_yaml: &req.compose_yaml,
        normalized_spec: &normalized_spec,
        spec_sha256: &spec_sha256,
        services_count,
        resolved: &resolved,
        deploy_lock_secs: Some(lease_ttl.as_secs() as f64),
    };
    let saved_row = match upsert_compose_row_in_tx(&mut tx1, row_args).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            rollback_with_warn(tx1, "compose deploy conflict").await;
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("stack '{stack_name}' is already deploying or uses a different stack kind"),
            ));
        }
        Err(err) => {
            rollback_with_warn(tx1, "compose deploy upsert").await;
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err);
        }
    };
    let used_totp = commit_tx_with_gov_and_lease(
        tx1,
        &state,
        &ctx,
        gov,
        Some((&lease_key, lease_owner)),
        None,
    )
    .await?;

    let wire_req = ComposeStackActionRequest {
        stack_name: stack_name.clone(),
        action: ComposeActionKind::Up,
        compose_yaml: Some(req.compose_yaml),
        env_dotenv: resolved.plaintext_dotenv,
        clear_env: resolved.clear_env,
        remove_volumes: false,
        remove_files: false,
        allow_existing_volumes: has_ext_vols,
        service: None,
        tail_lines: None,
        registries,
    };
    let fin = FinalizeComposeArgs {
        audit_ctx: OwnedAuditCtx::from(&ctx),
        stack_id: saved_row.id,
        node_id,
        stack_name,
        action: ComposeActionKind::Up,
        is_upsert_deploy: true,
        prev_status: "pending".to_owned(),
        spec_sha256: Some(spec_sha256),
        has_bind_mounts: has_binds,
        remove_volumes: false,
        remove_files: false,
        used_totp,
        env_keys: resolved.env_keys,
        literals: resolved.scrub_literals,
    };
    let (stack_opt, result) =
        spawn_compose_rpc_and_finalize(state, wire_req, fin, lease_key, lease_owner).await?;
    let stack = stack_opt
        .ok_or_else(|| AppError::new(ErrorCode::InternalError, "missing updated stack row"))?;
    Ok(ok_json(
        &ctx.req_id,
        ComposeStudioUpsertResponse {
            stack,
            result: Some(result),
            validation,
        },
    )
    .into_response())
}

/// `POST /api/v1/workloads/docker/stacks/{id}/compose/{action}` (`long_ops_router`, `512 KiB` body cap).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, stack_id = %id, action = %raw_action))]
pub async fn run_compose_stack_action(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, raw_action)): Path<(Uuid, String)>,
    body: Bytes,
) -> Result<Response, AppError> {
    let action = parse_compose_action(&raw_action)?;
    let req: ComposeStackActionHttpRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ComposeStackActionHttpRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid compose action payload: {e}"),
            )
        })?
    };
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
            "stack is a legacy structured stack; use /reconcile instead of /compose/{action}",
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
    let peek_totp = peek_optional_gov(
        &state,
        &ctx,
        gov_action.map(|a| (a, target_binding.as_str())),
    )
    .await?;
    let (decrypted_dotenv, mut literals) = decrypt_optional_env_with_literals(
        &state,
        ctx.ws.workspace_id,
        node_id,
        &name,
        env_enc.as_deref(),
    )
    .await?;
    let need_regs = matches!(action, ComposeActionKind::Up | ComposeActionKind::Pull);
    let (reg_ids, registries) =
        decrypt_dedup_registries(&state, ctx.ws.workspace_id, req.registry_ids, need_regs).await?;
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
        ComposeActionKind::Up | ComposeActionKind::Pull => ComposeStackActionRequest {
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
        },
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
        ComposeActionKind::Restart => ComposeStackActionRequest {
            stack_name: name.clone(),
            action,
            compose_yaml: Some(compose_yaml),
            clear_env: decrypted_dotenv.is_none(),
            env_dotenv: decrypted_dotenv,
            remove_volumes: false,
            remove_files: false,
            allow_existing_volumes: false,
            service: req.service,
            tail_lines: None,
            registries: Vec::new(),
        },
    };
    wire_req.validate()?;

    if matches!(action, ComposeActionKind::Logs | ComposeActionKind::Ps) {
        let resp = state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                ctx.ws.workspace_id,
                node_id,
                AgentCommand::ComposeStackAction(Box::new(wire_req)),
                state.config.timings.docker_compose_rpc_timeout,
            )
            .await?;
        let res = match resp {
            AgentResponse::ComposeStackResult(r) => scrub_action_result(r, &literals),
            AgentResponse::Error { code, message } => {
                return Err(map_docker_ops_agent_err(
                    code,
                    &scrub_compose_text(&message, &literals),
                ));
            }
            other => return Err(unexpected_resp_err(other)),
        };
        return Ok(ok_json(&ctx.req_id, res).into_response());
    }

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
    // Enforce `spec_sha256` CAS so a concurrent `save` between rtx and tx1 returns 409 Conflict (anti-TOCTOU).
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
            rollback_with_warn(tx1, "compose action cas conflict").await;
            release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("stack '{name}' is already busy or its compose spec changed concurrently"),
            ));
        }
        Err(err) => {
            rollback_with_warn(tx1, "compose action cas").await;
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
    let used_totp = commit_tx_with_gov_and_lease(
        tx1,
        &state,
        &ctx,
        gov,
        Some((&lease_key, lease_owner)),
        None,
    )
    .await?;

    let fin = FinalizeComposeArgs {
        audit_ctx: OwnedAuditCtx::from(&ctx),
        stack_id: id,
        node_id,
        stack_name: name,
        action,
        is_upsert_deploy: false,
        prev_status,
        spec_sha256: Some(spec_sha256),
        has_bind_mounts: up_has_binds,
        remove_volumes: req.remove_volumes,
        remove_files: req.remove_files,
        used_totp,
        env_keys,
        literals,
    };
    let (_, res) =
        spawn_compose_rpc_and_finalize(state, wire_req, fin, lease_key, lease_owner).await?;
    Ok(ok_json(&ctx.req_id, res).into_response())
}

/// `GET /api/v1/workloads/docker/stacks/{id}/deploy-log` (`rest_router`, `viewer+` + node scope).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, stack_id = %id))]
pub async fn get_compose_deploy_log(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, node_id, name, stack_kind, status, last_deploy_status, last_deploy_log, \
                last_deployed_at, env_keys, (env_enc IS NOT NULL) AS has_env \
         FROM docker_stacks WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "docker stack not found"))?;
    tx.commit().await?;

    let node_id = NodeId::from_uuid(row.try_get("node_id")?);
    let stack_id_str = id.to_string();
    policy
        .require_docker_stack_lookup(
            &state,
            Capability::DockerRead,
            &stack_id_str,
            node_id,
            WorkspaceRole::Viewer,
        )
        .await?;
    let deploy_st_raw: Option<String> = row.try_get("last_deploy_status")?;
    Ok(ok_json(
        &req_id,
        ComposeDeployLogDto {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            stack_kind: parse_stack_kind(&row.try_get::<String, _>("stack_kind")?)?,
            status: row.try_get("status")?,
            last_deploy_status: parse_deploy_status(deploy_st_raw.as_deref())?,
            last_deploy_log: row.try_get("last_deploy_log")?,
            last_deployed_at: row.try_get("last_deployed_at")?,
            env_keys: row.try_get("env_keys")?,
            has_env: row.try_get("has_env")?,
        },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn compose_action_parsing_and_lease_keys() {
        let (ws, node) = (WorkspaceId::new_v4(), NodeId::new_v4());
        assert_eq!(
            compose_lease_key(ws, node, "app"),
            format!("docker_compose_lease:{ws}:{node}:app")
        );
        assert_eq!(parse_compose_action("up").unwrap(), ComposeActionKind::Up);
        assert_eq!(parse_compose_action("PS").unwrap(), ComposeActionKind::Ps);
        assert!(parse_compose_action("exec").is_err());
    }
}
