//! Stage 5 M3 hardened standalone Docker container create & pull-before-stop recreate REST handlers.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, Capability, ContainerEnvSecret, ContainerMountSpec,
    ContainerPortBinding, CreateContainerRequest, DEFAULT_CONTAINER_STOP_TIMEOUT_SECS,
    DockerMountKind, DockerPullPolicy, DockerRestartPolicy, EphemeralRegistryAuth, ErrorCode,
    InStreamRedactor, NodeId, RecreateContainerRequest, RecreateContainerResult, WorkspaceId,
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::NodeTargetQuery;
use super::docker::DockerWorkloadsAdapter;
use super::docker_exec::{
    OwnedAuditCtx, map_docker_ops_agent_err, release_docker_lease_with_warn, unexpected_resp_err,
};
use super::rbac_scope::RequestAuditCtx;
use super::registries::decrypt_registries_outside_tx;
use super::stacks::ensure_node_exists_in_workspace;
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_DOCKER_CONTAINER_BIND_MOUNT, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::try_acquire_lease_async;
use crate::error::AppError;
use crate::http::ok_json;

const MIN_SCRUB_LITERAL_LEN: usize = 4;

const fn default_true() -> bool {
    true
}
const fn default_stop_timeout_secs() -> u16 {
    DEFAULT_CONTAINER_STOP_TIMEOUT_SECS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateContainerHttpRequest {
    pub node_id: NodeId,
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub pull_policy: DockerPullPolicy,
    #[serde(default)]
    pub restart_policy: DockerRestartPolicy,
    #[serde(default)]
    pub restart_max_retries: Option<u16>,
    #[serde(default)]
    pub env: Vec<ContainerEnvSecret>,
    #[serde(default)]
    pub ports: Vec<ContainerPortBinding>,
    #[serde(default)]
    pub mounts: Vec<ContainerMountSpec>,
    #[serde(default)]
    pub allow_bind_mounts: bool,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default)]
    pub allow_privileged_ports: bool,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub extra_networks: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub memory_limit_bytes: Option<u64>,
    #[serde(default)]
    pub nano_cpus: Option<u64>,
    #[serde(default = "default_true")]
    pub start: bool,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecreateContainerHttpRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub new_image: Option<String>,
    #[serde(default = "default_true")]
    pub pull_image: bool,
    #[serde(default = "default_stop_timeout_secs")]
    pub stop_timeout_secs: u16,
    #[serde(default)]
    pub registry_id: Option<Uuid>,
    #[serde(default)]
    pub allow_bind_mounts: bool,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default)]
    pub env_overrides: Vec<ContainerEnvSecret>,
    #[serde(default)]
    pub port_bindings: Option<Vec<ContainerPortBinding>>,
    #[serde(default)]
    pub allow_privileged_ports: bool,
    #[serde(default)]
    pub restart_policy: Option<DockerRestartPolicy>,
    #[serde(default)]
    pub memory_mb: Option<u32>,
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
}

/// RAII panic guard that releases the PG lease asynchronously if the spawned task unwinds.
struct DockerLeasePanicGuard {
    pool: sqlx::PgPool,
    key: String,
    owner: Uuid,
    armed: bool,
}

impl Drop for DockerLeasePanicGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (pool, key, owner) = (self.pool.clone(), self.key.clone(), self.owner);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                release_docker_lease_with_warn(&pool, &key, owner).await;
            });
        }
    }
}

pub(crate) fn create_lease_key(ws: WorkspaceId, node: NodeId, name: &str) -> String {
    format!("docker_create_lease:{ws}:{node}:{name}")
}

pub(crate) fn recreate_lease_key(ws: WorkspaceId, node: NodeId, cid: &str) -> String {
    format!("docker_recreate_lease:{ws}:{node}:{cid}")
}

fn collect_container_scrub_literals(
    env: &[ContainerEnvSecret],
    registry: Option<&EphemeralRegistryAuth>,
) -> Vec<Zeroizing<String>> {
    let mut set: BTreeSet<String> = env
        .iter()
        .map(|e| e.value.expose_secret())
        .filter(|v| v.len() >= MIN_SCRUB_LITERAL_LEN)
        .map(str::to_owned)
        .collect();
    if let Some(reg) = registry
        && reg.secret.len() >= MIN_SCRUB_LITERAL_LEN
    {
        set.insert(reg.secret.as_str().to_owned());
    }
    let mut out: Vec<Zeroizing<String>> = set.into_iter().map(Zeroizing::new).collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

fn scrub_with_literals(raw: &str, literals: &[Zeroizing<String>]) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in literals {
        if secret.len() >= MIN_SCRUB_LITERAL_LEN && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "[REDACTED]");
        }
    }
    text
}

async fn decrypt_optional_registry(
    state: &AppState,
    ws_id: WorkspaceId,
    registry_id: Option<Uuid>,
) -> Result<Option<EphemeralRegistryAuth>, AppError> {
    let Some(rid) = registry_id else {
        return Ok(None);
    };
    Ok(decrypt_registries_outside_tx(state, ws_id, &[rid])
        .await?
        .into_iter()
        .next())
}

async fn write_container_audit(
    state: &AppState,
    ctx: OwnedAuditCtx,
    step_up: bool,
    action: &str,
    target_id: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.workspace_id).await?;
    let ev = AuditEventInsert {
        workspace_id: ctx.workspace_id,
        actor_user_id: Some(ctx.actor_user_id),
        request_id: ctx.request_id,
        step_up,
        action,
        target_type: "docker_container",
        target_id,
        metadata,
        ip_addr: ctx.ip_addr,
    };
    record_audit_event(&mut tx, state.audit_chain_key.as_bytes(), ev).await?;
    tx.commit().await?;
    Ok(())
}

async fn warn_container_audit(
    state: &AppState,
    ctx: OwnedAuditCtx,
    step_up: bool,
    action: &str,
    target_id: &str,
    metadata: Value,
) {
    if let Err(err) = write_container_audit(state, ctx, step_up, action, target_id, metadata).await
    {
        tracing::warn!(error = ?err, action, target_id, "failed recording container op audit");
    }
}

async fn acquire_lease_and_bind_gov(
    state: &AppState,
    ctx: &RequestAuditCtx,
    lease_key: &str,
    busy_msg: &str,
    require_gov: bool,
    target: &str,
    approval_payload: &Value,
) -> Result<(Uuid, bool), AppError> {
    let scope = Some((ACTION_DOCKER_CONTAINER_BIND_MOUNT, target));
    let peek_totp = if require_gov {
        StepUpVerified::peek_with_governance(state, &ctx.headers, &ctx.auth, ctx.ws, scope)
            .await?
            .used_totp
    } else {
        false
    };
    let owner = Uuid::new_v4();
    let ttl = state.config.timings.docker_container_ops_lease_ttl;
    if !try_acquire_lease_async(&state.pool, lease_key, owner, ttl).await? {
        return Err(AppError::new(ErrorCode::Conflict, busy_msg));
    }
    if !require_gov {
        return Ok((owner, false));
    }
    let sha = canonical_payload_sha256(approval_payload);
    let gov_res: Result<bool, AppError> = async {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let audit = consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            state,
            ctx.ws.workspace_id,
            ctx.auth.user_id,
            ctx.ws.role,
            ctx.auth.session_id.is_some(),
            ctx.req_id.as_uuid(),
            ctx.ip_addr,
            &ctx.headers,
            ACTION_DOCKER_CONTAINER_BIND_MOUNT,
            target,
            &sha,
            peek_totp,
        )
        .await?;
        let step_up = StepUpVerified::consume_with_governance_in_tx(
            &mut tx,
            state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            scope,
        )
        .await?;
        if let Some(a) = audit {
            a.record(&mut tx, state.audit_chain_key.as_bytes()).await?;
        }
        tx.commit().await?;
        Ok(step_up.used_totp)
    }
    .await;
    match gov_res {
        Ok(flag) => Ok((owner, flag)),
        Err(err) => {
            release_docker_lease_with_warn(&state.pool, lease_key, owner).await;
            Err(err)
        }
    }
}

fn parse_composite_node_and_cid(
    raw_id: &str,
    explicit_node: Option<NodeId>,
) -> Result<(Option<NodeId>, String), AppError> {
    if let Some((prefix, rest)) = raw_id.split_once(':')
        && let Ok(path_node) = prefix.parse::<NodeId>()
        && !rest.trim().is_empty()
    {
        if explicit_node.is_some_and(|p| p != path_node) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "node_id conflicts with composite container id",
            ));
        }
        return Ok((Some(path_node), rest.to_owned()));
    }
    Ok((explicit_node, raw_id.to_owned()))
}

fn scrub_recreate_result(
    mut res: RecreateContainerResult,
    literals: &[Zeroizing<String>],
) -> RecreateContainerResult {
    res.failure_reason = res
        .failure_reason
        .as_deref()
        .map(|s| scrub_with_literals(s, literals));
    res.rollback_error = res
        .rollback_error
        .as_deref()
        .map(|s| scrub_with_literals(s, literals));
    res.warnings = res
        .warnings
        .into_iter()
        .map(|w| scrub_with_literals(&w, literals))
        .collect();
    res
}

fn classify_recreate_audit_action(res: &RecreateContainerResult) -> &'static str {
    if res.recreated {
        "docker.container.recreated"
    } else if res.rolled_back {
        "docker.container.rolled_back"
    } else {
        "docker.container.recreate_failed"
    }
}

async fn dispatch_container_ops_rpc(
    state: &AppState,
    ws_id: WorkspaceId,
    node_id: NodeId,
    cmd: AgentCommand,
    literals: &[Zeroizing<String>],
) -> Result<AgentResponse, AppError> {
    let timeout = state.config.timings.docker_container_ops_rpc_timeout;
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(ws_id, node_id, cmd, timeout)
        .await
    {
        Ok(AgentResponse::Error { code, message }) => Err(map_docker_ops_agent_err(
            code,
            &scrub_with_literals(&message, literals),
        )),
        Ok(resp) => Ok(resp),
        Err(err) => Err(AppError::new(
            err.code(),
            scrub_with_literals(err.message(), literals),
        )),
    }
}

/// `POST /api/v1/workloads/docker/containers` (`long_ops_router`, `128 KiB` body cap).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateContainerHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let has_binds = req.mounts.iter().any(|m| m.kind == DockerMountKind::Bind);
    let has_privileged_port = req
        .ports
        .iter()
        .any(|p| p.host_port.is_some_and(|hp| hp < 1024));
    let require_privileged_mounts = has_binds
        || req.allow_bind_mounts
        || req.allow_existing_volumes
        || has_privileged_port
        || req.allow_privileged_ports;
    let legacy_min_role = if require_privileged_mounts {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    let node_id = req.node_id;
    ctx.policy
        .require_node_lookup(&state, Capability::DockerWrite, node_id, legacy_min_role)
        .await?;
    if require_privileged_mounts {
        ctx.policy.require_workspace_admin()?;
    }
    ensure_node_exists_in_workspace(&state, ctx.ws.workspace_id, node_id).await?;
    let registry = decrypt_optional_registry(&state, ctx.ws.workspace_id, req.registry_id).await?;
    let wire_req = CreateContainerRequest {
        name: req.name.trim().to_owned(),
        image: req.image.trim().to_owned(),
        pull_policy: req.pull_policy,
        restart_policy: req.restart_policy,
        restart_max_retries: req.restart_max_retries,
        env: req.env,
        ports: req.ports,
        mounts: req.mounts,
        allow_bind_mounts: has_binds,
        allow_existing_volumes: req.allow_existing_volumes,
        allow_privileged_ports: req.allow_privileged_ports,
        network: req.network,
        extra_networks: req.extra_networks,
        cmd: req.cmd,
        entrypoint: req.entrypoint,
        working_dir: req.working_dir,
        hostname: req.hostname,
        labels: req.labels,
        memory_limit_bytes: req.memory_limit_bytes,
        nano_cpus: req.nano_cpus,
        start: req.start,
        registry,
    };
    wire_req.validate()?;
    let env_keys: Vec<String> = wire_req.env.iter().map(|e| e.key.clone()).collect();
    let scrub_literals =
        collect_container_scrub_literals(&wire_req.env, wire_req.registry.as_ref());
    let (cname, image_ref) = (wire_req.name.clone(), wire_req.image.clone());
    let target = format!("{node_id}:{cname}");
    let lease_key = create_lease_key(ctx.ws.workspace_id, node_id, &cname);
    // Bind ALL security-relevant container spec fields (env_keys ONLY, NEVER env values!) into 4-Eyes SHA.
    let mut approval = json!({
        "node_id": node_id, "name": &cname, "image": &image_ref,
        "pull_policy": wire_req.pull_policy, "restart_policy": wire_req.restart_policy,
        "restart_max_retries": wire_req.restart_max_retries, "mounts": &wire_req.mounts,
        "ports": &wire_req.ports, "network": &wire_req.network,
        "extra_networks": &wire_req.extra_networks, "cmd": &wire_req.cmd,
        "entrypoint": &wire_req.entrypoint, "working_dir": &wire_req.working_dir,
        "hostname": &wire_req.hostname, "labels": &wire_req.labels,
        "memory_limit_bytes": wire_req.memory_limit_bytes, "nano_cpus": wire_req.nano_cpus,
        "start": wire_req.start, "env_keys": &env_keys, "registry_id": req.registry_id,
    });
    if req.allow_existing_volumes
        && let Some(obj) = approval.as_object_mut()
    {
        obj.insert("allow_existing_volumes".to_owned(), json!(true));
    }
    if req.allow_privileged_ports
        && let Some(obj) = approval.as_object_mut()
    {
        obj.insert("allow_privileged_ports".to_owned(), json!(true));
    }
    let (lease_owner, used_totp) = acquire_lease_and_bind_gov(
        &state,
        &ctx,
        &lease_key,
        "container creation is already in progress for this name",
        require_privileged_mounts,
        &target,
        &approval,
    )
    .await?;

    let (st, audit_ctx, req_id) = (state.clone(), OwnedAuditCtx::from(&ctx), ctx.req_id.clone());
    let handle = tokio::spawn(async move {
        let mut guard = DockerLeasePanicGuard {
            pool: st.pool.clone(),
            key: lease_key.clone(),
            owner: lease_owner,
            armed: true,
        };
        let rpc = dispatch_container_ops_rpc(
            &st,
            audit_ctx.workspace_id,
            node_id,
            AgentCommand::CreateContainer(Box::new(wire_req)),
            &scrub_literals,
        )
        .await
        .and_then(|resp| match resp {
            AgentResponse::ContainerCreated(mut r) => {
                r.warnings = r
                    .warnings
                    .into_iter()
                    .map(|w| scrub_with_literals(&w, &scrub_literals))
                    .collect();
                Ok(r)
            }
            other => Err(unexpected_resp_err(other)),
        });
        let out = match rpc {
            Ok(res) => {
                let tid = format!("{node_id}:{}", res.id);
                let meta = json!({
                    "node_id": node_id, "container_id": &res.id, "name": &res.name,
                    "image": &res.image, "started": res.started, "state": &res.state,
                    "has_bind_mounts": has_binds, "env_keys": &env_keys, "env_count": env_keys.len(),
                });
                write_container_audit(
                    &st,
                    audit_ctx,
                    used_totp,
                    "docker.container.created",
                    &tid,
                    meta,
                )
                .await
                .map(|()| (StatusCode::CREATED, ok_json(&req_id, res)).into_response())
            }
            Err(err) => {
                let safe_msg = scrub_with_literals(err.message(), &scrub_literals);
                let meta = json!({
                    "node_id": node_id, "name": &cname, "image": &image_ref, "has_bind_mounts": has_binds,
                    "env_keys": &env_keys, "env_count": env_keys.len(),
                    "error_code": err.code(), "error": &safe_msg,
                });
                warn_container_audit(
                    &st,
                    audit_ctx,
                    used_totp,
                    "docker.container.create_failed",
                    &target,
                    meta,
                )
                .await;
                Err(AppError::new(err.code(), safe_msg))
            }
        };
        release_docker_lease_with_warn(&st.pool, &lease_key, lease_owner).await;
        guard.armed = false;
        out
    });
    handle
        .await
        .map_err(|e| AppError::new(ErrorCode::InternalError, format!("create task failed: {e}")))?
}

/// `POST /api/v1/workloads/docker/containers/{id}/recreate` (`long_ops_router`, `64 KiB` body cap).
#[tracing::instrument(skip(state, ctx, query_res, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, container = %raw_id))]
pub async fn recreate_docker_container(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query_res: Result<Query<NodeTargetQuery>, QueryRejection>,
    body: Bytes,
) -> Result<Response, AppError> {
    let Query(query) = query_res.map_err(|r| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid recreate query: {}", r.body_text()),
        )
    })?;
    let slice = if body.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        &body
    };
    let req: RecreateContainerHttpRequest = serde_json::from_slice(slice).map_err(|e| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid recreate payload: {e}"),
        )
    })?;
    let has_privileged_port = req.port_bindings.as_ref().is_some_and(|ports| {
        ports
            .iter()
            .any(|p| p.host_port.is_some_and(|hp| hp < 1024))
    });
    let require_privileged_recreate = req.allow_bind_mounts
        || req.allow_existing_volumes
        || req.allow_privileged_ports
        || has_privileged_port;
    let legacy_min_role = if require_privileged_recreate {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_any_scope(Capability::DockerWrite, legacy_min_role)?;
    if require_privileged_recreate {
        ctx.policy.require_workspace_admin()?;
    }
    let explicit_node = match (req.node_id, query.node_id) {
        (Some(a), Some(b)) if a != b => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "body node_id conflicts with query node_id",
            ));
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };
    let (parsed_node, cid) = parse_composite_node_and_cid(&raw_id, explicit_node)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let node_id = crate::workloads::rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &ctx.policy,
        Capability::DockerWrite,
        legacy_min_role,
        parsed_node,
    )
    .await?;
    ensure_node_exists_in_workspace(&state, ctx.ws.workspace_id, node_id).await?;
    let registry = decrypt_optional_registry(&state, ctx.ws.workspace_id, req.registry_id).await?;
    let env_override_keys: Vec<String> = req.env_overrides.iter().map(|e| e.key.clone()).collect();
    let env_overrides_sha256: Option<String> = if req.env_overrides.is_empty() {
        None
    } else {
        let mut pairs: Vec<(&str, &str)> = req
            .env_overrides
            .iter()
            .map(|e| (e.key.as_str(), e.value.expose_secret()))
            .collect();
        pairs.sort_unstable();
        let mut buf = String::new();
        for (k, v) in pairs {
            buf.push_str(k);
            buf.push('=');
            buf.push_str(v);
            buf.push('\n');
        }
        Some(common::sha256_hex(buf.as_bytes()))
    };
    let scrub_literals = collect_container_scrub_literals(&req.env_overrides, registry.as_ref());
    let wire_req = RecreateContainerRequest {
        container_id: cid.clone(),
        new_image: req.new_image.clone(),
        pull_image: req.pull_image,
        stop_timeout_secs: req.stop_timeout_secs,
        allow_bind_mounts: req.allow_bind_mounts,
        allow_existing_volumes: req.allow_existing_volumes,
        env_overrides: req.env_overrides,
        port_bindings: req.port_bindings.clone(),
        allow_privileged_ports: req.allow_privileged_ports,
        restart_policy: req.restart_policy,
        memory_mb: req.memory_mb,
        cpu_millicores: req.cpu_millicores,
        registry,
    };
    wire_req.validate()?;

    let target = format!("{node_id}:{cid}");
    let lease_key = recreate_lease_key(ctx.ws.workspace_id, node_id, &cid);
    let mut approval = json!({
        "node_id": node_id, "container_id": &cid, "new_image": &req.new_image,
        "pull_image": req.pull_image, "stop_timeout_secs": req.stop_timeout_secs,
        "registry_id": req.registry_id, "allow_bind_mounts": req.allow_bind_mounts,
    });
    if let Some(obj) = approval.as_object_mut() {
        if req.allow_existing_volumes {
            obj.insert("allow_existing_volumes".to_owned(), json!(true));
        }
        if req.allow_privileged_ports {
            obj.insert("allow_privileged_ports".to_owned(), json!(true));
        }
        if !env_override_keys.is_empty() {
            obj.insert("env_override_keys".to_owned(), json!(env_override_keys));
        }
        if let Some(ref env_sha) = env_overrides_sha256 {
            obj.insert("env_overrides_sha256".to_owned(), json!(env_sha));
        }
        if let Some(ref ports) = req.port_bindings {
            obj.insert("port_bindings".to_owned(), json!(ports));
        }
        if let Some(rp) = req.restart_policy {
            obj.insert("restart_policy".to_owned(), json!(rp));
        }
        if let Some(mem) = req.memory_mb {
            obj.insert("memory_mb".to_owned(), json!(mem));
        }
        if let Some(cpu) = req.cpu_millicores {
            obj.insert("cpu_millicores".to_owned(), json!(cpu));
        }
    }
    let (lease_owner, used_totp) = acquire_lease_and_bind_gov(
        &state,
        &ctx,
        &lease_key,
        "container recreate is already in progress for this container",
        require_privileged_recreate,
        &target,
        &approval,
    )
    .await?;

    let (st, audit_ctx, req_id) = (state.clone(), OwnedAuditCtx::from(&ctx), ctx.req_id.clone());
    let handle = tokio::spawn(async move {
        let mut guard = DockerLeasePanicGuard {
            pool: st.pool.clone(),
            key: lease_key.clone(),
            owner: lease_owner,
            armed: true,
        };
        let rpc = dispatch_container_ops_rpc(
            &st,
            audit_ctx.workspace_id,
            node_id,
            AgentCommand::RecreateContainer(wire_req),
            &scrub_literals,
        )
        .await
        .and_then(|resp| match resp {
            AgentResponse::ContainerRecreated(r) => Ok(scrub_recreate_result(r, &scrub_literals)),
            other => Err(unexpected_resp_err(other)),
        });
        let out = match rpc {
            Ok(res) => {
                let act = classify_recreate_audit_action(&res);
                let meta = json!({
                    "node_id": node_id, "old_container_id": &res.old_container_id,
                    "new_container_id": &res.new_container_id, "name": &res.name, "image": &res.image,
                    "recreated": res.recreated, "rolled_back": res.rolled_back, "was_running": res.was_running,
                    "failure_reason": &res.failure_reason, "rollback_error": &res.rollback_error,
                });
                if !res.recreated && !res.rolled_back {
                    warn_container_audit(&st, audit_ctx, used_totp, act, &target, meta).await;
                    let details = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
                    Err(AppError::new(
                        ErrorCode::AgentUnreachable,
                        "container recreate failed and automatic rollback failed",
                    )
                    .with_details(details))
                } else {
                    write_container_audit(&st, audit_ctx, used_totp, act, &target, meta)
                        .await
                        .map(|()| ok_json(&req_id, res).into_response())
                }
            }
            Err(err) => {
                let safe_msg = scrub_with_literals(err.message(), &scrub_literals);
                let meta = json!({
                    "node_id": node_id, "container_id": &cid, "error_code": err.code(),
                    "error": &safe_msg,
                });
                warn_container_audit(
                    &st,
                    audit_ctx,
                    used_totp,
                    "docker.container.recreate_failed",
                    &target,
                    meta,
                )
                .await;
                Err(AppError::new(err.code(), safe_msg))
            }
        };
        release_docker_lease_with_warn(&st.pool, &lease_key, lease_owner).await;
        guard.armed = false;
        out
    });
    handle.await.map_err(|e| {
        AppError::new(
            ErrorCode::InternalError,
            format!("recreate task failed: {e}"),
        )
    })?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn lease_keys_recreate_outcome_classification_and_scrubbing() {
        let (ws, node) = (WorkspaceId::new_v4(), NodeId::new_v4());
        assert_eq!(
            create_lease_key(ws, node, "web"),
            format!("docker_create_lease:{ws}:{node}:web")
        );
        assert_eq!(
            recreate_lease_key(ws, node, "c1"),
            format!("docker_recreate_lease:{ws}:{node}:c1")
        );
        let mut r = RecreateContainerResult {
            old_container_id: "old123456789".into(),
            new_container_id: Some("new123456789".into()),
            name: "web".into(),
            image: "nginx:1.27".into(),
            recreated: true,
            rolled_back: false,
            was_running: true,
            failure_reason: None,
            rollback_error: None,
            warnings: Vec::new(),
        };
        assert_eq!(
            classify_recreate_audit_action(&r),
            "docker.container.recreated"
        );
        (r.recreated, r.rolled_back) = (false, true);
        assert_eq!(
            classify_recreate_audit_action(&r),
            "docker.container.rolled_back"
        );
        r.rolled_back = false;
        assert_eq!(
            classify_recreate_audit_action(&r),
            "docker.container.recreate_failed"
        );
        let sec = format!("{}{}", concat!("env_", "lit_"), "998877");
        let scrubbed = scrub_with_literals(&format!("warn {sec}"), &[Zeroizing::new(sec.clone())]);
        assert!(!scrubbed.contains(&sec) && scrubbed.contains("[REDACTED]"));
        assert_eq!(
            parse_composite_node_and_cid(&format!("{node}:c1"), None).unwrap(),
            (Some(node), "c1".into())
        );
        assert!(
            parse_composite_node_and_cid(&format!("{node}:c1"), Some(NodeId::new_v4())).is_err()
        );
    }
}
