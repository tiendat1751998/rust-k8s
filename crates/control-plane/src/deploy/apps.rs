//! HTTP CRUD and webhook-secret rotation handlers for `/api/v1/deploy/apps*`.

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, Capability, ClusterId, DEFAULT_DEPLOY_HEALTHCHECK_PATH,
    DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS, DomainError, ErrorCode, GitDeployTeardownRequest,
    GitDeployTeardownResult, HealthcheckKind, InStreamRedactor, PageCursor, clamp_limit,
};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_DEPLOY_APP_DELETE, ACTION_DEPLOY_APP_MUTATE, GovernanceApprovalAudit,
    canonical_payload_sha256,
};
use crate::auth::{PolicyResource, StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::{ok_json, paginated_json};
use crate::workloads::docker_exec::OwnedAuditCtx;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::spec::{
    DEFAULT_BRANCH, DEFAULT_CONTEXT_DIR, DEPLOY_APP_COLS, DeployAppUpdateClearFlags,
    NormalizedAppSpec, RawAppSpec, bad_in, consume_deploy_mandatory_gov_in_tx,
    deploy_app_create_payload_sha, deploy_app_delete_payload_sha, deploy_app_update_payload_sha,
    generate_webhook_secret_hex, load_deploy_app_for_member, load_deploy_app_for_update_in_tx,
    map_unique_err, normalize_app_spec, not_found, row_to_app_dto, validate_optional_deploy_token,
    verify_targets_exist_in_tx,
};
use super::{
    CreateDeployAppRequest, DeleteDeployAppQuery, DeployAppDto, ListDeployAppsQuery,
    UpdateDeployAppRequest, build_kind_as_str, deploy_app_lease_key, deploy_token_aad,
    webhook_secret_aad,
};

struct AppAuditFinalize<'a> {
    step_up: bool,
    approval_audit: Option<GovernanceApprovalAudit>,
    action: &'a str,
    app_id: Uuid,
    metadata: Value,
}

async fn finalize_app_tx(
    mut tx: Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    fin: AppAuditFinalize<'_>,
) -> Result<(), AppError> {
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: fin.step_up,
            action: fin.action,
            target_type: "deploy_app",
            target_id: &fin.app_id.to_string(),
            metadata: fin.metadata,
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = fin.approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn normalize_update_spec(
    state: &AppState,
    existing: &DeployAppDto,
    req: &UpdateDeployAppRequest,
) -> Result<NormalizedAppSpec, AppError> {
    normalize_app_spec(
        state,
        &RawAppSpec {
            name: req.name.as_deref().unwrap_or(&existing.name),
            slug: &existing.slug,
            build_kind: existing.build_kind,
            node_id: req.node_id.or(existing.node_id),
            cluster_id: req.cluster_id.or(existing.cluster_id),
            k8s_namespace: req
                .k8s_namespace
                .as_deref()
                .or(existing.k8s_namespace.as_deref()),
            git_provider_id: (!req.clear_git_provider)
                .then(|| req.git_provider_id.or(existing.git_provider_id))
                .flatten(),
            repo_full_name: (!req.clear_git_provider)
                .then(|| {
                    req.repo_full_name
                        .as_deref()
                        .or(existing.repo_full_name.as_deref())
                })
                .flatten(),
            repo_url: req.repo_url.as_deref().unwrap_or(&existing.repo_url),
            branch: req.branch.as_deref().unwrap_or(&existing.branch),
            watch_paths: req.watch_paths.as_deref().unwrap_or(&existing.watch_paths),
            tag_pattern: (!req.clear_tag_pattern)
                .then(|| {
                    req.tag_pattern
                        .as_deref()
                        .or(existing.tag_pattern.as_deref())
                })
                .flatten(),
            git_username: (!req.clear_git_username)
                .then(|| {
                    req.git_username
                        .as_deref()
                        .or(existing.git_username.as_deref())
                })
                .flatten(),
            dockerfile_path: req
                .dockerfile_path
                .as_deref()
                .or(existing.dockerfile_path.as_deref()),
            compose_path: req
                .compose_path
                .as_deref()
                .or(existing.compose_path.as_deref()),
            manifest_path: req
                .manifest_path
                .as_deref()
                .or(existing.manifest_path.as_deref()),
            build_context_dir: req
                .build_context_dir
                .as_deref()
                .unwrap_or(&existing.build_context_dir),
            target_port: (!req.clear_ports)
                .then(|| req.target_port.or(existing.target_port))
                .flatten(),
            host_port: (!req.clear_ports)
                .then(|| req.host_port.or(existing.host_port))
                .flatten(),
            public_domain: (!req.clear_public_domain)
                .then(|| {
                    req.public_domain
                        .as_deref()
                        .or(existing.public_domain.as_deref())
                })
                .flatten(),
            healthcheck_kind: req.healthcheck_kind.unwrap_or(existing.healthcheck_kind),
            healthcheck_path: req
                .healthcheck_path
                .as_deref()
                .unwrap_or(&existing.healthcheck_path),
            healthcheck_timeout_secs: req
                .healthcheck_timeout_secs
                .unwrap_or(existing.healthcheck_timeout_secs),
            nginx_auto_proxy: req.nginx_auto_proxy.unwrap_or(existing.nginx_auto_proxy),
            memory_mb: (!req.clear_memory_mb)
                .then(|| req.memory_mb.or(existing.memory_mb))
                .flatten(),
            cpu_millicores: (!req.clear_cpu_millicores)
                .then(|| req.cpu_millicores.or(existing.cpu_millicores))
                .flatten(),
            docker_network: (!req.clear_docker_network)
                .then(|| {
                    req.docker_network
                        .as_deref()
                        .or(existing.docker_network.as_deref())
                })
                .flatten(),
            volume_bindings: req
                .volume_bindings
                .as_deref()
                .unwrap_or(&existing.volume_bindings),
            allow_existing_volumes: req
                .allow_existing_volumes
                .unwrap_or(existing.allow_existing_volumes),
            allow_bind_mounts: req.allow_bind_mounts.unwrap_or(existing.allow_bind_mounts),
            auto_deploy: req.auto_deploy.unwrap_or(existing.auto_deploy),
            require_approval: req.require_approval.unwrap_or(existing.require_approval),
        },
    )
}

/// `GET /api/v1/deploy/apps` (`viewer+`, keyset paginated `limit <= 100`, `MemberRbacScope` filtered).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_apps(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListDeployAppsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    let limit = clamp_limit(q.limit)?;
    let cursor = match q.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {DEPLOY_APP_COLS}, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = deploy_apps.node_id AND n.workspace_id = deploy_apps.workspace_id) AS node_cluster_id \
         FROM deploy_apps WHERE workspace_id = "
    ));
    qb.push_bind(ctx.ws.workspace_id.as_uuid());
    if let Some(bk) = q.build_kind {
        qb.push(" AND build_kind = ");
        qb.push_bind(build_kind_as_str(bk));
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (created_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    let mut last_cursor_row = None;
    for row in rows.into_iter().take(usize::from(limit)) {
        let dto = row_to_app_dto(&row, None)?;
        let node_cluster = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        let eff_cluster = dto.cluster_id.or(node_cluster);
        last_cursor_row = Some((dto.created_at, dto.id));
        if ctx.policy.allows(
            Capability::DeployRead,
            PolicyResource::DeployApp {
                app_id: dto.id,
                node_id: dto.node_id,
                cluster_id: eff_cluster,
                namespace: dto.k8s_namespace.as_deref(),
            },
            WorkspaceRole::Viewer,
        ) {
            items.push(dto);
        }
    }
    let next_cursor = if has_more {
        last_cursor_row
            .map(|(ts, id)| {
                PageCursor {
                    ts: Some(ts),
                    sort_key: None,
                    id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };
    Ok(paginated_json(
        &ctx.req_id,
        items,
        next_cursor,
        has_more,
        limit,
    ))
}

/// `GET /api/v1/deploy/apps/{id}` (`deploy:read` / `viewer+`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn get_app(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let (dto, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `POST /api/v1/deploy/apps` (`deploy:write` / `operator+`; `admin` + Step-Up + mandatory 4-Eyes if privileged).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_app(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateDeployAppRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    let spec = normalize_app_spec(
        &state,
        &RawAppSpec {
            name: &req.name,
            slug: &req.slug,
            build_kind: req.build_kind,
            node_id: req.node_id,
            cluster_id: req.cluster_id,
            k8s_namespace: req.k8s_namespace.as_deref(),
            git_provider_id: req.git_provider_id,
            repo_full_name: req.repo_full_name.as_deref(),
            repo_url: &req.repo_url,
            branch: req.branch.as_deref().unwrap_or(DEFAULT_BRANCH),
            watch_paths: &req.watch_paths,
            tag_pattern: req.tag_pattern.as_deref(),
            git_username: req.git_username.as_deref(),
            dockerfile_path: req.dockerfile_path.as_deref(),
            compose_path: req.compose_path.as_deref(),
            manifest_path: req.manifest_path.as_deref(),
            build_context_dir: req
                .build_context_dir
                .as_deref()
                .unwrap_or(DEFAULT_CONTEXT_DIR),
            target_port: req.target_port,
            host_port: req.host_port,
            public_domain: req.public_domain.as_deref(),
            healthcheck_kind: req.healthcheck_kind.unwrap_or(HealthcheckKind::Tcp),
            healthcheck_path: req
                .healthcheck_path
                .as_deref()
                .unwrap_or(DEFAULT_DEPLOY_HEALTHCHECK_PATH),
            healthcheck_timeout_secs: req
                .healthcheck_timeout_secs
                .unwrap_or(DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS),
            nginx_auto_proxy: req.nginx_auto_proxy,
            memory_mb: req.memory_mb,
            cpu_millicores: req.cpu_millicores,
            docker_network: req.docker_network.as_deref(),
            volume_bindings: &req.volume_bindings,
            allow_existing_volumes: req.allow_existing_volumes,
            allow_bind_mounts: req.allow_bind_mounts,
            auto_deploy: req.auto_deploy,
            require_approval: req.require_approval,
        },
    )?;
    let min_role = if spec.is_privileged() {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    let token_raw = validate_optional_deploy_token(req.deploy_token.as_ref())?;
    if let Some(nid) = spec.node_id {
        ctx.policy
            .require_node_lookup(&state, Capability::DeployWrite, nid, min_role)
            .await?;
    }
    if spec.cluster_id.is_some() || spec.k8s_namespace.is_some() {
        ctx.policy.require_cluster(
            Capability::DeployWrite,
            spec.cluster_id,
            spec.k8s_namespace.as_deref(),
            min_role,
        )?;
    }
    if spec.node_id.is_none() && spec.cluster_id.is_none() {
        ctx.policy
            .require_workspace(Capability::DeployWrite, min_role)?;
    }
    if spec.is_privileged() {
        ctx.policy.require_workspace_admin()?;
    }
    if let Some(gid) = spec.git_provider_id {
        ctx.policy
            .require_git_provider(Capability::GithubManage, gid, WorkspaceRole::Operator)?;
    }

    if spec.is_privileged() {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_DEPLOY_APP_MUTATE, &spec.slug)),
        )
        .await?;
    }

    let app_id = Uuid::new_v4();
    let raw_webhook_secret = generate_webhook_secret_hex();
    let sealed_webhook = state
        .crypto
        .encrypt(
            ctx.ws.workspace_id,
            &webhook_secret_aad(app_id),
            raw_webhook_secret.as_bytes(),
        )
        .await?;
    let (token_enc, token_key_ver) = match token_raw {
        Some(tok) => {
            let s = state
                .crypto
                .encrypt(
                    ctx.ws.workspace_id,
                    &deploy_token_aad(app_id),
                    tok.as_bytes(),
                )
                .await?;
            (Some(s.ciphertext), s.key_version)
        }
        None => (None, 1),
    };

    let volume_bindings_json = serde_json::to_value(&spec.volume_bindings).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed serializing volume_bindings: {err}"),
        )
    })?;
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    verify_targets_exist_in_tx(
        &mut tx,
        ctx.ws.workspace_id,
        spec.node_id,
        spec.cluster_id,
        spec.git_provider_id,
    )
    .await?;
    let insert_sql = format!(
        "INSERT INTO deploy_apps \
         (id, workspace_id, name, slug, build_kind, node_id, cluster_id, k8s_namespace, \
          git_provider_id, repo_full_name, \
          repo_url, branch, watch_paths, tag_pattern, git_username, dockerfile_path, compose_path, manifest_path, \
          build_context_dir, target_port, host_port, public_domain, healthcheck_kind, \
          healthcheck_path, healthcheck_timeout_secs, nginx_auto_proxy, memory_mb, \
          cpu_millicores, docker_network, volume_bindings_json, allow_existing_volumes, \
          allow_bind_mounts, auto_deploy, require_approval, deploy_token_enc, \
          deploy_token_key_version, webhook_secret_enc, webhook_secret_key_version, created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39) \
         RETURNING {DEPLOY_APP_COLS}"
    );
    let row = sqlx::query(&insert_sql)
        .bind(app_id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&spec.name)
        .bind(&spec.slug)
        .bind(build_kind_as_str(spec.build_kind))
        .bind(spec.node_id.map(|id| id.as_uuid()))
        .bind(spec.cluster_id.map(|id| id.as_uuid()))
        .bind(&spec.k8s_namespace)
        .bind(spec.git_provider_id)
        .bind(&spec.repo_full_name)
        .bind(&spec.repo_url)
        .bind(&spec.branch)
        .bind(&spec.watch_paths)
        .bind(&spec.tag_pattern)
        .bind(&spec.git_username)
        .bind(&spec.dockerfile_path)
        .bind(&spec.compose_path)
        .bind(&spec.manifest_path)
        .bind(&spec.build_context_dir)
        .bind(spec.target_port.map(i32::from))
        .bind(spec.host_port.map(i32::from))
        .bind(&spec.public_domain)
        .bind(spec.healthcheck_kind.as_str())
        .bind(&spec.healthcheck_path)
        .bind(i32::from(spec.healthcheck_timeout_secs))
        .bind(spec.nginx_auto_proxy)
        .bind(spec.memory_mb.map(|m| i32::try_from(m).unwrap_or(i32::MAX)))
        .bind(
            spec.cpu_millicores
                .map(|c| i32::try_from(c).unwrap_or(i32::MAX)),
        )
        .bind(&spec.docker_network)
        .bind(&volume_bindings_json)
        .bind(spec.allow_existing_volumes)
        .bind(spec.allow_bind_mounts)
        .bind(spec.auto_deploy)
        .bind(spec.require_approval)
        .bind(token_enc.as_deref())
        .bind(token_key_ver)
        .bind(&sealed_webhook.ciphertext)
        .bind(sealed_webhook.key_version)
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_unique_err)?;

    let (used_totp, approval_audit) = if spec.is_privileged() {
        let sha = deploy_app_create_payload_sha(&spec);
        let (totp, audit) = consume_deploy_mandatory_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            ACTION_DEPLOY_APP_MUTATE,
            &spec.slug,
            &sha,
        )
        .await?;
        (totp, Some(audit))
    } else {
        (false, None)
    };

    let dto = row_to_app_dto(&row, Some(raw_webhook_secret))?;
    let meta = json!({
        "slug": dto.slug, "build_kind": dto.build_kind, "node_id": dto.node_id,
        "cluster_id": dto.cluster_id, "k8s_namespace": dto.k8s_namespace,
        "allow_bind_mounts": dto.allow_bind_mounts, "auto_deploy": dto.auto_deploy,
        "require_approval": dto.require_approval, "has_deploy_token": dto.has_deploy_token,
    });
    finalize_app_tx(
        tx,
        &state,
        &ctx,
        AppAuditFinalize {
            step_up: used_totp,
            approval_audit,
            action: "deploy.app.created",
            app_id: dto.id,
            metadata: meta,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/deploy/apps/{id}` (`operator+`; `admin` + Step-Up + mandatory 4-Eyes if privileged or `require_approval`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn update_app(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateDeployAppRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    if (req.deploy_token.is_some() && req.clear_deploy_token)
        || (req.git_username.is_some() && req.clear_git_username)
        || (req.public_domain.is_some() && req.clear_public_domain)
        || (req.memory_mb.is_some() && req.clear_memory_mb)
        || (req.cpu_millicores.is_some() && req.clear_cpu_millicores)
        || (req.docker_network.is_some() && req.clear_docker_network)
        || ((req.git_provider_id.is_some() || req.repo_full_name.is_some())
            && req.clear_git_provider)
        || (req.tag_pattern.is_some() && req.clear_tag_pattern)
    {
        return Err(bad_in(
            "cannot supply field value and clear_*=true together",
        ));
    }
    let token_raw = validate_optional_deploy_token(req.deploy_token.as_ref())?;
    let replacing_token = token_raw.is_some();
    let (existing, existing_eff_cluster) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployWrite,
        WorkspaceRole::Operator,
    )
    .await?;
    let pre_spec = normalize_update_spec(&state, &existing, &req)?;
    if !common::origins_match(&existing.repo_url, &pre_spec.repo_url)
        && existing.has_deploy_token
        && !replacing_token
        && !req.clear_deploy_token
    {
        return Err(bad_in(
            "changing repo_url origin while preserving an existing deploy_token is forbidden; supply a new deploy_token or set clear_deploy_token=true",
        ));
    }
    let pre_repo_changed = existing.repo_url != pre_spec.repo_url;
    let pre_repo_change_retains_token = pre_repo_changed
        && existing.has_deploy_token
        && !replacing_token
        && !req.clear_deploy_token;
    let pre_repo_change_with_secrets = if pre_repo_changed {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let has_sec: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2 AND is_secret = true)",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_one(&mut *rtx)
        .await?;
        rtx.commit().await?;
        has_sec
    } else {
        false
    };

    let pre_privileged = existing.is_privileged_config()
        || existing.require_approval
        || pre_spec.is_privileged()
        || pre_repo_change_retains_token
        || pre_repo_change_with_secrets;
    let pre_min_role = if pre_privileged {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    if pre_privileged {
        ctx.policy.require_deploy_app(
            Capability::DeployWrite,
            id,
            existing.node_id,
            existing_eff_cluster,
            existing.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }
    if pre_spec.node_id != existing.node_id
        && let Some(nid) = pre_spec.node_id
    {
        ctx.policy
            .require_node_lookup(&state, Capability::DeployWrite, nid, pre_min_role)
            .await?;
    }
    if (pre_spec.cluster_id != existing.cluster_id
        || pre_spec.k8s_namespace != existing.k8s_namespace)
        && (pre_spec.cluster_id.is_some() || pre_spec.k8s_namespace.is_some())
    {
        ctx.policy.require_cluster(
            Capability::DeployWrite,
            pre_spec.cluster_id,
            pre_spec.k8s_namespace.as_deref(),
            pre_min_role,
        )?;
    }
    if (pre_spec.git_provider_id != existing.git_provider_id
        || pre_spec.repo_full_name != existing.repo_full_name)
        && let Some(gid) = pre_spec.git_provider_id
    {
        ctx.policy
            .require_git_provider(Capability::GithubManage, gid, WorkspaceRole::Operator)?;
    }

    let target_binding = id.to_string();
    if pre_privileged {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_DEPLOY_APP_MUTATE, &target_binding)),
        )
        .await?;
    }

    let (token_enc_update, token_ver_update): (Option<Option<Vec<u8>>>, Option<i16>) =
        match token_raw {
            Some(tok) => {
                let s = state
                    .crypto
                    .encrypt(ctx.ws.workspace_id, &deploy_token_aad(id), tok.as_bytes())
                    .await?;
                (Some(Some(s.ciphertext)), Some(s.key_version))
            }
            None if req.clear_deploy_token => (Some(None), Some(1)),
            None => (None, None),
        };

    // Re-load locked row FOR UPDATE inside write TX to eliminate TOCTOU on require_approval/privileged/origin state.
    // Enforce global lock order (`git_providers -> deploy_apps`) before locking `deploy_apps` so concurrent
    // provider deletes cannot invert lock order on the composite FK.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    if !req.clear_git_provider
        && let Some(gid) = req.git_provider_id
    {
        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM git_providers WHERE workspace_id = $1 AND id = $2 FOR KEY SHARE",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(gid)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "deploy update git_provider lock rollback failed");
            }
            return Err(bad_in(
                "target git_provider_id does not exist in active workspace",
            ));
        }
    }
    let (locked, locked_eff_cluster) =
        load_deploy_app_for_update_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;
    let spec = normalize_update_spec(&state, &locked, &req)?;
    if !common::origins_match(&locked.repo_url, &spec.repo_url)
        && locked.has_deploy_token
        && !replacing_token
        && !req.clear_deploy_token
    {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "deploy update origin-guard rollback failed");
        }
        return Err(bad_in(
            "changing repo_url origin while preserving an existing deploy_token is forbidden; supply a new deploy_token or set clear_deploy_token=true",
        ));
    }
    let repo_changed = locked.repo_url != spec.repo_url;
    let repo_change_retains_token =
        repo_changed && locked.has_deploy_token && !replacing_token && !req.clear_deploy_token;
    let repo_change_with_secrets = if repo_changed {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2 AND is_secret = true)",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?
    } else {
        false
    };
    let requires_privileged = locked.is_privileged_config()
        || locked.require_approval
        || spec.is_privileged()
        || repo_change_retains_token
        || repo_change_with_secrets;
    if requires_privileged {
        ctx.policy.require_deploy_app(
            Capability::DeployWrite,
            id,
            locked.node_id,
            locked_eff_cluster,
            locked.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }
    if (spec.git_provider_id != locked.git_provider_id
        || spec.repo_full_name != locked.repo_full_name)
        && let Some(gid) = spec.git_provider_id
    {
        ctx.policy
            .require_git_provider(Capability::GithubManage, gid, WorkspaceRole::Operator)?;
    }
    verify_targets_exist_in_tx(
        &mut tx,
        ctx.ws.workspace_id,
        spec.node_id,
        spec.cluster_id,
        spec.git_provider_id,
    )
    .await?;

    let (used_totp, approval_audit) = if requires_privileged {
        let sha = deploy_app_update_payload_sha(
            id,
            &spec,
            DeployAppUpdateClearFlags {
                clear_memory_mb: req.clear_memory_mb,
                clear_cpu_millicores: req.clear_cpu_millicores,
                clear_docker_network: req.clear_docker_network,
                clear_git_provider: req.clear_git_provider,
                clear_tag_pattern: req.clear_tag_pattern,
            },
        );
        let (totp, audit) = consume_deploy_mandatory_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            ACTION_DEPLOY_APP_MUTATE,
            &target_binding,
            &sha,
        )
        .await?;
        (totp, Some(audit))
    } else {
        (false, None)
    };

    let volume_bindings_json = serde_json::to_value(&spec.volume_bindings).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed serializing volume_bindings: {err}"),
        )
    })?;
    let update_sql = format!(
        "UPDATE deploy_apps SET \
         name=$3, node_id=$4, cluster_id=$5, k8s_namespace=$6, repo_url=$7, branch=$8, \
         git_username=$9, dockerfile_path=$10, compose_path=$11, manifest_path=$12, \
         build_context_dir=$13, target_port=$14, host_port=$15, public_domain=$16, \
         healthcheck_kind=$17, healthcheck_path=$18, healthcheck_timeout_secs=$19, \
         nginx_auto_proxy=$20, memory_mb=$21, cpu_millicores=$22, docker_network=$23, \
         volume_bindings_json=$24, allow_existing_volumes=$25, \
         allow_bind_mounts=$26, auto_deploy=$27, require_approval=$28, \
         deploy_token_enc = CASE WHEN $29 THEN $30 ELSE deploy_token_enc END, \
         deploy_token_key_version = COALESCE($31, deploy_token_key_version), \
         git_provider_id = $32, repo_full_name = $33, watch_paths = $34, tag_pattern = $35, \
         updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 RETURNING {DEPLOY_APP_COLS}"
    );
    let row = sqlx::query(&update_sql)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&spec.name)
        .bind(spec.node_id.map(|nid| nid.as_uuid()))
        .bind(spec.cluster_id.map(|cid| cid.as_uuid()))
        .bind(&spec.k8s_namespace)
        .bind(&spec.repo_url)
        .bind(&spec.branch)
        .bind(&spec.git_username)
        .bind(&spec.dockerfile_path)
        .bind(&spec.compose_path)
        .bind(&spec.manifest_path)
        .bind(&spec.build_context_dir)
        .bind(spec.target_port.map(i32::from))
        .bind(spec.host_port.map(i32::from))
        .bind(&spec.public_domain)
        .bind(spec.healthcheck_kind.as_str())
        .bind(&spec.healthcheck_path)
        .bind(i32::from(spec.healthcheck_timeout_secs))
        .bind(spec.nginx_auto_proxy)
        .bind(spec.memory_mb.map(|m| i32::try_from(m).unwrap_or(i32::MAX)))
        .bind(
            spec.cpu_millicores
                .map(|c| i32::try_from(c).unwrap_or(i32::MAX)),
        )
        .bind(&spec.docker_network)
        .bind(&volume_bindings_json)
        .bind(spec.allow_existing_volumes)
        .bind(spec.allow_bind_mounts)
        .bind(spec.auto_deploy)
        .bind(spec.require_approval)
        .bind(token_enc_update.is_some())
        .bind(token_enc_update.flatten())
        .bind(token_ver_update)
        .bind(spec.git_provider_id)
        .bind(&spec.repo_full_name)
        .bind(&spec.watch_paths)
        .bind(&spec.tag_pattern)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_unique_err)?
        .ok_or_else(not_found)?;

    let dto = row_to_app_dto(&row, None)?;
    let meta = json!({
        "slug": dto.slug, "branch": dto.branch, "allow_bind_mounts": dto.allow_bind_mounts,
        "allow_existing_volumes": dto.allow_existing_volumes,
        "nginx_auto_proxy": dto.nginx_auto_proxy,
        "auto_deploy": dto.auto_deploy, "require_approval": dto.require_approval,
        "has_deploy_token": dto.has_deploy_token,
    });
    finalize_app_tx(
        tx,
        &state,
        &ctx,
        AppAuditFinalize {
            step_up: used_totp,
            approval_audit,
            action: "deploy.app.updated",
            app_id: dto.id,
            metadata: meta,
        },
    )
    .await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/deploy/apps/{id}` (`admin` + Step-Up + mandatory 4-Eyes `ACTION_DEPLOY_APP_DELETE`, long-ops timeout).
/// Supports optional `?teardown_runtime=true&remove_nginx_vhost=true` (fail-closed if agent teardown fails).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn delete_app(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    query: Result<Query<DeleteDeployAppQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;
    if q.remove_nginx_vhost && !q.teardown_runtime {
        return Err(bad_in(
            "remove_nginx_vhost=true requires teardown_runtime=true",
        ));
    }
    let (existing, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    let target_binding = id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DEPLOY_APP_DELETE, &target_binding)),
    )
    .await?;

    let sha = deploy_app_delete_payload_sha(id, q.teardown_runtime, q.remove_nginx_vhost);
    if !q.teardown_runtime {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let (locked, _) =
            load_deploy_app_for_update_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;
        let (used_totp, approval_audit) = consume_deploy_mandatory_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            ACTION_DEPLOY_APP_DELETE,
            &target_binding,
            &sha,
        )
        .await?;
        sqlx::query(
            "UPDATE deploy_apps SET active_release_id = NULL WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;
        let deleted: Option<String> = sqlx::query_scalar(
            "DELETE FROM deploy_apps WHERE id = $1 AND workspace_id = $2 RETURNING slug",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        if deleted.is_none() {
            return Err(not_found());
        }
        finalize_app_tx(
            tx,
            &state,
            &ctx,
            AppAuditFinalize {
                step_up: used_totp,
                approval_audit: Some(approval_audit),
                action: "deploy.app.deleted",
                app_id: id,
                metadata: json!({
                    "slug": locked.slug,
                    "teardown_runtime": false,
                    "remove_nginx_vhost": false,
                }),
            },
        )
        .await?;
        return Ok(ok_json(
            &ctx.req_id,
            json!({ "deleted": true, "id": id, "teardown": Value::Null }),
        )
        .into_response());
    }

    // Teardown path: fail fast if pre-lock row has no host node_id, acquire PG app lease,
    // verify locked `node_id` & consume governance in TX1 BEFORE sending destructive GitDeployTeardown,
    // then run RPC + TX2 deletion + explicit lease release inside a cancel-safe detached task.
    if existing.node_id.is_none() {
        return Err(bad_in(
            "teardown_runtime=true requires a host-deployed Dockerfile or Compose app with node_id",
        ));
    }
    let lease_key = deploy_app_lease_key(ctx.ws.workspace_id, id);
    let lease_owner = Uuid::new_v4();
    let lease_ttl = state
        .config
        .timings
        .sysops_nginx_rpc_timeout
        .saturating_add(state.config.deploy.lease_grace);
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "a deployment or teardown is already in progress for app '{}'",
                existing.slug
            ),
        ));
    }

    struct TeardownLeaseGuard {
        pool: sqlx::PgPool,
        key: String,
        owner: Uuid,
        armed: bool,
    }
    impl TeardownLeaseGuard {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }
    impl Drop for TeardownLeaseGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let (pool, key, owner) = (self.pool.clone(), self.key.clone(), self.owner);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(err) = release_lease_async(&pool, &key, owner).await {
                        tracing::warn!(error = ?err, lease_key = %key, "failed releasing teardown lease");
                    }
                });
            }
        }
    }
    let mut lease_guard = TeardownLeaseGuard {
        pool: state.pool.clone(),
        key: lease_key.clone(),
        owner: lease_owner,
        armed: true,
    };

    // TX1: lock app row FOR UPDATE, read locked.node_id, consume Step-Up + 4-Eyes, audit teardown start.
    let (locked, locked_node_id, used_totp) = {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let (locked, _) =
            load_deploy_app_for_update_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;
        let locked_node_id = locked.node_id.ok_or_else(|| {
            bad_in(
                "teardown_runtime=true requires a host-deployed Dockerfile or Compose app with node_id",
            )
        })?;
        let (used_totp, approval_audit) = consume_deploy_mandatory_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            ACTION_DEPLOY_APP_DELETE,
            &target_binding,
            &sha,
        )
        .await?;
        finalize_app_tx(
            tx,
            &state,
            &ctx,
            AppAuditFinalize {
                step_up: used_totp,
                approval_audit: Some(approval_audit),
                action: "deploy.app.teardown_started",
                app_id: id,
                metadata: json!({
                    "slug": locked.slug,
                    "node_id": locked_node_id,
                    "remove_nginx_vhost": q.remove_nginx_vhost,
                }),
            },
        )
        .await?;
        (locked, locked_node_id, used_totp)
    };

    let cmd = AgentCommand::GitDeployTeardown(GitDeployTeardownRequest {
        app_slug: locked.slug.clone(),
        build_kind: locked.build_kind,
        remove_nginx_vhost: q.remove_nginx_vhost,
    });
    cmd.validate()?;

    let st = state.clone();
    let audit_ctx = OwnedAuditCtx::from(&ctx);
    let req_id = ctx.req_id.clone();
    let remove_nginx_vhost = q.remove_nginx_vhost;

    let handle = tokio::spawn(async move {
        let outcome: Result<GitDeployTeardownResult, AppError> = async {
            let rpc_res = st
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    audit_ctx.workspace_id,
                    locked_node_id,
                    cmd,
                    st.config.timings.sysops_nginx_rpc_timeout,
                )
                .await;
            let teardown: GitDeployTeardownResult = match rpc_res {
                Ok(AgentResponse::GitDeployTeardown(res)) => res,
                Ok(AgentResponse::Error { code, message }) => {
                    let safe_msg = InStreamRedactor::redact_str(&message);
                    record_teardown_failure_audit(
                        &st,
                        audit_ctx,
                        id,
                        &locked.slug,
                        used_totp,
                        &safe_msg,
                    )
                    .await;
                    return Err(AppError::new(code, safe_msg));
                }
                Ok(other) => {
                    tracing::warn!(
                        workspace_id = %audit_ctx.workspace_id,
                        app_id = %id,
                        node_id = %locked_node_id,
                        response = ?other,
                        "unexpected agent response for GitDeployTeardown"
                    );
                    let safe_msg = "unexpected agent response for GitDeployTeardown";
                    record_teardown_failure_audit(
                        &st,
                        audit_ctx,
                        id,
                        &locked.slug,
                        used_totp,
                        safe_msg,
                    )
                    .await;
                    return Err(AppError::new(ErrorCode::AgentUnreachable, safe_msg));
                }
                Err(err) => {
                    let safe_msg = InStreamRedactor::redact_str(err.message());
                    record_teardown_failure_audit(
                        &st,
                        audit_ctx,
                        id,
                        &locked.slug,
                        used_totp,
                        &safe_msg,
                    )
                    .await;
                    return Err(AppError::new(err.code(), safe_msg));
                }
            };

            // TX2: agent teardown succeeded -> delete DB row and commit audit atomically.
            let mut tx2 = begin_workspace_tx(&st.pool, audit_ctx.workspace_id).await?;
            sqlx::query(
                "UPDATE deploy_apps SET active_release_id = NULL WHERE id = $1 AND workspace_id = $2",
            )
            .bind(id)
            .bind(audit_ctx.workspace_id.as_uuid())
            .execute(&mut *tx2)
            .await?;
            let deleted: Option<String> = sqlx::query_scalar(
                "DELETE FROM deploy_apps WHERE id = $1 AND workspace_id = $2 RETURNING slug",
            )
            .bind(id)
            .bind(audit_ctx.workspace_id.as_uuid())
            .fetch_optional(&mut *tx2)
            .await?;
            if deleted.is_none() {
                return Err(not_found());
            }
            record_audit_event(
                &mut tx2,
                st.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: audit_ctx.workspace_id,
                    actor_user_id: Some(audit_ctx.actor_user_id),
                    request_id: audit_ctx.request_id,
                    step_up: used_totp,
                    action: "deploy.app.deleted",
                    target_type: "deploy_app",
                    target_id: &id.to_string(),
                    metadata: json!({
                        "slug": locked.slug,
                        "node_id": locked_node_id,
                        "teardown_runtime": true,
                        "remove_nginx_vhost": remove_nginx_vhost,
                        "removed_containers": teardown.removed_containers,
                        "removed_nginx_vhost": teardown.removed_nginx_vhost,
                        "warnings": &teardown.warnings,
                    }),
                    ip_addr: audit_ctx.ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;
            Ok(teardown)
        }
        .await;

        if let Err(err) = release_lease_async(&st.pool, &lease_key, lease_owner).await {
            tracing::warn!(error = ?err, lease_key = %lease_key, "failed releasing teardown lease");
        }
        lease_guard.disarm();

        outcome.map(|teardown| {
            ok_json(
                &req_id,
                json!({ "deleted": true, "id": id, "teardown": teardown }),
            )
            .into_response()
        })
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("deploy app teardown task interrupted: {err}"),
        )
    })?
}

async fn record_teardown_failure_audit(
    state: &AppState,
    audit_ctx: OwnedAuditCtx,
    app_id: Uuid,
    slug: &str,
    step_up: bool,
    error_message: &str,
) {
    let safe_err = InStreamRedactor::redact_str(error_message);
    if let Ok(mut tx) = begin_workspace_tx(&state.pool, audit_ctx.workspace_id).await {
        let res = async {
            record_audit_event(
                &mut tx,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: audit_ctx.workspace_id,
                    actor_user_id: Some(audit_ctx.actor_user_id),
                    request_id: audit_ctx.request_id,
                    step_up,
                    action: "deploy.app.teardown_failed",
                    target_type: "deploy_app",
                    target_id: &app_id.to_string(),
                    metadata: json!({
                        "slug": slug,
                        "error_message": safe_err,
                    }),
                    ip_addr: audit_ctx.ip_addr,
                },
            )
            .await?;
            tx.commit().await?;
            Ok::<(), AppError>(())
        }
        .await;
        if let Err(err) = res {
            tracing::warn!(error = ?err, %app_id, "failed recording deploy teardown failure audit");
        }
    }
}

/// `POST /api/v1/deploy/apps/{id}/rotate-webhook-secret` (`admin` + Step-Up + mandatory 4-Eyes `ACTION_DEPLOY_APP_MUTATE`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn rotate_webhook_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let (_existing, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    let target_binding = id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DEPLOY_APP_MUTATE, &target_binding)),
    )
    .await?;

    let raw_secret = generate_webhook_secret_hex();
    let sealed = state
        .crypto
        .encrypt(
            ctx.ws.workspace_id,
            &webhook_secret_aad(id),
            raw_secret.as_bytes(),
        )
        .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (locked, _) = load_deploy_app_for_update_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;
    let sha = canonical_payload_sha256(&json!({ "app_id": id, "op": "rotate_webhook_secret" }));
    let (used_totp, approval_audit) = consume_deploy_mandatory_gov_in_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_DEPLOY_APP_MUTATE,
        &target_binding,
        &sha,
    )
    .await?;
    let sql = format!(
        "UPDATE deploy_apps SET webhook_secret_enc = $3, webhook_secret_key_version = $4, \
         updated_at = now() WHERE id = $1 AND workspace_id = $2 RETURNING {DEPLOY_APP_COLS}"
    );
    let row = sqlx::query(&sql)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&sealed.ciphertext)
        .bind(sealed.key_version)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;

    let dto = row_to_app_dto(&row, Some(raw_secret))?;
    finalize_app_tx(
        tx,
        &state,
        &ctx,
        AppAuditFinalize {
            step_up: used_totp,
            approval_audit: Some(approval_audit),
            action: "deploy.app.webhook_secret_rotated",
            app_id: dto.id,
            metadata: json!({ "slug": locked.slug, "key_version": sealed.key_version }),
        },
    )
    .await?;
    Ok(ok_json(&ctx.req_id, dto))
}
