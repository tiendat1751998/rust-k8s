//! Control-plane Docker Compose stack lifecycle (`/api/v1/workloads/docker/stacks/*`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, ComposeDeployStatus, DockerStackInspectReport, DockerStackKind,
    DockerStackSpec, DomainError, ErrorCode, InStreamRedactor, NodeId, PageCursor, ResourceKind,
    WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use super::compose_spec::{parse_and_validate_compose, validate_compose_identifier};
use super::docker::{DeployDockerStackArgs, DockerWorkloadsAdapter};
use super::rbac_scope::RequestAuditCtx;
use super::registries::decrypt_registries_outside_tx;
use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_DOCKER_STACK_REMOVE_VOLUMES, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

pub(crate) const STACK_COLS: &str = "id, workspace_id, node_id, name, stack_kind, compose_yaml, \
                                     normalized_spec, spec_sha256, status, services_count, env_keys, \
                                     (env_enc IS NOT NULL) AS has_env, last_deploy_status, \
                                     last_deployed_at, last_error, last_reconciled_at, \
                                     locked_until, created_at, updated_at";

const VALID_STACK_STATUSES: &[&str] = &[
    "pending",
    "reconciling",
    "running",
    "degraded",
    "failed",
    "stopped",
    "removed",
];

#[derive(Debug, Clone, Serialize)]
pub struct DockerStackDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub name: String,
    pub stack_kind: DockerStackKind,
    pub compose_yaml: String,
    pub normalized_spec: Value,
    pub spec_sha256: String,
    pub status: String,
    pub services_count: i32,
    pub env_keys: Vec<String>,
    pub has_env: bool,
    pub last_deploy_status: Option<ComposeDeployStatus>,
    pub last_deployed_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub last_reconciled_at: Option<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct DockerStackGetResponse {
    #[serde(flatten)]
    pub stack: DockerStackDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<DockerStackInspectReport>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListStacksQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetStackQuery {
    #[serde(default)]
    pub live: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteStackQuery {
    #[serde(default)]
    pub remove_volumes: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewStackRequest {
    pub node_id: NodeId,
    pub name: String,
    pub compose_yaml: String,
}

#[derive(Debug, Serialize)]
pub struct StackServiceDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PreviewStackResponse {
    pub node_id: NodeId,
    pub name: String,
    pub spec: DockerStackSpec,
    pub spec_sha256: String,
    pub has_bind_mounts: bool,
    pub services_count: usize,
    pub existing_stack_id: Option<Uuid>,
    pub existing_spec_sha256: Option<String>,
    pub diff: StackServiceDiff,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployStackRequest {
    pub node_id: NodeId,
    pub name: String,
    pub compose_yaml: String,
    #[serde(default)]
    pub registry_ids: Vec<Uuid>,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default)]
    pub allow_privileged_ports: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileStackRequest {
    #[serde(default)]
    pub registry_ids: Vec<Uuid>,
    #[serde(default)]
    pub allow_existing_volumes: bool,
    #[serde(default)]
    pub allow_privileged_ports: bool,
}

#[derive(Debug, Serialize)]
pub struct DeployStackResponse {
    pub stack: DockerStackDto,
    pub report: DockerStackInspectReport,
}

struct FinalizeStackArgs {
    workspace_id: WorkspaceId,
    actor_user_id: common::UserId,
    req_id_uuid: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    stack_id: Uuid,
    stack_name: String,
    node_id: NodeId,
    spec_sha256: String,
    has_bind_mounts: bool,
    step_up_used: bool,
}

pub(crate) fn parse_stack_kind(raw: &str) -> Result<DockerStackKind, AppError> {
    match raw.trim() {
        "structured" => Ok(DockerStackKind::Structured),
        "compose_yaml" => Ok(DockerStackKind::ComposeYaml),
        other => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt stored stack_kind '{other}'"),
        )),
    }
}

pub(crate) fn parse_deploy_status(
    raw: Option<&str>,
) -> Result<Option<ComposeDeployStatus>, AppError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("running") => Ok(Some(ComposeDeployStatus::Running)),
        Some("succeeded") => Ok(Some(ComposeDeployStatus::Succeeded)),
        Some("failed") => Ok(Some(ComposeDeployStatus::Failed)),
        Some(other) => Err(AppError::new(
            ErrorCode::InternalError,
            format!("corrupt stored last_deploy_status '{other}'"),
        )),
    }
}

pub(crate) fn row_to_stack_dto(row: &sqlx::postgres::PgRow) -> Result<DockerStackDto, AppError> {
    let stack_kind_raw: String = row.try_get("stack_kind")?;
    let stack_kind = parse_stack_kind(&stack_kind_raw)?;
    let deploy_status_raw: Option<String> = row.try_get("last_deploy_status")?;
    let last_deploy_status = parse_deploy_status(deploy_status_raw.as_deref())?;
    Ok(DockerStackDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        node_id: NodeId::from_uuid(row.try_get("node_id")?),
        name: row.try_get("name")?,
        stack_kind,
        compose_yaml: row.try_get("compose_yaml")?,
        normalized_spec: row.try_get("normalized_spec")?,
        spec_sha256: row.try_get("spec_sha256")?,
        status: row.try_get("status")?,
        services_count: row.try_get("services_count")?,
        env_keys: row.try_get("env_keys")?,
        has_env: row.try_get("has_env")?,
        last_deploy_status,
        last_deployed_at: row.try_get("last_deployed_at")?,
        last_error: row.try_get("last_error")?,
        last_reconciled_at: row.try_get("last_reconciled_at")?,
        locked_until: row.try_get("locked_until")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub(crate) async fn ensure_node_exists_in_workspace(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    if !exists {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "target host node not found in active workspace",
        ));
    }
    Ok(())
}

fn compute_service_diff(
    existing: Option<&DockerStackSpec>,
    next: &DockerStackSpec,
) -> StackServiceDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();

    match existing {
        None => {
            added.extend(next.services.keys().cloned());
        }
        Some(prev) => {
            for (name, next_svc) in &next.services {
                match prev.services.get(name) {
                    None => added.push(name.clone()),
                    Some(prev_svc) if prev_svc == next_svc => unchanged.push(name.clone()),
                    Some(_) => changed.push(name.clone()),
                }
            }
            for name in prev.services.keys() {
                if !next.services.contains_key(name) {
                    removed.push(name.clone());
                }
            }
        }
    }

    StackServiceDiff {
        added,
        removed,
        changed,
        unchanged,
    }
}

fn map_terminal_stack_status(report: &DockerStackInspectReport) -> &'static str {
    match report.status.trim().to_ascii_lowercase().as_str() {
        "running" => "running",
        "degraded" => "degraded",
        "failed" => "failed",
        "stopped" => "stopped",
        _ => "degraded",
    }
}

pub(crate) fn truncate_error_msg(msg: &str) -> String {
    msg.chars().take(2000).collect()
}

/// `GET /api/v1/workloads/docker/stacks` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_stacks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListStacksQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing updated_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let status_filter = match query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) if VALID_STACK_STATUSES.contains(&s) => Some(s.to_owned()),
        Some(other) => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid stack status filter '{other}'"),
            ));
        }
        None => None,
    };

    let allowed_nodes =
        if policy.has_explicit_resource_allow(Capability::DockerRead, ResourceKind::DockerStack) {
            None
        } else {
            policy
                .resolve_allowed_nodes(
                    &state,
                    Capability::DockerRead,
                    WorkspaceRole::Viewer,
                    query.node_id,
                )
                .await?
        };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {STACK_COLS}, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = docker_stacks.node_id AND n.workspace_id = docker_stacks.workspace_id) AS node_cluster_id \
         FROM docker_stacks WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(nid) = query.node_id {
        qb.push(" AND node_id = ");
        qb.push_bind(nid.as_uuid());
    } else if let Some(ref allowed) = allowed_nodes {
        let uuids: Vec<Uuid> = allowed.iter().map(NodeId::as_uuid).collect();
        qb.push(" AND node_id = ANY(");
        qb.push_bind(uuids);
        qb.push(")");
    }
    if let Some(ref st) = status_filter {
        qb.push(" AND status = ");
        qb.push_bind(st);
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (updated_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY updated_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    let mut last_cursor_row: Option<(DateTime<Utc>, Uuid)> = None;
    for row in rows.into_iter().take(usize::from(limit)) {
        let dto = row_to_stack_dto(&row)?;
        last_cursor_row = Some((dto.updated_at, dto.id));
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        let sid_str = dto.id.to_string();
        if policy.allows(
            Capability::DockerRead,
            PolicyResource::DockerStack {
                stack_id: &sid_str,
                node_id: Some(dto.node_id),
                cluster_id,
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

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `POST /api/v1/workloads/docker/stacks/preview` (`operator+`).
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn preview_stack(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload: Result<Json<PreviewStackRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;

    policy
        .require_node_lookup(
            &state,
            Capability::DockerWrite,
            req.node_id,
            WorkspaceRole::Operator,
        )
        .await?;
    ensure_node_exists_in_workspace(&state, ws.workspace_id, req.node_id).await?;

    let stack_name = validate_compose_identifier("stack name", &req.name)?;
    let parsed = parse_and_validate_compose(&stack_name, &req.compose_yaml)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing_row = sqlx::query(
        "SELECT id, normalized_spec, spec_sha256 FROM docker_stacks \
         WHERE workspace_id = $1 AND node_id = $2 AND name = $3",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(req.node_id.as_uuid())
    .bind(&stack_name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let (existing_stack_id, existing_spec_sha256, existing_spec) = match existing_row {
        Some(r) => {
            let sid: Uuid = r.try_get("id")?;
            let sha: String = r.try_get("spec_sha256")?;
            let spec_val: Value = r.try_get("normalized_spec")?;
            let spec: Option<DockerStackSpec> = serde_json::from_value(spec_val).ok();
            (Some(sid), Some(sha), spec)
        }
        None => (None, None, None),
    };

    let diff = compute_service_diff(existing_spec.as_ref(), &parsed.spec);
    let has_bind_mounts = parsed.spec.has_bind_mounts();
    let services_count = parsed.spec.services.len();

    Ok(ok_json(
        &req_id,
        PreviewStackResponse {
            node_id: req.node_id,
            name: stack_name,
            spec: parsed.spec,
            spec_sha256: parsed.spec_sha256,
            has_bind_mounts,
            services_count,
            existing_stack_id,
            existing_spec_sha256,
            diff,
        },
    ))
}

/// `POST /api/v1/workloads/docker/stacks` (`operator+`, `300s` `long_ops_router`; bind mounts require `admin` + Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn deploy_stack(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<DeployStackRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;

    ctx.policy
        .require_node_lookup(
            &state,
            Capability::DockerWrite,
            req.node_id,
            WorkspaceRole::Operator,
        )
        .await?;
    ensure_node_exists_in_workspace(&state, ctx.ws.workspace_id, req.node_id).await?;

    let stack_name = validate_compose_identifier("stack name", &req.name)?;
    let parsed = parse_and_validate_compose(&stack_name, &req.compose_yaml)?;
    let has_bind_mounts = parsed.spec.has_bind_mounts();
    let has_external_volumes = parsed.spec.volumes.values().any(|v| v.external);
    let has_privileged_ports = parsed.spec.has_privileged_ports();
    let allow_existing_volumes = has_external_volumes || req.allow_existing_volumes;
    let allow_privileged_ports = req.allow_privileged_ports;
    let requires_privileged_gov =
        has_bind_mounts || allow_existing_volumes || has_privileged_ports || allow_privileged_ports;
    let bind_target = format!("{}:{stack_name}", req.node_id);

    let peek_totp = if requires_privileged_gov {
        ctx.policy
            .require_node_lookup(
                &state,
                Capability::DockerWrite,
                req.node_id,
                WorkspaceRole::Admin,
            )
            .await?;
        ctx.policy.require_workspace_admin()?;
        if has_privileged_ports && !allow_privileged_ports {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "stack exposes privileged host_port (< 1024); explicit allow_privileged_ports=true is required",
            ));
        }
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("stack.deploy_bind_mounts", &bind_target)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let reg_ids: Vec<Uuid> = req
        .registry_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let registries = decrypt_registries_outside_tx(&state, ctx.ws.workspace_id, &reg_ids).await?;

    let services_count = i32::try_from(parsed.spec.services.len()).unwrap_or(32);

    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let stack_id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO docker_stacks \
         (workspace_id, node_id, name, compose_yaml, normalized_spec, spec_sha256, status, services_count, locked_until) \
         VALUES ($1, $2, $3, $4, $5, $6, 'reconciling', $7, now() + interval '300 seconds') \
         ON CONFLICT (workspace_id, node_id, name) DO UPDATE \
           SET compose_yaml = EXCLUDED.compose_yaml, \
               normalized_spec = EXCLUDED.normalized_spec, \
               spec_sha256 = EXCLUDED.spec_sha256, \
               status = 'reconciling', \
               services_count = EXCLUDED.services_count, \
               last_error = NULL, \
               locked_until = now() + interval '300 seconds', \
               updated_at = now() \
           WHERE docker_stacks.stack_kind = 'structured' \
             AND (docker_stacks.status <> 'reconciling' \
                  OR docker_stacks.locked_until IS NULL \
                  OR docker_stacks.locked_until < now()) \
         RETURNING id",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(req.node_id.as_uuid())
    .bind(&stack_name)
    .bind(&req.compose_yaml)
    .bind(&parsed.normalized_json)
    .bind(&parsed.spec_sha256)
    .bind(services_count)
    .fetch_optional(&mut *tx1)
    .await?;

    let Some(stack_id) = stack_id else {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "stack '{stack_name}' is already reconciling or exists as a compose_yaml stack"
            ),
        ));
    };

    let (step_up_used, approval_audit) = if requires_privileged_gov {
        let mut approval_payload = json!({
            "node_id": req.node_id,
            "name": stack_name,
            "spec_sha256": parsed.spec_sha256,
            "registry_ids": reg_ids,
        });
        if allow_existing_volumes && let Some(obj) = approval_payload.as_object_mut() {
            obj.insert("allow_existing_volumes".to_owned(), json!(true));
        }
        if allow_privileged_ports && let Some(obj) = approval_payload.as_object_mut() {
            obj.insert("allow_privileged_ports".to_owned(), json!(true));
        }
        let approval_sha = canonical_payload_sha256(&approval_payload);
        let audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx1,
            &state,
            ctx.ws.workspace_id,
            ctx.auth.user_id,
            ctx.ws.role,
            ctx.auth.session_id.is_some(),
            ctx.req_id.as_uuid(),
            ctx.ip_addr,
            &ctx.headers,
            ACTION_DOCKER_STACK_BIND_MOUNT,
            &bind_target,
            &approval_sha,
            peek_totp,
        )
        .await
        {
            Ok(audit) => audit,
            Err(err) => {
                let _ = tx1.rollback().await;
                return Err(err);
            }
        };
        let used_totp = match StepUpVerified::consume_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("stack.deploy_bind_mounts", &bind_target)),
        )
        .await
        {
            Ok(s) => s.used_totp,
            Err(err) => {
                let _ = tx1.rollback().await;
                return Err(err);
            }
        };
        (used_totp, audit)
    } else {
        (false, None)
    };
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx1, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx1.commit().await?;

    let spawn_state = state.clone();
    let ws_id = ctx.ws.workspace_id;
    let node_id = req.node_id;
    let spawn_stack_name = stack_name.clone();
    let spawn_sha = parsed.spec_sha256.clone();
    let spawn_spec = parsed.spec;
    let fin_args = FinalizeStackArgs {
        workspace_id: ctx.ws.workspace_id,
        actor_user_id: ctx.auth.user_id,
        req_id_uuid: ctx.req_id.as_uuid(),
        ip_addr: ctx.ip_addr,
        stack_id,
        stack_name,
        node_id,
        spec_sha256: parsed.spec_sha256,
        has_bind_mounts,
        step_up_used,
    };

    let handle = tokio::spawn(async move {
        let rpc_res = DockerWorkloadsAdapter::new(spawn_state.clone())
            .deploy_docker_stack(DeployDockerStackArgs {
                workspace_id: ws_id,
                node_id,
                stack_name: spawn_stack_name,
                spec_sha256: spawn_sha,
                spec: spawn_spec,
                registries,
                allow_existing_volumes,
                allow_privileged_ports,
            })
            .await;
        finalize_stack_reconcile(&spawn_state, fin_args, rpc_res).await
    });

    let (stack, report) = handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("stack deploy task interrupted: {err}"),
        )
    })??;
    Ok(ok_json(&ctx.req_id, DeployStackResponse { stack, report }).into_response())
}

async fn finalize_stack_reconcile(
    state: &AppState,
    args: FinalizeStackArgs,
    rpc_res: Result<DockerStackInspectReport, AppError>,
) -> Result<(DockerStackDto, DockerStackInspectReport), AppError> {
    let mut tx2 = begin_workspace_tx(&state.pool, args.workspace_id).await?;
    match rpc_res {
        Ok(report) => {
            let final_status = map_terminal_stack_status(&report);
            let q = format!(
                "UPDATE docker_stacks \
                 SET status = $3, locked_until = NULL, last_error = NULL, last_reconciled_at = now(), updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2 \
                 RETURNING {STACK_COLS}"
            );
            let row = sqlx::query(&q)
                .bind(args.stack_id)
                .bind(args.workspace_id.as_uuid())
                .bind(final_status)
                .fetch_one(&mut *tx2)
                .await?;
            let stack = row_to_stack_dto(&row)?;
            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: args.workspace_id,
                    actor_user_id: Some(args.actor_user_id),
                    request_id: args.req_id_uuid,
                    step_up: args.step_up_used,
                    action: "docker.stack.deployed",
                    target_type: "docker_stack",
                    target_id: &args.stack_id.to_string(),
                    metadata: json!({
                        "node_id": args.node_id,
                        "name": args.stack_name,
                        "spec_sha256": args.spec_sha256,
                        "status": final_status,
                        "has_bind_mounts": args.has_bind_mounts,
                    }),
                    ip_addr: args.ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;
            Ok((stack, report))
        }
        Err(err) => {
            let scrubbed = InStreamRedactor::redact_str(err.message());
            let err_summary = truncate_error_msg(&scrubbed);
            sqlx::query(
                "UPDATE docker_stacks \
                 SET status = 'failed', locked_until = NULL, last_error = $3, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(args.stack_id)
            .bind(args.workspace_id.as_uuid())
            .bind(&err_summary)
            .execute(&mut *tx2)
            .await?;
            record_audit_event(
                &mut tx2,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: args.workspace_id,
                    actor_user_id: Some(args.actor_user_id),
                    request_id: args.req_id_uuid,
                    step_up: args.step_up_used,
                    action: "docker.stack.deploy_failed",
                    target_type: "docker_stack",
                    target_id: &args.stack_id.to_string(),
                    metadata: json!({
                        "node_id": args.node_id,
                        "name": args.stack_name,
                        "spec_sha256": args.spec_sha256,
                        "error_code": err.code(),
                        "error": err_summary,
                    }),
                    ip_addr: args.ip_addr,
                },
            )
            .await?;
            tx2.commit().await?;
            Err(err)
        }
    }
}

/// `GET /api/v1/workloads/docker/stacks/{id}` (`viewer+`, optional `?live=true`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, stack_id = %id))]
pub async fn get_stack(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
    Query(query): Query<GetStackQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let q = format!("SELECT {STACK_COLS} FROM docker_stacks WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&q)
        .bind(id)
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let Some(row) = row else {
        if !policy.allows(
            Capability::DockerRead,
            PolicyResource::Workspace,
            WorkspaceRole::Viewer,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for docker stack",
            ));
        }
        return Err(AppError::new(ErrorCode::NotFound, "docker stack not found"));
    };
    let stack = row_to_stack_dto(&row)?;

    let stack_id_str = stack.id.to_string();
    policy
        .require_docker_stack_lookup(
            &state,
            Capability::DockerRead,
            &stack_id_str,
            stack.node_id,
            WorkspaceRole::Viewer,
        )
        .await?;

    let live = if query.live {
        Some(
            DockerWorkloadsAdapter::new(state.clone())
                .inspect_docker_stack(ws.workspace_id, stack.node_id, stack.name.clone())
                .await?,
        )
    } else {
        None
    };

    Ok(ok_json(&req_id, DockerStackGetResponse { stack, live }))
}

/// `POST /api/v1/workloads/docker/stacks/{id}/reconcile` (`operator+`, `long_ops_router`).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, stack_id = %id))]
pub async fn reconcile_stack(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let req: ReconcileStackRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ReconcileStackRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid reconcile payload: {err}"),
            )
        })?
    };

    let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let q = format!("SELECT {STACK_COLS} FROM docker_stacks WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&q)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *read_tx)
        .await?;
    read_tx.commit().await?;
    let Some(row) = row else {
        if !ctx.policy.allows(
            Capability::DockerWrite,
            PolicyResource::Workspace,
            WorkspaceRole::Operator,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for docker stack",
            ));
        }
        return Err(AppError::new(ErrorCode::NotFound, "docker stack not found"));
    };
    let existing = row_to_stack_dto(&row)?;

    let stack_id_str = id.to_string();
    ctx.policy
        .require_docker_stack_lookup(
            &state,
            Capability::DockerWrite,
            &stack_id_str,
            existing.node_id,
            WorkspaceRole::Operator,
        )
        .await?;
    if existing.stack_kind == DockerStackKind::ComposeYaml {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "compose_yaml stacks must be managed via /api/v1/workloads/docker/stacks/{id}/compose/{action}",
        ));
    }
    let existing_spec: DockerStackSpec = serde_json::from_value(existing.normalized_spec.clone())
        .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("corrupt stored normalized_spec JSON: {err}"),
        )
    })?;

    let has_bind_mounts = existing_spec.has_bind_mounts();
    let has_external_volumes = existing_spec.volumes.values().any(|v| v.external);
    let has_privileged_ports = existing_spec.has_privileged_ports();
    let allow_existing_volumes = has_external_volumes || req.allow_existing_volumes;
    let allow_privileged_ports = req.allow_privileged_ports;
    let requires_privileged_gov =
        has_bind_mounts || allow_existing_volumes || has_privileged_ports || allow_privileged_ports;
    let target_binding = id.to_string();
    let peek_totp = if requires_privileged_gov {
        ctx.policy
            .require_docker_stack_lookup(
                &state,
                Capability::DockerWrite,
                &stack_id_str,
                existing.node_id,
                WorkspaceRole::Admin,
            )
            .await?;
        ctx.policy.require_workspace_admin()?;
        if has_privileged_ports && !allow_privileged_ports {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "stack exposes privileged host_port (< 1024); explicit allow_privileged_ports=true is required",
            ));
        }
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("stack.deploy_bind_mounts", &target_binding)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let reg_ids: Vec<Uuid> = req
        .registry_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let registries = decrypt_registries_outside_tx(&state, ctx.ws.workspace_id, &reg_ids).await?;

    let mut tx1 = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let cas_id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE docker_stacks \
         SET status = 'reconciling', locked_until = now() + interval '300 seconds', \
             last_error = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
           AND (status <> 'reconciling' OR locked_until IS NULL OR locked_until < now()) \
         RETURNING id",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx1)
    .await?;
    if cas_id.is_none() {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("stack '{}' is already reconciling", existing.name),
        ));
    }

    let (step_up_used, approval_audit) = if requires_privileged_gov {
        let mut approval_payload = json!({
            "stack_id": id,
            "spec_sha256": existing.spec_sha256,
            "registry_ids": reg_ids,
        });
        if allow_existing_volumes && let Some(obj) = approval_payload.as_object_mut() {
            obj.insert("allow_existing_volumes".to_owned(), json!(true));
        }
        if allow_privileged_ports && let Some(obj) = approval_payload.as_object_mut() {
            obj.insert("allow_privileged_ports".to_owned(), json!(true));
        }
        let approval_sha = canonical_payload_sha256(&approval_payload);
        let audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx1,
            &state,
            ctx.ws.workspace_id,
            ctx.auth.user_id,
            ctx.ws.role,
            ctx.auth.session_id.is_some(),
            ctx.req_id.as_uuid(),
            ctx.ip_addr,
            &ctx.headers,
            ACTION_DOCKER_STACK_BIND_MOUNT,
            &target_binding,
            &approval_sha,
            peek_totp,
        )
        .await
        {
            Ok(audit) => audit,
            Err(err) => {
                let _ = tx1.rollback().await;
                return Err(err);
            }
        };
        let used_totp = match StepUpVerified::consume_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("stack.deploy_bind_mounts", &target_binding)),
        )
        .await
        {
            Ok(s) => s.used_totp,
            Err(err) => {
                let _ = tx1.rollback().await;
                return Err(err);
            }
        };
        (used_totp, audit)
    } else {
        (false, None)
    };
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx1, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx1.commit().await?;

    let spawn_state = state.clone();
    let ws_id = ctx.ws.workspace_id;
    let node_id = existing.node_id;
    let stack_name = existing.name.clone();
    let spec_sha = existing.spec_sha256.clone();
    let spec = existing_spec;
    let fin_args = FinalizeStackArgs {
        workspace_id: ctx.ws.workspace_id,
        actor_user_id: ctx.auth.user_id,
        req_id_uuid: ctx.req_id.as_uuid(),
        ip_addr: ctx.ip_addr,
        stack_id: id,
        stack_name: existing.name,
        node_id,
        spec_sha256: existing.spec_sha256,
        has_bind_mounts,
        step_up_used,
    };

    let handle = tokio::spawn(async move {
        let rpc_res = DockerWorkloadsAdapter::new(spawn_state.clone())
            .deploy_docker_stack(DeployDockerStackArgs {
                workspace_id: ws_id,
                node_id,
                stack_name,
                spec_sha256: spec_sha,
                spec,
                registries,
                allow_existing_volumes,
                allow_privileged_ports,
            })
            .await;
        finalize_stack_reconcile(&spawn_state, fin_args, rpc_res).await
    });

    let (stack, report) = handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("stack reconcile task interrupted: {err}"),
        )
    })??;
    Ok(ok_json(&ctx.req_id, DeployStackResponse { stack, report }).into_response())
}

/// `DELETE /api/v1/workloads/docker/stacks/{id}` (`operator+`, or `admin` + Step-Up + 4-Eyes when `remove_volumes=true`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, stack_id = %id))]
pub async fn delete_stack(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    Query(query): Query<DeleteStackQuery>,
) -> Result<impl IntoResponse, AppError> {
    let legacy_min_role = if query.remove_volumes {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    ctx.policy
        .require_any_scope(Capability::DockerWrite, legacy_min_role)?;
    if query.remove_volumes {
        ctx.policy.require_workspace_admin()?;
    }

    let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT node_id, name, stack_kind, compose_yaml, env_enc \
         FROM docker_stacks WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *read_tx)
    .await?;
    read_tx.commit().await?;
    let Some(row) = row else {
        if !ctx.policy.allows(
            Capability::DockerWrite,
            PolicyResource::Workspace,
            legacy_min_role,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for docker stack",
            ));
        }
        return Err(AppError::new(ErrorCode::NotFound, "docker stack not found"));
    };

    let node_id = NodeId::from_uuid(row.try_get("node_id")?);
    let name: String = row.try_get("name")?;
    let stack_kind = parse_stack_kind(&row.try_get::<String, _>("stack_kind")?)?;
    let compose_yaml: String = row.try_get("compose_yaml")?;
    let env_enc: Option<Vec<u8>> = row.try_get("env_enc")?;

    let target_binding = id.to_string();
    ctx.policy
        .require_docker_stack_lookup(
            &state,
            Capability::DockerWrite,
            &target_binding,
            node_id,
            legacy_min_role,
        )
        .await?;
    let peek_totp = if query.remove_volumes {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some(("stack.remove_volumes", &target_binding)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let (env_dotenv, env_literals) = if stack_kind == DockerStackKind::ComposeYaml {
        super::compose_env::decrypt_optional_env_with_literals(
            &state,
            ctx.ws.workspace_id,
            node_id,
            &name,
            env_enc.as_deref(),
        )
        .await?
    } else {
        (None, Vec::new())
    };

    let compose_lease = if stack_kind == DockerStackKind::ComposeYaml {
        let lease_ttl = state.config.timings.docker_compose_lease_ttl;
        let lease_key =
            super::compose_studio::compose_lease_key(ctx.ws.workspace_id, node_id, &name);
        let lease_owner = Uuid::new_v4();
        if !crate::ephemeral::try_acquire_lease_async(
            &state.pool,
            &lease_key,
            lease_owner,
            lease_ttl,
        )
        .await?
        {
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!("stack '{name}' is already running an action"),
            ));
        }
        Some((lease_key, lease_owner, lease_ttl))
    } else {
        None
    };

    let lock_secs = compose_lease
        .as_ref()
        .map_or(60.0_f64, |(_, _, ttl)| ttl.as_secs() as f64);
    let mut tx1 = match begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await {
        Ok(t) => t,
        Err(err) => {
            if let Some((ref k, o, _)) = compose_lease {
                super::docker_exec::release_docker_lease_with_warn(&state.pool, k, o).await;
            }
            return Err(err.into());
        }
    };
    let cas_id: Option<Uuid> = match sqlx::query_scalar(
        "UPDATE docker_stacks \
         SET status = 'reconciling', locked_until = now() + make_interval(secs => $3), \
             last_error = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
           AND (status <> 'reconciling' OR locked_until IS NULL OR locked_until < now()) \
         RETURNING id",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(lock_secs)
    .fetch_optional(&mut *tx1)
    .await
    {
        Ok(v) => v,
        Err(err) => {
            super::docker_exec::rollback_with_warn(tx1, "delete stack cas").await;
            if let Some((ref k, o, _)) = compose_lease {
                super::docker_exec::release_docker_lease_with_warn(&state.pool, k, o).await;
            }
            return Err(err.into());
        }
    };
    if cas_id.is_none() {
        super::docker_exec::rollback_with_warn(tx1, "delete stack busy").await;
        if let Some((ref k, o, _)) = compose_lease {
            super::docker_exec::release_docker_lease_with_warn(&state.pool, k, o).await;
        }
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("stack '{name}' is currently reconciling"),
        ));
    }

    let (step_up_used, approval_audit) = if query.remove_volumes {
        let approval_sha = canonical_payload_sha256(&json!({
            "stack_id": id,
            "remove_volumes": true,
        }));
        let gov_res: Result<_, AppError> = async {
            let audit = consume_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx1,
                &state,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                ACTION_DOCKER_STACK_REMOVE_VOLUMES,
                &target_binding,
                &approval_sha,
                peek_totp,
            )
            .await?;
            let step_up = StepUpVerified::consume_with_governance_in_tx(
                &mut tx1,
                &state,
                &ctx.headers,
                &ctx.auth,
                ctx.ws,
                Some(("stack.remove_volumes", &target_binding)),
            )
            .await?;
            Ok((step_up.used_totp, audit))
        }
        .await;
        match gov_res {
            Ok(pair) => pair,
            Err(err) => {
                super::docker_exec::rollback_with_warn(tx1, "delete stack gov").await;
                if let Some((ref k, o, _)) = compose_lease {
                    super::docker_exec::release_docker_lease_with_warn(&state.pool, k, o).await;
                }
                return Err(err);
            }
        }
    } else {
        (false, None)
    };
    if let Some(audit) = approval_audit
        && let Err(err) = audit
            .record(&mut tx1, state.audit_chain_key.as_bytes())
            .await
    {
        super::docker_exec::rollback_with_warn(tx1, "delete stack audit").await;
        if let Some((ref k, o, _)) = compose_lease {
            super::docker_exec::release_docker_lease_with_warn(&state.pool, k, o).await;
        }
        return Err(err);
    }
    if let Err(err) = tx1.commit().await {
        if let Some((ref k, o, _)) = compose_lease {
            super::docker_exec::release_docker_lease_with_warn(&state.pool, k, o).await;
        }
        return Err(err.into());
    }

    let spawn_state = state.clone();
    let ws_id = ctx.ws.workspace_id;
    let actor_user_id = ctx.auth.user_id;
    let req_id_uuid = ctx.req_id.as_uuid();
    let ip_addr = ctx.ip_addr;
    let remove_volumes = query.remove_volumes;
    let del_name = name.clone();

    let handle = tokio::spawn(async move {
        let mut panic_guard = compose_lease.as_ref().map(|(k, o, _)| {
            super::compose_studio::ComposeMutationPanicGuard::new(
                spawn_state.pool.clone(),
                ws_id,
                id,
                k.clone(),
                *o,
            )
        });
        let out: Result<super::docker::DockerStackRemovedReport, AppError> = async {
            let rpc_res = if stack_kind == DockerStackKind::ComposeYaml {
                super::compose_studio::delete_compose_stack_on_agent(
                    &spawn_state,
                    super::compose_studio::DeleteComposeStackArgs {
                        ws_id,
                        node_id,
                        stack_name: del_name.clone(),
                        compose_yaml,
                        env_dotenv,
                        remove_volumes,
                        literals: &env_literals,
                    },
                )
                .await
            } else {
                DockerWorkloadsAdapter::new(spawn_state.clone())
                    .remove_docker_stack(ws_id, node_id, del_name.clone(), remove_volumes)
                    .await
            };
            let mut tx2 = begin_workspace_tx(&spawn_state.pool, ws_id).await?;
            match rpc_res {
                Ok(removed) => {
                    sqlx::query("DELETE FROM docker_stacks WHERE id = $1 AND workspace_id = $2")
                        .bind(id)
                        .bind(ws_id.as_uuid())
                        .execute(&mut *tx2)
                        .await?;
                    record_audit_event(
                        &mut tx2,
                        spawn_state.audit_chain_key.as_bytes(),
                        AuditEventInsert {
                            workspace_id: ws_id,
                            actor_user_id: Some(actor_user_id),
                            request_id: req_id_uuid,
                            step_up: step_up_used,
                            action: "docker.stack.removed",
                            target_type: "docker_stack",
                            target_id: &target_binding,
                            metadata: json!({
                                "node_id": node_id,
                                "name": del_name,
                                "remove_volumes": remove_volumes,
                                "removed": removed,
                            }),
                            ip_addr,
                        },
                    )
                    .await?;
                    tx2.commit().await?;
                    Ok(removed)
                }
                Err(err) => {
                    let scrubbed =
                        super::compose_env::scrub_compose_text(err.message(), &env_literals);
                    let err_summary = truncate_error_msg(&scrubbed);
                    sqlx::query(
                        "UPDATE docker_stacks \
                         SET status = 'failed', locked_until = NULL, last_error = $3, updated_at = now() \
                         WHERE id = $1 AND workspace_id = $2",
                    )
                    .bind(id)
                    .bind(ws_id.as_uuid())
                    .bind(&err_summary)
                    .execute(&mut *tx2)
                    .await?;
                    record_audit_event(
                        &mut tx2,
                        spawn_state.audit_chain_key.as_bytes(),
                        AuditEventInsert {
                            workspace_id: ws_id,
                            actor_user_id: Some(actor_user_id),
                            request_id: req_id_uuid,
                            step_up: step_up_used,
                            action: "docker.stack.remove_failed",
                            target_type: "docker_stack",
                            target_id: &target_binding,
                            metadata: json!({
                                "node_id": node_id,
                                "name": del_name,
                                "remove_volumes": remove_volumes,
                                "error_code": err.code(),
                                "error": err_summary,
                            }),
                            ip_addr,
                        },
                    )
                    .await?;
                    tx2.commit().await?;
                    Err(AppError::new(err.code(), scrubbed))
                }
            }
        }
        .await;
        if let Some((ref k, o, _)) = compose_lease {
            super::docker_exec::release_docker_lease_with_warn(&spawn_state.pool, k, o).await;
        }
        if let Some(ref mut g) = panic_guard {
            g.disarm();
        }
        out
    });

    let removed = handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("stack delete task interrupted: {err}"),
        )
    })??;
    Ok(ok_json(&ctx.req_id, removed))
}
