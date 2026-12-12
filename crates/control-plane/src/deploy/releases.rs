//! HTTP endpoints for triggering deploys (`202 Accepted`), 1-click rollbacks,
//! paginated release ledger queries, and release build-log retrieval.

#![forbid(unsafe_code)]

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use common::{
    Capability, DeployBuildKind, DeployTriggerKind, DomainError, ErrorCode, PageCursor,
    clamp_limit, validate_commit_sha, validate_git_branch,
};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DEPLOY_APP_ROLLBACK, ACTION_DEPLOY_APP_TRIGGER};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::{ok_json, paginated_json};
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::runner::{
    DeployExecMode, DeployGovContext, EnqueueDeployParams, enqueue_and_spawn_deploy,
};
use super::spec::load_deploy_app_for_member;
use super::{
    DeployReleaseLogDto, DeployReleaseState, ListDeployReleasesQuery, RELEASE_SUMMARY_COLS,
    RollbackDeployBody, TriggerDeployRequest, parse_release_status_db, row_to_release_dto,
};

/// `POST /api/v1/deploy/apps/{id}/deploy` -> `202 Accepted` (async runner + PG lease + semaphore).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn trigger_deploy(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployTrigger, WorkspaceRole::Operator)?;
    let req: TriggerDeployRequest = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
        TriggerDeployRequest::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid trigger deploy JSON body: {err}"),
            )
        })?
    };

    let (app, eff_cluster) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployTrigger,
        WorkspaceRole::Operator,
    )
    .await?;
    if app.is_privileged_config() {
        ctx.policy.require_deploy_app(
            Capability::DeployTrigger,
            id,
            app.node_id,
            eff_cluster,
            app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let branch = match req.branch.as_deref() {
        Some(raw) => {
            let b = raw.trim().to_owned();
            validate_git_branch(&b)?;
            b
        }
        None => app.branch.clone(),
    };
    let pinned_commit_sha = match req.commit_sha.as_deref() {
        Some(raw) => {
            let sha = raw.trim().to_owned();
            validate_commit_sha(&sha)?;
            Some(sha)
        }
        None => None,
    };

    if app.is_privileged_config() || app.require_approval {
        let target_binding = app.id.to_string();
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_DEPLOY_APP_TRIGGER, &target_binding)),
        )
        .await?;
    }

    let dto = enqueue_and_spawn_deploy(
        &state,
        EnqueueDeployParams {
            app,
            policy: ctx.policy.clone(),
            actor_user_id: ctx.auth.user_id,
            request_id: ctx.req_id.as_uuid(),
            ip_addr: ctx.ip_addr,
            trigger_kind: DeployTriggerKind::Manual,
            branch,
            mode: DeployExecMode::Build { pinned_commit_sha },
            rollback_from_release_id: None,
            registry_ids: req.registry_ids,
            update_last_webhook_at: false,
            audit_action: "deploy.release.queued",
            gov: DeployGovContext::Trigger { ctx: &ctx },
        },
    )
    .await?;

    Ok((StatusCode::ACCEPTED, ok_json(&ctx.req_id, dto)).into_response())
}

/// `POST /api/v1/deploy/apps/{id}/rollback/{release_id}` -> `202 Accepted` (`ACTION_DEPLOY_APP_ROLLBACK`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, target_release = %release_id))]
pub async fn rollback_release(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, release_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    execute_rollback_release(&state, &ctx, id, release_id).await
}

/// `POST /api/v1/deploy/apps/{id}/rollback` (`{ "release_id": Uuid }`) -> `202 Accepted` (`ACTION_DEPLOY_APP_ROLLBACK`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn rollback_release_by_body(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<RollbackDeployBody>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let body = map_json_rejection(payload)?;
    execute_rollback_release(&state, &ctx, id, body.release_id).await
}

async fn execute_rollback_release(
    state: &AppState,
    ctx: &RequestAuditCtx,
    id: Uuid,
    release_id: Uuid,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployTrigger, WorkspaceRole::Operator)?;
    let (app, eff_cluster) = load_deploy_app_for_member(
        state,
        ctx,
        id,
        Capability::DeployTrigger,
        WorkspaceRole::Operator,
    )
    .await?;
    if app.is_privileged_config() {
        ctx.policy.require_deploy_app(
            Capability::DeployTrigger,
            id,
            app.node_id,
            eff_cluster,
            app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let (target_status, target_branch, target_sha, target_img) = {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT status, branch, commit_sha, image_tag \
             FROM deploy_releases WHERE id = $1 AND app_id = $2 AND workspace_id = $3",
        )
        .bind(release_id)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "target deploy release not found for app",
            )
        })?;
        tx.commit().await?;
        (
            parse_release_status_db(&row.try_get::<String, _>("status")?)?,
            row.try_get::<String, _>("branch")?,
            row.try_get::<Option<String>, _>("commit_sha")?,
            row.try_get::<Option<String>, _>("image_tag")?,
        )
    };

    if target_status != DeployReleaseState::Succeeded {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "can only rollback to a previously succeeded release",
        ));
    }

    let mode = match app.build_kind {
        DeployBuildKind::Dockerfile => {
            let tag = target_img.ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "target release has no recorded image_tag for Dockerfile rollback",
                )
            })?;
            DeployExecMode::DockerfileRollback {
                image_tag: tag,
                commit_sha: target_sha,
            }
        }
        DeployBuildKind::Compose | DeployBuildKind::K8sManifest => {
            let sha = target_sha.ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "target release has no recorded commit_sha for pinned rollback",
                )
            })?;
            DeployExecMode::Build {
                pinned_commit_sha: Some(sha),
            }
        }
    };

    let target_binding = format!("{id}:{release_id}");
    StepUpVerified::peek_with_governance(
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DEPLOY_APP_ROLLBACK, &target_binding)),
    )
    .await?;

    let dto = enqueue_and_spawn_deploy(
        state,
        EnqueueDeployParams {
            app,
            policy: ctx.policy.clone(),
            actor_user_id: ctx.auth.user_id,
            request_id: ctx.req_id.as_uuid(),
            ip_addr: ctx.ip_addr,
            trigger_kind: DeployTriggerKind::Rollback,
            branch: target_branch,
            mode,
            rollback_from_release_id: Some(release_id),
            registry_ids: Vec::new(),
            update_last_webhook_at: false,
            audit_action: "deploy.release.rollback_queued",
            gov: DeployGovContext::Rollback {
                ctx,
                target_release_id: release_id,
            },
        },
    )
    .await?;

    Ok((StatusCode::ACCEPTED, ok_json(&ctx.req_id, dto)).into_response())
}

/// `GET /api/v1/deploy/apps/{id}/releases` (`viewer+`, keyset paginated `limit <= 100`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn list_releases(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    query: Result<Query<ListDeployReleasesQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let (_app, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;
    let Query(q) = query.map_err(|e| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid query parameters: {e}"),
        )
    })?;
    let limit = clamp_limit(q.limit)?;
    let cursor = match q.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let rel_num: i32 = decoded
                .sort_key
                .as_deref()
                .ok_or_else(|| {
                    DomainError::InvalidCursor("cursor missing release_number".to_owned())
                })?
                .parse()
                .map_err(|_| {
                    DomainError::InvalidCursor("invalid release_number cursor".to_owned())
                })?;
            Some((rel_num, decoded.id))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {RELEASE_SUMMARY_COLS} FROM deploy_releases WHERE workspace_id = "
    ));
    qb.push_bind(ctx.ws.workspace_id.as_uuid());
    qb.push(" AND app_id = ");
    qb.push_bind(id);
    if let Some((cur_num, cur_id)) = cursor {
        qb.push(" AND (release_number, id) < (");
        qb.push_bind(cur_num);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY release_number DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_release_dto(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|r| {
                PageCursor {
                    ts: None,
                    sort_key: Some(r.release_number.to_string()),
                    id: r.id,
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

/// `GET /api/v1/deploy/apps/{id}/releases/{rid}/log` (`viewer+`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, release_id = %rid))]
pub async fn get_release_log(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, rid)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let (_app, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, app_id, release_number, status, build_log, log_truncated, error_message, duration_ms \
         FROM deploy_releases WHERE id = $1 AND app_id = $2 AND workspace_id = $3",
    )
    .bind(rid)
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "deploy release not found"))?;
    tx.commit().await?;

    let dto = DeployReleaseLogDto {
        release_id: row.try_get("id")?,
        app_id: row.try_get("app_id")?,
        release_number: row.try_get("release_number")?,
        status: parse_release_status_db(&row.try_get::<String, _>("status")?)?,
        build_log: row.try_get("build_log")?,
        log_truncated: row.try_get("log_truncated")?,
        error_message: row.try_get("error_message")?,
        duration_ms: row.try_get("duration_ms")?,
    };
    Ok(ok_json(&ctx.req_id, dto))
}
