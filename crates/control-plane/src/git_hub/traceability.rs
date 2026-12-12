//! Commit-to-Deploy Release Traceability read-only endpoint (`GET /api/v1/git-hub/traceability`).
//!
//! Enforces `DeployRead` (Viewer+) per-row visibility on `deploy_apps`, uniform `403` on unauthorized
//! `?app_id=` or `?provider_id=`, provider metadata redaction when caller lacks `GithubManage` on the
//! linked `git_provider_id`, and zero-N+1 batched release/delivery queries.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, DeploySlot, DomainError, ErrorCode, GitCursorListResponse,
    GitProviderKind, GitTraceabilityReleaseDto, GitTraceabilityRowDto, GitTraceabilitySyncState,
    MAX_RELEASES_PER_TRACEABILITY_ROW, NodeId, PageCursor, UserId, clamp_limit,
};
use serde::Deserialize;
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{PolicyResource, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::deploy::DeployReleaseState;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{bad_in, escape_like_pattern};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListGitTraceabilityQuery {
    #[serde(default)]
    pub provider_id: Option<Uuid>,
    #[serde(default)]
    pub app_id: Option<Uuid>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

struct TraceabilityAppRow {
    app_id: Uuid,
    app_name: String,
    node_id: Option<NodeId>,
    cluster_id: Option<ClusterId>,
    branch: String,
    auto_deploy: bool,
    active_slot: Option<DeploySlot>,
    git_provider_id: Option<Uuid>,
    git_provider_name: Option<String>,
    provider_kind: Option<GitProviderKind>,
    repo_full_name: Option<String>,
}

struct LatestDeliveryRow {
    id: Uuid,
    commit_sha: Option<String>,
    actor_login: Option<String>,
    received_at: DateTime<Utc>,
}

struct ReleaseWithState {
    dto: GitTraceabilityReleaseDto,
    state: DeployReleaseState,
}

/// Computes deterministic commit-to-deploy sync state from provider link, latest webhook SHA,
/// and latest deploy release status/SHA. Only `Succeeded` releases may report `InSync`.
pub(crate) fn compute_traceability_sync_state(
    git_provider_id: Option<Uuid>,
    repo_full_name: Option<&str>,
    latest_delivery_commit_sha: Option<&str>,
    latest_release_status: Option<DeployReleaseState>,
    latest_release_commit_sha: Option<&str>,
) -> GitTraceabilitySyncState {
    if git_provider_id.is_none() || repo_full_name.is_none() {
        return GitTraceabilitySyncState::Unlinked;
    }
    let Some(rel_status) = latest_release_status else {
        return GitTraceabilitySyncState::NeverDeployed;
    };
    match rel_status {
        DeployReleaseState::Queued
        | DeployReleaseState::Building
        | DeployReleaseState::Deploying => GitTraceabilitySyncState::Deploying,
        DeployReleaseState::Failed => GitTraceabilitySyncState::Failed,
        DeployReleaseState::Succeeded => match latest_delivery_commit_sha {
            Some(del_sha) => match latest_release_commit_sha {
                Some(rel_sha) if rel_sha.eq_ignore_ascii_case(del_sha) => {
                    GitTraceabilitySyncState::InSync
                }
                _ => GitTraceabilitySyncState::Behind,
            },
            None => GitTraceabilitySyncState::InSync,
        },
        DeployReleaseState::RolledBack | DeployReleaseState::Cancelled => {
            GitTraceabilitySyncState::Behind
        }
    }
}

/// `GET /api/v1/git-hub/traceability?provider_id=&app_id=&repo=&cursor=&limit=`
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_traceability(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListGitTraceabilityQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    let Query(q) = query.map_err(|e| bad_in(format!("invalid query parameters: {e}")))?;

    // Pre-DB authorization checks:
    // 1. Caller MUST have DeployRead on at least one scope (Viewer+ or explicit deploy:read grant).
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    // 2. Filtering by explicit `?provider_id=` requires GithubManage on that provider (uniform 403).
    if let Some(pid) = q.provider_id {
        ctx.policy
            .require_git_provider(Capability::GithubManage, pid, WorkspaceRole::Operator)?;
    }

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
    let repo_filter = match q.repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => {
            if r.len() > 256 || r.chars().any(char::is_control) {
                return Err(bad_in("repo filter must be <= 256 printable characters"));
            }
            Some(escape_like_pattern(&r.to_ascii_lowercase()))
        }
        None => None,
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;

    // Pre-resolve authorized deploy_apps IDs BEFORE applying `?repo=`, `LIMIT`, or `next_cursor`
    // so unauthorized app UUIDs never leak into `PageCursor` and `?repo=` cannot oracle hidden apps.
    let scope_rows = sqlx::query(
        "SELECT da.id, da.node_id, da.cluster_id, da.k8s_namespace, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = da.node_id AND n.workspace_id = da.workspace_id) AS node_cluster_id \
         FROM deploy_apps da \
         WHERE da.workspace_id = $1",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let mut allowed_app_ids = Vec::with_capacity(scope_rows.len());
    let mut requested_app_exists_unauthorized = false;
    for row in scope_rows {
        let app_id: Uuid = row.try_get("id")?;
        let node_id = row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid);
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid);
        let node_cluster = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        let k8s_namespace: Option<String> = row.try_get("k8s_namespace")?;
        if ctx.policy.allows(
            Capability::DeployRead,
            PolicyResource::DeployApp {
                app_id,
                node_id,
                cluster_id: cluster_id.or(node_cluster),
                namespace: k8s_namespace.as_deref(),
            },
            WorkspaceRole::Viewer,
        ) {
            allowed_app_ids.push(app_id);
        } else if q.app_id == Some(app_id) {
            requested_app_exists_unauthorized = true;
        }
    }

    if let Some(aid) = q.app_id
        && !allowed_app_ids.contains(&aid)
    {
        tx.commit().await?;
        if requested_app_exists_unauthorized
            || !ctx.policy.allows(
                Capability::DeployRead,
                PolicyResource::Workspace,
                WorkspaceRole::Viewer,
            )
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for requested deploy app",
            ));
        }
        return Ok(ok_json(
            &ctx.req_id,
            GitCursorListResponse::<GitTraceabilityRowDto> {
                items: Vec::new(),
                next_cursor: None,
            },
        ));
    }
    if allowed_app_ids.is_empty() {
        tx.commit().await?;
        return Ok(ok_json(
            &ctx.req_id,
            GitCursorListResponse::<GitTraceabilityRowDto> {
                items: Vec::new(),
                next_cursor: None,
            },
        ));
    }

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT da.id, da.name, da.node_id, da.cluster_id, \
                da.branch, da.auto_deploy, da.active_slot, da.git_provider_id, \
                da.repo_full_name, da.created_at, \
                gp.name AS git_provider_name, gp.provider_kind \
         FROM deploy_apps da \
         LEFT JOIN git_providers gp \
           ON gp.workspace_id = da.workspace_id AND gp.id = da.git_provider_id \
         WHERE da.workspace_id = ",
    );
    qb.push_bind(ctx.ws.workspace_id.as_uuid());
    qb.push(" AND da.id = ANY(");
    qb.push_bind(&allowed_app_ids);
    qb.push(")");
    if let Some(pid) = q.provider_id {
        qb.push(" AND da.git_provider_id = ");
        qb.push_bind(pid);
    }
    if let Some(aid) = q.app_id {
        qb.push(" AND da.id = ");
        qb.push_bind(aid);
    }
    if let Some(ref pat) = repo_filter {
        qb.push(" AND lower(COALESCE(da.repo_full_name, '')) LIKE ");
        qb.push_bind(pat);
        qb.push(" ESCAPE '\\'");
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (da.created_at, da.id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }
    qb.push(" ORDER BY da.created_at DESC, da.id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let app_rows = qb.build().fetch_all(&mut *tx).await?;

    let has_more = app_rows.len() > usize::from(limit);
    let mut visible_apps: Vec<TraceabilityAppRow> =
        Vec::with_capacity(app_rows.len().min(usize::from(limit)));
    let mut last_cursor_row = None;

    for row in app_rows.into_iter().take(usize::from(limit)) {
        let app_id: Uuid = row.try_get("id")?;
        let created_at: DateTime<Utc> = row.try_get("created_at")?;
        last_cursor_row = Some((created_at, app_id));

        let node_id = row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid);
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid);

        let active_slot = row
            .try_get::<Option<String>, _>("active_slot")?
            .map(|raw| {
                raw.parse::<DeploySlot>().map_err(|_| {
                    AppError::new(
                        ErrorCode::InternalError,
                        format!("corrupt deploy_apps.active_slot '{raw}'"),
                    )
                })
            })
            .transpose()?;
        let provider_kind = row
            .try_get::<Option<String>, _>("provider_kind")?
            .map(|raw| {
                raw.parse::<GitProviderKind>().map_err(|_| {
                    AppError::new(
                        ErrorCode::InternalError,
                        format!("corrupt git_providers.provider_kind '{raw}'"),
                    )
                })
            })
            .transpose()?;

        visible_apps.push(TraceabilityAppRow {
            app_id,
            app_name: row.try_get("name")?,
            node_id,
            cluster_id,
            branch: row.try_get("branch")?,
            auto_deploy: row.try_get("auto_deploy")?,
            active_slot,
            git_provider_id: row.try_get("git_provider_id")?,
            git_provider_name: row.try_get("git_provider_name")?,
            provider_kind,
            repo_full_name: row.try_get("repo_full_name")?,
        });
    }

    let app_ids: Vec<Uuid> = visible_apps.iter().map(|a| a.app_id).collect();
    let mut releases_by_app: HashMap<Uuid, Vec<ReleaseWithState>> =
        HashMap::with_capacity(app_ids.len());
    let mut latest_delivery_by_app: HashMap<Uuid, LatestDeliveryRow> =
        HashMap::with_capacity(app_ids.len());

    if !app_ids.is_empty() {
        let rel_rows = sqlx::query(
            "SELECT ranked.id, ranked.app_id, ranked.status, ranked.commit_sha, ranked.branch, \
                    ranked.slot, ranked.triggered_by, ranked.triggered_by_email, \
                    ranked.started_at, ranked.finished_at \
             FROM ( \
                 SELECT r.id, r.app_id, r.status, r.commit_sha, r.branch, r.slot, \
                        r.triggered_by, u.email AS triggered_by_email, \
                        r.started_at, r.finished_at, \
                        ROW_NUMBER() OVER ( \
                            PARTITION BY r.app_id \
                            ORDER BY r.release_number DESC, r.id DESC \
                        ) AS rn \
                 FROM deploy_releases r \
                 LEFT JOIN users u ON u.id = r.triggered_by \
                 WHERE r.workspace_id = $1 AND r.app_id = ANY($2) \
             ) ranked \
             WHERE ranked.rn <= $3 \
             ORDER BY ranked.app_id, ranked.rn ASC",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&app_ids)
        .bind(MAX_RELEASES_PER_TRACEABILITY_ROW as i64)
        .fetch_all(&mut *tx)
        .await?;

        for row in rel_rows {
            let app_id: Uuid = row.try_get("app_id")?;
            let status_raw: String = row.try_get("status")?;
            let state = DeployReleaseState::parse_db(&status_raw)?;
            let target_slot = row
                .try_get::<Option<String>, _>("slot")?
                .map(|raw| {
                    raw.parse::<DeploySlot>().map_err(|_| {
                        AppError::new(
                            ErrorCode::InternalError,
                            format!("corrupt deploy_releases.slot '{raw}'"),
                        )
                    })
                })
                .transpose()?;
            let dto = GitTraceabilityReleaseDto {
                id: row.try_get("id")?,
                status: status_raw,
                commit_sha: row.try_get("commit_sha")?,
                branch: row.try_get("branch")?,
                target_slot,
                triggered_by: row
                    .try_get::<Option<Uuid>, _>("triggered_by")?
                    .map(UserId::from_uuid),
                triggered_by_email: row.try_get("triggered_by_email")?,
                started_at: row.try_get("started_at")?,
                finished_at: row.try_get("finished_at")?,
            };
            releases_by_app
                .entry(app_id)
                .or_default()
                .push(ReleaseWithState { dto, state });
        }

        let del_rows = sqlx::query(
            "SELECT DISTINCT ON (d.linked_deploy_app_id) \
                    d.linked_deploy_app_id, d.id, d.commit_sha, d.actor_login, d.received_at \
             FROM git_webhook_deliveries d \
             WHERE d.workspace_id = $1 \
               AND d.linked_deploy_app_id = ANY($2) \
               AND d.signature_valid = true \
             ORDER BY d.linked_deploy_app_id, d.received_at DESC, d.id DESC",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&app_ids)
        .fetch_all(&mut *tx)
        .await?;

        for row in del_rows {
            if let Some(app_id) = row.try_get::<Option<Uuid>, _>("linked_deploy_app_id")? {
                latest_delivery_by_app.insert(
                    app_id,
                    LatestDeliveryRow {
                        id: row.try_get("id")?,
                        commit_sha: row.try_get("commit_sha")?,
                        actor_login: row.try_get("actor_login")?,
                        received_at: row.try_get("received_at")?,
                    },
                );
            }
        }
    }
    tx.commit().await?;

    let mut items = Vec::with_capacity(visible_apps.len());
    for app in visible_apps {
        let can_view_provider = app.git_provider_id.is_some_and(|pid| {
            ctx.policy.allows(
                Capability::GithubManage,
                PolicyResource::GitProvider { provider_id: pid },
                WorkspaceRole::Operator,
            )
        });
        let (git_provider_name, provider_kind) = if can_view_provider {
            (app.git_provider_name, app.provider_kind)
        } else {
            (None, None)
        };

        let rel_list = releases_by_app.remove(&app.app_id).unwrap_or_default();
        let latest_rel_state = rel_list.first().map(|r| r.state);
        let latest_rel_sha = rel_list
            .first()
            .and_then(|r| r.dto.commit_sha.as_deref())
            .map(str::to_owned);
        let recent_releases: Vec<GitTraceabilityReleaseDto> =
            rel_list.into_iter().map(|r| r.dto).collect();
        let latest_release = recent_releases.first().cloned();

        let latest_delivery = latest_delivery_by_app.remove(&app.app_id);
        let sync_state = compute_traceability_sync_state(
            app.git_provider_id,
            app.repo_full_name.as_deref(),
            latest_delivery
                .as_ref()
                .and_then(|d| d.commit_sha.as_deref()),
            latest_rel_state,
            latest_rel_sha.as_deref(),
        );

        items.push(GitTraceabilityRowDto {
            app_id: app.app_id,
            app_name: app.app_name,
            node_id: app.node_id,
            cluster_id: app.cluster_id,
            branch: app.branch,
            auto_deploy: app.auto_deploy,
            active_slot: app.active_slot,
            git_provider_id: app.git_provider_id,
            git_provider_name,
            provider_kind,
            repo_full_name: app.repo_full_name,
            latest_delivery_id: latest_delivery.as_ref().map(|d| d.id),
            latest_delivery_commit_sha: latest_delivery.as_ref().and_then(|d| d.commit_sha.clone()),
            latest_delivery_actor: latest_delivery.as_ref().and_then(|d| d.actor_login.clone()),
            latest_delivery_at: latest_delivery.as_ref().map(|d| d.received_at),
            latest_release,
            recent_releases,
            sync_state,
        });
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

    Ok(ok_json(
        &ctx.req_id,
        GitCursorListResponse { items, next_cursor },
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn compute_traceability_sync_state_covers_all_six_variants() {
        let pid = Some(Uuid::new_v4());
        assert_eq!(
            compute_traceability_sync_state(None, None, None, None, None),
            GitTraceabilitySyncState::Unlinked
        );
        assert_eq!(
            compute_traceability_sync_state(pid, None, None, None, None),
            GitTraceabilitySyncState::Unlinked
        );
        assert_eq!(
            compute_traceability_sync_state(pid, Some("acme/api"), None, None, None),
            GitTraceabilitySyncState::NeverDeployed
        );
        assert_eq!(
            compute_traceability_sync_state(
                pid,
                Some("acme/api"),
                Some("abcdef1234"),
                Some(DeployReleaseState::Building),
                Some("abcdef1234"),
            ),
            GitTraceabilitySyncState::Deploying
        );
        assert_eq!(
            compute_traceability_sync_state(
                pid,
                Some("acme/api"),
                Some("abcdef1234"),
                Some(DeployReleaseState::Failed),
                Some("abcdef1234"),
            ),
            GitTraceabilitySyncState::Failed
        );
        assert_eq!(
            compute_traceability_sync_state(
                pid,
                Some("acme/api"),
                Some("ABCDEF1234"),
                Some(DeployReleaseState::Succeeded),
                Some("abcdef1234"),
            ),
            GitTraceabilitySyncState::InSync
        );
        assert_eq!(
            compute_traceability_sync_state(
                pid,
                Some("acme/api"),
                Some("9999999999"),
                Some(DeployReleaseState::Succeeded),
                Some("abcdef1234"),
            ),
            GitTraceabilitySyncState::Behind
        );
        // RolledBack and Cancelled NEVER report InSync even when commit SHAs match.
        for non_succeeded in [
            DeployReleaseState::RolledBack,
            DeployReleaseState::Cancelled,
        ] {
            assert_eq!(
                compute_traceability_sync_state(
                    pid,
                    Some("acme/api"),
                    Some("abcdef1234"),
                    Some(non_succeeded),
                    Some("abcdef1234"),
                ),
                GitTraceabilitySyncState::Behind
            );
        }
    }
}
