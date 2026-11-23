//! Cursor-paginated `/api/v1/backups/runs` and detail handlers (`Viewer+`).

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{BackupRunId, DomainError, ErrorCode, NodeId, PageCursor, PolicyId, clamp_limit};
use serde::Deserialize;
use sqlx::{Postgres, QueryBuilder};

use crate::AppState;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::policies::row_to_run_dto;
use crate::backups::{BackupRunStatus, BackupTriggerKind};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

pub(crate) const RUN_COLUMNS: &str = "id, workspace_id, policy_id, node_id, trigger_kind, status, \
    artifact_uri, sha256_manifest, bytes_uncompressed, bytes_compressed, error_message, \
    started_at, finished_at";

#[derive(Debug, Deserialize)]
pub struct ListRunsQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub policy_id: Option<PolicyId>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub status: Option<BackupRunStatus>,
    #[serde(default)]
    pub trigger_kind: Option<BackupTriggerKind>,
}

/// `GET /api/v1/backups/runs` (`viewer+`) — Cursor-paginated list (`limit <= 100`) ordered by `(started_at DESC, id DESC)`.
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_runs(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListRunsQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing started_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {RUN_COLUMNS} FROM backup_runs WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(pid) = query.policy_id {
        qb.push(" AND policy_id = ");
        qb.push_bind(pid.as_uuid());
    }
    if let Some(nid) = query.node_id {
        qb.push(" AND node_id = ");
        qb.push_bind(nid.as_uuid());
    }
    if let Some(status) = query.status {
        qb.push(" AND status = ");
        qb.push_bind(status.as_str());
    }
    if let Some(trigger) = query.trigger_kind {
        qb.push(" AND trigger_kind = ");
        qb.push_bind(trigger.as_str());
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (started_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }

    qb.push(" ORDER BY started_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_run_dto(&row)?);
    }

    let next_cursor = if has_more {
        items
            .last()
            .map(|r| {
                PageCursor {
                    ts: Some(r.started_at),
                    sort_key: None,
                    id: r.id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/backups/runs/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, run_id = %run_id))]
pub async fn get_run(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(run_id): Path<BackupRunId>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let sql = format!("SELECT {RUN_COLUMNS} FROM backup_runs WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&sql)
        .bind(run_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup run not found"))?;
    tx.commit().await?;
    Ok(ok_json(&req_id, row_to_run_dto(&row)?))
}
