//! Cursor-paginated `/api/v1/backups/runs`, detail handlers, and `dispatch_backup_policy()` orchestrator.

use std::net::IpAddr;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, BackupRunId, DomainError, ErrorCode, NodeId, PageCursor, PolicyId,
    SecretRefName, UserId, WorkspaceId, clamp_limit,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, QueryBuilder};

use crate::AppState;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::policies::{POLICY_COLUMNS, row_to_policy_dto, row_to_run_dto};
use crate::backups::{BackupPolicyDto, BackupRunDto, BackupRunStatus, BackupTriggerKind};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

pub const BACKUP_RPC_TIMEOUT: Duration = Duration::from_secs(300);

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

/// Inserts a queued `backup_runs` row, commits the DB transaction, then dispatches `AgentCommand::RunBackup`.
#[tracing::instrument(skip(state), fields(workspace_id = %workspace_id, policy_id = %policy_id, trigger = %trigger_kind))]
pub async fn dispatch_backup_policy(
    state: &AppState,
    workspace_id: WorkspaceId,
    actor_user_id: Option<UserId>,
    request_id: Option<&RequestId>,
    ip_addr: Option<IpAddr>,
    policy_id: PolicyId,
    trigger_kind: BackupTriggerKind,
) -> Result<BackupRunDto, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let sql =
        format!("SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2");
    let policy_row = sqlx::query(&sql)
        .bind(policy_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup policy not found"))?;
    let policy = row_to_policy_dto(&policy_row)?;

    let run_id = BackupRunId::new_v4();
    sqlx::query(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(policy.id.as_uuid())
    .bind(policy.node_id.as_uuid())
    .bind(trigger_kind.as_str())
    .bind(BackupRunStatus::Queued.as_str())
    .execute(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id,
            actor_user_id,
            request_id: request_id.and_then(RequestId::as_uuid),
            step_up: false,
            action: "backup_run.dispatched",
            target_type: "backup_run",
            target_id: &run_id.to_string(),
            metadata: json!({
                "policy_id": policy.id,
                "node_id": policy.node_id,
                "trigger_kind": trigger_kind,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let state_bg = state.clone();
    tokio::spawn(async move {
        execute_dispatched_backup_run(&state_bg, workspace_id, &policy, run_id, BACKUP_RPC_TIMEOUT)
            .await
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("backup dispatch task failed: {err}"),
        )
    })?
}

/// Executes an already-committed queued backup run strictly outside any open PostgreSQL transaction.
pub(crate) async fn execute_dispatched_backup_run(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &BackupPolicyDto,
    run_id: BackupRunId,
    rpc_timeout: Duration,
) -> Result<BackupRunDto, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    sqlx::query("UPDATE backup_runs SET status = 'running' WHERE id = $1 AND workspace_id = $2")
        .bind(run_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let secret_ref = SecretRefName::parse(&policy.secret_ref)?;
    let cmd = AgentCommand::RunBackup {
        run_id,
        policy_id: policy.id,
        driver: policy.driver,
        target_path_or_db: policy.target_path_or_db.clone(),
        secret_ref,
        x25519_public_key: policy.x25519_public_key.clone(),
        dest_kind: policy.dest_kind,
        dest_uri: policy.dest_uri.clone(),
        bwlimit_kbps: None,
        timeout_secs: None,
        driver_options: Default::default(),
    };

    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(workspace_id, policy.node_id, cmd, rpc_timeout)
        .await
    {
        Ok(AgentResponse::BackupManifest(m)) => {
            if m.run_id != run_id
                || m.sha256_manifest.len() != 64
                || !m.sha256_manifest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                let msg = "agent returned invalid BackupManifest payload";
                mark_run_failed(&state.pool, workspace_id, run_id, msg).await?;
                return Err(AppError::new(ErrorCode::InternalError, msg));
            }
            if let Err(err) =
                validate_contained_artifact_uri(policy.dest_kind, &policy.dest_uri, &m.artifact_uri)
            {
                let msg = "agent returned artifact_uri outside policy dest_uri";
                mark_run_failed(&state.pool, workspace_id, run_id, msg).await?;
                return Err(err);
            }
            let bytes_uncompressed = i64::try_from(m.bytes_uncompressed).unwrap_or(i64::MAX);
            let bytes_compressed = i64::try_from(m.bytes_compressed).unwrap_or(i64::MAX);
            let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            let row = sqlx::query(&format!(
                "UPDATE backup_runs \
                 SET status = 'succeeded', artifact_uri = $3, sha256_manifest = $4, \
                     bytes_uncompressed = $5, bytes_compressed = $6, finished_at = now() \
                 WHERE id = $1 AND workspace_id = $2 \
                 RETURNING {RUN_COLUMNS}"
            ))
            .bind(run_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .bind(&m.artifact_uri)
            .bind(&m.sha256_manifest)
            .bind(bytes_uncompressed)
            .bind(bytes_compressed)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            row_to_run_dto(&row)
        }
        Ok(AgentResponse::Error { code, message }) => {
            let truncated: String = message.chars().take(500).collect();
            mark_run_failed(&state.pool, workspace_id, run_id, &truncated).await?;
            Err(AppError::new(code, truncated))
        }
        Ok(_) => {
            let msg = "agent returned unexpected response variant for RunBackup";
            mark_run_failed(&state.pool, workspace_id, run_id, msg).await?;
            Err(AppError::new(ErrorCode::InternalError, msg))
        }
        Err(err) => {
            let safe_msg = format!("backup dispatch failed ({})", err.code());
            mark_run_failed(&state.pool, workspace_id, run_id, &safe_msg).await?;
            Err(err)
        }
    }
}

pub(crate) async fn mark_run_failed(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    run_id: BackupRunId,
    message: &str,
) -> Result<(), AppError> {
    let truncated: String = message.chars().take(500).collect();
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE backup_runs SET status = 'failed', error_message = $3, finished_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&truncated)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
