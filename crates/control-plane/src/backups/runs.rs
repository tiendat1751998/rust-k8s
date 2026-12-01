//! Cursor-paginated `/api/v1/backups/runs`, async `202 Accepted` dispatch, `auto_verify`, and `pre_restore` ad-hoc runner.

use std::net::IpAddr;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, BackupRunId, DomainError, ErrorCode, InStreamRedactor, NodeId,
    PageCursor, PolicyId, SecretRefName, UserId, WorkspaceId, clamp_limit,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::{Postgres, QueryBuilder};

use crate::AppState;
use crate::alerts::notifiers::NotifierClient;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::backup_alerts::{
    dispatch_prepared_failure_incident, publish_resolved_incidents,
    resolve_failure_incidents_in_tx, upsert_failure_incident_in_tx,
};
use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::policies::{POLICY_COLUMNS, row_to_policy_dto, row_to_run_dto};
use crate::backups::verify::{build_s3_auditor_from_config, execute_verify_run_with_mode};
use crate::backups::{BackupPolicyDto, BackupRunDto, BackupRunStatus, BackupTriggerKind};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};

pub const BACKUP_RPC_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) const RUN_COLUMNS: &str = "id, workspace_id, policy_id, node_id, trigger_kind, status, \
    phase, progress_bytes, throughput_bps, artifact_uri, sha256_manifest, \
    bytes_uncompressed, bytes_compressed, error_message, started_at, finished_at, \
    verified_at, source_run_id, pre_restore_run_id, run_metadata";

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
    if let Some(st) = query.status {
        qb.push(" AND status = ");
        qb.push_bind(st.as_str());
    }
    if let Some(tk) = query.trigger_kind {
        qb.push(" AND trigger_kind = ");
        qb.push_bind(tk.as_str());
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
    let page_len = if has_more {
        usize::from(limit)
    } else {
        rows.len()
    };
    let mut items = Vec::with_capacity(page_len);
    for row in rows.iter().take(page_len) {
        items.push(row_to_run_dto(row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|last| {
                PageCursor {
                    ts: Some(last.started_at),
                    sort_key: None,
                    id: last.id.as_uuid(),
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

pub(crate) fn policy_rpc_timeout(policy: &BackupPolicyDto) -> Duration {
    Duration::from_secs(
        u64::try_from(policy.timeout_secs)
            .unwrap_or(1_800)
            .clamp(60, 14_400),
    )
}

/// Commits a `queued` `backup_runs` row + audit event in a short RLS TX, spawns background job, and returns immediately (`202 Accepted`).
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
    let sql = format!(
        "SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let policy_row = sqlx::query(&sql)
        .bind(policy_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup policy not found"))?;
    let policy = row_to_policy_dto(&policy_row)?;

    sqlx::query(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy.id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let run_id = BackupRunId::new_v4();
    let insert_sql = format!(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status, phase) \
         VALUES ($1, $2, $3, $4, $5, $6, 'queued') \
         RETURNING {RUN_COLUMNS}"
    );
    let run_row = sqlx::query(&insert_sql)
        .bind(run_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .bind(policy.id.as_uuid())
        .bind(policy.node_id.as_uuid())
        .bind(trigger_kind.as_str())
        .bind(BackupRunStatus::Queued.as_str())
        .fetch_one(&mut *tx)
        .await?;
    let queued_dto = row_to_run_dto(&run_row)?;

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
    let cancel = state.shutdown.child_token();
    let rpc_timeout = policy_rpc_timeout(&policy);
    tokio::spawn(async move {
        let permit = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = mark_run_failed_and_release(
                    &state_bg,
                    workspace_id,
                    &policy,
                    policy.node_id,
                    run_id,
                    trigger_kind,
                    "backup job cancelled due to server shutdown",
                )
                .await;
                return;
            }
            res = state_bg.backup_runtime.semaphore.acquire() => match res {
                Ok(p) => p,
                Err(_) => {
                    let _ = mark_run_failed_and_release(
                        &state_bg,
                        workspace_id,
                        &policy,
                        policy.node_id,
                        run_id,
                        trigger_kind,
                        "backup runtime semaphore closed",
                    )
                    .await;
                    return;
                }
            }
        };
        let _permit = permit;
        let _ = execute_dispatched_backup_run_with_kind(
            &state_bg,
            workspace_id,
            &policy,
            run_id,
            trigger_kind,
            rpc_timeout,
        )
        .await;
    });

    Ok(queued_dto)
}

/// Executes an ad-hoc `pre_restore` safety backup against effective restore target `(node, target_path_or_db, secret_ref)` before live overwrite.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_ad_hoc_backup(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &BackupPolicyDto,
    target_node_id: NodeId,
    effective_target_path_or_db: &str,
    effective_secret_ref: &SecretRefName,
    trigger_kind: BackupTriggerKind,
    parent_restore_run_id: Option<BackupRunId>,
) -> Result<BackupRunDto, AppError> {
    let run_id = BackupRunId::new_v4();
    let seed_meta = json!({
        "effective_target_path_or_db": effective_target_path_or_db,
        "effective_secret_ref": effective_secret_ref.as_str(),
    });

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    sqlx::query(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy.id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, source_run_id, run_metadata) \
         VALUES ($1, $2, $3, $4, $5, 'running', 'preflight', $6, $7)",
    )
    .bind(run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(policy.id.as_uuid())
    .bind(target_node_id.as_uuid())
    .bind(trigger_kind.as_str())
    .bind(parent_restore_run_id.map(|id| id.as_uuid()))
    .bind(seed_meta.clone())
    .execute(&mut *tx)
    .await?;

    if let Some(restore_id) = parent_restore_run_id {
        sqlx::query(
            "UPDATE backup_runs SET pre_restore_run_id = $3 \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(restore_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .bind(run_id.as_uuid())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let rpc_timeout = policy_rpc_timeout(policy);
    execute_backup_job_inner(
        state,
        workspace_id,
        policy,
        target_node_id,
        effective_target_path_or_db,
        effective_secret_ref,
        run_id,
        trigger_kind,
        seed_meta,
        false,
        rpc_timeout,
    )
    .await
}

/// Executes an already-committed queued policy backup run strictly outside any open PostgreSQL transaction.
pub(crate) async fn execute_dispatched_backup_run(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &BackupPolicyDto,
    run_id: BackupRunId,
    rpc_timeout: Duration,
) -> Result<BackupRunDto, AppError> {
    execute_dispatched_backup_run_with_kind(
        state,
        workspace_id,
        policy,
        run_id,
        BackupTriggerKind::Cron,
        rpc_timeout,
    )
    .await
}

async fn execute_dispatched_backup_run_with_kind(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &BackupPolicyDto,
    run_id: BackupRunId,
    trigger_kind: BackupTriggerKind,
    rpc_timeout: Duration,
) -> Result<BackupRunDto, AppError> {
    let secret_ref = match SecretRefName::parse(&policy.secret_ref) {
        Ok(sr) => sr,
        Err(err) => {
            let msg = "invalid policy secret_ref";
            let _ = mark_run_failed_and_release(
                state,
                workspace_id,
                policy,
                policy.node_id,
                run_id,
                trigger_kind,
                msg,
            )
            .await;
            return Err(err.into());
        }
    };
    execute_backup_job_inner(
        state,
        workspace_id,
        policy,
        policy.node_id,
        &policy.target_path_or_db,
        &secret_ref,
        run_id,
        trigger_kind,
        json!({}),
        policy.auto_verify,
        rpc_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_backup_job_inner(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &BackupPolicyDto,
    exec_node_id: NodeId,
    target_path_or_db: &str,
    secret_ref: &SecretRefName,
    run_id: BackupRunId,
    trigger_kind: BackupTriggerKind,
    seed_meta: Value,
    run_auto_verify: bool,
    rpc_timeout: Duration,
) -> Result<BackupRunDto, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    sqlx::query(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy.id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE backup_runs \
         SET status = 'running', \
             phase = CASE WHEN phase = 'queued' THEN 'preflight' ELSE phase END \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let cmd = AgentCommand::RunBackup {
        run_id,
        policy_id: policy.id,
        driver: policy.driver,
        target_path_or_db: target_path_or_db.to_owned(),
        secret_ref: secret_ref.clone(),
        x25519_public_key: policy.x25519_public_key.clone(),
        dest_kind: policy.dest_kind,
        dest_uri: policy.dest_uri.clone(),
        bwlimit_kbps: policy.bwlimit_kbps.and_then(|v| u32::try_from(v).ok()),
        timeout_secs: u32::try_from(policy.timeout_secs).ok(),
        driver_options: policy.driver_options.clone(),
    };

    let rpc_outcome = tokio::select! {
        biased;
        _ = state.shutdown.cancelled() => {
            Err(AppError::new(ErrorCode::InternalError, "backup job cancelled due to server shutdown"))
        }
        res = state.tunnel_hub.dispatch_rpc_in_workspace(workspace_id, exec_node_id, cmd, rpc_timeout) => res,
    };

    match rpc_outcome {
        Ok(AgentResponse::BackupManifest(m)) => {
            if m.run_id != run_id
                || m.sha256_manifest.len() != 64
                || !m.sha256_manifest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                let msg = "agent returned invalid BackupManifest payload";
                let _ = mark_run_failed_and_release(
                    state,
                    workspace_id,
                    policy,
                    exec_node_id,
                    run_id,
                    trigger_kind,
                    msg,
                )
                .await;
                return Err(AppError::new(ErrorCode::InternalError, msg));
            }
            if let Err(err) =
                validate_contained_artifact_uri(policy.dest_kind, &policy.dest_uri, &m.artifact_uri)
            {
                let msg = "agent returned artifact_uri outside policy dest_uri";
                let _ = mark_run_failed_and_release(
                    state,
                    workspace_id,
                    policy,
                    exec_node_id,
                    run_id,
                    trigger_kind,
                    msg,
                )
                .await;
                return Err(err);
            }

            let drained_logs = state.backup_runtime.coalescer.finish_run(
                workspace_id,
                exec_node_id,
                run_id.as_uuid(),
            );
            let bytes_uncompressed = i64::try_from(m.bytes_uncompressed).unwrap_or(i64::MAX);
            let bytes_compressed = i64::try_from(m.bytes_compressed).unwrap_or(i64::MAX);

            let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            let existing_meta: Value = sqlx::query_scalar(
                "SELECT COALESCE(run_metadata, '{}'::jsonb) FROM backup_runs WHERE id = $1 AND workspace_id = $2",
            )
            .bind(run_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or_else(|| json!({}));

            let merged_meta =
                merge_run_metadata(&existing_meta, &seed_meta, &m.run_metadata, &drained_logs);
            let initial_status = if run_auto_verify {
                BackupRunStatus::Running.as_str()
            } else {
                BackupRunStatus::Succeeded.as_str()
            };
            let initial_phase = if run_auto_verify {
                "verifying"
            } else {
                "completed"
            };

            let row = sqlx::query(&format!(
                "UPDATE backup_runs \
                 SET status = $3, phase = $4, artifact_uri = $5, sha256_manifest = $6, \
                     bytes_uncompressed = $7, bytes_compressed = $8, run_metadata = $9, \
                     finished_at = CASE WHEN $3 = 'succeeded' THEN now() ELSE finished_at END \
                 WHERE id = $1 AND workspace_id = $2 \
                 RETURNING {RUN_COLUMNS}"
            ))
            .bind(run_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .bind(initial_status)
            .bind(initial_phase)
            .bind(&m.artifact_uri)
            .bind(&m.sha256_manifest)
            .bind(bytes_uncompressed)
            .bind(bytes_compressed)
            .bind(merged_meta)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;

            if run_auto_verify {
                let s3_auditor = build_s3_auditor_from_config(state).ok().flatten();
                if let Err(err) = execute_verify_run_with_mode(
                    &state.pool,
                    *state.audit_chain_key.as_bytes(),
                    workspace_id,
                    None,
                    None,
                    None,
                    run_id,
                    s3_auditor.as_ref(),
                    true,
                )
                .await
                {
                    tracing::warn!(
                        workspace_id = %workspace_id,
                        policy_id = %policy.id,
                        run_id = %run_id,
                        error = ?err,
                        "auto_verify failed for completed backup snapshot"
                    );
                }

                let mut fin_tx = begin_workspace_tx(&state.pool, workspace_id).await?;
                let _: Option<uuid::Uuid> = sqlx::query_scalar(
                    "SELECT id FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
                )
                .bind(policy.id.as_uuid())
                .bind(workspace_id.as_uuid())
                .fetch_optional(&mut *fin_tx)
                .await?;
                let fin_row = sqlx::query(&format!(
                    "UPDATE backup_runs \
                     SET status = 'succeeded', phase = 'completed', finished_at = now() \
                     WHERE id = $1 AND workspace_id = $2 \
                     RETURNING {RUN_COLUMNS}"
                ))
                .bind(run_id.as_uuid())
                .bind(workspace_id.as_uuid())
                .fetch_one(&mut *fin_tx)
                .await?;
                release_idle_policy_lock_in_tx(&mut fin_tx, workspace_id, policy.id).await?;
                let resolved = resolve_failure_incidents_in_tx(
                    &mut fin_tx,
                    workspace_id,
                    policy.id,
                    trigger_kind,
                )
                .await?;
                fin_tx.commit().await?;
                publish_resolved_incidents(state, workspace_id, &resolved).await;
                return row_to_run_dto(&fin_row);
            }

            let mut rel_tx = begin_workspace_tx(&state.pool, workspace_id).await?;
            release_idle_policy_lock_in_tx(&mut rel_tx, workspace_id, policy.id).await?;
            let resolved =
                resolve_failure_incidents_in_tx(&mut rel_tx, workspace_id, policy.id, trigger_kind)
                    .await?;
            rel_tx.commit().await?;
            publish_resolved_incidents(state, workspace_id, &resolved).await;
            row_to_run_dto(&row)
        }
        Ok(AgentResponse::Error { code, message }) => {
            let clean: String = InStreamRedactor::redact_str(&message)
                .chars()
                .take(500)
                .collect();
            let _ = mark_run_failed_and_release(
                state,
                workspace_id,
                policy,
                exec_node_id,
                run_id,
                trigger_kind,
                &clean,
            )
            .await;
            Err(AppError::new(code, clean))
        }
        Ok(_) => {
            let msg = "agent returned unexpected response variant for RunBackup";
            let _ = mark_run_failed_and_release(
                state,
                workspace_id,
                policy,
                exec_node_id,
                run_id,
                trigger_kind,
                msg,
            )
            .await;
            Err(AppError::new(ErrorCode::InternalError, msg))
        }
        Err(err) => {
            let safe_msg = format!("backup dispatch failed ({})", err.code());
            let _ = mark_run_failed_and_release(
                state,
                workspace_id,
                policy,
                exec_node_id,
                run_id,
                trigger_kind,
                &safe_msg,
            )
            .await;
            Err(err)
        }
    }
}

pub(crate) fn merge_run_metadata(
    existing: &Value,
    seed: &Value,
    agent_meta: &Value,
    drained_logs: &[String],
) -> Value {
    let mut obj = Map::new();
    for src in [existing, seed, agent_meta] {
        if let Some(m) = src.as_object() {
            for (k, v) in m {
                if !v.is_null() {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
    }
    if !drained_logs.is_empty() {
        obj.insert(
            "log_tail".to_owned(),
            Value::Array(drained_logs.iter().cloned().map(Value::String).collect()),
        );
    }
    Value::Object(obj)
}

pub(crate) async fn release_idle_policy_lock_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE backup_policies p \
         SET locked_until = NULL \
         WHERE p.id = $1 AND p.workspace_id = $2 \
           AND NOT EXISTS ( \
               SELECT 1 FROM backup_runs r \
               WHERE r.policy_id = p.id \
                 AND r.workspace_id = p.workspace_id \
                 AND r.status IN ('queued', 'running') \
           )",
    )
    .bind(policy_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn mark_run_failed_and_release(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy: &BackupPolicyDto,
    exec_node_id: NodeId,
    run_id: BackupRunId,
    trigger_kind: BackupTriggerKind,
    message: &str,
) -> Result<(), AppError> {
    let drained_logs =
        state
            .backup_runtime
            .coalescer
            .finish_run(workspace_id, exec_node_id, run_id.as_uuid());

    let truncated: String = InStreamRedactor::redact_str(message)
        .chars()
        .take(500)
        .collect();
    let log_json: Option<Value> = if drained_logs.is_empty() {
        None
    } else {
        Some(Value::Array(
            drained_logs.into_iter().map(Value::String).collect(),
        ))
    };

    // Total lock order: (1) backup_policies -> (2) backup_runs -> (3) incidents.
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let _: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(policy.id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE backup_runs \
         SET status = 'failed', \
             phase = CASE WHEN phase = 'rolled_back' THEN 'rolled_back' ELSE 'failed' END, \
             error_message = $3, \
             run_metadata = CASE \
                 WHEN $4::jsonb IS NOT NULL \
                 THEN jsonb_set(COALESCE(run_metadata, '{}'::jsonb), '{log_tail}', $4::jsonb, true) \
                 ELSE COALESCE(run_metadata, '{}'::jsonb) \
             END, \
             finished_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&truncated)
    .bind(log_json)
    .execute(&mut *tx)
    .await?;
    release_idle_policy_lock_in_tx(&mut tx, workspace_id, policy.id).await?;
    let prep = upsert_failure_incident_in_tx(
        &mut tx,
        workspace_id,
        policy.id,
        policy.node_id,
        &policy.name,
        trigger_kind,
        message,
    )
    .await?;
    tx.commit().await?;

    if let Some(prep) = prep {
        let notifier = NotifierClient::from_config(&state.config);
        if let Err(err) = dispatch_prepared_failure_incident(state, &notifier, prep).await {
            tracing::warn!(error = ?err, "failed dispatching backup failure incident alert");
        }
    }
    Ok(())
}

pub(crate) async fn mark_run_failed_with_logs(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
    run_id: BackupRunId,
    message: &str,
    drained_logs: &[String],
) -> Result<(), AppError> {
    let truncated: String = InStreamRedactor::redact_str(message)
        .chars()
        .take(500)
        .collect();
    let log_json: Option<Value> = if drained_logs.is_empty() {
        None
    } else {
        Some(Value::Array(
            drained_logs.iter().cloned().map(Value::String).collect(),
        ))
    };

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    sqlx::query(
        "UPDATE backup_runs \
         SET status = 'failed', \
             phase = CASE WHEN phase = 'rolled_back' THEN 'rolled_back' ELSE 'failed' END, \
             error_message = $3, \
             run_metadata = CASE \
                 WHEN $4::jsonb IS NOT NULL \
                 THEN jsonb_set(COALESCE(run_metadata, '{}'::jsonb), '{log_tail}', $4::jsonb, true) \
                 ELSE COALESCE(run_metadata, '{}'::jsonb) \
             END, \
             finished_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&truncated)
    .bind(log_json)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
