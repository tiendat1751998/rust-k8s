//! CRUD handlers for `/api/v1/db-ops/connections*` (`EnvelopeCipher` v2 + PG16 `FORCE`-RLS).

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use common::{DbAccessMode, DomainError, ErrorCode, NodeId, PageCursor, WorkspaceId, clamp_limit};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DB_CONN_DELETE, ACTION_DB_CONN_MUTATE, GovernanceApprovalAudit};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::{ok_json, paginated_json};
use crate::workloads::rbac_scope::{
    RequestAuditCtx, check_docker_node_scope, load_allowed_node_ids, load_member_rbac_scope,
};

use super::{
    CreateDbConnectionRequest, DbConnectionDto, ListDbConnectionsQuery, LoadedDbConnection,
    NormalizedDbConn, RawDbConnInput, UpdateDbConnectionRequest, consume_db_mandatory_gov_in_tx,
    db_access_mode_as_str, db_conn_create_payload_sha, db_conn_delete_payload_sha,
    db_conn_password_aad, db_conn_update_payload_sha, db_engine_as_str, db_tls_mode_as_str,
    normalize_db_conn, row_to_conn_dto,
};

const DB_CONN_COLS: &str = "id, workspace_id, node_id, name, db_engine, access_mode, \
    container_name, host, port, database_name, username, (password_enc IS NOT NULL) AS has_password, \
    password_key_version, tls_mode, read_only_only, last_inspected_at, last_status, last_error, \
    created_by, created_at, updated_at";

fn bad_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

fn not_found() -> AppError {
    AppError::new(ErrorCode::NotFound, "database connection not found")
}

fn map_unique_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a database connection with this name already exists in workspace",
        );
    }
    err.into()
}

pub(crate) async fn load_db_connection_locked_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    conn_id: Uuid,
    for_update: bool,
) -> Result<LoadedDbConnection, AppError> {
    let lock_clause = if for_update {
        "FOR UPDATE"
    } else {
        "FOR SHARE"
    };
    let sql = format!(
        "SELECT {DB_CONN_COLS}, password_enc FROM db_connections \
         WHERE id = $1 AND workspace_id = $2 {lock_clause}"
    );
    let row = sqlx::query(&sql)
        .bind(conn_id)
        .bind(ws_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(not_found)?;
    let dto = row_to_conn_dto(&row)?;
    let password_enc: Option<Vec<u8>> = row.try_get("password_enc")?;
    Ok(LoadedDbConnection { dto, password_enc })
}

pub(crate) async fn load_db_connection_for_member(
    state: &AppState,
    ctx: &RequestAuditCtx,
    conn_id: Uuid,
) -> Result<LoadedDbConnection, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let sql = format!(
        "SELECT {DB_CONN_COLS}, password_enc FROM db_connections \
         WHERE id = $1 AND workspace_id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(conn_id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await?;

    let dto = row_to_conn_dto(&row)?;
    let password_enc: Option<Vec<u8>> = row.try_get("password_enc")?;
    check_docker_node_scope(state, ctx.ws.workspace_id, &ctx.auth, dto.node_id).await?;
    Ok(LoadedDbConnection { dto, password_enc })
}

async fn verify_node_exists_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(), AppError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(node_id.as_uuid())
    .bind(ws_id.as_uuid())
    .fetch_one(&mut **tx)
    .await?;
    if !exists {
        return Err(bad_in("target node_id does not exist in active workspace"));
    }
    Ok(())
}

struct ConnAuditFinalize<'a> {
    step_up: bool,
    approval_audit: Option<GovernanceApprovalAudit>,
    action: &'a str,
    conn_id: Uuid,
    metadata: Value,
}

async fn finalize_conn_tx(
    mut tx: Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    fin: ConnAuditFinalize<'_>,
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
            target_type: "db_connection",
            target_id: &fin.conn_id.to_string(),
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

fn normalize_conn_update(
    existing: &DbConnectionDto,
    req: &UpdateDbConnectionRequest,
) -> Result<NormalizedDbConn, AppError> {
    let next_mode = req.access_mode.unwrap_or(existing.access_mode);
    normalize_db_conn(&RawDbConnInput {
        node_id: req.node_id.unwrap_or(existing.node_id),
        name: req.name.as_deref().unwrap_or(&existing.name),
        db_engine: existing.db_engine,
        access_mode: next_mode,
        container_name: match next_mode {
            DbAccessMode::DockerContainer => req
                .container_name
                .as_deref()
                .or(existing.container_name.as_deref()),
            DbAccessMode::HostTcp => req.container_name.as_deref(),
        },
        host: Some(req.host.as_deref().unwrap_or(&existing.host)),
        port: Some(req.port.unwrap_or(existing.port)),
        database_name: (!req.clear_database_name)
            .then(|| {
                req.database_name
                    .as_deref()
                    .or(existing.database_name.as_deref())
            })
            .flatten(),
        username: (!req.clear_username)
            .then(|| req.username.as_deref().or(existing.username.as_deref()))
            .flatten(),
        password: req.password.as_ref(),
        tls_mode: req.tls_mode.unwrap_or(existing.tls_mode),
        read_only_only: req.read_only_only.unwrap_or(true),
    })
}

/// `GET /api/v1/db-ops/connections` (`viewer+`, keyset paginated `limit <= 100`, `MemberRbacScope` filtered).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_connections(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListDbConnectionsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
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
    let scope = load_member_rbac_scope(&state, ctx.ws.workspace_id, &ctx.auth).await?;
    let allowed_nodes = load_allowed_node_ids(&state, ctx.ws.workspace_id, &scope).await?;

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {DB_CONN_COLS} FROM db_connections WHERE workspace_id = "
    ));
    qb.push_bind(ctx.ws.workspace_id.as_uuid());
    if let Some(eng) = q.db_engine {
        qb.push(" AND db_engine = ");
        qb.push_bind(db_engine_as_str(eng));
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
        let dto = row_to_conn_dto(&row)?;
        last_cursor_row = Some((dto.created_at, dto.id));
        if allowed_nodes
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&dto.node_id))
        {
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

/// `GET /api/v1/db-ops/connections/{id}` (`viewer+`, `MemberRbacScope` enforced).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn get_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
    let loaded = load_db_connection_for_member(&state, &ctx, id).await?;
    Ok(ok_json(&ctx.req_id, loaded.dto))
}

/// `POST /api/v1/db-ops/connections` (`admin` + Step-Up + mandatory 4-Eyes `ACTION_DB_CONN_MUTATE`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateDbConnectionRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let norm = normalize_db_conn(&RawDbConnInput {
        node_id: req.node_id,
        name: &req.name,
        db_engine: req.db_engine,
        access_mode: req.access_mode,
        container_name: req.container_name.as_deref(),
        host: req.host.as_deref(),
        port: req.port,
        database_name: req.database_name.as_deref(),
        username: req.username.as_deref(),
        password: req.password.as_ref(),
        tls_mode: req.tls_mode.unwrap_or_default(),
        read_only_only: req.read_only_only,
    })?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, norm.node_id).await?;

    let peek_totp = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_MUTATE, &norm.name)),
    )
    .await?
    .used_totp;

    let conn_id = Uuid::new_v4();
    let (pw_enc, pw_ver) = match req.password.as_ref() {
        Some(pw) => {
            let s = state
                .crypto
                .encrypt(
                    ctx.ws.workspace_id,
                    &db_conn_password_aad(conn_id),
                    pw.expose_secret().as_bytes(),
                )
                .await?;
            (Some(s.ciphertext), s.key_version)
        }
        None => (None, 1),
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    verify_node_exists_in_tx(&mut tx, ctx.ws.workspace_id, norm.node_id).await?;
    let sha = db_conn_create_payload_sha(&norm, req.password.is_some());
    let (used_totp, approval_audit) = consume_db_mandatory_gov_in_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_DB_CONN_MUTATE,
        &norm.name,
        &sha,
        peek_totp,
    )
    .await?;

    let insert_sql = format!(
        "INSERT INTO db_connections \
         (id, workspace_id, node_id, name, db_engine, access_mode, container_name, host, port, \
          database_name, username, password_enc, password_key_version, tls_mode, read_only_only, created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,true,$15) RETURNING {DB_CONN_COLS}"
    );
    let row = sqlx::query(&insert_sql)
        .bind(conn_id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(norm.node_id.as_uuid())
        .bind(&norm.name)
        .bind(db_engine_as_str(norm.db_engine))
        .bind(db_access_mode_as_str(norm.access_mode))
        .bind(&norm.container_name)
        .bind(&norm.host)
        .bind(i32::from(norm.port))
        .bind(&norm.database_name)
        .bind(&norm.username)
        .bind(pw_enc.as_deref())
        .bind(pw_ver)
        .bind(db_tls_mode_as_str(norm.tls_mode))
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_unique_err)?;

    let dto = row_to_conn_dto(&row)?;
    let meta = json!({
        "name": dto.name, "node_id": dto.node_id, "db_engine": dto.db_engine,
        "access_mode": dto.access_mode, "has_password": dto.has_password,
    });
    finalize_conn_tx(
        tx,
        &state,
        &ctx,
        ConnAuditFinalize {
            step_up: used_totp,
            approval_audit: Some(approval_audit),
            action: "db_ops.connection.created",
            conn_id: dto.id,
            metadata: meta,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/db-ops/connections/{id}` (`admin` + Step-Up + mandatory 4-Eyes `ACTION_DB_CONN_MUTATE`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn update_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpdateDbConnectionRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    if (req.password.is_some() && req.clear_password)
        || (req.username.is_some() && req.clear_username)
        || (req.database_name.is_some() && req.clear_database_name)
    {
        return Err(bad_in(
            "cannot supply field value and clear_*=true together",
        ));
    }

    let existing = load_db_connection_for_member(&state, &ctx, id).await?.dto;
    let pre_norm = normalize_conn_update(&existing, &req)?;
    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, pre_norm.node_id).await?;

    let target_binding = id.to_string();
    let peek_totp = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_MUTATE, &target_binding)),
    )
    .await?
    .used_totp;

    let (pw_update, pw_ver_update): (Option<Option<Vec<u8>>>, Option<i16>) =
        match req.password.as_ref() {
            Some(pw) => {
                let s = state
                    .crypto
                    .encrypt(
                        ctx.ws.workspace_id,
                        &db_conn_password_aad(id),
                        pw.expose_secret().as_bytes(),
                    )
                    .await?;
                (Some(Some(s.ciphertext)), Some(s.key_version))
            }
            None if req.clear_password => (Some(None), Some(1)),
            None => (None, None),
        };

    // Re-load locked row FOR UPDATE inside write TX to prevent TOCTOU before 4-Eyes digest verification.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked = load_db_connection_locked_in_tx(&mut tx, ctx.ws.workspace_id, id, true).await?;
    let norm = normalize_conn_update(&locked.dto, &req)?;
    verify_node_exists_in_tx(&mut tx, ctx.ws.workspace_id, norm.node_id).await?;
    let sha = db_conn_update_payload_sha(id, &norm, req.password.is_some() || req.clear_password);
    let (used_totp, approval_audit) = consume_db_mandatory_gov_in_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_DB_CONN_MUTATE,
        &target_binding,
        &sha,
        peek_totp,
    )
    .await?;

    let update_sql = format!(
        "UPDATE db_connections SET \
         node_id=$3, name=$4, access_mode=$5, container_name=$6, host=$7, port=$8, \
         database_name=$9, username=$10, \
         password_enc = CASE WHEN $11 THEN $12 ELSE password_enc END, \
         password_key_version = COALESCE($13, password_key_version), \
         tls_mode=$14, updated_at=now() \
         WHERE id = $1 AND workspace_id = $2 RETURNING {DB_CONN_COLS}"
    );
    let row = sqlx::query(&update_sql)
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(norm.node_id.as_uuid())
        .bind(&norm.name)
        .bind(db_access_mode_as_str(norm.access_mode))
        .bind(&norm.container_name)
        .bind(&norm.host)
        .bind(i32::from(norm.port))
        .bind(&norm.database_name)
        .bind(&norm.username)
        .bind(pw_update.is_some())
        .bind(pw_update.flatten())
        .bind(pw_ver_update)
        .bind(db_tls_mode_as_str(norm.tls_mode))
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_unique_err)?
        .ok_or_else(not_found)?;

    let dto = row_to_conn_dto(&row)?;
    let meta = json!({
        "name": dto.name, "node_id": dto.node_id,
        "access_mode": dto.access_mode, "has_password": dto.has_password,
    });
    finalize_conn_tx(
        tx,
        &state,
        &ctx,
        ConnAuditFinalize {
            step_up: used_totp,
            approval_audit: Some(approval_audit),
            action: "db_ops.connection.updated",
            conn_id: dto.id,
            metadata: meta,
        },
    )
    .await?;
    Ok(ok_json(&ctx.req_id, dto))
}

/// `DELETE /api/v1/db-ops/connections/{id}` (`admin` + Step-Up + mandatory 4-Eyes `ACTION_DB_CONN_DELETE`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn delete_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let _existing = load_db_connection_for_member(&state, &ctx, id).await?;
    let target_binding = id.to_string();
    let peek_totp = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_DELETE, &target_binding)),
    )
    .await?
    .used_totp;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked = load_db_connection_locked_in_tx(&mut tx, ctx.ws.workspace_id, id, true).await?;
    let sha = db_conn_delete_payload_sha(&locked.dto);
    let (used_totp, approval_audit) = consume_db_mandatory_gov_in_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_DB_CONN_DELETE,
        &target_binding,
        &sha,
        peek_totp,
    )
    .await?;
    let deleted: Option<String> = sqlx::query_scalar(
        "DELETE FROM db_connections WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if deleted.is_none() {
        return Err(not_found());
    }
    finalize_conn_tx(
        tx,
        &state,
        &ctx,
        ConnAuditFinalize {
            step_up: used_totp,
            approval_audit: Some(approval_audit),
            action: "db_ops.connection.deleted",
            conn_id: id,
            metadata: json!({ "name": locked.dto.name, "db_engine": locked.dto.db_engine }),
        },
    )
    .await?;
    Ok(ok_json(&ctx.req_id, json!({ "deleted": true, "id": id })))
}
