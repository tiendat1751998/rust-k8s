//! CRUD handlers for `/api/v1/db-ops/connections*` (`EnvelopeCipher` v2 + PG16 `FORCE`-RLS).

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use common::{
    Capability, ClusterId, DbAccessMode, DbEngine, DomainError, ErrorCode, NodeId, PageCursor,
    WorkspaceId, clamp_limit,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{ACTION_DB_CONN_DELETE, ACTION_DB_CONN_MUTATE, GovernanceApprovalAudit};
use crate::auth::policy::lookup_node_cluster_id;
use crate::auth::{PolicyResource, StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::{ok_json, paginated_json};
use crate::workloads::rbac_scope::RequestAuditCtx;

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

pub(crate) async fn load_db_connection_with_cluster(
    state: &AppState,
    workspace_id: WorkspaceId,
    conn_id: Uuid,
) -> Result<(LoadedDbConnection, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let sql = format!(
        "SELECT {DB_CONN_COLS}, password_enc, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = db_connections.node_id AND n.workspace_id = db_connections.workspace_id) AS node_cluster_id \
         FROM db_connections \
         WHERE id = $1 AND workspace_id = $2"
    );
    let row = sqlx::query(&sql)
        .bind(conn_id)
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
    tx.commit().await?;

    let dto = row_to_conn_dto(&row)?;
    let password_enc: Option<Vec<u8>> = row.try_get("password_enc")?;
    let cluster_id = row
        .try_get::<Option<Uuid>, _>("node_cluster_id")?
        .map(ClusterId::from_uuid);
    Ok((LoadedDbConnection { dto, password_enc }, cluster_id))
}

/// Loads a saved DB connection and enforces engine-specific `PolicyEngine` access without
/// leaking connection existence (`404` vs `403`) or `db_engine` to unauthorized callers.
pub(crate) async fn load_authorized_db_connection(
    state: &AppState,
    ctx: &RequestAuditCtx,
    conn_id: Uuid,
    pg_cap: Capability,
    redis_cap: Capability,
    allow_manage_cap: bool,
    legacy_min_role: WorkspaceRole,
) -> Result<LoadedDbConnection, AppError> {
    let (loaded, cluster_id) =
        match load_db_connection_with_cluster(state, ctx.ws.workspace_id, conn_id).await {
            Ok(pair) => pair,
            Err(err) if err.code() == ErrorCode::NotFound => {
                let ws_ok = ctx
                    .policy
                    .allows(pg_cap, PolicyResource::Workspace, legacy_min_role)
                    || ctx
                        .policy
                        .allows(redis_cap, PolicyResource::Workspace, legacy_min_role)
                    || (allow_manage_cap
                        && ctx.policy.allows(
                            Capability::DbConnectionsManage,
                            PolicyResource::Workspace,
                            WorkspaceRole::Admin,
                        ));
                if !ws_ok {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "insufficient permissions for database connection",
                    ));
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
    let engine_cap = match loaded.dto.db_engine {
        DbEngine::Postgres => pg_cap,
        DbEngine::Redis => redis_cap,
    };
    let target = PolicyResource::DbConnection {
        connection_id: conn_id,
        node_id: Some(loaded.dto.node_id),
        cluster_id,
    };
    let allowed = ctx.policy.allows(engine_cap, target, legacy_min_role)
        || (allow_manage_cap
            && ctx.policy.allows(
                Capability::DbConnectionsManage,
                target,
                WorkspaceRole::Admin,
            ));
    if !allowed {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "insufficient permissions for database connection",
        ));
    }
    Ok(loaded)
}

pub(crate) async fn load_db_connection_for_member(
    state: &AppState,
    ctx: &RequestAuditCtx,
    conn_id: Uuid,
    cap: Capability,
    legacy_min_role: WorkspaceRole,
) -> Result<LoadedDbConnection, AppError> {
    load_authorized_db_connection(state, ctx, conn_id, cap, cap, false, legacy_min_role).await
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
        read_only_only: req.read_only_only.unwrap_or(existing.read_only_only),
    })
}

/// `GET /api/v1/db-ops/connections` (`postgres:read` / `redis:read` / `db_connections:manage`, filtered per-connection).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn list_connections(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    query: Result<Query<ListDbConnectionsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::PostgresRead, WorkspaceRole::Viewer),
        (Capability::RedisRead, WorkspaceRole::Viewer),
        (Capability::DbConnectionsManage, WorkspaceRole::Admin),
    ])?;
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
        "SELECT {DB_CONN_COLS}, \
                (SELECT n.cluster_id FROM nodes n WHERE n.id = db_connections.node_id AND n.workspace_id = db_connections.workspace_id) AS node_cluster_id \
         FROM db_connections WHERE workspace_id = "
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
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        last_cursor_row = Some((dto.created_at, dto.id));
        let read_cap = match dto.db_engine {
            DbEngine::Postgres => Capability::PostgresRead,
            DbEngine::Redis => Capability::RedisRead,
        };
        let target = PolicyResource::DbConnection {
            connection_id: dto.id,
            node_id: Some(dto.node_id),
            cluster_id,
        };
        if ctx.policy.allows(read_cap, target, WorkspaceRole::Viewer)
            || ctx.policy.allows(
                Capability::DbConnectionsManage,
                target,
                WorkspaceRole::Admin,
            )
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

/// `GET /api/v1/db-ops/connections/{id}` (engine-specific read or `db_connections:manage`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn get_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::PostgresRead, WorkspaceRole::Viewer),
        (Capability::RedisRead, WorkspaceRole::Viewer),
        (Capability::DbConnectionsManage, WorkspaceRole::Admin),
    ])?;
    let loaded = load_authorized_db_connection(
        &state,
        &ctx,
        id,
        Capability::PostgresRead,
        Capability::RedisRead,
        true,
        WorkspaceRole::Viewer,
    )
    .await?;
    Ok(ok_json(&ctx.req_id, loaded.dto))
}

fn normalize_secret_ref_password_for_storage(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with("vault:") || trimmed.starts_with("env:") {
        trimmed
    } else {
        raw
    }
}

/// `POST /api/v1/db-ops/connections` (`db_connections:manage` / `admin` + Step-Up + mandatory 4-Eyes).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateDbConnectionRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DbConnectionsManage, WorkspaceRole::Admin)?;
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
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::DbConnectionsManage,
            norm.node_id,
            WorkspaceRole::Admin,
        )
        .await?;

    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_MUTATE, &norm.name)),
    )
    .await?;

    let conn_id = Uuid::new_v4();
    let (pw_enc, pw_ver) = match req.password.as_ref() {
        Some(pw) => {
            let normalized_pw = normalize_secret_ref_password_for_storage(pw.expose_secret());
            let s = state
                .crypto
                .encrypt(
                    ctx.ws.workspace_id,
                    &db_conn_password_aad(conn_id),
                    normalized_pw.as_bytes(),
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
    )
    .await?;

    let insert_sql = format!(
        "INSERT INTO db_connections \
         (id, workspace_id, node_id, name, db_engine, access_mode, container_name, host, port, \
          database_name, username, password_enc, password_key_version, tls_mode, read_only_only, created_by) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING {DB_CONN_COLS}"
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
        .bind(norm.read_only_only)
        .bind(ctx.auth.user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_unique_err)?;

    let dto = row_to_conn_dto(&row)?;
    let meta = json!({
        "name": dto.name, "node_id": dto.node_id, "db_engine": dto.db_engine,
        "access_mode": dto.access_mode, "has_password": dto.has_password,
        "read_only_only": dto.read_only_only,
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
    ctx.policy
        .require_any_scope(Capability::DbConnectionsManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    if (req.password.is_some() && req.clear_password)
        || (req.username.is_some() && req.clear_username)
        || (req.database_name.is_some() && req.clear_database_name)
    {
        return Err(bad_in(
            "cannot supply field value and clear_*=true together",
        ));
    }

    let existing = load_db_connection_for_member(
        &state,
        &ctx,
        id,
        Capability::DbConnectionsManage,
        WorkspaceRole::Admin,
    )
    .await?
    .dto;
    let pre_norm = normalize_conn_update(&existing, &req)?;
    if pre_norm.node_id != existing.node_id {
        let next_cluster =
            lookup_node_cluster_id(&state, ctx.ws.workspace_id, pre_norm.node_id).await?;
        ctx.policy.require_node(
            Capability::DbConnectionsManage,
            pre_norm.node_id,
            next_cluster,
            WorkspaceRole::Admin,
        )?;
    }

    let target_binding = id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_MUTATE, &target_binding)),
    )
    .await?;

    let (pw_update, pw_ver_update): (Option<Option<Vec<u8>>>, Option<i16>) =
        match req.password.as_ref() {
            Some(pw) => {
                let normalized_pw = normalize_secret_ref_password_for_storage(pw.expose_secret());
                let s = state
                    .crypto
                    .encrypt(
                        ctx.ws.workspace_id,
                        &db_conn_password_aad(id),
                        normalized_pw.as_bytes(),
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
    )
    .await?;

    let update_sql = format!(
        "UPDATE db_connections SET \
         node_id=$3, name=$4, access_mode=$5, container_name=$6, host=$7, port=$8, \
         database_name=$9, username=$10, \
         password_enc = CASE WHEN $11 THEN $12 ELSE password_enc END, \
         password_key_version = COALESCE($13, password_key_version), \
         tls_mode=$14, read_only_only=$15, updated_at=now() \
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
        .bind(norm.read_only_only)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_unique_err)?
        .ok_or_else(not_found)?;

    let dto = row_to_conn_dto(&row)?;
    let meta = json!({
        "name": dto.name, "node_id": dto.node_id,
        "access_mode": dto.access_mode, "has_password": dto.has_password,
        "read_only_only": dto.read_only_only,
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
    ctx.policy
        .require_any_scope(Capability::DbConnectionsManage, WorkspaceRole::Admin)?;
    let _existing = load_db_connection_for_member(
        &state,
        &ctx,
        id,
        Capability::DbConnectionsManage,
        WorkspaceRole::Admin,
    )
    .await?;
    let target_binding = id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DB_CONN_DELETE, &target_binding)),
    )
    .await?;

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
