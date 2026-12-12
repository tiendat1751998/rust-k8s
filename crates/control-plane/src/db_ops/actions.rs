//! Live DB inspect and strictly read-only PG/Redis query handlers (`long_ops_router`).

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, DbConnectionCredentials, DbConnectionStatus, DbEngine,
    DbInspectRequest, DbQueryRequest, ErrorCode, WorkspaceId, validate_pg_readonly_sql,
    validate_redis_readonly_command,
};
use secrecy::SecretString;
use serde_json::json;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{
    DbQueryHttpRequest, LoadedDbConnection, db_conn_password_aad, db_status_as_str, scrub_db_text,
};

const MAX_CONN_LAST_ERROR_BYTES: usize = 2_048;

pub(crate) async fn decrypt_connection_credentials(
    state: &AppState,
    loaded: &LoadedDbConnection,
) -> Result<DbConnectionCredentials, AppError> {
    let password = match loaded.password_enc.as_deref() {
        Some(blob) => {
            let raw = state
                .crypto
                .decrypt(
                    loaded.dto.workspace_id,
                    &db_conn_password_aad(loaded.dto.id),
                    blob,
                )
                .await?;
            let mut bytes = raw.to_vec();
            let text = String::from_utf8(std::mem::take(&mut bytes)).map_err(|_| {
                AppError::new(
                    ErrorCode::InternalError,
                    "decrypted database connection password is not UTF-8",
                )
            })?;
            Some(SecretString::from(text))
        }
        None => None,
    };
    let creds = DbConnectionCredentials {
        username: loaded.dto.username.clone(),
        password,
    };
    creds.validate()?;
    Ok(creds)
}

async fn update_connection_health_status(
    state: &AppState,
    ws_id: WorkspaceId,
    conn_id: Uuid,
    status: DbConnectionStatus,
    last_error: Option<&str>,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    sqlx::query(
        "UPDATE db_connections \
         SET last_inspected_at = now(), last_status = $3, last_error = $4, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(conn_id)
    .bind(ws_id.as_uuid())
    .bind(db_status_as_str(status))
    .bind(last_error)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `POST /api/v1/db-ops/connections/{id}/inspect` (`viewer+`, `MemberRbacScope`, `long_ops_router`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn inspect_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::PostgresRead, WorkspaceRole::Viewer),
        (Capability::RedisRead, WorkspaceRole::Viewer),
    ])?;
    let loaded = super::connections::load_authorized_db_connection(
        &state,
        &ctx,
        id,
        Capability::PostgresRead,
        Capability::RedisRead,
        false,
        WorkspaceRole::Viewer,
    )
    .await?;
    let target = loaded.to_target_spec()?;
    let credentials = decrypt_connection_credentials(&state, &loaded).await?;
    let pw_ref = credentials.password.clone();

    let cmd = AgentCommand::DbInspect(Box::new(DbInspectRequest {
        target,
        credentials,
    }));
    cmd.validate()?;

    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            loaded.dto.node_id,
            cmd,
            state.config.timings.db_ops_inspect_timeout,
        )
        .await;

    if let Ok(AgentResponse::DbInspectResult(mut snap)) = rpc_res {
        for q in &mut snap.pg_active_queries {
            q.query_preview = scrub_db_text(&q.query_preview, pw_ref.as_ref(), 512);
        }
        update_connection_health_status(&state, ctx.ws.workspace_id, id, snap.status, None).await?;
        return Ok(ok_json(&ctx.req_id, *snap));
    }

    let (code, safe_msg) = match rpc_res {
        Ok(AgentResponse::Error { code, message }) => (
            code,
            scrub_db_text(&message, pw_ref.as_ref(), MAX_CONN_LAST_ERROR_BYTES),
        ),
        Ok(other) => {
            tracing::warn!(?other, "unexpected agent response for DbInspect");
            (
                ErrorCode::AgentUnreachable,
                "unexpected response payload returned by edge agent".to_owned(),
            )
        }
        Err(err) => (
            err.code(),
            scrub_db_text(err.message(), pw_ref.as_ref(), MAX_CONN_LAST_ERROR_BYTES),
        ),
    };
    update_connection_health_status(
        &state,
        ctx.ws.workspace_id,
        id,
        DbConnectionStatus::Unreachable,
        Some(&safe_msg),
    )
    .await?;
    Err(AppError::new(code, safe_msg))
}

/// `POST /api/v1/db-ops/connections/{id}/query` (`operator+`, pre-validated read-only SQL/Redis).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, conn_id = %id))]
pub async fn query_connection(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<DbQueryHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::PostgresRead, WorkspaceRole::Operator),
        (Capability::RedisRead, WorkspaceRole::Operator),
    ])?;
    let req = map_json_rejection(payload)?;
    let loaded = super::connections::load_authorized_db_connection(
        &state,
        &ctx,
        id,
        Capability::PostgresRead,
        Capability::RedisRead,
        false,
        WorkspaceRole::Operator,
    )
    .await?;
    let target = loaded.to_target_spec()?;

    let (cleaned_sql, redis_cmd, audit_summary) = match loaded.dto.db_engine {
        DbEngine::Postgres => {
            if req.redis_command.is_some() || !req.redis_args.is_empty() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "postgres query forbids redis_command and redis_args",
                ));
            }
            let raw_sql = req.sql.as_deref().ok_or_else(|| {
                AppError::new(ErrorCode::InvalidInput, "postgres query requires 'sql'")
            })?;
            let validated = validate_pg_readonly_sql(raw_sql)?;
            let summary = json!({
                "sql_bytes": validated.cleaned_sql.len(),
                "wrappable_in_subquery": validated.wrappable_in_subquery,
            });
            (Some(validated.cleaned_sql), None, summary)
        }
        DbEngine::Redis => {
            if req.sql.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "redis query forbids 'sql'",
                ));
            }
            let cmd = req.redis_command.ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "redis query requires 'redis_command'",
                )
            })?;
            validate_redis_readonly_command(cmd, &req.redis_args)?;
            let summary = json!({ "redis_command": cmd, "arg_count": req.redis_args.len() });
            (None, Some(cmd), summary)
        }
    };

    let credentials = decrypt_connection_credentials(&state, &loaded).await?;
    let pw_ref = credentials.password.clone();
    let cmd = AgentCommand::DbQuery(Box::new(DbQueryRequest {
        target,
        credentials,
        sql: cleaned_sql,
        redis_command: redis_cmd,
        redis_args: req.redis_args,
    }));
    cmd.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            loaded.dto.node_id,
            cmd,
            state.config.timings.db_ops_query_timeout,
        )
        .await
        .map_err(|e| AppError::new(e.code(), scrub_db_text(e.message(), pw_ref.as_ref(), 2048)))?;

    let mut output = match resp {
        AgentResponse::DbQueryResult(o) => o,
        AgentResponse::Error { code, message } => {
            return Err(AppError::new(
                code,
                scrub_db_text(&message, pw_ref.as_ref(), 2048),
            ));
        }
        other => {
            tracing::warn!(?other, "unexpected agent response for DbQuery");
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "unexpected response payload returned by edge agent",
            ));
        }
    };
    if let Some(ref raw) = output.raw_output {
        output.raw_output = Some(scrub_db_text(
            raw,
            pw_ref.as_ref(),
            common::MAX_DB_QUERY_OUTPUT_BYTES,
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "db_ops.query.executed",
            target_type: "db_connection",
            target_id: &id.to_string(),
            metadata: json!({
                "name": loaded.dto.name,
                "node_id": loaded.dto.node_id,
                "db_engine": loaded.dto.db_engine,
                "row_count": output.row_count,
                "truncated": output.truncated,
                "duration_ms": output.duration_ms,
                "query": audit_summary,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(&ctx.req_id, output))
}
