//! Account lockout counters (`>= 5` failures -> `15m`) and `auth.{login,mfa}.failed` audit events.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use common::{UserId, WorkspaceId};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

/// Atomically reserved login attempt slot returned before Argon2id password verification.
pub(crate) struct ReservedLoginAttempt {
    pub password_hash: String,
    pub totp_enabled: bool,
    pub is_superadmin: bool,
    pub failed_login_count: i32,
    pub locked_until: Option<DateTime<Utc>>,
}

/// Atomically consumes a login attempt slot BEFORE Argon2id runs, preventing concurrent bursts
/// from executing more than `threshold` expensive hashes before lockout engages.
pub(crate) async fn reserve_login_attempt(
    pool: &PgPool,
    user_id: UserId,
    threshold: i32,
    duration_secs: i64,
) -> Result<Option<ReservedLoginAttempt>, AppError> {
    let row = sqlx::query(
        "UPDATE users \
         SET failed_login_count = CASE \
               WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 \
               ELSE failed_login_count + 1 \
             END, \
             locked_until = CASE \
               WHEN (CASE WHEN locked_until IS NOT NULL AND locked_until <= now() \
                          THEN 1 ELSE failed_login_count + 1 END) >= $2 \
               THEN now() + make_interval(secs => $3::double precision) \
               ELSE NULL \
             END, \
             updated_at = now() \
         WHERE id = $1 \
           AND is_active = true \
           AND ( \
             (locked_until IS NOT NULL AND locked_until <= now()) \
             OR (locked_until IS NULL AND failed_login_count < $2) \
           ) \
         RETURNING password_hash, totp_enabled, is_superadmin, failed_login_count, locked_until",
    )
    .bind(user_id.as_uuid())
    .bind(threshold.max(1))
    .bind(duration_secs.max(1) as f64)
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    Ok(Some(ReservedLoginAttempt {
        password_hash: r.try_get("password_hash")?,
        totp_enabled: r.try_get("totp_enabled")?,
        is_superadmin: r.try_get("is_superadmin")?,
        failed_login_count: r.try_get("failed_login_count")?,
        locked_until: r.try_get("locked_until")?,
    }))
}

/// Clears `failed_login_count` and `locked_until` after successful authentication.
pub(crate) async fn reset_failed_login_attempts(
    pool: &PgPool,
    user_id: UserId,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE users \
         SET failed_login_count = 0, locked_until = NULL, updated_at = now() \
         WHERE id = $1 AND (failed_login_count <> 0 OR locked_until IS NOT NULL)",
    )
    .bind(user_id.as_uuid())
    .execute(pool)
    .await?;
    Ok(())
}

/// Persists `auth.login.failed` or `auth.mfa.failed` into `audit_events` when a workspace exists.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_failed_auth_audit(
    pool: &PgPool,
    audit_chain_key: &[u8; 32],
    user_id: UserId,
    is_superadmin: bool,
    explicit_ws: Option<WorkspaceId>,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    action: &'static str,
    metadata: serde_json::Value,
) -> Result<(), AppError> {
    let ws_id = resolve_audit_workspace(pool, user_id, is_superadmin, explicit_ws).await?;
    let Some(workspace_id) = ws_id else {
        return Ok(());
    };
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    record_audit_event(
        &mut tx,
        audit_chain_key,
        AuditEventInsert {
            workspace_id,
            actor_user_id: Some(user_id),
            request_id,
            step_up: false,
            action,
            target_type: "user",
            target_id: &user_id.to_string(),
            metadata,
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn resolve_audit_workspace(
    pool: &PgPool,
    user_id: UserId,
    is_superadmin: bool,
    explicit_ws: Option<WorkspaceId>,
) -> Result<Option<WorkspaceId>, AppError> {
    if let Some(ws_id) = explicit_ws {
        let is_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2)",
        )
        .bind(ws_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_one(pool)
        .await?;
        if is_member {
            return Ok(Some(ws_id));
        }
        if is_superadmin {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
                    .bind(ws_id.as_uuid())
                    .fetch_one(pool)
                    .await?;
            if exists {
                return Ok(Some(ws_id));
            }
        }
    }

    let first_member: Option<Uuid> = sqlx::query_scalar(
        "SELECT workspace_id FROM workspace_members \
         WHERE user_id = $1 ORDER BY created_at ASC, workspace_id ASC LIMIT 1",
    )
    .bind(user_id.as_uuid())
    .fetch_optional(pool)
    .await?;
    if let Some(id) = first_member {
        return Ok(Some(WorkspaceId::from_uuid(id)));
    }
    if is_superadmin {
        let first_ws: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM workspaces ORDER BY created_at ASC, id ASC LIMIT 1")
                .fetch_optional(pool)
                .await?;
        return Ok(first_ws.map(WorkspaceId::from_uuid));
    }
    Ok(None)
}
