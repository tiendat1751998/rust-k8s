//! Transactional OIDC identity lookup, gated email linking, auto-provisioning, and workspace resolution.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::AppState;
use crate::auth::lockout::record_failed_auth_audit;
use crate::auth::oidc_jwks::VerifiedOidcClaims;
use crate::auth::password::hash_password;
use crate::auth::profile::resolve_user_workspace;
use crate::auth::rbac::{WorkspaceRole, generate_opaque_token};
use crate::config::OidcProviderConfig;
use crate::error::AppError;
use crate::http::middleware::RequestId;

pub(super) struct ResolvedOidcIdentity {
    pub user_id: UserId,
    pub is_superadmin: bool,
    pub totp_enabled: bool,
    pub workspace_id: WorkspaceId,
    pub active_role: WorkspaceRole,
    pub require_mfa: bool,
}

pub(super) async fn resolve_or_provision_oidc_identity(
    state: &AppState,
    req_id: &RequestId,
    ip_addr: Option<IpAddr>,
    provider: &OidcProviderConfig,
    claims: &VerifiedOidcClaims,
) -> Result<ResolvedOidcIdentity, AppError> {
    if let Some(row) = sqlx::query(
        "SELECT u.id, u.is_active, u.is_superadmin, u.totp_enabled, \
                u.failed_login_count, u.locked_until \
         FROM user_identities ui \
         JOIN users u ON u.id = ui.user_id \
         WHERE ui.issuer = $1 AND ui.subject = $2",
    )
    .bind(&claims.issuer)
    .bind(&claims.subject)
    .fetch_optional(&state.pool)
    .await?
    {
        let user_id = UserId::from_uuid(row.try_get("id")?);
        let is_superadmin: bool = row.try_get("is_superadmin")?;
        let is_active: bool = row.try_get("is_active")?;
        let totp_enabled: bool = row.try_get("totp_enabled")?;
        let failed_count: i32 = row.try_get("failed_login_count")?;
        let locked_until: Option<DateTime<Utc>> = row.try_get("locked_until")?;

        enforce_user_login_eligible(
            state,
            req_id,
            ip_addr,
            provider,
            user_id,
            is_superadmin,
            is_active,
            failed_count,
            locked_until,
        )
        .await?;

        let (workspace_id, active_role) = resolve_oidc_workspace(
            &state.pool,
            user_id,
            is_superadmin,
            provider.auto_provision_workspace_id,
        )
        .await?;
        let require_mfa = fetch_workspace_require_mfa(&state.pool, workspace_id).await?;
        return Ok(ResolvedOidcIdentity {
            user_id,
            is_superadmin,
            totp_enabled,
            workspace_id,
            active_role,
            require_mfa,
        });
    }

    let email = claims
        .email
        .as_deref()
        .filter(|_| claims.email_verified)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Forbidden,
                "OIDC identity is not linked and verified email is required",
            )
        })?;

    if let Some(user_row) = sqlx::query(
        "SELECT id, is_active, is_superadmin, totp_enabled, failed_login_count, locked_until \
         FROM users WHERE lower(email) = $1",
    )
    .bind(email)
    .fetch_optional(&state.pool)
    .await?
    {
        let user_id = UserId::from_uuid(user_row.try_get("id")?);
        let is_superadmin: bool = user_row.try_get("is_superadmin")?;
        let is_active: bool = user_row.try_get("is_active")?;
        let totp_enabled: bool = user_row.try_get("totp_enabled")?;
        let failed_count: i32 = user_row.try_get("failed_login_count")?;
        let locked_until: Option<DateTime<Utc>> = user_row.try_get("locked_until")?;

        if !provider.allow_email_linking {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "OIDC email auto-linking is disabled for this provider",
            ));
        }
        if is_superadmin {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "superadmin accounts cannot be auto-linked via OIDC email",
            ));
        }
        enforce_user_login_eligible(
            state,
            req_id,
            ip_addr,
            provider,
            user_id,
            is_superadmin,
            is_active,
            failed_count,
            locked_until,
        )
        .await?;

        let mut tx = state.pool.begin().await?;
        let (workspace_id, active_role) = resolve_oidc_workspace_in_tx(
            &mut tx,
            user_id,
            false,
            provider.auto_provision_workspace_id,
        )
        .await?;
        let require_mfa = fetch_workspace_require_mfa(&mut *tx, workspace_id).await?;
        insert_oidc_identity_after_ws(&mut tx, user_id, claims, email).await?;
        tx.commit().await?;

        return Ok(ResolvedOidcIdentity {
            user_id,
            is_superadmin: false,
            totp_enabled,
            workspace_id,
            active_role,
            require_mfa,
        });
    }

    provision_new_oidc_user(state, provider, claims, email).await
}

async fn provision_new_oidc_user(
    state: &AppState,
    provider: &OidcProviderConfig,
    claims: &VerifiedOidcClaims,
    email: &str,
) -> Result<ResolvedOidcIdentity, AppError> {
    let ws_id = provider.auto_provision_workspace_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::Forbidden,
            "user account not found and OIDC auto-provisioning is disabled",
        )
    })?;
    let placeholder_pw = format!("OidcAuto_{}_Z9!", generate_opaque_token("k_"));
    let pw_hash = hash_password(&placeholder_pw).await?;

    let mut tx = state.pool.begin().await?;
    let require_mfa: Option<bool> = sqlx::query_scalar(
        "SELECT COALESCE((settings->>'require_mfa')::boolean, false) \
         FROM workspaces WHERE id = $1",
    )
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(require_mfa) = require_mfa else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "OIDC auto_provision_workspace_id does not exist",
        ));
    };

    let user_id = UserId::new_v4();
    let display_name = claims.display_name.as_deref().unwrap_or(email);
    sqlx::query(
        "INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) \
         VALUES ($1, $2, $3, $4, false, true)",
    )
    .bind(user_id.as_uuid())
    .bind(email)
    .bind(display_name)
    .bind(&pw_hash)
    .execute(&mut *tx)
    .await?;
    sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
        .bind(ws_id.to_string())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role) \
         VALUES ($1, $2, 'viewer') ON CONFLICT DO NOTHING",
    )
    .bind(ws_id.as_uuid())
    .bind(user_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let (resolved_ws, active_role) =
        resolve_oidc_workspace_in_tx(&mut tx, user_id, false, Some(ws_id)).await?;
    insert_oidc_identity_after_ws(&mut tx, user_id, claims, email).await?;
    tx.commit().await?;

    Ok(ResolvedOidcIdentity {
        user_id,
        is_superadmin: false,
        totp_enabled: false,
        workspace_id: resolved_ws,
        active_role,
        require_mfa,
    })
}

async fn insert_oidc_identity_after_ws(
    tx: &mut PgConnection,
    user_id: UserId,
    claims: &VerifiedOidcClaims,
    email: &str,
) -> Result<(), AppError> {
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO user_identities (id, user_id, issuer, subject, email) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (issuer, subject) DO NOTHING \
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.as_uuid())
    .bind(&claims.issuer)
    .bind(&claims.subject)
    .bind(email)
    .fetch_optional(&mut *tx)
    .await?;

    if inserted.is_none() {
        let existing_uid: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM user_identities WHERE issuer = $1 AND subject = $2",
        )
        .bind(&claims.issuer)
        .bind(&claims.subject)
        .fetch_optional(&mut *tx)
        .await?;
        if existing_uid.map(UserId::from_uuid) != Some(user_id) {
            return Err(AppError::new(
                ErrorCode::Conflict,
                "OIDC identity is already linked to another user",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn enforce_user_login_eligible(
    state: &AppState,
    req_id: &RequestId,
    ip_addr: Option<IpAddr>,
    provider: &OidcProviderConfig,
    user_id: UserId,
    is_superadmin: bool,
    is_active: bool,
    failed_count: i32,
    locked_until: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    if !is_active {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "user account is inactive",
        ));
    }
    let now = Utc::now();
    if locked_until.is_some_and(|until| until > now) {
        let max_lockout_secs = state.config.auth.lockout_duration_secs.max(1);
        let retry_secs = locked_until
            .map(|until| (until - now).num_seconds().clamp(1, max_lockout_secs) as u64)
            .unwrap_or(max_lockout_secs as u64);
        record_failed_auth_audit(
            &state.pool,
            state.audit_chain_key.as_bytes(),
            user_id,
            is_superadmin,
            provider.auto_provision_workspace_id,
            req_id.as_uuid(),
            ip_addr,
            "auth.login.failed",
            serde_json::json!({
                "reason": "account_locked",
                "failed_count": failed_count,
                "provider": provider.slug,
            }),
        )
        .await?;
        return Err(AppError::rate_limited(retry_secs));
    }
    Ok(())
}

async fn resolve_oidc_workspace(
    pool: &PgPool,
    user_id: UserId,
    is_superadmin: bool,
    preferred_ws: Option<WorkspaceId>,
) -> Result<(WorkspaceId, WorkspaceRole), AppError> {
    if let Some(pref) = preferred_ws
        && let Ok(res) = resolve_user_workspace(pool, user_id, is_superadmin, Some(pref)).await
    {
        return Ok(res);
    }
    resolve_user_workspace(pool, user_id, is_superadmin, None).await
}

async fn resolve_oidc_workspace_in_tx(
    conn: &mut PgConnection,
    user_id: UserId,
    is_superadmin: bool,
    preferred_ws: Option<WorkspaceId>,
) -> Result<(WorkspaceId, WorkspaceRole), AppError> {
    if let Some(pref) = preferred_ws {
        let role_opt: Option<String> = sqlx::query_scalar(
            "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
        )
        .bind(pref.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(raw_role) = role_opt {
            return Ok((pref, WorkspaceRole::from_db_str(&raw_role)?));
        }
        if is_superadmin {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
                    .bind(pref.as_uuid())
                    .fetch_one(&mut *conn)
                    .await?;
            if exists {
                return Ok((pref, WorkspaceRole::Admin));
            }
        }
    }

    if let Some(row) = sqlx::query(
        "SELECT workspace_id, role FROM workspace_members \
         WHERE user_id = $1 ORDER BY created_at ASC, workspace_id ASC LIMIT 1",
    )
    .bind(user_id.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    {
        let ws_id = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
        let role = WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?;
        return Ok((ws_id, role));
    }

    Err(AppError::new(
        ErrorCode::Forbidden,
        "user has no workspace memberships",
    ))
}

async fn fetch_workspace_require_mfa<'e, E>(
    executor: E,
    workspace_id: WorkspaceId,
) -> Result<bool, AppError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let require_mfa: bool = sqlx::query_scalar(
        "SELECT COALESCE((settings->>'require_mfa')::boolean, false) FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id.as_uuid())
    .fetch_one(executor)
    .await?;
    Ok(require_mfa)
}
