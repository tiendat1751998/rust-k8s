//! Workspace resolution, user profile loading, and client IP extraction helpers for `auth`.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use common::{ErrorCode, UserId, WorkspaceId};
use serde::Serialize;
use sqlx::{PgPool, Row};

use crate::auth::rbac::{WorkspaceRole, X_WORKSPACE_ID_HEADER, parse_workspace_header};
use crate::error::AppError;

/// Optional remote client IP extractor supporting both TCP listeners and `oneshot` tests.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub Option<IpAddr>);

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        Ok(Self(ip))
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceSummary {
    pub id: WorkspaceId,
    pub slug: String,
    pub name: String,
    pub role: WorkspaceRole,
}

#[derive(Debug, Serialize)]
pub struct AuthUserProfile {
    pub id: UserId,
    pub email: String,
    pub display_name: String,
    pub role: WorkspaceRole,
    pub workspace_id: WorkspaceId,
    pub totp_enabled: bool,
    pub is_superadmin: bool,
    pub workspaces: Vec<WorkspaceSummary>,
}

pub(crate) async fn resolve_user_workspace(
    pool: &PgPool,
    headers: &HeaderMap,
    user_id: UserId,
    is_superadmin: bool,
) -> Result<(WorkspaceId, WorkspaceRole), AppError> {
    let has_header = headers
        .get(&X_WORKSPACE_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.trim().is_empty());

    if has_header {
        let ws_id = parse_workspace_header(headers)?;
        let role_opt: Option<String> = sqlx::query_scalar(
            "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
        )
        .bind(ws_id.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        if let Some(raw_role) = role_opt {
            return Ok((ws_id, WorkspaceRole::from_db_str(&raw_role)?));
        }
        if is_superadmin {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)")
                    .bind(ws_id.as_uuid())
                    .fetch_one(pool)
                    .await?;
            if exists {
                return Ok((ws_id, WorkspaceRole::Admin));
            }
        }
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "user is not a member of the requested workspace",
        ));
    }

    let default_ws = WorkspaceId::default_workspace();
    if let Some(raw_role) = sqlx::query_scalar::<_, String>(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(default_ws.as_uuid())
    .bind(user_id.as_uuid())
    .fetch_optional(pool)
    .await?
    {
        return Ok((default_ws, WorkspaceRole::from_db_str(&raw_role)?));
    }

    if let Some(row) = sqlx::query(
        "SELECT workspace_id, role FROM workspace_members \
         WHERE user_id = $1 ORDER BY created_at ASC, workspace_id ASC LIMIT 1",
    )
    .bind(user_id.as_uuid())
    .fetch_optional(pool)
    .await?
    {
        let ws_id = WorkspaceId::from_uuid(row.try_get("workspace_id")?);
        let role = WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?;
        return Ok((ws_id, role));
    }

    if is_superadmin {
        return Ok((default_ws, WorkspaceRole::Admin));
    }

    Err(AppError::new(
        ErrorCode::Forbidden,
        "user has no workspace memberships",
    ))
}

pub(crate) async fn load_user_profile(
    pool: &PgPool,
    user_id: UserId,
    active_workspace: WorkspaceId,
    active_role: WorkspaceRole,
) -> Result<AuthUserProfile, AppError> {
    let user_row = sqlx::query(
        "SELECT id, email, display_name, totp_enabled, is_superadmin FROM users WHERE id = $1",
    )
    .bind(user_id.as_uuid())
    .fetch_one(pool)
    .await?;

    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    let ws_rows = if is_superadmin {
        sqlx::query(
            "SELECT w.id, w.slug, w.name, COALESCE(wm.role, 'admin') AS role \
             FROM workspaces w \
             LEFT JOIN workspace_members wm ON wm.workspace_id = w.id AND wm.user_id = $1 \
             ORDER BY w.created_at ASC, w.id ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            "SELECT w.id, w.slug, w.name, wm.role \
             FROM workspace_members wm \
             JOIN workspaces w ON w.id = wm.workspace_id \
             WHERE wm.user_id = $1 \
             ORDER BY w.created_at ASC, w.id ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(pool)
        .await?
    };

    let mut workspaces = Vec::with_capacity(ws_rows.len());
    for r in ws_rows {
        workspaces.push(WorkspaceSummary {
            id: WorkspaceId::from_uuid(r.try_get("id")?),
            slug: r.try_get("slug")?,
            name: r.try_get("name")?,
            role: WorkspaceRole::from_db_str(&r.try_get::<String, _>("role")?)?,
        });
    }

    Ok(AuthUserProfile {
        id: UserId::from_uuid(user_row.try_get("id")?),
        email: user_row.try_get("email")?,
        display_name: user_row.try_get("display_name")?,
        role: active_role,
        workspace_id: active_workspace,
        totp_enabled: user_row.try_get("totp_enabled")?,
        is_superadmin,
        workspaces,
    })
}
