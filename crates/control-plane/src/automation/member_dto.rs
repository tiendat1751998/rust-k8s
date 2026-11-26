//! Request/response DTOs for `/api/v1/workspaces/members*`.

use std::net::IpAddr;

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::request::Parts;
use chrono::{DateTime, Utc};
use common::{UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::AppState;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::middleware::RequestId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMemberDto {
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub email: String,
    pub display_name: String,
    pub role: WorkspaceRole,
    pub totp_enabled: bool,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListMembersQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddWorkspaceMemberRequest {
    #[serde(default)]
    pub user_id: Option<UserId>,
    #[serde(default)]
    pub email: Option<String>,
    pub role: WorkspaceRole,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceMemberUpdate {
    pub role: WorkspaceRole,
}

pub(crate) fn map_member_row(
    row: &sqlx::postgres::PgRow,
    workspace_id: WorkspaceId,
) -> Result<WorkspaceMemberDto, AppError> {
    Ok(WorkspaceMemberDto {
        workspace_id,
        user_id: UserId::from_uuid(row.try_get("user_id")?),
        email: row.try_get("email")?,
        display_name: row.try_get("display_name")?,
        role: WorkspaceRole::from_db_str(&row.try_get::<String, _>("role")?)?,
        totp_enabled: row.try_get("totp_enabled")?,
        is_active: row.try_get("is_active")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Bundled request identity, workspace context, headers, request ID, and client IP for member handlers.
pub struct MemberAuditCtx {
    pub req_id: RequestId,
    pub ip_addr: Option<IpAddr>,
    pub auth: AuthUser,
    pub ws: WorkspaceContext,
    pub headers: HeaderMap,
}

impl FromRequestParts<AppState> for MemberAuditCtx {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let req_id = RequestId::from_request_parts(parts, state).await?;
        let ClientIp(ip_addr) = ClientIp::from_request_parts(parts, state).await?;
        let auth = AuthUser::from_request_parts(parts, state).await?;
        let ws = WorkspaceContext::from_request_parts(parts, state).await?;
        Ok(Self {
            req_id,
            ip_addr,
            auth,
            ws,
            headers: parts.headers.clone(),
        })
    }
}
