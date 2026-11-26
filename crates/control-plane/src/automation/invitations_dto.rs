//! Request/response DTOs and token helpers for workspace invitations.

use core::fmt;

use chrono::{DateTime, Utc};
use common::{ErrorCode, UserId, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;

const INVITE_TOKEN_PREFIX: &str = "k8si_";
const INVITE_SECRET_HEX_LEN: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteMemberRequest {
    pub email: String,
    pub role: WorkspaceRole,
    #[serde(default)]
    pub expires_in_secs: Option<i64>,
}

/// Uniform `202 Accepted` response returned without querying `users` or leaking cross-tenant PII.
#[derive(Clone, Serialize)]
pub struct InviteMemberResponse {
    pub invited: bool,
    pub invitation_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub role: WorkspaceRole,
    pub expires_at: DateTime<Utc>,
    pub token: String,
}

impl fmt::Debug for InviteMemberResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteMemberResponse")
            .field("invited", &self.invited)
            .field("invitation_id", &self.invitation_id)
            .field("workspace_id", &self.workspace_id)
            .field("role", &self.role)
            .field("expires_at", &self.expires_at)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvitationRequest {
    pub token: SecretString,
}

impl fmt::Debug for AcceptInvitationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInvitationRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct AcceptInvitationResponse {
    pub accepted: bool,
    pub workspace_id: WorkspaceId,
    pub user_id: UserId,
    pub role: WorkspaceRole,
}

pub(crate) fn generate_invite_token(workspace_id: WorkspaceId) -> String {
    let mut secret_bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut secret_bytes);
    format!(
        "{INVITE_TOKEN_PREFIX}{}_{}",
        workspace_id.as_uuid(),
        hex::encode(secret_bytes)
    )
}

pub(crate) fn parse_invite_token(raw: &str) -> Option<(WorkspaceId, [u8; 32])> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix(INVITE_TOKEN_PREFIX)?;
    let (ws_str, hex_secret) = rest.split_once('_')?;
    if ws_str.len() != 36 || hex_secret.len() != INVITE_SECRET_HEX_LEN {
        return None;
    }
    if !hex_secret
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let workspace_id = ws_str.parse::<WorkspaceId>().ok()?;
    let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
    Some((workspace_id, digest))
}

pub(crate) fn normalize_invite_email(raw: &str) -> Result<String, AppError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 254
        || !normalized.contains('@')
        || normalized
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invite email must be a valid email address",
        ));
    }
    Ok(normalized)
}
