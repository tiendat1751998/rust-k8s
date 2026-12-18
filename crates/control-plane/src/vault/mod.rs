//! Stage 10 Zero-SSH Control-Plane Encrypted Secret Vault (`/api/v1/vault/secrets*`).
//!
//! Plaintext secrets are encrypted at rest with workspace-bound AES-256-GCM AAD
//! (`vault_secret:<workspace_id>:<secret_id>`), NEVER returned by REST APIs, and delivered
//! strictly on demand to edge agents via per-RPC ephemeral X25519 sealing in `TunnelRpcSigner`.

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;
use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, put};
use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, DomainError, ErrorCode, InStreamRedactor,
    MAX_SEALED_SECRET_PLAINTEXT_BYTES, NodeId, UserId, WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use url::Url;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{FourEyesGate, GovernedMutationSpec, GovernedMutationTx};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::tunnel_rpc_auth::vault_secret_aad;
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_VAULT_SECRET_NAME_LEN: usize = 128;
const MAX_VAULT_ROTATION_DESC_LEN: usize = 512;
const MAX_VAULT_LIST_LIMIT: i64 = 200;

/// Closed secret kind enum matching `vault_secrets.secret_kind` PostgreSQL CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultSecretKind {
    PostgresDsn,
    RedisUrl,
    S3AccessSecret,
    BearerToken,
    GenericSecret,
}

impl VaultSecretKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostgresDsn => "postgres_dsn",
            Self::RedisUrl => "redis_url",
            Self::S3AccessSecret => "s3_access_secret",
            Self::BearerToken => "bearer_token",
            Self::GenericSecret => "generic_secret",
        }
    }
}

impl fmt::Display for VaultSecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VaultSecretKind {
    type Err = DomainError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "postgres_dsn" => Ok(Self::PostgresDsn),
            "redis_url" => Ok(Self::RedisUrl),
            "s3_access_secret" => Ok(Self::S3AccessSecret),
            "bearer_token" => Ok(Self::BearerToken),
            "generic_secret" => Ok(Self::GenericSecret),
            other => Err(DomainError::InvalidInput(format!(
                "invalid vault secret_kind '{other}'"
            ))),
        }
    }
}

/// Sanitized metadata DTO returned by `GET/POST /api/v1/vault/secrets` (NEVER contains plaintext or ciphertext).
#[derive(Debug, Clone, Serialize)]
pub struct VaultSecretMetadataDto {
    pub id: Uuid,
    pub secret_ref: String,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub secret_kind: VaultSecretKind,
    pub scoped_node_id: Option<NodeId>,
    pub key_version: i16,
    pub secret_hint: String,
    pub created_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub rotated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateVaultSecretRequest {
    pub secret_value: SecretString,
    #[serde(default)]
    pub description: Option<String>,
}

impl fmt::Debug for RotateVaultSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateVaultSecretRequest")
            .field("has_description", &self.description.is_some())
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVaultSecretRequest {
    pub name: String,
    pub secret_kind: VaultSecretKind,
    pub secret_value: SecretString,
    #[serde(default)]
    pub scoped_node_id: Option<NodeId>,
}

impl fmt::Debug for CreateVaultSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateVaultSecretRequest")
            .field("name", &self.name)
            .field("secret_kind", &self.secret_kind)
            .field("scoped_node_id", &self.scoped_node_id)
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

/// Computes a strictly masked display hint (`<= 64` bytes) that NEVER exposes passwords or secret tokens.
pub fn compute_secret_hint(kind: VaultSecretKind, plaintext: &str) -> String {
    let trimmed = plaintext.trim();
    match kind {
        VaultSecretKind::PostgresDsn | VaultSecretKind::RedisUrl => {
            if let Ok(parsed) = Url::parse(trimmed)
                && let Some(host) = parsed.host_str()
            {
                let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                let path_part = parsed.path();
                let safe_path = if path_part == "/" { "" } else { path_part };
                let candidate = format!("{}://***@{host}{port_part}{safe_path}", parsed.scheme());
                return truncate_hint(&candidate, 64);
            }
            "***".to_owned()
        }
        VaultSecretKind::S3AccessSecret
        | VaultSecretKind::BearerToken
        | VaultSecretKind::GenericSecret => {
            let chars: Vec<char> = trimmed.chars().collect();
            if chars.len() >= 16 {
                let tail: String = chars[chars.len() - 4..].iter().collect();
                format!("***{tail}")
            } else {
                "***".to_owned()
            }
        }
    }
}

fn truncate_hint(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

fn validate_secret_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_VAULT_SECRET_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "vault secret name must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn map_vault_row(row: &sqlx::postgres::PgRow) -> Result<VaultSecretMetadataDto, AppError> {
    let id: Uuid = row.try_get("id")?;
    let secret_kind: VaultSecretKind = row.try_get::<String, _>("secret_kind")?.parse()?;
    Ok(VaultSecretMetadataDto {
        id,
        secret_ref: format!("vault:{id}"),
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        secret_kind,
        scoped_node_id: row
            .try_get::<Option<Uuid>, _>("scoped_node_id")?
            .map(NodeId::from_uuid),
        key_version: row.try_get("key_version")?,
        secret_hint: row.try_get("secret_hint")?,
        created_by: row
            .try_get::<Option<Uuid>, _>("created_by")?
            .map(UserId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        rotated_at: row.try_get("rotated_at")?,
    })
}

fn validate_optional_rotation_description(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().count() > MAX_VAULT_ROTATION_DESC_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "rotation description must be 1..=512 printable characters",
        ));
    }
    Ok(Some(InStreamRedactor::redact_str(trimmed)))
}

fn map_vault_unique_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a vault secret with this name already exists in the workspace",
        );
    }
    AppError::from(err)
}

/// `GET /api/v1/vault/secrets` — Lists workspace vault secret metadata & masked hints ONLY.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_vault_secrets(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_of_scopes(&[
        (Capability::SettingsManage, WorkspaceRole::Admin),
        (Capability::BackupsWrite, WorkspaceRole::Admin),
        (Capability::DbConnectionsManage, WorkspaceRole::Admin),
    ])?;

    let has_unrestricted_settings =
        policy.has_unrestricted_node_access(Capability::SettingsManage, WorkspaceRole::Admin);
    let allows_ws_wide = policy.allowed_cluster_ids().is_none()
        && (policy.allows(
            Capability::SettingsManage,
            PolicyResource::Workspace,
            WorkspaceRole::Admin,
        ) || policy.allows(
            Capability::BackupsWrite,
            PolicyResource::Workspace,
            WorkspaceRole::Admin,
        ) || policy.allows(
            Capability::DbConnectionsManage,
            PolicyResource::Workspace,
            WorkspaceRole::Admin,
        ));

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, workspace_id, name, secret_kind, scoped_node_id, key_version, \
                secret_hint, created_by, created_at, updated_at, rotated_at \
         FROM vault_secrets \
         WHERE workspace_id = $1 \
         ORDER BY name ASC, id ASC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_VAULT_LIST_LIMIT)
    .fetch_all(&mut *tx)
    .await?;

    let mut node_clusters: HashMap<Uuid, Option<ClusterId>> = HashMap::new();
    if !has_unrestricted_settings {
        let scoped_ids: Vec<Uuid> = rows
            .iter()
            .filter_map(|r| {
                r.try_get::<Option<Uuid>, _>("scoped_node_id")
                    .ok()
                    .flatten()
            })
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        if !scoped_ids.is_empty() {
            let node_rows = sqlx::query(
                "SELECT id, cluster_id FROM nodes WHERE workspace_id = $1 AND id = ANY($2)",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(&scoped_ids)
            .fetch_all(&mut *tx)
            .await?;
            for nr in node_rows {
                let nid: Uuid = nr.try_get("id")?;
                let cid = nr
                    .try_get::<Option<Uuid>, _>("cluster_id")?
                    .map(ClusterId::from_uuid);
                node_clusters.insert(nid, cid);
            }
        }
    }
    tx.commit().await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let dto = map_vault_row(&row)?;
        if has_unrestricted_settings {
            items.push(dto);
            continue;
        }
        let allowed = match dto.scoped_node_id {
            None => allows_ws_wide,
            Some(node_id) => {
                let cluster_id = node_clusters.get(&node_id.as_uuid()).copied().flatten();
                let res = PolicyResource::Node {
                    node_id,
                    cluster_id,
                };
                policy.allows(Capability::SettingsManage, res, WorkspaceRole::Admin)
                    || policy.allows(Capability::BackupsWrite, res, WorkspaceRole::Admin)
                    || policy.allows(Capability::DbConnectionsManage, res, WorkspaceRole::Admin)
            }
        };
        if allowed {
            items.push(dto);
        }
    }
    Ok(ok_json(&req_id, items))
}

/// `POST /api/v1/vault/secrets` (`admin` + `settings:manage` + Step-Up `vault.secret.create`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_vault_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateVaultSecretRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let req = map_json_rejection(payload)?;

    match req.scoped_node_id {
        Some(scoped_node) => {
            ctx.policy
                .require_node_lookup(
                    &state,
                    Capability::SettingsManage,
                    scoped_node,
                    WorkspaceRole::Admin,
                )
                .await?;
        }
        None if ctx.policy.allowed_cluster_ids().is_some() => {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "cluster-scoped admin cannot create workspace-wide vault secrets",
            ));
        }
        None => {}
    }

    let clean_name = validate_secret_name(&req.name)?;
    let raw_secret = req.secret_value.expose_secret();
    if raw_secret.is_empty() || raw_secret.len() > MAX_SEALED_SECRET_PLAINTEXT_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("secret_value must be 1..={MAX_SEALED_SECRET_PLAINTEXT_BYTES} UTF-8 bytes"),
        ));
    }

    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("vault.secret.create", &clean_name)),
    )
    .await?;

    let secret_id = Uuid::new_v4();
    let secret_hint = compute_secret_hint(req.secret_kind, raw_secret);
    let aad = vault_secret_aad(ctx.ws.workspace_id, secret_id);
    let sealed = state
        .crypto
        .encrypt(ctx.ws.workspace_id, &aad, raw_secret.as_bytes())
        .await?;

    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: "vault.secret.create",
            target_binding: &clean_name,
            four_eyes: FourEyesGate::None,
        },
    )
    .await?;

    if let Some(scoped_node) = req.scoped_node_id {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
        )
        .bind(scoped_node.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_one(&mut **gov.tx_mut())
        .await?;
        if !exists {
            return Err(AppError::new(
                ErrorCode::NotFound,
                "scoped_node_id not found in workspace",
            ));
        }
    }

    let row = sqlx::query(
        "INSERT INTO vault_secrets \
         (id, workspace_id, name, secret_kind, scoped_node_id, ciphertext, key_version, secret_hint, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         RETURNING id, workspace_id, name, secret_kind, scoped_node_id, key_version, \
                   secret_hint, created_by, created_at, updated_at, rotated_at",
    )
    .bind(secret_id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&clean_name)
    .bind(req.secret_kind.as_str())
    .bind(req.scoped_node_id.map(|n| n.as_uuid()))
    .bind(sealed.ciphertext.as_slice())
    .bind(sealed.key_version)
    .bind(&secret_hint)
    .bind(ctx.auth.user_id.as_uuid())
    .fetch_one(&mut **gov.tx_mut())
    .await
    .map_err(map_vault_unique_err)?;

    let dto = map_vault_row(&row)?;
    gov.commit_with_audit(
        "vault.secret.created",
        "vault_secret",
        &dto.id.to_string(),
        json!({
            "name": dto.name,
            "secret_kind": dto.secret_kind,
            "scoped_node_id": dto.scoped_node_id,
            "key_version": dto.key_version,
        }),
    )
    .await?;

    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `DELETE /api/v1/vault/secrets/{id}` (`admin` + `settings:manage` + Step-Up `vault.secret.delete`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, secret_id = %id))]
pub async fn delete_vault_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let id_str = id.to_string();

    // Enforce R/W horizontal scope parity before Step-Up consumption or deletion.
    {
        let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let target_row = sqlx::query(
            "SELECT vs.scoped_node_id, n.cluster_id \
             FROM vault_secrets vs \
             LEFT JOIN nodes n ON n.id = vs.scoped_node_id AND n.workspace_id = vs.workspace_id \
             WHERE vs.id = $1 AND vs.workspace_id = $2",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *read_tx)
        .await?;
        read_tx.commit().await?;
        if let Some(row) = target_row {
            let scoped_node = row
                .try_get::<Option<Uuid>, _>("scoped_node_id")?
                .map(NodeId::from_uuid);
            let cluster_id = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            match scoped_node {
                Some(nid) => {
                    ctx.policy.require_node(
                        Capability::SettingsManage,
                        nid,
                        cluster_id,
                        WorkspaceRole::Admin,
                    )?;
                }
                None if ctx.policy.allowed_cluster_ids().is_some() => {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "cluster-scoped admin cannot delete workspace-wide vault secrets",
                    ));
                }
                None => {}
            }
        }
    }

    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: "vault.secret.delete",
            target_binding: &id_str,
            four_eyes: FourEyesGate::None,
        },
    )
    .await?;

    let deleted = sqlx::query(
        "DELETE FROM vault_secrets \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING name, secret_kind",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut **gov.tx_mut())
    .await?;

    let Some(row) = deleted else {
        return Err(AppError::new(ErrorCode::NotFound, "vault secret not found"));
    };
    let name: String = row.try_get("name")?;
    let secret_kind: String = row.try_get("secret_kind")?;

    gov.commit_with_audit(
        "vault.secret.deleted",
        "vault_secret",
        &id_str,
        json!({
            "name": name,
            "secret_kind": secret_kind,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, json!({ "id": id, "deleted": true })))
}

/// `PUT /api/v1/vault/secrets/{id}` (`admin` + `settings:manage` + Step-Up `vault.secret.rotate`).
/// Re-encrypts plaintext in-place keeping `vault:<uuid>` and AAD intact while incrementing `key_version`.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, secret_id = %id))]
pub async fn rotate_vault_secret(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<RotateVaultSecretRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let req = map_json_rejection(payload)?;

    let raw_secret = req.secret_value.expose_secret();
    if raw_secret.is_empty() || raw_secret.len() > MAX_SEALED_SECRET_PLAINTEXT_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("secret_value must be 1..={MAX_SEALED_SECRET_PLAINTEXT_BYTES} UTF-8 bytes"),
        ));
    }
    let clean_description = validate_optional_rotation_description(req.description.as_deref())?;
    let id_str = id.to_string();

    // Enforce R/W horizontal scope parity before Step-Up consumption or rotation.
    let target_meta: Option<VaultSecretKind> = {
        let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let target_row = sqlx::query(
            "SELECT vs.scoped_node_id, vs.secret_kind, n.cluster_id \
             FROM vault_secrets vs \
             LEFT JOIN nodes n ON n.id = vs.scoped_node_id AND n.workspace_id = vs.workspace_id \
             WHERE vs.id = $1 AND vs.workspace_id = $2",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *read_tx)
        .await?;
        read_tx.commit().await?;

        if let Some(row) = target_row {
            let scoped_node = row
                .try_get::<Option<Uuid>, _>("scoped_node_id")?
                .map(NodeId::from_uuid);
            let cluster_id = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(ClusterId::from_uuid);
            match scoped_node {
                Some(nid) => {
                    ctx.policy.require_node(
                        Capability::SettingsManage,
                        nid,
                        cluster_id,
                        WorkspaceRole::Admin,
                    )?;
                }
                None if ctx.policy.allowed_cluster_ids().is_some() => {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "cluster-scoped admin cannot rotate workspace-wide vault secrets",
                    ));
                }
                None => {}
            }
            Some(row.try_get::<String, _>("secret_kind")?.parse()?)
        } else {
            None
        }
    };

    StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some(("vault.secret.rotate", &id_str)),
    )
    .await?;

    let Some(secret_kind) = target_meta else {
        return Err(AppError::new(ErrorCode::NotFound, "vault secret not found"));
    };

    let secret_hint = compute_secret_hint(secret_kind, raw_secret);
    let aad = vault_secret_aad(ctx.ws.workspace_id, id);
    let sealed = state
        .crypto
        .encrypt(ctx.ws.workspace_id, &aad, raw_secret.as_bytes())
        .await?;

    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: "vault.secret.rotate",
            target_binding: &id_str,
            four_eyes: FourEyesGate::None,
        },
    )
    .await?;

    let updated = sqlx::query(
        "UPDATE vault_secrets \
         SET ciphertext = $1, \
             key_version = LEAST(key_version + 1, 32767), \
             secret_hint = $2, \
             rotated_at = now(), \
             rotated_by = $3, \
             updated_at = now() \
         WHERE id = $4 AND workspace_id = $5 \
         RETURNING id, workspace_id, name, secret_kind, scoped_node_id, key_version, \
                   secret_hint, created_by, created_at, updated_at, rotated_at",
    )
    .bind(sealed.ciphertext.as_slice())
    .bind(&secret_hint)
    .bind(ctx.auth.user_id.as_uuid())
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut **gov.tx_mut())
    .await?;

    let Some(row) = updated else {
        return Err(AppError::new(ErrorCode::NotFound, "vault secret not found"));
    };
    let dto = map_vault_row(&row)?;
    gov.commit_with_audit(
        "vault.secret.rotated",
        "vault_secret",
        &id_str,
        json!({
            "name": dto.name,
            "secret_kind": dto.secret_kind,
            "scoped_node_id": dto.scoped_node_id,
            "key_version": dto.key_version,
            "description": clean_description,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, dto))
}

/// Timeout-protected REST router for `/api/v1/vault/secrets*`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/vault/secrets",
            get(list_vault_secrets).post(create_vault_secret),
        )
        .route(
            "/api/v1/vault/secrets/{id}",
            put(rotate_vault_secret).delete(delete_vault_secret),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_hint_never_leaks_credentials_or_short_secrets() {
        let dsn = format!(
            "{}://{}:{}@10.10.10.133:5432/prod_db?sslmode=require",
            "postgres",
            "pg_admin",
            concat!("Super", "Secret", "99!")
        );
        let dsn_hint = compute_secret_hint(VaultSecretKind::PostgresDsn, &dsn);
        assert!(!dsn_hint.contains("pg_admin"));
        assert!(!dsn_hint.contains(concat!("Super", "Secret")));
        assert!(!dsn_hint.contains("sslmode"));
        assert_eq!(dsn_hint, "postgres://***@10.10.10.133:5432/prod_db");

        let short_hint = compute_secret_hint(VaultSecretKind::GenericSecret, "short-pw");
        assert_eq!(short_hint, "***");

        let long_tok = format!("{}{}", concat!("tok_", "live_secret_"), "value_8f9a");
        let tok_hint = compute_secret_hint(VaultSecretKind::BearerToken, &long_tok);
        assert_eq!(tok_hint, "***8f9a");
        assert!(!tok_hint.contains("live_secret"));
    }
}
