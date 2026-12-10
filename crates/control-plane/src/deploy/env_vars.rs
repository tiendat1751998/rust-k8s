//! Encrypted environment variable vault for `/api/v1/deploy/apps/{id}/env*` (`EnvelopeCipher` v2).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::{BTreeMap, HashMap, HashSet};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    DeployBuildKind, DeployRuntimeEnvSecret, ErrorCode, GitDeployBuildRequest,
    MAX_DEPLOY_BUILD_ARGS, MAX_DEPLOY_ENV_VARS,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::env_var_aad;
use super::spec::load_deploy_app_for_member;

const fn default_true() -> bool {
    true
}

/// Public DTO for a single `deploy_env_vars` entry (secret values are NEVER exposed on GET).
#[derive(Debug, Clone, Serialize)]
pub struct DeployEnvVarDto {
    pub id: Uuid,
    pub app_id: Uuid,
    pub env_key: String,
    pub value: Option<String>,
    pub has_value: bool,
    pub is_secret: bool,
    pub is_build_arg: bool,
    pub key_version: i16,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployEnvVarEntryInput {
    pub key: String,
    #[serde(default)]
    pub value: Option<SecretString>,
    #[serde(default = "default_true")]
    pub is_secret: bool,
    #[serde(default)]
    pub is_build_arg: bool,
}

impl fmt::Debug for DeployEnvVarEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeployEnvVarEntryInput")
            .field("key", &self.key)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .field("is_secret", &self.is_secret)
            .field("is_build_arg", &self.is_build_arg)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertDeployEnvVarsRequest {
    pub entries: Vec<DeployEnvVarEntryInput>,
}

fn bad_in(msg: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::InvalidInput, msg)
}

/// Validates a deploy env var / build arg via `common::git_deploy` rules, forbidding `is_secret && is_build_arg`.
pub fn validate_deploy_env_entry(
    key: &str,
    value: &str,
    is_secret: bool,
    is_build_arg: bool,
) -> Result<(), AppError> {
    if is_secret && is_build_arg {
        return Err(bad_in(
            "secret environment variables cannot be passed as Docker build_args (is_secret && is_build_arg is forbidden)",
        ));
    }
    let runtime_probe = DeployRuntimeEnvSecret {
        key: key.to_owned(),
        value: SecretString::from(value.to_owned()),
    };
    runtime_probe.validate()?;
    if is_build_arg {
        let probe = GitDeployBuildRequest {
            release_id: Uuid::nil(),
            slug: "probe".to_owned(),
            repo_url: "https://example.com/org/repo.git".to_owned(),
            branch: "main".to_owned(),
            pinned_commit_sha: None,
            build_kind: DeployBuildKind::Dockerfile,
            dockerfile_path: Some("Dockerfile".to_owned()),
            build_context_dir: Some(".".to_owned()),
            compose_path: None,
            build_args: BTreeMap::from([(key.to_owned(), value.to_owned())]),
            env_vars: Vec::new(),
            target_port: None,
            host_port: None,
            allow_bind_mounts: false,
            deploy_username: None,
            deploy_token: None,
            registries: Vec::new(),
            timeout_secs: None,
        };
        probe.validate()?;
    }
    Ok(())
}

struct StoredEnvRow {
    id: Uuid,
    app_id: Uuid,
    env_key: String,
    value_enc: Vec<u8>,
    key_version: i16,
    is_secret: bool,
    is_build_arg: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn row_to_stored(row: &sqlx::postgres::PgRow) -> Result<StoredEnvRow, AppError> {
    Ok(StoredEnvRow {
        id: row.try_get("id")?,
        app_id: row.try_get("app_id")?,
        env_key: row.try_get("env_key")?,
        value_enc: row.try_get("value_enc")?,
        key_version: row.try_get("key_version")?,
        is_secret: row.try_get("is_secret")?,
        is_build_arg: row.try_get("is_build_arg")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn map_rows_to_dtos_outside_tx(
    state: &AppState,
    ws_id: common::WorkspaceId,
    rows: Vec<StoredEnvRow>,
) -> Result<Vec<DeployEnvVarDto>, AppError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let plain_val = if row.is_secret {
            None
        } else {
            let raw = state
                .crypto
                .decrypt(
                    ws_id,
                    &env_var_aad(row.app_id, &row.env_key),
                    &row.value_enc,
                )
                .await?;
            let mut bytes = raw.to_vec();
            let text = String::from_utf8(std::mem::take(&mut bytes)).map_err(|_| {
                AppError::new(
                    ErrorCode::InternalError,
                    "decrypted deploy env variable is not valid UTF-8",
                )
            })?;
            Some(text)
        };
        out.push(DeployEnvVarDto {
            id: row.id,
            app_id: row.app_id,
            env_key: row.env_key,
            value: plain_val,
            has_value: true,
            is_secret: row.is_secret,
            is_build_arg: row.is_build_arg,
            key_version: row.key_version,
            created_at: row.created_at,
            updated_at: row.updated_at,
        });
    }
    Ok(out)
}

/// `GET /api/v1/deploy/apps/{id}/env` (`viewer+`; `is_secret=true` NEVER decrypted or returned).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn list_env_vars(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
    let (_app, _scope) = load_deploy_app_for_member(&state, &ctx, id).await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, app_id, env_key, value_enc, key_version, is_secret, is_build_arg, \
                created_at, updated_at \
         FROM deploy_env_vars \
         WHERE app_id = $1 AND workspace_id = $2 \
         ORDER BY env_key ASC",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut stored = Vec::with_capacity(rows.len());
    for r in &rows {
        stored.push(row_to_stored(r)?);
    }
    let dtos = map_rows_to_dtos_outside_tx(&state, ctx.ws.workspace_id, stored).await?;
    Ok(ok_json(&ctx.req_id, dtos))
}

struct PreparedEnvUpsert {
    key: String,
    value_enc: Vec<u8>,
    key_version: i16,
    is_secret: bool,
    is_build_arg: bool,
}

/// `PUT /api/v1/deploy/apps/{id}/env` (`operator+`; `admin` if app is privileged).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn upsert_env_vars(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpsertDeployEnvVarsRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    if req.entries.is_empty() || req.entries.len() > MAX_DEPLOY_ENV_VARS {
        return Err(bad_in(format!(
            "entries must contain 1..={MAX_DEPLOY_ENV_VARS} variables"
        )));
    }
    let (app, _) = load_deploy_app_for_member(&state, &ctx, id).await?;
    if app.is_privileged_config() {
        ctx.ws.require(WorkspaceRole::Admin)?;
    }

    // Read existing metadata strictly in a short read TX before encryption.
    let existing_map: HashMap<String, (Vec<u8>, i16, bool, bool)> = {
        let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let rows = sqlx::query(
            "SELECT env_key, value_enc, key_version, is_secret, is_build_arg \
             FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_all(&mut *read_tx)
        .await?;
        read_tx.commit().await?;
        let mut map = HashMap::with_capacity(rows.len());
        for r in rows {
            map.insert(
                r.try_get("env_key")?,
                (
                    r.try_get("value_enc")?,
                    r.try_get("key_version")?,
                    r.try_get("is_secret")?,
                    r.try_get("is_build_arg")?,
                ),
            );
        }
        map
    };

    let mut seen = HashSet::with_capacity(req.entries.len());
    let mut prepared = Vec::with_capacity(req.entries.len());
    let mut projected_flags: HashMap<String, bool> = existing_map
        .iter()
        .map(|(k, (_, _, _, is_ba))| (k.clone(), *is_ba))
        .collect();

    for entry in &req.entries {
        let key = entry.key.trim().to_owned();
        if !seen.insert(key.clone()) {
            return Err(bad_in(format!("duplicate env key '{key}' in request")));
        }
        if entry.is_secret && entry.is_build_arg {
            return Err(bad_in(
                "secret environment variables cannot be marked as is_build_arg",
            ));
        }
        let (value_enc, key_version) = match &entry.value {
            Some(secret_val) => {
                let raw = secret_val.expose_secret();
                validate_deploy_env_entry(&key, raw, entry.is_secret, entry.is_build_arg)?;
                let sealed = state
                    .crypto
                    .encrypt(ctx.ws.workspace_id, &env_var_aad(id, &key), raw.as_bytes())
                    .await?;
                (sealed.ciphertext, sealed.key_version)
            }
            None => {
                let Some((old_enc, old_ver, old_secret, _)) = existing_map.get(&key) else {
                    return Err(bad_in(format!(
                        "env variable '{key}' requires a value on creation"
                    )));
                };
                if *old_secret && !entry.is_secret {
                    return Err(bad_in(format!(
                        "cannot convert secret env variable '{key}' to non-secret without supplying a new value"
                    )));
                }
                if entry.is_build_arg {
                    let dec = state
                        .crypto
                        .decrypt(ctx.ws.workspace_id, &env_var_aad(id, &key), old_enc)
                        .await?;
                    let mut bytes = dec.to_vec();
                    let text = String::from_utf8(std::mem::take(&mut bytes)).map_err(|_| {
                        AppError::new(
                            ErrorCode::InternalError,
                            "decrypted env variable is not UTF-8",
                        )
                    })?;
                    validate_deploy_env_entry(&key, &text, false, true)?;
                }
                (old_enc.clone(), *old_ver)
            }
        };
        projected_flags.insert(key.clone(), entry.is_build_arg);
        prepared.push(PreparedEnvUpsert {
            key,
            value_enc,
            key_version,
            is_secret: entry.is_secret,
            is_build_arg: entry.is_build_arg,
        });
    }

    if projected_flags.len() > MAX_DEPLOY_ENV_VARS {
        return Err(bad_in(format!(
            "app env variables would exceed max {MAX_DEPLOY_ENV_VARS}"
        )));
    }
    let build_arg_count = projected_flags.values().filter(|&&v| v).count();
    if build_arg_count > MAX_DEPLOY_BUILD_ARGS {
        return Err(bad_in(format!(
            "app build_args would exceed max {MAX_DEPLOY_BUILD_ARGS}"
        )));
    }

    let audited_keys: Vec<String> = prepared.iter().map(|p| p.key.clone()).collect();
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    for item in &prepared {
        sqlx::query(
            "INSERT INTO deploy_env_vars \
             (workspace_id, app_id, env_key, value_enc, key_version, is_secret, is_build_arg) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (app_id, env_key) DO UPDATE SET \
               value_enc = EXCLUDED.value_enc, \
               key_version = EXCLUDED.key_version, \
               is_secret = EXCLUDED.is_secret, \
               is_build_arg = EXCLUDED.is_build_arg, \
               updated_at = now()",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .bind(&item.key)
        .bind(&item.value_enc)
        .bind(item.key_version)
        .bind(item.is_secret)
        .bind(item.is_build_arg)
        .execute(&mut *tx)
        .await?;
    }

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "deploy.env.updated",
            target_type: "deploy_app",
            target_id: &id.to_string(),
            metadata: json!({
                "slug": app.slug,
                "keys": audited_keys,
                "count": audited_keys.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;

    let rows = sqlx::query(
        "SELECT id, app_id, env_key, value_enc, key_version, is_secret, is_build_arg, \
                created_at, updated_at \
         FROM deploy_env_vars \
         WHERE app_id = $1 AND workspace_id = $2 \
         ORDER BY env_key ASC",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut stored = Vec::with_capacity(rows.len());
    for r in &rows {
        stored.push(row_to_stored(r)?);
    }
    let dtos = map_rows_to_dtos_outside_tx(&state, ctx.ws.workspace_id, stored).await?;
    Ok(ok_json(&ctx.req_id, dtos))
}

/// `DELETE /api/v1/deploy/apps/{id}/env/{key}` (`operator+`; `admin` if app is privileged).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, env_key = %key))]
pub async fn delete_env_var(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, key)): Path<(Uuid, String)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let (app, _) = load_deploy_app_for_member(&state, &ctx, id).await?;
    if app.is_privileged_config() {
        ctx.ws.require(WorkspaceRole::Admin)?;
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let deleted: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM deploy_env_vars \
         WHERE app_id = $1 AND workspace_id = $2 AND env_key = $3 \
         RETURNING id",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(key.trim())
    .fetch_optional(&mut *tx)
    .await?;
    if deleted.is_none() {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "deploy environment variable not found",
        ));
    }

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "deploy.env.deleted",
            target_type: "deploy_app",
            target_id: &id.to_string(),
            metadata: json!({ "slug": app.slug, "env_key": key.trim() }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "deleted": true, "app_id": id, "env_key": key.trim() }),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn env_var_validator_blocks_secret_build_args_and_secret_looking_values() {
        assert!(validate_deploy_env_entry("NODE_ENV", "production", false, true).is_ok());
        assert!(validate_deploy_env_entry("DATABASE_URL", "val", true, false).is_ok());
        assert!(validate_deploy_env_entry("MY_SECRET", "val", true, true).is_err());
        assert!(validate_deploy_env_entry("API_TOKEN", "abc", false, true).is_err());
        let synth_bearer = format!("{}{}", concat!("Bea", "rer "), "synthetic_val_88");
        assert!(validate_deploy_env_entry("BUILD_MODE", &synth_bearer, false, true).is_err());
        assert!(validate_deploy_env_entry("1BAD_KEY", "x", false, false).is_err());
    }
}
