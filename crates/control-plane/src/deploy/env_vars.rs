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
    Capability, DeployBuildKind, DeployRuntimeEnvSecret, ErrorCode, GitDeployBuildRequest,
    MAX_DEPLOY_BUILD_ARGS, MAX_DEPLOY_ENV_VARS,
};
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_DEPLOY_APP_MUTATE;
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::env_var_aad;
use super::spec::{
    consume_deploy_mandatory_gov_in_tx, deploy_env_mutate_payload_sha, load_deploy_app_for_member,
    load_deploy_app_for_update_in_tx,
};

const fn default_true() -> bool {
    true
}

type HmacSha256 = Hmac<Sha256>;
const ENV_FP_DOMAIN_SEP: &[u8] = b"k8sagents-deploy-env-fp-v1:";

/// Computes a server-keyed HMAC-SHA256 fingerprint of a deploy env value (zero plaintext).
pub(crate) fn compute_env_value_fingerprint(
    chain_key: &[u8; 32],
    ws_id: common::WorkspaceId,
    app_id: Uuid,
    env_key: &str,
    plaintext: &[u8],
) -> String {
    let ws_uuid = ws_id.as_uuid();
    let parts = [
        ENV_FP_DOMAIN_SEP,
        ws_uuid.as_bytes(),
        app_id.as_bytes(),
        env_key.as_bytes(),
        b"\0",
        plaintext,
    ];
    match HmacSha256::new_from_slice(chain_key.as_slice()) {
        Ok(mut mac) => {
            parts.iter().for_each(|p| mac.update(p));
            hex::encode(mac.finalize().into_bytes())
        }
        Err(_) => {
            let mut h = Sha256::new();
            h.update(chain_key);
            parts.iter().for_each(|p| h.update(p));
            hex::encode(h.finalize())
        }
    }
}

/// Decrypts `deploy_env_vars` outside any write TX into `Zeroizing` and returns only HMAC digests.
pub(crate) async fn compute_current_env_fingerprints_outside_tx(
    state: &AppState,
    ws_id: common::WorkspaceId,
    app_id: Uuid,
) -> Result<BTreeMap<String, String>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let rows = sqlx::query(
        "SELECT env_key, value_enc FROM deploy_env_vars \
         WHERE app_id = $1 AND workspace_id = $2 ORDER BY env_key ASC",
    )
    .bind(app_id)
    .bind(ws_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut fps = BTreeMap::new();
    for row in rows {
        let (key, blob): (String, Vec<u8>) = (row.try_get("env_key")?, row.try_get("value_enc")?);
        let plain = state
            .crypto
            .decrypt(ws_id, &env_var_aad(app_id, &key), &blob)
            .await?;
        let fp = compute_env_value_fingerprint(
            state.audit_chain_key.as_bytes(),
            ws_id,
            app_id,
            &key,
            &plain,
        );
        fps.insert(key, fp);
    }
    Ok(fps)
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
    if common::is_blocked_proxy_env_key(key) {
        return Err(bad_in(format!(
            "proxy environment variable '{key}' is forbidden in deploy configuration"
        )));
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
            allow_privileged_ports: false,
            allow_existing_volumes: false,
            healthcheck_kind: common::HealthcheckKind::default(),
            healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
            healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
            nginx_auto_proxy: false,
            public_domain: None,
            active_slot: None,
            active_upstream_port: None,
            memory_mb: None,
            cpu_millicores: None,
            docker_network: None,
            volume_bindings: Vec::new(),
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
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let (_app, _) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, app_id, env_key, value_enc, key_version, is_secret, is_build_arg, \
                created_at, updated_at \
         FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2 ORDER BY env_key ASC",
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

struct NewValueEnvUpsert {
    key: String,
    value_enc: Vec<u8>,
    key_version: i16,
    is_secret: bool,
    is_build_arg: bool,
}

struct FlagOnlyEnvUpdate {
    key: String,
    is_secret: bool,
    is_build_arg: bool,
}

/// `PUT /api/v1/deploy/apps/{id}/env` (`operator+`; `admin` + Step-Up + mandatory 4-Eyes if `require_approval`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn upsert_env_vars(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    payload: Result<Json<UpsertDeployEnvVarsRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployWrite, WorkspaceRole::Operator)?;
    let req = map_json_rejection(payload)?;
    if req.entries.is_empty() || req.entries.len() > MAX_DEPLOY_ENV_VARS {
        return Err(bad_in(format!(
            "entries must contain 1..={MAX_DEPLOY_ENV_VARS} variables"
        )));
    }
    let (app, eff_cluster) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployWrite,
        WorkspaceRole::Operator,
    )
    .await?;
    if app.is_privileged_config() || app.require_approval {
        ctx.policy.require_deploy_app(
            Capability::DeployWrite,
            id,
            app.node_id,
            eff_cluster,
            app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let target_binding = id.to_string();
    if app.is_privileged_config() || app.require_approval {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_DEPLOY_APP_MUTATE, &target_binding)),
        )
        .await?;
    }

    // Short read TX solely to validate flag-only updates against existing plaintext (when is_build_arg=true).
    let existing_snapshot: HashMap<String, (Vec<u8>, bool)> = {
        let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let rows = sqlx::query(
            "SELECT env_key, value_enc, is_secret \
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
                (r.try_get("value_enc")?, r.try_get("is_secret")?),
            );
        }
        map
    };

    // All EnvelopeCipher v2 crypto runs strictly outside the write TX.
    let mut seen = HashSet::with_capacity(req.entries.len());
    let mut new_upserts = Vec::new();
    let mut flag_updates = Vec::new();
    let mut sorted_keys = Vec::with_capacity(req.entries.len());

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
        sorted_keys.push(key.clone());
        match &entry.value {
            Some(secret_val) => {
                let raw = secret_val.expose_secret();
                validate_deploy_env_entry(&key, raw, entry.is_secret, entry.is_build_arg)?;
                let sealed = state
                    .crypto
                    .encrypt(ctx.ws.workspace_id, &env_var_aad(id, &key), raw.as_bytes())
                    .await?;
                new_upserts.push(NewValueEnvUpsert {
                    key,
                    value_enc: sealed.ciphertext,
                    key_version: sealed.key_version,
                    is_secret: entry.is_secret,
                    is_build_arg: entry.is_build_arg,
                });
            }
            None => {
                let Some((old_enc, old_secret)) = existing_snapshot.get(&key) else {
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
                flag_updates.push(FlagOnlyEnvUpdate {
                    key,
                    is_secret: entry.is_secret,
                    is_build_arg: entry.is_build_arg,
                });
            }
        }
    }
    sorted_keys.sort();

    // Write TX: lock parent deploy_apps FOR UPDATE, re-verify governance, apply batched UNNEST upserts.
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (locked_app, locked_eff_cluster) =
        load_deploy_app_for_update_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;
    if locked_app.is_privileged_config() || locked_app.require_approval {
        ctx.policy.require_deploy_app(
            Capability::DeployWrite,
            id,
            locked_app.node_id,
            locked_eff_cluster,
            locked_app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }
    let (used_totp, approval_audit) =
        if locked_app.is_privileged_config() || locked_app.require_approval {
            let sha = deploy_env_mutate_payload_sha(id, &sorted_keys, "upsert");
            let (totp, audit) = consume_deploy_mandatory_gov_in_tx(
                &mut tx,
                &state,
                &ctx,
                ACTION_DEPLOY_APP_MUTATE,
                &target_binding,
                &sha,
            )
            .await?;
            (totp, Some(audit))
        } else {
            (false, None)
        };

    if !new_upserts.is_empty() {
        let keys: Vec<String> = new_upserts.iter().map(|i| i.key.clone()).collect();
        let vals: Vec<Vec<u8>> = new_upserts.iter().map(|i| i.value_enc.clone()).collect();
        let vers: Vec<i16> = new_upserts.iter().map(|i| i.key_version).collect();
        let secs: Vec<bool> = new_upserts.iter().map(|i| i.is_secret).collect();
        let bas: Vec<bool> = new_upserts.iter().map(|i| i.is_build_arg).collect();
        sqlx::query(
            "INSERT INTO deploy_env_vars \
             (workspace_id, app_id, env_key, value_enc, key_version, is_secret, is_build_arg) \
             SELECT $1, $2, u.k, u.v, u.kv, u.sec, u.ba \
             FROM UNNEST($3::text[], $4::bytea[], $5::int2[], $6::bool[], $7::bool[]) \
               AS u(k, v, kv, sec, ba) \
             ON CONFLICT (app_id, env_key) DO UPDATE SET \
               value_enc = EXCLUDED.value_enc, \
               key_version = EXCLUDED.key_version, \
               is_secret = EXCLUDED.is_secret, \
               is_build_arg = EXCLUDED.is_build_arg, \
               updated_at = now()",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .bind(&keys)
        .bind(&vals)
        .bind(&vers)
        .bind(&secs)
        .bind(&bas)
        .execute(&mut *tx)
        .await?;
    }

    if !flag_updates.is_empty() {
        let locked_existing: HashMap<String, bool> = sqlx::query(
            "SELECT env_key, is_secret FROM deploy_env_vars \
             WHERE app_id = $1 AND workspace_id = $2 FOR UPDATE",
        )
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|r| {
            Ok((
                r.try_get::<String, _>("env_key")?,
                r.try_get::<bool, _>("is_secret")?,
            ))
        })
        .collect::<Result<_, sqlx::Error>>()?;

        for item in &flag_updates {
            let Some(&cur_sec) = locked_existing.get(&item.key) else {
                return Err(bad_in(format!(
                    "env variable '{}' requires a value on creation",
                    item.key
                )));
            };
            if cur_sec && !item.is_secret {
                return Err(bad_in(format!(
                    "cannot convert secret env variable '{}' to non-secret without supplying a new value",
                    item.key
                )));
            }
        }
        let f_keys: Vec<String> = flag_updates.iter().map(|i| i.key.clone()).collect();
        let f_secs: Vec<bool> = flag_updates.iter().map(|i| i.is_secret).collect();
        let f_bas: Vec<bool> = flag_updates.iter().map(|i| i.is_build_arg).collect();
        sqlx::query(
            "UPDATE deploy_env_vars d \
             SET is_secret = u.sec, is_build_arg = u.ba, updated_at = now() \
             FROM UNNEST($3::text[], $4::bool[], $5::bool[]) AS u(k, sec, ba) \
             WHERE d.workspace_id = $1 AND d.app_id = $2 AND d.env_key = u.k",
        )
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(id)
        .bind(&f_keys)
        .bind(&f_secs)
        .bind(&f_bas)
        .execute(&mut *tx)
        .await?;
    }

    let (total_vars, total_build_args): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*)::bigint, COUNT(*) FILTER (WHERE is_build_arg)::bigint \
         FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if total_vars > i64::try_from(MAX_DEPLOY_ENV_VARS).unwrap_or(i64::MAX) {
        return Err(bad_in(format!(
            "app env variables would exceed max {MAX_DEPLOY_ENV_VARS}"
        )));
    }
    if total_build_args > i64::try_from(MAX_DEPLOY_BUILD_ARGS).unwrap_or(i64::MAX) {
        return Err(bad_in(format!(
            "app build_args would exceed max {MAX_DEPLOY_BUILD_ARGS}"
        )));
    }

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "deploy.env.updated",
            target_type: "deploy_app",
            target_id: &target_binding,
            metadata: json!({
                "slug": locked_app.slug,
                "keys": sorted_keys,
                "count": sorted_keys.len(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }

    let rows = sqlx::query(
        "SELECT id, app_id, env_key, value_enc, key_version, is_secret, is_build_arg, \
                created_at, updated_at \
         FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2 ORDER BY env_key ASC",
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

/// `DELETE /api/v1/deploy/apps/{id}/env/{key}` (`operator+`; `admin` + Step-Up + mandatory 4-Eyes if `require_approval`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id, env_key = %key))]
pub async fn delete_env_var(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((id, key)): Path<(Uuid, String)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployWrite, WorkspaceRole::Operator)?;
    let (app, eff_cluster) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployWrite,
        WorkspaceRole::Operator,
    )
    .await?;
    if app.is_privileged_config() || app.require_approval {
        ctx.policy.require_deploy_app(
            Capability::DeployWrite,
            id,
            app.node_id,
            eff_cluster,
            app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }

    let clean_key = key.trim().to_owned();
    let target_binding = id.to_string();
    if app.is_privileged_config() || app.require_approval {
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_DEPLOY_APP_MUTATE, &target_binding)),
        )
        .await?;
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let (locked_app, locked_eff_cluster) =
        load_deploy_app_for_update_in_tx(&mut tx, ctx.ws.workspace_id, id).await?;
    if locked_app.is_privileged_config() || locked_app.require_approval {
        ctx.policy.require_deploy_app(
            Capability::DeployWrite,
            id,
            locked_app.node_id,
            locked_eff_cluster,
            locked_app.k8s_namespace.as_deref(),
            WorkspaceRole::Admin,
        )?;
        ctx.policy.require_workspace_admin()?;
    }
    let (used_totp, approval_audit) =
        if locked_app.is_privileged_config() || locked_app.require_approval {
            let sha = deploy_env_mutate_payload_sha(id, std::slice::from_ref(&clean_key), "delete");
            let (totp, audit) = consume_deploy_mandatory_gov_in_tx(
                &mut tx,
                &state,
                &ctx,
                ACTION_DEPLOY_APP_MUTATE,
                &target_binding,
                &sha,
            )
            .await?;
            (totp, Some(audit))
        } else {
            (false, None)
        };

    let deleted: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM deploy_env_vars \
         WHERE app_id = $1 AND workspace_id = $2 AND env_key = $3 RETURNING id",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&clean_key)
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
            step_up: used_totp,
            action: "deploy.env.deleted",
            target_type: "deploy_app",
            target_id: &target_binding,
            metadata: json!({ "slug": locked_app.slug, "env_key": &clean_key }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        json!({ "deleted": true, "app_id": id, "env_key": clean_key }),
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
        for proxy_key in [
            "HTTP_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "no_proxy",
            "FTP_PROXY",
        ] {
            assert!(
                validate_deploy_env_entry(proxy_key, "http://127.0.0.1:8080", false, true).is_err(),
                "expected proxy build arg {proxy_key} to be rejected"
            );
            assert!(
                validate_deploy_env_entry(proxy_key, "http://127.0.0.1:8080", false, false)
                    .is_err(),
                "expected proxy env var {proxy_key} to be rejected"
            );
        }
    }
}
