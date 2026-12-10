//! Unauthenticated HMAC-SHA256 / GitLab-Token auto-deploy webhook receiver (`64 KiB` cap).

#![forbid(unsafe_code)]

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::Utc;
use common::{
    DeployTriggerKind, ErrorCode, UserId, WorkspaceId, sha256_hex, validate_commit_sha,
    validate_git_branch,
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::notifiers::dispatch_telegram_approval_prompt;
use crate::approvals::ACTION_DEPLOY_APP_TRIGGER;
use crate::auth::profile::ClientIp;
use crate::auth::{AuthUser, WorkspaceRole};
use crate::automation::settings::EffectiveWorkspacePolicy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::try_acquire_lease_async;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

use super::runner::{DeployExecMode, EnqueueDeployParams, enqueue_and_spawn_deploy};
use super::spec::{check_app_member_scope, row_to_app_dto};
use super::{DeployAppDto, deploy_webhook_delivery_key, webhook_secret_aad};

type HmacSha256 = Hmac<Sha256>;

const MAX_WEBHOOK_BODY_BYTES: usize = 64 * 1024;
const HEADER_X_HUB_SIGNATURE_256: &str = "x-hub-signature-256";
const HEADER_X_GITLAB_TOKEN: &str = "x-gitlab-token";
const HEADER_X_GITHUB_DELIVERY: &str = "x-github-delivery";
const HEADER_X_GITLAB_EVENT_UUID: &str = "x-gitlab-event-uuid";

const DEPLOY_APP_WEBHOOK_COLS: &str = "id, workspace_id, name, slug, build_kind, node_id, \
    cluster_id, k8s_namespace, repo_url, branch, git_username, dockerfile_path, compose_path, \
    manifest_path, build_context_dir, target_port, host_port, public_domain, allow_bind_mounts, \
    auto_deploy, require_approval, (deploy_token_enc IS NOT NULL) AS has_deploy_token, \
    deploy_token_key_version, webhook_secret_key_version, active_release_id, last_status, \
    last_commit_sha, last_deployed_at, last_webhook_at, created_by, created_at, updated_at";

fn uniform_unauth() -> AppError {
    AppError::new(
        ErrorCode::Unauthorized,
        "invalid deploy webhook credentials",
    )
}

fn verify_github_hmac_sha256(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    if hex_sig.len() != 64 {
        return false;
    }
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(provided.as_slice()).into()
}

fn verify_webhook_auth(headers: &HeaderMap, secret: &[u8], body: &[u8]) -> bool {
    if let Some(sig) = headers
        .get(HEADER_X_HUB_SIGNATURE_256)
        .and_then(|v| v.to_str().ok())
    {
        return verify_github_hmac_sha256(secret, body, sig);
    }
    if let Some(tok) = headers
        .get(HEADER_X_GITLAB_TOKEN)
        .and_then(|v| v.to_str().ok())
    {
        let provided = tok.trim().as_bytes();
        return !provided.is_empty() && bool::from(provided.ct_eq(secret));
    }
    false
}

fn extract_delivery_id(headers: &HeaderMap, body: &[u8]) -> Result<String, AppError> {
    let header_val = headers
        .get(HEADER_X_GITHUB_DELIVERY)
        .or_else(|| headers.get(HEADER_X_GITLAB_EVENT_UUID))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(raw) = header_val {
        if raw.len() > 128 || raw.chars().any(char::is_control) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "invalid webhook delivery ID header",
            ));
        }
        return Ok(raw.to_owned());
    }
    Ok(sha256_hex(body))
}

fn extract_push_branch_and_sha(payload: &Value) -> (Option<String>, Option<String>) {
    let branch = payload
        .get("ref")
        .and_then(Value::as_str)
        .and_then(|r| r.trim().strip_prefix("refs/heads/"))
        .or_else(|| payload.get("branch").and_then(Value::as_str).map(str::trim))
        .filter(|b| !b.is_empty() && validate_git_branch(b).is_ok())
        .map(str::to_owned);

    let commit_sha = payload
        .get("after")
        .and_then(Value::as_str)
        .or_else(|| payload.get("checkout_sha").and_then(Value::as_str))
        .map(str::trim)
        .filter(|sha| validate_commit_sha(sha).is_ok() && !sha.bytes().all(|b| b == b'0'))
        .map(str::to_owned);

    (branch, commit_sha)
}

async fn load_active_creator_auth(
    state: &AppState,
    ws_id: WorkspaceId,
    created_by: Option<UserId>,
    require_admin: bool,
) -> Result<(AuthUser, WorkspaceRole), AppError> {
    let Some(uid) = created_by else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app has no active creator for webhook execution",
        ));
    };
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let row = sqlx::query(
        "SELECT m.role, u.is_active, u.is_superadmin \
         FROM workspace_members m \
         JOIN users u ON u.id = m.user_id \
         WHERE m.workspace_id = $1 AND m.user_id = $2",
    )
    .bind(ws_id.as_uuid())
    .bind(uid.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator is no longer an active workspace member",
        ));
    };
    let is_active: bool = row.try_get("is_active")?;
    let is_superadmin: bool = row.try_get("is_superadmin")?;
    let role_str: String = row.try_get("role")?;
    let role: WorkspaceRole = role_str.parse()?;
    let min_role = if require_admin {
        WorkspaceRole::Admin
    } else {
        WorkspaceRole::Operator
    };
    if !is_active || !role.satisfies(min_role) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "deploy app creator lacks active permission for webhook auto-deploy",
        ));
    }
    Ok((
        AuthUser {
            user_id: uid,
            is_superadmin,
            session_id: None,
            token_session_id: None,
        },
        role,
    ))
}

async fn queue_webhook_approval(
    state: &AppState,
    req_id: &RequestId,
    ip_addr: Option<std::net::IpAddr>,
    app: &DeployAppDto,
    creator_id: UserId,
    commit_sha: Option<&str>,
    body: &[u8],
) -> Result<Uuid, AppError> {
    let branch = app.branch.as_str();
    let mut tx = begin_workspace_tx(&state.pool, app.workspace_id).await?;
    let ws_settings: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(app.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    let settings_val = ws_settings.map_or_else(|| json!({}), |j| j.0);
    let policy = EffectiveWorkspacePolicy::resolve(&settings_val, &state.config);
    let expires_at = Utc::now() + chrono::Duration::seconds(policy.approval_ttl_secs);
    let payload_sha = Sha256::digest(body);
    let reason = format!(
        "Deploy webhook push for '{}' on branch '{}'",
        app.slug, branch
    );

    let approval_id: Uuid = sqlx::query_scalar(
        "INSERT INTO change_requests \
         (workspace_id, action_kind, target_id, payload_sha256, requested_by, status, reason, expires_at) \
         VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7) \
         RETURNING id",
    )
    .bind(app.workspace_id.as_uuid())
    .bind(ACTION_DEPLOY_APP_TRIGGER)
    .bind(app.id.to_string())
    .bind(payload_sha.as_slice())
    .bind(creator_id.as_uuid())
    .bind(&reason)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE deploy_apps SET last_webhook_at = now(), updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(app.id)
    .bind(app.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: app.workspace_id,
            actor_user_id: Some(creator_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "deploy.webhook.approval_requested",
            target_type: "change_request",
            target_id: &approval_id.to_string(),
            metadata: json!({
                "app_id": app.id,
                "slug": &app.slug,
                "branch": branch,
                "commit_sha": commit_sha,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    dispatch_telegram_approval_prompt(
        state,
        app.workspace_id,
        approval_id,
        ACTION_DEPLOY_APP_TRIGGER,
        &app.id.to_string(),
        Some(&reason),
    )
    .await;

    Ok(approval_id)
}

/// Unauthenticated `POST /api/v1/deploy/webhooks/{workspace_id}/{app_id}` (3-phase HMAC + dedup).
#[tracing::instrument(skip(state, headers, body), fields(workspace_id = %workspace_id, app_id = %app_id))]
pub async fn ingest_deploy_webhook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    Path((workspace_id, app_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("deploy webhook payload exceeds {MAX_WEBHOOK_BODY_BYTES} byte limit"),
        ));
    }
    if headers.get(HEADER_X_HUB_SIGNATURE_256).is_none()
        && headers.get(HEADER_X_GITLAB_TOKEN).is_none()
    {
        return Err(uniform_unauth());
    }

    let ws_id = WorkspaceId::from_uuid(workspace_id);

    // Phase 1: Short read-only TX fetches encrypted secret and auto_deploy flag (zero locks held across crypto).
    let (secret_enc, auto_deploy) = {
        let mut tx_read = begin_workspace_tx(&state.pool, ws_id).await?;
        let row = sqlx::query(
            "SELECT webhook_secret_enc, auto_deploy \
             FROM deploy_apps WHERE id = $1 AND workspace_id = $2",
        )
        .bind(app_id)
        .bind(workspace_id)
        .fetch_optional(&mut *tx_read)
        .await?;
        tx_read.commit().await?;
        let Some(row) = row else {
            return Err(uniform_unauth());
        };
        (
            row.try_get::<Vec<u8>, _>("webhook_secret_enc")?,
            row.try_get::<bool, _>("auto_deploy")?,
        )
    };
    if !auto_deploy {
        return Err(uniform_unauth());
    }

    // Phase 2: Decrypt secret + constant-time signature/token check strictly outside DB TXs.
    let secret_plain = state
        .crypto
        .decrypt(ws_id, &webhook_secret_aad(app_id), &secret_enc)
        .await
        .map_err(|_| uniform_unauth())?;
    if !verify_webhook_auth(&headers, &secret_plain, &body) {
        return Err(uniform_unauth());
    }

    let payload: Value = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("deploy webhook body must be valid JSON: {err}"),
        )
    })?;

    // Phase 3: Atomic delivery dedup (300s TTL in ephemeral_tokens) before triggering deploys.
    let delivery_id = extract_delivery_id(&headers, &body)?;
    let dedup_key = deploy_webhook_delivery_key(ws_id, app_id, &delivery_id);
    let first_seen = try_acquire_lease_async(
        &state.pool,
        &dedup_key,
        Uuid::new_v4(),
        state.config.deploy.webhook_dedup_ttl,
    )
    .await?;
    if !first_seen {
        return Ok((
            StatusCode::OK,
            ok_json(
                &req_id,
                json!({
                    "status": "duplicate_ignored",
                    "app_id": app_id,
                    "delivery_id": delivery_id,
                }),
            ),
        ));
    }

    let app = {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let sql = format!(
            "SELECT {DEPLOY_APP_WEBHOOK_COLS} FROM deploy_apps WHERE id = $1 AND workspace_id = $2"
        );
        let row = sqlx::query(&sql)
            .bind(app_id)
            .bind(workspace_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(uniform_unauth)?;
        tx.commit().await?;
        row_to_app_dto(&row, None)?
    };
    if !app.auto_deploy {
        return Err(uniform_unauth());
    }

    let (received_branch, commit_sha) = extract_push_branch_and_sha(&payload);
    if received_branch.as_deref() != Some(app.branch.as_str()) {
        return Ok((
            StatusCode::OK,
            ok_json(
                &req_id,
                json!({
                    "status": "ignored_branch",
                    "app_id": app.id,
                    "expected_branch": app.branch,
                    "received_branch": received_branch,
                }),
            ),
        ));
    }

    let (creator_auth, creator_role) =
        load_active_creator_auth(&state, ws_id, app.created_by, app.is_privileged_config()).await?;
    let creator_scope = check_app_member_scope(
        &state,
        ws_id,
        &creator_auth,
        app.node_id,
        app.cluster_id,
        app.k8s_namespace.as_deref(),
    )
    .await?;

    if app.require_approval {
        let approval_id = queue_webhook_approval(
            &state,
            &req_id,
            ip_addr,
            &app,
            creator_auth.user_id,
            commit_sha.as_deref(),
            &body,
        )
        .await?;
        return Ok((
            StatusCode::ACCEPTED,
            ok_json(
                &req_id,
                json!({
                    "status": "approval_pending",
                    "app_id": app.id,
                    "approval_request_id": approval_id,
                }),
            ),
        ));
    }

    let branch = app.branch.clone();
    let release = enqueue_and_spawn_deploy(
        &state,
        EnqueueDeployParams {
            app,
            scope: creator_scope,
            actor_user_id: creator_auth.user_id,
            actor_role: creator_role,
            request_id: req_id.as_uuid(),
            ip_addr,
            trigger_kind: DeployTriggerKind::Webhook,
            branch,
            mode: DeployExecMode::Build {
                pinned_commit_sha: commit_sha,
            },
            rollback_from_release_id: None,
            registry_ids: Vec::new(),
            update_last_webhook_at: true,
            audit_action: "deploy.webhook.triggered",
            gov: None,
        },
    )
    .await?;

    Ok((
        StatusCode::ACCEPTED,
        ok_json(&req_id, json!({ "status": "queued", "release": release })),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_and_branch_extraction_work_and_reject_forgeries() {
        let secret = format!("{}_{}", concat!("whsec_", "m5_"), "abcdef123456");
        let body =
            br#"{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567"}"#;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

        let mut gh_hdrs = HeaderMap::new();
        gh_hdrs.insert(HEADER_X_HUB_SIGNATURE_256, sig.parse().unwrap());
        assert!(verify_webhook_auth(&gh_hdrs, secret.as_bytes(), body));
        assert!(!verify_webhook_auth(&gh_hdrs, b"wrong-secret", body));

        let mut gl_hdrs = HeaderMap::new();
        gl_hdrs.insert(HEADER_X_GITLAB_TOKEN, secret.parse().unwrap());
        assert!(verify_webhook_auth(&gl_hdrs, secret.as_bytes(), body));
        assert!(!verify_webhook_auth(&gl_hdrs, b"wrong-secret", body));

        let parsed: Value = serde_json::from_slice(body).unwrap();
        let (br, sha) = extract_push_branch_and_sha(&parsed);
        assert_eq!(br.as_deref(), Some("main"));
        assert_eq!(
            sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }
}
