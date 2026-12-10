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
use sha2::Sha256;
use sqlx::{PgPool, Postgres, Row, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::notifiers::dispatch_telegram_approval_prompt;
use crate::approvals::ACTION_DEPLOY_APP_TRIGGER;
use crate::auth::profile::ClientIp;
use crate::automation::settings::EffectiveWorkspacePolicy;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

use super::runner::{
    DeployExecMode, DeployGovContext, EnqueueDeployParams, enqueue_and_spawn_deploy,
};
use super::spec::{
    check_app_member_scope, deploy_trigger_payload_sha, load_deploy_app_for_update_in_tx,
    verify_active_deploy_creator_in_tx,
};
use super::{
    DeployAppDto, deploy_webhook_delivery_key, deploy_webhook_sig_key, webhook_secret_aad,
};

type HmacSha256 = Hmac<Sha256>;

const MAX_WEBHOOK_BODY_BYTES: usize = 64 * 1024;
const HEADER_X_HUB_SIGNATURE_256: &str = "x-hub-signature-256";
const HEADER_X_GITLAB_TOKEN: &str = "x-gitlab-token";
const HEADER_X_GITHUB_DELIVERY: &str = "x-github-delivery";
const HEADER_X_GITLAB_EVENT_UUID: &str = "x-gitlab-event-uuid";

fn uniform_unauth() -> AppError {
    AppError::new(
        ErrorCode::Unauthorized,
        "invalid deploy webhook credentials",
    )
}

fn compute_hmac_sha256(secret: &[u8], body: &[u8]) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(body);
    let out = mac.finalize().into_bytes();
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(&out);
    Some(arr)
}

fn verify_github_hmac_sha256(expected_mac: &[u8; 32], sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    if hex_sig.len() != 64 {
        return false;
    }
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    expected_mac.as_slice().ct_eq(provided.as_slice()).into()
}

fn verify_webhook_auth(headers: &HeaderMap, secret: &[u8], body: &[u8]) -> Option<[u8; 32]> {
    let expected_mac = compute_hmac_sha256(secret, body)?;
    if let Some(sig) = headers
        .get(HEADER_X_HUB_SIGNATURE_256)
        .and_then(|v| v.to_str().ok())
    {
        return verify_github_hmac_sha256(&expected_mac, sig).then_some(expected_mac);
    }
    if let Some(tok) = headers
        .get(HEADER_X_GITLAB_TOKEN)
        .and_then(|v| v.to_str().ok())
    {
        let provided = tok.trim().as_bytes();
        return (!provided.is_empty() && bool::from(provided.ct_eq(secret)))
            .then_some(expected_mac);
    }
    None
}

fn extract_header_delivery_id(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let header_val = headers
        .get(HEADER_X_GITHUB_DELIVERY)
        .or_else(|| headers.get(HEADER_X_GITLAB_EVENT_UUID))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(raw) = header_val else {
        return Ok(None);
    };
    if raw.len() > 128 || raw.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "invalid webhook delivery ID header",
        ));
    }
    Ok(Some(raw.to_owned()))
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

async fn release_dedup_leases(pool: &PgPool, leases: &[(String, Uuid)]) {
    for (key, owner) in leases {
        if let Err(err) = release_lease_async(pool, key, *owner).await {
            tracing::warn!(error = ?err, dedup_key = %key, "failed releasing webhook dedup lease");
        }
    }
}

async fn queue_webhook_approval_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    req_id: &RequestId,
    ip_addr: Option<std::net::IpAddr>,
    app: &DeployAppDto,
    creator_id: UserId,
    commit_sha: Option<&str>,
) -> Result<(Uuid, String), AppError> {
    let branch = app.branch.as_str();
    let ws_settings: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(app.workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
    let settings_val = ws_settings.map_or_else(|| json!({}), |j| j.0);
    let policy = EffectiveWorkspacePolicy::resolve(&settings_val, &state.config);
    let expires_at = Utc::now() + chrono::Duration::seconds(policy.approval_ttl_secs);
    // Shared canonical digest matching POST /api/v1/deploy/apps/{id}/deploy so approval is consumable!
    let payload_sha = deploy_trigger_payload_sha(app, branch, commit_sha);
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
    .fetch_one(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE deploy_apps SET last_webhook_at = now(), updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(app.id)
    .bind(app.workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;

    record_audit_event(
        tx,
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

    Ok((approval_id, reason))
}

/// Unauthenticated `POST /api/v1/deploy/webhooks/{workspace_id}/{app_id}` (3-phase HMAC + dual dedup).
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
    let Some(verified_mac) = verify_webhook_auth(&headers, &secret_plain, &body) else {
        return Err(uniform_unauth());
    };

    let payload: Value = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("deploy webhook body must be valid JSON: {err}"),
        )
    })?;

    // Phase 3a: Dual atomic replay dedup (`sha256(HMAC(secret, body))` + optional delivery header).
    // Prevents replay attacks that mutate unsigned `X-GitHub-Delivery` headers.
    let ttl = state.config.deploy.webhook_dedup_ttl;
    let sig_digest = sha256_hex(&verified_mac);
    let sig_key = deploy_webhook_sig_key(ws_id, app_id, &sig_digest);
    let sig_owner = Uuid::new_v4();
    let header_delivery_id = extract_header_delivery_id(&headers)?;

    let mut acquired_dedups: Vec<(String, Uuid)> = Vec::with_capacity(2);
    if !try_acquire_lease_async(&state.pool, &sig_key, sig_owner, ttl).await? {
        return Ok((
            StatusCode::OK,
            ok_json(
                &req_id,
                json!({
                    "status": "duplicate_ignored",
                    "app_id": app_id,
                    "delivery_id": header_delivery_id.unwrap_or(sig_digest),
                }),
            ),
        ));
    }
    acquired_dedups.push((sig_key, sig_owner));

    if let Some(ref hdr_id) = header_delivery_id {
        let hdr_key = deploy_webhook_delivery_key(ws_id, app_id, hdr_id);
        let hdr_owner = Uuid::new_v4();
        if !try_acquire_lease_async(&state.pool, &hdr_key, hdr_owner, ttl).await? {
            release_dedup_leases(&state.pool, &acquired_dedups).await;
            return Ok((
                StatusCode::OK,
                ok_json(
                    &req_id,
                    json!({
                        "status": "duplicate_ignored",
                        "app_id": app_id,
                        "delivery_id": hdr_id,
                    }),
                ),
            ));
        }
        acquired_dedups.push((hdr_key, hdr_owner));
    }

    let (received_branch, commit_sha) = extract_push_branch_and_sha(&payload);

    // Phase 3b: Locked write TX re-verifies auto_deploy, privileged/approval flags, and live creator.
    enum WebhookDecision {
        IgnoredBranch {
            expected_branch: String,
        },
        ApprovalQueued {
            app: DeployAppDto,
            approval_id: Uuid,
            reason: String,
        },
        ReadyToDeploy {
            app: DeployAppDto,
            creator_auth: crate::auth::AuthUser,
            creator_role: crate::auth::WorkspaceRole,
        },
    }

    let decision_res: Result<WebhookDecision, AppError> = async {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let app = load_deploy_app_for_update_in_tx(&mut tx, ws_id, app_id)
            .await
            .map_err(|_| uniform_unauth())?;
        if !app.auto_deploy {
            return Err(uniform_unauth());
        }
        if received_branch.as_deref() != Some(app.branch.as_str()) {
            tx.commit().await?;
            return Ok(WebhookDecision::IgnoredBranch {
                expected_branch: app.branch,
            });
        }
        let (creator_auth, creator_role) = verify_active_deploy_creator_in_tx(
            &mut tx,
            ws_id,
            app.created_by,
            app.is_privileged_config(),
        )
        .await?;

        // Privileged apps (`allow_bind_mounts` or `kube-system`) and `require_approval` apps
        // ALWAYS route to 4-Eyes approval rather than unauthenticated auto-execution.
        if app.require_approval || app.is_privileged_config() {
            let (approval_id, reason) = queue_webhook_approval_in_tx(
                &mut tx,
                &state,
                &req_id,
                ip_addr,
                &app,
                creator_auth.user_id,
                commit_sha.as_deref(),
            )
            .await?;
            tx.commit().await?;
            return Ok(WebhookDecision::ApprovalQueued {
                app,
                approval_id,
                reason,
            });
        }
        tx.commit().await?;
        Ok(WebhookDecision::ReadyToDeploy {
            app,
            creator_auth,
            creator_role,
        })
    }
    .await;

    let decision = match decision_res {
        Ok(d) => d,
        Err(err) => {
            release_dedup_leases(&state.pool, &acquired_dedups).await;
            return Err(err);
        }
    };

    match decision {
        WebhookDecision::IgnoredBranch { expected_branch } => Ok((
            StatusCode::OK,
            ok_json(
                &req_id,
                json!({
                    "status": "ignored_branch",
                    "app_id": app_id,
                    "expected_branch": expected_branch,
                    "received_branch": received_branch,
                }),
            ),
        )),
        WebhookDecision::ApprovalQueued {
            app,
            approval_id,
            reason,
        } => {
            dispatch_telegram_approval_prompt(
                &state,
                app.workspace_id,
                approval_id,
                ACTION_DEPLOY_APP_TRIGGER,
                &app.id.to_string(),
                Some(&reason),
            )
            .await;
            Ok((
                StatusCode::ACCEPTED,
                ok_json(
                    &req_id,
                    json!({
                        "status": "approval_pending",
                        "app_id": app.id,
                        "approval_request_id": approval_id,
                        "branch": app.branch,
                        "commit_sha": commit_sha,
                    }),
                ),
            ))
        }
        WebhookDecision::ReadyToDeploy {
            app,
            creator_auth,
            creator_role,
        } => {
            let scope_res = check_app_member_scope(
                &state,
                ws_id,
                &creator_auth,
                app.node_id,
                app.cluster_id,
                app.k8s_namespace.as_deref(),
            )
            .await;
            let creator_scope = match scope_res {
                Ok(s) => s,
                Err(err) => {
                    release_dedup_leases(&state.pool, &acquired_dedups).await;
                    return Err(err);
                }
            };
            let branch = app.branch.clone();
            let release = match enqueue_and_spawn_deploy(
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
                    gov: DeployGovContext::WebhookUnauthenticated,
                },
            )
            .await
            {
                Ok(r) => r,
                Err(err) => {
                    // Release dedup leases on transient enqueue errors (e.g. 409/429) so provider retries succeed.
                    release_dedup_leases(&state.pool, &acquired_dedups).await;
                    return Err(err);
                }
            };
            Ok((
                StatusCode::ACCEPTED,
                ok_json(&req_id, json!({ "status": "queued", "release": release })),
            ))
        }
    }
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
        assert!(verify_webhook_auth(&gh_hdrs, secret.as_bytes(), body).is_some());
        assert!(verify_webhook_auth(&gh_hdrs, b"wrong-secret", body).is_none());

        let mut gl_hdrs = HeaderMap::new();
        gl_hdrs.insert(HEADER_X_GITLAB_TOKEN, secret.parse().unwrap());
        assert!(verify_webhook_auth(&gl_hdrs, secret.as_bytes(), body).is_some());
        assert!(verify_webhook_auth(&gl_hdrs, b"wrong-secret", body).is_none());

        let parsed: Value = serde_json::from_slice(body).unwrap();
        let (br, sha) = extract_push_branch_and_sha(&parsed);
        assert_eq!(br.as_deref(), Some("main"));
        assert_eq!(
            sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }
}
