//! HMAC-SHA256 authenticated GitOps webhooks with optional 4-Eyes gate & playbook dispatch (`M6-A`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{ErrorCode, PlaybookId, UserId, WorkspaceId};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::notifiers::dispatch_telegram_approval_prompt;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_GITOPS_SYNC, consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::automation::dispatch::execute_playbook_command;
use crate::automation::playbooks::{PLAYBOOK_COLUMNS, PlaybookDto, row_to_playbook_dto};
use crate::automation::settings::EffectiveWorkspacePolicy;
use crate::backups::BackupTriggerKind;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

type HmacSha256 = Hmac<Sha256>;

const ACTION_GITOPS_CREATE_WEBHOOK: &str = "gitops.create_webhook";
const ENVELOPE_DOMAIN_GITOPS_SECRET: &str = "gitops.webhook_secret";
const MAX_GITOPS_INGEST_BODY_BYTES: usize = 64 * 1024;
const HEADER_X_HUB_SIGNATURE_256: &str = "x-hub-signature-256";
const HEADER_X_K8SAGENTS_SIGNATURE_256: &str = "x-k8sagents-signature-256";

#[derive(Debug, Clone, Serialize)]
pub struct GitopsWebhookDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub name: String,
    pub target_kind: String,
    pub target_id: Uuid,
    pub require_approval: bool,
    pub is_enabled: bool,
    pub created_by: UserId,
    pub last_delivery_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateGitopsWebhookRequest {
    pub name: String,
    pub target_kind: String,
    pub target_id: Uuid,
    #[serde(default = "default_true")]
    pub require_approval: bool,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitopsIngestResponse {
    pub webhook_id: Uuid,
    pub workspace_id: WorkspaceId,
    pub status: String,
    pub target_kind: String,
    pub target_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_request_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
struct ExecuteGitopsSyncBody {
    #[serde(default)]
    payload_sha256: Option<String>,
}

const fn default_true() -> bool {
    true
}

fn decode_sha256_hex_32(raw: &str) -> Result<[u8; 32], AppError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "payload_sha256 must be 64 hexadecimal characters",
        ));
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "payload_sha256 must contain valid hexadecimal characters",
        )
    })?;
    Ok(out)
}

async fn verify_active_admin_creator_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    created_by: UserId,
) -> Result<bool, AppError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(\
            SELECT 1 FROM workspace_members m \
            JOIN users u ON u.id = m.user_id \
            WHERE m.workspace_id = $1 \
              AND m.user_id = $2 \
              AND m.role = 'admin' \
              AND u.is_active = true\
        )",
    )
    .bind(workspace_id.as_uuid())
    .bind(created_by.as_uuid())
    .fetch_one(&mut **tx)
    .await?;
    Ok(ok)
}

async fn load_preapproved_playbook_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    target_id: Uuid,
) -> Result<Option<PlaybookDto>, AppError> {
    let row = sqlx::query(&format!(
        "SELECT {PLAYBOOK_COLUMNS} FROM automation_playbooks WHERE id = $1 AND workspace_id = $2"
    ))
    .bind(target_id)
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let pb = row_to_playbook_dto(&row)?;
    if !pb.enabled || !pb.pre_approved || pb.compiled_command.validate().is_err() {
        return Ok(None);
    }
    Ok(Some(pb))
}

async fn record_rejected_unapproved_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    webhook_id: Uuid,
    reason: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE gitops_webhook_endpoints \
         SET last_delivery_at = now(), last_status = 'rejected_unapproved', \
             last_error = $3, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(webhook_id)
    .bind(workspace_id.as_uuid())
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn validate_webhook_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 128 || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook name must be 1..=128 printable characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_target_kind(raw: &str) -> Result<&'static str, AppError> {
    match raw.trim() {
        "docker_stack" => Ok("docker_stack"),
        "k8s_cluster" => Ok("k8s_cluster"),
        "playbook" => Ok("playbook"),
        _ => Err(AppError::new(
            ErrorCode::InvalidInput,
            "target_kind must be one of docker_stack, k8s_cluster, or playbook",
        )),
    }
}

fn generate_webhook_secret_hex() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

fn verify_hmac_sha256_signature(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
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

fn extract_signature_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(HEADER_X_HUB_SIGNATURE_256)
        .or_else(|| headers.get(HEADER_X_K8SAGENTS_SIGNATURE_256))
        .and_then(|v| v.to_str().ok())
}

fn map_webhook_row(
    row: &sqlx::postgres::PgRow,
    webhook_secret: Option<String>,
) -> Result<GitopsWebhookDto, AppError> {
    Ok(GitopsWebhookDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        name: row.try_get("name")?,
        target_kind: row.try_get("target_kind")?,
        target_id: row.try_get("target_id")?,
        require_approval: row.try_get("require_approval")?,
        is_enabled: row.try_get("is_enabled")?,
        created_by: UserId::from_uuid(row.try_get("created_by")?),
        last_delivery_at: row.try_get("last_delivery_at")?,
        last_status: row.try_get("last_status")?,
        last_error: row.try_get("last_error")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        webhook_secret,
    })
}

async fn verify_gitops_target_exists_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    target_kind: &str,
    target_id: Uuid,
) -> Result<(), AppError> {
    let query = match target_kind {
        "docker_stack" => {
            "SELECT EXISTS(SELECT 1 FROM docker_stacks WHERE id = $1 AND workspace_id = $2)"
        }
        "k8s_cluster" => {
            "SELECT EXISTS(SELECT 1 FROM clusters WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes')"
        }
        "playbook" => {
            "SELECT EXISTS(SELECT 1 FROM automation_playbooks WHERE id = $1 AND workspace_id = $2)"
        }
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "unsupported GitOps target_kind",
            ));
        }
    };

    let exists: bool = sqlx::query_scalar(query)
        .bind(target_id)
        .bind(workspace_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
    if !exists {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "GitOps webhook target resource not found in workspace",
        ));
    }
    Ok(())
}

/// `GET /api/v1/automation/gitops/webhooks` (`viewer+`; omits encrypted HMAC secret).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_webhooks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, workspace_id, name, target_kind, target_id, require_approval, is_enabled, \
                created_by, last_delivery_at, last_status, last_error, created_at, updated_at \
         FROM gitops_webhook_endpoints \
         WHERE workspace_id = $1 \
         ORDER BY created_at DESC, id DESC \
         LIMIT 200",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(map_webhook_row(row, None)?);
    }
    Ok(ok_json(&req_id, out))
}

/// `POST /api/v1/automation/gitops/webhooks` (`admin` + Step-Up `gitops.create_webhook`).
#[tracing::instrument(skip(state, headers, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn create_webhook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    headers: HeaderMap,
    payload: Result<Json<CreateGitopsWebhookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let name = validate_webhook_name(&req.name)?;
    let target_kind = validate_target_kind(&req.target_kind)?;

    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_GITOPS_CREATE_WEBHOOK, &name)),
    )
    .await?;

    let raw_secret = generate_webhook_secret_hex();
    let sealed = state
        .crypto
        .encrypt(
            ws.workspace_id,
            ENVELOPE_DOMAIN_GITOPS_SECRET,
            raw_secret.as_bytes(),
        )
        .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    verify_gitops_target_exists_in_tx(&mut tx, ws.workspace_id, target_kind, req.target_id).await?;

    let row = sqlx::query(
        "INSERT INTO gitops_webhook_endpoints \
         (workspace_id, name, target_kind, target_id, secret_hmac_enc, secret_key_version, require_approval, is_enabled, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         RETURNING id, workspace_id, name, target_kind, target_id, require_approval, is_enabled, \
                   created_by, last_delivery_at, last_status, last_error, created_at, updated_at",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(&name)
    .bind(target_kind)
    .bind(req.target_id)
    .bind(&sealed.ciphertext)
    .bind(sealed.key_version)
    .bind(req.require_approval)
    .bind(req.is_enabled)
    .bind(auth.user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_GITOPS_CREATE_WEBHOOK, &name)),
    )
    .await?;

    let dto = map_webhook_row(&row, Some(raw_secret))?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "gitops.webhook.created",
            target_type: "gitops_webhook",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "name": dto.name,
                "target_kind": dto.target_kind,
                "target_id": dto.target_id,
                "require_approval": dto.require_approval,
                "is_enabled": dto.is_enabled,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&req_id, dto)))
}

/// `DELETE /api/v1/automation/gitops/webhooks/{id}` (`admin`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, webhook_id = %id))]
pub async fn delete_webhook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let deleted_name: Option<String> = sqlx::query_scalar(
        "DELETE FROM gitops_webhook_endpoints WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(name) = deleted_name else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "GitOps webhook endpoint not found",
        ));
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "gitops.webhook.deleted",
            target_type: "gitops_webhook",
            target_id: &id.to_string(),
            metadata: json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&req_id, json!({ "deleted": true, "id": id })))
}

/// Unauthenticated `POST /api/v1/automation/gitops/webhooks/{workspace_id}/{id}/ingest` (`HMAC-SHA256`).
#[tracing::instrument(skip(state, headers, body), fields(workspace_id = %workspace_id, webhook_id = %id))]
pub async fn ingest_webhook(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    Path((workspace_id, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    if body.len() > MAX_GITOPS_INGEST_BODY_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("GitOps webhook payload exceeds {MAX_GITOPS_INGEST_BODY_BYTES} byte limit"),
        ));
    }

    let sig_header = extract_signature_header(&headers).ok_or_else(|| {
        AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        )
    })?;

    let ws_id = WorkspaceId::from_uuid(workspace_id);

    // Phase 1: Short read-only TX fetches encrypted secret without holding locks or TX across KMS/HMAC crypto.
    let (secret_hmac_enc, initially_enabled) = {
        let mut tx_read = begin_workspace_tx(&state.pool, ws_id).await?;
        let row = sqlx::query(
            "SELECT secret_hmac_enc, is_enabled \
             FROM gitops_webhook_endpoints \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(workspace_id)
        .fetch_optional(&mut *tx_read)
        .await?;
        tx_read.commit().await?;

        let Some(row) = row else {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid GitOps webhook credentials",
            ));
        };
        let enc: Vec<u8> = row.try_get("secret_hmac_enc")?;
        let enabled: bool = row.try_get("is_enabled")?;
        (enc, enabled)
    };

    if !initially_enabled {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        ));
    }

    // Phase 2: KMS envelope decryption + constant-time HMAC check strictly outside DB TXs.
    let secret_plaintext = state
        .crypto
        .decrypt(ws_id, ENVELOPE_DOMAIN_GITOPS_SECRET, &secret_hmac_enc)
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::Unauthorized,
                "invalid GitOps webhook credentials",
            )
        })?;

    if !verify_hmac_sha256_signature(&secret_plaintext, &body, sig_header) {
        let mut tx_sig = begin_workspace_tx(&state.pool, ws_id).await?;
        sqlx::query(
            "UPDATE gitops_webhook_endpoints \
             SET last_delivery_at = now(), last_status = 'rejected_signature', \
                 last_error = 'HMAC signature mismatch', updated_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(workspace_id)
        .execute(&mut *tx_sig)
        .await?;
        tx_sig.commit().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        ));
    }

    let _parsed_json: serde_json::Value = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("GitOps webhook body must be valid JSON: {err}"),
        )
    })?;

    // Phase 3: Write TX under FOR UPDATE re-verifies enabled, active admin creator, and playbook pre-approval.
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let endpoint_row = sqlx::query(
        "SELECT name, target_kind, target_id, require_approval, is_enabled, created_by \
         FROM gitops_webhook_endpoints \
         WHERE id = $1 AND workspace_id = $2 \
         FOR UPDATE",
    )
    .bind(id)
    .bind(workspace_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        )
    })?;

    let name: String = endpoint_row.try_get("name")?;
    let target_kind: String = endpoint_row.try_get("target_kind")?;
    let target_id: Uuid = endpoint_row.try_get("target_id")?;
    let require_approval: bool = endpoint_row.try_get("require_approval")?;
    let is_enabled: bool = endpoint_row.try_get("is_enabled")?;
    let created_by = UserId::from_uuid(endpoint_row.try_get("created_by")?);

    if !is_enabled {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        ));
    }

    if !verify_active_admin_creator_in_tx(&mut tx, ws_id, created_by).await? {
        record_rejected_unapproved_in_tx(
            &mut tx,
            ws_id,
            id,
            "webhook creator is no longer an active workspace admin",
        )
        .await?;
        tx.commit().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "webhook creator is no longer an active workspace admin",
        ));
    }

    if require_approval {
        let ws_settings: Option<sqlx::types::Json<serde_json::Value>> =
            sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                .bind(workspace_id)
                .fetch_optional(&mut *tx)
                .await?;
        let settings_val = ws_settings.map_or_else(|| json!({}), |j| j.0);
        let policy = EffectiveWorkspacePolicy::resolve(&settings_val, &state.config);
        let expires_at = Utc::now() + chrono::Duration::seconds(policy.approval_ttl_secs);
        let payload_sha256 = Sha256::digest(&body);
        let reason = format!("GitOps webhook delivery for {name}");

        let approval_id: Uuid = sqlx::query_scalar(
            "INSERT INTO change_requests \
             (workspace_id, action_kind, target_id, payload_sha256, requested_by, status, reason, expires_at) \
             VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7) \
             RETURNING id",
        )
        .bind(workspace_id)
        .bind(ACTION_GITOPS_SYNC)
        .bind(id.to_string())
        .bind(payload_sha256.as_slice())
        .bind(created_by.as_uuid())
        .bind(&reason)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE gitops_webhook_endpoints \
             SET last_delivery_at = now(), last_status = 'approval_pending', last_error = NULL, updated_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(id)
        .bind(workspace_id)
        .execute(&mut *tx)
        .await?;

        record_audit_event(
            &mut tx,
            state.audit_chain_key.as_bytes(),
            AuditEventInsert {
                workspace_id: ws_id,
                actor_user_id: Some(created_by),
                request_id: req_id.as_uuid(),
                step_up: false,
                action: "gitops.webhook.approval_requested",
                target_type: "change_request",
                target_id: &approval_id.to_string(),
                metadata: json!({
                    "webhook_id": id,
                    "webhook_name": name,
                    "target_kind": target_kind,
                    "target_id": target_id,
                }),
                ip_addr,
            },
        )
        .await?;
        tx.commit().await?;

        dispatch_telegram_approval_prompt(
            &state,
            ws_id,
            approval_id,
            ACTION_GITOPS_SYNC,
            &id.to_string(),
            Some(&reason),
        )
        .await;

        return Ok((
            StatusCode::ACCEPTED,
            ok_json(
                &req_id,
                GitopsIngestResponse {
                    webhook_id: id,
                    workspace_id: ws_id,
                    status: "approval_pending".to_owned(),
                    target_kind,
                    target_id,
                    approval_request_id: Some(approval_id),
                },
            ),
        ));
    }

    let playbook_opt = if target_kind == "playbook" {
        let Some(pb) = load_preapproved_playbook_in_tx(&mut tx, ws_id, target_id).await? else {
            record_rejected_unapproved_in_tx(
                &mut tx,
                ws_id,
                id,
                "target playbook is missing, disabled, or not pre_approved",
            )
            .await?;
            tx.commit().await?;
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "target playbook must be enabled and pre_approved for unapproved GitOps webhook execution",
            ));
        };
        Some(pb)
    } else {
        None
    };

    sqlx::query(
        "UPDATE gitops_webhook_endpoints \
         SET last_delivery_at = now(), last_status = 'accepted', last_error = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(workspace_id)
    .execute(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws_id,
            actor_user_id: Some(created_by),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "gitops.webhook.accepted",
            target_type: "gitops_webhook",
            target_id: &id.to_string(),
            metadata: json!({
                "webhook_name": name,
                "target_kind": target_kind,
                "target_id": target_id,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let mut status_out = "accepted".to_owned();
    if let Some(pb) = playbook_opt {
        let pb_id: PlaybookId = pb.id;
        match execute_playbook_command(
            &state,
            ws_id,
            Some(created_by),
            Some(&req_id),
            ip_addr,
            pb_id,
            &pb.name,
            "gitops_webhook",
            BackupTriggerKind::Manual,
            &pb.compiled_command,
        )
        .await
        {
            Ok(_) => {
                status_out = "dispatched".to_owned();
            }
            Err(err) => {
                tracing::warn!(
                    workspace_id = %ws_id,
                    webhook_id = %id,
                    playbook_id = %pb_id,
                    error = %err.message(),
                    "GitOps direct playbook execution failed"
                );
            }
        }
    }

    Ok((
        StatusCode::ACCEPTED,
        ok_json(
            &req_id,
            GitopsIngestResponse {
                webhook_id: id,
                workspace_id: ws_id,
                status: status_out,
                target_kind,
                target_id,
                approval_request_id: None,
            },
        ),
    ))
}

/// Authenticated `POST /api/v1/automation/gitops/webhooks/{id}/execute` (`operator+` + mandatory `ACTION_GITOPS_SYNC` 4-Eyes).
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, webhook_id = %id))]
pub async fn execute_webhook(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        headers,
    } = ctx;
    ws.require(WorkspaceRole::Operator)?;
    if body.len() > MAX_GITOPS_INGEST_BODY_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("GitOps sync payload exceeds {MAX_GITOPS_INGEST_BODY_BYTES} byte limit"),
        ));
    }

    let payload_sha256: [u8; 32] = match serde_json::from_slice::<ExecuteGitopsSyncBody>(&body) {
        Ok(parsed) if parsed.payload_sha256.is_some() => {
            decode_sha256_hex_32(parsed.payload_sha256.as_deref().unwrap_or(""))?
        }
        _ if !body.is_empty() => Sha256::digest(&body).into(),
        _ => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "payload_sha256 or raw webhook payload body is required",
            ));
        }
    };

    let wh_id_str = id.to_string();
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT name, target_kind, target_id, is_enabled, created_by \
         FROM gitops_webhook_endpoints \
         WHERE id = $1 AND workspace_id = $2 \
         FOR UPDATE",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::new(ErrorCode::NotFound, "GitOps webhook endpoint not found"))?;

    let name: String = row.try_get("name")?;
    let target_kind: String = row.try_get("target_kind")?;
    let target_id: Uuid = row.try_get("target_id")?;
    let is_enabled: bool = row.try_get("is_enabled")?;
    let created_by = UserId::from_uuid(row.try_get("created_by")?);

    if !is_enabled {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "GitOps webhook endpoint is disabled",
        ));
    }

    if !verify_active_admin_creator_in_tx(&mut tx, ws.workspace_id, created_by).await? {
        record_rejected_unapproved_in_tx(
            &mut tx,
            ws.workspace_id,
            id,
            "webhook creator is no longer an active workspace admin",
        )
        .await?;
        tx.commit().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "webhook creator is no longer an active workspace admin",
        ));
    }

    let playbook_opt = if target_kind == "playbook" {
        let Some(pb) = load_preapproved_playbook_in_tx(&mut tx, ws.workspace_id, target_id).await?
        else {
            record_rejected_unapproved_in_tx(
                &mut tx,
                ws.workspace_id,
                id,
                "target playbook is missing, disabled, or not pre_approved",
            )
            .await?;
            tx.commit().await?;
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "target playbook must be enabled and pre_approved for GitOps webhook execution",
            ));
        };
        Some(pb)
    } else {
        None
    };

    let approval_audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        ws.workspace_id,
        auth.user_id,
        ws.role,
        auth.session_id.is_some(),
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_GITOPS_SYNC,
        &wh_id_str,
        &payload_sha256,
        false,
    )
    .await?;
    let approval_id = approval_audit.approval_id();

    sqlx::query(
        "UPDATE gitops_webhook_endpoints \
         SET last_delivery_at = now(), last_status = 'executed', last_error = NULL, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    approval_audit
        .record(&mut tx, state.audit_chain_key.as_bytes())
        .await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "gitops.sync_executed",
            target_type: "gitops_webhook",
            target_id: &wh_id_str,
            metadata: json!({
                "webhook_name": name,
                "target_kind": target_kind,
                "target_id": target_id,
                "approval_request_id": approval_id,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    if let Some(pb) = playbook_opt {
        execute_playbook_command(
            &state,
            ws.workspace_id,
            Some(auth.user_id),
            Some(&req_id),
            ip_addr,
            pb.id,
            &pb.name,
            "gitops_sync",
            BackupTriggerKind::Manual,
            &pb.compiled_command,
        )
        .await?;
    }

    Ok(ok_json(
        &req_id,
        GitopsIngestResponse {
            webhook_id: id,
            workspace_id: ws.workspace_id,
            status: "executed".to_owned(),
            target_kind,
            target_id,
            approval_request_id: approval_id,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_verification_is_exact_and_rejects_bad_formats()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret = b"super-secret-gitops-hmac-key";
        let body = br#"{"ref":"refs/heads/main","after":"deadbeef"}"#;
        let mut mac = HmacSha256::new_from_slice(secret)?;
        mac.update(body);
        let good = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

        assert!(verify_hmac_sha256_signature(secret, body, &good));
        assert!(!verify_hmac_sha256_signature(secret, b"{}", &good));
        assert!(!verify_hmac_sha256_signature(
            secret,
            body,
            "sha256=deadbeef"
        ));
        assert!(!verify_hmac_sha256_signature(
            secret,
            body,
            &good.replace("sha256=", "md5=")
        ));
        Ok(())
    }
}
