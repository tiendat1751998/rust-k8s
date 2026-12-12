//! HMAC-SHA256 authenticated GitOps webhooks with optional 4-Eyes gate & playbook dispatch (`M6-A`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, ErrorCode, PlaybookId, UserId, WorkspaceId};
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
    ACTION_GITOPS_DELETE_WEBHOOK, ACTION_GITOPS_SYNC, canonical_payload_sha256,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::automation::dispatch::execute_playbook_command;
use crate::automation::playbooks::{PLAYBOOK_COLUMNS, PlaybookDto, row_to_playbook_dto};
use crate::automation::settings::EffectiveWorkspacePolicy;
use crate::backups::BackupTriggerKind;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::http::probes::GitopsRejectReason;
use crate::workloads::rbac_scope::{RequestAuditCtx, consume_governance_gates_on_tx};

type HmacSha256 = Hmac<Sha256>;

const ACTION_GITOPS_CREATE_WEBHOOK: &str = "gitops.create_webhook";
const ENVELOPE_DOMAIN_GITOPS_SECRET: &str = "gitops.webhook_secret";
const MAX_GITOPS_INGEST_BODY_BYTES: usize = 64 * 1024;
const MAX_GITOPS_RL_ENTRIES: usize = 4_096;
const MAX_GITOPS_RL_IPS: usize = 4_096;
const MAX_WEBHOOK_KEYS_PER_IP: usize = 16;
const MAX_GITOPS_DELIVERY_ID_LEN: usize = 128;
const GITOPS_TIMESTAMP_MAX_SKEW_SECS: u64 = 300;
const HEADER_X_HUB_SIGNATURE_256: &str = "x-hub-signature-256";
const HEADER_X_K8SAGENTS_SIGNATURE_256: &str = "x-k8sagents-signature-256";
const HEADER_X_K8SAGENTS_TIMESTAMP: &str = "x-k8sagents-timestamp";
const HEADER_X_WEBHOOK_TIMESTAMP: &str = "x-webhook-timestamp";
const HEADER_X_GITHUB_DELIVERY: &str = "x-github-delivery";
const HEADER_X_GITLAB_EVENT_UUID: &str = "x-gitlab-event-uuid";
const HEADER_X_K8SAGENTS_DELIVERY: &str = "x-k8sagents-delivery";

#[derive(Debug, Default)]
struct GitopsRlState {
    per_ip: HashMap<IpAddr, (Instant, u32, HashSet<Uuid>)>,
    per_pair: HashMap<(IpAddr, Uuid), (Instant, u32)>,
}

/// Bounded per-replica pre-DB in-memory shield against unauthenticated GitOps webhook floods.
/// Enforces per-IP aggregate and distinct-webhook-ID caps BEFORE touching the `(ip, webhook_id)` map
/// so a single IP blasting random webhook UUIDs cannot starve legitimate IPs.
#[derive(Debug)]
pub struct GitopsWebhookRateLimiter {
    state: Mutex<GitopsRlState>,
    limit_per_min: u32,
    window: Duration,
}

impl GitopsWebhookRateLimiter {
    pub fn new(limit_per_min: u32, window: Duration) -> Self {
        Self {
            state: Mutex::new(GitopsRlState::default()),
            limit_per_min: limit_per_min.max(1),
            window,
        }
    }

    pub fn check(&self, ip: IpAddr, webhook_id: Uuid) -> Result<(), AppError> {
        let retry_secs = self.window.as_secs().max(1);
        let Ok(mut st) = self.state.lock() else {
            return Err(AppError::rate_limited(retry_secs));
        };
        let now = Instant::now();
        let per_ip_limit = self.limit_per_min.saturating_mul(4).max(60);

        // 1. Check per-IP aggregate cap & distinct webhook-ID cap BEFORE inserting into `per_pair`.
        let ip_active = if let Some((ip_start, ip_count, seen_ids)) = st.per_ip.get(&ip) {
            if now.duration_since(*ip_start) < self.window {
                if *ip_count >= per_ip_limit {
                    return Err(AppError::rate_limited(retry_secs));
                }
                if !seen_ids.contains(&webhook_id) && seen_ids.len() >= MAX_WEBHOOK_KEYS_PER_IP {
                    return Err(AppError::rate_limited(retry_secs));
                }
                true
            } else {
                false
            }
        } else {
            if st.per_ip.len() >= MAX_GITOPS_RL_IPS {
                st.per_ip
                    .retain(|_, (ts, _, _)| now.duration_since(*ts) < self.window);
                if st.per_ip.len() >= MAX_GITOPS_RL_IPS {
                    return Err(AppError::rate_limited(retry_secs));
                }
            }
            false
        };

        // 2. Check per-(ip, webhook_id) bucket against `limit_per_min`.
        let key = (ip, webhook_id);
        let pair_active = if let Some((win_start, count)) = st.per_pair.get(&key) {
            if now.duration_since(*win_start) < self.window {
                if *count >= self.limit_per_min {
                    return Err(AppError::rate_limited(retry_secs));
                }
                true
            } else {
                false
            }
        } else {
            if st.per_pair.len() >= MAX_GITOPS_RL_ENTRIES {
                st.per_pair
                    .retain(|_, (ts, _)| now.duration_since(*ts) < self.window);
                if st.per_pair.len() >= MAX_GITOPS_RL_ENTRIES {
                    return Err(AppError::rate_limited(retry_secs));
                }
            }
            false
        };

        // 3. Commit both counters atomically only after both checks pass.
        if pair_active {
            if let Some((_, count)) = st.per_pair.get_mut(&key) {
                *count = count.saturating_add(1);
            }
        } else {
            st.per_pair.insert(key, (now, 1));
        }

        if ip_active {
            if let Some((_, ip_count, seen_ids)) = st.per_ip.get_mut(&ip) {
                *ip_count = ip_count.saturating_add(1);
                seen_ids.insert(webhook_id);
            }
        } else {
            let mut seen_ids = HashSet::with_capacity(4);
            seen_ids.insert(webhook_id);
            st.per_ip.insert(ip, (now, 1, seen_ids));
        }
        Ok(())
    }
}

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

async fn verify_active_gitops_creator_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    created_by: UserId,
    webhook_id: Uuid,
    target_kind: &str,
    target_id: Uuid,
) -> Result<bool, AppError> {
    let user_row = sqlx::query("SELECT is_active, is_superadmin FROM users WHERE id = $1")
        .bind(created_by.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;
    let Some(user_row) = user_row else {
        return Ok(false);
    };
    let is_active: bool = user_row.try_get("is_active")?;
    let is_superadmin: bool = user_row.try_get("is_superadmin")?;
    if !is_active {
        return Ok(false);
    }
    let Some(policy) =
        PolicyEngine::load_in_tx(tx, workspace_id, created_by, is_superadmin, None).await?
    else {
        return Ok(false);
    };
    if !policy.allows(
        Capability::GithubManage,
        PolicyResource::GitProvider {
            provider_id: webhook_id,
        },
        WorkspaceRole::Admin,
    ) {
        return Ok(false);
    }
    Ok(require_gitops_target_authority_in_tx(
        tx,
        &policy,
        workspace_id,
        target_kind,
        target_id,
        WorkspaceRole::Admin,
        false,
    )
    .await
    .is_ok())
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

fn verify_hmac_sha256_signature_bytes(
    secret: &[u8],
    body: &[u8],
    sig_header: &str,
) -> Option<[u8; 32]> {
    let hex_sig = sig_header.trim().strip_prefix("sha256=")?;
    if hex_sig.len() != 64 {
        return None;
    }
    let mut provided = [0_u8; 32];
    hex::decode_to_slice(hex_sig, &mut provided).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if bool::from(expected.as_slice().ct_eq(&provided)) {
        Some(provided)
    } else {
        None
    }
}

#[cfg(test)]
fn verify_hmac_sha256_signature(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    verify_hmac_sha256_signature_bytes(secret, body, sig_header).is_some()
}

fn extract_signature_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(HEADER_X_HUB_SIGNATURE_256)
        .or_else(|| headers.get(HEADER_X_K8SAGENTS_SIGNATURE_256))
        .and_then(|v| v.to_str().ok())
}

fn validate_optional_webhook_timestamp(
    headers: &HeaderMap,
    now_secs: i64,
) -> Result<(), (GitopsRejectReason, AppError)> {
    let raw_hdr = headers
        .get(HEADER_X_K8SAGENTS_TIMESTAMP)
        .or_else(|| headers.get(HEADER_X_WEBHOOK_TIMESTAMP));
    let Some(hdr_val) = raw_hdr else {
        return Ok(());
    };
    let raw = hdr_val
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                GitopsRejectReason::TimestampInvalid,
                AppError::new(
                    ErrorCode::InvalidInput,
                    "malformed GitOps webhook timestamp header",
                ),
            )
        })?;
    let parsed_secs = raw
        .parse::<i64>()
        .ok()
        .or_else(|| {
            DateTime::parse_from_rfc3339(raw)
                .ok()
                .map(|dt| dt.timestamp())
        })
        .ok_or_else(|| {
            (
                GitopsRejectReason::TimestampInvalid,
                AppError::new(
                    ErrorCode::InvalidInput,
                    "GitOps webhook timestamp must be Unix epoch seconds or RFC3339",
                ),
            )
        })?;
    if now_secs.abs_diff(parsed_secs) > GITOPS_TIMESTAMP_MAX_SKEW_SECS {
        return Err((
            GitopsRejectReason::TimestampSkew,
            AppError::new(
                ErrorCode::Unauthorized,
                "GitOps webhook timestamp outside allowed 300s skew window",
            ),
        ));
    }
    Ok(())
}

fn extract_optional_delivery_id(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let raw_hdr = headers
        .get(HEADER_X_GITHUB_DELIVERY)
        .or_else(|| headers.get(HEADER_X_GITLAB_EVENT_UUID))
        .or_else(|| headers.get(HEADER_X_K8SAGENTS_DELIVERY));
    let Some(hdr_val) = raw_hdr else {
        return Ok(None);
    };
    let trimmed = hdr_val.to_str().map(str::trim).map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "invalid webhook delivery ID header",
        )
    })?;
    if trimmed.is_empty()
        || trimmed.len() > MAX_GITOPS_DELIVERY_ID_LEN
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "webhook delivery ID must be 1..=128 printable non-whitespace characters",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

async fn release_gitops_dedup_leases(pool: &sqlx::PgPool, leases: &[(String, Uuid)]) {
    for (key, owner) in leases {
        if let Err(err) = release_lease_async(pool, key, *owner).await {
            tracing::warn!(error = ?err, lease_key = %key, "failed to release GitOps webhook dedup lease");
        }
    }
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

fn precheck_gitops_target_domain(
    policy: &PolicyEngine,
    target_kind: &str,
    target_id: Uuid,
    legacy_min_role: WorkspaceRole,
) -> Result<(), AppError> {
    match target_kind {
        "docker_stack" => policy.require_any_scope(Capability::DockerWrite, legacy_min_role),
        "k8s_cluster" => policy.require_cluster(
            Capability::K8sWrite,
            Some(common::ClusterId::from_uuid(target_id)),
            None,
            legacy_min_role,
        ),
        "playbook" => policy.require_workspace(Capability::AutomationWrite, legacy_min_role),
        _ => Err(AppError::new(
            ErrorCode::InvalidInput,
            "unsupported GitOps target_kind",
        )),
    }
}

async fn require_gitops_target_authority_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    policy: &PolicyEngine,
    workspace_id: WorkspaceId,
    target_kind: &str,
    target_id: Uuid,
    legacy_min_role: WorkspaceRole,
    verify_exists: bool,
) -> Result<(), AppError> {
    match target_kind {
        "docker_stack" => {
            policy.require_any_scope(Capability::DockerWrite, legacy_min_role)?;
            let row = sqlx::query(
                "SELECT s.node_id, n.cluster_id \
                 FROM docker_stacks s \
                 LEFT JOIN nodes n ON n.id = s.node_id AND n.workspace_id = s.workspace_id \
                 WHERE s.id = $1 AND s.workspace_id = $2",
            )
            .bind(target_id)
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
            let Some(row) = row else {
                if !verify_exists {
                    return Ok(());
                }
                if !policy.allows(
                    Capability::DockerWrite,
                    PolicyResource::Workspace,
                    legacy_min_role,
                ) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        "insufficient permissions for GitOps docker_stack target",
                    ));
                }
                return Err(AppError::new(
                    ErrorCode::NotFound,
                    "GitOps webhook target resource not found in workspace",
                ));
            };
            let node_id = common::NodeId::from_uuid(row.try_get("node_id")?);
            let cluster_id = row
                .try_get::<Option<Uuid>, _>("cluster_id")?
                .map(common::ClusterId::from_uuid);
            let sid = target_id.to_string();
            policy.require_docker_stack(
                Capability::DockerWrite,
                &sid,
                Some(node_id),
                cluster_id,
                legacy_min_role,
            )
        }
        "k8s_cluster" => {
            policy.require_cluster(
                Capability::K8sWrite,
                Some(common::ClusterId::from_uuid(target_id)),
                None,
                legacy_min_role,
            )?;
            if verify_exists {
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM clusters WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes')",
                )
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
            }
            Ok(())
        }
        "playbook" => {
            policy.require_workspace(Capability::AutomationWrite, legacy_min_role)?;
            if verify_exists {
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM automation_playbooks WHERE id = $1 AND workspace_id = $2)",
                )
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
            }
            Ok(())
        }
        _ => Err(AppError::new(
            ErrorCode::InvalidInput,
            "unsupported GitOps target_kind",
        )),
    }
}

/// `GET /api/v1/automation/gitops/webhooks` (`viewer+`; omits encrypted HMAC secret).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_webhooks(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::GithubManage, WorkspaceRole::Viewer)?;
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
        let dto = map_webhook_row(row, None)?;
        if policy.allows(
            Capability::GithubManage,
            PolicyResource::GitProvider {
                provider_id: dto.id,
            },
            WorkspaceRole::Viewer,
        ) {
            out.push(dto);
        }
    }
    Ok(ok_json(&req_id, out))
}

/// `POST /api/v1/automation/gitops/webhooks` (`github:manage` / `admin` + Step-Up `gitops.create_webhook`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_webhook(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateGitopsWebhookRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::GithubManage, WorkspaceRole::Admin)?;
    let req = map_json_rejection(payload)?;
    let name = validate_webhook_name(&req.name)?;
    let target_kind = validate_target_kind(&req.target_kind)?;
    precheck_gitops_target_domain(&policy, target_kind, req.target_id, WorkspaceRole::Admin)?;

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
    require_gitops_target_authority_in_tx(
        &mut tx,
        &policy,
        ws.workspace_id,
        target_kind,
        req.target_id,
        WorkspaceRole::Admin,
        true,
    )
    .await?;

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

/// `DELETE /api/v1/automation/gitops/webhooks/{id}` (`github:manage` + target-domain write + Step-Up + workspace 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, webhook_id = %id))]
pub async fn delete_webhook(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_git_provider(Capability::GithubManage, id, WorkspaceRole::Admin)?;
    let target_str = id.to_string();
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_GITOPS_DELETE_WEBHOOK, &target_str)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT name, target_kind, target_id FROM gitops_webhook_endpoints \
         WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(existing) = existing else {
        tx.rollback().await?;
        if !ctx.policy.allows(
            Capability::GithubManage,
            PolicyResource::Workspace,
            WorkspaceRole::Admin,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for GitOps webhook",
            ));
        }
        return Err(AppError::new(
            ErrorCode::NotFound,
            "GitOps webhook endpoint not found",
        ));
    };
    let name: String = existing.try_get("name")?;
    let target_kind: String = existing.try_get("target_kind")?;
    let target_id: Uuid = existing.try_get("target_id")?;
    require_gitops_target_authority_in_tx(
        &mut tx,
        &ctx.policy,
        ctx.ws.workspace_id,
        &target_kind,
        target_id,
        WorkspaceRole::Admin,
        false,
    )
    .await?;

    let payload_sha256 = canonical_payload_sha256(&json!({
        "target_id": target_id,
        "target_kind": &target_kind,
        "webhook_id": id,
    }));
    let (used_totp, approval_audit) = consume_governance_gates_on_tx(
        &mut tx,
        &state,
        &ctx,
        ACTION_GITOPS_DELETE_WEBHOOK,
        &target_str,
        Some((ACTION_GITOPS_DELETE_WEBHOOK, &payload_sha256)),
        peeked.used_totp,
    )
    .await?;

    sqlx::query("DELETE FROM gitops_webhook_endpoints WHERE id = $1 AND workspace_id = $2")
        .bind(id)
        .bind(ctx.ws.workspace_id.as_uuid())
        .execute(&mut *tx)
        .await?;

    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: used_totp,
            action: "gitops.webhook.deleted",
            target_type: "gitops_webhook",
            target_id: &target_str,
            metadata: json!({ "name": name, "target_kind": target_kind, "target_id": target_id }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, json!({ "deleted": true, "id": id })))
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

    let ip_key = ip_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if let Err(err) = state.gitops_rl.check(ip_key, id) {
        state
            .http_metrics
            .record_gitops_webhook_rejected(GitopsRejectReason::RateLimited);
        tracing::warn!(workspace_id = %workspace_id, webhook_id = %id, ip = %ip_key, "GitOps webhook rate limit exceeded");
        return Err(err);
    }

    if let Err((reason, err)) =
        validate_optional_webhook_timestamp(&headers, Utc::now().timestamp())
    {
        state.http_metrics.record_gitops_webhook_rejected(reason);
        tracing::warn!(workspace_id = %workspace_id, webhook_id = %id, ip = %ip_key, reason = reason.as_label(), "rejected GitOps webhook timestamp");
        return Err(err);
    }

    let delivery_id = extract_optional_delivery_id(&headers)?;

    let Some(sig_header) = extract_signature_header(&headers) else {
        state
            .http_metrics
            .record_gitops_webhook_rejected(GitopsRejectReason::MissingSignature);
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        ));
    };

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
            state
                .http_metrics
                .record_gitops_webhook_rejected(GitopsRejectReason::DisabledOrMissing);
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
        state
            .http_metrics
            .record_gitops_webhook_rejected(GitopsRejectReason::DisabledOrMissing);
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

    let Some(verified_mac) =
        verify_hmac_sha256_signature_bytes(&secret_plaintext, &body, sig_header)
    else {
        // SEC-P1-6: Zero unauthenticated DB writes on invalid HMAC; emit warn log + Prometheus counter only.
        state
            .http_metrics
            .record_gitops_webhook_rejected(GitopsRejectReason::InvalidSignature);
        tracing::warn!(
            workspace_id = %ws_id,
            webhook_id = %id,
            ip = %ip_key,
            "rejected GitOps webhook with invalid HMAC signature"
        );
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid GitOps webhook credentials",
        ));
    };

    let _parsed_json: serde_json::Value = serde_json::from_slice(&body).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("GitOps webhook body must be valid JSON: {err}"),
        )
    })?;

    // Phase 2b: Dual atomic PG16 replay dedup post-HMAC via `ephemeral_tokens`.
    let replay_ttl = state.config.gitops_webhook_replay_ttl;
    let sig_digest = hex::encode(Sha256::digest(verified_mac));
    let sig_lease_key = format!("gitops_wh_sig:{ws_id}:{id}:{sig_digest}");
    let sig_lease_owner = Uuid::new_v4();
    let mut acquired_dedups: Vec<(String, Uuid)> = Vec::with_capacity(2);
    if !try_acquire_lease_async(&state.pool, &sig_lease_key, sig_lease_owner, replay_ttl).await? {
        state
            .http_metrics
            .record_gitops_webhook_rejected(GitopsRejectReason::Replay);
        return Err(AppError::new(
            ErrorCode::Conflict,
            "duplicate GitOps webhook delivery rejected",
        ));
    }
    acquired_dedups.push((sig_lease_key, sig_lease_owner));

    if let Some(ref did) = delivery_id {
        let did_key = format!("gitops_wh_delivery:{ws_id}:{id}:{did}");
        let did_owner = Uuid::new_v4();
        if !try_acquire_lease_async(&state.pool, &did_key, did_owner, replay_ttl).await? {
            release_gitops_dedup_leases(&state.pool, &acquired_dedups).await;
            state
                .http_metrics
                .record_gitops_webhook_rejected(GitopsRejectReason::Replay);
            return Err(AppError::new(
                ErrorCode::Conflict,
                "duplicate GitOps webhook delivery rejected",
            ));
        }
        acquired_dedups.push((did_key, did_owner));
    }

    // Phase 3: Write TX under FOR UPDATE re-verifies enabled, active admin creator, and playbook pre-approval.
    enum IngestTxOutcome {
        ApprovalPending {
            target_kind: String,
            target_id: Uuid,
            approval_id: Uuid,
            reason: String,
        },
        Accepted {
            target_kind: String,
            target_id: Uuid,
            created_by: UserId,
            playbook_opt: Option<PlaybookDto>,
        },
    }

    let phase3_res: Result<IngestTxOutcome, AppError> = async {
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

        if !verify_active_gitops_creator_in_tx(
            &mut tx,
            ws_id,
            created_by,
            id,
            &target_kind,
            target_id,
        )
        .await?
        {
            record_rejected_unapproved_in_tx(
                &mut tx,
                ws_id,
                id,
                "webhook creator lacks active GitOps and target permissions",
            )
            .await?;
            tx.commit().await?;
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "webhook creator lacks active GitOps and target permissions",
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
            return Ok(IngestTxOutcome::ApprovalPending {
                target_kind,
                target_id,
                approval_id,
                reason,
            });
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
        Ok(IngestTxOutcome::Accepted {
            target_kind,
            target_id,
            created_by,
            playbook_opt,
        })
    }
    .await;

    let outcome = match phase3_res {
        Ok(out) => out,
        Err(err) => {
            release_gitops_dedup_leases(&state.pool, &acquired_dedups).await;
            return Err(err);
        }
    };

    match outcome {
        IngestTxOutcome::ApprovalPending {
            target_kind,
            target_id,
            approval_id,
            reason,
        } => {
            dispatch_telegram_approval_prompt(
                &state,
                ws_id,
                approval_id,
                ACTION_GITOPS_SYNC,
                &id.to_string(),
                Some(&reason),
            )
            .await;

            Ok((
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
            ))
        }
        IngestTxOutcome::Accepted {
            target_kind,
            target_id,
            created_by,
            playbook_opt,
        } => {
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
    }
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
        policy,
        headers,
    } = ctx;
    policy.require_git_provider(Capability::GithubManage, id, WorkspaceRole::Operator)?;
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
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        if !policy.allows(
            Capability::GithubManage,
            PolicyResource::Workspace,
            WorkspaceRole::Operator,
        ) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for GitOps webhook",
            ));
        }
        return Err(AppError::new(
            ErrorCode::NotFound,
            "GitOps webhook endpoint not found",
        ));
    };

    let name: String = row.try_get("name")?;
    let target_kind: String = row.try_get("target_kind")?;
    let target_id: Uuid = row.try_get("target_id")?;
    let is_enabled: bool = row.try_get("is_enabled")?;
    let created_by = UserId::from_uuid(row.try_get("created_by")?);

    require_gitops_target_authority_in_tx(
        &mut tx,
        &policy,
        ws.workspace_id,
        &target_kind,
        target_id,
        WorkspaceRole::Operator,
        false,
    )
    .await?;

    if !is_enabled {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "GitOps webhook endpoint is disabled",
        ));
    }

    if !verify_active_gitops_creator_in_tx(
        &mut tx,
        ws.workspace_id,
        created_by,
        id,
        &target_kind,
        target_id,
    )
    .await?
    {
        record_rejected_unapproved_in_tx(
            &mut tx,
            ws.workspace_id,
            id,
            "webhook creator lacks active GitOps and target permissions",
        )
        .await?;
        tx.commit().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "webhook creator lacks active GitOps and target permissions",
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

    #[test]
    fn gitops_rate_limiter_and_timestamp_validation_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let rl = GitopsWebhookRateLimiter::new(2, Duration::from_secs(60));
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let wh = Uuid::new_v4();
        assert!(rl.check(ip, wh).is_ok());
        assert!(rl.check(ip, wh).is_ok());
        let Err(err) = rl.check(ip, wh) else {
            return Err("3rd call within 60s must 429".into());
        };
        assert_eq!(err.code(), ErrorCode::RateLimited);

        // Single attacker IP spraying 5,000 random webhook UUIDs MUST be capped at MAX_WEBHOOK_KEYS_PER_IP
        // and MUST NOT exhaust the global map or starve a legitimate second IP.
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let legit_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mut allowed_attacker = 0usize;
        for _ in 0..5_000 {
            if rl.check(attacker_ip, Uuid::new_v4()).is_ok() {
                allowed_attacker += 1;
            }
        }
        assert_eq!(
            allowed_attacker, MAX_WEBHOOK_KEYS_PER_IP,
            "single attacker IP must be capped at {MAX_WEBHOOK_KEYS_PER_IP} distinct webhook UUIDs"
        );
        assert!(
            rl.check(legit_ip, Uuid::new_v4()).is_ok(),
            "legitimate IP must remain completely unaffected after attacker UUID spray"
        );

        let now = Utc::now().timestamp();
        let empty = HeaderMap::new();
        assert!(validate_optional_webhook_timestamp(&empty, now).is_ok());

        let mut ok_epoch = HeaderMap::new();
        ok_epoch.insert(
            HEADER_X_K8SAGENTS_TIMESTAMP,
            axum::http::HeaderValue::from_str(&(now - 10).to_string())?,
        );
        assert!(validate_optional_webhook_timestamp(&ok_epoch, now).is_ok());

        let mut ok_rfc = HeaderMap::new();
        ok_rfc.insert(
            HEADER_X_WEBHOOK_TIMESTAMP,
            axum::http::HeaderValue::from_str(&Utc::now().to_rfc3339())?,
        );
        assert!(validate_optional_webhook_timestamp(&ok_rfc, now).is_ok());

        let mut bad_fmt = HeaderMap::new();
        bad_fmt.insert(
            HEADER_X_K8SAGENTS_TIMESTAMP,
            axum::http::HeaderValue::from_static("not-a-timestamp"),
        );
        let Err((reason_bad, err_bad)) = validate_optional_webhook_timestamp(&bad_fmt, now) else {
            return Err("malformed timestamp must fail 400".into());
        };
        assert_eq!(reason_bad, GitopsRejectReason::TimestampInvalid);
        assert_eq!(err_bad.code(), ErrorCode::InvalidInput);

        let mut stale = HeaderMap::new();
        stale.insert(
            HEADER_X_K8SAGENTS_TIMESTAMP,
            axum::http::HeaderValue::from_str(&(now - 301).to_string())?,
        );
        let Err((reason_skew, err_skew)) = validate_optional_webhook_timestamp(&stale, now) else {
            return Err("stale >300s timestamp must fail 401".into());
        };
        assert_eq!(reason_skew, GitopsRejectReason::TimestampSkew);
        assert_eq!(err_skew.code(), ErrorCode::Unauthorized);
        Ok(())
    }
}
