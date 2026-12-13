//! `POST /api/v1/backups/runs/{id}/rollback` (`admin` + `30s` `StepUpVerified` + 4-Eyes) 1-click recovery from `pre_restore_run_id`.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::{BackupDestKind, BackupRunId, Capability, ErrorCode, SecretRefName};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row as _;

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_ROLLBACK, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::policies::{
    POLICY_COLUMNS, row_to_policy_dto, row_to_run_dto, validate_target_path_or_db,
};
use crate::backups::restore::{
    RestoreJobSpec, RestoreRunResponse, decode_wire_private_key, normalize_optional_secret_ref,
    spawn_restore_job,
};
use crate::backups::runs::RUN_COLUMNS;
use crate::backups::verify::build_s3_auditor_from_config;
use crate::backups::{BackupRunStatus, BackupTriggerKind};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

/// Request payload for `POST /api/v1/backups/runs/{id}/rollback` (`admin` + `StepUpVerified`).
#[derive(Deserialize)]
pub struct RollbackRequest {
    #[serde(default)]
    pub secret_ref: Option<String>,
    /// Transient `X25519` private key (`hex` or `base64`); zeroized immediately after wire dispatch and never persisted.
    pub x25519_private_key: SecretString,
}

impl core::fmt::Debug for RollbackRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RollbackRequest")
            .field("secret_ref", &self.secret_ref)
            .field("x25519_private_key", &"[REDACTED]")
            .finish()
    }
}

/// `POST /api/v1/backups/runs/{id}/rollback` (`admin` + `30s` `StepUpVerified` + 4-Eyes).
#[tracing::instrument(skip(state, headers, req), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, run_id = %source_run_id))]
pub async fn rollback_run(
    State(state): State<AppState>,
    req_id: RequestId,
    (auth, ws, policy, ClientIp(ip_addr)): (AuthUser, WorkspaceContext, PolicyEngine, ClientIp),
    headers: HeaderMap,
    Path(source_run_id): Path<BackupRunId>,
    Json(req): Json<RollbackRequest>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsWrite, WorkspaceRole::Admin)?;
    policy.require_workspace_admin()?;
    let wire_private_key = decode_wire_private_key(&req.x25519_private_key)?;
    let override_secret_ref = normalize_optional_secret_ref(req.secret_ref.as_deref())?;

    let rollback_target = source_run_id.to_string();
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_BACKUP_ROLLBACK, &rollback_target)),
    )
    .await?;

    // TX1: Validate source run -> pre_restore_run_id (succeeded pre_restore in same workspace) -> policy & effective target.
    let mut tx1 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let run_sql =
        format!("SELECT {RUN_COLUMNS} FROM backup_runs WHERE id = $1 AND workspace_id = $2");
    let source_row = sqlx::query(&run_sql)
        .bind(source_run_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx1)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup run not found"))?;
    let source_run = row_to_run_dto(&source_row)?;

    if source_run.trigger_kind != BackupTriggerKind::Restore {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "only restore runs can be rolled back",
        ));
    }

    if matches!(
        source_run.status,
        BackupRunStatus::Queued | BackupRunStatus::Running
    ) {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "cannot roll back a restore run while it is still queued or running",
        ));
    }

    let Some(pre_restore_run_id) = source_run.pre_restore_run_id else {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup run does not have an associated pre_restore snapshot for rollback",
        ));
    };

    let pre_row = sqlx::query(&run_sql)
        .bind(pre_restore_run_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx1)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Conflict,
                "associated pre_restore snapshot no longer exists in workspace",
            )
        })?;
    let pre_run = row_to_run_dto(&pre_row)?;

    if pre_run.trigger_kind != BackupTriggerKind::PreRestore
        || pre_run.status != BackupRunStatus::Succeeded
    {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "associated pre_restore snapshot did not succeed; cannot roll back",
        ));
    }

    let artifact_uri = pre_run.artifact_uri.clone().ok_or_else(|| {
        AppError::new(
            ErrorCode::Conflict,
            "pre_restore snapshot has no artifact_uri",
        )
    })?;
    let expected_sha256_manifest = pre_run
        .sha256_manifest
        .clone()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Conflict,
                "pre_restore snapshot has no sha256_manifest; cannot safely roll back",
            )
        })?;

    let policy_sql =
        format!("SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2");
    let policy_row = sqlx::query(&policy_sql)
        .bind(pre_run.policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_one(&mut *tx1)
        .await?;
    let policy = row_to_policy_dto(&policy_row)?;
    validate_contained_artifact_uri(policy.dest_kind, &policy.dest_uri, &artifact_uri)?;

    let node_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
    )
    .bind(pre_run.node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx1)
    .await?;
    if !node_exists {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "pre_restore node_id does not exist in active workspace",
        ));
    }

    let (effective_target, target_from_policy_fallback) = match pre_run
        .run_metadata
        .get("effective_target_path_or_db")
        .and_then(|v| v.as_str())
    {
        Some(stored) => (validate_target_path_or_db(policy.driver, stored)?, false),
        None => (policy.target_path_or_db.clone(), true),
    };
    let effective_secret_ref = match override_secret_ref.as_ref() {
        Some(sr) => sr.clone(),
        None => match pre_run
            .run_metadata
            .get("effective_secret_ref")
            .and_then(|v| v.as_str())
        {
            Some(stored) => SecretRefName::parse(stored)?,
            None => SecretRefName::parse(&policy.secret_ref)?,
        },
    };
    tx1.commit().await?;

    if matches!(
        policy.dest_kind,
        BackupDestKind::S3Worm | BackupDestKind::S3Standard
    ) && build_s3_auditor_from_config(&state)?.is_none()
    {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "S3 auditor credentials not configured on control-plane",
        ));
    }

    // TX2: Lock policy -> lock source & pre_restore runs FOR SHARE -> consume 4-Eyes -> consume Step-Up -> queue rollback -> audit.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let locked_policy_target: Option<String> = sqlx::query_scalar(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING target_path_or_db",
    )
    .bind(policy.id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(locked_policy_target) = locked_policy_target else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup policy no longer exists in workspace",
        ));
    };
    if target_from_policy_fallback && locked_policy_target != effective_target {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "backup policy target changed concurrently during rollback validation",
        ));
    }

    let source_locked = sqlx::query(
        "SELECT trigger_kind, status, pre_restore_run_id \
         FROM backup_runs WHERE id = $1 AND workspace_id = $2 FOR SHARE",
    )
    .bind(source_run_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(source_locked_row) = source_locked else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "source restore run is no longer available for rollback",
        ));
    };
    let source_trigger: String = source_locked_row.try_get("trigger_kind")?;
    let source_status: String = source_locked_row.try_get("status")?;
    let source_pre_id: Option<uuid::Uuid> = source_locked_row.try_get("pre_restore_run_id")?;
    if source_trigger != BackupTriggerKind::Restore.as_str()
        || matches!(source_status.as_str(), "queued" | "running")
        || source_pre_id != Some(pre_restore_run_id.as_uuid())
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "only completed restore runs can be rolled back",
        ));
    }

    let pre_locked = sqlx::query(
        "SELECT trigger_kind, status, node_id \
         FROM backup_runs WHERE id = $1 AND workspace_id = $2 FOR SHARE",
    )
    .bind(pre_restore_run_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(pre_locked_row) = pre_locked else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "pre_restore snapshot is no longer available for rollback",
        ));
    };
    let pre_trigger: String = pre_locked_row.try_get("trigger_kind")?;
    let pre_status: String = pre_locked_row.try_get("status")?;
    let pre_node_id: uuid::Uuid = pre_locked_row.try_get("node_id")?;
    if pre_trigger != BackupTriggerKind::PreRestore.as_str()
        || pre_status != BackupRunStatus::Succeeded.as_str()
        || pre_node_id != pre_run.node_id.as_uuid()
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "pre_restore snapshot is no longer available for rollback",
        ));
    }

    let rollback_run_id = BackupRunId::new_v4();
    let seed_meta = json!({
        "dry_run": false,
        "rollback_of_run_id": source_run_id,
        "pre_restore_run_id": pre_restore_run_id,
        "effective_target_path_or_db": effective_target,
        "effective_secret_ref": effective_secret_ref.as_str(),
        "create_pre_restore_snapshot": false,
    });
    let insert_sql = format!(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, artifact_uri, \
          sha256_manifest, bytes_uncompressed, bytes_compressed, source_run_id, run_metadata) \
         VALUES ($1, $2, $3, $4, $5, $6, 'queued', $7, $8, $9, $10, $11, $12) \
         RETURNING {RUN_COLUMNS}"
    );
    let rollback_row = sqlx::query(&insert_sql)
        .bind(rollback_run_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .bind(policy.id.as_uuid())
        .bind(pre_run.node_id.as_uuid())
        .bind(BackupTriggerKind::Restore.as_str())
        .bind(BackupRunStatus::Queued.as_str())
        .bind(&artifact_uri)
        .bind(&pre_run.sha256_manifest)
        .bind(pre_run.bytes_uncompressed)
        .bind(pre_run.bytes_compressed)
        .bind(pre_restore_run_id.as_uuid())
        .bind(seed_meta)
        .fetch_one(&mut *tx)
        .await?;
    let queued_dto = row_to_run_dto(&rollback_row)?;

    let payload_sha256 = canonical_payload_sha256(&json!({
        "action": "rollback",
        "source_run_id": source_run_id,
        "pre_restore_run_id": pre_restore_run_id,
        "secret_ref": override_secret_ref.as_ref().map(SecretRefName::as_str),
    }));
    let four_eyes_audit = consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ws.workspace_id,
        auth.user_id,
        ws.role,
        auth.session_id.is_some(),
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_BACKUP_ROLLBACK,
        &rollback_target,
        &payload_sha256,
        peeked.used_totp,
    )
    .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_BACKUP_ROLLBACK, &rollback_target)),
    )
    .await?;

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "backup_run.rollback_dispatched",
            target_type: "backup_run",
            target_id: &rollback_run_id.to_string(),
            metadata: json!({
                "source_run_id": source_run_id,
                "pre_restore_run_id": pre_restore_run_id,
                "policy_id": policy.id,
                "node_id": pre_run.node_id,
                "effective_node_id": pre_run.node_id,
                "effective_target_path_or_db": &effective_target,
                "driver": policy.driver,
                "dest_kind": policy.dest_kind,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    spawn_restore_job(
        &state,
        RestoreJobSpec {
            workspace_id: ws.workspace_id,
            policy,
            restore_run_id: rollback_run_id,
            source_run_id: pre_restore_run_id,
            effective_node_id: pre_run.node_id,
            effective_target,
            effective_secret_ref,
            artifact_uri,
            expected_sha256_manifest,
            dry_run: false,
            create_pre_restore: false,
            wire_private_key,
        },
    );

    Ok((
        StatusCode::ACCEPTED,
        ok_json(
            &req_id,
            RestoreRunResponse {
                run: queued_dto,
                dry_run: false,
                message: None,
                detail: None,
            },
        ),
    ))
}
