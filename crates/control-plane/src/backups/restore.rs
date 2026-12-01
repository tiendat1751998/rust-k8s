//! Step-Up TOTP disaster recovery (`POST /api/v1/backups/runs/{id}/restore`) with zeroized transient `X25519` key.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, ErrorCode, NodeId,
    PolicyId, SecretRefName,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_RESTORE, canonical_payload_sha256, consume_four_eyes_defer_audit_in_tx,
};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::policies::row_to_run_dto;
use crate::backups::runs::{BACKUP_RPC_TIMEOUT, RUN_COLUMNS, mark_run_failed};
use crate::backups::verify::build_s3_auditor_from_config;
use crate::backups::{
    BackupRunDto, BackupRunStatus, BackupTriggerKind, parse_dest_kind, parse_driver,
    parse_x25519_key_b32,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

/// Request payload for `POST /api/v1/backups/runs/{id}/restore` (`admin` + `StepUpVerified`).
#[derive(Deserialize)]
pub struct RestoreRequest {
    pub dry_run: bool,
    #[serde(default)]
    pub secret_ref: Option<String>,
    /// Transient `X25519` private key (`hex` or `base64`); zeroized immediately after wire dispatch and never persisted.
    pub x25519_private_key: SecretString,
}

impl core::fmt::Debug for RestoreRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RestoreRequest")
            .field("dry_run", &self.dry_run)
            .field("secret_ref", &self.secret_ref)
            .field("x25519_private_key", &"[REDACTED]")
            .finish()
    }
}

/// Response returned after dispatching a dry-run or live backup restore to the node agent.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreRunResponse {
    pub run: BackupRunDto,
    pub dry_run: bool,
    pub message: Option<String>,
    pub detail: Option<serde_json::Value>,
}

/// `POST /api/v1/backups/runs/{id}/restore` (`admin` + `30s` `StepUpVerified`).
#[tracing::instrument(skip(state, headers, req), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, run_id = %source_run_id, dry_run = req.dry_run))]
pub async fn restore_run(
    State(state): State<AppState>,
    req_id: RequestId,
    (auth, ws, ClientIp(ip_addr)): (AuthUser, WorkspaceContext, ClientIp),
    headers: HeaderMap,
    Path(source_run_id): Path<BackupRunId>,
    Json(req): Json<RestoreRequest>,
) -> Result<impl IntoResponse, AppError> {
    // Enforce Workspace Admin RBAC and validate inputs + peek Step-Up BEFORE TX/consumption so bad target preserves Step-Up.
    ws.require(WorkspaceRole::Admin)?;

    // Decode & validate X25519 private key strictly in zeroizing memory; never log or store it.
    let priv_bytes =
        parse_x25519_key_b32(req.x25519_private_key.expose_secret(), "x25519_private_key")?;
    let transient_hex = Zeroizing::new(hex::encode(*priv_bytes));
    drop(priv_bytes);
    let wire_private_key = SecretString::from(transient_hex.as_str());
    drop(transient_hex);

    let override_secret_ref = req
        .secret_ref
        .as_deref()
        .map(SecretRefName::parse)
        .transpose()?;

    let restore_target = source_run_id.to_string();
    StepUpVerified::peek_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some((ACTION_BACKUP_RESTORE, &restore_target)),
    )
    .await?;

    // Phase 1 (TX1): Validate source snapshot run + policy containment, then release PG TX before external I/O.
    let mut tx1 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let source_sql =
        format!("SELECT {RUN_COLUMNS} FROM backup_runs WHERE id = $1 AND workspace_id = $2");
    let source_row = sqlx::query(&source_sql)
        .bind(source_run_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx1)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup run not found"))?;
    let source_run = row_to_run_dto(&source_row)?;

    if !matches!(
        source_run.trigger_kind,
        BackupTriggerKind::Cron | BackupTriggerKind::Manual
    ) || source_run.status != BackupRunStatus::Succeeded
    {
        tx1.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "only succeeded snapshot runs (cron or manual) can be restored",
        ));
    }
    let artifact_uri = source_run
        .artifact_uri
        .clone()
        .ok_or_else(|| AppError::new(ErrorCode::Conflict, "backup run has no artifact_uri"))?;
    let expected_sha256_manifest = source_run
        .sha256_manifest
        .clone()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::Conflict,
                "backup run has no sha256_manifest; cannot safely restore",
            )
        })?;

    let policy_row = sqlx::query(
        "SELECT id, node_id, driver, target_path_or_db, secret_ref, dest_kind, dest_uri \
         FROM backup_policies WHERE id = $1 AND workspace_id = $2",
    )
    .bind(source_run.policy_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx1)
    .await?;

    let policy_id = PolicyId::from(policy_row.try_get::<Uuid, _>("id")?);
    let node_id = NodeId::from(policy_row.try_get::<Uuid, _>("node_id")?);
    let driver_raw: String = policy_row.try_get("driver")?;
    let driver: BackupDriver = parse_driver(&driver_raw)?;
    let target_path_or_db: String = policy_row.try_get("target_path_or_db")?;
    let policy_secret_ref: String = policy_row.try_get("secret_ref")?;
    let dest_raw: String = policy_row.try_get("dest_kind")?;
    let dest_kind: BackupDestKind = parse_dest_kind(&dest_raw)?;
    let dest_uri: String = policy_row.try_get("dest_uri")?;
    validate_contained_artifact_uri(dest_kind, &dest_uri, &artifact_uri)?;
    let secret_ref = match override_secret_ref {
        Some(s) => s,
        None => SecretRefName::parse(&policy_secret_ref)?,
    };
    tx1.commit().await?;

    // External AWS IMDS/STS credential fetch + SigV4 presign strictly outside any PG transaction.
    let presigned_get_url = match dest_kind {
        BackupDestKind::S3Worm => {
            let auditor = build_s3_auditor_from_config(&state)?.ok_or_else(|| {
                AppError::new(
                    ErrorCode::InternalError,
                    "S3 auditor credentials not configured on control-plane",
                )
            })?;
            Some(auditor.presign_get_url_async(&artifact_uri, 300).await?)
        }
        BackupDestKind::LocalNfs => None,
    };

    // Phase 2 (TX2): Lock source run FOR SHARE -> consume 4-Eyes -> consume Step-Up -> insert restore -> audit LAST.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let locked_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM backup_runs WHERE id = $1 AND workspace_id = $2 FOR SHARE",
    )
    .bind(source_run_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if locked_status.as_deref() != Some(BackupRunStatus::Succeeded.as_str()) {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "source snapshot run is no longer available for restore",
        ));
    }

    let restore_run_id = BackupRunId::new_v4();
    sqlx::query(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status, artifact_uri, \
          sha256_manifest, bytes_uncompressed, bytes_compressed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(restore_run_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(policy_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(BackupTriggerKind::Restore.as_str())
    .bind(BackupRunStatus::Running.as_str())
    .bind(&artifact_uri)
    .bind(&source_run.sha256_manifest)
    .bind(source_run.bytes_uncompressed)
    .bind(source_run.bytes_compressed)
    .execute(&mut *tx)
    .await?;

    let four_eyes_audit = if !req.dry_run {
        let payload_sha256 = canonical_payload_sha256(&json!({
            "dry_run": false,
            "secret_ref": req.secret_ref,
        }));
        consume_four_eyes_defer_audit_in_tx(
            &mut tx,
            &state,
            ws.workspace_id,
            auth.user_id,
            req_id.as_uuid(),
            ip_addr,
            &headers,
            ACTION_BACKUP_RESTORE,
            &restore_target,
            &payload_sha256,
            true,
        )
        .await?
    } else {
        None
    };

    let _step_up = StepUpVerified::consume_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some((ACTION_BACKUP_RESTORE, &restore_target)),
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
            step_up: true,
            action: "backup_run.restore_dispatched",
            target_type: "backup_run",
            target_id: &restore_run_id.to_string(),
            metadata: json!({
                "source_run_id": source_run_id,
                "policy_id": policy_id,
                "node_id": node_id,
                "dry_run": req.dry_run,
                "driver": driver,
                "dest_kind": dest_kind,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let cmd = AgentCommand::RunRestore {
        run_id: restore_run_id,
        source_run_id,
        driver,
        target_path_or_db,
        secret_ref,
        dest_kind,
        artifact_uri,
        dry_run: req.dry_run,
        x25519_private_key: wire_private_key,
        presigned_get_url,
        expected_sha256_manifest: Some(expected_sha256_manifest),
        bwlimit_kbps: None,
        timeout_secs: None,
        driver_options: Default::default(),
    };

    let state_bg = state.clone();
    let ws_id = ws.workspace_id;
    let dry_run = req.dry_run;
    let resp = tokio::spawn(async move {
        let rpc_res = state_bg
            .tunnel_hub
            .dispatch_rpc_in_workspace(ws_id, node_id, cmd, BACKUP_RPC_TIMEOUT)
            .await;

        match rpc_res {
            Ok(AgentResponse::CommandOk { message, detail }) => {
                let mut tx2 = begin_workspace_tx(&state_bg.pool, ws_id).await?;
                let row = sqlx::query(&format!(
                    "UPDATE backup_runs SET status = 'succeeded', finished_at = now() \
                     WHERE id = $1 AND workspace_id = $2 RETURNING {RUN_COLUMNS}"
                ))
                .bind(restore_run_id.as_uuid())
                .bind(ws_id.as_uuid())
                .fetch_one(&mut *tx2)
                .await?;
                tx2.commit().await?;
                Ok(RestoreRunResponse {
                    run: row_to_run_dto(&row)?,
                    dry_run,
                    message,
                    detail,
                })
            }
            Ok(AgentResponse::Error { code, message }) => {
                let truncated: String = message.chars().take(500).collect();
                mark_run_failed(&state_bg.pool, ws_id, restore_run_id, &truncated).await?;
                Err(AppError::new(code, truncated))
            }
            Ok(_) => {
                let msg = "agent returned unexpected response variant for RunRestore";
                mark_run_failed(&state_bg.pool, ws_id, restore_run_id, msg).await?;
                Err(AppError::new(ErrorCode::InternalError, msg))
            }
            Err(err) => {
                let safe_msg = format!("restore dispatch failed ({})", err.code());
                mark_run_failed(&state_bg.pool, ws_id, restore_run_id, &safe_msg).await?;
                Err(err)
            }
        }
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("restore task join failed: {err}"),
        )
    })??;

    Ok(ok_json(&req_id, resp))
}
