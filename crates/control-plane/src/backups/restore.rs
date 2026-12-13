//! Async `202 Accepted` Step-Up TOTP disaster recovery (`POST /api/v1/backups/runs/{id}/restore`) with `pre_restore` & zeroized `X25519` key.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, Capability, ErrorCode,
    InStreamRedactor, NodeId, PolicyId, SecretRefName, WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_RESTORE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::policies::{
    POLICY_COLUMNS, row_to_policy_dto, row_to_run_dto, validate_target_path_or_db,
};
use crate::backups::runs::{
    RUN_COLUMNS, dispatch_ad_hoc_backup, mark_run_failed_with_logs, merge_run_metadata,
    policy_rpc_timeout, release_idle_policy_lock_in_tx,
};
use crate::backups::verify::build_s3_auditor_from_config;
use crate::backups::{
    BackupPolicyDto, BackupRunDto, BackupRunStatus, BackupTriggerKind, parse_x25519_key_b32,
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
    #[serde(default)]
    pub target_node_id: Option<NodeId>,
    #[serde(default)]
    pub target_path_or_db_override: Option<String>,
    #[serde(default)]
    pub create_pre_restore_snapshot: Option<bool>,
}

impl core::fmt::Debug for RestoreRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RestoreRequest")
            .field("dry_run", &self.dry_run)
            .field("secret_ref", &self.secret_ref)
            .field("target_node_id", &self.target_node_id)
            .field(
                "target_path_or_db_override",
                &self.target_path_or_db_override,
            )
            .field(
                "create_pre_restore_snapshot",
                &self.create_pre_restore_snapshot,
            )
            .field("x25519_private_key", &"[REDACTED]")
            .finish()
    }
}

/// Response returned after queueing a dry-run, live restore, or rollback (`202 Accepted`).
#[derive(Debug, Clone, Serialize)]
pub struct RestoreRunResponse {
    pub run: BackupRunDto,
    pub dry_run: bool,
    pub message: Option<String>,
    pub detail: Option<Value>,
}

pub(crate) fn decode_wire_private_key(raw: &SecretString) -> Result<SecretString, AppError> {
    let priv_bytes = parse_x25519_key_b32(raw.expose_secret(), "x25519_private_key")?;
    let transient_hex = Zeroizing::new(hex::encode(*priv_bytes));
    drop(priv_bytes);
    let wire_private_key = SecretString::from(transient_hex.as_str());
    drop(transient_hex);
    Ok(wire_private_key)
}

pub(crate) fn normalize_optional_secret_ref(
    raw: Option<&str>,
) -> Result<Option<SecretRefName>, AppError> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretRefName::parse)
        .transpose()
        .map_err(AppError::from)
}

/// `POST /api/v1/backups/runs/{id}/restore` (`admin` + `30s` `StepUpVerified` + 4-Eyes).
#[tracing::instrument(skip(state, headers, req), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, run_id = %source_run_id, dry_run = req.dry_run))]
pub async fn restore_run(
    State(state): State<AppState>,
    req_id: RequestId,
    (auth, ws, policy, ClientIp(ip_addr)): (AuthUser, WorkspaceContext, PolicyEngine, ClientIp),
    headers: HeaderMap,
    Path(source_run_id): Path<BackupRunId>,
    Json(req): Json<RestoreRequest>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsWrite, WorkspaceRole::Admin)?;
    policy.require_workspace_admin()?;
    let wire_private_key = decode_wire_private_key(&req.x25519_private_key)?;
    let override_secret_ref = normalize_optional_secret_ref(req.secret_ref.as_deref())?;
    let clean_target_override = req
        .target_path_or_db_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let restore_target = source_run_id.to_string();
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_BACKUP_RESTORE, &restore_target)),
    )
    .await?;

    // Phase 1 (TX1): Validate source run, policy containment, target_node_id, and target override.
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

    let policy_sql =
        format!("SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2");
    let policy_row = sqlx::query(&policy_sql)
        .bind(source_run.policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_one(&mut *tx1)
        .await?;
    let policy = row_to_policy_dto(&policy_row)?;
    validate_contained_artifact_uri(policy.dest_kind, &policy.dest_uri, &artifact_uri)?;

    let effective_node_id = match req.target_node_id {
        Some(target_nid) => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM nodes WHERE id = $1 AND workspace_id = $2)",
            )
            .bind(target_nid.as_uuid())
            .bind(ws.workspace_id.as_uuid())
            .fetch_one(&mut *tx1)
            .await?;
            if !exists {
                tx1.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "target_node_id does not exist in active workspace",
                ));
            }
            target_nid
        }
        None => policy.node_id,
    };

    let effective_target = match clean_target_override.as_deref() {
        Some(ovr) => validate_target_path_or_db(policy.driver, ovr)?,
        None => policy.target_path_or_db.clone(),
    };
    let effective_secret_ref = match override_secret_ref.as_ref() {
        Some(sr) => sr.clone(),
        None => SecretRefName::parse(&policy.secret_ref)?,
    };
    let create_pre_restore = if req.dry_run {
        false
    } else {
        req.create_pre_restore_snapshot.unwrap_or(matches!(
            policy.driver,
            BackupDriver::Postgres | BackupDriver::Mysql | BackupDriver::Mongodb
        ))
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

    // Phase 2 (TX2): Lock policy -> lock source run FOR SHARE -> consume 4-Eyes -> consume Step-Up -> queue restore -> audit LAST.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    sqlx::query(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy.id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let locked_source = sqlx::query_as::<_, (String, String)>(
        "SELECT trigger_kind, status FROM backup_runs WHERE id = $1 AND workspace_id = $2 FOR SHARE",
    )
    .bind(source_run_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some((locked_trigger, locked_status)) = locked_source else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "source snapshot run is no longer available for restore",
        ));
    };
    if !matches!(locked_trigger.as_str(), "cron" | "manual")
        || locked_status != BackupRunStatus::Succeeded.as_str()
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "source snapshot run is no longer available for restore",
        ));
    }

    let restore_run_id = BackupRunId::new_v4();
    let seed_meta = json!({
        "dry_run": req.dry_run,
        "effective_target_path_or_db": effective_target,
        "effective_secret_ref": effective_secret_ref.as_str(),
        "create_pre_restore_snapshot": create_pre_restore,
    });
    let insert_sql = format!(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, artifact_uri, \
          sha256_manifest, bytes_uncompressed, bytes_compressed, source_run_id, run_metadata) \
         VALUES ($1, $2, $3, $4, $5, $6, 'queued', $7, $8, $9, $10, $11, $12) \
         RETURNING {RUN_COLUMNS}"
    );
    let restore_row = sqlx::query(&insert_sql)
        .bind(restore_run_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .bind(policy.id.as_uuid())
        .bind(effective_node_id.as_uuid())
        .bind(BackupTriggerKind::Restore.as_str())
        .bind(BackupRunStatus::Queued.as_str())
        .bind(&artifact_uri)
        .bind(&source_run.sha256_manifest)
        .bind(source_run.bytes_uncompressed)
        .bind(source_run.bytes_compressed)
        .bind(source_run_id.as_uuid())
        .bind(seed_meta)
        .fetch_one(&mut *tx)
        .await?;
    let queued_dto = row_to_run_dto(&restore_row)?;

    let four_eyes_audit = if !req.dry_run {
        let payload_sha256 = canonical_payload_sha256(&json!({
            "dry_run": false,
            "secret_ref": override_secret_ref.as_ref().map(SecretRefName::as_str),
            "target_node_id": req.target_node_id,
            "target_path_or_db_override": clean_target_override,
            "create_pre_restore_snapshot": create_pre_restore,
        }));
        consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            &state,
            ws.workspace_id,
            auth.user_id,
            ws.role,
            auth.session_id.is_some(),
            req_id.as_uuid(),
            ip_addr,
            &headers,
            ACTION_BACKUP_RESTORE,
            &restore_target,
            &payload_sha256,
            peeked.used_totp,
        )
        .await?
    } else {
        None
    };

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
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
            step_up: step_up.used_totp,
            action: "backup_run.restore_dispatched",
            target_type: "backup_run",
            target_id: &restore_run_id.to_string(),
            metadata: json!({
                "source_run_id": source_run_id,
                "policy_id": policy.id,
                "node_id": effective_node_id,
                "effective_node_id": effective_node_id,
                "effective_target_path_or_db": &effective_target,
                "dry_run": req.dry_run,
                "driver": policy.driver,
                "dest_kind": policy.dest_kind,
                "create_pre_restore_snapshot": create_pre_restore,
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
            restore_run_id,
            source_run_id,
            effective_node_id,
            effective_target,
            effective_secret_ref,
            artifact_uri,
            expected_sha256_manifest,
            dry_run: req.dry_run,
            create_pre_restore,
            wire_private_key,
        },
    );

    Ok((
        StatusCode::ACCEPTED,
        ok_json(
            &req_id,
            RestoreRunResponse {
                run: queued_dto,
                dry_run: req.dry_run,
                message: None,
                detail: None,
            },
        ),
    ))
}

pub(crate) struct RestoreJobSpec {
    pub workspace_id: WorkspaceId,
    pub policy: BackupPolicyDto,
    pub restore_run_id: BackupRunId,
    pub source_run_id: BackupRunId,
    pub effective_node_id: NodeId,
    pub effective_target: String,
    pub effective_secret_ref: SecretRefName,
    pub artifact_uri: String,
    pub expected_sha256_manifest: String,
    pub dry_run: bool,
    pub create_pre_restore: bool,
    pub wire_private_key: SecretString,
}

pub(crate) fn spawn_restore_job(state: &AppState, spec: RestoreJobSpec) {
    let state_bg = state.clone();
    let cancel = state.shutdown.child_token();
    let ws_id = spec.workspace_id;
    let policy_id = spec.policy.id;
    let exec_node_id = spec.effective_node_id;
    let run_id = spec.restore_run_id;
    tokio::spawn(async move {
        let permit = tokio::select! {
            _ = cancel.cancelled() => {
                record_restore_failure_logged(
                    &state_bg,
                    ws_id,
                    policy_id,
                    exec_node_id,
                    run_id,
                    "restore job cancelled due to server shutdown",
                )
                .await;
                return;
            }
            res = state_bg.backup_runtime.semaphore.acquire() => match res {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(workspace_id = %ws_id, run_id = %run_id, error = %err, "backup runtime semaphore closed");
                    record_restore_failure_logged(
                        &state_bg,
                        ws_id,
                        policy_id,
                        exec_node_id,
                        run_id,
                        "backup runtime semaphore closed",
                    )
                    .await;
                    return;
                }
            }
        };
        let _permit = permit;
        if let Err(err) = execute_restore_job(&state_bg, spec).await {
            tracing::warn!(workspace_id = %ws_id, run_id = %run_id, error = ?err, "background restore job failed");
            record_restore_failure_logged(
                &state_bg,
                ws_id,
                policy_id,
                exec_node_id,
                run_id,
                &format!("restore execution failed ({})", err.code()),
            )
            .await;
        }
    });
}

async fn execute_restore_job(state: &AppState, spec: RestoreJobSpec) -> Result<(), AppError> {
    let RestoreJobSpec {
        workspace_id,
        policy,
        restore_run_id,
        source_run_id,
        effective_node_id,
        effective_target,
        effective_secret_ref,
        artifact_uri,
        expected_sha256_manifest,
        dry_run,
        create_pre_restore,
        wire_private_key,
    } = spec;

    let mut start_tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    sqlx::query(
        "UPDATE backup_policies \
         SET locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => timeout_secs)) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy.id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *start_tx)
    .await?;
    sqlx::query(
        "UPDATE backup_runs \
         SET status = 'running', phase = 'preflight' \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(restore_run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .execute(&mut *start_tx)
    .await?;
    start_tx.commit().await?;

    if create_pre_restore && !dry_run {
        match dispatch_ad_hoc_backup(
            state,
            workspace_id,
            &policy,
            effective_node_id,
            &effective_target,
            &effective_secret_ref,
            BackupTriggerKind::PreRestore,
            Some(restore_run_id),
        )
        .await
        {
            Ok(pre_run) if pre_run.status == BackupRunStatus::Succeeded => {}
            Ok(pre_run) => {
                let msg = format!(
                    "pre_restore safety snapshot did not succeed (status: {})",
                    pre_run.status
                );
                record_restore_failure_logged(
                    state,
                    workspace_id,
                    policy.id,
                    effective_node_id,
                    restore_run_id,
                    &msg,
                )
                .await;
                return Err(AppError::new(ErrorCode::Conflict, msg));
            }
            Err(err) => {
                let msg = format!("pre_restore safety snapshot failed ({})", err.code());
                record_restore_failure_logged(
                    state,
                    workspace_id,
                    policy.id,
                    effective_node_id,
                    restore_run_id,
                    &msg,
                )
                .await;
                return Err(err);
            }
        }
    }

    // Presign GET URL ONLY AFTER pre_restore safety snapshot succeeds (scaled to 300..=3600s).
    let presign_ttl = u64::try_from(policy.timeout_secs)
        .unwrap_or(1_800)
        .clamp(300, 3_600);
    let presigned_get_url = match policy.dest_kind {
        BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
            let Some(auditor) = build_s3_auditor_from_config(state)? else {
                let msg = "S3 auditor credentials not configured on control-plane";
                record_restore_failure_logged(
                    state,
                    workspace_id,
                    policy.id,
                    effective_node_id,
                    restore_run_id,
                    msg,
                )
                .await;
                return Err(AppError::new(ErrorCode::InternalError, msg));
            };
            match auditor
                .presign_get_url_async(&artifact_uri, presign_ttl)
                .await
            {
                Ok(u) => Some(u),
                Err(err) => {
                    let msg = format!("S3 presign failed ({})", err.code());
                    record_restore_failure_logged(
                        state,
                        workspace_id,
                        policy.id,
                        effective_node_id,
                        restore_run_id,
                        &msg,
                    )
                    .await;
                    return Err(err);
                }
            }
        }
        BackupDestKind::LocalNfs => None,
    };

    let rpc_timeout: Duration = policy_rpc_timeout(&policy);
    let cmd = AgentCommand::RunRestore {
        run_id: restore_run_id,
        source_run_id,
        driver: policy.driver,
        target_path_or_db: effective_target,
        secret_ref: effective_secret_ref,
        dest_kind: policy.dest_kind,
        artifact_uri,
        dry_run,
        x25519_private_key: wire_private_key,
        presigned_get_url,
        expected_sha256_manifest: Some(expected_sha256_manifest),
        bwlimit_kbps: policy.bwlimit_kbps.and_then(|v| u32::try_from(v).ok()),
        timeout_secs: u32::try_from(policy.timeout_secs).ok(),
        driver_options: policy.driver_options.clone(),
    };

    let rpc_res = tokio::select! {
        biased;
        _ = state.shutdown.cancelled() => {
            Err(AppError::new(ErrorCode::InternalError, "restore job cancelled due to server shutdown"))
        }
        res = state.tunnel_hub.dispatch_rpc_in_workspace(workspace_id, effective_node_id, cmd, rpc_timeout) => res,
    };

    match rpc_res {
        Ok(AgentResponse::CommandOk { message, detail }) => {
            let drained_logs = state.backup_runtime.coalescer.finish_run(
                workspace_id,
                effective_node_id,
                restore_run_id.as_uuid(),
            );
            let mut extra = Map::new();
            if let Some(m) = message {
                extra.insert("restore_message".to_owned(), Value::String(m));
            }
            if let Some(d) = detail {
                extra.insert("restore_detail".to_owned(), d);
            }
            let extra_val = Value::Object(extra);

            let mut tx2 = begin_workspace_tx(&state.pool, workspace_id).await?;
            let existing_meta: Value = sqlx::query_scalar(
                "SELECT COALESCE(run_metadata, '{}'::jsonb) FROM backup_runs WHERE id = $1 AND workspace_id = $2",
            )
            .bind(restore_run_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx2)
            .await?
            .unwrap_or_else(|| json!({}));

            let merged = merge_run_metadata(&existing_meta, &json!({}), &extra_val, &drained_logs);
            sqlx::query(
                "UPDATE backup_runs \
                 SET status = 'succeeded', phase = 'completed', run_metadata = $3, finished_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(restore_run_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .bind(merged)
            .execute(&mut *tx2)
            .await?;
            release_idle_policy_lock_in_tx(&mut tx2, workspace_id, policy.id).await?;
            tx2.commit().await?;
            Ok(())
        }
        Ok(AgentResponse::Error { code, message }) => {
            let truncated: String = InStreamRedactor::redact_str(&message)
                .chars()
                .take(500)
                .collect();
            record_restore_failure_logged(
                state,
                workspace_id,
                policy.id,
                effective_node_id,
                restore_run_id,
                &truncated,
            )
            .await;
            Err(AppError::new(code, truncated))
        }
        Ok(_) => {
            let msg = "agent returned unexpected response variant for RunRestore";
            record_restore_failure_logged(
                state,
                workspace_id,
                policy.id,
                effective_node_id,
                restore_run_id,
                msg,
            )
            .await;
            Err(AppError::new(ErrorCode::InternalError, msg))
        }
        Err(err) => {
            let safe_msg = format!("restore dispatch failed ({})", err.code());
            record_restore_failure_logged(
                state,
                workspace_id,
                policy.id,
                effective_node_id,
                restore_run_id,
                &safe_msg,
            )
            .await;
            Err(err)
        }
    }
}

async fn record_restore_failure_logged(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    exec_node_id: NodeId,
    run_id: BackupRunId,
    message: &str,
) {
    if let Err(err) = mark_restore_failed_and_release(
        state,
        workspace_id,
        policy_id,
        exec_node_id,
        run_id,
        message,
    )
    .await
    {
        tracing::warn!(
            workspace_id = %workspace_id,
            policy_id = %policy_id,
            run_id = %run_id,
            error = ?err,
            "failed recording terminal restore failure state"
        );
    }
}

async fn mark_restore_failed_and_release(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    exec_node_id: NodeId,
    run_id: BackupRunId,
    message: &str,
) -> Result<(), AppError> {
    let drained_logs =
        state
            .backup_runtime
            .coalescer
            .finish_run(workspace_id, exec_node_id, run_id.as_uuid());
    mark_run_failed_with_logs(&state.pool, workspace_id, run_id, message, &drained_logs).await?;
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    release_idle_policy_lock_in_tx(&mut tx, workspace_id, policy_id).await?;
    tx.commit().await?;
    Ok(())
}
