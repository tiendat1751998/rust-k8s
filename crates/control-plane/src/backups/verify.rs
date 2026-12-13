//! `POST /api/v1/backups/runs/{id}/verify` (`Operator+`) handler and `local_nfs` streaming verifier.

use std::net::IpAddr;
use std::path::{Component, Path as FsPath, PathBuf};

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{BackupDestKind, BackupRunId, Capability, ErrorCode, UserId, WorkspaceId};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::policies::row_to_run_dto;
use crate::backups::runs::RUN_COLUMNS;
use crate::backups::s3_auditor::{BACKUP_HEADER_LEN, verify_k8sbk1_header, verify_sha256_ct};
use crate::backups::{
    BackupRunDto, BackupRunStatus, BackupTriggerKind, parse_dest_kind, parse_x25519_key_b32,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

pub use crate::backups::s3_auditor::{
    S3AuditorClient, S3AuditorConfig, VerifiedArtifactReport, verify_s3_artifact_with_client,
};

/// Response returned by `POST /api/v1/backups/runs/{id}/verify`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyRunResponse {
    pub verified: bool,
    pub run: BackupRunDto,
    pub object_lock_mode: Option<String>,
    pub object_lock_retain_until: Option<String>,
}

/// `POST /api/v1/backups/runs/{id}/verify` (`operator+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, run_id = %run_id))]
pub async fn verify_run(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    ClientIp(ip_addr): ClientIp,
    Path(run_id): Path<BackupRunId>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsWrite, WorkspaceRole::Operator)?;
    let auditor = build_s3_auditor_from_config(&state)?;
    let resp = execute_verify_run(
        &state.pool,
        *state.audit_chain_key.as_bytes(),
        ws.workspace_id,
        Some(auth.user_id),
        req_id.as_uuid(),
        ip_addr,
        run_id,
        auditor.as_ref(),
    )
    .await?;
    Ok(ok_json(&req_id, resp))
}

pub(crate) fn build_s3_auditor_from_config(
    state: &AppState,
) -> Result<Option<S3AuditorClient>, AppError> {
    let explicit_region = state
        .config
        .s3_auditor_region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(ak), Some(sk)) = (
        state.config.s3_auditor_access_key_id.clone(),
        state.config.s3_auditor_secret_access_key.clone(),
    ) {
        let region = explicit_region
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "S3_AUDITOR_REGION is required when S3 auditor credentials are configured",
                )
            })?
            .to_owned();
        let cfg = S3AuditorConfig {
            endpoint_url: state.config.s3_auditor_endpoint_url.clone(),
            region,
            access_key_id: ak,
            secret_access_key: sk,
            #[cfg(any(test, feature = "test-support"))]
            allow_insecure_http_for_tests: state.config.allow_insecure_s3_for_tests,
        };
        return Ok(Some(S3AuditorClient::new(cfg)?));
    }
    let use_aws_provider = state.config.aws.has_explicit_sources()
        || (!state.config.aws.ec2_metadata_disabled && explicit_region.is_some());
    if !use_aws_provider {
        return Ok(None);
    }
    let region = explicit_region
        .or_else(|| {
            state
                .config
                .aws
                .region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "S3_AUDITOR_REGION or AWS_REGION is required for S3 auditor STS credentials",
            )
        })?
        .to_owned();
    Ok(Some(S3AuditorClient::from_shared_aws_provider(
        state.config.s3_auditor_endpoint_url.clone(),
        region,
        std::sync::Arc::clone(&state.aws_provider),
        #[cfg(any(test, feature = "test-support"))]
        state.config.allow_insecure_s3_for_tests,
    )?))
}

/// Inserts a `trigger_kind = 'verify'` run row, validates via Read-Only S3 Auditor / NFS, and updates status.
#[allow(clippy::too_many_arguments)]
pub async fn execute_verify_run(
    pool: &PgPool,
    audit_chain_key: [u8; 32],
    workspace_id: WorkspaceId,
    actor_user_id: Option<UserId>,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    source_run_id: BackupRunId,
    s3_auditor: Option<&S3AuditorClient>,
) -> Result<VerifyRunResponse, AppError> {
    execute_verify_run_with_mode(
        pool,
        audit_chain_key,
        workspace_id,
        actor_user_id,
        request_id,
        ip_addr,
        source_run_id,
        s3_auditor,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_verify_run_with_mode(
    pool: &PgPool,
    audit_chain_key: [u8; 32],
    workspace_id: WorkspaceId,
    actor_user_id: Option<UserId>,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    source_run_id: BackupRunId,
    s3_auditor: Option<&S3AuditorClient>,
    allow_auto_verify_in_progress: bool,
) -> Result<VerifyRunResponse, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let source_sql =
        format!("SELECT {RUN_COLUMNS} FROM backup_runs WHERE id = $1 AND workspace_id = $2");
    let source_row = sqlx::query(&source_sql)
        .bind(source_run_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup run not found"))?;
    let source_run = row_to_run_dto(&source_row)?;

    let status_ok = source_run.status == BackupRunStatus::Succeeded
        || (allow_auto_verify_in_progress
            && source_run.status == BackupRunStatus::Running
            && source_run.artifact_uri.is_some());
    if !status_ok {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "only succeeded backup runs can be verified",
        ));
    }
    let artifact_uri = source_run
        .artifact_uri
        .clone()
        .ok_or_else(|| AppError::new(ErrorCode::Conflict, "backup run is missing artifact_uri"))?;
    let expected_sha = source_run.sha256_manifest.clone().ok_or_else(|| {
        AppError::new(ErrorCode::Conflict, "backup run is missing sha256_manifest")
    })?;

    let policy_row = sqlx::query(
        "SELECT dest_kind, dest_uri, x25519_public_key FROM backup_policies \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(source_run.policy_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let dest_kind_raw: String = policy_row.try_get("dest_kind")?;
    let dest_kind = parse_dest_kind(&dest_kind_raw)?;
    let dest_uri: String = policy_row.try_get("dest_uri")?;
    validate_contained_artifact_uri(dest_kind, &dest_uri, &artifact_uri)?;
    let pubkey_raw: String = policy_row.try_get("x25519_public_key")?;
    let expected_pub = parse_x25519_key_b32(&pubkey_raw, "x25519_public_key")?;

    let verify_run_id = BackupRunId::new_v4();
    sqlx::query(
        "INSERT INTO backup_runs \
         (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, artifact_uri, \
          sha256_manifest, bytes_uncompressed, bytes_compressed, source_run_id) \
         VALUES ($1, $2, $3, $4, $5, $6, 'verifying', $7, $8, $9, $10, $11)",
    )
    .bind(verify_run_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(source_run.policy_id.as_uuid())
    .bind(source_run.node_id.as_uuid())
    .bind(BackupTriggerKind::Verify.as_str())
    .bind(BackupRunStatus::Running.as_str())
    .bind(&artifact_uri)
    .bind(&expected_sha)
    .bind(source_run.bytes_uncompressed)
    .bind(source_run.bytes_compressed)
    .bind(source_run_id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let pool_bg = pool.clone();
    let auditor_bg = s3_auditor.cloned();
    tokio::spawn(async move {
        let verify_res = match dest_kind {
            BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
                if let Some(ref client) = auditor_bg {
                    verify_s3_artifact_with_client(
                        client,
                        &artifact_uri,
                        &expected_sha,
                        &expected_pub,
                    )
                    .await
                } else {
                    Err(AppError::new(
                        ErrorCode::InternalError,
                        "S3 auditor credentials not configured on control-plane",
                    ))
                }
            }
            BackupDestKind::LocalNfs => {
                verify_local_nfs_artifact(&dest_uri, &artifact_uri, &expected_sha, &expected_pub)
                    .await
            }
        };

        let mut tx2 = begin_workspace_tx(&pool_bg, workspace_id).await?;
        match verify_res {
            Ok(report) => {
                sqlx::query(
                    "UPDATE backup_runs SET verified_at = now() \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(source_run_id.as_uuid())
                .bind(workspace_id.as_uuid())
                .execute(&mut *tx2)
                .await?;
                let row = sqlx::query(&format!(
                    "UPDATE backup_runs SET status = 'succeeded', phase = 'completed', verified_at = now(), finished_at = now() \
                     WHERE id = $1 AND workspace_id = $2 RETURNING {RUN_COLUMNS}"
                ))
                .bind(verify_run_id.as_uuid())
                .bind(workspace_id.as_uuid())
                .fetch_one(&mut *tx2)
                .await?;
                let dto = row_to_run_dto(&row)?;
                record_audit_event(
                    &mut tx2,
                    &audit_chain_key,
                    AuditEventInsert {
                        workspace_id,
                        actor_user_id,
                        request_id,
                        step_up: false,
                        action: "backup_run.verified",
                        target_type: "backup_run",
                        target_id: &dto.id.to_string(),
                        metadata: json!({
                            "source_run_id": source_run_id,
                            "object_lock_mode": report.object_lock_mode,
                            "content_length": report.content_length,
                        }),
                        ip_addr,
                    },
                )
                .await?;
                tx2.commit().await?;
                Ok(VerifyRunResponse {
                    verified: true,
                    run: dto,
                    object_lock_mode: report.object_lock_mode,
                    object_lock_retain_until: report.object_lock_retain_until,
                })
            }
            Err(err) => {
                let msg = format!("verification failed ({})", err.code());
                sqlx::query(
                    "UPDATE backup_runs SET status = 'failed', phase = 'failed', error_message = $3, finished_at = now() \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(verify_run_id.as_uuid())
                .bind(workspace_id.as_uuid())
                .bind(&msg)
                .execute(&mut *tx2)
                .await?;
                record_audit_event(
                    &mut tx2,
                    &audit_chain_key,
                    AuditEventInsert {
                        workspace_id,
                        actor_user_id,
                        request_id,
                        step_up: false,
                        action: "backup_run.verify_failed",
                        target_type: "backup_run",
                        target_id: &verify_run_id.to_string(),
                        metadata: json!({ "source_run_id": source_run_id, "code": err.code() }),
                        ip_addr,
                    },
                )
                .await?;
                tx2.commit().await?;
                Err(err)
            }
        }
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("verify task join failed: {err}"),
        )
    })?
}

/// Verifies a `local_nfs` backup file's `K8SBK1` header + streaming `SHA-256` without whole-file RAM buffering.
pub async fn verify_local_nfs_artifact(
    dest_dir: &str,
    artifact_uri: &str,
    expected_sha256_hex: &str,
    expected_recipient_pubkey: &[u8; 32],
) -> Result<VerifiedArtifactReport, AppError> {
    let dest_dir = dest_dir.to_owned();
    let artifact_uri = artifact_uri.to_owned();
    let expected_sha = expected_sha256_hex.to_owned();
    let expected_pub = *expected_recipient_pubkey;

    tokio::task::spawn_blocking(move || {
        use std::io::Read;

        let base = std::fs::canonicalize(FsPath::new(&dest_dir)).map_err(|err| {
            AppError::new(
                ErrorCode::Conflict,
                format!("local_nfs base invalid: {err}"),
            )
        })?;
        let target = resolve_contained_path(&base, FsPath::new(&artifact_uri))?;
        let mut file = std::fs::File::open(&target).map_err(|err| {
            AppError::new(
                ErrorCode::Conflict,
                format!("opening backup artifact: {err}"),
            )
        })?;

        let mut hdr = [0u8; BACKUP_HEADER_LEN];
        file.read_exact(&mut hdr).map_err(|err| {
            AppError::new(
                ErrorCode::Conflict,
                format!("reading artifact header: {err}"),
            )
        })?;
        verify_k8sbk1_header(&hdr, &expected_pub)?;

        let mut hasher = Sha256::new();
        hasher.update(hdr);
        let mut total_bytes = hdr.len() as u64;
        let mut buf = [0u8; 65_536];
        loop {
            let n = file.read(&mut buf).map_err(|err| {
                AppError::new(
                    ErrorCode::Conflict,
                    format!("reading backup artifact: {err}"),
                )
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total_bytes = total_bytes.saturating_add(n as u64);
        }

        let actual_sha = hex::encode(hasher.finalize());
        verify_sha256_ct(&expected_sha, &actual_sha)?;
        Ok(VerifiedArtifactReport {
            content_length: total_bytes,
            sha256_manifest: actual_sha,
            object_lock_mode: None,
            object_lock_retain_until: None,
        })
    })
    .await
    .map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("verify join failed: {err}"),
        )
    })?
}

fn resolve_contained_path(base: &FsPath, raw: &FsPath) -> Result<PathBuf, AppError> {
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "local_nfs artifact path must not contain '..'",
        ));
    }
    let canon = std::fs::canonicalize(raw).map_err(|err| {
        AppError::new(ErrorCode::Conflict, format!("artifact file missing: {err}"))
    })?;
    if !canon.starts_with(base) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "local_nfs artifact escapes policy destination directory",
        ));
    }
    Ok(canon)
}
