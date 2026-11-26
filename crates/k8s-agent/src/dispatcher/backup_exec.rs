//! Semaphore-gated backup and restore execution bridge for [`AgentDispatcher`].

use std::sync::Arc;

use common::{
    AgentResponse, BackupDestKind, BackupDriver, BackupRunId, ErrorCode, PolicyId, SecretRefName,
};
use secrecy::SecretString;
use tokio::sync::Semaphore;

use crate::backup::{
    BackupRequest, BackupRuntimeConfig, RestoreExecRequest, execute_run_backup, execute_run_restore,
};

pub(super) struct RunBackupInput {
    pub run_id: BackupRunId,
    pub policy_id: PolicyId,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
}

pub(super) struct RunRestoreInput {
    pub run_id: BackupRunId,
    pub source_run_id: BackupRunId,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub dest_kind: BackupDestKind,
    pub artifact_uri: String,
    pub dry_run: bool,
    pub x25519_private_key: SecretString,
    pub presigned_get_url: Option<SecretString>,
    pub expected_sha256_manifest: Option<String>,
}

pub(super) async fn execute_backup_cmd(
    cfg: &BackupRuntimeConfig,
    sem: &Arc<Semaphore>,
    input: RunBackupInput,
) -> AgentResponse {
    let Ok(_permit) = Arc::clone(sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "backup execution semaphore closed".to_owned(),
        };
    };
    let req = BackupRequest {
        run_id: input.run_id,
        policy_id: input.policy_id,
        driver: input.driver,
        target_path_or_db: input.target_path_or_db,
        secret_ref: input.secret_ref,
        x25519_public_key: input.x25519_public_key,
        dest_kind: input.dest_kind,
        dest_uri: input.dest_uri,
    };
    match execute_run_backup(cfg, req).await {
        Ok(manifest) => AgentResponse::BackupManifest(manifest),
        Err(err) => AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        },
    }
}

pub(super) async fn execute_restore_cmd(
    cfg: &BackupRuntimeConfig,
    sem: &Arc<Semaphore>,
    input: RunRestoreInput,
) -> AgentResponse {
    let Ok(_permit) = Arc::clone(sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "backup execution semaphore closed".to_owned(),
        };
    };
    let req = RestoreExecRequest {
        run_id: input.run_id,
        source_run_id: input.source_run_id,
        driver: input.driver,
        target_path_or_db: input.target_path_or_db,
        secret_ref: input.secret_ref,
        dest_kind: input.dest_kind,
        artifact_uri: input.artifact_uri,
        dry_run: input.dry_run,
        x25519_private_key: input.x25519_private_key,
        presigned_get_url: input.presigned_get_url,
        expected_sha256_manifest: input.expected_sha256_manifest,
    };
    match execute_run_restore(cfg, req).await {
        Ok(message) => AgentResponse::CommandOk {
            message: Some(message),
            detail: None,
        },
        Err(err) => AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        },
    }
}
