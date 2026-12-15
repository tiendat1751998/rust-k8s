//! Git-to-Deploy, encrypted backup/restore, and log query/stream/archive RPC dispatch.

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;

use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, ErrorCode, InStreamRedactor, LogBatchItem, LogLevel,
    NodeLeaseCapability, TunnelFrame,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::backup::{
    BackupExecOptions, BackupRequest, BackupRuntimeConfig, RestoreExecRequest,
    execute_run_backup_with_context, execute_run_restore_with_context,
};
#[cfg(any(test, feature = "test-support"))]
use crate::config::child_env::MIN_TEST_ARCHIVE_INTERVAL;
use crate::logs_archive::{ShipLogArchivesContext, ship_closed_rotated_archives};
use crate::logs_query::{
    LogHistogramOptions, LogQueryOptions, execute_query_log_histogram,
    execute_query_logs_with_options,
};
use crate::logs_rotated::collect_log_sources_info;
use crate::logs_watcher::{LogProducer, spawn_log_watcher};
use crate::rpc_auth::RpcExecutionContext;

use super::{AgentDispatcher, DispatchOutcome};

impl AgentDispatcher {
    /// Overrides the periodic cold log archive shipper interval (for isolated integration tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_archive_interval(mut self, interval: Duration) -> Self {
        self.archive_interval = interval.max(MIN_TEST_ARCHIVE_INTERVAL);
        self
    }

    /// Overrides the backup runtime configuration (used by isolated integration tests).
    pub fn with_backup_config(mut self, backup_cfg: BackupRuntimeConfig) -> Self {
        self.backup_cfg = backup_cfg;
        self
    }

    /// Overrides CLI binaries, local repo root, and timeout used by [`GitDeployService`](crate::git_deploy::GitDeployService) in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_git_deploy_overrides(
        mut self,
        git_bin: Option<String>,
        docker_bin: Option<String>,
        local_repo_root: Option<PathBuf>,
        timeout: Option<Duration>,
    ) -> Self {
        self.git_deploy.set_git_bin_override(git_bin);
        self.git_deploy.set_docker_bin_override(docker_bin);
        self.git_deploy
            .set_allowed_local_repo_root_for_tests(local_repo_root);
        if let Some(t) = timeout {
            self.git_deploy.set_timeout_for_tests(t);
        }
        self
    }

    /// Starts background `inotify`/poll watching and bounded `mpsc(512)` fanout until `shutdown`.
    pub fn start_log_pipeline(
        self: &Arc<Self>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Option<JoinHandle<()>>> {
        let Some(ref slab) = self.slab else {
            return Ok(None);
        };
        if self.log_sources.is_empty() {
            return Ok(None);
        }
        let (producer, mut rx) = LogProducer::new(self.telemetry.clone());
        let watcher_handle = spawn_log_watcher(
            self.hostname.clone(),
            self.log_sources.clone(),
            Arc::from(self.allowed_log_roots.as_slice()),
            Arc::clone(slab),
            producer,
            shutdown.child_token(),
        )?;
        let disp = Arc::clone(self);
        Ok(Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    maybe_item = rx.recv() => match maybe_item {
                        Some(item) => disp.stream_hub.fanout_item(&item),
                        None => break,
                    }
                }
            }
            if let Err(err) = watcher_handle.await {
                tracing::debug!(error = %err, "log watcher join error");
            }
        })))
    }

    /// Scrubs a raw log line via `InStreamRedactor`, stores it in the `4 MiB` slab, and fans out via `try_send`.
    pub fn ingest_raw_log(&self, ts: DateTime<Utc>, level: LogLevel, source: &str, raw_line: &str) {
        let scrubbed = InStreamRedactor::redact_str(raw_line);
        if let Some(ref slab) = self.slab {
            let mut guard = slab.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.push_scrubbed(ts, level, source, &scrubbed);
        }
        self.stream_hub.fanout_item(&LogBatchItem {
            ts,
            node: self.hostname.clone(),
            source: source.to_owned(),
            level,
            line: scrubbed,
        });
    }

    pub(super) fn spawn_periodic_log_archiver(
        &self,
        outbound: mpsc::Sender<TunnelFrame>,
        session_shutdown: CancellationToken,
    ) {
        if self.log_archive_cfg.s3_uri.is_none() || self.log_sources.is_empty() {
            return;
        }
        let identity = Arc::clone(&self.identity);
        let log_sources = self.log_sources.clone();
        let allowed_log_roots = self.allowed_log_roots.clone();
        let archive_cfg = self.log_archive_cfg.clone();
        let s3_writer = self.backup_cfg.s3_writer.clone();
        let aws_creds = self.backup_cfg.aws_creds.clone();
        let archive_sem = Arc::clone(&self.archive_sem);
        let shipped_ledger = Arc::clone(&self.shipped_ledger);
        let interval = self.archive_interval;

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    () = session_shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                let (workspace_id, node_id) = *identity
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if node_id.is_none() {
                    continue;
                }
                match ship_closed_rotated_archives(ShipLogArchivesContext {
                    workspace_id,
                    node_id,
                    log_sources: &log_sources,
                    allowed_log_roots: &allowed_log_roots,
                    s3_uri_override: None,
                    archive_cfg: &archive_cfg,
                    s3_writer: s3_writer.as_ref(),
                    aws_creds: aws_creds.as_ref(),
                    sem: &archive_sem,
                    ledger: &shipped_ledger,
                })
                .await
                {
                    Ok(manifests) => {
                        for manifest in manifests {
                            match TunnelFrame::encode_log_archive_manifest(&manifest) {
                                Ok(frame) => {
                                    if outbound.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed encoding LogArchiveManifest frame");
                                }
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic S3 cold log archive ship failed");
                    }
                }
            }
        });
    }

    pub(super) async fn try_dispatch_deploy_backup(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        exec_ctx: &RpcExecutionContext,
        outbound: &mpsc::Sender<TunnelFrame>,
    ) -> DispatchOutcome {
        let resp = match cmd {
            AgentCommand::GitDeployBuild(req) => {
                self.git_deploy.execute_build(*req, &self.sysops).await
            }
            AgentCommand::GitDeployRollback(req) => {
                self.git_deploy.execute_rollback(*req, &self.sysops).await
            }
            AgentCommand::GitDeployTeardown(req) => {
                self.git_deploy.execute_teardown(req, &self.sysops).await
            }
            AgentCommand::GitFetchManifest(req) => {
                self.git_deploy.execute_fetch_manifest(*req).await
            }
            AgentCommand::QueryLogs {
                source,
                query,
                limit,
                since,
                until,
                include_rotated,
            } => {
                execute_query_logs_with_options(LogQueryOptions {
                    slab: self.slab.as_ref(),
                    log_sources: &self.log_sources,
                    allowed_log_roots: &self.allowed_log_roots,
                    node_name: &self.hostname,
                    source,
                    query,
                    limit,
                    since,
                    until,
                    include_rotated,
                })
                .await
            }
            AgentCommand::QueryLogHistogram {
                source,
                query,
                window_secs,
                bucket_secs,
                since,
                until,
                include_rotated,
            } => {
                execute_query_log_histogram(LogHistogramOptions {
                    slab: self.slab.as_ref(),
                    log_sources: &self.log_sources,
                    allowed_log_roots: &self.allowed_log_roots,
                    source,
                    query,
                    window_secs,
                    bucket_secs,
                    since,
                    until,
                    include_rotated,
                    now: Utc::now(),
                })
                .await
            }
            AgentCommand::StreamLogs {
                source,
                filter,
                tail_lines,
            } => {
                self.stream_hub.open_stream(
                    stream_id,
                    self.slab.as_ref(),
                    source,
                    filter,
                    tail_lines,
                    outbound.clone(),
                );
                AgentResponse::StreamOpened { stream_id }
            }
            AgentCommand::ListLogSources => AgentResponse::LogSources {
                sources: collect_log_sources_info(&self.log_sources, &self.allowed_log_roots),
            },
            AgentCommand::ShipLogArchives { s3_uri } => {
                let (workspace_id, node_id) = self.node_identity();
                match ship_closed_rotated_archives(ShipLogArchivesContext {
                    workspace_id,
                    node_id,
                    log_sources: &self.log_sources,
                    allowed_log_roots: &self.allowed_log_roots,
                    s3_uri_override: Some(s3_uri.as_str()),
                    archive_cfg: &self.log_archive_cfg,
                    s3_writer: self.backup_cfg.s3_writer.as_ref(),
                    aws_creds: self.backup_cfg.aws_creds.as_ref(),
                    sem: &self.archive_sem,
                    ledger: &self.shipped_ledger,
                })
                .await
                {
                    Ok(manifests) => AgentResponse::LogArchivesShipped { manifests },
                    Err(err) => AgentResponse::Error {
                        code: err.error_code(),
                        message: err.to_string(),
                    },
                }
            }
            AgentCommand::RunBackup {
                run_id,
                policy_id,
                driver,
                target_path_or_db,
                secret_ref,
                x25519_public_key,
                dest_kind,
                dest_uri,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
            } => {
                let mut etcd_backup = self.etcd_backup.clone();
                if exec_ctx.has_capability(NodeLeaseCapability::EtcdSnapshot) {
                    etcd_backup.allow_etcd_snapshot = true;
                }
                execute_backup_cmd(
                    &self.backup_cfg,
                    &self.backup_sem,
                    BackupRequest {
                        run_id,
                        policy_id,
                        driver,
                        target_path_or_db,
                        secret_ref,
                        x25519_public_key,
                        dest_kind,
                        dest_uri,
                    },
                    BackupExecOptions {
                        bwlimit_kbps,
                        timeout_secs,
                        driver_options,
                        progress_tx: Some(outbound.clone()),
                        docker: Some(self.docker.clone()),
                        docker_sock_path: Some(self.docker_sock_path.clone()),
                        min_free_bytes: None,
                        allowed_systemd_units: self.allowed_systemd_units.clone(),
                        etcd_backup,
                    },
                    &exec_ctx.unsealed_secrets,
                )
                .await
            }
            AgentCommand::RunRestore {
                run_id,
                source_run_id,
                driver,
                target_path_or_db,
                secret_ref,
                dest_kind,
                artifact_uri,
                dry_run,
                x25519_private_key,
                presigned_get_url,
                expected_sha256_manifest,
                bwlimit_kbps,
                timeout_secs,
                driver_options,
            } => {
                let mut etcd_backup = self.etcd_backup.clone();
                if exec_ctx.has_capability(NodeLeaseCapability::EtcdSnapshot) {
                    etcd_backup.allow_etcd_snapshot = true;
                }
                execute_restore_cmd(
                    &self.backup_cfg,
                    &self.backup_sem,
                    RestoreExecRequest {
                        run_id,
                        source_run_id,
                        driver,
                        target_path_or_db,
                        secret_ref,
                        dest_kind,
                        artifact_uri,
                        dry_run,
                        x25519_private_key,
                        presigned_get_url,
                        expected_sha256_manifest,
                    },
                    BackupExecOptions {
                        bwlimit_kbps,
                        timeout_secs,
                        driver_options,
                        progress_tx: Some(outbound.clone()),
                        docker: Some(self.docker.clone()),
                        docker_sock_path: Some(self.docker_sock_path.clone()),
                        min_free_bytes: None,
                        allowed_systemd_units: self.allowed_systemd_units.clone(),
                        etcd_backup,
                    },
                    &exec_ctx.unsealed_secrets,
                )
                .await
            }
            other => return DispatchOutcome::unhandled(other),
        };
        DispatchOutcome::handled(resp)
    }
}

async fn execute_backup_cmd(
    cfg: &BackupRuntimeConfig,
    sem: &Arc<Semaphore>,
    req: BackupRequest,
    opts: BackupExecOptions,
    unsealed_secrets: &BTreeMap<String, Zeroizing<String>>,
) -> AgentResponse {
    let Ok(_permit) = Arc::clone(sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "backup execution semaphore closed".to_owned(),
        };
    };
    match execute_run_backup_with_context(cfg, req, opts, unsealed_secrets).await {
        Ok(manifest) => AgentResponse::BackupManifest(manifest),
        Err(err) => AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        },
    }
}

async fn execute_restore_cmd(
    cfg: &BackupRuntimeConfig,
    sem: &Arc<Semaphore>,
    req: RestoreExecRequest,
    opts: BackupExecOptions,
    unsealed_secrets: &BTreeMap<String, Zeroizing<String>>,
) -> AgentResponse {
    let Ok(_permit) = Arc::clone(sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "backup execution semaphore closed".to_owned(),
        };
    };
    match execute_run_restore_with_context(cfg, req, opts, unsealed_secrets).await {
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
