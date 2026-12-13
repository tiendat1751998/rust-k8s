//! Async deploy queue & lifecycle orchestration: semaphore (`429`) + PG CAS lease (`409`),
//! pre-TX1 cancel-safe lease guard, locked-row governance, detached worker, and RAII panic guard.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;

use common::{
    Capability, DeployBuildKind, DeployTriggerKind, ErrorCode, StreamOutputChunk, UserId,
    WorkspaceId,
};
use serde_json::json;
use sqlx::{PgPool, Row};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::approvals::{ACTION_DEPLOY_APP_ROLLBACK, ACTION_DEPLOY_APP_TRIGGER};
use crate::auth::{PolicyEngine, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::inventory::stream_bridge::{JobStreamHandle, JobStreamKind};
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::env_vars::compute_current_env_fingerprints_outside_tx;
use super::executor::{
    MAX_RELEASE_ERROR_BYTES, TerminalDeployOutcome, execute_agent_deploy_release,
    execute_k8s_manifest_release, load_and_decrypt_materials,
};
use super::spec::{
    consume_deploy_mandatory_gov_in_tx, deploy_rollback_payload_sha, deploy_trigger_payload_sha,
    load_deploy_app_for_update_in_tx, verify_active_deploy_creator_in_tx,
};
use super::{
    DeployAppDto, DeployAppLastStatus, DeployReleaseDto, DeployReleaseState, RELEASE_SUMMARY_COLS,
    deploy_app_lease_key, parse_release_status_db, release_status_as_str, row_to_release_dto,
    scrub_deploy_text, trigger_kind_as_str,
};

#[derive(Debug, Clone)]
pub(crate) enum DeployExecMode {
    Build {
        pinned_commit_sha: Option<String>,
    },
    DockerfileRollback {
        image_tag: String,
        commit_sha: Option<String>,
    },
}

pub(crate) enum DeployGovContext<'a> {
    Trigger {
        ctx: &'a RequestAuditCtx,
    },
    Rollback {
        ctx: &'a RequestAuditCtx,
        target_release_id: Uuid,
    },
    WebhookUnauthenticated,
}

pub(crate) struct EnqueueDeployParams<'a> {
    pub app: DeployAppDto,
    pub policy: PolicyEngine,
    pub actor_user_id: UserId,
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
    pub trigger_kind: DeployTriggerKind,
    pub branch: String,
    pub mode: DeployExecMode,
    pub rollback_from_release_id: Option<Uuid>,
    pub registry_ids: Vec<Uuid>,
    pub update_last_webhook_at: bool,
    pub audit_action: &'a str,
    pub gov: DeployGovContext<'a>,
}

pub(crate) struct DeployReleaseJob {
    pub state: AppState,
    pub app: DeployAppDto,
    pub policy: PolicyEngine,
    pub actor_user_id: UserId,
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
    pub release_id: Uuid,
    pub release_number: i32,
    pub trigger_kind: DeployTriggerKind,
    pub branch: String,
    pub mode: DeployExecMode,
    pub registry_ids: Vec<Uuid>,
    pub lease_key: String,
    pub lease_owner: Uuid,
    pub stream_handle: JobStreamHandle,
    pub initial_env_fingerprints: BTreeMap<String, String>,
}

/// RAII Drop guard releasing `deploy_app_lease` if TX1 fails or the HTTP request future is cancelled.
struct DeployLeaseGuard {
    pool: PgPool,
    lease_key: String,
    lease_owner: Uuid,
    armed: bool,
}

impl Drop for DeployLeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (pool, key, owner) = (self.pool.clone(), self.lease_key.clone(), self.lease_owner);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                release_deploy_lease_with_warn(&pool, &key, owner).await;
            });
        }
    }
}

/// RAII Drop guard marking an active release `failed` and releasing its PG lease if the task unwinds.
struct DeployReleasePanicGuard {
    pool: PgPool,
    ws_id: WorkspaceId,
    app_id: Uuid,
    release_id: Uuid,
    lease_key: String,
    lease_owner: Uuid,
    maintenance_window_id: Option<Uuid>,
    armed: bool,
}

impl Drop for DeployReleasePanicGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (pool, ws_id, app_id, release_id) =
            (self.pool.clone(), self.ws_id, self.app_id, self.release_id);
        let (lease_key, lease_owner) = (self.lease_key.clone(), self.lease_owner);
        let maint_id = self.maintenance_window_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Ok(mut tx) = begin_workspace_tx(&pool, ws_id).await {
                    let u1 = sqlx::query(
                        "UPDATE deploy_releases \
                         SET status = 'failed', \
                             error_message = COALESCE(error_message, 'deploy worker aborted unexpectedly'), \
                             finished_at = now() \
                         WHERE id = $1 AND workspace_id = $2 AND status IN ('queued','building','deploying')",
                    )
                    .bind(release_id)
                    .bind(ws_id.as_uuid())
                    .execute(&mut *tx)
                    .await;
                    let u2 = sqlx::query(
                        "UPDATE deploy_apps SET last_status = 'failed', updated_at = now() \
                         WHERE id = $1 AND workspace_id = $2 \
                           AND last_status IN ('queued','building','deploying') \
                           AND NOT EXISTS ( \
                             SELECT 1 FROM deploy_releases r \
                             WHERE r.app_id = deploy_apps.id \
                               AND r.workspace_id = deploy_apps.workspace_id \
                               AND r.status IN ('queued','building','deploying') \
                           )",
                    )
                    .bind(app_id)
                    .bind(ws_id.as_uuid())
                    .execute(&mut *tx)
                    .await;
                    if let Some(mw_id) = maint_id
                        && let Err(err) =
                            cancel_auto_deploy_maintenance_window_in_tx(&mut tx, ws_id, mw_id).await
                    {
                        tracing::warn!(error = ?err, %mw_id, "panic guard auto_deploy maintenance cancel failed");
                    }
                    if u1.is_ok() && u2.is_ok() {
                        if let Err(err) = tx.commit().await {
                            tracing::warn!(error = ?err, %release_id, "panic guard deploy commit failed");
                        }
                    } else if let Err(err) = tx.rollback().await {
                        tracing::warn!(error = ?err, %release_id, "panic guard deploy rollback failed");
                    }
                }
                release_deploy_lease_with_warn(&pool, &lease_key, lease_owner).await;
            });
        }
    }
}

async fn open_auto_deploy_maintenance_window(job: &DeployReleaseJob) -> Option<Uuid> {
    let ws_id = job.app.workspace_id;
    let ttl_secs = job.state.config.auto_maintenance_deploy_duration.as_secs();
    let mut name = format!("Auto-deploy: {} #{}", job.app.slug, job.release_number);
    if name.len() > 128 {
        name.truncate(128);
    }
    let reason = format!(
        "Automatic maintenance window during deploy release {}",
        job.release_id
    );
    let duration_secs_i32 = i32::try_from(ttl_secs).unwrap_or_else(|_| {
        i32::try_from(crate::config::DEFAULT_AUTO_MAINTENANCE_DEPLOY_DURATION_SECS)
            .unwrap_or(i32::MAX)
    });
    let res: Result<Uuid, AppError> = async {
        let mut tx = begin_workspace_tx(&job.state.pool, ws_id).await?;
        let mw_id: Uuid = sqlx::query_scalar(
            "INSERT INTO alert_maintenance_windows \
             (workspace_id, name, scope_kind, scope_target_id, reason, source_kind, \
              starts_at, ends_at, duration_secs, created_by) \
             VALUES ($1, $2, 'deploy_app', $3, $4, 'auto_deploy', \
                     NOW(), NOW() + make_interval(secs => $5), $6, $7) \
             RETURNING id",
        )
        .bind(ws_id.as_uuid())
        .bind(&name)
        .bind(job.app.id)
        .bind(&reason)
        .bind(ttl_secs as f64)
        .bind(duration_secs_i32)
        .bind(job.actor_user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(mw_id)
    }
    .await;
    match res {
        Ok(id) => Some(id),
        Err(err) => {
            tracing::warn!(
                workspace_id = %ws_id,
                app_id = %job.app.id,
                release_id = %job.release_id,
                error = ?err,
                "failed opening auto_deploy maintenance window"
            );
            None
        }
    }
}

async fn cancel_auto_deploy_maintenance_window_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ws_id: WorkspaceId,
    window_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE alert_maintenance_windows \
         SET cancelled_at = COALESCE(cancelled_at, NOW()) \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(window_id)
    .bind(ws_id.as_uuid())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn cancel_auto_deploy_maintenance_window_best_effort(
    pool: &PgPool,
    ws_id: WorkspaceId,
    window_id: Uuid,
) {
    match begin_workspace_tx(pool, ws_id).await {
        Ok(mut tx) => {
            if let Err(err) =
                cancel_auto_deploy_maintenance_window_in_tx(&mut tx, ws_id, window_id).await
            {
                tracing::warn!(error = ?err, %window_id, "failed cancelling auto_deploy maintenance window");
                return;
            }
            if let Err(err) = tx.commit().await {
                tracing::warn!(error = ?err, %window_id, "failed committing auto_deploy maintenance cancel");
            }
        }
        Err(err) => {
            tracing::warn!(error = ?err, %window_id, "failed starting tx for auto_deploy maintenance cancel");
        }
    }
}

async fn release_deploy_lease_with_warn(pool: &PgPool, key: &str, owner: Uuid) {
    if let Err(err) = release_lease_async(pool, key, owner).await {
        tracing::warn!(error = ?err, lease_key = %key, owner_id = %owner, "failed releasing deploy app lease");
    }
}

pub(crate) async fn update_release_phase(
    state: &AppState,
    ws_id: WorkspaceId,
    app_id: Uuid,
    release_id: Uuid,
    phase: DeployReleaseState,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let res = sqlx::query(
        "UPDATE deploy_releases SET status = $3 \
         WHERE id = $1 AND workspace_id = $2 AND status IN ('queued','building','deploying')",
    )
    .bind(release_id)
    .bind(ws_id.as_uuid())
    .bind(release_status_as_str(phase))
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() > 0 {
        sqlx::query(
            "UPDATE deploy_apps SET last_status = $3, updated_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .bind(DeployAppLastStatus::from(phase).as_str())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Acquires semaphore (`429`) + PG CAS lease (`409`) guarded by RAII `DeployLeaseGuard`,
/// locks `deploy_apps FOR UPDATE`, verifies mandatory governance against the locked row,
/// commits queued release TX1, and spawns the detached worker.
pub(crate) async fn enqueue_and_spawn_deploy(
    state: &AppState,
    params: EnqueueDeployParams<'_>,
) -> Result<DeployReleaseDto, AppError> {
    let permit = state
        .deploy_sem
        .clone()
        .try_acquire_owned()
        .map_err(|_| AppError::rate_limited(10))?;

    let ws_id = params.app.workspace_id;
    let app_id = params.app.id;
    let lease_key = deploy_app_lease_key(ws_id, app_id);
    let lease_owner = Uuid::new_v4();
    let lease_ttl = state
        .config
        .deploy
        .build_rpc_timeout
        .saturating_add(state.config.deploy.lease_grace);

    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "a deployment or rollback is already in progress for app '{}'",
                params.app.slug
            ),
        ));
    }

    let mut lease_guard = DeployLeaseGuard {
        pool: state.pool.clone(),
        lease_key: lease_key.clone(),
        lease_owner,
        armed: true,
    };

    // Snapshot keyed HMAC-SHA256 env fingerprints strictly outside write TX1 (zero plaintext stored).
    let initial_env_fingerprints =
        compute_current_env_fingerprints_outside_tx(state, ws_id, app_id).await?;

    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let (locked_app, locked_eff_cluster) =
        load_deploy_app_for_update_in_tx(&mut tx, ws_id, app_id).await?;

    let (used_totp, approval_audit, effective_mode) = match params.gov {
        DeployGovContext::Trigger { ctx } => {
            let min_role = if locked_app.is_privileged_config() {
                WorkspaceRole::Admin
            } else {
                WorkspaceRole::Operator
            };
            ctx.policy.require_deploy_app(
                Capability::DeployTrigger,
                app_id,
                locked_app.node_id,
                locked_eff_cluster,
                locked_app.k8s_namespace.as_deref(),
                min_role,
            )?;
            if locked_app.is_privileged_config() {
                ctx.policy.require_workspace_admin()?;
            }
            if locked_app.is_privileged_config() || locked_app.require_approval {
                let pinned = match &params.mode {
                    DeployExecMode::Build { pinned_commit_sha } => pinned_commit_sha.as_deref(),
                    DeployExecMode::DockerfileRollback { commit_sha, .. } => commit_sha.as_deref(),
                };
                let sha = deploy_trigger_payload_sha(
                    &locked_app,
                    &params.branch,
                    pinned,
                    &params.registry_ids,
                );
                let target_binding = locked_app.id.to_string();
                let (totp, audit) = consume_deploy_mandatory_gov_in_tx(
                    &mut tx,
                    state,
                    ctx,
                    ACTION_DEPLOY_APP_TRIGGER,
                    &target_binding,
                    &sha,
                )
                .await?;
                (totp, Some(audit), params.mode)
            } else {
                (false, None, params.mode)
            }
        }
        DeployGovContext::Rollback {
            ctx,
            target_release_id,
        } => {
            let min_role = if locked_app.is_privileged_config() {
                WorkspaceRole::Admin
            } else {
                WorkspaceRole::Operator
            };
            ctx.policy.require_deploy_app(
                Capability::DeployTrigger,
                app_id,
                locked_app.node_id,
                locked_eff_cluster,
                locked_app.k8s_namespace.as_deref(),
                min_role,
            )?;
            if locked_app.is_privileged_config() {
                ctx.policy.require_workspace_admin()?;
            }
            let target_row = sqlx::query(
                "SELECT status, commit_sha, image_tag FROM deploy_releases \
                 WHERE id = $1 AND app_id = $2 AND workspace_id = $3 FOR SHARE",
            )
            .bind(target_release_id)
            .bind(app_id)
            .bind(ws_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "target deploy release not found for app",
                )
            })?;
            let target_status =
                parse_release_status_db(&target_row.try_get::<String, _>("status")?)?;
            if target_status != DeployReleaseState::Succeeded {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "can only rollback to a previously succeeded release",
                ));
            }
            let target_sha: Option<String> = target_row.try_get("commit_sha")?;
            let target_img: Option<String> = target_row.try_get("image_tag")?;
            let resolved_mode = match locked_app.build_kind {
                DeployBuildKind::Dockerfile => {
                    let tag = target_img.clone().ok_or_else(|| {
                        AppError::new(
                            ErrorCode::InvalidInput,
                            "target release has no recorded image_tag for Dockerfile rollback",
                        )
                    })?;
                    DeployExecMode::DockerfileRollback {
                        image_tag: tag,
                        commit_sha: target_sha.clone(),
                    }
                }
                DeployBuildKind::Compose | DeployBuildKind::K8sManifest => {
                    let sha = target_sha.clone().ok_or_else(|| {
                        AppError::new(
                            ErrorCode::InvalidInput,
                            "target release has no recorded commit_sha for pinned rollback",
                        )
                    })?;
                    DeployExecMode::Build {
                        pinned_commit_sha: Some(sha),
                    }
                }
            };
            let sha = deploy_rollback_payload_sha(
                &locked_app,
                target_release_id,
                target_sha.as_deref(),
                target_img.as_deref(),
            );
            let target_binding = format!("{app_id}:{target_release_id}");
            let (totp, audit) = consume_deploy_mandatory_gov_in_tx(
                &mut tx,
                state,
                ctx,
                ACTION_DEPLOY_APP_ROLLBACK,
                &target_binding,
                &sha,
            )
            .await?;
            (totp, Some(audit), resolved_mode)
        }
        DeployGovContext::WebhookUnauthenticated => {
            if !locked_app.auto_deploy {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "invalid deploy webhook credentials",
                ));
            }
            if locked_app.require_approval || locked_app.is_privileged_config() {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "privileged or approval-gated deploy app cannot execute unauthenticated webhook directly",
                ));
            }
            let (live_auth, _live_policy) =
                verify_active_deploy_creator_in_tx(&mut tx, ws_id, &locked_app, locked_eff_cluster)
                    .await?;
            if live_auth.user_id != params.actor_user_id {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "deploy app creator changed concurrently during webhook enqueue",
                ));
            }
            (false, None, params.mode)
        }
    };

    let next_num: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(release_number), 0) + 1 \
         FROM deploy_releases WHERE app_id = $1 AND workspace_id = $2",
    )
    .bind(app_id)
    .bind(ws_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let release_id = Uuid::new_v4();
    let (init_sha, init_img) = match &effective_mode {
        DeployExecMode::Build { pinned_commit_sha } => (pinned_commit_sha.as_deref(), None),
        DeployExecMode::DockerfileRollback {
            image_tag,
            commit_sha,
        } => (commit_sha.as_deref(), Some(image_tag.as_str())),
    };
    let insert_sql = format!(
        "INSERT INTO deploy_releases \
         (id, workspace_id, app_id, release_number, trigger_kind, status, branch, commit_sha, \
          image_tag, rollback_from_release_id, triggered_by) \
         VALUES ($1,$2,$3,$4,$5,'queued',$6,$7,$8,$9,$10) RETURNING {RELEASE_SUMMARY_COLS}"
    );
    let row = sqlx::query(&insert_sql)
        .bind(release_id)
        .bind(ws_id.as_uuid())
        .bind(app_id)
        .bind(next_num)
        .bind(trigger_kind_as_str(params.trigger_kind))
        .bind(&params.branch)
        .bind(init_sha)
        .bind(init_img)
        .bind(params.rollback_from_release_id)
        .bind(params.actor_user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

    let app_upd = if params.update_last_webhook_at {
        "UPDATE deploy_apps SET last_status='queued', last_webhook_at=now(), updated_at=now() \
         WHERE id=$1 AND workspace_id=$2"
    } else {
        "UPDATE deploy_apps SET last_status='queued', updated_at=now() \
         WHERE id=$1 AND workspace_id=$2"
    };
    sqlx::query(app_upd)
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .execute(&mut *tx)
        .await?;

    let dto = row_to_release_dto(&row)?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws_id,
            actor_user_id: Some(params.actor_user_id),
            request_id: params.request_id,
            step_up: used_totp,
            action: params.audit_action,
            target_type: "deploy_release",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "app_id": app_id,
                "slug": &locked_app.slug,
                "release_number": dto.release_number,
                "trigger_kind": dto.trigger_kind,
                "branch": &dto.branch,
                "rollback_from_release_id": dto.rollback_from_release_id,
                "env_fingerprints": &initial_env_fingerprints,
            }),
            ip_addr: params.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    // Disarm pre-TX1 lease guard, register live stream handle BEFORE spawning, and transfer ownership.
    let stream_handle = state.active_job_streams.register(
        ws_id,
        dto.id,
        JobStreamKind::DeployRelease { app_id },
        &state.shutdown,
    );
    lease_guard.armed = false;
    tokio::spawn(run_deploy_release_task(
        DeployReleaseJob {
            state: state.clone(),
            app: locked_app,
            policy: params.policy,
            actor_user_id: params.actor_user_id,
            request_id: params.request_id,
            ip_addr: params.ip_addr,
            release_id: dto.id,
            release_number: dto.release_number,
            trigger_kind: params.trigger_kind,
            branch: params.branch,
            mode: effective_mode,
            registry_ids: params.registry_ids,
            lease_key,
            lease_owner,
            stream_handle,
            initial_env_fingerprints,
        },
        permit,
    ));
    Ok(dto)
}

async fn run_deploy_release_task(job: DeployReleaseJob, _permit: OwnedSemaphorePermit) {
    let mut panic_guard = DeployReleasePanicGuard {
        pool: job.state.pool.clone(),
        ws_id: job.app.workspace_id,
        app_id: job.app.id,
        release_id: job.release_id,
        lease_key: job.lease_key.clone(),
        lease_owner: job.lease_owner,
        maintenance_window_id: None,
        armed: true,
    };
    let started = Instant::now();
    let mut scrub_literals: Vec<Zeroizing<String>> = Vec::new();
    let mut env_fingerprints = job.initial_env_fingerprints.clone();

    let maint_window_id = open_auto_deploy_maintenance_window(&job).await;
    panic_guard.maintenance_window_id = maint_window_id;

    let exec_res: Result<TerminalDeployOutcome, AppError> = async {
        let materials = load_and_decrypt_materials(&job).await?;
        scrub_literals = materials.scrub_literals.clone();
        env_fingerprints = materials.env_fingerprints.clone();
        if job.stream_handle.is_cancelled() {
            return Ok(TerminalDeployOutcome {
                succeeded: false,
                release_status: DeployReleaseState::Cancelled,
                commit_sha: None,
                image_tag: None,
                active_slot: None,
                active_upstream_port: None,
                nginx_vhost_filename: None,
                build_log: String::new(),
                log_truncated: false,
                error_message: Some("deployment cancelled".to_owned()),
                duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(0),
                terminal_chunk: Some(StreamOutputChunk::Error {
                    seq: 1,
                    code: ErrorCode::Conflict,
                    message: "deployment cancelled".to_owned(),
                }),
            });
        }
        update_release_phase(
            &job.state,
            job.app.workspace_id,
            job.app.id,
            job.release_id,
            DeployReleaseState::Building,
        )
        .await?;
        match job.app.build_kind {
            DeployBuildKind::K8sManifest => {
                let pinned = match &job.mode {
                    DeployExecMode::Build { pinned_commit_sha } => pinned_commit_sha.clone(),
                    DeployExecMode::DockerfileRollback { commit_sha, .. } => commit_sha.clone(),
                };
                execute_k8s_manifest_release(&job, &materials, pinned, started).await
            }
            DeployBuildKind::Dockerfile | DeployBuildKind::Compose => {
                execute_agent_deploy_release(&job, &materials, started).await
            }
        }
    }
    .await;

    let mut outcome = match exec_res {
        Ok(o) => o,
        Err(err) => {
            let (scrubbed, _) =
                scrub_deploy_text(err.message(), &scrub_literals, MAX_RELEASE_ERROR_BYTES);
            TerminalDeployOutcome {
                succeeded: false,
                release_status: DeployReleaseState::Failed,
                commit_sha: None,
                image_tag: None,
                active_slot: None,
                active_upstream_port: None,
                nginx_vhost_filename: None,
                build_log: String::new(),
                log_truncated: false,
                error_message: Some(scrubbed.clone()),
                duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(0),
                terminal_chunk: Some(StreamOutputChunk::Error {
                    seq: 0,
                    code: err.code(),
                    message: scrubbed,
                }),
            }
        }
    };

    // Commit terminal DB outcome STRICTLY BEFORE broadcasting SSE `Done`/`Error` so immediate
    // post-SSE client fetches always observe updated `active_slot`, `active_upstream_port`, and `status`.
    let persisted_status =
        match persist_deploy_terminal_outcome(&job, &outcome, maint_window_id, &env_fingerprints)
            .await
        {
            Ok(st) => Some(st),
            Err(err) => {
                tracing::error!(
                    workspace_id = %job.app.workspace_id, app_id = %job.app.id,
                    release_id = %job.release_id, error = ?err,
                    "failed persisting terminal deploy release outcome"
                );
                if let Some(mw_id) = maint_window_id {
                    cancel_auto_deploy_maintenance_window_best_effort(
                        &job.state.pool,
                        job.app.workspace_id,
                        mw_id,
                    )
                    .await;
                }
                None
            }
        };
    let final_chunk = if persisted_status == Some(DeployReleaseState::Cancelled) {
        StreamOutputChunk::Error {
            seq: outcome
                .terminal_chunk
                .as_ref()
                .map_or(0, StreamOutputChunk::seq),
            code: ErrorCode::Conflict,
            message: outcome
                .error_message
                .clone()
                .unwrap_or_else(|| "deployment cancelled".to_owned()),
        }
    } else if let Some(chunk) = outcome.terminal_chunk.take() {
        chunk
    } else if outcome.succeeded {
        StreamOutputChunk::Done {
            seq: 0,
            exit_code: 0,
            summary_json: Some(json!({
                "release_id": job.release_id,
                "status": release_status_as_str(outcome.release_status),
                "active_slot": outcome.active_slot,
                "active_upstream_port": outcome.active_upstream_port,
                "nginx_vhost_filename": &outcome.nginx_vhost_filename,
            })),
        }
    } else {
        StreamOutputChunk::Error {
            seq: 0,
            code: ErrorCode::InternalError,
            message: outcome
                .error_message
                .clone()
                .unwrap_or_else(|| "deployment failed".to_owned()),
        }
    };
    job.stream_handle.send_chunk(final_chunk);
    release_deploy_lease_with_warn(&job.state.pool, &job.lease_key, job.lease_owner).await;
    panic_guard.armed = false;
}

async fn persist_deploy_terminal_outcome(
    job: &DeployReleaseJob,
    outcome: &TerminalDeployOutcome,
    maint_window_id: Option<Uuid>,
    env_fingerprints: &BTreeMap<String, String>,
) -> Result<DeployReleaseState, AppError> {
    let ws_id = job.app.workspace_id;
    let rel_status = outcome.release_status;

    let mut tx = begin_workspace_tx(&job.state.pool, ws_id).await?;
    let effective_status_raw: String = sqlx::query_scalar(
        "UPDATE deploy_releases \
         SET status = CASE WHEN status = 'cancelled' THEN 'cancelled' ELSE $3 END, \
             commit_sha = COALESCE($4, commit_sha), \
             image_tag = COALESCE($5, image_tag), \
             build_log = $6, log_truncated = $7, \
             error_message = CASE WHEN status = 'cancelled' THEN COALESCE(error_message, $8) ELSE $8 END, \
             duration_ms = $9, \
             slot = COALESCE($10, slot), \
             upstream_port = COALESCE($11, upstream_port), \
             nginx_vhost_filename = COALESCE($12, nginx_vhost_filename), \
             finished_at = COALESCE(finished_at, now()) \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING status",
    )
    .bind(job.release_id)
    .bind(ws_id.as_uuid())
    .bind(release_status_as_str(rel_status))
    .bind(&outcome.commit_sha)
    .bind(&outcome.image_tag)
    .bind(&outcome.build_log)
    .bind(outcome.log_truncated)
    .bind(&outcome.error_message)
    .bind(outcome.duration_ms)
    .bind(outcome.active_slot.map(|s| s.as_str()))
    .bind(outcome.active_upstream_port.map(i32::from))
    .bind(&outcome.nginx_vhost_filename)
    .fetch_one(&mut *tx)
    .await?;

    let effective_status = DeployReleaseState::parse_db(&effective_status_raw)?;
    let effective_succeeded =
        outcome.succeeded && effective_status != DeployReleaseState::Cancelled;
    let app_status = match (effective_succeeded, job.trigger_kind, effective_status) {
        (true, DeployTriggerKind::Rollback, _) | (false, _, DeployReleaseState::RolledBack) => {
            DeployAppLastStatus::RolledBack
        }
        (true, _, _) => DeployAppLastStatus::Succeeded,
        (false, _, DeployReleaseState::Cancelled) => DeployAppLastStatus::Cancelled,
        (false, _, _) => DeployAppLastStatus::Failed,
    };

    if effective_succeeded {
        sqlx::query(
            "UPDATE deploy_apps \
             SET active_release_id = $3, last_status = $4, \
                 last_commit_sha = COALESCE($5, last_commit_sha), \
                 active_slot = COALESCE($6, active_slot), \
                 active_upstream_port = COALESCE($7, active_upstream_port), \
                 last_deployed_at = now(), updated_at = now() \
             WHERE id = $1 AND workspace_id = $2",
        )
        .bind(job.app.id)
        .bind(ws_id.as_uuid())
        .bind(job.release_id)
        .bind(app_status.as_str())
        .bind(&outcome.commit_sha)
        .bind(outcome.active_slot.map(|s| s.as_str()))
        .bind(outcome.active_upstream_port.map(i32::from))
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE deploy_apps SET last_status=$3, updated_at=now() \
             WHERE id=$1 AND workspace_id=$2 \
               AND NOT EXISTS ( \
                 SELECT 1 FROM deploy_releases r \
                 WHERE r.app_id = deploy_apps.id \
                   AND r.workspace_id = deploy_apps.workspace_id \
                   AND r.status IN ('queued','building','deploying') \
               )",
        )
        .bind(job.app.id)
        .bind(ws_id.as_uuid())
        .bind(app_status.as_str())
        .execute(&mut *tx)
        .await?;
    }

    if let Some(mw_id) = maint_window_id {
        cancel_auto_deploy_maintenance_window_in_tx(&mut tx, ws_id, mw_id).await?;
    }

    let audit_action = if effective_succeeded {
        "deploy.release.succeeded"
    } else if effective_status == DeployReleaseState::Cancelled {
        "deploy.release.cancelled"
    } else {
        "deploy.release.failed"
    };
    record_audit_event(
        &mut tx,
        job.state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws_id,
            actor_user_id: Some(job.actor_user_id),
            request_id: job.request_id,
            step_up: false,
            action: audit_action,
            target_type: "deploy_release",
            target_id: &job.release_id.to_string(),
            metadata: json!({
                "app_id": job.app.id,
                "slug": &job.app.slug,
                "release_number": job.release_number,
                "status": release_status_as_str(effective_status),
                "commit_sha": &outcome.commit_sha,
                "image_tag": &outcome.image_tag,
                "slot": outcome.active_slot,
                "upstream_port": outcome.active_upstream_port,
                "nginx_vhost_filename": &outcome.nginx_vhost_filename,
                "duration_ms": outcome.duration_ms,
                "log_truncated": outcome.log_truncated,
                "error_message": &outcome.error_message,
                "env_fingerprints": env_fingerprints,
            }),
            ip_addr: job.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(effective_status)
}
