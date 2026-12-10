//! Async deploy queue & lifecycle orchestration: semaphore (`429`) + PG CAS lease (`409`),
//! detached worker, RAII panic guard, and terminal outcome persistence.

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::time::Instant;

use common::{
    DeployBuildKind, DeployReleaseStatus, DeployTriggerKind, ErrorCode, UserId, WorkspaceId,
};
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::approvals::consume_mandatory_four_eyes_defer_audit_in_tx_with_governance;
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::workloads::rbac_scope::{
    MemberRbacScope, RequestAuditCtx, consume_governance_gates_on_tx,
};

use super::executor::{
    MAX_RELEASE_ERROR_BYTES, TerminalDeployOutcome, execute_agent_deploy_release,
    execute_k8s_manifest_release, load_and_decrypt_materials,
};
use super::{
    DeployAppDto, DeployAppLastStatus, DeployReleaseDto, RELEASE_SUMMARY_COLS,
    deploy_app_lease_key, release_status_as_str, row_to_release_dto, scrub_deploy_text,
    trigger_kind_as_str,
};

#[derive(Debug, Clone)]
pub(crate) enum DeployExecMode {
    Build { pinned_commit_sha: Option<String> },
    DockerfileRollback { image_tag: String },
}

pub(crate) struct EnqueueDeployParams<'a> {
    pub app: DeployAppDto,
    pub scope: MemberRbacScope,
    pub actor_user_id: UserId,
    pub actor_role: WorkspaceRole,
    pub request_id: Option<Uuid>,
    pub ip_addr: Option<IpAddr>,
    pub trigger_kind: DeployTriggerKind,
    pub branch: String,
    pub mode: DeployExecMode,
    pub rollback_from_release_id: Option<Uuid>,
    pub registry_ids: Vec<Uuid>,
    pub update_last_webhook_at: bool,
    pub audit_action: &'a str,
    pub gov: Option<DeployGovGate<'a>>,
}

pub(crate) struct DeployGovGate<'a> {
    pub ctx: &'a RequestAuditCtx,
    pub action: &'a str,
    pub target_binding: String,
    pub payload_sha: [u8; 32],
    pub mandatory_four_eyes: bool,
    pub peek_totp: bool,
}

pub(crate) struct DeployReleaseJob {
    pub state: AppState,
    pub app: DeployAppDto,
    pub scope: MemberRbacScope,
    pub actor_user_id: UserId,
    pub actor_role: WorkspaceRole,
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
}

/// RAII Drop guard marking an active release `failed` and releasing its PG lease if the task unwinds.
struct DeployReleasePanicGuard {
    pool: PgPool,
    ws_id: WorkspaceId,
    app_id: Uuid,
    release_id: Uuid,
    lease_key: String,
    lease_owner: Uuid,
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
                           AND last_status IN ('queued','building','deploying')",
                    )
                    .bind(app_id)
                    .bind(ws_id.as_uuid())
                    .execute(&mut *tx)
                    .await;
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

async fn release_deploy_lease_with_warn(pool: &PgPool, key: &str, owner: Uuid) {
    if let Err(err) = release_lease_async(pool, key, owner).await {
        tracing::warn!(error = ?err, lease_key = %key, owner_id = %owner, "failed releasing deploy app lease");
    }
}

async fn consume_deploy_gov_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    gate: &DeployGovGate<'_>,
) -> Result<(bool, Option<crate::approvals::GovernanceApprovalAudit>), AppError> {
    if gate.mandatory_four_eyes {
        let audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
            tx,
            gate.ctx.ws.workspace_id,
            gate.ctx.auth.user_id,
            gate.ctx.ws.role,
            gate.ctx.auth.session_id.is_some(),
            gate.ctx.req_id.as_uuid(),
            gate.ctx.ip_addr,
            &gate.ctx.headers,
            gate.action,
            &gate.target_binding,
            &gate.payload_sha,
            gate.peek_totp,
        )
        .await?;
        let step_up = StepUpVerified::consume_with_governance_in_tx(
            tx,
            state,
            &gate.ctx.headers,
            &gate.ctx.auth,
            gate.ctx.ws,
            Some((gate.action, &gate.target_binding)),
        )
        .await?;
        Ok((step_up.used_totp, Some(audit)))
    } else {
        consume_governance_gates_on_tx(
            tx,
            state,
            gate.ctx,
            gate.action,
            &gate.target_binding,
            Some((gate.action, &gate.payload_sha)),
            gate.peek_totp,
        )
        .await
    }
}

pub(crate) async fn update_release_phase(
    state: &AppState,
    ws_id: WorkspaceId,
    app_id: Uuid,
    release_id: Uuid,
    phase: DeployReleaseStatus,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    sqlx::query("UPDATE deploy_releases SET status = $3 WHERE id = $1 AND workspace_id = $2")
        .bind(release_id)
        .bind(ws_id.as_uuid())
        .bind(release_status_as_str(phase))
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE deploy_apps SET last_status = $3, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2",
    )
    .bind(app_id)
    .bind(ws_id.as_uuid())
    .bind(DeployAppLastStatus::from(phase).as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Acquires semaphore (`429`) + PG CAS lease (`409`), commits queued release TX1, and spawns worker.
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

    let tx_res: Result<DeployReleaseDto, AppError> = async {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let locked: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM deploy_apps WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
        )
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        if locked.is_none() {
            return Err(AppError::new(
                ErrorCode::NotFound,
                "deploy application not found",
            ));
        }

        let (used_totp, approval_audit) = match params.gov.as_ref() {
            Some(gate) => consume_deploy_gov_in_tx(&mut tx, state, gate).await?,
            None => (false, None),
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
        let (init_sha, init_img) = match &params.mode {
            DeployExecMode::Build { pinned_commit_sha } => (pinned_commit_sha.as_deref(), None),
            DeployExecMode::DockerfileRollback { image_tag } => (None, Some(image_tag.as_str())),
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
                    "slug": &params.app.slug,
                    "release_number": dto.release_number,
                    "trigger_kind": dto.trigger_kind,
                    "branch": &dto.branch,
                    "rollback_from_release_id": dto.rollback_from_release_id,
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
        Ok(dto)
    }
    .await;

    let dto = match tx_res {
        Ok(d) => d,
        Err(err) => {
            release_deploy_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
            return Err(err);
        }
    };

    tokio::spawn(run_deploy_release_task(
        DeployReleaseJob {
            state: state.clone(),
            app: params.app,
            scope: params.scope,
            actor_user_id: params.actor_user_id,
            actor_role: params.actor_role,
            request_id: params.request_id,
            ip_addr: params.ip_addr,
            release_id: dto.id,
            release_number: dto.release_number,
            trigger_kind: params.trigger_kind,
            branch: params.branch,
            mode: params.mode,
            registry_ids: params.registry_ids,
            lease_key,
            lease_owner,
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
        armed: true,
    };
    let started = Instant::now();
    let mut scrub_literals: Vec<Zeroizing<String>> = Vec::new();

    let exec_res: Result<TerminalDeployOutcome, AppError> = async {
        let materials = load_and_decrypt_materials(&job).await?;
        scrub_literals = materials.scrub_literals.clone();
        update_release_phase(
            &job.state,
            job.app.workspace_id,
            job.app.id,
            job.release_id,
            DeployReleaseStatus::Building,
        )
        .await?;
        match job.app.build_kind {
            DeployBuildKind::K8sManifest => {
                let pinned = match &job.mode {
                    DeployExecMode::Build { pinned_commit_sha } => pinned_commit_sha.clone(),
                    DeployExecMode::DockerfileRollback { .. } => None,
                };
                execute_k8s_manifest_release(&job, &materials, pinned, started).await
            }
            DeployBuildKind::Dockerfile | DeployBuildKind::Compose => {
                execute_agent_deploy_release(&job, &materials, started).await
            }
        }
    }
    .await;

    let outcome = match exec_res {
        Ok(o) => o,
        Err(err) => {
            let (scrubbed, _) =
                scrub_deploy_text(err.message(), &scrub_literals, MAX_RELEASE_ERROR_BYTES);
            TerminalDeployOutcome {
                succeeded: false,
                release_status: DeployReleaseStatus::Failed,
                commit_sha: None,
                image_tag: None,
                build_log: String::new(),
                log_truncated: false,
                error_message: Some(scrubbed),
                duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(0),
            }
        }
    };

    if let Err(err) = persist_deploy_terminal_outcome(&job, &outcome).await {
        tracing::error!(
            workspace_id = %job.app.workspace_id, app_id = %job.app.id,
            release_id = %job.release_id, error = ?err,
            "failed persisting terminal deploy release outcome"
        );
    }
    release_deploy_lease_with_warn(&job.state.pool, &job.lease_key, job.lease_owner).await;
    panic_guard.armed = false;
}

async fn persist_deploy_terminal_outcome(
    job: &DeployReleaseJob,
    outcome: &TerminalDeployOutcome,
) -> Result<(), AppError> {
    let ws_id = job.app.workspace_id;
    let rel_status = outcome.release_status;
    let app_status = match (outcome.succeeded, job.trigger_kind, outcome.release_status) {
        (true, DeployTriggerKind::Rollback, _) | (false, _, DeployReleaseStatus::RolledBack) => {
            DeployAppLastStatus::RolledBack
        }
        (true, _, _) => DeployAppLastStatus::Succeeded,
        (false, _, _) => DeployAppLastStatus::Failed,
    };

    let mut tx = begin_workspace_tx(&job.state.pool, ws_id).await?;
    sqlx::query(
        "UPDATE deploy_releases SET status=$3, commit_sha=COALESCE($4,commit_sha), \
         image_tag=COALESCE($5,image_tag), build_log=$6, log_truncated=$7, error_message=$8, \
         duration_ms=$9, finished_at=now() WHERE id=$1 AND workspace_id=$2",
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
    .execute(&mut *tx)
    .await?;

    if outcome.succeeded {
        sqlx::query(
            "UPDATE deploy_apps SET active_release_id=$3, last_status=$4, \
             last_commit_sha=COALESCE($5,last_commit_sha), last_deployed_at=now(), updated_at=now() \
             WHERE id=$1 AND workspace_id=$2",
        )
        .bind(job.app.id)
        .bind(ws_id.as_uuid())
        .bind(job.release_id)
        .bind(app_status.as_str())
        .bind(&outcome.commit_sha)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            "UPDATE deploy_apps SET last_status=$3, updated_at=now() \
             WHERE id=$1 AND workspace_id=$2",
        )
        .bind(job.app.id)
        .bind(ws_id.as_uuid())
        .bind(app_status.as_str())
        .execute(&mut *tx)
        .await?;
    }

    let audit_action = if outcome.succeeded {
        "deploy.release.succeeded"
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
                "status": release_status_as_str(rel_status),
                "commit_sha": &outcome.commit_sha,
                "image_tag": &outcome.image_tag,
                "duration_ms": outcome.duration_ms,
                "log_truncated": outcome.log_truncated,
                "error_message": &outcome.error_message,
            }),
            ip_addr: job.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
