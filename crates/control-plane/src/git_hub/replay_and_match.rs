//! Multi-app monorepo candidate lookup (`LIMIT 32`) and authenticated webhook delivery replay
//! (`POST /api/v1/git-hub/deliveries/{id}/replay`).

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use common::{Capability, ClusterId, DeployTriggerKind, ErrorCode, WorkspaceId};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{PolicyResource, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::deploy::DeployAppDto;
use crate::deploy::runner::{
    DeployExecMode, DeployGovContext, EnqueueDeployParams, enqueue_and_spawn_deploy,
};
use crate::deploy::spec::{DEPLOY_APP_COLS, peek_deploy_trigger_mandatory_gov, row_to_app_dto};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

pub(crate) use super::path_glob::{
    ExtractedChangedPaths, MAX_PERSISTED_CHANGED_PATHS, PushRefTarget, app_matches_push_target,
    extract_persisted_changed_paths, extract_push_changed_paths, parse_push_ref_target,
};
use super::{bad_in, webhook_replay_lease_key};

pub(crate) const MAX_WEBHOOK_FANOUT_APPS: usize = 32;
const REPLAY_TRIGGER_SOURCE: &str = "webhook_replay";

#[derive(Debug, Clone, Serialize)]
pub struct ReplayDeliveryReleaseDto {
    pub app_id: Uuid,
    pub app_slug: String,
    pub release_id: Uuid,
    pub release_number: i32,
    pub branch: String,
    pub commit_sha: Option<String>,
    pub trigger_source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayGitWebhookDeliveryResponse {
    pub delivery_id: Uuid,
    pub provider_id: Uuid,
    pub trigger_source: &'static str,
    pub triggered_releases: Vec<ReplayDeliveryReleaseDto>,
    pub skipped_unauthorized_count: usize,
    pub skipped_conflict_count: usize,
    pub matched_count: usize,
}

/// Queries up to `LIMIT 32` candidate `deploy_apps` deterministically (`ORDER BY created_at ASC, id ASC`).
pub(crate) async fn load_candidate_deploy_apps_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    ws_id: WorkspaceId,
    provider_id: Uuid,
    repo_full_name: &str,
    target: PushRefTarget<'_>,
    for_update: bool,
) -> Result<Vec<(DeployAppDto, Option<ClusterId>)>, AppError> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let rows = match target {
        PushRefTarget::Branch(branch) => {
            let sql = format!(
                "SELECT {DEPLOY_APP_COLS}, \
                        (SELECT n.cluster_id FROM nodes n WHERE n.id = deploy_apps.node_id AND n.workspace_id = deploy_apps.workspace_id) AS node_cluster_id \
                 FROM deploy_apps \
                 WHERE workspace_id = $1 AND git_provider_id = $2 \
                   AND lower(repo_full_name) = lower($3) AND branch = $4 \
                   AND (tag_pattern IS NULL OR tag_pattern = '') \
                 ORDER BY created_at ASC, id ASC LIMIT $5{lock}"
            );
            sqlx::query(&sql)
                .bind(ws_id.as_uuid())
                .bind(provider_id)
                .bind(repo_full_name)
                .bind(branch)
                .bind(MAX_WEBHOOK_FANOUT_APPS as i64)
                .fetch_all(&mut **tx)
                .await?
        }
        PushRefTarget::Tag(_) => {
            let sql = format!(
                "SELECT {DEPLOY_APP_COLS}, \
                        (SELECT n.cluster_id FROM nodes n WHERE n.id = deploy_apps.node_id AND n.workspace_id = deploy_apps.workspace_id) AS node_cluster_id \
                 FROM deploy_apps \
                 WHERE workspace_id = $1 AND git_provider_id = $2 \
                   AND lower(repo_full_name) = lower($3) \
                   AND tag_pattern IS NOT NULL AND tag_pattern <> '' \
                 ORDER BY created_at ASC, id ASC LIMIT $4{lock}"
            );
            sqlx::query(&sql)
                .bind(ws_id.as_uuid())
                .bind(provider_id)
                .bind(repo_full_name)
                .bind(MAX_WEBHOOK_FANOUT_APPS as i64)
                .fetch_all(&mut **tx)
                .await?
        }
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let app = row_to_app_dto(&row, None)?;
        let node_cluster = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        let eff_cluster = app.cluster_id.or(node_cluster);
        out.push((app, eff_cluster));
    }
    Ok(out)
}

struct ReplayLeaseGuard {
    pool: PgPool,
    key: String,
    owner: Uuid,
    armed: bool,
}

impl Drop for ReplayLeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (pool, key, owner) = (self.pool.clone(), self.key.clone(), self.owner);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = release_lease_async(&pool, &key, owner).await {
                    tracing::warn!(error = ?err, lease_key = %key, "failed releasing webhook replay lease");
                }
            });
        }
    }
}

/// `POST /api/v1/git-hub/deliveries/{id}/replay` (`github:manage` on provider + per-app `deploy:trigger`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, delivery_id = %delivery_id))]
pub async fn replay_delivery(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(delivery_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::GithubManage, WorkspaceRole::Operator)?;
    ctx.policy
        .require_any_scope(Capability::DeployTrigger, WorkspaceRole::Operator)?;

    let ws_id = ctx.ws.workspace_id;
    let (provider_id, ref_value, commit_sha, matched_apps) = {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let row = sqlx::query(
            "SELECT provider_id, event_kind, repo_full_name, ref_name, commit_sha, signature_valid, payload_summary_json \
             FROM git_webhook_deliveries WHERE workspace_id = $1 AND id = $2",
        )
        .bind(ws_id.as_uuid())
        .bind(delivery_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.commit().await?;
            if !ctx.policy.allows(
                Capability::GithubManage,
                PolicyResource::Workspace,
                WorkspaceRole::Operator,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for git webhook delivery",
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "git webhook delivery not found",
            ));
        };
        let provider_id: Uuid = row.try_get("provider_id")?;
        ctx.policy.require_git_provider(
            Capability::GithubManage,
            provider_id,
            WorkspaceRole::Operator,
        )?;
        let sig_ok: bool = row.try_get("signature_valid")?;
        if !sig_ok {
            tx.commit().await?;
            return Err(bad_in("cannot replay an unverified webhook delivery"));
        }
        let event_kind: String = row.try_get("event_kind")?;
        if !matches!(event_kind.as_str(), "push" | "tag_push") {
            tx.commit().await?;
            return Err(bad_in(
                "only push and tag_push webhook deliveries can be replayed",
            ));
        }
        let repo_full_name: Option<String> = row.try_get("repo_full_name")?;
        let ref_name: Option<String> = row.try_get("ref_name")?;
        let commit_sha: Option<String> = row.try_get("commit_sha")?;
        let summary: Value = row.try_get("payload_summary_json")?;
        if summary.get("ref_deleted").and_then(Value::as_bool) == Some(true) {
            tx.commit().await?;
            return Err(bad_in(
                "cannot replay a branch or tag deletion webhook delivery",
            ));
        }
        let (Some(repo), Some(target)) = (
            repo_full_name.as_deref(),
            parse_push_ref_target(ref_name.as_deref()),
        ) else {
            tx.commit().await?;
            return Err(bad_in(
                "webhook delivery lacks a replayable repository and branch/tag ref",
            ));
        };
        let changed = extract_persisted_changed_paths(&summary);
        let candidates =
            load_candidate_deploy_apps_in_tx(&mut tx, ws_id, provider_id, repo, target, false)
                .await?;
        tx.commit().await?;
        let matched: Vec<(DeployAppDto, Option<ClusterId>)> = candidates
            .into_iter()
            .filter(|(app, _)| app_matches_push_target(app, target, &changed))
            .collect();
        (
            provider_id,
            target.ref_value().to_owned(),
            commit_sha,
            matched,
        )
    };

    let matched_count = matched_apps.len();
    let mut authorized = Vec::with_capacity(matched_count);
    let mut skipped_unauthorized_count = 0_usize;
    for (app, eff_cluster) in matched_apps {
        let min_role = if app.is_privileged_config() {
            WorkspaceRole::Admin
        } else {
            WorkspaceRole::Operator
        };
        let allowed = ctx.policy.allows(
            Capability::DeployTrigger,
            PolicyResource::DeployApp {
                app_id: app.id,
                node_id: app.node_id,
                cluster_id: eff_cluster,
                namespace: app.k8s_namespace.as_deref(),
            },
            min_role,
        ) && (!app.is_privileged_config() || ctx.policy.is_workspace_admin());
        if allowed {
            authorized.push(app);
        } else {
            skipped_unauthorized_count += 1;
        }
    }
    if matched_count > 0 && authorized.is_empty() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "insufficient deploy:trigger permissions for matched deploy applications",
        ));
    }
    if matched_count == 0 {
        return Ok((
            StatusCode::OK,
            ok_json(
                &ctx.req_id,
                ReplayGitWebhookDeliveryResponse {
                    delivery_id,
                    provider_id,
                    trigger_source: REPLAY_TRIGGER_SOURCE,
                    triggered_releases: Vec::new(),
                    skipped_unauthorized_count: 0,
                    skipped_conflict_count: 0,
                    matched_count: 0,
                },
            ),
        ));
    }

    // Pre-validate Step-Up & 4-Eyes governance for any gated/privileged matched app BEFORE
    // acquiring leases or spawning ANY sibling app deploy, then run gated apps first.
    let gated_apps: Vec<&DeployAppDto> = authorized
        .iter()
        .filter(|a| a.require_approval || a.is_privileged_config())
        .collect();
    if !gated_apps.is_empty() {
        peek_deploy_trigger_mandatory_gov(
            &state,
            &ctx,
            &gated_apps,
            &ref_value,
            commit_sha.as_deref(),
        )
        .await?;
        authorized.sort_by_key(|a| !(a.require_approval || a.is_privileged_config()));
    }

    let lease_key = webhook_replay_lease_key(ws_id, delivery_id);
    let lease_owner = Uuid::new_v4();
    let lease_ttl = state.config.timings.http_request_timeout;
    if !try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await? {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "a replay for this webhook delivery is already in progress",
        ));
    }
    let mut lease_guard = ReplayLeaseGuard {
        pool: state.pool.clone(),
        key: lease_key.clone(),
        owner: lease_owner,
        armed: true,
    };

    let mut triggered_releases = Vec::with_capacity(authorized.len());
    let mut skipped_conflict_count = 0_usize;
    let mut loop_err: Option<AppError> = None;
    for app in authorized {
        let (app_id, app_slug) = (app.id, app.slug.clone());
        match enqueue_and_spawn_deploy(
            &state,
            EnqueueDeployParams {
                app,
                policy: ctx.policy.clone(),
                actor_user_id: ctx.auth.user_id,
                request_id: ctx.req_id.as_uuid(),
                ip_addr: ctx.ip_addr,
                trigger_kind: DeployTriggerKind::Webhook,
                branch: ref_value.clone(),
                mode: DeployExecMode::Build {
                    pinned_commit_sha: commit_sha.clone(),
                },
                rollback_from_release_id: None,
                registry_ids: Vec::new(),
                update_last_webhook_at: false,
                audit_action: "git_hub.webhook.replayed",
                gov: DeployGovContext::Trigger { ctx: &ctx },
            },
        )
        .await
        {
            Ok(rel) => triggered_releases.push(ReplayDeliveryReleaseDto {
                app_id,
                app_slug,
                release_id: rel.id,
                release_number: rel.release_number,
                branch: rel.branch,
                commit_sha: rel.commit_sha,
                trigger_source: REPLAY_TRIGGER_SOURCE,
            }),
            Err(err) if err.code() == ErrorCode::Conflict => {
                skipped_conflict_count += 1;
            }
            Err(err) => {
                loop_err = Some(err);
                break;
            }
        }
    }

    let mut audit_err: Option<AppError> = None;
    if !triggered_releases.is_empty() {
        let rel_ids: Vec<Uuid> = triggered_releases.iter().map(|r| r.release_id).collect();
        let partial_code = loop_err.as_ref().map(|e| e.code().as_str());
        let res: Result<(), AppError> = async {
            let mut audit_tx = begin_workspace_tx(&state.pool, ws_id).await?;
            record_audit_event(
                &mut audit_tx,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ws_id,
                    actor_user_id: Some(ctx.auth.user_id),
                    request_id: ctx.req_id.as_uuid(),
                    step_up: false,
                    action: "git_hub.delivery.replayed",
                    target_type: "git_webhook_delivery",
                    target_id: &delivery_id.to_string(),
                    metadata: json!({
                        "delivery_id": delivery_id,
                        "provider_id": provider_id,
                        "trigger_source": REPLAY_TRIGGER_SOURCE,
                        "matched_count": matched_count,
                        "skipped_unauthorized_count": skipped_unauthorized_count,
                        "skipped_conflict_count": skipped_conflict_count,
                        "triggered_release_ids": rel_ids,
                        "partial_error_code": partial_code,
                    }),
                    ip_addr: ctx.ip_addr,
                },
            )
            .await?;
            audit_tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(err) = res {
            audit_err = Some(err);
        }
    }

    if let Err(err) = release_lease_async(&state.pool, &lease_key, lease_owner).await {
        tracing::warn!(error = ?err, %lease_key, "failed releasing webhook replay lease");
    }
    lease_guard.armed = false;

    if let Some(err) = loop_err {
        return Err(err);
    }
    if let Some(err) = audit_err {
        return Err(err);
    }
    if triggered_releases.is_empty() && skipped_conflict_count > 0 {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "all matched deploy applications already have an active deployment in progress",
        ));
    }

    Ok((
        StatusCode::ACCEPTED,
        ok_json(
            &ctx.req_id,
            ReplayGitWebhookDeliveryResponse {
                delivery_id,
                provider_id,
                trigger_source: REPLAY_TRIGGER_SOURCE,
                triggered_releases,
                skipped_unauthorized_count,
                skipped_conflict_count,
                matched_count,
            },
        ),
    ))
}
