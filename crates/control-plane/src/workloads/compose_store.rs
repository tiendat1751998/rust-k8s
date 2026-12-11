//! PostgreSQL persistence, governance transactions, and post-RPC finalization for Compose Studio stacks.

use common::{
    AgentCommand, AgentResponse, ComposeActionKind, ComposeDeployStatus, ComposeStackActionRequest,
    ComposeStackActionResult, ErrorCode, NodeId, WorkspaceId,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::compose_env::{ResolvedComposeEnv, scrub_action_result, scrub_compose_text};
use super::docker::DockerStackRemovedReport;
use super::docker_exec::{
    OwnedAuditCtx, map_docker_ops_agent_err, release_docker_lease_with_warn, rollback_with_warn,
    unexpected_resp_err,
};
use super::rbac_scope::RequestAuditCtx;
use super::stacks::{DockerStackDto, STACK_COLS, row_to_stack_dto, truncate_error_msg};
use crate::AppState;
use crate::approvals::{
    canonical_payload_sha256, consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::StepUpVerified;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;

pub(crate) struct ComposeGovReq<'a> {
    pub action_const: &'a str,
    pub target_binding: &'a str,
    pub approval_payload: &'a Value,
    pub peek_totp: bool,
}

pub(crate) struct UpsertComposeRowArgs<'a> {
    pub ws_id: WorkspaceId,
    pub node_id: NodeId,
    pub name: &'a str,
    pub compose_yaml: &'a str,
    pub normalized_spec: &'a Value,
    pub spec_sha256: &'a str,
    pub services_count: i32,
    pub resolved: &'a ResolvedComposeEnv,
    pub deploy_lock_secs: Option<f64>,
}

pub(crate) struct FinalizeComposeArgs {
    pub audit_ctx: OwnedAuditCtx,
    pub stack_id: Uuid,
    pub node_id: NodeId,
    pub stack_name: String,
    pub action: ComposeActionKind,
    pub is_upsert_deploy: bool,
    pub prev_status: String,
    pub spec_sha256: Option<String>,
    pub has_bind_mounts: bool,
    pub remove_volumes: bool,
    pub remove_files: bool,
    pub used_totp: bool,
    pub env_keys: Vec<String>,
    pub literals: Vec<Zeroizing<String>>,
}

/// RAII panic guard that releases the PG lease and unlocks `docker_stacks` if a spawned task unwinds.
pub(crate) struct ComposeMutationPanicGuard {
    pool: sqlx::PgPool,
    ws_id: WorkspaceId,
    stack_id: Uuid,
    lease_key: String,
    lease_owner: Uuid,
    armed: bool,
}

impl ComposeMutationPanicGuard {
    pub(crate) fn new(
        pool: sqlx::PgPool,
        ws_id: WorkspaceId,
        stack_id: Uuid,
        lease_key: String,
        lease_owner: Uuid,
    ) -> Self {
        Self {
            pool,
            ws_id,
            stack_id,
            lease_key,
            lease_owner,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ComposeMutationPanicGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let pool = self.pool.clone();
        let ws_id = self.ws_id;
        let stack_id = self.stack_id;
        let lease_key = self.lease_key.clone();
        let lease_owner = self.lease_owner;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Ok(mut tx) = begin_workspace_tx(&pool, ws_id).await {
                    if let Err(err) = sqlx::query(
                        "UPDATE docker_stacks SET status = 'failed', last_deploy_status = 'failed', \
                         last_error = 'compose action aborted unexpectedly', locked_until = NULL, \
                         updated_at = now() WHERE id = $1 AND workspace_id = $2",
                    )
                    .bind(stack_id)
                    .bind(ws_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    {
                        tracing::warn!(error = ?err, %stack_id, "panic guard stack unlock failed");
                    } else if let Err(err) = tx.commit().await {
                        tracing::warn!(error = ?err, %stack_id, "panic guard stack unlock commit failed");
                    }
                }
                release_docker_lease_with_warn(&pool, &lease_key, lease_owner).await;
            });
        }
    }
}

pub(crate) const fn compose_action_str(action: ComposeActionKind) -> &'static str {
    match action {
        ComposeActionKind::Up => "up",
        ComposeActionKind::Pull => "pull",
        ComposeActionKind::Down => "down",
        ComposeActionKind::Restart => "restart",
        ComposeActionKind::Logs => "logs",
        ComposeActionKind::Ps => "ps",
    }
}

pub(crate) const fn deploy_status_str(status: ComposeDeployStatus) -> &'static str {
    match status {
        ComposeDeployStatus::Running => "running",
        ComposeDeployStatus::Succeeded => "succeeded",
        ComposeDeployStatus::Failed => "failed",
    }
}

pub(crate) async fn record_compose_audit(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    audit_ctx: OwnedAuditCtx,
    step_up: bool,
    action: &str,
    stack_id: Uuid,
    metadata: Value,
) -> Result<(), AppError> {
    let tid = stack_id.to_string();
    let ev = AuditEventInsert {
        workspace_id: audit_ctx.workspace_id,
        actor_user_id: Some(audit_ctx.actor_user_id),
        request_id: audit_ctx.request_id,
        step_up,
        action,
        target_type: "docker_stack",
        target_id: &tid,
        metadata,
        ip_addr: audit_ctx.ip_addr,
    };
    record_audit_event(tx, state.audit_chain_key.as_bytes(), ev).await?;
    Ok(())
}

/// Atomically consumes optional 4-Eyes + in-TX Step-Up governance and optional save audit before commit.
pub(crate) async fn commit_tx_with_gov_and_lease(
    tx: Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    gov: Option<ComposeGovReq<'_>>,
    lease: Option<(&str, Uuid)>,
    saved_audit: Option<(Uuid, Value)>,
) -> Result<bool, AppError> {
    commit_tx_with_gov_lease_and_audit(
        tx,
        state,
        ctx,
        gov,
        lease,
        saved_audit.map(|(id, meta)| ("docker.compose.saved", id, meta)),
    )
    .await
}

/// Atomically consumes optional 4-Eyes + in-TX Step-Up governance and records a custom compose audit before commit.
pub(crate) async fn commit_tx_with_gov_lease_and_audit(
    mut tx: Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    gov: Option<ComposeGovReq<'_>>,
    lease: Option<(&str, Uuid)>,
    tx_audit: Option<(&str, Uuid, Value)>,
) -> Result<bool, AppError> {
    let used_totp = if let Some(g) = gov {
        let sha = canonical_payload_sha256(g.approval_payload);
        let res: Result<bool, AppError> = async {
            let audit = consume_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                state,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                g.action_const,
                g.target_binding,
                &sha,
                g.peek_totp,
            )
            .await?;
            let step_up = StepUpVerified::consume_with_governance_in_tx(
                &mut tx,
                state,
                &ctx.headers,
                &ctx.auth,
                ctx.ws,
                Some((g.action_const, g.target_binding)),
            )
            .await?;
            if let Some(a) = audit {
                a.record(&mut tx, state.audit_chain_key.as_bytes()).await?;
            }
            Ok(step_up.used_totp)
        }
        .await;
        match res {
            Ok(flag) => flag,
            Err(err) => {
                rollback_with_warn(tx, "compose gov").await;
                if let Some((k, o)) = lease {
                    release_docker_lease_with_warn(&state.pool, k, o).await;
                }
                return Err(err);
            }
        }
    } else {
        false
    };

    if let Some((action, stack_id, meta)) = tx_audit
        && let Err(err) = record_compose_audit(
            &mut tx,
            state,
            OwnedAuditCtx::from(ctx),
            used_totp,
            action,
            stack_id,
            meta,
        )
        .await
    {
        rollback_with_warn(tx, "compose tx audit").await;
        if let Some((k, o)) = lease {
            release_docker_lease_with_warn(&state.pool, k, o).await;
        }
        return Err(err);
    }
    if let Err(err) = tx.commit().await {
        if let Some((k, o)) = lease {
            release_docker_lease_with_warn(&state.pool, k, o).await;
        }
        return Err(err.into());
    }
    Ok(used_totp)
}

/// Inserts or updates a `compose_yaml` row guarded by CAS (`locked_until`) and same-kind `stack_kind` check.
pub(crate) async fn upsert_compose_row_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    args: UpsertComposeRowArgs<'_>,
) -> Result<Option<DockerStackDto>, AppError> {
    let sql = if args.deploy_lock_secs.is_some() {
        format!(
            "INSERT INTO docker_stacks (workspace_id, node_id, name, stack_kind, compose_yaml, \
              normalized_spec, spec_sha256, status, services_count, env_enc, env_key_version, \
              env_keys, last_deploy_status, last_error, locked_until) \
             VALUES ($1, $2, $3, 'compose_yaml', $4, $5, $6, 'reconciling', $7, $8, $9, $10, \
              'running', NULL, now() + make_interval(secs => $11)) \
             ON CONFLICT (workspace_id, node_id, name) DO UPDATE SET \
              compose_yaml = EXCLUDED.compose_yaml, \
              normalized_spec = EXCLUDED.normalized_spec, spec_sha256 = EXCLUDED.spec_sha256, \
              status = 'reconciling', services_count = EXCLUDED.services_count, \
              env_enc = EXCLUDED.env_enc, env_key_version = EXCLUDED.env_key_version, \
              env_keys = EXCLUDED.env_keys, last_deploy_status = 'running', last_error = NULL, \
              locked_until = now() + make_interval(secs => $11), updated_at = now() \
             WHERE docker_stacks.stack_kind = 'compose_yaml' \
               AND (docker_stacks.status <> 'reconciling' OR docker_stacks.locked_until IS NULL \
                    OR docker_stacks.locked_until < now()) RETURNING {STACK_COLS}"
        )
    } else {
        format!(
            "INSERT INTO docker_stacks (workspace_id, node_id, name, stack_kind, compose_yaml, \
              normalized_spec, spec_sha256, status, services_count, env_enc, env_key_version, env_keys) \
             VALUES ($1, $2, $3, 'compose_yaml', $4, $5, $6, 'pending', $7, $8, $9, $10) \
             ON CONFLICT (workspace_id, node_id, name) DO UPDATE SET \
              compose_yaml = EXCLUDED.compose_yaml, \
              normalized_spec = EXCLUDED.normalized_spec, spec_sha256 = EXCLUDED.spec_sha256, \
              services_count = EXCLUDED.services_count, env_enc = EXCLUDED.env_enc, \
              env_key_version = EXCLUDED.env_key_version, env_keys = EXCLUDED.env_keys, updated_at = now() \
             WHERE docker_stacks.stack_kind = 'compose_yaml' \
               AND (docker_stacks.status <> 'reconciling' OR docker_stacks.locked_until IS NULL \
                    OR docker_stacks.locked_until < now()) RETURNING {STACK_COLS}"
        )
    };
    let mut q = sqlx::query(&sql)
        .bind(args.ws_id.as_uuid())
        .bind(args.node_id.as_uuid())
        .bind(args.name)
        .bind(args.compose_yaml)
        .bind(args.normalized_spec)
        .bind(args.spec_sha256)
        .bind(args.services_count)
        .bind(args.resolved.env_enc.as_deref())
        .bind(args.resolved.env_key_version)
        .bind(&args.resolved.env_keys);
    if let Some(secs) = args.deploy_lock_secs {
        q = q.bind(secs);
    }
    q.fetch_optional(&mut **tx)
        .await?
        .map(|r| row_to_stack_dto(&r))
        .transpose()
}

pub(crate) async fn finalize_compose_mutation(
    state: &AppState,
    args: &FinalizeComposeArgs,
    rpc_res: Result<AgentResponse, AppError>,
) -> Result<(Option<DockerStackDto>, ComposeStackActionResult), AppError> {
    let mapped = match rpc_res {
        Ok(AgentResponse::ComposeStackResult(r)) => Ok(scrub_action_result(r, &args.literals)),
        Ok(AgentResponse::Error { code, message }) => Err(map_docker_ops_agent_err(
            code,
            &scrub_compose_text(&message, &args.literals),
        )),
        Ok(other) => Err(unexpected_resp_err(other)),
        Err(err) => Err(err),
    };
    let act = compose_action_str(args.action);
    let mut tx2 = begin_workspace_tx(&state.pool, args.audit_ctx.workspace_id).await?;
    match mapped {
        Ok(res) => {
            let ok = res.status == ComposeDeployStatus::Succeeded;
            let deploy_st = deploy_status_str(res.status);
            let stack_dto = if ok && args.action == ComposeActionKind::Down && args.remove_files {
                sqlx::query("DELETE FROM docker_stacks WHERE id = $1 AND workspace_id = $2")
                    .bind(args.stack_id)
                    .bind(args.audit_ctx.workspace_id.as_uuid())
                    .execute(&mut *tx2)
                    .await?;
                None
            } else {
                let next_st = match (ok, args.action) {
                    (false, _) => "failed",
                    (true, ComposeActionKind::Up) => "running",
                    (true, ComposeActionKind::Down) => "stopped",
                    (true, _) if args.prev_status.eq("reconciling") => "pending",
                    (true, _) => args.prev_status.as_str(),
                };
                let last_err = (!ok).then(|| {
                    truncate_error_msg(&format!("compose {act} exited with code {}", res.exit_code))
                });
                let sql = format!(
                    "UPDATE docker_stacks SET status = $3, last_deploy_status = $4, \
                     last_deploy_log = $5, last_deployed_at = now(), \
                     last_reconciled_at = CASE WHEN $4 = 'succeeded' AND $7 = 'up' THEN now() ELSE last_reconciled_at END, \
                     last_error = $6, locked_until = NULL, updated_at = now() \
                     WHERE id = $1 AND workspace_id = $2 RETURNING {STACK_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(args.stack_id)
                    .bind(args.audit_ctx.workspace_id.as_uuid())
                    .bind(next_st)
                    .bind(deploy_st)
                    .bind(&res.output)
                    .bind(&last_err)
                    .bind(act)
                    .fetch_one(&mut *tx2)
                    .await?;
                Some(row_to_stack_dto(&row)?)
            };
            let audit_act = match (ok, args.action) {
                (true, ComposeActionKind::Up) if args.is_upsert_deploy => {
                    "docker.compose.deployed".to_owned()
                }
                (false, ComposeActionKind::Up) if args.is_upsert_deploy => {
                    "docker.compose.deploy_failed".to_owned()
                }
                (true, _) => format!("docker.compose.{act}"),
                (false, _) => "docker.compose.action_failed".to_owned(),
            };
            let meta = json!({
                "node_id": args.node_id, "name": &args.stack_name, "action": act,
                "spec_sha256": &args.spec_sha256, "exit_code": res.exit_code, "status": deploy_st,
                "duration_ms": res.duration_ms, "has_bind_mounts": args.has_bind_mounts,
                "remove_volumes": args.remove_volumes, "remove_files": args.remove_files,
                "env_keys": &args.env_keys, "env_count": args.env_keys.len(),
            });
            record_compose_audit(
                &mut tx2,
                state,
                args.audit_ctx,
                args.used_totp,
                &audit_act,
                args.stack_id,
                meta,
            )
            .await?;
            tx2.commit().await?;
            Ok((stack_dto, res))
        }
        Err(err) => {
            let scrubbed = scrub_compose_text(err.message(), &args.literals);
            let err_summary = truncate_error_msg(&scrubbed);
            sqlx::query(
                "UPDATE docker_stacks SET status = 'failed', last_deploy_status = 'failed', \
                 last_deploy_log = $3, last_deployed_at = now(), last_error = $4, \
                 locked_until = NULL, updated_at = now() WHERE id = $1 AND workspace_id = $2",
            )
            .bind(args.stack_id)
            .bind(args.audit_ctx.workspace_id.as_uuid())
            .bind(&scrubbed)
            .bind(&err_summary)
            .execute(&mut *tx2)
            .await?;
            let fail_act = if args.is_upsert_deploy {
                "docker.compose.deploy_failed"
            } else {
                "docker.compose.action_failed"
            };
            let meta = json!({
                "node_id": args.node_id, "name": &args.stack_name, "action": act,
                "spec_sha256": &args.spec_sha256, "env_keys": &args.env_keys,
                "env_count": args.env_keys.len(), "error_code": err.code(), "error": err_summary,
            });
            record_compose_audit(
                &mut tx2,
                state,
                args.audit_ctx,
                args.used_totp,
                fail_act,
                args.stack_id,
                meta,
            )
            .await?;
            tx2.commit().await?;
            Err(AppError::new(err.code(), scrubbed))
        }
    }
}

/// Runs a mutating Compose RPC inside a cancel-safe `tokio::spawn` with panic guard + unconditional lease release.
pub(crate) async fn spawn_compose_rpc_and_finalize(
    state: AppState,
    wire_req: ComposeStackActionRequest,
    fin: FinalizeComposeArgs,
    lease_key: String,
    lease_owner: Uuid,
) -> Result<(Option<DockerStackDto>, ComposeStackActionResult), AppError> {
    let handle = tokio::spawn(async move {
        let mut panic_guard = ComposeMutationPanicGuard::new(
            state.pool.clone(),
            fin.audit_ctx.workspace_id,
            fin.stack_id,
            lease_key.clone(),
            lease_owner,
        );
        let timeout = state.config.timings.docker_compose_rpc_timeout;
        let rpc_res = state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                fin.audit_ctx.workspace_id,
                fin.node_id,
                AgentCommand::ComposeStackAction(Box::new(wire_req)),
                timeout,
            )
            .await;
        let out = finalize_compose_mutation(&state, &fin, rpc_res).await;
        release_docker_lease_with_warn(&state.pool, &lease_key, lease_owner).await;
        panic_guard.disarm();
        out
    });
    handle.await.map_err(|e| {
        AppError::new(
            ErrorCode::InternalError,
            format!("compose task failed: {e}"),
        )
    })?
}

pub(crate) struct DeleteComposeStackArgs<'a> {
    pub ws_id: WorkspaceId,
    pub node_id: NodeId,
    pub stack_name: String,
    pub compose_yaml: String,
    pub env_dotenv: Option<SecretString>,
    pub remove_volumes: bool,
    pub literals: &'a [Zeroizing<String>],
}

/// Dispatches `docker compose down` with decrypted `.env` intact during teardown and `remove_files: true`.
pub(crate) async fn delete_compose_stack_on_agent(
    state: &AppState,
    args: DeleteComposeStackArgs<'_>,
) -> Result<DockerStackRemovedReport, AppError> {
    let cmd = AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
        stack_name: args.stack_name.clone(),
        action: ComposeActionKind::Down,
        compose_yaml: Some(args.compose_yaml),
        env_dotenv: args.env_dotenv,
        clear_env: true,
        remove_volumes: args.remove_volumes,
        remove_files: true,
        allow_existing_volumes: false,
        service: None,
        tail_lines: None,
        registries: Vec::new(),
    }));
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            args.ws_id,
            args.node_id,
            cmd,
            state.config.timings.docker_compose_rpc_timeout,
        )
        .await?
    {
        AgentResponse::ComposeStackResult(res) if res.status == ComposeDeployStatus::Succeeded => {
            Ok(DockerStackRemovedReport {
                stack_name: args.stack_name,
                removed_containers: 0,
                removed_networks: 0,
                removed_volumes: u32::from(args.remove_volumes),
            })
        }
        AgentResponse::ComposeStackResult(res) => Err(AppError::new(
            ErrorCode::AgentUnreachable,
            scrub_compose_text(&res.output, args.literals),
        )),
        AgentResponse::Error {
            code: ErrorCode::NotFound,
            ..
        } => Ok(DockerStackRemovedReport {
            stack_name: args.stack_name,
            removed_containers: 0,
            removed_networks: 0,
            removed_volumes: 0,
        }),
        AgentResponse::Error { code, message } => Err(map_docker_ops_agent_err(
            code,
            &scrub_compose_text(&message, args.literals),
        )),
        other => Err(unexpected_resp_err(other)),
    }
}
