//! CRUD handlers for `/api/v1/backups/policies` (`/{id}`) and manual trigger.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase, BackupRunId, Capability,
    ClusterId, DEFAULT_BACKUP_TIMEOUT_SECS, DomainError, ErrorCode, MAX_BACKUP_BWLIMIT_KBPS,
    MAX_BACKUP_TIMEOUT_SECS, MIN_BACKUP_BWLIMIT_KBPS, MIN_BACKUP_TIMEOUT_SECS, NodeId, PageCursor,
    PolicyId, RetentionPolicySpec, SecretRefName, WorkspaceId, clamp_limit,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_BACKUP_ETCD_POLICY_MUTATE, ACTION_BACKUP_POLICY_DELETE, GovernanceApprovalAudit,
    build_backup_policy_etcd_upsert_approval_payload, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
pub use crate::backups::cron_schedule::{CronSchedule, next_cron_after, validate_cron_expr};
pub use crate::backups::policy_validation::{
    parse_x25519_key_b32, validate_dest_uri, validate_docker_volume_name, validate_policy_name,
    validate_target_path_or_db, validate_x25519_public_key,
};
use crate::backups::runs::dispatch_backup_policy;
use crate::backups::{
    BackupPolicyDto, BackupRunDto, BackupTriggerKind, dest_kind_as_str, driver_as_str,
    parse_dest_kind, parse_driver,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::workloads::rbac_scope::RequestAuditCtx;

async fn ensure_node_in_workspace(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<Option<ClusterId>, AppError> {
    let row = sqlx::query("SELECT cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
        .bind(node_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "target node does not exist in active workspace",
        ));
    };
    Ok(row
        .try_get::<Option<Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid))
}

pub(crate) fn require_unrestricted_etcd_admin(policy: &PolicyEngine) -> Result<(), AppError> {
    policy.require_workspace_admin()?;
    if policy.is_custom_policy_only() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "etcd backup policy mutations require an unrestricted workspace admin",
        ));
    }
    Ok(())
}

/// `GET /api/v1/backups/policies` (`viewer+`).
#[tracing::instrument(skip(state, query), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_policies(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<ListPoliciesQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsRead, WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let decoded = PageCursor::decode(raw)?;
            let ts = decoded.ts.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing created_at timestamp".to_owned())
            })?;
            Some((ts, decoded.id))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {POLICY_COLUMNS} FROM backup_policies WHERE workspace_id = "
    ));
    qb.push_bind(ws.workspace_id.as_uuid());

    if let Some(nid) = query.node_id {
        qb.push(" AND node_id = ");
        qb.push_bind(nid.as_uuid());
    }
    if let Some(enabled) = query.enabled {
        qb.push(" AND enabled = ");
        qb.push_bind(enabled);
    }
    if let Some((cur_ts, cur_id)) = cursor {
        qb.push(" AND (created_at, id) < (");
        qb.push_bind(cur_ts);
        qb.push(", ");
        qb.push_bind(cur_id);
        qb.push(")");
    }

    qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(row_to_policy_dto(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|p| {
                PageCursor {
                    ts: Some(p.created_at),
                    sort_key: None,
                    id: p.id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/backups/policies/{id}` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, policy_id = %policy_id))]
pub async fn get_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(policy_id): Path<PolicyId>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsRead, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let query =
        format!("SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&query)
        .bind(policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup policy not found"))?;
    tx.commit().await?;
    Ok(ok_json(&req_id, row_to_policy_dto(&row)?))
}

/// Consumes mandatory `v17` 4-Eyes + Step-Up governance for `BackupDriver::Etcd` mutations
/// (shared by `create_policy`, `update_policy`, and Schedule Matrix `pause`/`resume`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume_etcd_policy_gov_for_fields_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    existing_policy_id: Option<PolicyId>,
    name: &str,
    target_path_or_db: &str,
    secret_ref: &str,
    x25519_public_key: &str,
    dest_kind: BackupDestKind,
    dest_uri: &str,
    cron_expr: &str,
    peeked_totp: bool,
) -> Result<(GovernanceApprovalAudit, bool), AppError> {
    let target_binding = match existing_policy_id {
        Some(pid) => pid.to_string(),
        None => node_id.to_string(),
    };
    let payload = build_backup_policy_etcd_upsert_approval_payload(
        node_id,
        existing_policy_id,
        name,
        target_path_or_db,
        secret_ref,
        x25519_public_key,
        dest_kind,
        dest_uri,
        cron_expr,
    );
    let payload_sha256 = canonical_payload_sha256(&payload);
    let approval_audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_BACKUP_ETCD_POLICY_MUTATE,
        &target_binding,
        &payload_sha256,
        peeked_totp,
    )
    .await?;
    let step_up = StepUpVerified::consume_with_governance_in_tx(
        tx,
        state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_BACKUP_ETCD_POLICY_MUTATE, &target_binding)),
    )
    .await?;
    Ok((approval_audit, step_up.used_totp))
}

/// Consumes mandatory `v17` 4-Eyes + Step-Up governance for `BackupDriver::Etcd` create/update.
async fn consume_etcd_policy_gov_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    state: &AppState,
    ctx: &RequestAuditCtx,
    valid: &ValidatedPolicyInput,
    existing_policy_id: Option<PolicyId>,
    peeked_totp: bool,
) -> Result<(GovernanceApprovalAudit, bool), AppError> {
    consume_etcd_policy_gov_for_fields_in_tx(
        tx,
        state,
        ctx,
        valid.node_id,
        existing_policy_id,
        &valid.name,
        &valid.target_path_or_db,
        valid.secret_ref.as_str(),
        &valid.x25519_public_key,
        valid.dest_kind,
        &valid.dest_uri,
        &valid.cron_expr,
        peeked_totp,
    )
    .await
}

fn normalize_optional_volume_name(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn merge_create_docker_volume_name(
    mut http_req: CreateBackupPolicyHttpRequest,
) -> Result<CreateBackupPolicyRequest, AppError> {
    let top_vol = normalize_optional_volume_name(http_req.docker_volume_name.as_deref());
    let opt_vol = http_req
        .inner
        .driver_options
        .as_ref()
        .and_then(|o| normalize_optional_volume_name(o.docker_volume_name.as_deref()));
    let effective = match (top_vol, opt_vol) {
        (Some(a), Some(b)) if a != b => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "conflicting docker_volume_name between top-level and driver_options",
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    if let Some(ref vol) = effective {
        let mut opts = http_req.inner.driver_options.unwrap_or_default();
        opts.docker_volume_name = Some(vol.clone());
        http_req.inner.driver_options = Some(opts);
        if http_req.inner.driver == BackupDriver::VolumeDir
            && http_req.inner.target_path_or_db.trim().is_empty()
        {
            http_req.inner.target_path_or_db = format!("/var/lib/docker/volumes/{vol}/_data");
        }
    } else if let Some(ref mut opts) = http_req.inner.driver_options {
        opts.docker_volume_name = None;
    }
    Ok(http_req.inner)
}

/// `POST /api/v1/backups/policies` (`admin`; `etcd` additionally requires uncapped `Admin` + `StepUpVerified` + `v17` 4-Eyes).
#[tracing::instrument(skip(state, ctx, http_req), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_policy(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Json(http_req): Json<CreateBackupPolicyHttpRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::BackupsWrite, WorkspaceRole::Admin)?;
    let req = merge_create_docker_volume_name(http_req)?;
    let valid = validate_create_policy_request(&req)?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::BackupsWrite,
            valid.node_id,
            WorkspaceRole::Admin,
        )
        .await?;

    let peeked_totp = if valid.driver == BackupDriver::Etcd {
        require_unrestricted_etcd_admin(&ctx.policy)?;
        let target_binding = valid.node_id.to_string();
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_BACKUP_ETCD_POLICY_MUTATE, &target_binding)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let node_cluster_id =
        ensure_node_in_workspace(&mut tx, ctx.ws.workspace_id, valid.node_id).await?;
    ctx.policy.require_node(
        Capability::BackupsWrite,
        valid.node_id,
        node_cluster_id,
        WorkspaceRole::Admin,
    )?;

    let (four_eyes_audit, step_up_used) = if valid.driver == BackupDriver::Etcd {
        let (audit, used) =
            consume_etcd_policy_gov_in_tx(&mut tx, &state, &ctx, &valid, None, peeked_totp).await?;
        (Some(audit), used)
    } else {
        (None, false)
    };

    let retention_json = serde_json::to_value(&valid.retention_policy).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed encoding retention_policy: {err}"),
        )
    })?;
    let options_json = serde_json::to_value(&valid.driver_options).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed encoding driver_options: {err}"),
        )
    })?;

    let policy_id = PolicyId::new_v4();
    let sql = format!(
        "INSERT INTO backup_policies \
         (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
          x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, \
          next_run_at, timeout_secs, bwlimit_kbps, auto_verify, retention_policy, driver_options, \
          docker_volume_name) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) \
         RETURNING {POLICY_COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(policy_id.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(valid.node_id.as_uuid())
        .bind(&valid.name)
        .bind(driver_as_str(valid.driver))
        .bind(&valid.target_path_or_db)
        .bind(valid.secret_ref.as_str())
        .bind(&valid.x25519_public_key)
        .bind(dest_kind_as_str(valid.dest_kind))
        .bind(&valid.dest_uri)
        .bind(&valid.cron_expr)
        .bind(valid.retention_count)
        .bind(valid.enabled)
        .bind(valid.next_run_at)
        .bind(valid.timeout_secs)
        .bind(valid.bwlimit_kbps)
        .bind(valid.auto_verify)
        .bind(retention_json)
        .bind(options_json)
        .bind(&valid.docker_volume_name)
        .fetch_one(&mut *tx)
        .await?;

    let dto = row_to_policy_dto(&row)?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up_used,
            action: "backup_policy.created",
            target_type: "backup_policy",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "name": dto.name,
                "driver": dto.driver,
                "dest_kind": dto.dest_kind,
                "retention_count": dto.retention_count,
                "docker_volume_name": dto.docker_volume_name,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, ok_json(&ctx.req_id, dto)))
}

/// `PUT /api/v1/backups/policies/{id}` (`backups:write` / `admin`; `etcd` additionally requires uncapped `Admin` + `StepUpVerified` + `v17` 4-Eyes).
#[tracing::instrument(skip(state, ctx, req), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, policy_id = %policy_id))]
pub async fn update_policy(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(policy_id): Path<PolicyId>,
    Json(req): Json<UpdateBackupPolicyRequest>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::BackupsWrite, WorkspaceRole::Admin)?;

    // Peek existing driver + node_id in a short read TX so node auth & Step-Up peek happen strictly before row locks.
    let (pre_driver, pre_node_id): (BackupDriver, NodeId) = {
        let mut rtx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let row = sqlx::query(
            "SELECT driver, node_id FROM backup_policies WHERE id = $1 AND workspace_id = $2",
        )
        .bind(policy_id.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_optional(&mut *rtx)
        .await?;
        rtx.commit().await?;
        let Some(row) = row else {
            if !ctx.policy.allows(
                Capability::BackupsWrite,
                PolicyResource::Workspace,
                WorkspaceRole::Admin,
            ) {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions for backup policy",
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "backup policy not found",
            ));
        };
        (
            parse_driver(&row.try_get::<String, _>("driver")?)?,
            NodeId::from_uuid(row.try_get::<Uuid, _>("node_id")?),
        )
    };
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::BackupsWrite,
            pre_node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    if let Some(target_nid) = req.node_id
        && target_nid != pre_node_id
    {
        ctx.policy
            .require_node_lookup(
                &state,
                Capability::BackupsWrite,
                target_nid,
                WorkspaceRole::Admin,
            )
            .await?;
    }
    let policy_target = policy_id.to_string();
    let peeked_totp = if pre_driver == BackupDriver::Etcd || req.driver == Some(BackupDriver::Etcd)
    {
        require_unrestricted_etcd_admin(&ctx.policy)?;
        StepUpVerified::peek_with_governance(
            &state,
            &ctx.headers,
            &ctx.auth,
            ctx.ws,
            Some((ACTION_BACKUP_ETCD_POLICY_MUTATE, &policy_target)),
        )
        .await?
        .used_totp
    } else {
        false
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let fetch_sql = format!(
        "SELECT {POLICY_COLUMNS} FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    );
    let existing = row_to_policy_dto(
        &sqlx::query(&fetch_sql)
            .bind(policy_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "backup policy not found"))?,
    )?;

    let explicit_opt_vol = req
        .driver_options
        .as_ref()
        .and_then(|o| normalize_optional_volume_name(o.docker_volume_name.as_deref()));
    let mut next_opts = req
        .driver_options
        .unwrap_or_else(|| existing.driver_options.clone());
    match req.docker_volume_name {
        Some(Some(raw)) => {
            let top_vol = normalize_optional_volume_name(Some(&raw));
            if let (Some(a), Some(b)) = (&top_vol, &explicit_opt_vol)
                && a != b
            {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "conflicting docker_volume_name between top-level and driver_options",
                ));
            }
            if top_vol.is_none() && explicit_opt_vol.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "conflicting docker_volume_name between top-level and driver_options",
                ));
            }
            next_opts.docker_volume_name = top_vol;
        }
        Some(None) => {
            if explicit_opt_vol.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "conflicting docker_volume_name between top-level null and driver_options",
                ));
            }
            next_opts.docker_volume_name = None;
        }
        None => {
            next_opts.docker_volume_name =
                normalize_optional_volume_name(next_opts.docker_volume_name.as_deref());
        }
    }

    let merged = CreateBackupPolicyRequest {
        node_id: req.node_id.unwrap_or(existing.node_id),
        name: req.name.unwrap_or_else(|| existing.name.clone()),
        driver: req.driver.unwrap_or(existing.driver),
        target_path_or_db: req
            .target_path_or_db
            .unwrap_or_else(|| existing.target_path_or_db.clone()),
        secret_ref: req
            .secret_ref
            .unwrap_or_else(|| existing.secret_ref.clone()),
        x25519_public_key: req
            .x25519_public_key
            .unwrap_or_else(|| existing.x25519_public_key.clone()),
        dest_kind: req.dest_kind.unwrap_or(existing.dest_kind),
        dest_uri: req.dest_uri.unwrap_or_else(|| existing.dest_uri.clone()),
        cron_expr: req.cron_expr.unwrap_or_else(|| existing.cron_expr.clone()),
        retention_count: Some(req.retention_count.unwrap_or(existing.retention_count)),
        enabled: Some(req.enabled.unwrap_or(existing.enabled)),
        timeout_secs: Some(req.timeout_secs.unwrap_or(existing.timeout_secs)),
        bwlimit_kbps: req.bwlimit_kbps.unwrap_or(existing.bwlimit_kbps),
        auto_verify: Some(req.auto_verify.unwrap_or(existing.auto_verify)),
        retention_policy: Some(
            req.retention_policy
                .unwrap_or_else(|| existing.retention_policy.clone()),
        ),
        driver_options: Some(next_opts),
    };
    let valid = validate_create_policy_request(&merged)?;
    // WORM immutability invariant: once a policy targets `s3_worm`, it MUST NOT be downgraded
    // to a prunable destination (`s3_standard` / `local_nfs`) via `PUT`.
    if existing.dest_kind == BackupDestKind::S3Worm && valid.dest_kind != BackupDestKind::S3Worm {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "cannot downgrade an immutable s3_worm backup policy to a prunable destination",
        ));
    }

    let existing_cluster_id =
        ensure_node_in_workspace(&mut tx, ctx.ws.workspace_id, existing.node_id).await?;
    ctx.policy.require_node(
        Capability::BackupsWrite,
        existing.node_id,
        existing_cluster_id,
        WorkspaceRole::Admin,
    )?;
    if valid.node_id != existing.node_id {
        let target_cluster_id =
            ensure_node_in_workspace(&mut tx, ctx.ws.workspace_id, valid.node_id).await?;
        ctx.policy.require_node(
            Capability::BackupsWrite,
            valid.node_id,
            target_cluster_id,
            WorkspaceRole::Admin,
        )?;
    }

    let is_etcd = existing.driver == BackupDriver::Etcd || valid.driver == BackupDriver::Etcd;
    let (four_eyes_audit, step_up_used) = if is_etcd {
        require_unrestricted_etcd_admin(&ctx.policy)?;
        let (audit, used) = consume_etcd_policy_gov_in_tx(
            &mut tx,
            &state,
            &ctx,
            &valid,
            Some(policy_id),
            peeked_totp,
        )
        .await?;
        (Some(audit), used)
    } else {
        (None, false)
    };

    let next_run_at =
        if valid.cron_expr != existing.cron_expr || (!existing.enabled && valid.enabled) {
            next_cron_after(&valid.cron_expr, Utc::now())?
        } else {
            existing.next_run_at
        };
    let retention_json = serde_json::to_value(&valid.retention_policy).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed encoding retention_policy: {err}"),
        )
    })?;
    let options_json = serde_json::to_value(&valid.driver_options).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("failed encoding driver_options: {err}"),
        )
    })?;

    let update_sql = format!(
        "UPDATE backup_policies SET \
            node_id = $3, name = $4, driver = $5, target_path_or_db = $6, secret_ref = $7, \
            x25519_public_key = $8, dest_kind = $9, dest_uri = $10, cron_expr = $11, \
            retention_count = $12, enabled = $13, next_run_at = $14, \
            timeout_secs = $15, bwlimit_kbps = $16, auto_verify = $17, \
            retention_policy = $18, driver_options = $19, docker_volume_name = $20 \
         WHERE id = $1 AND workspace_id = $2 RETURNING {POLICY_COLUMNS}"
    );
    let updated = row_to_policy_dto(
        &sqlx::query(&update_sql)
            .bind(policy_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .bind(valid.node_id.as_uuid())
            .bind(&valid.name)
            .bind(driver_as_str(valid.driver))
            .bind(&valid.target_path_or_db)
            .bind(valid.secret_ref.as_str())
            .bind(&valid.x25519_public_key)
            .bind(dest_kind_as_str(valid.dest_kind))
            .bind(&valid.dest_uri)
            .bind(&valid.cron_expr)
            .bind(valid.retention_count)
            .bind(valid.enabled)
            .bind(next_run_at)
            .bind(valid.timeout_secs)
            .bind(valid.bwlimit_kbps)
            .bind(valid.auto_verify)
            .bind(retention_json)
            .bind(options_json)
            .bind(&valid.docker_volume_name)
            .fetch_one(&mut *tx)
            .await?,
    )?;

    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up_used,
            action: "backup_policy.updated",
            target_type: "backup_policy",
            target_id: &updated.id.to_string(),
            metadata: json!({
                "enabled": updated.enabled,
                "retention_count": updated.retention_count,
                "docker_volume_name": updated.docker_volume_name,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, updated))
}

/// `DELETE /api/v1/backups/policies/{id}` (`backups:write` / `admin` + `StepUpVerified` + optional 4-Eyes).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, policy_id = %policy_id))]
pub async fn delete_policy(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(policy_id): Path<PolicyId>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::BackupsWrite, WorkspaceRole::Admin)?;
    let policy_target = policy_id.to_string();
    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_BACKUP_POLICY_DELETE, &policy_target)),
    )
    .await?;

    // Total lock order: (1) backup_policies/backup_runs -> (2) change_requests -> (3) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let locked_policy: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM backup_policies WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(policy_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if locked_policy.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "backup policy not found",
        ));
    }

    let has_runs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM backup_runs WHERE policy_id = $1 AND workspace_id = $2)",
    )
    .bind(policy_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    if has_runs {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "cannot delete backup policy that has existing backup runs",
        ));
    }

    let payload_sha256 = canonical_payload_sha256(&json!({ "policy_id": policy_id }));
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
        ACTION_BACKUP_POLICY_DELETE,
        &policy_target,
        &payload_sha256,
        peeked.used_totp,
    )
    .await?;

    let del_res = sqlx::query("DELETE FROM backup_policies WHERE id = $1 AND workspace_id = $2")
        .bind(policy_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .execute(&mut *tx)
        .await;
    let res = match del_res {
        Ok(r) => r,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23503") => {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::Conflict,
                "cannot delete backup policy referenced by existing backup runs",
            ));
        }
        Err(err) => return Err(AppError::from(err)),
    };
    if res.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "backup policy not found",
        ));
    }

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some((ACTION_BACKUP_POLICY_DELETE, &policy_target)),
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
            action: "backup_policy.deleted",
            target_type: "backup_policy",
            target_id: &policy_target,
            metadata: json!({}),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ok_json(
        &req_id,
        DeletedPolicyResponse {
            deleted: true,
            id: policy_id,
        },
    ))
}

/// `POST /api/v1/backups/policies/{id}/trigger` (`operator+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, policy_id = %policy_id))]
pub async fn trigger_policy(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    ClientIp(ip_addr): ClientIp,
    Path(policy_id): Path<PolicyId>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsWrite, WorkspaceRole::Operator)?;
    let run = dispatch_backup_policy(
        &state,
        ws.workspace_id,
        Some(auth.user_id),
        Some(&req_id),
        ip_addr,
        policy_id,
        BackupTriggerKind::Manual,
    )
    .await?;
    Ok((StatusCode::ACCEPTED, ok_json(&req_id, run)))
}

const DEFAULT_RETENTION_COUNT: i32 = 14;
const MAX_RETENTION_COUNT: i32 = 10_000;
pub(crate) const POLICY_COLUMNS: &str = "id, workspace_id, node_id, name, driver, target_path_or_db, \
    secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, \
    enabled, next_run_at, locked_until, timeout_secs, bwlimit_kbps, auto_verify, \
    retention_policy, driver_options, docker_volume_name, created_at";

fn deserialize_double_option_i32<'de, D>(deserializer: D) -> Result<Option<Option<i32>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<i32>::deserialize(deserializer).map(Some)
}

fn deserialize_double_option_str<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

/// HTTP payload for `POST /api/v1/backups/policies` supporting top-level `docker_volume_name`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateBackupPolicyHttpRequest {
    #[serde(flatten)]
    pub inner: CreateBackupPolicyRequest,
    #[serde(default)]
    pub docker_volume_name: Option<String>,
}

/// Request payload for `POST /api/v1/backups/policies`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateBackupPolicyRequest {
    pub node_id: NodeId,
    pub name: String,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: String,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
    pub cron_expr: String,
    #[serde(default)]
    pub retention_count: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    #[serde(default)]
    pub bwlimit_kbps: Option<i32>,
    #[serde(default)]
    pub auto_verify: Option<bool>,
    #[serde(default)]
    pub retention_policy: Option<RetentionPolicySpec>,
    #[serde(default)]
    pub driver_options: Option<BackupDriverOptions>,
}

/// Request payload for `PUT /api/v1/backups/policies/{id}`.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateBackupPolicyRequest {
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub driver: Option<BackupDriver>,
    #[serde(default)]
    pub target_path_or_db: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub x25519_public_key: Option<String>,
    #[serde(default)]
    pub dest_kind: Option<BackupDestKind>,
    #[serde(default)]
    pub dest_uri: Option<String>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub retention_count: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub timeout_secs: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_double_option_i32")]
    pub bwlimit_kbps: Option<Option<i32>>,
    #[serde(default)]
    pub auto_verify: Option<bool>,
    #[serde(default)]
    pub retention_policy: Option<RetentionPolicySpec>,
    #[serde(default)]
    pub driver_options: Option<BackupDriverOptions>,
    #[serde(default, deserialize_with = "deserialize_double_option_str")]
    pub docker_volume_name: Option<Option<String>>,
}

#[derive(Debug, Clone)]
pub struct ValidatedPolicyInput {
    pub node_id: NodeId,
    pub name: String,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
    pub cron_expr: String,
    pub retention_count: i32,
    pub enabled: bool,
    pub next_run_at: DateTime<Utc>,
    pub timeout_secs: i32,
    pub bwlimit_kbps: Option<i32>,
    pub auto_verify: bool,
    pub retention_policy: RetentionPolicySpec,
    pub driver_options: BackupDriverOptions,
    pub docker_volume_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ListPoliciesQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
    #[serde(default)]
    pub node_id: Option<NodeId>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct DeletedPolicyResponse {
    pub deleted: bool,
    pub id: PolicyId,
}

/// Validates every policy invariant at API boundary (`^env:[A-Z0-9_]+$`, non-PEM pubkey, `retention >= 1`, cron, Stage 3 M1 bounds).
pub fn validate_create_policy_request(
    req: &CreateBackupPolicyRequest,
) -> Result<ValidatedPolicyInput, AppError> {
    let name = validate_policy_name(&req.name)?;
    let target_path_or_db = validate_target_path_or_db(req.driver, &req.target_path_or_db)?;
    let secret_ref = SecretRefName::parse(&req.secret_ref)?;
    let x25519_public_key = validate_x25519_public_key(&req.x25519_public_key)?;
    let dest_uri = validate_dest_uri(req.dest_kind, &req.dest_uri)?;
    let schedule = validate_cron_expr(&req.cron_expr)?;
    let next_run_at = schedule.next_after(Utc::now())?;
    let retention_count = req.retention_count.unwrap_or(DEFAULT_RETENTION_COUNT);
    if !(1..=MAX_RETENTION_COUNT).contains(&retention_count) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("retention_count must be between 1 and {MAX_RETENTION_COUNT}"),
        ));
    }

    let timeout_secs = req
        .timeout_secs
        .unwrap_or_else(|| i32::try_from(DEFAULT_BACKUP_TIMEOUT_SECS).unwrap_or(1_800));
    let min_to = i32::try_from(MIN_BACKUP_TIMEOUT_SECS).unwrap_or(60);
    let max_to = i32::try_from(MAX_BACKUP_TIMEOUT_SECS).unwrap_or(14_400);
    if !(min_to..=max_to).contains(&timeout_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("timeout_secs must be between {min_to} and {max_to}"),
        ));
    }

    let bwlimit_kbps = req.bwlimit_kbps;
    if let Some(bw) = bwlimit_kbps {
        let min_bw = i32::try_from(MIN_BACKUP_BWLIMIT_KBPS).unwrap_or(256);
        let max_bw = i32::try_from(MAX_BACKUP_BWLIMIT_KBPS).unwrap_or(10_485_760);
        if !(min_bw..=max_bw).contains(&bw) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("bwlimit_kbps must be between {min_bw} and {max_bw}"),
            ));
        }
    }

    let retention_policy = req.retention_policy.clone().unwrap_or_default();
    retention_policy.validate()?;
    let mut driver_options = req.driver_options.clone().unwrap_or_default();
    let docker_volume_name =
        match normalize_optional_volume_name(driver_options.docker_volume_name.as_deref()) {
            Some(raw) => {
                if req.driver != BackupDriver::VolumeDir {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "docker_volume_name is only supported for driver 'volume_dir'",
                    ));
                }
                Some(validate_docker_volume_name(&raw)?)
            }
            None => None,
        };
    driver_options.docker_volume_name = docker_volume_name.clone();
    driver_options.validate(req.driver)?;

    Ok(ValidatedPolicyInput {
        node_id: req.node_id,
        name,
        driver: req.driver,
        target_path_or_db,
        secret_ref,
        x25519_public_key,
        dest_kind: req.dest_kind,
        dest_uri,
        cron_expr: req.cron_expr.trim().to_owned(),
        retention_count,
        enabled: req.enabled.unwrap_or(true),
        next_run_at,
        timeout_secs,
        bwlimit_kbps,
        auto_verify: req.auto_verify.unwrap_or(true),
        retention_policy,
        driver_options,
        docker_volume_name,
    })
}

pub(crate) fn row_to_policy_dto(row: &sqlx::postgres::PgRow) -> Result<BackupPolicyDto, AppError> {
    let driver_raw: String = row.try_get("driver")?;
    let dest_raw: String = row.try_get("dest_kind")?;
    let retention_val: serde_json::Value = row.try_get("retention_policy")?;
    let options_val: serde_json::Value = row.try_get("driver_options")?;
    let retention_policy: RetentionPolicySpec =
        serde_json::from_value(retention_val).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid stored retention_policy: {err}"),
            )
        })?;
    let mut driver_options: BackupDriverOptions =
        serde_json::from_value(options_val).map_err(|err| {
            AppError::new(
                ErrorCode::InternalError,
                format!("invalid stored driver_options: {err}"),
            )
        })?;
    let col_vol: Option<String> = row.try_get("docker_volume_name")?;
    let docker_volume_name = normalize_optional_volume_name(col_vol.as_deref())
        .or_else(|| normalize_optional_volume_name(driver_options.docker_volume_name.as_deref()));
    driver_options.docker_volume_name = docker_volume_name.clone();

    Ok(BackupPolicyDto {
        id: PolicyId::from(row.try_get::<Uuid, _>("id")?),
        workspace_id: WorkspaceId::from(row.try_get::<Uuid, _>("workspace_id")?),
        node_id: NodeId::from(row.try_get::<Uuid, _>("node_id")?),
        name: row.try_get("name")?,
        driver: parse_driver(&driver_raw)?,
        target_path_or_db: row.try_get("target_path_or_db")?,
        secret_ref: row.try_get("secret_ref")?,
        x25519_public_key: row.try_get("x25519_public_key")?,
        dest_kind: parse_dest_kind(&dest_raw)?,
        dest_uri: row.try_get("dest_uri")?,
        cron_expr: row.try_get("cron_expr")?,
        retention_count: row.try_get("retention_count")?,
        enabled: row.try_get("enabled")?,
        next_run_at: row.try_get("next_run_at")?,
        locked_until: row.try_get("locked_until")?,
        timeout_secs: row.try_get("timeout_secs")?,
        bwlimit_kbps: row.try_get("bwlimit_kbps")?,
        auto_verify: row.try_get("auto_verify")?,
        retention_policy,
        driver_options,
        docker_volume_name,
        created_at: row.try_get("created_at")?,
    })
}

pub(crate) fn row_to_run_dto(row: &sqlx::postgres::PgRow) -> Result<BackupRunDto, AppError> {
    let trigger_raw: String = row.try_get("trigger_kind")?;
    let status_raw: String = row.try_get("status")?;
    let phase_raw: String = row.try_get("phase")?;
    let phase: BackupJobPhase = phase_raw.parse().map_err(AppError::from)?;
    Ok(BackupRunDto {
        id: BackupRunId::from(row.try_get::<Uuid, _>("id")?),
        workspace_id: WorkspaceId::from(row.try_get::<Uuid, _>("workspace_id")?),
        policy_id: PolicyId::from(row.try_get::<Uuid, _>("policy_id")?),
        node_id: NodeId::from(row.try_get::<Uuid, _>("node_id")?),
        trigger_kind: trigger_raw.parse()?,
        status: status_raw.parse()?,
        phase,
        progress_bytes: row.try_get("progress_bytes")?,
        throughput_bps: row.try_get("throughput_bps")?,
        artifact_uri: row.try_get("artifact_uri")?,
        sha256_manifest: row.try_get("sha256_manifest")?,
        bytes_uncompressed: row.try_get("bytes_uncompressed")?,
        bytes_compressed: row.try_get("bytes_compressed")?,
        error_message: row.try_get("error_message")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
        verified_at: row.try_get("verified_at")?,
        source_run_id: row
            .try_get::<Option<Uuid>, _>("source_run_id")?
            .map(BackupRunId::from),
        pre_restore_run_id: row
            .try_get::<Option<Uuid>, _>("pre_restore_run_id")?
            .map(BackupRunId::from),
        run_metadata: row.try_get("run_metadata")?,
    })
}

#[cfg(test)]
mod tests {
    use common::BackupDriver;

    use super::validate_target_path_or_db;

    #[test]
    fn volume_dir_rejects_system_directories_and_traversal() {
        for bad in [
            "/etc/cron.d",
            "/ETC/k8s-agent",
            "/usr/local/bin",
            "\\usr\\bin",
            "/bin/sh",
            "/sbin/init",
            "/boot/grub",
            "/root/.ssh",
            "/proc/1",
            "/sys/kernel",
            "/var/lib/../etc/passwd",
            "docker:app-ctr/var/data",
            "/var/lib/app;rm -rf /",
            "relative/path",
        ] {
            assert!(
                validate_target_path_or_db(BackupDriver::VolumeDir, bad).is_err(),
                "expected system/traversal path rejection for {bad}"
            );
        }
        assert!(
            validate_target_path_or_db(BackupDriver::VolumeDir, "/var/lib/postgresql/data").is_ok()
        );
        #[cfg(windows)]
        {
            let tmp = std::env::temp_dir().to_string_lossy().into_owned();
            assert!(
                validate_target_path_or_db(BackupDriver::VolumeDir, &tmp).is_ok(),
                "Windows temp_dir absolute path should be accepted for volume_dir"
            );
        }
    }

    #[test]
    fn multi_db_and_docker_targets_validate_strictly() {
        for db_driver in [
            BackupDriver::Postgres,
            BackupDriver::Mysql,
            BackupDriver::Mongodb,
        ] {
            assert!(validate_target_path_or_db(db_driver, "app_db").is_ok());
            assert!(validate_target_path_or_db(db_driver, "docker:pg_ctr-1/orders_db").is_ok());
            for bad in [
                "",
                "-flag",
                "app;drop",
                "docker:/missing_container",
                "docker:ctr/",
                "docker:../ctr/db",
                "docker:ctr/db;whoami",
                "postgres://user:pass@localhost/db",
            ] {
                assert!(
                    validate_target_path_or_db(db_driver, bad).is_err(),
                    "expected {db_driver:?} to reject {bad}"
                );
            }
        }

        for good_valkey in [
            "/var/lib/valkey/dump.rdb",
            "systemd:valkey-server:/var/lib/valkey/dump.rdb",
            "docker:valkey_1:/data/dump.rdb",
        ] {
            assert!(
                validate_target_path_or_db(BackupDriver::Valkey, good_valkey).is_ok(),
                "expected valkey to accept {good_valkey}"
            );
        }
        #[cfg(windows)]
        {
            let tmp_rdb = std::env::temp_dir()
                .join("valkey-dump.rdb")
                .to_string_lossy()
                .into_owned();
            assert!(validate_target_path_or_db(BackupDriver::Valkey, &tmp_rdb).is_ok());
        }
        for bad_valkey in [
            "dump.rdb",
            "systemd:../bad:/var/lib/valkey/dump.rdb",
            "systemd:bad;unit:/var/lib/valkey/dump.rdb",
            "systemd:valkey:/etc/passwd",
            "docker:valkey_1/data/dump.rdb",
            "docker:valkey_1:/etc/shadow",
            "docker:valkey_1:/data/../etc/passwd",
            "redis://127.0.0.1:6379/0",
        ] {
            assert!(
                validate_target_path_or_db(BackupDriver::Valkey, bad_valkey).is_err(),
                "expected valkey to reject {bad_valkey}"
            );
        }
    }

    #[test]
    fn stage3_policy_bounds_and_update_bwlimit_clear_validate_strictly() -> anyhow::Result<()> {
        let base = super::CreateBackupPolicyRequest {
            node_id: common::NodeId::new_v4(),
            name: "mysql-repl".to_owned(),
            driver: BackupDriver::Mysql,
            target_path_or_db: "docker:mysql-ctr/orders".to_owned(),
            secret_ref: "env:MYSQL_DSN".to_owned(),
            x25519_public_key: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_owned(),
            dest_kind: common::BackupDestKind::S3Worm,
            dest_uri: "s3://prod-backups/mysql".to_owned(),
            cron_expr: "0 3 * * *".to_owned(),
            retention_count: Some(14),
            enabled: Some(true),
            timeout_secs: Some(14_400),
            bwlimit_kbps: Some(256),
            auto_verify: Some(false),
            retention_policy: Some(common::RetentionPolicySpec {
                daily: Some(7),
                weekly: Some(4),
                monthly: Some(12),
                min_free_bytes: Some(1_073_741_824),
            }),
            driver_options: Some(common::BackupDriverOptions {
                prefer_replica: true,
                max_replica_lag_secs: Some(30),
                mongo_oplog: false,
                mysql_gtid_purged_off: true,
                strip_definer: true,
                create_pre_restore_snapshot: Some(true),
                docker_volume_name: None,
            }),
        };
        assert!(super::validate_create_policy_request(&base).is_ok());

        for bad_to in [59, 14_401] {
            let mut r = base.clone();
            r.timeout_secs = Some(bad_to);
            assert!(super::validate_create_policy_request(&r).is_err());
        }
        for bad_bw in [255, 10_485_761] {
            let mut r = base.clone();
            r.bwlimit_kbps = Some(bad_bw);
            assert!(super::validate_create_policy_request(&r).is_err());
        }
        let mut bad_opts = base.clone();
        bad_opts.driver_options = Some(common::BackupDriverOptions {
            mongo_oplog: true,
            ..Default::default()
        });
        assert!(super::validate_create_policy_request(&bad_opts).is_err());

        let mut bad_gfs = base;
        bad_gfs.retention_policy = Some(common::RetentionPolicySpec {
            daily: Some(0),
            ..Default::default()
        });
        assert!(super::validate_create_policy_request(&bad_gfs).is_err());

        let upd_clear: super::UpdateBackupPolicyRequest =
            serde_json::from_str(r#"{"bwlimit_kbps":null}"#)?;
        assert_eq!(upd_clear.bwlimit_kbps, Some(None));
        let upd_omit: super::UpdateBackupPolicyRequest = serde_json::from_str(r#"{}"#)?;
        assert_eq!(upd_omit.bwlimit_kbps, None);
        Ok(())
    }

    #[test]
    fn etcd_target_requires_https_and_loopback_or_private_hosts_only() {
        for ok in [
            "https://127.0.0.1:2379",
            "https://[::1]:2379",
            "https://localhost:2379",
            "https://10.24.0.15:2379",
            "https://172.16.0.4:2379",
            "https://192.168.10.5:2379",
        ] {
            assert!(
                validate_target_path_or_db(BackupDriver::Etcd, ok).is_ok(),
                "expected valid etcd endpoint: {ok}"
            );
        }
        for bad in [
            "http://127.0.0.1:2379",
            "https://169.254.169.254:2379",
            "https://[fd00:ec2::254]:2379",
            "https://8.8.8.8:2379",
            "https://etcd.example.com:2379",
            "https://metadata.google.internal:2379",
            "https://instance-data.ec2.internal:2379",
            "https://etcd.kube-system.svc.cluster.local:2379",
            "https://0.0.0.0:2379",
            "https://127.0.0.1:0",
            "https://user@127.0.0.1:2379",
            "https://127.0.0.1:2379?foo=bar",
        ] {
            assert!(
                validate_target_path_or_db(BackupDriver::Etcd, bad).is_err(),
                "expected rejected etcd endpoint: {bad}"
            );
        }
    }
}
