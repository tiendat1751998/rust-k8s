//! Workspace cluster onboarding & CRUD handlers (`/api/v1/clusters*`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::{ClusterId, DomainError, ErrorCode, PageCursor, clamp_limit};
use sqlx::{Postgres, QueryBuilder, Row};

use crate::AppState;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::RuntimeKind;
use crate::inventory::cluster_crypto::{ProbeClusterParams, probe_cluster_outside_tx_with_config};
use crate::inventory::cluster_eks::prepare_create_cluster;
use crate::workloads::k8s_client::K8sEndpointPolicy;

pub use crate::inventory::cluster_crypto::{
    ClusterAuthMode, ClusterKind, ClusterStatus, ClusterSummary, CreateClusterRequest,
    ListClustersQuery, decrypt_kubeconfig, decrypt_kubeconfig_with_cipher, encrypt_kubeconfig,
    encrypt_kubeconfig_with_cipher, probe_kubernetes_clusters_once, sanitize_cluster_error,
    spawn_cluster_probe_worker, status_for_probe_error,
};

const MAX_CLUSTER_NAME_LEN: usize = 128;

fn map_cluster_row(row: &sqlx::postgres::PgRow) -> Result<ClusterSummary, AppError> {
    Ok(ClusterSummary {
        id: ClusterId::from_uuid(row.try_get("id")?),
        name: row.try_get("name")?,
        kind: row.try_get::<String, _>("kind")?.parse()?,
        auth_mode: row.try_get::<String, _>("auth_mode")?.parse()?,
        eks_cluster_name: row.try_get("eks_cluster_name")?,
        aws_region: row.try_get("aws_region")?,
        api_endpoint: row.try_get("api_endpoint")?,
        has_credentials: row.try_get("has_credentials")?,
        status: row.try_get::<String, _>("status")?.parse()?,
        checked_at: row.try_get("checked_at")?,
        last_error: row.try_get("last_error")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// `GET /api/v1/clusters` (`viewer+`) — Lists workspace clusters omitting encrypted `kubeconfig_enc`.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_clusters(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<ListClustersQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = match query.cursor.as_deref() {
        Some(raw) => {
            let dec = PageCursor::decode(raw)?;
            let sort_key = dec.sort_key.ok_or_else(|| {
                DomainError::InvalidCursor("cursor missing cluster name sort_key".to_owned())
            })?;
            Some((sort_key, dec.id))
        }
        None => None,
    };

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
        "SELECT id, name, kind, auth_mode, eks_cluster_name, aws_region, api_endpoint, \
                (kubeconfig_enc IS NOT NULL OR auth_mode = 'eks_sts') AS has_credentials, \
                status, checked_at, last_error, created_at, updated_at \
         FROM clusters WHERE workspace_id = ",
    );
    qb.push_bind(ws.workspace_id.as_uuid());
    if let Some((ref cur_name, cur_id)) = cursor {
        qb.push(" AND (name > ");
        qb.push_bind(cur_name.as_str());
        qb.push(" OR (name = ");
        qb.push_bind(cur_name.as_str());
        qb.push(" AND id > ");
        qb.push_bind(cur_id);
        qb.push("))");
    }
    qb.push(" ORDER BY name ASC, id ASC LIMIT ");
    qb.push_bind(i64::from(limit) + 1);

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;
    tx.commit().await?;

    let has_more = rows.len() > usize::from(limit);
    let mut items = Vec::with_capacity(rows.len().min(usize::from(limit)));
    for row in rows.into_iter().take(usize::from(limit)) {
        items.push(map_cluster_row(&row)?);
    }
    let next_cursor = if has_more {
        items
            .last()
            .map(|c| {
                PageCursor {
                    ts: None,
                    sort_key: Some(c.name.clone()),
                    id: c.id.as_uuid(),
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };
    Ok(paginated_json(&req_id, items, next_cursor, has_more, limit))
}

/// `GET /api/v1/clusters/{id}` (`viewer+`) — Returns cluster metadata without encrypted credentials.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %raw_id))]
pub async fn get_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let cluster_id: ClusterId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, name, kind, auth_mode, eks_cluster_name, aws_region, api_endpoint, \
                (kubeconfig_enc IS NOT NULL OR auth_mode = 'eks_sts') AS has_credentials, \
                status, checked_at, last_error, created_at, updated_at \
         FROM clusters WHERE id = $1 AND workspace_id = $2",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(ErrorCode::NotFound, "cluster not found"));
    };
    Ok(ok_json(&req_id, map_cluster_row(&row)?))
}

/// `POST /api/v1/clusters` (`admin`) — Validates endpoint SSRF policy, encrypts credentials (`AES-256-GCM`), inserts `'unknown'`.
#[tracing::instrument(skip(state, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, name = %payload.name))]
pub async fn create_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    Json(payload): Json<CreateClusterRequest>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let name = payload.name.trim();
    if name.is_empty() || name.len() > MAX_CLUSTER_NAME_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cluster name must be between 1 and 128 characters",
        ));
    }

    let prepared = prepare_create_cluster(
        &payload,
        &state.config.k8s,
        K8sEndpointPolicy::StrictProduction,
    )?;

    let cluster_id = ClusterId::new_v4();
    let (enc_blob, enc_key_ver) = match prepared.raw_creds {
        Some(bytes) => {
            let sealed =
                encrypt_kubeconfig_with_cipher(&state.crypto, ws.workspace_id, cluster_id, &bytes)
                    .await?;
            (Some(sealed.ciphertext), sealed.key_version)
        }
        None => (None, state.crypto.active_key_version()),
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "INSERT INTO clusters \
         (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, kubeconfig_key_version, \
          auth_mode, eks_cluster_name, aws_region, eks_assume_role_arn, eks_external_id, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'unknown') \
         RETURNING id, name, kind, auth_mode, eks_cluster_name, aws_region, api_endpoint, \
                   (kubeconfig_enc IS NOT NULL OR auth_mode = 'eks_sts') AS has_credentials, \
                   status, checked_at, last_error, created_at, updated_at",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(name)
    .bind(payload.kind.as_str())
    .bind(&prepared.normalized_ep)
    .bind(enc_blob.as_deref())
    .bind(enc_key_ver)
    .bind(prepared.auth_mode.as_str())
    .bind(prepared.eks_cluster_name.as_deref())
    .bind(prepared.aws_region.as_deref())
    .bind(prepared.eks_assume_role_arn.as_deref())
    .bind(prepared.eks_external_id.as_deref())
    .fetch_one(&mut *tx)
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "cluster.created",
            target_type: "cluster",
            target_id: &cluster_id.to_string(),
            metadata: serde_json::json!({ "name": name, "kind": payload.kind.as_str() }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        ok_json(&req_id, map_cluster_row(&row)?),
    ))
}

/// `POST /api/v1/clusters/{id}/test` (`operator+`) — Probes `:6443` outside open DB TX (`800 ms` dial), updates `checked_at`.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %raw_id))]
pub async fn test_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let cluster_id: ClusterId = raw_id.parse()?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, kind, api_endpoint, kubeconfig_enc, auth_mode, eks_cluster_name, \
                aws_region, eks_assume_role_arn, eks_external_id \
         FROM clusters WHERE id = $1 AND workspace_id = $2",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        return Err(AppError::new(ErrorCode::NotFound, "cluster not found"));
    };
    let kind: ClusterKind = row.try_get::<String, _>("kind")?.parse()?;
    let api_endpoint: Option<String> = row.try_get("api_endpoint")?;
    let kubeconfig_enc: Option<Vec<u8>> = row.try_get("kubeconfig_enc")?;
    let auth_mode: ClusterAuthMode = row.try_get::<String, _>("auth_mode")?.parse()?;
    let eks_cluster_name: Option<String> = row.try_get("eks_cluster_name")?;
    let aws_region: Option<String> = row.try_get("aws_region")?;
    let eks_assume_role_arn: Option<String> = row.try_get("eks_assume_role_arn")?;
    let eks_external_id: Option<String> = row.try_get("eks_external_id")?;

    let probe_res = if kind == ClusterKind::DockerSwarm {
        let active_swarm = state
            .tunnel_hub
            .connected_agents_in_workspace(ws.workspace_id)
            .await?
            .into_iter()
            .any(|a| a.runtime_kind == RuntimeKind::DockerSwarm && a.swarm_active.unwrap_or(false));
        if active_swarm {
            Ok("docker_swarm".to_owned())
        } else {
            Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "no active Docker Swarm tunnel connected for cluster",
            ))
        }
    } else {
        probe_cluster_outside_tx_with_config(
            &state.crypto,
            ProbeClusterParams {
                workspace_id: ws.workspace_id,
                cluster_id,
                kind,
                auth_mode,
                api_endpoint: api_endpoint.as_deref(),
                eks_cluster_name: eks_cluster_name.as_deref(),
                aws_region: aws_region.as_deref(),
                eks_assume_role_arn: eks_assume_role_arn.as_deref(),
                eks_external_id: eks_external_id.as_deref(),
                kubeconfig_enc: kubeconfig_enc.as_deref(),
                policy: K8sEndpointPolicy::StrictProduction,
                aws_provider: &state.aws_provider,
            },
            &state.config.k8s,
            &state.config.aws,
            &state.k8s_pool,
        )
        .await
    };

    let (next_status, sanitized_err, return_err, version) = match probe_res {
        Ok(ver) => (ClusterStatus::Healthy, None, None, Some(ver)),
        Err(err) => {
            let st = status_for_probe_error(err.code());
            let msg = sanitize_cluster_error(&format!("{}: {}", err.code(), err.message()));
            (st, Some(msg), Some(err), None)
        }
    };

    let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let updated_row = sqlx::query(
        "UPDATE clusters \
         SET status = $3, checked_at = now(), last_error = $4, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING id, name, kind, auth_mode, eks_cluster_name, aws_region, api_endpoint, \
                   (kubeconfig_enc IS NOT NULL OR auth_mode = 'eks_sts') AS has_credentials, \
                   status, checked_at, last_error, created_at, updated_at",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(next_status.as_str())
    .bind(sanitized_err.as_deref())
    .fetch_one(&mut *tx2)
    .await?;
    tx2.commit().await?;

    if let Some(err) = return_err {
        return Err(err);
    }
    Ok(ok_json(
        &req_id,
        serde_json::json!({ "cluster": map_cluster_row(&updated_row)?, "server_version": version }),
    ))
}

/// `DELETE /api/v1/clusters/{id}` (`admin` + `StepUpVerified`) — Deletes cluster (`ON DELETE SET NULL` on `nodes.cluster_id`).
#[tracing::instrument(skip(state, headers), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %raw_id))]
pub async fn delete_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Admin)?;
    let cluster_id: ClusterId = raw_id.parse()?;
    let cluster_target = cluster_id.to_string();
    StepUpVerified::peek_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some(("cluster.delete", &cluster_target)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let deleted_name: Option<String> = sqlx::query_scalar(
        "DELETE FROM clusters WHERE id = $1 AND workspace_id = $2 RETURNING name",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(name) = deleted_name else {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "cluster not found"));
    };

    let _step_up = StepUpVerified::consume_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        auth.user_id,
        ws.workspace_id,
        Some(("cluster.delete", &cluster_target)),
    )
    .await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: true,
            action: "cluster.deleted",
            target_type: "cluster",
            target_id: &cluster_id.to_string(),
            metadata: serde_json::json!({ "name": name }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    state.k8s_pool.evict_cluster(cluster_id);

    Ok(ok_json(
        &req_id,
        serde_json::json!({ "id": cluster_id, "deleted": true }),
    ))
}
