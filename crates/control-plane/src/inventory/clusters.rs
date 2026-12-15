//! Workspace cluster onboarding, credential encryption, probing & CRUD handlers (`/api/v1/clusters*`).

use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    Capability, ClusterId, DomainError, ErrorCode, InStreamRedactor, NodeId, PageCursor,
    WorkspaceId, clamp_limit,
};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_CLUSTER_MUTATE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::aws::AwsCredentialProvider;
use crate::config::{AwsEnvConfig, K8sSecurityConfig};
use crate::crypto::{EnvelopeCipher, SealedEnvelope};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::{ok_json, paginated_json};
use crate::inventory::cluster_eks::{
    ClusterClientParams, build_pooled_k8s_client, prepare_create_cluster,
};
use crate::inventory::{RuntimeKind, TunnelHub};
use crate::workloads::k8s_client::K8sEndpointPolicy;
use crate::workloads::k8s_client::KubeconfigCredentials;
use crate::workloads::k8s_pool::K8sClientPool;
use crate::workloads::rbac_scope::RequestAuditCtx;

pub use crate::inventory::cluster_eks::{
    ClusterAuthMode, ClusterConnectionMode, spawn_cluster_probe_worker,
};

const MAX_CLUSTER_NAME_LEN: usize = 128;
const CLUSTER_RETURN_COLS: &str = "id, name, kind, auth_mode, connection_mode, relay_node_id, \
    eks_cluster_name, aws_region, api_endpoint, \
    (kubeconfig_enc IS NOT NULL OR auth_mode IN ('eks_sts', 'in_cluster_sa', 'host_local_kubeconfig')) AS has_credentials, \
    status, checked_at, last_error, created_at, updated_at";

fn effective_k8s_policy(state: &AppState) -> K8sEndpointPolicy {
    #[cfg(any(test, feature = "test-support"))]
    if state.config.allow_loopback_k8s_http_for_tests {
        return K8sEndpointPolicy::TestAllowLoopbackHttp;
    }
    let _ = state;
    K8sEndpointPolicy::StrictProduction
}

fn map_cluster_row(row: &sqlx::postgres::PgRow) -> Result<ClusterSummary, AppError> {
    Ok(ClusterSummary {
        id: ClusterId::from_uuid(row.try_get("id")?),
        name: row.try_get("name")?,
        kind: row.try_get::<String, _>("kind")?.parse()?,
        auth_mode: row.try_get::<String, _>("auth_mode")?.parse()?,
        connection_mode: row.try_get::<String, _>("connection_mode")?.parse()?,
        relay_node_id: row
            .try_get::<Option<Uuid>, _>("relay_node_id")?
            .map(NodeId::from_uuid),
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
    policy: PolicyEngine,
    Query(query): Query<ListClustersQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)?;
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

    let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(format!(
        "SELECT {CLUSTER_RETURN_COLS} FROM clusters WHERE workspace_id = "
    ));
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
    let mut last_cursor_row: Option<(String, Uuid)> = None;
    for row in rows.into_iter().take(usize::from(limit)) {
        let cluster = map_cluster_row(&row)?;
        last_cursor_row = Some((cluster.name.clone(), cluster.id.as_uuid()));
        if policy.allows(
            Capability::K8sRead,
            PolicyResource::Cluster {
                cluster_id: Some(cluster.id),
                namespace: None,
            },
            WorkspaceRole::Viewer,
        ) {
            items.push(cluster);
        }
    }
    let next_cursor = if has_more {
        last_cursor_row
            .map(|(name, id)| {
                PageCursor {
                    ts: None,
                    sort_key: Some(name),
                    id,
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
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let cluster_id: ClusterId = raw_id.parse()?;
    policy.require_cluster(
        Capability::K8sRead,
        Some(cluster_id),
        None,
        WorkspaceRole::Viewer,
    )?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let get_sql =
        format!("SELECT {CLUSTER_RETURN_COLS} FROM clusters WHERE id = $1 AND workspace_id = $2");
    let row = sqlx::query(&get_sql)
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

/// `POST /api/v1/clusters` (`k8s:write` / `admin`; requires `StepUpVerified` + 4-Eyes when `connection_mode='agent_tunnel'`) — Validates endpoint SSRF policy, encrypts credentials (`AES-256-GCM`), inserts `'unknown'`.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn create_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<CreateClusterRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::K8sWrite, WorkspaceRole::Admin)?;
    let payload = map_json_rejection(payload)?;
    let name = payload.name.trim();
    if name.is_empty() || name.len() > MAX_CLUSTER_NAME_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cluster name must be between 1 and 128 characters",
        ));
    }

    let prepared =
        prepare_create_cluster(&payload, &state.config.k8s, effective_k8s_policy(&state))?;
    let is_tunnel = payload.connection_mode == ClusterConnectionMode::AgentTunnel;
    let peeked_tunnel = if is_tunnel {
        Some(
            StepUpVerified::peek_with_governance(
                &state,
                &headers,
                &auth,
                ws,
                Some((ACTION_CLUSTER_MUTATE, name)),
            )
            .await?,
        )
    } else {
        None
    };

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
    if let Some(relay_id) = payload.relay_node_id {
        let relay_exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND workspace_id = $2")
                .bind(relay_id.as_uuid())
                .bind(ws.workspace_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await?;
        if relay_exists.is_none() {
            let _ = tx.rollback().await;
            return Err(AppError::new(
                ErrorCode::NotFound,
                "relay node not found in workspace",
            ));
        }
    }

    let insert_sql = format!(
        "INSERT INTO clusters \
         (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, kubeconfig_key_version, \
          auth_mode, connection_mode, relay_node_id, eks_cluster_name, aws_region, \
          eks_assume_role_arn, eks_external_id, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'unknown') \
         RETURNING {CLUSTER_RETURN_COLS}"
    );
    let row = match sqlx::query(&insert_sql)
        .bind(cluster_id.as_uuid())
        .bind(ws.workspace_id.as_uuid())
        .bind(name)
        .bind(payload.kind.as_str())
        .bind(&prepared.normalized_ep)
        .bind(enc_blob.as_deref())
        .bind(enc_key_ver)
        .bind(prepared.auth_mode.as_str())
        .bind(payload.connection_mode.as_str())
        .bind(payload.relay_node_id.map(|id| id.as_uuid()))
        .bind(prepared.eks_cluster_name.as_deref())
        .bind(prepared.aws_region.as_deref())
        .bind(prepared.eks_assume_role_arn.as_deref())
        .bind(prepared.eks_external_id.as_deref())
        .fetch_one(&mut *tx)
        .await
    {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };

    let (approval_audit, tunnel_step_up_used) = if is_tunnel {
        let approval_sha = canonical_payload_sha256(&json!({
            "name": name,
            "connection_mode": payload.connection_mode.as_str(),
            "relay_node_id": payload.relay_node_id,
            "auth_mode": prepared.auth_mode.as_str(),
            "api_endpoint": prepared.normalized_ep,
        }));
        let audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
            &mut tx,
            &state,
            ws.workspace_id,
            auth.user_id,
            ws.role,
            auth.session_id.is_some(),
            req_id.as_uuid(),
            ip_addr,
            &headers,
            ACTION_CLUSTER_MUTATE,
            name,
            &approval_sha,
            peeked_tunnel.is_some_and(|s| s.used_totp),
        )
        .await
        {
            Ok(a) => a,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let step_up = match StepUpVerified::consume_with_governance(
            &state,
            &headers,
            &auth,
            ws,
            Some((ACTION_CLUSTER_MUTATE, name)),
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        (audit, step_up.used_totp)
    } else {
        (None, false)
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: tunnel_step_up_used,
            action: "cluster.created",
            target_type: "cluster",
            target_id: &cluster_id.to_string(),
            metadata: json!({
                "name": name,
                "kind": payload.kind.as_str(),
                "connection_mode": payload.connection_mode.as_str(),
                "relay_node_id": payload.relay_node_id,
            }),
            ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        ok_json(&req_id, map_cluster_row(&row)?),
    ))
}

/// `PUT /api/v1/clusters/{id}` (`admin` + `StepUpVerified` + 4-Eyes) — Updates cluster connection topology, relay node, endpoint, or credentials and evicts cached clients.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, cluster_id = %raw_id))]
pub async fn update_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpdateClusterRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let cluster_id: ClusterId = raw_id.parse()?;
    ctx.policy.require_cluster(
        Capability::K8sWrite,
        Some(cluster_id),
        None,
        WorkspaceRole::Admin,
    )?;
    let payload = map_json_rejection(payload)?;
    let cluster_target = cluster_id.to_string();

    if let Some(ref raw_name) = payload.name {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_CLUSTER_NAME_LEN {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cluster name must be between 1 and 128 characters",
            ));
        }
    }

    let peeked_upd = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_CLUSTER_MUTATE, &cluster_target)),
    )
    .await?;

    let mut read_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let cur_row = sqlx::query(
        "SELECT id, name, kind, auth_mode, connection_mode, relay_node_id, api_endpoint, \
                kubeconfig_enc, kubeconfig_key_version, eks_cluster_name, aws_region, \
                eks_assume_role_arn, eks_external_id \
         FROM clusters WHERE id = $1 AND workspace_id = $2",
    )
    .bind(cluster_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *read_tx)
    .await?;
    read_tx.commit().await?;

    let Some(cur_row) = cur_row else {
        return Err(AppError::new(ErrorCode::NotFound, "cluster not found"));
    };
    let cur_name: String = cur_row.try_get("name")?;
    let cur_kind: ClusterKind = cur_row.try_get::<String, _>("kind")?.parse()?;
    let cur_auth_mode: ClusterAuthMode = cur_row.try_get::<String, _>("auth_mode")?.parse()?;
    let cur_conn_mode: ClusterConnectionMode =
        cur_row.try_get::<String, _>("connection_mode")?.parse()?;
    let cur_relay_node_id = cur_row
        .try_get::<Option<Uuid>, _>("relay_node_id")?
        .map(NodeId::from_uuid);
    let cur_endpoint: Option<String> = cur_row.try_get("api_endpoint")?;
    let cur_enc: Option<Vec<u8>> = cur_row.try_get("kubeconfig_enc")?;
    let cur_key_ver: i16 = cur_row.try_get("kubeconfig_key_version")?;
    let cur_eks_name: Option<String> = cur_row.try_get("eks_cluster_name")?;
    let cur_aws_region: Option<String> = cur_row.try_get("aws_region")?;
    let cur_eks_role: Option<String> = cur_row.try_get("eks_assume_role_arn")?;
    let cur_eks_ext: Option<String> = cur_row.try_get("eks_external_id")?;

    let final_name = payload
        .name
        .as_deref()
        .map(str::trim)
        .unwrap_or(cur_name.as_str())
        .to_owned();
    let final_conn_mode = payload.connection_mode.unwrap_or(cur_conn_mode);
    let final_auth_mode = payload.auth_mode.unwrap_or(cur_auth_mode);
    let final_relay_node_id = match final_conn_mode {
        ClusterConnectionMode::Direct => {
            if payload.relay_node_id.is_some() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "relay_node_id is only allowed when connection_mode='agent_tunnel'",
                ));
            }
            None
        }
        ClusterConnectionMode::AgentTunnel => payload.relay_node_id.or(cur_relay_node_id),
    };

    let has_new_creds = payload.kubeconfig.is_some()
        || payload.bearer_token.is_some()
        || payload.ca_cert_pem.is_some();
    let keep_existing_creds =
        !payload.clear_credentials && !has_new_creds && final_auth_mode == cur_auth_mode;
    let preserved_kc: Option<SecretString> = if keep_existing_creds {
        match cur_enc.as_deref() {
            Some(enc) => {
                let dec = decrypt_kubeconfig_with_cipher(
                    &state.crypto,
                    ctx.ws.workspace_id,
                    cluster_id,
                    enc,
                )
                .await?;
                let dec_str = std::str::from_utf8(dec.as_slice()).map_err(|_| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "stored cluster credentials are not valid UTF-8",
                    )
                })?;
                if final_auth_mode == ClusterAuthMode::Kubeconfig {
                    Some(SecretString::from(dec_str.to_owned()))
                } else {
                    None
                }
            }
            None => None,
        }
    } else {
        None
    };

    let new_kc_has_server = payload
        .kubeconfig
        .as_ref()
        .and_then(|kc| {
            KubeconfigCredentials::parse_bytes(kc.expose_secret().trim().as_bytes()).ok()
        })
        .and_then(|parsed| parsed.parsed_server)
        .is_some();

    let req_for_validation = CreateClusterRequest {
        name: final_name.clone(),
        kind: cur_kind,
        auth_mode: final_auth_mode,
        connection_mode: final_conn_mode,
        relay_node_id: final_relay_node_id,
        api_endpoint: payload.api_endpoint.clone().or_else(|| {
            if payload.endpoint_url.is_none() && !new_kc_has_server {
                cur_endpoint.clone()
            } else {
                None
            }
        }),
        endpoint_url: payload.endpoint_url.clone(),
        kubeconfig: payload.kubeconfig.clone().or(preserved_kc),
        bearer_token: payload.bearer_token.clone(),
        eks_cluster_name: if final_auth_mode == ClusterAuthMode::EksSts {
            payload.eks_cluster_name.clone().or(cur_eks_name)
        } else {
            None
        },
        aws_region: if final_auth_mode == ClusterAuthMode::EksSts {
            payload.aws_region.clone().or(cur_aws_region)
        } else {
            None
        },
        eks_assume_role_arn: if final_auth_mode == ClusterAuthMode::EksSts {
            payload.eks_assume_role_arn.clone().or(cur_eks_role)
        } else {
            None
        },
        eks_external_id: if final_auth_mode == ClusterAuthMode::EksSts {
            payload.eks_external_id.clone().or(cur_eks_ext)
        } else {
            None
        },
        ca_cert_pem: payload.ca_cert_pem.clone(),
    };

    let prepared = prepare_create_cluster(
        &req_for_validation,
        &state.config.k8s,
        effective_k8s_policy(&state),
    )?;

    let endpoint_origin_changed = match (cur_endpoint.as_deref(), prepared.normalized_ep.as_deref())
    {
        (Some(old_ep), Some(new_ep)) => !common::origins_match(old_ep, new_ep),
        (old_ep, new_ep) => old_ep != new_ep,
    };
    if (endpoint_origin_changed
        || cur_conn_mode != final_conn_mode
        || cur_relay_node_id != final_relay_node_id)
        && cur_enc.is_some()
        && !has_new_creds
        && !payload.clear_credentials
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "changing cluster endpoint origin, connection_mode, or relay_node_id while preserving stored credentials is forbidden; supply new credentials or set clear_credentials=true",
        ));
    }

    let (enc_blob, enc_key_ver) = if keep_existing_creds {
        (cur_enc, cur_key_ver)
    } else {
        match prepared.raw_creds {
            Some(bytes) => {
                let sealed = encrypt_kubeconfig_with_cipher(
                    &state.crypto,
                    ctx.ws.workspace_id,
                    cluster_id,
                    &bytes,
                )
                .await?;
                (Some(sealed.ciphertext), sealed.key_version)
            }
            None => (None, state.crypto.active_key_version()),
        }
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let locked = sqlx::query(
        "SELECT api_endpoint, connection_mode, relay_node_id, (kubeconfig_enc IS NOT NULL) AS has_creds \
         FROM clusters WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(cluster_id.as_uuid())
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(locked_row) = locked else {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "cluster update not-found rollback failed");
        }
        return Err(AppError::new(ErrorCode::NotFound, "cluster not found"));
    };
    let locked_ep: Option<String> = locked_row.try_get("api_endpoint")?;
    let locked_conn_mode: ClusterConnectionMode = locked_row
        .try_get::<String, _>("connection_mode")?
        .parse()?;
    let locked_relay_id = locked_row
        .try_get::<Option<Uuid>, _>("relay_node_id")?
        .map(NodeId::from_uuid);
    let locked_has_creds: bool = locked_row.try_get("has_creds")?;
    let locked_origin_changed = match (locked_ep.as_deref(), prepared.normalized_ep.as_deref()) {
        (Some(old_ep), Some(new_ep)) => !common::origins_match(old_ep, new_ep),
        (old_ep, new_ep) => old_ep != new_ep,
    };
    if (locked_origin_changed
        || locked_conn_mode != final_conn_mode
        || locked_relay_id != final_relay_node_id)
        && locked_has_creds
        && !has_new_creds
        && !payload.clear_credentials
    {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "cluster update origin-guard rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "changing cluster endpoint origin, connection_mode, or relay_node_id while preserving stored credentials is forbidden; supply new credentials or set clear_credentials=true",
        ));
    }
    if let Some(relay_id) = final_relay_node_id {
        let relay_exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND workspace_id = $2")
                .bind(relay_id.as_uuid())
                .bind(ctx.ws.workspace_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await?;
        if relay_exists.is_none() {
            let _ = tx.rollback().await;
            return Err(AppError::new(
                ErrorCode::NotFound,
                "relay node not found in workspace",
            ));
        }
    }

    let update_sql = format!(
        "UPDATE clusters \
         SET name = $3, auth_mode = $4, connection_mode = $5, relay_node_id = $6, \
             api_endpoint = $7, kubeconfig_enc = $8, kubeconfig_key_version = $9, \
             eks_cluster_name = $10, aws_region = $11, eks_assume_role_arn = $12, \
             eks_external_id = $13, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {CLUSTER_RETURN_COLS}"
    );
    let updated_row = match sqlx::query(&update_sql)
        .bind(cluster_id.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .bind(&final_name)
        .bind(prepared.auth_mode.as_str())
        .bind(final_conn_mode.as_str())
        .bind(final_relay_node_id.map(|id| id.as_uuid()))
        .bind(&prepared.normalized_ep)
        .bind(enc_blob.as_deref())
        .bind(enc_key_ver)
        .bind(prepared.eks_cluster_name.as_deref())
        .bind(prepared.aws_region.as_deref())
        .bind(prepared.eks_assume_role_arn.as_deref())
        .bind(prepared.eks_external_id.as_deref())
        .fetch_one(&mut *tx)
        .await
    {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };

    let approval_sha = canonical_payload_sha256(&json!({
        "cluster_id": cluster_id,
        "name": final_name,
        "connection_mode": final_conn_mode.as_str(),
        "relay_node_id": final_relay_node_id,
        "auth_mode": prepared.auth_mode.as_str(),
        "api_endpoint": prepared.normalized_ep,
    }));
    let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_CLUSTER_MUTATE,
        &cluster_target,
        &approval_sha,
        peeked_upd.used_totp,
    )
    .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_CLUSTER_MUTATE, &cluster_target)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "cluster.updated",
            target_type: "cluster",
            target_id: &cluster_target,
            metadata: json!({
                "name": final_name,
                "connection_mode": final_conn_mode.as_str(),
                "relay_node_id": final_relay_node_id,
                "auth_mode": prepared.auth_mode.as_str(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;
    state.k8s_pool.evict_cluster(cluster_id);

    Ok(ok_json(&ctx.req_id, map_cluster_row(&updated_row)?))
}

/// `POST /api/v1/clusters/{id}/test` (`operator+`) — Probes `:6443` outside open DB TX (`800 ms` dial), updates `checked_at`.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, cluster_id = %raw_id))]
pub async fn test_cluster(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let cluster_id: ClusterId = raw_id.parse()?;
    policy.require_cluster(
        Capability::K8sWrite,
        Some(cluster_id),
        None,
        WorkspaceRole::Operator,
    )?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, kind, api_endpoint, kubeconfig_enc, auth_mode, connection_mode, relay_node_id, \
                eks_cluster_name, aws_region, eks_assume_role_arn, eks_external_id \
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
    let connection_mode: ClusterConnectionMode =
        row.try_get::<String, _>("connection_mode")?.parse()?;
    let relay_node_id = row
        .try_get::<Option<Uuid>, _>("relay_node_id")?
        .map(NodeId::from_uuid);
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
                connection_mode,
                relay_node_id,
                api_endpoint: api_endpoint.as_deref(),
                eks_cluster_name: eks_cluster_name.as_deref(),
                aws_region: aws_region.as_deref(),
                eks_assume_role_arn: eks_assume_role_arn.as_deref(),
                eks_external_id: eks_external_id.as_deref(),
                kubeconfig_enc: kubeconfig_enc.as_deref(),
                policy: effective_k8s_policy(&state),
                aws_provider: &state.aws_provider,
                tunnel_hub: Some(&state.tunnel_hub),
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
    let update_probe_sql = format!(
        "UPDATE clusters \
         SET status = $3, checked_at = now(), last_error = $4, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING {CLUSTER_RETURN_COLS}"
    );
    let updated_row = sqlx::query(&update_probe_sql)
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

/// `DELETE /api/v1/clusters/{id}` (`k8s:write` / `admin` + `StepUpVerified`) — Deletes cluster (`ON DELETE SET NULL` on `nodes.cluster_id`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, cluster_id = %raw_id))]
pub async fn delete_cluster(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    let cluster_id: ClusterId = raw_id.parse()?;
    policy.require_cluster(
        Capability::K8sWrite,
        Some(cluster_id),
        None,
        WorkspaceRole::Admin,
    )?;
    policy.require_workspace_admin()?;
    let cluster_target = cluster_id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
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

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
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
            step_up: step_up.used_totp,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterKind {
    Kubernetes,
    DockerSwarm,
}

impl ClusterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kubernetes => "kubernetes",
            Self::DockerSwarm => "docker_swarm",
        }
    }
}

impl FromStr for ClusterKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "kubernetes" => Ok(Self::Kubernetes),
            "docker_swarm" => Ok(Self::DockerSwarm),
            other => Err(DomainError::InvalidInput(format!(
                "invalid cluster kind '{other}'; expected kubernetes or docker_swarm"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterStatus {
    Healthy,
    Degraded,
    Unreachable,
    Unknown,
}

impl ClusterStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }
}

impl FromStr for ClusterStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "healthy" => Ok(Self::Healthy),
            "degraded" => Ok(Self::Degraded),
            "unreachable" => Ok(Self::Unreachable),
            "unknown" => Ok(Self::Unknown),
            other => Err(DomainError::InvalidInput(format!(
                "invalid cluster status '{other}'"
            ))),
        }
    }
}

/// Public cluster DTO (`has_credentials: bool` only; NEVER exposes `kubeconfig_enc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSummary {
    pub id: ClusterId,
    pub name: String,
    pub kind: ClusterKind,
    #[serde(default)]
    pub auth_mode: ClusterAuthMode,
    #[serde(default)]
    pub connection_mode: ClusterConnectionMode,
    #[serde(default)]
    pub relay_node_id: Option<NodeId>,
    #[serde(default)]
    pub eks_cluster_name: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    pub api_endpoint: Option<String>,
    pub has_credentials: bool,
    pub status: ClusterStatus,
    pub checked_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct ListClustersQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClusterRequest {
    pub name: String,
    pub kind: ClusterKind,
    #[serde(default)]
    pub auth_mode: ClusterAuthMode,
    #[serde(default)]
    pub connection_mode: ClusterConnectionMode,
    #[serde(default)]
    pub relay_node_id: Option<NodeId>,
    #[serde(default)]
    pub api_endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub kubeconfig: Option<SecretString>,
    #[serde(default)]
    pub bearer_token: Option<SecretString>,
    #[serde(default)]
    pub eks_cluster_name: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub eks_assume_role_arn: Option<String>,
    #[serde(default)]
    pub eks_external_id: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

impl fmt::Debug for CreateClusterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateClusterRequest")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("auth_mode", &self.auth_mode)
            .field("connection_mode", &self.connection_mode)
            .field("relay_node_id", &self.relay_node_id)
            .field("api_endpoint", &self.api_endpoint)
            .field("endpoint_url", &self.endpoint_url)
            .field("eks_cluster_name", &self.eks_cluster_name)
            .field("aws_region", &self.aws_region)
            .field("has_kubeconfig", &self.kubeconfig.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateClusterRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<ClusterAuthMode>,
    #[serde(default)]
    pub connection_mode: Option<ClusterConnectionMode>,
    #[serde(default)]
    pub relay_node_id: Option<NodeId>,
    #[serde(default)]
    pub api_endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub kubeconfig: Option<SecretString>,
    #[serde(default)]
    pub bearer_token: Option<SecretString>,
    #[serde(default)]
    pub eks_cluster_name: Option<String>,
    #[serde(default)]
    pub aws_region: Option<String>,
    #[serde(default)]
    pub eks_assume_role_arn: Option<String>,
    #[serde(default)]
    pub eks_external_id: Option<String>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub clear_credentials: bool,
}

impl fmt::Debug for UpdateClusterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateClusterRequest")
            .field("name", &self.name)
            .field("auth_mode", &self.auth_mode)
            .field("connection_mode", &self.connection_mode)
            .field("relay_node_id", &self.relay_node_id)
            .field("api_endpoint", &self.api_endpoint)
            .field("endpoint_url", &self.endpoint_url)
            .field("clear_credentials", &self.clear_credentials)
            .field("has_kubeconfig", &self.kubeconfig.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .finish()
    }
}

const AES_GCM_NONCE_BYTES: usize = 12;
const AES_GCM_TAG_BYTES: usize = 16;
const MAX_ERROR_LEN: usize = 256;

fn build_aad(workspace_id: WorkspaceId, cluster_id: ClusterId) -> [u8; 32] {
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(workspace_id.as_uuid().as_bytes());
    aad[16..].copy_from_slice(cluster_id.as_uuid().as_bytes());
    aad
}

/// Encrypts `kubeconfig` / credentials via `AES-256-GCM` with fresh 96-bit `OsRng` nonce and AAD `workspace_id || cluster_id`.
#[tracing::instrument(skip(master_key, plaintext), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub fn encrypt_kubeconfig(
    master_key: &[u8; 32],
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    plaintext: &[u8],
) -> Result<Vec<u8>, AppError> {
    if plaintext.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig credentials must not be empty",
        ));
    }
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = build_aad(workspace_id, cluster_id);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "failed to encrypt cluster credentials",
            )
        })?;

    let mut blob = Vec::with_capacity(AES_GCM_NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypts `clusters.kubeconfig_enc` inside transient [`Zeroizing<Vec<u8>>`] after verifying `workspace_id || cluster_id` AAD.
#[tracing::instrument(skip(master_key, encrypted), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub fn decrypt_kubeconfig(
    master_key: &[u8; 32],
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if encrypted.len() <= AES_GCM_NONCE_BYTES + AES_GCM_TAG_BYTES {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "stored cluster credentials are malformed",
        ));
    }
    let (nonce_bytes, ciphertext) = encrypted.split_at(AES_GCM_NONCE_BYTES);
    let aad = build_aad(workspace_id, cluster_id);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "failed to decrypt cluster credentials",
            )
        })?;
    Ok(Zeroizing::new(plaintext))
}

/// Encrypts `kubeconfig` via `v2` [`EnvelopeCipher`] bound to `ws:<workspace_id>:cluster:<cluster_id>:kubeconfig`.
#[tracing::instrument(skip(cipher, plaintext), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub async fn encrypt_kubeconfig_with_cipher(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    plaintext: &[u8],
) -> Result<SealedEnvelope, AppError> {
    if plaintext.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "kubeconfig credentials must not be empty",
        ));
    }
    let purpose = format!("cluster:{cluster_id}:kubeconfig");
    cipher.encrypt(workspace_id, &purpose, plaintext).await
}

/// Decrypts `clusters.kubeconfig_enc` (`v2` envelope with transparent `v1` legacy fallback).
#[tracing::instrument(skip(cipher, encrypted), fields(workspace_id = %workspace_id, cluster_id = %cluster_id))]
pub async fn decrypt_kubeconfig_with_cipher(
    cipher: &EnvelopeCipher,
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let purpose = format!("cluster:{cluster_id}:kubeconfig");
    let v1_aad = build_aad(workspace_id, cluster_id);
    cipher
        .decrypt_with_v1_fallback(workspace_id, &purpose, encrypted, &v1_aad)
        .await
}

pub fn sanitize_cluster_error(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw);
    let trimmed = scrubbed.trim();
    if trimmed.len() <= MAX_ERROR_LEN {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(MAX_ERROR_LEN).collect()
    }
}

pub(crate) struct ProbeClusterParams<'a> {
    pub workspace_id: WorkspaceId,
    pub cluster_id: ClusterId,
    pub kind: ClusterKind,
    pub auth_mode: ClusterAuthMode,
    pub connection_mode: ClusterConnectionMode,
    pub relay_node_id: Option<NodeId>,
    pub api_endpoint: Option<&'a str>,
    pub eks_cluster_name: Option<&'a str>,
    pub aws_region: Option<&'a str>,
    pub eks_assume_role_arn: Option<&'a str>,
    pub eks_external_id: Option<&'a str>,
    pub kubeconfig_enc: Option<&'a [u8]>,
    pub policy: K8sEndpointPolicy,
    pub aws_provider: &'a Arc<AwsCredentialProvider>,
    pub tunnel_hub: Option<&'a Arc<TunnelHub>>,
}

pub(crate) async fn probe_cluster_outside_tx_with_config(
    cipher: &EnvelopeCipher,
    params: ProbeClusterParams<'_>,
    k8s_cfg: &K8sSecurityConfig,
    aws_cfg: &AwsEnvConfig,
    k8s_pool: &K8sClientPool,
) -> Result<String, AppError> {
    if params.kind != ClusterKind::Kubernetes {
        return Ok("docker_swarm".to_owned());
    }
    let dec: Option<Zeroizing<Vec<u8>>> = match params.kubeconfig_enc {
        Some(enc) => Some(
            decrypt_kubeconfig_with_cipher(cipher, params.workspace_id, params.cluster_id, enc)
                .await?,
        ),
        None => None,
    };
    let client = build_pooled_k8s_client(
        ClusterClientParams {
            workspace_id: params.workspace_id,
            cluster_id: params.cluster_id,
            api_endpoint: params.api_endpoint,
            auth_mode: params.auth_mode,
            connection_mode: params.connection_mode,
            relay_node_id: params.relay_node_id,
            eks_cluster_name: params.eks_cluster_name,
            aws_region: params.aws_region,
            eks_assume_role_arn: params.eks_assume_role_arn,
            eks_external_id: params.eks_external_id,
            kubeconfig_bytes: dec.as_deref().map(Vec::as_slice),
            policy: params.policy,
            aws_provider: params.aws_provider,
            tunnel_hub: params.tunnel_hub,
        },
        k8s_cfg,
        aws_cfg,
        k8s_pool,
    )?;
    client.probe_version().await
}

/// Maps cluster probe error codes consistently across manual `POST /test` and background probes.
pub const fn status_for_probe_error(code: ErrorCode) -> ClusterStatus {
    match code {
        ErrorCode::UpstreamTimeout | ErrorCode::AgentUnreachable | ErrorCode::InvalidInput => {
            ClusterStatus::Unreachable
        }
        _ => ClusterStatus::Degraded,
    }
}

/// Probes all Kubernetes clusters outside open DB transactions; preserves `nodes.cluster_id` on timeout.
pub async fn probe_kubernetes_clusters_once(
    pool: &PgPool,
    cipher: &EnvelopeCipher,
    override_policy: Option<K8sEndpointPolicy>,
) -> Result<u64, AppError> {
    let k8s_cfg = K8sSecurityConfig {
        allow_private_cidrs: Vec::new(),
        allow_insecure_tls: false,
    };
    let empty_pool = K8sClientPool::new();
    let aws_cfg = AwsEnvConfig::empty_defaults();
    let aws_provider = Arc::new(
        AwsCredentialProvider::new(aws_cfg.clone())
            .map_err(|err| AppError::new(ErrorCode::InternalError, err.to_string()))?,
    );
    probe_kubernetes_clusters_once_with_config(
        pool,
        cipher,
        override_policy,
        &k8s_cfg,
        &aws_cfg,
        &aws_provider,
        &empty_pool,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn probe_kubernetes_clusters_once_with_config(
    pool: &PgPool,
    cipher: &EnvelopeCipher,
    override_policy: Option<K8sEndpointPolicy>,
    k8s_cfg: &K8sSecurityConfig,
    aws_cfg: &AwsEnvConfig,
    aws_provider: &Arc<AwsCredentialProvider>,
    k8s_pool: &K8sClientPool,
    tunnel_hub: Option<&Arc<TunnelHub>>,
) -> Result<u64, AppError> {
    let policy = override_policy.unwrap_or(K8sEndpointPolicy::StrictProduction);
    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(pool)
        .await?;

    let mut probed = 0_u64;
    for ws_uuid in ws_ids {
        let ws = WorkspaceId::from_uuid(ws_uuid);
        let mut tx = begin_workspace_tx(pool, ws).await?;
        let rows = sqlx::query(
            "SELECT id, api_endpoint, kubeconfig_enc, auth_mode, connection_mode, relay_node_id, \
                    eks_cluster_name, aws_region, eks_assume_role_arn, eks_external_id \
             FROM clusters \
             WHERE workspace_id = $1 AND kind = 'kubernetes' \
               AND (api_endpoint IS NOT NULL OR (connection_mode = 'agent_tunnel' AND auth_mode IN ('in_cluster_sa', 'host_local_kubeconfig')))",
        )
        .bind(ws.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        for row in rows {
            let cid = ClusterId::from_uuid(row.try_get::<Uuid, _>("id")?);
            let api_endpoint: Option<String> = row.try_get("api_endpoint")?;
            let kubeconfig_enc: Option<Vec<u8>> = row.try_get("kubeconfig_enc")?;
            let auth_mode: ClusterAuthMode = row.try_get::<String, _>("auth_mode")?.parse()?;
            let connection_mode: ClusterConnectionMode =
                row.try_get::<String, _>("connection_mode")?.parse()?;
            let relay_node_id = row
                .try_get::<Option<Uuid>, _>("relay_node_id")?
                .map(NodeId::from_uuid);
            let eks_cluster_name: Option<String> = row.try_get("eks_cluster_name")?;
            let aws_region: Option<String> = row.try_get("aws_region")?;
            let eks_assume_role_arn: Option<String> = row.try_get("eks_assume_role_arn")?;
            let eks_external_id: Option<String> = row.try_get("eks_external_id")?;

            let res = probe_cluster_outside_tx_with_config(
                cipher,
                ProbeClusterParams {
                    workspace_id: ws,
                    cluster_id: cid,
                    kind: ClusterKind::Kubernetes,
                    auth_mode,
                    connection_mode,
                    relay_node_id,
                    api_endpoint: api_endpoint.as_deref(),
                    eks_cluster_name: eks_cluster_name.as_deref(),
                    aws_region: aws_region.as_deref(),
                    eks_assume_role_arn: eks_assume_role_arn.as_deref(),
                    eks_external_id: eks_external_id.as_deref(),
                    kubeconfig_enc: kubeconfig_enc.as_deref(),
                    policy,
                    aws_provider,
                    tunnel_hub,
                },
                k8s_cfg,
                aws_cfg,
                k8s_pool,
            )
            .await;

            let (status, last_err) = match res {
                Ok(_) => (ClusterStatus::Healthy, None),
                Err(err) => {
                    let st = status_for_probe_error(err.code());
                    (
                        st,
                        Some(sanitize_cluster_error(&format!(
                            "{}: {}",
                            err.code(),
                            err.message()
                        ))),
                    )
                }
            };

            let mut upd_tx = begin_workspace_tx(pool, ws).await?;
            sqlx::query(
                "UPDATE clusters \
                 SET status = $3, checked_at = now(), last_error = $4, updated_at = now() \
                 WHERE id = $1 AND workspace_id = $2",
            )
            .bind(cid.as_uuid())
            .bind(ws.as_uuid())
            .bind(status.as_str())
            .bind(last_err.as_deref())
            .execute(&mut *upd_tx)
            .await?;
            upd_tx.commit().await?;
            probed += 1;
        }
    }
    Ok(probed)
}
