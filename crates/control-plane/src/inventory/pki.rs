//! Server-side C5 Agent mTLS PKI endpoints: enroll-tokens, CSR enroll, cert renew, and cert revoke.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::pki::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, ENROLL_TOKEN_PREFIX,
    parse_enroll_spiffe_uri, parse_enroll_token, parse_node_spiffe_uri, verify_agent_csr,
};
use common::{Capability, ErrorCode, NodeId, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::automation::load_effective_workspace_policy_in_tx;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::mtls_auth::{
    AgentMtlsPeer, authenticate_agent_mtls_peer, extract_bearer_raw, issue_signed_leaf_in_tx,
    record_pki_audit, require_ca_signer,
};
use crate::inventory::tokens::validate_hostname;
use crate::workloads::rbac_scope::RequestAuditCtx;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueEnrollTokenRequest {
    #[serde(default, alias = "hostname")]
    pub node_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IssueEnrollTokenResponse {
    pub token: String,
    pub workspace_id: WorkspaceId,
    pub node_name: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct RevokeHostCertResponse {
    pub node_id: NodeId,
    pub revoked_count: usize,
}

#[derive(Debug, Serialize)]
struct AgentEnrollWireResponse {
    #[serde(flatten)]
    enroll: AgentEnrollResponse,
    command_verify_pubkey_hex: String,
}

#[derive(Debug, Serialize)]
pub struct CommandVerifyKeyResponse {
    pub command_verify_pubkey_hex: String,
}

/// `GET /api/v1/agents/command-verify-key` (authenticated workspace member) — Returns the deterministic
/// 64-char hex Ed25519 control-plane command-verifying public key for agent TOFU / env pinning.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_command_verify_key(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
) -> Result<impl IntoResponse, AppError> {
    let _ = (auth, ws);
    Ok(ok_json(
        &req_id,
        CommandVerifyKeyResponse {
            command_verify_pubkey_hex: state.command_verify_pubkey_hex(),
        },
    ))
}

/// `POST /api/v1/hosts/enroll-tokens` (`hosts:write` / `admin` + bound Step-Up `host.enroll_token`) — Mints 15m single-use `k8se_` token.
#[tracing::instrument(skip(state, ctx, body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn issue_enroll_token(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let RequestAuditCtx {
        req_id,
        ip_addr,
        auth,
        ws,
        policy,
        headers,
    } = ctx;
    policy.require_workspace(Capability::HostsWrite, WorkspaceRole::Admin)?;
    let req: IssueEnrollTokenRequest = if body.is_empty() {
        IssueEnrollTokenRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid enroll-token payload"))?
    };
    let node_name = req
        .node_name
        .as_deref()
        .map(validate_hostname)
        .transpose()?;
    let target_binding = ws.workspace_id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.enroll_token", &target_binding)),
    )
    .await?;

    let mut raw_secret = [0u8; 32];
    OsRng.fill_bytes(&mut raw_secret);
    let raw_token = format!(
        "{ENROLL_TOKEN_PREFIX}{}_{}",
        ws.workspace_id,
        hex::encode(raw_secret)
    );
    let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.enroll_token", &target_binding)),
    )
    .await?;
    let policy =
        load_effective_workspace_policy_in_tx(&mut tx, &state.config, ws.workspace_id).await?;
    let expires_at = Utc::now() + chrono::Duration::seconds(policy.enroll_token_ttl_secs);

    sqlx::query(
        "INSERT INTO enroll_tokens (token_hash, workspace_id, node_name, created_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(token_hash.as_slice())
    .bind(ws.workspace_id.as_uuid())
    .bind(node_name.as_deref())
    .bind(auth.user_id.as_uuid())
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    record_pki_audit(
        &mut tx,
        &state,
        ws.workspace_id,
        Some(auth.user_id),
        step_up.used_totp,
        "host.enroll_token.issued",
        "workspace",
        &target_binding,
        serde_json::json!({ "node_name": node_name, "expires_at": expires_at }),
        req_id.as_uuid(),
        ip_addr,
    )
    .await?;
    tx.commit().await?;

    let resp = IssueEnrollTokenResponse {
        token: raw_token,
        workspace_id: ws.workspace_id,
        node_name,
        expires_at,
    };
    Ok((StatusCode::CREATED, ok_json(&req_id, resp)))
}

/// `POST /api/v1/agents/enroll` (`Authorization: Bearer k8se_...`) — Consumes single-use token, verifies CSR, signs leaf cert.
#[tracing::instrument(skip(state, headers, payload))]
pub async fn enroll_agent(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    headers: HeaderMap,
    Json(payload): Json<AgentEnrollRequest>,
) -> Result<impl IntoResponse, AppError> {
    state.ingress_rl.check_agent_enroll(ip_addr)?;
    require_ca_signer(&state)?;
    let raw_token = extract_bearer_raw(&headers)?;
    let ws_id = parse_enroll_token(raw_token)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid enrollment token"))?;
    let hostname = validate_hostname(&payload.hostname)?;
    let agent_version = payload.agent_version.trim();
    if agent_version.is_empty()
        || agent_version.len() > 64
        || agent_version.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "agent_version must be 1..=64 printable characters",
        ));
    }

    let verified_csr = verify_agent_csr(&payload.csr_pem)
        .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
    let (csr_ws, csr_hostname) = parse_enroll_spiffe_uri(&verified_csr.spiffe_uris[0])
        .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
    if csr_ws != ws_id || csr_hostname != hostname {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "CSR SPIFFE SAN does not match enrollment workspace or hostname",
        ));
    }

    let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let consumed = sqlx::query(
        "UPDATE enroll_tokens SET used_at = now() \
         WHERE token_hash = $1 AND workspace_id = $2 AND used_at IS NULL AND expires_at > now() \
         RETURNING node_name",
    )
    .bind(token_hash.as_slice())
    .bind(ws_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(token_row) = consumed else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid, expired, or already used enrollment token",
        ));
    };
    let locked_name: Option<String> = token_row.try_get("node_name")?;
    if locked_name.as_deref().is_some_and(|n| n != hostname) {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "enrollment token is bound to a different node_name",
        ));
    }

    let placeholder_hash = format!("mtls:{}:{}", ws_id, Uuid::new_v4());
    let node_uuid: Uuid = sqlx::query_scalar(
        "INSERT INTO nodes \
         (workspace_id, hostname, runtime_kind, agent_token_hash, agent_version, status, host_shell_enabled) \
         VALUES ($1, $2, 'bare_metal', $3, $4, 'offline', false) \
         ON CONFLICT (workspace_id, hostname) DO UPDATE SET \
           agent_version = EXCLUDED.agent_version, updated_at = now() \
         RETURNING id",
    )
    .bind(ws_id.as_uuid())
    .bind(&hostname)
    .bind(&placeholder_hash)
    .bind(agent_version)
    .fetch_one(&mut *tx)
    .await?;
    let node_id = NodeId::from_uuid(node_uuid);

    let resp = issue_signed_leaf_in_tx(
        &mut tx,
        &state,
        &verified_csr,
        ws_id,
        node_id,
        "agent.enrolled",
        serde_json::json!({ "hostname": hostname }),
        req_id.as_uuid(),
        ip_addr,
    )
    .await?;
    sqlx::query(
        "UPDATE node_certificates SET revoked_at = now() \
         WHERE workspace_id = $1 AND node_id = $2 AND serial <> $3 AND revoked_at IS NULL",
    )
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(&resp.serial)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let wire = AgentEnrollWireResponse {
        enroll: resp,
        command_verify_pubkey_hex: state.command_verify_pubkey_hex(),
    };
    Ok((StatusCode::CREATED, ok_json(&req_id, wire)))
}

/// `POST /api/v1/agents/renew` — Authenticates non-revoked agent mTLS peer cert and signs a rotated leaf cert.
#[tracing::instrument(skip(state, headers, peer, payload))]
pub async fn renew_agent(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    peer: AgentMtlsPeer,
    headers: HeaderMap,
    Json(payload): Json<AgentRenewRequest>,
) -> Result<impl IntoResponse, AppError> {
    require_ca_signer(&state)?;
    let verified_peer = authenticate_agent_mtls_peer(&state, &peer, &headers)
        .await?
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing agent mTLS certificate"))?;

    let ws_id = verified_peer.node.workspace_id;
    let node_id = verified_peer.node.node_id;
    let verified_csr = verify_agent_csr(&payload.csr_pem)
        .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
    let (csr_ws, csr_node) = parse_node_spiffe_uri(&verified_csr.spiffe_uris[0])
        .map_err(|err| AppError::new(ErrorCode::InvalidInput, err.to_string()))?;
    if csr_ws != ws_id || csr_node != node_id {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "renewal CSR SPIFFE SAN does not match authenticated node certificate",
        ));
    }

    // Common lock order with revoke_host_cert: (1) nodes FOR UPDATE -> (2) node_certificates -> (3) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
    let node_locked: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE")
            .bind(node_id.as_uuid())
            .bind(ws_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    if node_locked.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "node not found for client certificate",
        ));
    }

    let active_row = sqlx::query(
        "SELECT revoked_at, not_after FROM node_certificates \
         WHERE serial = $1 AND workspace_id = $2 AND node_id = $3 FOR UPDATE",
    )
    .bind(&verified_peer.meta.serial)
    .bind(ws_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = active_row else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "client certificate serial not found",
        ));
    };
    if row
        .try_get::<Option<DateTime<Utc>>, _>("revoked_at")?
        .is_some()
        || row.try_get::<DateTime<Utc>, _>("not_after")? <= Utc::now()
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "client certificate revoked or expired",
        ));
    }

    let resp = issue_signed_leaf_in_tx(
        &mut tx,
        &state,
        &verified_csr,
        ws_id,
        node_id,
        "agent.cert.renewed",
        serde_json::json!({ "old_serial": verified_peer.meta.serial }),
        req_id.as_uuid(),
        ip_addr,
    )
    .await?;
    tx.commit().await?;

    let wire = AgentEnrollWireResponse {
        enroll: resp,
        command_verify_pubkey_hex: state.command_verify_pubkey_hex(),
    };
    Ok((StatusCode::OK, ok_json(&req_id, wire)))
}

/// `POST /api/v1/hosts/{id}/revoke-cert` (`hosts:write` / `admin` + bound Step-Up `host.revoke_cert`) — Revokes active certs & cuts tunnel.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, host_id = %raw_id))]
pub async fn revoke_host_cert(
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
    let node_id: NodeId = raw_id.parse()?;
    policy
        .require_node_lookup(
            &state,
            Capability::HostsWrite,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    policy.require_workspace_admin()?;
    let node_target = node_id.to_string();
    StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.revoke_cert", &node_target)),
    )
    .await?;

    // Common lock order with renew_agent: (1) nodes FOR UPDATE -> (2) node_certificates -> (3) audit_chain_state.
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let locked_node: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE")
            .bind(node_id.as_uuid())
            .bind(ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
    if locked_node.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    }

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.revoke_cert", &node_target)),
    )
    .await?;

    let serials: Vec<String> = sqlx::query_scalar(
        "UPDATE node_certificates SET revoked_at = now() \
         WHERE workspace_id = $1 AND node_id = $2 AND revoked_at IS NULL \
         RETURNING serial",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    record_pki_audit(
        &mut tx,
        &state,
        ws.workspace_id,
        Some(auth.user_id),
        step_up.used_totp,
        "host.cert_revoked",
        "node",
        &node_target,
        serde_json::json!({ "revoked_count": serials.len(), "serials": serials }),
        req_id.as_uuid(),
        ip_addr,
    )
    .await?;
    tx.commit().await?;

    if let Err(err) = state
        .tunnel_hub
        .disconnect_node_in_workspace_checked(ws.workspace_id, node_id)
        .await
    {
        tracing::error!(
            workspace_id = %ws.workspace_id,
            node_id = %node_id,
            error = ?err,
            "failed fencing revoked node tunnel on peer replica after retries"
        );
    }

    let mesh_secret = state
        .config
        .ha
        .internal_mesh_shared_secret
        .as_ref()
        .map(secrecy::ExposeSecret::expose_secret)
        .map(str::as_bytes);
    crate::ha::event_bus::publish_system_event(
        &state.pool,
        &state.event_tx,
        state.replica_id,
        mesh_secret,
        state.config.ha.is_cluster(),
        crate::SystemEvent::AgentCertRevoked {
            workspace_id: ws.workspace_id,
            node_id,
        },
    )
    .await;

    Ok(ok_json(
        &req_id,
        RevokeHostCertResponse {
            node_id,
            revoked_count: serials.len(),
        },
    ))
}
