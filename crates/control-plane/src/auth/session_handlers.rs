//! Session creation helper, `POST /api/v1/auth/logout`, and `GET /api/v1/auth/me` handlers.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use chrono::{Duration as ChronoDuration, Utc};
use common::{Capability, ErrorCode, UserId, WorkspaceId};
use secrecy::ExposeSecret;
use serde::Serialize;
use serde_json::json;
use sqlx::Row;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::auth::jwt::sign_access_token_with_config;
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::{AuthUserProfile, ClientIp, load_user_profile, resolve_user_workspace};
use crate::auth::rbac::{
    AuthUser, OptionalApiKeyWorkspaceScope, OptionalAuthUser, WorkspaceContext, WorkspaceRole,
    generate_opaque_token, parse_optional_workspace_header, sha256_hex,
};
use crate::auth::refresh::{
    REMEMBER_SESSION_LABEL, build_refresh_cookie, clear_refresh_cookie, extract_refresh_cookie,
    require_csrf_protection_header, validate_refresh_csrf_with_config,
};
use crate::auth::sessions_device::{
    cancel_and_publish_revoked_sessions, enforce_max_active_refresh_sessions_in_tx,
    normalize_user_agent,
};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::mesh::{MeshClient, TerminateWsStreamMeshReq};
use crate::ha::{STALE_REPLICA_CLEANUP_SECS, list_active_peers};
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::{AppState, SystemEvent};

#[derive(Serialize)]
struct LoginSuccessPayload {
    mfa_required: bool,
    access_token: String,
    user: AuthUserProfile,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_refresh_session(
    state: &AppState,
    req_id: &RequestId,
    user_id: UserId,
    is_superadmin: bool,
    workspace_id: WorkspaceId,
    active_role: WorkspaceRole,
    remember_session: bool,
    ip_addr: Option<IpAddr>,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let ttl_secs = if remember_session {
        state.config.jwt_and_totp.refresh_remember_ttl_secs
    } else {
        state.config.jwt_and_totp.refresh_ttl_secs
    };
    let raw_refresh = generate_opaque_token("k8sr_");
    let token_hash = sha256_hex(&raw_refresh);
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs);
    let label = remember_session.then_some(REMEMBER_SESSION_LABEL);
    let (ua_hash, ua_hint) = normalize_user_agent(headers);

    let mut tx = state.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, label, \
          user_agent_hash, user_agent_hint, created_ip, last_ip, last_used_at, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5, $6, $7, $8, $9, now(), $10)",
    )
    .bind(session_id)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(&token_hash)
    .bind(label)
    .bind(ua_hash.as_deref())
    .bind(ua_hint.as_deref())
    .bind(ip_addr)
    .bind(ip_addr)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    let evicted_ids = enforce_max_active_refresh_sessions_in_tx(
        &mut tx,
        user_id,
        state.config.auth.max_active_refresh_sessions,
    )
    .await?;
    tx.commit().await?;

    if !evicted_ids.is_empty() {
        cancel_and_publish_revoked_sessions(state, user_id, &evicted_ids).await;
    }

    let access_token = sign_access_token_with_config(
        &state.jwt_keys,
        &state.config.jwt_and_totp,
        user_id,
        is_superadmin,
        Some(session_id),
    )?;
    let profile = load_user_profile(&state.pool, user_id, workspace_id, active_role).await?;
    let cookie = build_refresh_cookie(&raw_refresh, ttl_secs, state.config.security.cookie_secure)?;

    let mut resp = ok_json(
        req_id,
        LoginSuccessPayload {
            mfa_required: false,
            access_token,
            user: profile,
        },
    )
    .into_response();
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(resp)
}

/// `POST /api/v1/auth/logout` — Revokes active session/cookie and ALWAYS clears `HttpOnly` refresh cookie.
/// Succeeds even when the Bearer JWT is missing or expired (fail-closed on `X-CSRF-Protection: 1` + Origin/Sec-Fetch-Site).
#[tracing::instrument(skip(state, headers))]
pub async fn logout(
    State(state): State<AppState>,
    req_id: RequestId,
    OptionalAuthUser(maybe_auth): OptionalAuthUser,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if maybe_auth.is_none() {
        require_csrf_protection_header(&headers)?;
        validate_refresh_csrf_with_config(&state.config, &headers)?;
    }

    let mut revoked_sessions: Vec<(UserId, Uuid)> = Vec::new();
    if let Some(ref auth) = maybe_auth
        && let Some(sid) = auth.session_id
    {
        sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(sid)
        .bind(auth.user_id.as_uuid())
        .execute(&state.pool)
        .await?;
        revoked_sessions.push((auth.user_id, sid));
    }

    if let Some(cookie_tok) = extract_refresh_cookie(&headers) {
        let hash = sha256_hex(&cookie_tok);
        if let Some(row) = sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now() \
             WHERE token_hash = $1 AND token_kind = 'refresh' AND revoked_at IS NULL \
             RETURNING id, user_id",
        )
        .bind(hash)
        .fetch_optional(&state.pool)
        .await?
        {
            let csid: Uuid = row.try_get("id")?;
            let cuid = UserId::from_uuid(row.try_get("user_id")?);
            if !revoked_sessions.contains(&(cuid, csid)) {
                revoked_sessions.push((cuid, csid));
            }
        }
    }

    let mut terminated_streams = 0usize;
    let mesh_secret = state
        .config
        .ha
        .internal_mesh_shared_secret
        .as_ref()
        .map(|s| s.expose_secret().as_bytes());
    let cluster_mode = state.config.ha.is_cluster();
    for (uid, sid) in revoked_sessions {
        terminated_streams += state.active_ws.cancel_session(uid, Some(sid));
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            mesh_secret,
            cluster_mode,
            SystemEvent::AuthSessionRevoked {
                user_id: uid,
                session_id: Some(sid),
            },
        )
        .await;
    }

    let mut resp = ok_json(
        &req_id,
        serde_json::json!({
            "logged_out": true,
            "terminated_streams": terminated_streams,
        }),
    )
    .into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        clear_refresh_cookie(state.config.security.cookie_secure),
    );
    Ok(resp)
}

const WS_TERMINATE_PEER_CONCURRENCY: usize = 8;

/// `DELETE /api/v1/sessions/terminals/{stream_id}` (`admin`) — Immediately kills a live Logs/PTY/Exec stream.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, stream_id = %stream_id))]
pub async fn terminate_ws_stream(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(stream_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::SettingsManage, WorkspaceRole::Admin)?;
    let target_user_id = if let Some(uid) =
        state
            .active_ws
            .cancel_stream(ws.workspace_id, stream_id, auth.user_id, true)?
    {
        uid
    } else if state.config.ha.is_cluster() {
        terminate_ws_stream_on_peers(
            &state,
            ws.workspace_id,
            stream_id,
            auth.user_id,
            auth.is_superadmin,
        )
        .await?
    } else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "active WebSocket terminal stream not found in workspace",
        ));
    };

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "ws_stream.terminated",
            target_type: "ws_stream",
            target_id: &stream_id.to_string(),
            metadata: json!({
                "target_user_id": target_user_id,
                "terminated_by": auth.user_id,
            }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let mesh_secret = state
        .config
        .ha
        .internal_mesh_shared_secret
        .as_ref()
        .map(|s| s.expose_secret().as_bytes());
    crate::ha::event_bus::publish_system_event(
        &state.pool,
        &state.event_tx,
        state.replica_id,
        mesh_secret,
        state.config.ha.is_cluster(),
        SystemEvent::WsStreamRevoked {
            workspace_id: ws.workspace_id,
            stream_id,
            actor_user_id: auth.user_id,
        },
    )
    .await;

    Ok(ok_json(
        &req_id,
        json!({
            "terminated": true,
            "stream_id": stream_id,
            "user_id": target_user_id,
        }),
    ))
}

async fn terminate_ws_stream_on_peers(
    state: &AppState,
    workspace_id: WorkspaceId,
    stream_id: Uuid,
    actor_user_id: UserId,
    is_superadmin: bool,
) -> Result<UserId, AppError> {
    let peers =
        list_active_peers(&state.pool, state.replica_id, STALE_REPLICA_CLEANUP_SECS).await?;
    if peers.is_empty() {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "active WebSocket terminal stream not found in workspace",
        ));
    }

    let mesh_client = MeshClient::new(state.config.ha.internal_mesh_shared_secret.clone())
        .map_err(|err| {
            AppError::new(ErrorCode::InternalError, format!("mesh client init: {err}"))
        })?;
    let sem = Arc::new(Semaphore::new(WS_TERMINATE_PEER_CONCURRENCY));
    let req_body = TerminateWsStreamMeshReq {
        stream_id,
        actor_user_id,
        is_superadmin,
    };

    let mut join_set = JoinSet::new();
    for peer in peers {
        let client = mesh_client.clone();
        let sem_bg = Arc::clone(&sem);
        let body = req_body.clone();
        join_set.spawn(async move {
            let Ok(_permit) = sem_bg.acquire_owned().await else {
                return Err(AppError::service_unavailable("peer RPC semaphore closed"));
            };
            client
                .terminate_ws_stream(&peer.internal_url, workspace_id, &body)
                .await
        });
    }

    let mut found_owner: Option<UserId> = None;
    let mut forbidden_err: Option<AppError> = None;
    let mut peer_error = false;

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(resp)) if resp.terminated => {
                found_owner = Some(resp.target_user_id.unwrap_or(actor_user_id));
                join_set.abort_all();
                break;
            }
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                if err.code() == ErrorCode::Forbidden && forbidden_err.is_none() {
                    forbidden_err = Some(err);
                } else {
                    peer_error = true;
                }
            }
            Err(_) => {
                peer_error = true;
            }
        }
    }

    if let Some(owner) = found_owner {
        return Ok(owner);
    }
    if let Some(err) = forbidden_err {
        return Err(err);
    }
    if peer_error {
        return Err(AppError::service_unavailable(
            "peer control-plane replica unreachable while terminating WebSocket stream",
        ));
    }
    Err(AppError::new(
        ErrorCode::NotFound,
        "active WebSocket terminal stream not found in workspace",
    ))
}

/// `GET /api/v1/auth/me` — Returns current profile, active `workspace_id`, `role`, and workspaces.
#[tracing::instrument(skip(state, headers, scoped_ws), fields(user_id = %auth.user_id))]
pub async fn me(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    headers: HeaderMap,
    OptionalApiKeyWorkspaceScope(scoped_ws): OptionalApiKeyWorkspaceScope,
) -> Result<impl IntoResponse, AppError> {
    let explicit_ws = parse_optional_workspace_header(&headers)?;
    let target_ws = match scoped_ws {
        Some(key_scope) => {
            if let Some(req_ws) = explicit_ws
                && req_ws != key_scope.workspace_id
            {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "API key is not authorized for this workspace",
                ));
            }
            Some(key_scope.workspace_id)
        }
        None => explicit_ws,
    };
    let (workspace_id, mut role) =
        resolve_user_workspace(&state.pool, auth.user_id, auth.is_superadmin, target_ws).await?;
    if let Some(key_scope) = scoped_ws
        && let Some(max_role) = key_scope.max_role
    {
        role = role.min(max_role);
    }
    let mut profile = load_user_profile(&state.pool, auth.user_id, workspace_id, role).await?;
    profile.is_superadmin = auth.is_superadmin;
    if let Some(key_scope) = scoped_ws {
        profile
            .workspaces
            .retain(|w| w.id == key_scope.workspace_id);
        if let Some(max_role) = key_scope.max_role {
            for w in &mut profile.workspaces {
                w.role = w.role.min(max_role);
            }
        }
    }
    Ok(ok_json(&req_id, profile))
}
