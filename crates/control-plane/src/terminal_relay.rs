//! Shared WebSocket <-> `AgentStreamHandle` terminal relay and WS ticket auth helpers.

use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use axum::http::{HeaderMap, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    ErrorCode, InStreamRedactor, MAX_TERMINAL_STDIN_B64_LEN, TerminalStreamFrame, WorkspaceId,
};
use futures_util::StreamExt;
use sqlx::Row;
use tokio_util::sync::CancellationToken;

pub const WS_SUBPROTOCOL_V1: &str = "k8sagents-v1";
pub const WS_TICKET_PROTO_PREFIX: &str = "k8sagents-ticket.";

/// Validates the browser `Origin` header on WebSocket upgrade requests BEFORE consuming single-use tickets.
///
/// - Missing `Origin`: allowed (non-browser CLI / `tokio-tungstenite`; auth still requires a 30s single-use ticket).
/// - Duplicate `Origin` headers: rejected (`403`).
/// - Present `Origin`: rejects `"null"` / malformed / non-http(s) (`403`), and allows ONLY if matching:
///   (a) any configured origin in `config.cors_origins()`,
///   (b) canonical origin of `config.public_control_plane_url`, or
///   (c) ONLY when BOTH `config.cors_origins()` is empty AND `config.public_control_plane_url` is unset:
///   same-origin with request `Host` header (requiring `https` when `config.security.cookie_secure == true`).
pub fn validate_ws_origin(
    headers: &HeaderMap,
    config: &crate::config::AppConfig,
) -> Result<(), AppError> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(raw_val) = origins.next() else {
        return Ok(());
    };
    if origins.next().is_some() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "duplicate WebSocket Origin header is forbidden",
        ));
    }
    let raw = raw_val
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::Forbidden, "invalid WebSocket Origin header"))?;
    if raw.eq_ignore_ascii_case("null") {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket Origin 'null' is forbidden",
        ));
    }
    let origin = common::parse_canonical_origin(raw)
        .map_err(|_| AppError::new(ErrorCode::Forbidden, "invalid WebSocket Origin header"))?;

    let matches_cors = config.cors_origins().iter().any(|allowed| {
        allowed
            .to_str()
            .ok()
            .and_then(|s| common::parse_canonical_origin(s).ok())
            .is_some_and(|allowed_origin| allowed_origin == origin)
    });
    if matches_cors {
        return Ok(());
    }

    if let Some(ref pub_url) = config.public_control_plane_url {
        let trimmed_pub = pub_url.trim();
        let normalized_pub = if let Some(rest) = trimmed_pub.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = trimmed_pub.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            trimmed_pub.to_owned()
        };
        if common::parse_canonical_origin(&normalized_pub).is_ok_and(|pub_orig| pub_orig == origin)
        {
            return Ok(());
        }
    }

    let has_explicit_allowlist =
        !config.cors_origins().is_empty() || config.public_control_plane_url.is_some();
    if !has_explicit_allowlist
        && let Some(host_hdr) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && (!config.security.cookie_secure || origin.scheme == "https")
    {
        let candidate = format!("{}://{host_hdr}", origin.scheme);
        if common::parse_canonical_origin(&candidate).is_ok_and(|host_orig| host_orig == origin) {
            return Ok(());
        }
    }

    Err(AppError::new(
        ErrorCode::Forbidden,
        "WebSocket Origin is not allowed",
    ))
}

/// Extracts single-use ticket strictly from `Sec-WebSocket-Protocol: k8sagents-ticket.<token>` and rejects `?ticket=`.
pub fn extract_ws_protocol_ticket<'a>(
    headers: &'a HeaderMap,
    query_ticket: Option<&str>,
) -> Result<&'a str, AppError> {
    if query_ticket.is_some() {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "query parameter 'ticket' is forbidden; send 'k8sagents-ticket.<token>' via Sec-WebSocket-Protocol",
        ));
    }
    for hdr in headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
        let Ok(raw) = hdr.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let trimmed = item.trim();
            if let Some(tok) = trimmed.strip_prefix(WS_TICKET_PROTO_PREFIX) {
                let tok = tok.trim();
                if !tok.is_empty() {
                    return Ok(tok);
                }
            }
        }
    }
    Err(AppError::new(
        ErrorCode::Unauthorized,
        "missing Sec-WebSocket-Protocol 'k8sagents-ticket.<token>'",
    ))
}

use crate::AppState;
use crate::auth::jwt::consume_ws_ticket_detailed;
use crate::auth::rbac::parse_workspace_header;
use crate::auth::{AuthUser, WorkspaceRole, WsScope};
use crate::error::AppError;
use crate::http::ws_keepalive::{
    WS_PING_INTERVAL, WS_PING_SEND_TIMEOUT, WS_PONG_TIMEOUT, WsKeepalive, WsKeepaliveAction,
};
use crate::inventory::pty_recording::PtyRecorder;
use crate::inventory::{AgentStreamHandle, StreamChunk};

#[derive(Debug, Clone, Copy)]
pub enum RelayTimeoutMode {
    HardCap(Duration),
    IdleTimeout(Duration),
    IdleAndHardCap { idle: Duration, hard_cap: Duration },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayOutcome {
    pub duration_secs: u64,
    pub exit_code: i32,
}

/// Resolves workspace ID strictly from `?workspace_id=` or the `X-Workspace-Id` header.
pub fn resolve_ws_workspace_id_strict(
    query_ws: Option<WorkspaceId>,
    headers: &HeaderMap,
) -> Result<WorkspaceId, AppError> {
    if let Some(ws) = query_ws {
        return Ok(ws);
    }
    if headers.contains_key(crate::auth::rbac::X_WORKSPACE_ID_HEADER) {
        return parse_workspace_header(headers);
    }
    Err(AppError::new(
        ErrorCode::InvalidInput,
        "missing workspace_id query parameter or X-Workspace-Id header",
    ))
}

/// Verifies a consumed WebSocket ticket `target_id` matches one of the allowed exact endpoint targets.
pub fn verify_ws_ticket_target(
    ticket_target: Option<&str>,
    allowed_targets: &[&str],
) -> Result<(), AppError> {
    let Some(actual) = ticket_target.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket ticket is missing target_id binding",
        ));
    };
    if allowed_targets
        .iter()
        .any(|allowed| actual == allowed.trim())
    {
        Ok(())
    } else {
        Err(AppError::new(
            ErrorCode::Forbidden,
            "WebSocket ticket is bound to a different target",
        ))
    }
}

/// Verified WebSocket ticket principal, role, target binding, and governance/step-up proof flags.
#[derive(Debug, Clone)]
pub struct AuthenticatedWsTicket {
    pub auth_user: AuthUser,
    pub role: WorkspaceRole,
    pub step_up_verified: bool,
    pub solo_admin_authorized: bool,
    pub target_id: Option<String>,
    pub api_key_max_role: Option<WorkspaceRole>,
}

/// Consumes a single-use scoped WS ticket and verifies PostgreSQL workspace membership and user status.
pub async fn authenticate_ws_ticket_detailed_pg(
    state: &AppState,
    ticket: Option<&str>,
    scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<AuthenticatedWsTicket, AppError> {
    let raw_ticket = ticket
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "missing WebSocket ticket"))?;

    let consumed = consume_ws_ticket_detailed(state, raw_ticket, scope, workspace_id).await?;
    let role = resolve_member_role_pg(state, &consumed.auth_user, workspace_id).await?;
    Ok(AuthenticatedWsTicket {
        auth_user: consumed.auth_user,
        role,
        step_up_verified: consumed.step_up_verified,
        solo_admin_authorized: consumed.solo_admin_authorized,
        target_id: consumed.target_id,
        api_key_max_role: consumed.api_key_max_role,
    })
}

/// Consumes a single-use scoped WS ticket and verifies PostgreSQL workspace membership and user status.
pub async fn authenticate_ws_ticket_and_role_pg(
    state: &AppState,
    ticket: Option<&str>,
    scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<(AuthUser, WorkspaceRole, bool, Option<String>), AppError> {
    let auth = authenticate_ws_ticket_detailed_pg(state, ticket, scope, workspace_id).await?;
    Ok((
        auth.auth_user,
        auth.role,
        auth.step_up_verified,
        auth.target_id,
    ))
}

/// Verifies either TOTP `step_up_verified` OR current `SoloDevops` interactive Admin authorization
/// (re-checking `users.totp_enabled`, `workspaces.governance_mode`, `require_mfa`, and interactive session live on upgrade).
pub async fn require_ws_step_up_or_solo_admin(
    state: &AppState,
    workspace_id: WorkspaceId,
    auth_user: &AuthUser,
    role: WorkspaceRole,
    step_up_verified: bool,
    solo_admin_authorized: bool,
    action_label: &str,
) -> Result<bool, AppError> {
    if step_up_verified {
        return Ok(true);
    }
    if solo_admin_authorized && role == WorkspaceRole::Admin && auth_user.session_id.is_some() {
        let row = sqlx::query(
            "SELECT u.totp_enabled, w.governance_mode, \
                    COALESCE((w.settings->>'require_mfa')::boolean, false) AS require_mfa \
             FROM users u \
             JOIN workspaces w ON w.id = $2 \
             WHERE u.id = $1 AND u.is_active = true",
        )
        .bind(auth_user.user_id.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&state.pool)
        .await?;
        if let Some(row) = row {
            let totp_enabled: bool = row.try_get("totp_enabled")?;
            let mode: common::GovernanceMode =
                row.try_get::<String, _>("governance_mode")?.parse()?;
            let require_mfa: bool = row.try_get("require_mfa")?;
            if mode == common::GovernanceMode::SoloDevops && !totp_enabled && !require_mfa {
                return Ok(false);
            }
        }
    }
    Err(AppError::new(
        ErrorCode::StepUpRequired,
        format!("recent Step-Up MFA verification is required for {action_label}"),
    ))
}

async fn resolve_member_role_pg(
    state: &AppState,
    auth_user: &AuthUser,
    workspace_id: WorkspaceId,
) -> Result<WorkspaceRole, AppError> {
    let member_role: Option<String> = sqlx::query_scalar(
        "SELECT wm.role \
         FROM workspace_members wm \
         JOIN users u ON u.id = wm.user_id \
         WHERE wm.workspace_id = $1 AND wm.user_id = $2 AND u.is_active = true",
    )
    .bind(workspace_id.as_uuid())
    .bind(auth_user.user_id.as_uuid())
    .fetch_optional(&state.pool)
    .await?;

    match member_role {
        Some(raw) => Ok(WorkspaceRole::from_db_str(&raw)?),
        None if auth_user.is_superadmin => {
            let active_superadmin_ws: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND is_active = true AND is_superadmin = true) \
                 AND EXISTS(SELECT 1 FROM workspaces WHERE id = $2)",
            )
            .bind(auth_user.user_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_one(&state.pool)
            .await?;
            if !active_superadmin_ws {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "workspace access denied",
                ));
            }
            Ok(WorkspaceRole::Admin)
        }
        None => Err(AppError::new(
            ErrorCode::Forbidden,
            "user is not a member of the requested workspace",
        )),
    }
}

/// Bridges a browser WebSocket and an [`AgentStreamHandle`] under a strict hard or idle timeout.
pub async fn relay_ws_to_agent_stream(
    ws: WebSocket,
    stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
) -> RelayOutcome {
    relay_ws_to_agent_stream_inner(
        ws,
        stream,
        mode,
        shutdown,
        WS_PING_INTERVAL,
        WS_PONG_TIMEOUT,
        None,
        None,
    )
    .await
}

/// Bridges a browser WS and [`AgentStreamHandle`], teeing redacted output into an optional `PtyRecorder`.
pub async fn relay_ws_to_agent_stream_recorded(
    ws: WebSocket,
    stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
    recorder: Option<&mut PtyRecorder>,
) -> RelayOutcome {
    relay_ws_to_agent_stream_inner(
        ws,
        stream,
        mode,
        shutdown,
        WS_PING_INTERVAL,
        WS_PONG_TIMEOUT,
        recorder,
        None,
    )
    .await
}

/// Bridges a browser WS and [`AgentStreamHandle`] with recording and periodic 15s PG16 session fencing.
pub(crate) async fn relay_ws_to_agent_stream_recorded_fenced(
    ws: WebSocket,
    stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
    recorder: Option<&mut PtyRecorder>,
    fencing: crate::ws_registry::WsFencingTarget,
) -> RelayOutcome {
    relay_ws_to_agent_stream_inner(
        ws,
        stream,
        mode,
        shutdown,
        WS_PING_INTERVAL,
        WS_PONG_TIMEOUT,
        recorder,
        Some(fencing),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_ws_to_agent_stream_inner(
    mut ws: WebSocket,
    mut stream: AgentStreamHandle,
    mode: RelayTimeoutMode,
    shutdown: CancellationToken,
    ping_interval: Duration,
    pong_timeout: Duration,
    mut recorder: Option<&mut PtyRecorder>,
    fencing: Option<crate::ws_registry::WsFencingTarget>,
) -> RelayOutcome {
    let started = Instant::now();
    let mut exit_code = 0_i32;
    let mut redactor_out = InStreamRedactor::new();
    let mut redactor_err = InStreamRedactor::new();
    let far_future = Duration::from_secs(365 * 86_400);
    let (idle_opt, hard_opt) = match mode {
        RelayTimeoutMode::HardCap(d) => (None, Some(d)),
        RelayTimeoutMode::IdleTimeout(d) => (Some(d), None),
        RelayTimeoutMode::IdleAndHardCap { idle, hard_cap } => (Some(idle), Some(hard_cap)),
    };
    let idle_timer = tokio::time::sleep(idle_opt.unwrap_or(far_future));
    let hard_timer = tokio::time::sleep(hard_opt.unwrap_or(far_future));
    tokio::pin!(idle_timer);
    tokio::pin!(hard_timer);
    let mut keepalive = WsKeepalive::with_durations(ping_interval, pong_timeout);
    let mut fencing_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    fencing_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = &mut hard_timer => break,
            () = &mut idle_timer => break,
            _ = fencing_tick.tick(), if fencing.is_some() => {
                if let Some(ref target) = fencing {
                    match crate::ws_registry::check_ws_session_active(target).await {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::info!(
                                workspace_id = %target.workspace_id,
                                user_id = %target.user_id,
                                "terminating terminal/exec WS: PG16 session, membership, or shell approval revoked"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "transient DB error checking terminal WS fencing");
                        }
                    }
                }
            }
            action = keepalive.next_action() => {
                match action {
                    WsKeepaliveAction::TimedOut => {
                        tracing::debug!("terminal/exec WS pong timeout exceeded; dropping dead socket");
                        break;
                    }
                    WsKeepaliveAction::SendPing => {
                        if !matches!(
                            tokio::time::timeout(WS_PING_SEND_TIMEOUT, ws.send(WsKeepalive::ping_message())).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                }
            }
            chunk = stream.recv() => {
                match chunk {
                    Some(StreamChunk::Data(bytes)) => {
                        if let Some(d) = idle_opt {
                            idle_timer.as_mut().reset(tokio::time::Instant::now() + d);
                        }
                        if let Ok(parsed) = serde_json::from_slice::<TerminalStreamFrame>(&bytes) {
                            let scrubbed_frame = match parsed {
                                TerminalStreamFrame::Stdout { ref data_b64 } => {
                                    let raw = B64.decode(data_b64).unwrap_or_default();
                                    let scrubbed = redactor_out.redact_chunk(&raw);
                                    if let Some(ref mut rec) = recorder {
                                        rec.record_scrubbed_output(&scrubbed);
                                    }
                                    TerminalStreamFrame::Stdout { data_b64: B64.encode(&scrubbed) }
                                }
                                TerminalStreamFrame::Stderr { ref data_b64 } => {
                                    let raw = B64.decode(data_b64).unwrap_or_default();
                                    let scrubbed = redactor_err.redact_chunk(&raw);
                                    if let Some(ref mut rec) = recorder {
                                        rec.record_scrubbed_output(&scrubbed);
                                    }
                                    TerminalStreamFrame::Stderr { data_b64: B64.encode(&scrubbed) }
                                }
                                TerminalStreamFrame::Exit { code } => {
                                    exit_code = code;
                                    TerminalStreamFrame::Exit { code }
                                }
                                other => other,
                            };
                            if let Ok(text) = serde_json::to_string(&scrubbed_frame)
                                && !matches!(
                                    tokio::time::timeout(
                                        WS_PING_SEND_TIMEOUT,
                                        ws.send(Message::Text(text.into())),
                                    )
                                    .await,
                                    Ok(Ok(()))
                                )
                            {
                                break;
                            }
                        }
                    }
                    Some(StreamChunk::Closed) | None => break,
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        let Ok(frame) = serde_json::from_str::<TerminalStreamFrame>(&txt) else {
                            continue;
                        };
                        let normalized = match frame {
                            TerminalStreamFrame::Stdin { data_b64 } => {
                                if data_b64.len() > MAX_TERMINAL_STDIN_B64_LEN {
                                    continue;
                                }
                                TerminalStreamFrame::Stdin { data_b64 }
                            }
                            TerminalStreamFrame::Resize { cols, rows } => {
                                let (c, r) = TerminalStreamFrame::clamped_dims(cols, rows);
                                if let Some(ref mut rec) = recorder {
                                    rec.set_size(c, r);
                                }
                                TerminalStreamFrame::Resize { cols: c, rows: r }
                            }
                            TerminalStreamFrame::Stdout { .. }
                            | TerminalStreamFrame::Stderr { .. }
                            | TerminalStreamFrame::Exit { .. } => continue,
                        };
                        if let Some(d) = idle_opt {
                            idle_timer.as_mut().reset(tokio::time::Instant::now() + d);
                        }
                        if let Ok(bytes) = serde_json::to_vec(&normalized)
                            && !matches!(
                                tokio::time::timeout(WS_PING_SEND_TIMEOUT, stream.send_data(bytes))
                                    .await,
                                Ok(Ok(()))
                            )
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if !matches!(
                            tokio::time::timeout(WS_PING_SEND_TIMEOUT, ws.send(Message::Pong(p)))
                                .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        keepalive.record_pong();
                    }
                    Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
        }
    }

    for (is_err, tail) in [
        (false, redactor_out.finish()),
        (true, redactor_err.finish()),
    ] {
        if tail.is_empty() {
            continue;
        }
        if let Some(ref mut rec) = recorder {
            rec.record_scrubbed_output(&tail);
        }
        let data_b64 = B64.encode(&tail);
        let frame = if is_err {
            TerminalStreamFrame::Stderr { data_b64 }
        } else {
            TerminalStreamFrame::Stdout { data_b64 }
        };
        if let Ok(text) = serde_json::to_string(&frame)
            && let Ok(Err(err)) = tokio::time::timeout(
                Duration::from_millis(250),
                ws.send(Message::Text(text.into())),
            )
            .await
        {
            tracing::trace!(error = %err, "trailing redacted PTY tail send skipped");
        }
    }

    if let Ok(Err(err)) =
        tokio::time::timeout(Duration::from_secs(1), ws.send(Message::Close(None))).await
    {
        tracing::trace!(error = %err, "WS close frame send skipped");
    }
    if let Ok(Err(err)) = tokio::time::timeout(Duration::from_secs(1), stream.close()).await {
        tracing::trace!(error = ?err, "agent stream close skipped on tunnel teardown");
    }

    RelayOutcome {
        duration_secs: started.elapsed().as_secs(),
        exit_code,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::validate_ws_origin;
    use crate::config::AppConfig;

    fn test_cfg(extra: &[(&str, &str)]) -> AppConfig {
        let mek = "11".repeat(32);
        let jwt = concat!("test-jwt-secret-", "must-be-at-least-32-bytes");
        let mut vars: Vec<(&str, &str)> = vec![
            ("DATABASE_URL", "postgres://127.0.0.1:5432/test"),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", jwt),
            ("MASTER_ENCRYPTION_KEY", &mek),
        ];
        vars.extend_from_slice(extra);
        AppConfig::from_vars(vars).unwrap()
    }

    #[test]
    fn ws_origin_validation_enforces_cors_public_url_and_host_same_origin() {
        let cfg = test_cfg(&[
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            (
                "PUBLIC_CONTROL_PLANE_URL",
                "https://cp.example.com:8443/subpath",
            ),
            ("APP_COOKIE_SECURE", "true"),
        ]);

        // Absent Origin -> allowed (CLI / non-browser).
        let empty = HeaderMap::new();
        assert!(validate_ws_origin(&empty, &cfg).is_ok());

        // "null", malformed, non-http, and evil origins -> 403 Forbidden.
        for bad in [
            "null",
            "NULL",
            "file:///etc/passwd",
            "https://evil.example.com",
            "http://cp.example.com:8443",
            "not-a-url",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::ORIGIN, HeaderValue::from_str(bad).unwrap());
            h.insert(
                header::HOST,
                HeaderValue::from_static("cp.example.com:8443"),
            );
            assert!(
                validate_ws_origin(&h, &cfg).is_err(),
                "expected Origin '{bad}' to be rejected"
            );
        }

        // Matches CORS origin (default 443 normalized).
        let mut h_cors = HeaderMap::new();
        h_cors.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com:443"),
        );
        assert!(validate_ws_origin(&h_cors, &cfg).is_ok());

        // Matches public_control_plane_url.
        let mut h_pub = HeaderMap::new();
        h_pub.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://cp.example.com:8443"),
        );
        assert!(validate_ws_origin(&h_pub, &cfg).is_ok());

        // Duplicate Origin headers -> always 403 Forbidden (even if one is allowlisted).
        let mut h_dup = HeaderMap::new();
        h_dup.append(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        h_dup.append(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.com"),
        );
        assert!(validate_ws_origin(&h_dup, &cfg).is_err());

        // When explicit APP_CORS_ORIGINS or PUBLIC_CONTROL_PLANE_URL is configured, unlisted
        // same-origin Host headers MUST be rejected (strict explicit allowlist enforcement).
        let mut h_same_https = HeaderMap::new();
        h_same_https.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://internal.ops.local:8080"),
        );
        h_same_https.insert(
            header::HOST,
            HeaderValue::from_static("internal.ops.local:8080"),
        );
        assert!(validate_ws_origin(&h_same_https, &cfg).is_err());

        // When BOTH APP_CORS_ORIGINS and PUBLIC_CONTROL_PLANE_URL are unset, same-origin Host
        // fallback applies (still enforcing HTTPS when cookie_secure=true).
        let cfg_fallback_secure = test_cfg(&[("APP_COOKIE_SECURE", "true")]);
        assert!(validate_ws_origin(&h_same_https, &cfg_fallback_secure).is_ok());

        let mut h_same_http = HeaderMap::new();
        h_same_http.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8080"),
        );
        h_same_http.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        assert!(validate_ws_origin(&h_same_http, &cfg_fallback_secure).is_err());

        let cfg_insecure = test_cfg(&[("APP_COOKIE_SECURE", "false")]);
        assert!(validate_ws_origin(&h_same_http, &cfg_insecure).is_ok());
    }
}
