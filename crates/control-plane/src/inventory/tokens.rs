//! RLS-compatible agent enrollment token issuance (`POST /api/v1/agents/tokens`) and constant-time verification.

use core::fmt;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{Capability, ClusterId, ErrorCode, NodeId, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_AGENT_TOKEN_ISSUE, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::RuntimeKind;
use crate::workloads::rbac_scope::RequestAuditCtx;

const AGENT_TOKEN_PREFIX: &str = "k8sa_";
const AGENT_TOKEN_SECRET_BYTES: usize = 32;
const AGENT_TOKEN_HEX_LEN: usize = AGENT_TOKEN_SECRET_BYTES * 2;
const MAX_HOSTNAME_LEN: usize = 253;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueAgentTokenRequest {
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
}

/// Single-use enrollment token payload returned once by `POST /api/v1/agents/tokens` (redacted in `Debug`).
#[derive(Serialize)]
pub struct IssuedAgentTokenResponse {
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
    pub cluster_id: Option<ClusterId>,
    pub token: String,
    pub enroll_snippet: String,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for IssuedAgentTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAgentTokenResponse")
            .field("node_id", &self.node_id)
            .field("workspace_id", &self.workspace_id)
            .field("hostname", &self.hostname)
            .field("runtime_kind", &self.runtime_kind)
            .field("cluster_id", &self.cluster_id)
            .field("token", &"[REDACTED]")
            .field("enroll_snippet", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Authenticated edge node identity resolved from an enrollment bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedNode {
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub hostname: String,
    pub runtime_kind: RuntimeKind,
}

/// Generates an RLS-routable CSPRNG token `k8sa_<workspace_uuid>_<64_lower_hex_bytes>`.
pub fn generate_agent_token(workspace_id: WorkspaceId) -> String {
    let mut secret_bytes = [0u8; AGENT_TOKEN_SECRET_BYTES];
    OsRng.fill_bytes(&mut secret_bytes);
    format!(
        "{AGENT_TOKEN_PREFIX}{}_{}",
        workspace_id.as_uuid(),
        hex::encode(secret_bytes)
    )
}

/// Parses `k8sa_<workspace_uuid>_<64_lower_hex_bytes>` and computes its 32-byte `SHA-256` digest.
pub fn parse_agent_token(raw: &str) -> Option<(WorkspaceId, [u8; 32])> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix(AGENT_TOKEN_PREFIX)?;
    let (ws_str, hex_secret) = rest.split_once('_')?;
    if ws_str.len() != 36 || hex_secret.len() != AGENT_TOKEN_HEX_LEN {
        return None;
    }
    if !hex_secret
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let workspace_id = ws_str.parse::<WorkspaceId>().ok()?;
    let digest: [u8; 32] = Sha256::digest(trimmed.as_bytes()).into();
    Some((workspace_id, digest))
}

/// Verifies a 32-byte `SHA-256` token digest against a stored hex digest in constant time.
pub fn verify_token_digest_ct(expected_digest: &[u8; 32], stored_hex: &str) -> bool {
    let mut stored_bytes = [0u8; 32];
    if hex::decode_to_slice(stored_hex.trim(), &mut stored_bytes).is_err() {
        let _dummy = expected_digest.ct_eq(&[0u8; 32]);
        return false;
    }
    bool::from(expected_digest.ct_eq(&stored_bytes))
}

/// Validates and normalizes an edge host name (`1..=253`, safe ASCII `[A-Za-z0-9._-]`).
pub fn validate_hostname(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_HOSTNAME_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "hostname must be between 1 and 253 characters",
        ));
    }
    let safe_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !safe_chars
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.ends_with('.')
        || trimmed.ends_with('-')
        || trimmed.contains("..")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "hostname contains invalid characters or path segments",
        ));
    }
    Ok(trimmed.to_owned())
}

fn derive_tunnel_url(public_url: Option<&str>, headers: &HeaderMap) -> Result<String, AppError> {
    derive_tunnel_url_checked(
        public_url,
        headers,
        cfg!(any(test, feature = "test-support")),
    )
}

pub fn derive_tunnel_url_checked(
    public_url: Option<&str>,
    headers: &HeaderMap,
    allow_insecure_fallback: bool,
) -> Result<String, AppError> {
    if let Some(base) = public_url.map(str::trim).filter(|s| !s.is_empty()) {
        let trimmed = base.trim_end_matches('/');
        let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if trimmed.starts_with("wss://") {
            trimmed.to_owned()
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            if !allow_insecure_fallback {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "PUBLIC_CONTROL_PLANE_URL must use https:// outside test-support (http:// -> ws:// is disabled)",
                ));
            }
            format!("ws://{rest}")
        } else {
            if !allow_insecure_fallback {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "PUBLIC_CONTROL_PLANE_URL must start with https:// or wss://",
                ));
            }
            trimmed.to_owned()
        };
        return Ok(format!(
            "{}/api/v1/agents/tunnel",
            ws_base.trim_end_matches('/')
        ));
    }
    if !allow_insecure_fallback {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "PUBLIC_CONTROL_PLANE_URL must be configured before issuing agent enrollment tokens",
        ));
    }
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
    {
        return Ok(format!("wss://{host}/api/v1/agents/tunnel"));
    }
    Ok("wss://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tunnel".to_owned())
}

/// `POST /api/v1/agents/tokens` (`admin` + interactive session + Step-Up + 4-Eyes) — Mints a single-use enrollment token (`SHA-256` persisted).
#[tracing::instrument(skip(state, ctx, payload_res), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn issue_agent_token(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload_res: Result<Json<IssueAgentTokenRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::HostsWrite, WorkspaceRole::Admin)?;
    if ctx.auth.session_id.is_none() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "interactive user session required to issue agent enrollment tokens",
        ));
    }
    let payload = map_json_rejection(payload_res)?;
    let validated_hostname = validate_hostname(&payload.hostname)?;
    let normalized_hostname = validated_hostname.to_ascii_lowercase();
    let tunnel_url = derive_tunnel_url(
        state.config.public_control_plane_url.as_deref(),
        &ctx.headers,
    )?;

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_AGENT_TOKEN_ISSUE, &normalized_hostname)),
    )
    .await?;

    let approval_sha = canonical_payload_sha256(&serde_json::json!({
        "hostname": normalized_hostname,
        "runtime_kind": payload.runtime_kind,
        "cluster_id": payload.cluster_id,
    }));

    let raw_token = generate_agent_token(ctx.ws.workspace_id);
    let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
    let token_hash_hex = hex::encode(digest);

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;

    if let Some(cid) = payload.cluster_id {
        let cluster_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM clusters WHERE id = $1 AND workspace_id = $2)",
        )
        .bind(cid.as_uuid())
        .bind(ctx.ws.workspace_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        if !cluster_exists {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "issue_agent_token cluster not-found rollback failed");
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "cluster not found in workspace",
            ));
        }
    }

    // Pre-check duplicate hostname BEFORE consuming Step-Up / 4-Eyes (`LES-012`) so failed retries never burn proofs.
    let already_enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM nodes WHERE workspace_id = $1 AND lower(hostname) = $2)",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&normalized_hostname)
    .fetch_one(&mut *tx)
    .await?;
    if already_enrolled {
        if let Err(rb_err) = tx.rollback().await {
            tracing::warn!(error = ?rb_err, "issue_agent_token duplicate hostname rollback failed");
        }
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!(
                "host '{normalized_hostname}' is already enrolled; use POST /api/v1/hosts/{{id}}/rotate-token"
            ),
        ));
    }

    // Plain INSERT (no ON CONFLICT DO UPDATE!) BEFORE consuming Step-Up/4-Eyes so concurrent 23505 races
    // never overwrite an active node's token and never burn Step-Up / 4-Eyes.
    let row = match sqlx::query(
        "INSERT INTO nodes \
         (workspace_id, cluster_id, hostname, runtime_kind, agent_token_hash, status, host_shell_enabled) \
         VALUES ($1, $2, $3, $4, $5, 'offline', false) \
         RETURNING id, created_at",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(payload.cluster_id.map(|c| c.as_uuid()))
    .bind(&normalized_hostname)
    .bind(payload.runtime_kind.as_str())
    .bind(&token_hash_hex)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(r) => r,
        Err(sqlx::Error::Database(ref db_err)) if db_err.code().as_deref() == Some("23505") => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "issue_agent_token 23505 rollback failed");
            }
            return Err(AppError::new(
                ErrorCode::Conflict,
                format!(
                    "host '{normalized_hostname}' is already enrolled; use POST /api/v1/hosts/{{id}}/rotate-token"
                ),
            ));
        }
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "issue_agent_token insert rollback failed");
            }
            return Err(err.into());
        }
    };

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
        ACTION_AGENT_TOKEN_ISSUE,
        &normalized_hostname,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "issue_agent_token 4-eyes rollback failed");
            }
            return Err(err);
        }
    };
    let step_up = match StepUpVerified::consume_with_governance_in_tx(
        &mut tx,
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_AGENT_TOKEN_ISSUE, &normalized_hostname)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            if let Err(rb_err) = tx.rollback().await {
                tracing::warn!(error = ?rb_err, "issue_agent_token step-up rollback failed");
            }
            return Err(err);
        }
    };

    let node_id = NodeId::from_uuid(row.try_get("id")?);
    let created_at: DateTime<Utc> = row.try_get("created_at")?;

    if let Some(audit) = approval_audit {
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
            step_up: step_up.used_totp,
            action: "agent.token.issued",
            target_type: "node",
            target_id: &node_id.to_string(),
            metadata: serde_json::json!({
                "hostname": normalized_hostname,
                "runtime_kind": payload.runtime_kind.as_str(),
                "cluster_id": payload.cluster_id,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;

    tx.commit().await?;

    let enroll_snippet = format!(
        "sudo mkdir -p /etc/k8s-agent && sudo tee /etc/k8s-agent/secrets.env >/dev/null <<'EOF'\n\
         CONTROL_PLANE_URL={tunnel_url}\n\
         AGENT_AUTH_TOKEN={raw_token}\n\
         AGENT_HEALTH_BIND=127.0.0.1:9100\n\
         AGENT_ENABLE_HOST_SHELL=false\n\
         EOF\n\
         sudo chmod 0600 /etc/k8s-agent/secrets.env\n\
         ./deploy-agent.sh <user>@{normalized_hostname}"
    );

    Ok((
        StatusCode::CREATED,
        ok_json(
            &ctx.req_id,
            IssuedAgentTokenResponse {
                node_id,
                workspace_id: ctx.ws.workspace_id,
                hostname: normalized_hostname,
                runtime_kind: payload.runtime_kind,
                cluster_id: payload.cluster_id,
                token: raw_token,
                enroll_snippet,
                created_at,
            },
        ),
    ))
}

/// Verified agent authentication metadata returned by [`authenticate_agent_token_with_meta_pg`].
#[derive(Debug, Clone)]
pub struct AuthenticatedAgentToken {
    pub node: AuthenticatedNode,
    pub matched_prev_token: bool,
    pub matched_token_digest: String,
}

/// Authenticates an edge agent bearer token against active `agent_token_hash` or non-expired
/// grace `prev_agent_token_hash` under PostgreSQL workspace RLS using `subtle::ConstantTimeEq`.
#[tracing::instrument(skip(pool, bearer_token))]
pub async fn authenticate_agent_token_with_meta_pg(
    pool: &PgPool,
    bearer_token: &str,
) -> Result<AuthenticatedAgentToken, AppError> {
    let Some((workspace_id, expected_digest)) = parse_agent_token(bearer_token) else {
        let _dummy = Sha256::digest(bearer_token.as_bytes()).ct_eq(&[0u8; 32]);
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid agent authentication token",
        ));
    };
    let digest_hex = hex::encode(expected_digest);

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let row = sqlx::query(
        "SELECT id, workspace_id, hostname, runtime_kind, agent_token_hash, \
                prev_agent_token_hash, prev_token_expires_at \
         FROM nodes \
         WHERE workspace_id = $1 \
           AND (agent_token_hash = $2 OR prev_agent_token_hash = $2)",
    )
    .bind(workspace_id.as_uuid())
    .bind(&digest_hex)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    let Some(row) = row else {
        let _dummy = expected_digest.ct_eq(&[0u8; 32]);
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid agent authentication token",
        ));
    };

    let stored_hash: String = row.try_get("agent_token_hash")?;
    let prev_hash: Option<String> = row.try_get("prev_agent_token_hash")?;
    let prev_expires_at: Option<DateTime<Utc>> = row.try_get("prev_token_expires_at")?;

    let active_match = verify_token_digest_ct(&expected_digest, &stored_hash);
    let prev_match = prev_hash
        .as_deref()
        .is_some_and(|h| verify_token_digest_ct(&expected_digest, h));

    if !active_match && !prev_match {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid agent authentication token",
        ));
    }

    let matched_prev_token = if active_match {
        false
    } else {
        match prev_expires_at {
            Some(exp) if exp > Utc::now() => true,
            _ => {
                return Err(AppError::new(
                    ErrorCode::TokenExpired,
                    "previous agent authentication token expired",
                ));
            }
        }
    };

    let raw_kind: String = row.try_get("runtime_kind")?;
    let runtime_kind = raw_kind.parse::<RuntimeKind>()?;
    Ok(AuthenticatedAgentToken {
        node: AuthenticatedNode {
            node_id: NodeId::from_uuid(row.try_get("id")?),
            workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
            hostname: row.try_get("hostname")?,
            runtime_kind,
        },
        matched_prev_token,
        matched_token_digest: digest_hex,
    })
}

/// Authenticates an edge agent bearer token under PostgreSQL workspace RLS using `subtle::ConstantTimeEq`.
#[tracing::instrument(skip(pool, bearer_token))]
pub async fn authenticate_agent_token_pg(
    pool: &PgPool,
    bearer_token: &str,
) -> Result<AuthenticatedNode, AppError> {
    authenticate_agent_token_with_meta_pg(pool, bearer_token)
        .await
        .map(|res| res.node)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn token_format_parses_and_verifies_constant_time() {
        let raw_uuid = uuid::uuid!("01935a7b-4f10-7000-8000-000000000001");
        let ws = WorkspaceId::from_uuid(raw_uuid);
        let tok = generate_agent_token(ws);
        assert!(tok.starts_with("k8sa_01935a7b-4f10-7000-8000-000000000001_"));
        assert_eq!(tok.len(), 5 + 36 + 1 + 64);

        let (parsed_ws, digest) = parse_agent_token(&tok).unwrap();
        assert_eq!(parsed_ws, ws);

        let stored_hex = hex::encode(digest);
        assert!(verify_token_digest_ct(&digest, &stored_hex));
        let mut tampered = digest;
        tampered[0] ^= 0x01;
        assert!(!verify_token_digest_ct(&tampered, &stored_hex));
        assert!(!verify_token_digest_ct(&digest, "not-valid-hex"));

        assert!(parse_agent_token("invalid_token").is_none());
        assert!(parse_agent_token("k8sa_not-a-uuid_0123").is_none());
        assert!(parse_agent_token(&format!("k8sa_{}_UPPER", ws.as_uuid())).is_none());
    }

    #[test]
    fn derives_tunnel_url_from_public_url_host_header_or_placeholder() {
        let empty = HeaderMap::new();
        assert_eq!(
            derive_tunnel_url(Some("https://cp.example.com:8443/"), &empty).unwrap(),
            "wss://cp.example.com:8443/api/v1/agents/tunnel"
        );
        assert_eq!(
            derive_tunnel_url(Some("http://cp.internal:8080"), &empty).unwrap(),
            "ws://cp.internal:8080/api/v1/agents/tunnel"
        );
        let mut with_host = HeaderMap::new();
        with_host.insert(header::HOST, "ops.lan:8080".parse().unwrap());
        assert_eq!(
            derive_tunnel_url(None, &with_host).unwrap(),
            "wss://ops.lan:8080/api/v1/agents/tunnel"
        );
        assert_eq!(
            derive_tunnel_url(None, &empty).unwrap(),
            "wss://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tunnel"
        );

        // Strict production mode rejects unset PUBLIC_CONTROL_PLANE_URL and plaintext http://
        assert!(derive_tunnel_url_checked(None, &with_host, false).is_err());
        assert!(derive_tunnel_url_checked(None, &empty, false).is_err());
        assert!(derive_tunnel_url_checked(Some("http://cp.internal:8080"), &empty, false).is_err());
        assert_eq!(
            derive_tunnel_url_checked(Some("https://cp.example.com:8443/"), &empty, false).unwrap(),
            "wss://cp.example.com:8443/api/v1/agents/tunnel"
        );
    }

    #[test]
    fn hostname_validation_rejects_empty_traversal_and_unsafe_chars() {
        assert_eq!(
            validate_hostname(" edge-node-01.lan ").unwrap(),
            "edge-node-01.lan"
        );
        for bad in [
            "",
            "   ",
            "../evil",
            "-leading",
            "trailing-",
            "has space",
            "a;rm",
        ] {
            assert!(validate_hostname(bad).is_err(), "expected error for {bad}");
        }
    }
}
