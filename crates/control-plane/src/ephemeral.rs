//! Single-use short-lived token store backed by PostgreSQL 16 `UNLOGGED ephemeral_tokens`.

use core::fmt;
use std::time::Duration;

use common::{DomainError, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::error::AppError;

/// Distinct single-use ephemeral token domains enforcing cross-kind rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EphemeralTokenKind {
    StepUp,
    WsTicket,
    OidcState,
    DbRestoreBinding,
}

impl EphemeralTokenKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StepUp => "step_up",
            Self::WsTicket => "ws_ticket",
            Self::OidcState => "oidc_state",
            Self::DbRestoreBinding => "db_restore_binding",
        }
    }
}

/// Principal, workspace, and scope payload attached to a single-use token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralTokenPayload {
    pub kind: EphemeralTokenKind,
    pub user_id: UserId,
    pub workspace_id: WorkspaceId,
    pub session_id: Uuid,
    pub metadata: serde_json::Value,
}

impl EphemeralTokenPayload {
    pub fn step_up(user_id: UserId, workspace_id: WorkspaceId, session_id: Uuid) -> Self {
        Self::step_up_with_binding(user_id, workspace_id, session_id, None)
    }

    pub fn step_up_with_binding(
        user_id: UserId,
        workspace_id: WorkspaceId,
        session_id: Uuid,
        binding_sha256: Option<String>,
    ) -> Self {
        let metadata = match binding_sha256 {
            Some(digest) => serde_json::json!({ "binding_sha256": digest }),
            None => serde_json::Value::Null,
        };
        Self {
            kind: EphemeralTokenKind::StepUp,
            user_id,
            workspace_id,
            session_id,
            metadata,
        }
    }

    pub fn ws_ticket(
        user_id: UserId,
        workspace_id: WorkspaceId,
        session_id: Uuid,
        metadata: serde_json::Value,
    ) -> Self {
        Self {
            kind: EphemeralTokenKind::WsTicket,
            user_id,
            workspace_id,
            session_id,
            metadata,
        }
    }

    pub fn oidc_state(
        provider: &str,
        code_verifier: &str,
        nonce: &str,
        redirect_uri: &str,
    ) -> Self {
        Self::oidc_state_with_mode(provider, code_verifier, nonce, redirect_uri, false, "/")
    }

    pub fn oidc_state_with_mode(
        provider: &str,
        code_verifier: &str,
        nonce: &str,
        redirect_uri: &str,
        browser_mode: bool,
        return_to: &str,
    ) -> Self {
        Self {
            kind: EphemeralTokenKind::OidcState,
            user_id: UserId::from_uuid(Uuid::nil()),
            workspace_id: WorkspaceId::from_uuid(Uuid::nil()),
            session_id: Uuid::nil(),
            metadata: serde_json::json!({
                "provider": provider,
                "code_verifier": code_verifier,
                "nonce": nonce,
                "redirect_uri": redirect_uri,
                "browser_mode": browser_mode,
                "return_to": return_to,
            }),
        }
    }
}

fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn validate_insert_args(raw_token: &str, ttl: Duration) -> Result<f64, DomainError> {
    if raw_token.trim().is_empty() {
        return Err(DomainError::InvalidInput(
            "ephemeral token must not be empty".to_owned(),
        ));
    }
    let ttl_secs = ttl.as_secs_f64();
    if ttl_secs <= 0.0 || !ttl_secs.is_finite() {
        return Err(DomainError::InvalidInput(
            "ephemeral token TTL must be positive".to_owned(),
        ));
    }
    Ok(ttl_secs)
}

/// Atomic single-use ephemeral token store backed by PostgreSQL 16 `UNLOGGED ephemeral_tokens`.
pub struct EphemeralTokenStore {
    pool: PgPool,
}

impl fmt::Debug for EphemeralTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralTokenStore")
            .field("backed_by_pg", &true)
            .field("tokens", &"[REDACTED]")
            .finish()
    }
}

impl EphemeralTokenStore {
    /// Creates a PostgreSQL-backed store using the `UNLOGGED ephemeral_tokens` table.
    pub fn with_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Creates a PostgreSQL-backed store using the `UNLOGGED ephemeral_tokens` table.
    pub fn new(pool: PgPool) -> Self {
        Self::with_pool(pool)
    }

    /// Inserts a SHA-256-hashed single-use token with bounded `ttl`.
    pub async fn insert_async(
        &self,
        token: impl AsRef<str>,
        payload: EphemeralTokenPayload,
        ttl: Duration,
    ) -> Result<(), DomainError> {
        let raw_token = token.as_ref();
        let ttl_secs = validate_insert_args(raw_token, ttl)?;
        let digest = token_digest(raw_token);
        sqlx::query(
            "INSERT INTO ephemeral_tokens (token_hash, kind, payload, expires_at) \
             VALUES ($1, $2, $3, now() + make_interval(secs => $4)) \
             ON CONFLICT (token_hash) DO UPDATE \
             SET kind = EXCLUDED.kind, payload = EXCLUDED.payload, expires_at = EXCLUDED.expires_at",
        )
        .bind(&digest[..])
        .bind(payload.kind.as_str())
        .bind(sqlx::types::Json(&payload))
        .bind(ttl_secs)
        .execute(&self.pool)
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "failed to insert ephemeral token into PostgreSQL");
            DomainError::Internal("ephemeral token store failure".to_owned())
        })?;
        Ok(())
    }

    /// Atomically consumes a token once if present, unexpired, and matching `expected_kind`.
    pub async fn consume_async(
        &self,
        token: &str,
        expected_kind: EphemeralTokenKind,
    ) -> Option<EphemeralTokenPayload> {
        if token.trim().is_empty() {
            return None;
        }
        let digest = token_digest(token);
        let row = sqlx::query(
            "DELETE FROM ephemeral_tokens \
             WHERE token_hash = $1 AND kind = $2 AND expires_at > now() \
             RETURNING payload",
        )
        .bind(&digest[..])
        .bind(expected_kind.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "failed to consume ephemeral token from PostgreSQL");
            err
        })
        .ok()??;
        row.try_get::<sqlx::types::Json<EphemeralTokenPayload>, _>("payload")
            .ok()
            .map(|j| j.0)
    }

    /// Atomically consumes a token once inside an existing PostgreSQL transaction so consumption
    /// participates in the caller's ACID rollback and never acquires a second pool connection.
    pub async fn consume_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        token: &str,
        expected_kind: EphemeralTokenKind,
    ) -> Option<EphemeralTokenPayload> {
        let _ = &self.pool;
        if token.trim().is_empty() {
            return None;
        }
        let digest = token_digest(token);
        let row = sqlx::query(
            "DELETE FROM ephemeral_tokens \
             WHERE token_hash = $1 AND kind = $2 AND expires_at > now() \
             RETURNING payload",
        )
        .bind(&digest[..])
        .bind(expected_kind.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "failed to consume ephemeral token in transaction");
            err
        })
        .ok()??;
        row.try_get::<sqlx::types::Json<EphemeralTokenPayload>, _>("payload")
            .ok()
            .map(|j| j.0)
    }

    /// Inspects an unexpired token matching `expected_kind` without consuming it.
    pub async fn peek_async(
        &self,
        token: &str,
        expected_kind: EphemeralTokenKind,
    ) -> Option<EphemeralTokenPayload> {
        if token.trim().is_empty() {
            return None;
        }
        let digest = token_digest(token);
        let row = sqlx::query(
            "SELECT payload FROM ephemeral_tokens \
             WHERE token_hash = $1 AND kind = $2 AND expires_at > now()",
        )
        .bind(&digest[..])
        .bind(expected_kind.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(|err| {
            tracing::error!(error = ?err, "failed to peek ephemeral token from PostgreSQL");
            err
        })
        .ok()??;
        row.try_get::<sqlx::types::Json<EphemeralTokenPayload>, _>("payload")
            .ok()
            .map(|j| j.0)
    }

    /// Returns count of currently unexpired ephemeral tokens (for `/metrics`).
    pub async fn active_len_async(&self) -> usize {
        let cnt: Option<i64> =
            sqlx::query_scalar("SELECT COUNT(*) FROM ephemeral_tokens WHERE expires_at > now()")
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();
        cnt.and_then(|v| usize::try_from(v).ok()).unwrap_or(0)
    }
}

const K8S_RESCUE_LEASE_KIND: &str = "k8s_rescue_lease";

/// Atomically acquires or takes over an expired node lease in `ephemeral_tokens` using CAS.
/// Returns `Ok(true)` if `owner_id` holds the lease, or `Ok(false)` if an unexpired peer lease exists.
pub async fn try_acquire_lease_async(
    pool: &PgPool,
    key: &str,
    owner_id: Uuid,
    ttl: Duration,
) -> Result<bool, AppError> {
    let ttl_secs = validate_insert_args(key, ttl)?;
    let digest = token_digest(key);
    let payload = serde_json::json!({ "owner_id": owner_id });
    let row = sqlx::query(
        "INSERT INTO ephemeral_tokens (token_hash, kind, payload, expires_at) \
         VALUES ($1, $2, $3, now() + make_interval(secs => $4)) \
         ON CONFLICT (token_hash) DO UPDATE \
             SET payload = EXCLUDED.payload, \
                 expires_at = EXCLUDED.expires_at \
             WHERE ephemeral_tokens.kind = $2 \
               AND ephemeral_tokens.expires_at <= now() \
         RETURNING token_hash",
    )
    .bind(&digest[..])
    .bind(K8S_RESCUE_LEASE_KIND)
    .bind(sqlx::types::Json(payload))
    .bind(ttl_secs)
    .fetch_optional(pool)
    .await?;
    Ok(row.is_some())
}

/// Releases a node lease ONLY when `owner_id` matches the stored owner (fenced delete).
pub async fn release_lease_async(pool: &PgPool, key: &str, owner_id: Uuid) -> Result<(), AppError> {
    if key.trim().is_empty() {
        return Err(
            DomainError::InvalidInput("ephemeral lease key must not be empty".to_owned()).into(),
        );
    }
    let digest = token_digest(key);
    sqlx::query(
        "DELETE FROM ephemeral_tokens \
         WHERE token_hash = $1 AND kind = $2 AND payload->>'owner_id' = $3",
    )
    .bind(&digest[..])
    .bind(K8S_RESCUE_LEASE_KIND)
    .bind(owner_id.to_string())
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_token_digest_and_insert_arg_validation() {
        assert_eq!(token_digest("ws-1"), token_digest("ws-1"));
        assert_ne!(token_digest("ws-1"), token_digest("ws-2"));

        assert!(matches!(
            validate_insert_args("", Duration::from_secs(10)),
            Err(DomainError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_insert_args("   \t", Duration::from_secs(10)),
            Err(DomainError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_insert_args("tok-zero", Duration::ZERO),
            Err(DomainError::InvalidInput(_))
        ));
        assert_eq!(
            validate_insert_args("tok-ok", Duration::from_secs(30)).unwrap(),
            30.0
        );

        let payload =
            EphemeralTokenPayload::step_up(UserId::new_v4(), WorkspaceId::new_v4(), Uuid::new_v4());
        let roundtrip: EphemeralTokenPayload =
            serde_json::from_value(serde_json::to_value(&payload).unwrap()).unwrap();
        assert_eq!(roundtrip, payload);
        assert_eq!(payload.kind, EphemeralTokenKind::StepUp);

        let oidc_default = EphemeralTokenPayload::oidc_state(
            "corp",
            "verifier-1",
            "nonce-1",
            "https://cp.example.com/callback",
        );
        assert_eq!(oidc_default.metadata["browser_mode"], false);
        assert_eq!(oidc_default.metadata["return_to"], "/");

        let oidc_browser = EphemeralTokenPayload::oidc_state_with_mode(
            "corp",
            "verifier-2",
            "nonce-2",
            "https://cp.example.com/callback",
            true,
            "/hosts",
        );
        assert_eq!(oidc_browser.metadata["browser_mode"], true);
        assert_eq!(oidc_browser.metadata["return_to"], "/hosts");
    }
}
