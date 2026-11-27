//! Single-use short-lived token store backed by PostgreSQL 16 `UNLOGGED ephemeral_tokens`.

use core::fmt;
#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;
use std::time::Duration;
#[cfg(any(test, feature = "test-support"))]
use std::time::Instant;

use common::{DomainError, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[cfg(any(test, feature = "test-support"))]
const MAX_EPHEMERAL_TOKENS: usize = 16_384;

/// Distinct single-use ephemeral token domains enforcing cross-kind rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EphemeralTokenKind {
    StepUp,
    WsTicket,
    OidcState,
}

impl EphemeralTokenKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StepUp => "step_up",
            Self::WsTicket => "ws_ticket",
            Self::OidcState => "oidc_state",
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
            }),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
struct MemoryEntry {
    payload: EphemeralTokenPayload,
    expires_at: Instant,
}

fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Atomic single-use ephemeral token store (`ephemeral_tokens` PG `UNLOGGED` table in production).
pub struct EphemeralTokenStore {
    pool: Option<PgPool>,
    #[cfg(any(test, feature = "test-support"))]
    entries: Mutex<HashMap<[u8; 32], MemoryEntry>>,
}

impl fmt::Debug for EphemeralTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut dbg = f.debug_struct("EphemeralTokenStore");
        dbg.field("backed_by_pg", &self.pool.is_some())
            .field("tokens", &"[REDACTED]");
        #[cfg(any(test, feature = "test-support"))]
        if self.pool.is_none() {
            let count = self.entries.lock().map_or(0, |g| g.len());
            dbg.field("entry_count", &count);
        }
        dbg.finish()
    }
}

impl EphemeralTokenStore {
    /// Creates a PostgreSQL-backed store using the `UNLOGGED ephemeral_tokens` table.
    pub fn with_pool(pool: PgPool) -> Self {
        Self {
            pool: Some(pool),
            #[cfg(any(test, feature = "test-support"))]
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Test-only in-memory token store for unit/router tests without PostgreSQL.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new() -> Self {
        Self {
            pool: None,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Inserts a SHA-256-hashed single-use token with bounded `ttl`.
    pub async fn insert_async(
        &self,
        token: impl AsRef<str>,
        payload: EphemeralTokenPayload,
        ttl: Duration,
    ) -> Result<(), DomainError> {
        let raw_token = token.as_ref();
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

        if let Some(ref pool) = self.pool {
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
            .execute(pool)
            .await
            .map_err(|err| {
                tracing::error!(error = ?err, "failed to insert ephemeral token into PostgreSQL");
                DomainError::Internal("ephemeral token store failure".to_owned())
            })?;
            return Ok(());
        }

        #[cfg(any(test, feature = "test-support"))]
        {
            self.insert_at(raw_token, payload, ttl, Instant::now())
        }
        #[cfg(not(any(test, feature = "test-support")))]
        Err(DomainError::Internal(
            "ephemeral token store requires PostgreSQL pool".to_owned(),
        ))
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
        if let Some(ref pool) = self.pool {
            let digest = token_digest(token);
            let row = sqlx::query(
                "DELETE FROM ephemeral_tokens \
                 WHERE token_hash = $1 AND kind = $2 AND expires_at > now() \
                 RETURNING payload",
            )
            .bind(&digest[..])
            .bind(expected_kind.as_str())
            .fetch_optional(pool)
            .await
            .map_err(|err| {
                tracing::error!(error = ?err, "failed to consume ephemeral token from PostgreSQL");
                err
            })
            .ok()??;
            return row
                .try_get::<sqlx::types::Json<EphemeralTokenPayload>, _>("payload")
                .ok()
                .map(|j| j.0);
        }

        #[cfg(any(test, feature = "test-support"))]
        {
            self.consume_at(token, expected_kind, Instant::now())
        }
        #[cfg(not(any(test, feature = "test-support")))]
        None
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
        if let Some(ref pool) = self.pool {
            let digest = token_digest(token);
            let row = sqlx::query(
                "SELECT payload FROM ephemeral_tokens \
                 WHERE token_hash = $1 AND kind = $2 AND expires_at > now()",
            )
            .bind(&digest[..])
            .bind(expected_kind.as_str())
            .fetch_optional(pool)
            .await
            .map_err(|err| {
                tracing::error!(error = ?err, "failed to peek ephemeral token from PostgreSQL");
                err
            })
            .ok()??;
            return row
                .try_get::<sqlx::types::Json<EphemeralTokenPayload>, _>("payload")
                .ok()
                .map(|j| j.0);
        }

        #[cfg(any(test, feature = "test-support"))]
        {
            self.peek_at(token, expected_kind, Instant::now())
        }
        #[cfg(not(any(test, feature = "test-support")))]
        None
    }

    /// Returns count of currently unexpired ephemeral tokens (for `/metrics`).
    pub async fn active_len_async(&self) -> usize {
        if let Some(ref pool) = self.pool {
            let cnt: Option<i64> = sqlx::query_scalar(
                "SELECT COUNT(*) FROM ephemeral_tokens WHERE expires_at > now()",
            )
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            return cnt.and_then(|v| usize::try_from(v).ok()).unwrap_or(0);
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.active_len()
        }
        #[cfg(not(any(test, feature = "test-support")))]
        0
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn insert(
        &self,
        token: impl AsRef<str>,
        payload: EphemeralTokenPayload,
        ttl: Duration,
    ) -> Result<(), DomainError> {
        self.insert_at(token, payload, ttl, Instant::now())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn insert_at(
        &self,
        token: impl AsRef<str>,
        payload: EphemeralTokenPayload,
        ttl: Duration,
        now: Instant,
    ) -> Result<(), DomainError> {
        let raw_token = token.as_ref();
        if raw_token.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "ephemeral token must not be empty".to_owned(),
            ));
        }
        let expires_at = now.checked_add(ttl).ok_or_else(|| {
            DomainError::InvalidInput("ephemeral token TTL overflows Instant".to_owned())
        })?;
        let digest = token_digest(raw_token);

        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_EPHEMERAL_TOKENS {
            guard.retain(|_, entry| entry.expires_at > now);
            if guard.len() >= MAX_EPHEMERAL_TOKENS {
                return Err(DomainError::RateLimited);
            }
        }
        guard.insert(
            digest,
            MemoryEntry {
                payload,
                expires_at,
            },
        );
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn consume(
        &self,
        token: &str,
        expected_kind: EphemeralTokenKind,
    ) -> Option<EphemeralTokenPayload> {
        self.consume_at(token, expected_kind, Instant::now())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn consume_at(
        &self,
        token: &str,
        expected_kind: EphemeralTokenKind,
        now: Instant,
    ) -> Option<EphemeralTokenPayload> {
        if token.trim().is_empty() {
            return None;
        }
        let digest = token_digest(token);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (expired, kind_matches) = {
            let entry = guard.get(&digest)?;
            (entry.expires_at <= now, entry.payload.kind == expected_kind)
        };
        if expired {
            guard.remove(&digest);
            return None;
        }
        if !kind_matches {
            return None;
        }
        guard.remove(&digest).map(|entry| entry.payload)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn peek_at(
        &self,
        token: &str,
        expected_kind: EphemeralTokenKind,
        now: Instant,
    ) -> Option<EphemeralTokenPayload> {
        if token.trim().is_empty() {
            return None;
        }
        let digest = token_digest(token);
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = guard.get(&digest)?;
        if entry.expires_at <= now || entry.payload.kind != expected_kind {
            return None;
        }
        Some(entry.payload.clone())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn active_len(&self) -> usize {
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, entry| entry.expires_at > now);
        guard.len()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for EphemeralTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn ephemeral_token_redaction_and_counts() {
        let store = EphemeralTokenStore::new();
        let payload = EphemeralTokenPayload::ws_ticket(
            UserId::new_v4(),
            WorkspaceId::new_v4(),
            Uuid::new_v4(),
            serde_json::json!({ "scope": "logs" }),
        );
        store
            .insert("ws-1", payload, Duration::from_secs(30))
            .unwrap();
        let debug = format!("{store:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("entry_count: 1"));
        assert!(!debug.contains("ws-1"));
        assert_eq!(store.active_len(), 1);
        assert!(
            store
                .consume("ws-1", EphemeralTokenKind::WsTicket)
                .is_some()
        );
        assert_eq!(store.active_len(), 0);
    }

    #[tokio::test]
    async fn ephemeral_token_store_enforces_single_use_kind_and_ttl() {
        let store = Arc::new(EphemeralTokenStore::new());
        let payload =
            EphemeralTokenPayload::step_up(UserId::new_v4(), WorkspaceId::new_v4(), Uuid::new_v4());
        store
            .insert("tok-1", payload.clone(), Duration::from_secs(30))
            .unwrap();
        assert!(
            store
                .consume("tok-1", EphemeralTokenKind::WsTicket)
                .is_none()
        );

        assert_eq!(
            store
                .peek_at("tok-1", EphemeralTokenKind::StepUp, Instant::now())
                .as_ref(),
            Some(&payload)
        );

        let (s1, s2) = (store.clone(), store.clone());
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { s1.consume("tok-1", EphemeralTokenKind::StepUp) }),
            tokio::spawn(async move { s2.consume("tok-1", EphemeralTokenKind::StepUp) }),
        );
        let winners: Vec<_> = [r1.unwrap(), r2.unwrap()].into_iter().flatten().collect();
        assert_eq!(winners, vec![payload.clone()]);

        let t0 = Instant::now();
        store
            .insert_at("tok-exp", payload, Duration::from_secs(30), t0)
            .unwrap();
        assert!(
            store
                .consume_at(
                    "tok-exp",
                    EphemeralTokenKind::StepUp,
                    t0 + Duration::from_secs(31)
                )
                .is_none()
        );
    }

    #[test]
    fn ephemeral_store_rejects_empty_tokens_and_ttl_overflow() {
        let store = EphemeralTokenStore::new();
        let t0 = Instant::now();
        let payload = EphemeralTokenPayload::ws_ticket(
            UserId::new_v4(),
            WorkspaceId::new_v4(),
            Uuid::new_v4(),
            serde_json::json!({}),
        );

        assert!(matches!(
            store.insert_at("", payload.clone(), Duration::from_secs(10), t0),
            Err(DomainError::InvalidInput(_))
        ));
        assert!(matches!(
            store.insert_at("   \t", payload.clone(), Duration::from_secs(10), t0),
            Err(DomainError::InvalidInput(_))
        ));
        assert!(matches!(
            store.insert_at("tok-overflow", payload, Duration::MAX, t0),
            Err(DomainError::InvalidInput(_))
        ));
        assert!(store.consume("   ", EphemeralTokenKind::WsTicket).is_none());
        assert_eq!(store.active_len(), 0);
    }
}
