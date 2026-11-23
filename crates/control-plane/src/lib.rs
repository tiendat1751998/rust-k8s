//! Core `control-plane` HTTP kernel, database runtime, configuration, error mapping, and cross-module state.

#![forbid(unsafe_code)]

pub mod alerts;
pub mod auth;
pub mod automation;
pub mod backups;
pub mod config;
pub mod db;
pub mod error;
pub mod http;
pub mod inventory;
pub mod logs;
pub mod spa;
pub mod telemetry;
pub mod terminal_relay;
pub mod workloads;

use core::fmt;
use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{DomainError, IncidentId, NodeId, RuleId, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use config::{AppConfig, MasterEncryptionKey};
pub use error::AppError;
pub use http::probes::{ReadinessChecks, ReadinessSnapshot};
pub use http::{build_router, build_router_with};
pub use inventory::TunnelHub;
pub use telemetry::TelemetryIngestBuffer;

const MAX_EPHEMERAL_TOKENS: usize = 16_384;
const EVENT_BUS_CAPACITY: usize = 256;

/// Returns the service metadata tuple used during bootstrap diagnostics.
pub fn service_info() -> (&'static str, &'static str) {
    ("control-plane", env!("CARGO_PKG_VERSION"))
}

/// Discriminator separating `X-Step-Up-Token` values from WebSocket upgrade tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EphemeralTokenKind {
    StepUp,
    WsTicket,
}

/// Metadata bound to a TTL-bounded single-use ephemeral token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralTokenPayload {
    pub kind: EphemeralTokenKind,
    pub user_id: UserId,
    pub workspace_id: WorkspaceId,
    pub session_id: Uuid,
    pub metadata: serde_json::Value,
}

impl EphemeralTokenPayload {
    pub fn step_up(user_id: UserId, workspace_id: WorkspaceId, session_id: Uuid) -> Self {
        Self {
            kind: EphemeralTokenKind::StepUp,
            user_id,
            workspace_id,
            session_id,
            metadata: serde_json::Value::Null,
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
}

#[derive(Debug, Clone)]
struct EphemeralEntry {
    payload: EphemeralTokenPayload,
    expires_at: Instant,
}

fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// TTL-bounded atomic single-use store for `T004` `ws-ticket` and `30s` step-up tokens.
#[derive(Default)]
pub struct EphemeralTokenStore {
    entries: Mutex<HashMap<[u8; 32], EphemeralEntry>>,
}

impl fmt::Debug for EphemeralTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entry_count = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        f.debug_struct("EphemeralTokenStore")
            .field("entries", &"[REDACTED]")
            .field("entry_count", &entry_count)
            .finish()
    }
}

impl EphemeralTokenStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Inserts a token with the given TTL, pruning expired entries if the store reaches capacity.
    pub fn insert(
        &self,
        token: impl AsRef<str>,
        payload: EphemeralTokenPayload,
        ttl: Duration,
    ) -> Result<(), DomainError> {
        self.insert_at(token, payload, ttl, Instant::now())
    }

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
            EphemeralEntry {
                payload,
                expires_at,
            },
        );
        Ok(())
    }

    /// Atomically consumes a token once if present, unexpired, and matching `expected_kind`.
    pub fn consume(
        &self,
        token: &str,
        expected_kind: EphemeralTokenKind,
    ) -> Option<EphemeralTokenPayload> {
        self.consume_at(token, expected_kind, Instant::now())
    }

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

/// Severity levels emitted with incident lifecycle events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for AlertSeverity {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "critical" => Ok(Self::Critical),
            other => Err(DomainError::InvalidInput(format!(
                "invalid alert severity '{other}'; expected info, warning, or critical"
            ))),
        }
    }
}

/// Payload emitted when `alerts` opens a new deduplicated incident row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentEventPayload {
    pub workspace_id: WorkspaceId,
    pub incident_id: IncidentId,
    pub rule_id: RuleId,
    pub node_id: Option<NodeId>,
    pub severity: AlertSeverity,
    pub fingerprint: String,
}

/// Internal broadcast bus events connecting `inventory`/`alerts` (`T005`/`T010`) to `automation` (`T012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemEvent {
    IncidentFired(IncidentEventPayload),
    IncidentResolved {
        workspace_id: WorkspaceId,
        incident_id: IncidentId,
    },
    NodeOnline {
        workspace_id: WorkspaceId,
        node_id: NodeId,
    },
    NodeOffline {
        workspace_id: WorkspaceId,
        node_id: NodeId,
    },
}

/// Shared application state cloned cheaply across Axum handlers and background workers.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<AppConfig>,
    pub readiness: watch::Receiver<ReadinessSnapshot>,
    pub tunnel_liveness: Arc<AtomicBool>,
    pub tunnel_hub: Arc<TunnelHub>,
    pub ephemeral_tokens: Arc<EphemeralTokenStore>,
    pub event_tx: broadcast::Sender<SystemEvent>,
    pub telemetry_ingest: TelemetryIngestBuffer,
    pub shutdown: CancellationToken,
}

impl AppState {
    pub fn new(
        pool: PgPool,
        config: Arc<AppConfig>,
        readiness: watch::Receiver<ReadinessSnapshot>,
        tunnel_liveness: Arc<AtomicBool>,
        shutdown: CancellationToken,
    ) -> Self {
        let (event_tx, _rx) = broadcast::channel(EVENT_BUS_CAPACITY);
        Self {
            pool,
            config,
            readiness,
            tunnel_liveness,
            tunnel_hub: Arc::new(TunnelHub::new()),
            ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
            event_tx,
            telemetry_ingest: TelemetryIngestBuffer::new(),
            shutdown,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn links_common_default_workspace_and_tracks_active_tokens() {
        let (service, version) = service_info();
        assert_eq!(service, "control-plane");
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            WorkspaceId::default_workspace().to_string(),
            "00000000-0000-0000-0000-000000000001"
        );

        let store = EphemeralTokenStore::new();
        let payload = EphemeralTokenPayload::ws_ticket(
            UserId::new_v4(),
            WorkspaceId::default_workspace(),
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
        let payload = EphemeralTokenPayload::step_up(
            UserId::new_v4(),
            WorkspaceId::default_workspace(),
            Uuid::new_v4(),
        );
        store
            .insert("tok-1", payload.clone(), Duration::from_secs(30))
            .unwrap();
        assert!(
            store
                .consume("tok-1", EphemeralTokenKind::WsTicket)
                .is_none()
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
            WorkspaceId::default_workspace(),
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
