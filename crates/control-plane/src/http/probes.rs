//! Lock-free `/healthz`, `/readyz`, `/metrics` handlers and `10s` background readiness probe.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::ErrorCode;
use serde::Serialize;
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::AppState;
use crate::error::AppError;
use crate::observability::LatencyHistogram;

#[cfg(any(test, feature = "test-support"))]
pub const PROBE_INTERVAL: Duration = Duration::from_secs(10);
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub fn readiness_stale_threshold(interval: Duration) -> chrono::Duration {
    let secs = interval.as_secs().saturating_mul(3).max(30);
    chrono::Duration::seconds(i64::try_from(secs).unwrap_or(i64::MAX))
}

/// Component readiness statuses published by the `10s` background probe loop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReadinessChecks {
    pub postgres: &'static str,
    pub tunnel_hub: &'static str,
}

/// Immutable snapshot read lock-free by `GET /readyz`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReadinessSnapshot {
    pub status: &'static str,
    pub checks: ReadinessChecks,
    pub checked_at: DateTime<Utc>,
    pub stale: bool,
}

impl ReadinessSnapshot {
    /// Initial not-ready snapshot emitted before the first background probe completes.
    pub fn initial() -> Self {
        Self {
            status: "not_ready",
            checks: ReadinessChecks {
                postgres: "unknown",
                tunnel_hub: "unknown",
            },
            checked_at: Utc::now(),
            stale: false,
        }
    }
}

/// Fixed bounded rejection reason labels for `control_plane_gitops_webhook_rejected_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum GitopsRejectReason {
    RateLimited = 0,
    TimestampInvalid = 1,
    TimestampSkew = 2,
    MissingSignature = 3,
    InvalidSignature = 4,
    Replay = 5,
    DisabledOrMissing = 6,
}

impl GitopsRejectReason {
    const ALL: [Self; 7] = [
        Self::RateLimited,
        Self::TimestampInvalid,
        Self::TimestampSkew,
        Self::MissingSignature,
        Self::InvalidSignature,
        Self::Replay,
        Self::DisabledOrMissing,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::TimestampInvalid => "timestamp_invalid",
            Self::TimestampSkew => "timestamp_skew",
            Self::MissingSignature => "missing_signature",
            Self::InvalidSignature => "invalid_signature",
            Self::Replay => "replay",
            Self::DisabledOrMissing => "disabled_or_missing",
        }
    }
}

/// Fixed bounded outcome labels for `control_plane_git_hub_webhooks_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum GitHubWebhookOutcome {
    Received = 0,
    Matched = 1,
    DeployQueued = 2,
    ApprovalPending = 3,
    Ignored = 4,
    Duplicate = 5,
    Failed = 6,
    Rejected = 7,
}

impl GitHubWebhookOutcome {
    const ALL: [Self; 8] = [
        Self::Received,
        Self::Matched,
        Self::DeployQueued,
        Self::ApprovalPending,
        Self::Ignored,
        Self::Duplicate,
        Self::Failed,
        Self::Rejected,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Matched => "matched",
            Self::DeployQueued => "deploy_queued",
            Self::ApprovalPending => "approval_pending",
            Self::Ignored => "ignored",
            Self::Duplicate => "duplicate",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
        }
    }
}

/// Lock-free atomic HTTP request and error counters exposed on `GET /metrics`.
#[derive(Debug)]
pub struct HttpMetrics {
    requests_total: AtomicU64,
    errors_5xx_total: AtomicU64,
    gitops_rejected_total: [AtomicU64; 7],
    git_hub_upstream_requests_total: AtomicU64,
    git_hub_upstream_errors_total: AtomicU64,
    git_hub_webhooks_total: [AtomicU64; 8],
    latency: LatencyHistogram,
    started_at: Instant,
}

impl HttpMetrics {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            errors_5xx_total: AtomicU64::new(0),
            gitops_rejected_total: std::array::from_fn(|_| AtomicU64::new(0)),
            git_hub_upstream_requests_total: AtomicU64::new(0),
            git_hub_upstream_errors_total: AtomicU64::new(0),
            git_hub_webhooks_total: std::array::from_fn(|_| AtomicU64::new(0)),
            latency: LatencyHistogram::new(),
            started_at: Instant::now(),
        }
    }

    pub fn record_git_hub_upstream_request(&self, is_error: bool) {
        self.git_hub_upstream_requests_total
            .fetch_add(1, Ordering::Relaxed);
        if is_error {
            self.git_hub_upstream_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_git_hub_webhook(&self, outcome: GitHubWebhookOutcome) {
        self.git_hub_webhooks_total[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_gitops_webhook_rejected(&self, reason: GitopsRejectReason) {
        self.gitops_rejected_total[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn gitops_webhook_rejected_total(&self, reason: GitopsRejectReason) -> u64 {
        self.gitops_rejected_total[reason as usize].load(Ordering::Relaxed)
    }

    pub fn record_response(&self, status: StatusCode) {
        self.record_response_with_latency(status, Duration::ZERO);
    }

    pub fn record_response_with_latency(&self, status: StatusCode, elapsed: Duration) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        if status.is_server_error() {
            self.errors_5xx_total.fetch_add(1, Ordering::Relaxed);
        }
        self.latency.observe(elapsed);
    }

    pub fn requests_total(&self) -> u64 {
        self.requests_total.load(Ordering::Relaxed)
    }

    pub fn errors_5xx_total(&self) -> u64 {
        self.errors_5xx_total.load(Ordering::Relaxed)
    }

    pub fn latency(&self) -> &LatencyHistogram {
        &self.latency
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}

impl Default for HttpMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Serialize)]
struct HealthzPayload {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

/// Pure in-memory process liveness check (`< 1 ms`, zero DB/network/mutex calls).
pub async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(HealthzPayload {
            status: "ok",
            service: "control-plane",
            version: env!("CARGO_PKG_VERSION"),
        }),
    )
}

/// Evaluates a readiness snapshot against probe interval staleness, draining, and tunnel state.
pub fn evaluate_readyz_snapshot(
    mut snapshot: ReadinessSnapshot,
    probe_interval: Duration,
    draining: bool,
    tunnel_ok: bool,
    now: DateTime<Utc>,
) -> (StatusCode, ReadinessSnapshot) {
    let age = now - snapshot.checked_at;
    let stale = age > readiness_stale_threshold(probe_interval);
    let ready = !draining && tunnel_ok && snapshot.checks.postgres == "ok" && !stale;

    snapshot.stale = stale;
    if !tunnel_ok {
        snapshot.checks.tunnel_hub = "not_ready";
    }
    snapshot.status = if ready { "ready" } else { "not_ready" };

    let status_code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status_code, snapshot)
}

/// Lock-free readiness check reading the `10s` background snapshot over `watch::Receiver`.
pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let snapshot = state.readiness.borrow().clone();
    let draining = state.draining.load(Ordering::Acquire);
    let tunnel_ok = state.tunnel_liveness.load(Ordering::Acquire);
    let (status_code, snapshot) = evaluate_readyz_snapshot(
        snapshot,
        state.config.timings.readiness_probe_interval,
        draining,
        tunnel_ok,
        Utc::now(),
    );
    (status_code, Json(snapshot))
}

/// Prometheus text exposition endpoint (`text/plain; version=0.0.4`), fail-closed behind bearer token.
pub async fn metrics(
    State(state): State<AppState>,
    Extension(metrics): Extension<Arc<HttpMetrics>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !state.config.metrics_public_allow {
        let Some(expected) = state.config.metrics_scrape_token() else {
            return AppError::new(
                ErrorCode::Unauthorized,
                "metrics endpoint requires METRICS_SCRAPE_TOKEN",
            )
            .into_response();
        };
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if provided.is_empty() || !bool::from(provided.as_bytes().ct_eq(expected.as_bytes())) {
            return AppError::new(ErrorCode::Unauthorized, "invalid metrics bearer token")
                .into_response();
        }
    }
    let snapshot = state.readiness.borrow().clone();
    let stale = (Utc::now() - snapshot.checked_at)
        > readiness_stale_threshold(state.config.timings.readiness_probe_interval);
    let postgres_up = u8::from(snapshot.checks.postgres == "ok");
    let tunnel_up = u8::from(state.tunnel_liveness.load(Ordering::Relaxed));
    let draining = state.draining.load(Ordering::Acquire);
    let ready = u8::from(!draining && tunnel_up == 1 && postgres_up == 1 && !stale);
    let requests_total = metrics.requests_total();
    let errors_5xx_total = metrics.errors_5xx_total();
    let uptime_secs = metrics.uptime_seconds();
    let ephemeral_active = state.ephemeral_tokens.active_len_async().await;
    let tunnel_agents_connected = state.tunnel_hub.connected_count();
    let tunnel_rpc_requests_total = state.tunnel_hub.rpc_requests_total();
    let tunnel_rpc_timeouts_total = state.tunnel_hub.rpc_timeouts_total();
    let pool_size = state.pool.size();
    let pool_idle = state.pool.num_idle();
    let ingest_dropped_total = state.telemetry_ingest.dropped_samples_total();
    let otel_pg_dropped_total = state.otel_pg_sink.dropped_spans_total();

    let mut body = format!(
        "# HELP control_plane_up Process liveness gauge.\n\
         # TYPE control_plane_up gauge\n\
         control_plane_up 1\n\
         # HELP control_plane_ready Readiness status gauge.\n\
         # TYPE control_plane_ready gauge\n\
         control_plane_ready {ready}\n\
         # HELP control_plane_postgres_up PostgreSQL probe status.\n\
         # TYPE control_plane_postgres_up gauge\n\
         control_plane_postgres_up {postgres_up}\n\
         # HELP control_plane_db_pool_size Total connections currently held by the sqlx pool.\n\
         # TYPE control_plane_db_pool_size gauge\n\
         control_plane_db_pool_size {pool_size}\n\
         # HELP control_plane_db_pool_idle Idle connections currently available in the sqlx pool.\n\
         # TYPE control_plane_db_pool_idle gauge\n\
         control_plane_db_pool_idle {pool_idle}\n\
         # HELP control_plane_tunnel_hub_up Tunnel hub liveness status.\n\
         # TYPE control_plane_tunnel_hub_up gauge\n\
         control_plane_tunnel_hub_up {tunnel_up}\n\
         # HELP control_plane_tunnel_agents_connected Active edge agent WebSocket tunnels.\n\
         # TYPE control_plane_tunnel_agents_connected gauge\n\
         control_plane_tunnel_agents_connected {tunnel_agents_connected}\n\
         # HELP control_plane_tunnel_rpc_requests_total Total RPC and stream requests dispatched over tunnels.\n\
         # TYPE control_plane_tunnel_rpc_requests_total counter\n\
         control_plane_tunnel_rpc_requests_total {tunnel_rpc_requests_total}\n\
         # HELP control_plane_tunnel_rpc_timeouts_total Total timed-out agent RPC requests.\n\
         # TYPE control_plane_tunnel_rpc_timeouts_total counter\n\
         control_plane_tunnel_rpc_timeouts_total {tunnel_rpc_timeouts_total}\n\
         # HELP control_plane_telemetry_ingest_dropped_total Telemetry samples dropped due to bounded ingest channel saturation.\n\
         # TYPE control_plane_telemetry_ingest_dropped_total counter\n\
         control_plane_telemetry_ingest_dropped_total {ingest_dropped_total}\n\
         # HELP control_plane_otel_pg_spans_dropped_total OTel trace spans dropped due to bounded PG sink channel saturation.\n\
         # TYPE control_plane_otel_pg_spans_dropped_total counter\n\
         control_plane_otel_pg_spans_dropped_total {otel_pg_dropped_total}\n\
         # HELP control_plane_http_requests_total Total HTTP requests processed.\n\
         # TYPE control_plane_http_requests_total counter\n\
         control_plane_http_requests_total {requests_total}\n\
         # HELP control_plane_http_errors_5xx_total Total HTTP 5xx responses emitted.\n\
         # TYPE control_plane_http_errors_5xx_total counter\n\
         control_plane_http_errors_5xx_total {errors_5xx_total}\n\
         # HELP control_plane_ephemeral_tokens_active Active single-use step-up/ws tokens.\n\
         # TYPE control_plane_ephemeral_tokens_active gauge\n\
         control_plane_ephemeral_tokens_active {ephemeral_active}\n\
         # HELP control_plane_uptime_seconds Control-plane process uptime in seconds.\n\
         # TYPE control_plane_uptime_seconds gauge\n\
         control_plane_uptime_seconds {uptime_secs}\n"
    );
    body.push_str(
        "# HELP control_plane_gitops_webhook_rejected_total Total rejected GitOps webhook ingestion requests by reason.\n\
         # TYPE control_plane_gitops_webhook_rejected_total counter\n",
    );
    for reason in GitopsRejectReason::ALL {
        let count = state.http_metrics.gitops_webhook_rejected_total(reason);
        body.push_str(&format!(
            "control_plane_gitops_webhook_rejected_total{{reason=\"{}\"}} {count}\n",
            reason.as_label()
        ));
    }
    let gh_up_total = state
        .http_metrics
        .git_hub_upstream_requests_total
        .load(Ordering::Relaxed);
    let gh_up_err = state
        .http_metrics
        .git_hub_upstream_errors_total
        .load(Ordering::Relaxed);
    body.push_str(&format!(
        "# HELP control_plane_git_hub_upstream_requests_total Total outbound Git Hub provider API requests.\n\
         # TYPE control_plane_git_hub_upstream_requests_total counter\n\
         control_plane_git_hub_upstream_requests_total {gh_up_total}\n\
         # HELP control_plane_git_hub_upstream_errors_total Total failed outbound Git Hub provider API requests.\n\
         # TYPE control_plane_git_hub_upstream_errors_total counter\n\
         control_plane_git_hub_upstream_errors_total {gh_up_err}\n\
         # HELP control_plane_git_hub_webhooks_total Total inbound Git Hub provider webhook deliveries by outcome.\n\
         # TYPE control_plane_git_hub_webhooks_total counter\n"
    ));
    for outcome in GitHubWebhookOutcome::ALL {
        let count =
            state.http_metrics.git_hub_webhooks_total[outcome as usize].load(Ordering::Relaxed);
        body.push_str(&format!(
            "control_plane_git_hub_webhooks_total{{outcome=\"{}\"}} {count}\n",
            outcome.as_label()
        ));
    }
    metrics.latency().write_prometheus(
        &mut body,
        "control_plane_http_request_duration_seconds",
        "HTTP request latency distribution in seconds.",
    );
    state.tunnel_hub.rpc_latency().write_prometheus(
        &mut body,
        "control_plane_tunnel_rpc_duration_seconds",
        "Agent tunnel RPC latency distribution in seconds.",
    );

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// Executes a single bounded (`2s` timeout) PostgreSQL + tunnel-hub readiness check.
pub async fn probe_once(
    pool: &PgPool,
    tunnel_liveness: &AtomicBool,
    tx: &watch::Sender<ReadinessSnapshot>,
) {
    let pg_result =
        tokio::time::timeout(PROBE_TIMEOUT, sqlx::query("SELECT 1").execute(pool)).await;
    let pg_ok = match pg_result {
        Ok(Ok(_)) => true,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "readiness postgres check failed");
            false
        }
        Err(_) => {
            tracing::warn!(
                timeout_ms = PROBE_TIMEOUT.as_millis(),
                "readiness postgres check timed out"
            );
            false
        }
    };

    let tunnel_ok = tunnel_liveness.load(Ordering::Relaxed);
    let snapshot = ReadinessSnapshot {
        status: if pg_ok { "ready" } else { "not_ready" },
        checks: ReadinessChecks {
            postgres: if pg_ok { "ok" } else { "error" },
            tunnel_hub: if tunnel_ok { "ok" } else { "not_ready" },
        },
        checked_at: Utc::now(),
        stale: false,
    };

    if let Err(err) = tx.send(snapshot) {
        tracing::debug!(error = %err, "readiness watch receivers dropped");
    }
}

/// Spawns the `10s` background readiness probe loop listening to `CancellationToken` (test convenience).
#[cfg(any(test, feature = "test-support"))]
pub fn spawn_readiness_probe(
    pool: PgPool,
    tunnel_liveness: Arc<AtomicBool>,
    tx: watch::Sender<ReadinessSnapshot>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    spawn_readiness_probe_with_interval(pool, tunnel_liveness, tx, shutdown, PROBE_INTERVAL)
}

/// Spawns the background readiness probe loop with a caller-supplied tick interval.
pub fn spawn_readiness_probe_with_interval(
    pool: PgPool,
    tunnel_liveness: Arc<AtomicBool>,
    tx: watch::Sender<ReadinessSnapshot>,
    shutdown: CancellationToken,
    interval_duration: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(interval_duration);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("readiness probe loop shutting down");
                    break;
                }
                _ = interval.tick() => {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => {
                            tracing::info!("readiness probe loop cancelled mid-check");
                            break;
                        }
                        () = probe_once(&pool, &tunnel_liveness, &tx) => {}
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod readiness_threshold_tests {
    use chrono::Utc;
    use http::StatusCode;

    use super::{ReadinessSnapshot, evaluate_readyz_snapshot, readiness_stale_threshold};
    use crate::config::AppConfig;

    #[test]
    fn readyz_uses_dynamic_interval_threshold_when_interval_is_60s() -> anyhow::Result<()> {
        let cfg = AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:super-secret-db-pass@127.0.0.1:5432/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "jwt-secret-must-be-at-least-32-bytes-long"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("READINESS_PROBE_INTERVAL_SECS", "60"),
        ])?;
        assert_eq!(
            readiness_stale_threshold(cfg.timings.readiness_probe_interval),
            chrono::Duration::seconds(180)
        );
        let now = Utc::now();
        let mut snapshot = ReadinessSnapshot::initial();
        snapshot.checks.postgres = "ok";
        snapshot.checked_at = now - chrono::Duration::seconds(45);
        let (st_fresh, evaluated) = evaluate_readyz_snapshot(
            snapshot.clone(),
            cfg.timings.readiness_probe_interval,
            false,
            true,
            now,
        );
        assert_eq!(st_fresh, StatusCode::OK);
        assert_eq!(evaluated.status, "ready");
        assert!(!evaluated.stale);

        snapshot.checked_at = now - chrono::Duration::seconds(181);
        let (st_stale, eval_stale) = evaluate_readyz_snapshot(
            snapshot,
            cfg.timings.readiness_probe_interval,
            false,
            true,
            now,
        );
        assert_eq!(st_stale, StatusCode::SERVICE_UNAVAILABLE);
        assert!(eval_stale.stale);
        Ok(())
    }
}
