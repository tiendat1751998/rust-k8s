# T003: Control Plane HTTP Kernel, Config, `AppError` & Lock-Free Probes

- **Task ID**: `T003`
- **Status**: `PENDING`
- **Wave**: `Wave 1`
- **Depends On**: [001-cargo-workspace-and-common-contracts.md](./001-cargo-workspace-and-common-contracts.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T003-control-plane-http-kernel`

## 1. (a) Goal & Business Purpose

Build the core Axum + Tower HTTP server kernel for `crates/control-plane` (`:8080`), providing fail-fast environment configuration, sanitized error mapping (`AppError`), security-hardened HTTP middleware, graceful `CancellationToken` shutdown, and lock-free `/healthz`, `/readyz` (`10s` background probe loop), and `/metrics` endpoints. All downstream domain modules (`T004`–`T012`) mount directly onto this kernel.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- Probe SLAs (`< 1 ms` p50, `10s` background probe, zero per-request DB calls): [api-contracts.md](../context/api-contracts.md#L67-L84), [performance-budgets.md](../context/performance-budgets.md#L29-L45)
- Sanitized `AppError` & `ApiErrorBody`: [api-contracts.md](../context/api-contracts.md#L42-L64), [coding-standards.md](../context/coding-standards.md#L25-L46)
- Security headers & secret redaction: [security-policies.md](../context/security-policies.md#L111-L112)
- `ErrorCode`, `ApiErrorBody`, `ApiEnvelope`, `EnvelopeMeta` from `T001` (`crates/common`)

### Target Files (`< 500` LOC each)
- `crates/control-plane/src/config.rs` — Validated `AppConfig` loaded from environment (`DATABASE_URL`, `CONTROL_PLANE_ADDR`, `JWT_SECRET`, `MASTER_ENCRYPTION_KEY`, `APP_CORS_ORIGINS`, `S3_AUDITOR_ACCESS_KEY_ID`/`S3_AUDITOR_SECRET_ACCESS_KEY` optional).
- `crates/control-plane/src/error.rs` — `AppError` enum/struct implementing `IntoResponse`, `From<sqlx::Error>`, `From<DomainError>`.
- `crates/control-plane/src/http/mod.rs` — Root Axum router composition and shared envelope helpers.
- `crates/control-plane/src/http/probes.rs` — `GET /healthz`, `GET /readyz`, `GET /metrics`, and `10s` background readiness probe worker.
- `crates/control-plane/src/http/middleware.rs` — `X-Request-Id`, security response headers, CORS allowlist, `TimeoutLayer` (API-only).
- `crates/control-plane/src/lib.rs` — `AppState` and `build_router(state: AppState) -> Router`.
- `crates/control-plane/src/main.rs` — Cold-start wiring (`PgPool`, background probe spawn, `axum::serve(...).with_graceful_shutdown(...)`).
- `crates/control-plane/tests/http_kernel_probes.rs` — Live Axum router & probe integration tests.

### Produces
```rust
#[derive(Clone, Debug, serde::Serialize)]
pub struct ReadinessSnapshot {
    pub status: &'static str, // "ready" | "not_ready"
    pub checks: ReadinessChecks,
    pub checked_at: chrono::DateTime<chrono::Utc>,
    pub stale: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub pool: sqlx::PgPool,
    pub config: std::sync::Arc<AppConfig>,
    pub readiness: tokio::sync::watch::Receiver<ReadinessSnapshot>,
    pub tunnel_liveness: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub ephemeral_tokens: std::sync::Arc<EphemeralTokenStore>, // T004 ws-ticket & step-up
    pub event_tx: tokio::sync::broadcast::Sender<SystemEvent>, // T005/T010 -> T012
    pub shutdown: tokio_util::sync::CancellationToken,
}
```
- `EphemeralTokenStore` (TTL-bounded single-use store for `T004`) and `SystemEvent` broadcast bus (`T005`/`T010` -> `T012`).
- `AppError` mapping domain/SQLx failures to HTTP status + `ErrorCode` + `request_id`.
- `build_router(state: AppState) -> axum::Router` ready for `/api/v1/*` route groups (`T004`–`T012`) and `spa.rs` fallback (`T016`).

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Fail-Fast Configuration & Secret Redaction (`config.rs`)**:
   - Missing `DATABASE_URL`, `JWT_SECRET` (`< 32` bytes), or invalid `MASTER_ENCRYPTION_KEY` (must decode as 64 hex chars / 32 bytes) MUST return an `Err` via `anyhow::Context` before binding `:8080`.
   - Secrets wrap in `secrecy::SecretString` and custom `fmt::Debug` prints `[REDACTED]`.
2. **Lock-Free Probes (`/healthz` & `/readyz`, `probes.rs`)**:
   - `GET /healthz`: zero DB/network/mutex calls; returns `200 {"status":"ok","service":"control-plane","version":"0.1.0"}` (`< 1 ms` p50).
   - Background `10s` probe loop (`tokio::spawn` listening to `CancellationToken`) runs `SELECT 1` against `PgPool` under a `2s` `tokio::time::timeout` and reads `tunnel_liveness.load(Ordering::Relaxed)`, publishing `ReadinessSnapshot` over `tokio::sync::watch`.
   - `GET /readyz`: reads `readiness.borrow()` lock-free without ever executing SQL inside the HTTP handler. Computes `stale = (Utc::now() - snapshot.checked_at) > Duration::seconds(30)`. Returns `200` if `postgres == "ok"` and `!stale`; otherwise `503 Service Unavailable` with explicit `checked_at` and `stale` flags.
3. **Sanitized `AppError` Mapping (`error.rs`)**:
   - Maps internal errors cleanly without leaking SQL queries, stack traces, or host paths:

| Internal Error Source | HTTP Status | `ApiErrorBody.code` | Logging Policy |
| :--- | :--- | :--- | :--- |
| `sqlx::Error::RowNotFound` / `DomainError::NotFound` | `404` | `NOT_FOUND` | `tracing::debug!` |
| PG SQLSTATE `23505` (Unique Violation) | `409` | `CONFLICT` | `tracing::warn!` |
| PG SQLSTATE `23503` / `23514` / `22P02` | `400` | `INVALID_INPUT` | `tracing::warn!` |
| `sqlx::Error::PoolTimedOut` | `504` | `UPSTREAM_TIMEOUT` | `tracing::error!` |
| Any unhandled internal SQLx / IO failure | `500` | `INTERNAL_ERROR` | `tracing::error!(request_id, ?err)` |

4. **Hardened Middleware & Graceful Shutdown (`middleware.rs`, `main.rs`)**:
   - Propagates incoming valid UUID `X-Request-Id` or generates a new UUIDv4/v7, recording it in the request `tracing` span and response header.
   - Injects security headers across every response:
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: strict-origin-when-cross-origin`
     - `Strict-Transport-Security: max-age=31536000; includeSubDomains`
     - `Content-Security-Policy: default-src 'self'; connect-src 'self' ws: wss:; style-src 'self' 'unsafe-inline'; img-src 'self' data:`
   - Configures explicit CORS origin list (`APP_CORS_ORIGINS`); rejects `*` when credentials are allowed.
   - Wraps standard REST routes in `tower::timeout::TimeoutLayer::new(Duration::from_secs(15))` while keeping WebSocket and SSE upgrade routes exempt so long-lived streams are never killed at 15s.
   - `SIGINT`/`SIGTERM` cancels `CancellationToken`, drains HTTP server via `with_graceful_shutdown`, awaits background probe task join, and closes `PgPool`.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Executing `SELECT 1` directly inside the `GET /readyz` handler or caching readiness with a 5-minute TTL that hides DB failures.
- Exposing raw `sqlx::Error` strings or filesystem paths in `AppError` HTTP responses.
- Defaulting `JWT_SECRET` or `MASTER_ENCRYPTION_KEY` to static fallback constants when env vars are missing.
- Wrapping WebSocket/SSE routes in a 15s `TimeoutLayer`.
- Using `.unwrap()`, `.expect()`, or holding `std::sync::MutexGuard` across `.await`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Unit tests verify `AppConfig::from_env` rejects missing `DATABASE_URL`, short `JWT_SECRET`, and malformed `MASTER_ENCRYPTION_KEY`, and `Debug` output masks all secrets.
- [ ] Live Axum router tests verify `GET /healthz` (`200`), `GET /readyz` (`503` initially -> `200` after probe tick -> `503` when `checked_at` exceeds `30s` stale threshold or PG check fails) with zero per-request DB queries.
- [ ] Error mapping tests confirm `sqlx::Error` variants return sanitized `ApiErrorBody` JSON with `request_id` and zero SQL leakage.
- [ ] Middleware tests verify security headers, `X-Request-Id` echo, CORS allowlist behavior, and clean shutdown via `CancellationToken`.
