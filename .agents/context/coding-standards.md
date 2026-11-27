# Coding Standards (Rust 2024, SQLx, PostgreSQL 16 & Vue 3)

> Practical, beginner-friendly Rust 2024 standards for `k8sagents-rust` covering **3 crates** (`crates/common`, `crates/control-plane`, `crates/k8s-agent`; **2 binaries**), **8 backend domain modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`), **14 PostgreSQL 16 tables** (`workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`), **9 frontend routes** (`/login` + **8 sidebar screens**: `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`), and single-subject cohesion modularity (zero multi-struct grab-bags at any line count; single cohesive modules up to ~`1,500` prod lines welcome; emergency ceilings `<= 1,600` prod `.rs`/`.ts`, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests).

## 1. The `ponytail` Simplicity Ladder

Before writing new abstractions, stop at the highest rung that works:

1. **Does this need to exist?** Skip speculative factories, generic wrappers, or unused config knobs.
2. **Already in the repo?** Reuse `crates/common` DTOs, ID newtypes, or existing module helpers first.
3. **Stdlib covers it?** Use `std::path::Path`, iterators, and slices before pulling in new crates.
4. **Native platform feature covers it?** Use PostgreSQL constraints/partitions/`SKIP LOCKED` and native HTML/CSS (`tokens.css`) before custom app code.
5. **Already-installed crate solves it?** Never add a crate to `Cargo.toml` if `tokio`, `axum`, `sqlx`, `memchr`, `zstd`, or `serde` already covers it.
6. **Concrete over clever**: Prefer plain `struct`s, `enum`s, and free functions over single-implementation traits, `macro_rules!` magic, lifetime gymnastics, or `Pin<Box<dyn Future>>`.

Mark intentional shortcuts with a bounded `// ponytail: <limit and upgrade trigger>` comment.

## 2. Rust 2024 Ownership & Borrowing Rules

- **Borrow at function boundaries**: Accept `&str`, `&[T]`, and `&Path` / `impl AsRef<Path>` instead of `&String`, `&Vec<T>`, or `&PathBuf`.
- **Make illegal states unrepresentable**: Use validated newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`) in `crates/common` and rich `enum`s (`AgentCommand`, `AgentResponse`, `TunnelFrame`) instead of raw strings.
- **Share deliberately**: Wrap immutable shared config/clients in `Arc<T>`; never sprinkle `.clone()` blindly inside loops to appease the borrow checker.
- **Bound allocations**: Use `Vec::with_capacity(n)` when length is known and clamp every paginated query `limit` (`<= 100`). In `k8s-agent`, preserve the fixed `Box<[u8; 4 * 1024 * 1024]>` circular log slab with zero per-line heap allocation.

## 3. Error Handling (`thiserror` / `anyhow` -> `AppError`)

- **`crates/common` & domain modules**: Define typed enums with `#[derive(Debug, thiserror::Error)]` (`#[error("...")]`, `#[from]`).
- **Startup, CLI & agent plumbing**: Propagate errors with `?` and `.with_context(|| format!("..."))?` via `anyhow::Context`.
- **Axum handlers**: Convert domain/SQLx errors into `AppError` implementing `axum::response::IntoResponse`. Log internal causes via `tracing::error!(error = ?err)` and return sanitized JSON to clients—never leak raw SQL queries, stack traces, or filesystem paths.
- **Zero Production Panics (Forbidden)**: Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `let _ = fallible_call()` in production code (tests excepted). Never write `unsafe` without explicit necessity and a `// SAFETY:` proof comment.

```rust
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    #[error("node not found")]
    NotFound,
    #[error("database error")]
    Db(#[from] sqlx::Error),
}

pub struct AppError(pub DomainError);

impl From<DomainError> for AppError {
    fn from(err: DomainError) -> Self { Self(err) }
}
```

## 4. Async & Tokio Concurrency Safety

- **Runtime flavor**: `crates/k8s-agent` runs `#[tokio::main(flavor = "current_thread")]` to stay `< 20 MiB` RSS and `< 0.5%` idle CPU; `crates/control-plane` uses multi-threaded Tokio.
- **Never block the executor**: Offload `std::fs`, `argon2` hashing, `zstd` compression, `aes-gcm` encryption, or CPU work `> 100µs` via `tokio::task::spawn_blocking`.
- **No sync locks across `.await`**: Drop `std::sync::MutexGuard` / `RwLock` guards inside a `{ ... }` block before any `.await`, or use `tokio::sync::watch` / `mpsc` actor message passing.
- **Bounded backpressure & timeouts**:
  - Never use `tokio::sync::mpsc::unbounded_channel` on request or log-ingestion paths (`k8s-agent` uses `mpsc::channel(512)` with `try_send` and `dropped_logs_total`).
  - Wrap external network/K8s/Docker calls in `tokio::time::timeout` / `tower::timeout::TimeoutLayer`.
  - Every `tokio::spawn` background worker must listen to `CancellationToken` for graceful shutdown and keep `tokio::select!` arms cancellation-safe.

## 5. SQLx & PostgreSQL 16 Transaction Rules

- **Parameterized queries only**: Use `sqlx::query` / `sqlx::query_as` with bound `$1, $2` parameters. Zero `format!` SQL concatenation.
- **RLS context inside transactions**: Scope workspace queries inside explicit transactions (`let mut tx = pool.begin().await?;`) calling `SELECT set_config('app.workspace_id', $1, true)` (`is_local = true`) before querying tables 5–14, then `tx.commit().await?;`.
- **Short transactions only**: NEVER hold an open PostgreSQL transaction across HTTP requests, WebSocket frames, `kube-rs` calls, or `bollard` agent RPCs.
- **Queue claiming**: Use `FOR UPDATE SKIP LOCKED` to claim due `backup_policies` or `automation_playbooks` rows without blocking peer workers.

```rust
let mut tx = pool.begin().await?;
sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
    .bind(workspace_id.to_string())
    .execute(&mut *tx)
    .await?;
let nodes = sqlx::query_as::<_, NodeRow>("SELECT id, hostname, status FROM nodes ORDER BY hostname LIMIT $1")
    .bind(limit.min(100))
    .fetch_all(&mut *tx)
    .await?;
tx.commit().await?;
```

## 6. Security, Secrets & Anti-Theater Rules

- **Secret redaction & Config Discipline (`LES-007`)**: Parse all environment variables solely inside `config/` (`AppConfig` / `AgentConfig`) with fail-fast startup validation and zero silent `DEFAULT_WORKSPACE_ID` tenant fallbacks (`400 INVALID_INPUT` when `X-Workspace-Id` is missing). Wrap secrets in `secrecy::SecretString` or custom `Debug` redaction; list sensitive args in `#[tracing::instrument(skip(self, pool, secret, token))]`. Pass log streams through `InStreamRedactor`, and gate all test-only TLS/SSRF/loopback relaxations behind `#[cfg(any(test, feature = "test-support"))]`.
- **Backup & shell isolation**: Reference target DB credentials exclusively via Agent-Local Secret Refs (`env:...`); keep `AGENT_ENABLE_HOST_SHELL=false` by default and gate Host PTY + Backup Restore behind TOTP step-up verification.
- **Zero mock/fake theater**: Never fabricate `100%` metrics, synthetic nodes, or fake healthy statuses. Offline or unmeasured hosts/clusters explicitly display `--` and preserve real `checked_at` timestamps.

## 7. Vue 3 SFC (`frontend-vue`) & Cohesion-Based File Size Rules

- **Single-Subject Cohesion & Runaway Monolith Guard (`LES-009`)**: **1 file = 1 cohesive responsibility** (transport ≠ domain state machine ≠ persistence). Strictly forbid dumping multiple unrelated structs/handlers/components or `utils`/`helpers` grab-bags into one file at ANY line count, and never perform artificial `foo_part2` splits; a single genuinely cohesive module/state machine up to ~`1,500` prod lines is explicitly welcome together. Emergency runaway ceilings: **`<= 1,600`** lines for production `.rs`/`.ts` (excl. inline `#[cfg(test)]`), **`<= 1,200`** lines for `.vue` SFCs (`<template>`, `<script setup>`, `<style scoped>` co-located) and `.css`, and **`<= 2,400`** lines for test suites (`tests/**`, `*.spec.ts`, total `.rs` with inline tests).
- **9 Canonical Routes**: `/login` + 8 sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).
- **Calm Operational UI**: Use `tokens.css` variables exclusively (`:root` + `[data-theme="light"]`), `6px` status dots + neutral text for healthy states, `<Teleport to="body">` for modals/drawers, and synced `768px / 767.98px` responsive breakpoints.

## 8. Pre-Merge Verification Gate & Phase Boundary

Every Rust change must pass locally before `reviewer` sign-off (production `--release` binaries compile separately **without** `test-support`):

```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```

Phase 1 (`PostgreSQL` + `Volume/Directory` encrypted backups) plus `ADR-009` hardening are complete on `HEAD`. Phase 2.1 (`T017`–`T022`: `MySQL/MariaDB`, `MongoDB`, and `Valkey` RDB snapshot drivers, `docker:<container>/...` exec, async `202` jobs, `pre_restore`/rollback, GFS retention, and failure alerts) is the active `PENDING` Wave 6 backlog; Phases 2.2–2.5 (`Helm v3` UI/API, async LLM RCA, GitOps/Telegram callbacks, S3 `.zst` cold logs, K8s-over-Tunnel relay) remain future roadmap epics.
