# Coding Standards (Rust 2024, SQLx, PostgreSQL 16 & Vue 3)

> Practical Rust 2024 standards for `k8sagents-rust` covering **3 crates** (`crates/common`, `crates/control-plane`, `crates/k8s-agent`; **2 binaries**; pure-Rust zero-C `deny.toml` with `0` `zstd-sys` in `crates/common` & non-dev `crates/control-plane`), **8 core backend domain modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`**, **`ha`**, **`aws`**, **`crypto`**, **`observability`**, **`33` logical PostgreSQL 16 tables across migrations `0001..0014` LIVE (`24` `FORCE`-RLS)** (`14` Phase-1 core + `10` Stage-1 + `2` `M2` + `2` `M4` + `2` `M5` + `3` `M6` [`pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`, plus `workspace_members.telegram_user_id`]; `M7` adds `0` migrations), **9 frontend routes** (`/login` + **8 sidebar screens** in UI v3 *Hybrid Precision Ops*), and single-subject cohesion modularity (zero multi-struct grab-bags at any line count; emergency ceilings `<= 1,600` prod `.rs`/`.ts`, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests).

## 1. The `ponytail` Simplicity Ladder & Zero-C Supply Chain (`deny.toml`)

Before writing new abstractions, stop at the highest rung that works:

1. **Does this need to exist?** Skip speculative factories, generic wrappers, or unused config knobs.
2. **Already in the repo?** Reuse `crates/common` DTOs, ID newtypes, `common::{s3,pki,ssrf}`, or existing module helpers first.
3. **Stdlib covers it?** Use `std::path::Path`, iterators, and slices before pulling in new crates.
4. **Native platform feature covers it?** Use PostgreSQL constraints/partitions/`SKIP LOCKED`/advisory locks/`LISTEN/NOTIFY` and native HTML/CSS (`tokens.css`) before custom app code.
5. **Already-installed pure-Rust crate solves it?** Never add C-linked crates (`openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys` banned by `deny.toml`) or duplicate deps if `tokio`, `axum`, `sqlx`, `rustls`, `p256`/`rcgen`, `ed25519-dalek`, `memchr`, `flate2` (`rust_backend`), `common::log_archive` pure-Rust RFC 8878 `.zst` Raw/RLE (`0` `zstd-sys` in `crates/common` & non-dev `crates/control-plane`, while Linux/`musl` `k8s-agent` keeps `zstd`), or `serde` already covers it.
6. **Concrete over clever**: Prefer plain `struct`s, `enum`s, and free functions over single-implementation traits, `macro_rules!` magic, lifetime gymnastics, or `Pin<Box<dyn Future>>`.

**CRITICAL BOUNDARY (`LES-008`)**: `ponytail` governs **readable concrete Rust syntax only** — it NEVER justifies bypassing HA state locality (`node_tunnel_routes`, `:8081` mesh), atomic crash recovery, bounded backpressure (`mpsc::channel(cap)`), PostgreSQL 16 RLS (`app_user` `NOBYPASSRLS`), or **3-Class Real-Boundary Testing**. Mark intentional syntax shortcuts with a bounded `// ponytail: <limit and upgrade trigger>` comment.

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
  - Never use `tokio::sync::mpsc::unbounded_channel` on request or log-ingestion paths (`k8s-agent` uses `mpsc::channel(512)` with `try_send` and `dropped_logs_total`; `alerts/rca.rs` uses `mpsc::channel(128)` + `Semaphore(2)`).
  - Wrap external network/K8s/Docker calls in `tokio::time::timeout` / `tower::timeout::TimeoutLayer`, use cancel-safe `tokio::spawn` leased RPC/audit + `TunnelFrame::decode_rpc_response_or_rpc_error()` so invalid agent replies release CAS leases immediately.
  - Every `tokio::spawn` background worker must listen to `CancellationToken` for graceful shutdown and keep `tokio::select!` arms cancellation-safe.

## 5. SQLx & PostgreSQL 16 Transaction Rules

- **Parameterized queries only**: Use `sqlx::query` / `sqlx::query_as` with bound `$1, $2` parameters. Zero `format!` SQL concatenation. Migrations (`0001..0014`) run via `sqlx::migrate!` / `--migrate-only` (`MigratorCliConfig`) as `k8sagents_migrator`.
- **RLS context inside transactions**: Scope workspace queries inside explicit transactions (`let mut tx = pool.begin().await?;`) calling `SELECT set_config('app.workspace_id', $1, true)` (`is_local = true`) before querying any of the **24 workspace-scoped RLS tables** (`10` Phase-1 + `5` Stage-1 + `2` `M2` + `2` `M4` + `2` `M5` + `3` `M6`: `pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`; `M7` reuses `UNLOGGED ephemeral_tokens` `k8s_rescue_lease` CAS), then `tx.commit().await?;`.
- **Canonical Step-Up + 4-Eyes Transaction Ordering (`LES-012`)**: Always execute `StepUpVerified::peek_for_action_from_headers` -> `begin_workspace_tx` -> DML/CAS + `consume_four_eyes_defer_audit_in_tx` -> `StepUpVerified::consume_for_action_from_headers` -> audit -> `commit` so `403`/`409` precondition rejections never consume single-use Step-Up tokens.
- **Short transactions only**: NEVER hold an open PostgreSQL transaction across HTTP requests, WebSocket frames, AWS SigV4 calls, `K8sClient` calls, or `bollard` agent RPCs.
- **Queue claiming**: Use `FOR UPDATE SKIP LOCKED` to claim due `backup_policies` or `automation_playbooks` rows without blocking peer workers (coordinated by PG advisory leader election in `HA_MODE=cluster`).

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

- **Secret redaction & Config Discipline (`LES-007`, `ADR-010`)**: Parse all environment variables solely inside `config/` (`control-plane/src/config/{mod,auth,aws,ha,ops,migrator_cli}.rs`, `k8s-agent/src/config/{mod,aws,k8s,k8s_rescue,logs,pg_ha,token_file}.rs`) with fail-fast startup validation, zero silent `DEFAULT_WORKSPACE_ID` tenant fallbacks (`400 INVALID_INPUT` when `X-Workspace-Id` is missing), fail-closed defaults (`AGENT_MTLS_PROXY_HEADER_MODE=off`, `METRICS_PUBLIC_ALLOW=false` requiring `METRICS_SCRAPE_TOKEN`, empty `volume_dir`/`local_nfs`/`systemd` root jails, explicit empty `AGENT_ALLOWED_LOG_ROOTS=""` fail-closed vs default `["/var/log"]` with `(dev, ino)` TOCTOU containment, `AGENT_TOKEN_FILE` fail-closed empty `""`/symlink/system-dir check with `0600` atomic swap + `LiveAgentToken::is_rotated()`, `AGENT_K8S_ALLOW_CIDRS` empty & `AGENT_K8S_IN_CLUSTER=false` [`AGENT_K8S_SA_DIR`], and `AGENT_ALLOWED_K8S_REMEDIATIONS=""` empty fail-closed with `AGENT_K8S_PKI_DIR=/etc/kubernetes/pki`, `AGENT_K8S_VAR_LIB_DIR=/var/lib/kubelet`, `AGENT_CRICTL_ENDPOINT`), bounded env vars (`OTEL_SPAN_RETENTION_DAYS=7`, `LOG_ARCHIVE_S3_URI`, `CERT_RADAR_{INTERVAL_SECS=3600,WARN_DAYS=30,CRIT_DAYS=7}`, `LLM_RCA_{ENDPOINT,API_KEY,MODEL}`, `TELEGRAM_WEBHOOK_SECRET_TOKEN`, `K8S_RESCUE_{INSPECT_TIMEOUT_SECS=25,REMEDIATE_TIMEOUT_SECS=135,LEASE_TTL_SECS=150}`, `AGENT_LOG_PATHS`, `AGENT_LOG_ARCHIVE_{S3_URI,REGION,ENDPOINT_URL}`; Tier-1 `DEFAULT_LOG_ARCHIVE_INTERVAL=60s`), and strict 6-key `ALLOWED_SECRET_OVERLAY_KEYS` for AWS Secrets Manager overlays. Wrap secrets in `secrecy::SecretString` or custom `Debug` redaction; list sensitive args in `#[tracing::instrument(skip(self, pool, secret, token))]`. Pass log streams, S3 cold log archives, Incident RCA inputs (`InStreamRedactor::redact_all`), K8s node rescue diagnostics/outputs, and K8s/Helm Secrets through `InStreamRedactor` / `mask_k8s_resource_secrets`, and gate all test-only TLS/SSRF/loopback overrides behind `#[cfg(any(test, feature = "test-support"))]`.
- **Backup & shell isolation**: Reference target DB / PG HA credentials exclusively via Agent-Local Secret Refs (`env:...`); keep `AGENT_ENABLE_HOST_SHELL=false` and `nodes.host_shell_approved=false` by default, and gate Host PTY, Backup Restore/Rollback, PG HA Promote, and K8s Rescue remediations behind TOTP step-up (+ 4-Eyes `X-Approval-Request-Id`).
- **Zero mock/fake theater (`LES-002`, `LES-008`)**: Never fabricate `100%` metrics, synthetic nodes, or fake healthy statuses (`--` for offline/unmeasured), and never write internal mocks (`MockRepo`/`mockall`/`#[automock]`), `mpsc::unbounded_channel()`, silent `DATABASE_URL` test skips, or `fs.readFileSync` source-regex tests (`epistemic-guard v3.1.0` `antiToyEditGate`).

## 7. Vue 3 SFC (`frontend-vue`) & Cohesion-Based File Size Rules

- **Single-Subject Cohesion & Runaway Monolith Guard (`LES-009`)**: **1 file = 1 cohesive responsibility** (transport != domain state machine != persistence). Strictly forbid dumping multiple unrelated structs/handlers/components or `utils`/`helpers` grab-bags into one file at ANY line count, and never perform artificial `foo_part2` splits; a single genuinely cohesive module/state machine up to ~`1,500` prod lines is explicitly welcome together. Emergency runaway ceilings: **`<= 1,600`** lines for production `.rs`/`.ts` (excl. inline `#[cfg(test)]`), **`<= 1,200`** lines for `.vue` SFCs (`<template>`, `<script setup>`, `<style scoped>` co-located) and `.css`, and **`<= 2,400`** lines for test suites (`tests/**`, `*.spec.ts`, total `.rs` with inline tests).
- **9 Canonical Routes**: `/login` + 8 sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).
- **UI v3 *Hybrid Precision Ops*, CSP & Layering (`LES-006`, `LES-011`, `LES-012`, `LES-014`, `LES-018`)**: `tailwindcss@^4.3.5` + `@nuxt/ui@^4.13.1` + `@tanstack/vue-table@^8.21.3` + `@iconify/vue@^5.0.5` + offline `@iconify-json/lucide@^1.2.163`; stub `@nuxt/ui` `colors.js` via `stubNuxtUiRuntimeColorsPlugin` in `vite.config.ts`/`vitest.config.ts` with static `--ui-*` tokens in `tokens.css` (`0` runtime `<style>` tags for `style-src 'self'` CSP, `build.assetsInlineLimit: 0` for `font-src 'self'`, zero AI purple/indigo); attach `:ui="{ content: 'z-[120]' }"` or `'z-[130]'` on `<USelect>`/`<USelectMenu>` portals inside `z-100` modals or `z-[40]` drawers (strictly below `--z-stepup: 140`) and `'z-[60]'` on page toolbars; verify `<BaseIcon>` names against `ICON_MAP` / `@iconify-json/lucide`; declare `.mobile-card-grid` display toggles inside `<style scoped>` `@media` queries with `minmax(0, 1fr)`; wrap overlays in `<Teleport to="body">` and pair breakpoints at `768px / 767.98px`.

## 8. Pre-Merge Verification Gate & Stage Boundary

Every Rust change must pass locally before `reviewer` sign-off (production `--release` binaries compile separately **without** `test-support`):

```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```

**Stage 1 (`f67f036`), Stage 2 (`5de03bd`), Stage 3 `M1–M5` (`0cb7453`..`e3e0328`), Stage 3 `M6` (`5d98428`, `bcfca99`, `7b81bea`, `1b4bc08`, `d2af902`), UI v3 (*Hybrid Precision Ops*: `9123791`, `1b4bc08`, `d2af902`), and Stage 3 `M7` (`37a8644`, `ccffc73`, `456aa68`) are COMPLETE and integrated on `main@456aa68` (`73` Rust+PG16 suites `425/425` PASSED, `--release` `18,966,528`B without `test-support`, `17/17` Vitest `107/107` PASS, `vue-tsc` `0`, `vite build` `0`, `secret-scan=0`, `hardcode-guard=0`, line ceilings `0`). Wave 5.2 Consolidated Live 5-Gate E2E QA (`M6 + UI v3 + M7`) is `5-GATE LIVE E2E PASS (2026-12-07)` on `main@7fd83ce` (`:8080` + PG16 `10.10.10.133:5432` + `k8s-agent.exe` `4 ms` RTT, `9/9` routes & all M6/M7 subtabs, Step-Up + PG16 `F5` persistence, `0` console/4xx/5xx/font/indigo/overflow errors, `z=130`/`140` verified, reset `1440x900x1`, `20/20` PNGs in [`docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/`](../../docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/)).**
