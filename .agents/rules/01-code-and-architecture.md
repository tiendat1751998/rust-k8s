# 01 — Code & Architecture Standards

> Binding engineering invariants for all Rust, PostgreSQL 16, and Vue 3 code in `k8sagents-rust`.

## 1. Semantic Navigation First (`LES-005`)
- Always query **`rust-analyzer-mcp`** (hover, definitions, references, diagnostics) and **`codegraph`** (`codegraph_explore` with `projectPath: "d:\\project\\k8sagents-rust"`) **BEFORE** plain text grep/find or reading files blindly.
- Inspect complete symbol definitions, callers/callees, and `Cargo.toml` / `Cargo.lock` crate versions before editing. Cite `file:line` evidence for every change.

## 2. File Modularity & Size Ceilings
- Absolute hard ceiling: **`< 500 lines/file`** across `.rs`, `.vue`, `.ts`, and `.css` (enforced in CI by `.github/workflows/ci.yml`).
- **Vue 3 Co-location**: `.vue` single-file components keep `<template>`, `<script setup>`, and `<style scoped>` together **`<= 450` lines**. Never create empty pass-through wrapper components or detach component-private CSS into global folders.

## 3. Canonical 3-Crate Rust 2024 Workspace & Pure-Rust Supply Chain
1. **`crates/common`**:
   - Shared API/agent DTOs, validated domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`, `common::s3`, `common::pki` (ECDSA P-256 / SPIFFE), `common::ssrf`, and `common::sigv4`.
   - Zero `axum`, `sqlx`, or `tokio` runtime leakage into pure domain models.
2. **`crates/control-plane`** (`:8080`, dev Vite UI `:3000`):
   - `axum` + `tower` + `sqlx` PostgreSQL 16 + `kube-rs` direct `:6443` / EKS STS + Outbound Agent Tunnel Hub + `rust-embed` Vue 3 UI + `--healthcheck` & `--migrate-only` CLI flags.
   - **8 Core Domain Modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`** (4-Eyes), **`ha`** (`:8081` HMAC mesh, advisory locks, `LISTEN/NOTIFY`, SIGTERM drain), **`aws`** (SigV4 KMS/SM/STS/RDS IAM), **`crypto`** (v2 envelope/keyring/KMS), **`observability`** (`LOG_FORMAT=json` + OTLP/HTTP JSON), and optional `:8443` direct mTLS listener (`AGENT_MTLS_BIND_ADDR`).
   - **9 Canonical `/api/v1/*` Route Groups** + `/healthz`, `/readyz` & fail-closed `/metrics` (`METRICS_SCRAPE_TOKEN`).
   - **8 SQLx Migrations (`0001..0008`) & `24` PostgreSQL 16 Tables**: `14` Phase-1 core + `10` Stage-1 HA/Zero-Trust tables (`7` logged + `3` `UNLOGGED`) managed via `sqlx::migrate!` + `--migrate-only`.
3. **`crates/k8s-agent`** (static `musl` Linux binary):
   - `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU.
   - **Zero public inbound ports**: loopback-only health on `127.0.0.1:9100` + `--healthcheck`; outbound Keep-Alive WSS/TLS or mTLS tunnel (`k8se_` CSR enrollment, 50% TTL renewal, PG CRL revocation).
   - Telemetry & Collectors: `/proc` via `tokio::sync::watch`, `bollard` over `/var/run/docker.sock`, `4 MiB` byte-ring + `inotify` + `memchr` SIMD `8 KB` scanner + `mpsc::channel(512)` `try_send`.
   - Fail-closed root jails (`AGENT_ALLOWED_VOLUME_ROOTS`, `AGENT_ALLOWED_LOCAL_NFS_ROOTS`), `AGENT_ALLOWED_SYSTEMD_UNITS` + permanent denylist, and `AGENT_ENABLE_HOST_SHELL=false` default.
4. **Pure-Rust Zero-C Supply-Chain Invariant (`deny.toml`)**:
   - Strictly forbid adding C-linked TLS/AWS/compression crates (`openssl`, `openssl-sys`, `aws-lc-sys`, `aws-lc-rs`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys`). Use `rustls + ring`, `p256`/`rcgen`/`x509-parser`, `ed25519-dalek`, `flate2` (`rust_backend`), and in-house SigV4 clients.

## 4. `ponytail`, Readable Rust 2024 & Zero Production Panics (`LES-001`)
- **Readable Rust (`ponytail`)**: Write clear, boring Rust readable by developers new to Rust. Prefer concrete structs/enums and plain functions over single-implementation traits, `macro_rules!`/proc-macro magic, complex lifetime gymnastics, or `Pin<Box<dyn Future>>`.
- **Error Handling**:
  - `crates/common` & domain errors: `#[derive(Debug, thiserror::Error)]`.
  - Binaries & startup: `anyhow::Context` with `?` propagation.
  - Axum HTTP handlers: map domain errors to `AppError` implementing `IntoResponse` (log details via `tracing::error!`, return sanitized client JSON — never raw SQL/file paths).
- **Strictly Forbidden in Production Code**:
  - `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `let _ = fallible()`.
  - `unsafe` blocks without explicit necessity and a `// SAFETY:` invariant proof.
  - Mock/fake/seed-theater code (`Math.random()`, fake `100%` metrics on empty telemetry, synthetic hosts). Offline nodes report real offline status and render `--`.
- **Tokio & Concurrency Safety**:
  - Offload sync file I/O, compression, crypto, or CPU work `> 100µs` to `tokio::task::spawn_blocking`.
  - NEVER hold `std::sync::MutexGuard` or `RwLock` guards across `.await`.
  - Bound all ingestion/request channels (`mpsc::channel(cap)` — never `unbounded_channel`), enforce timeouts on every DB/network call, and listen to `CancellationToken` on every background task.

## 5. PostgreSQL 16 ACID, RLS & Secret Hygiene (`LES-004`)
- **SQLx Only**: Parameterized `sqlx::query` / `sqlx::query_as` only — zero string-concatenated SQL. Enforce `workspaces` + `workspace_id` `FORCE ROW LEVEL SECURITY` across workspace-scoped tables (`app_user` `NOBYPASSRLS`). Never perform HTTP/RPC calls inside open DB transactions.
- **Zero Secrets**: Never embed passwords, DSNs, private keys, or tokens in code, tests, docs, or scratch scripts. Load runtime config from environment variables (or `ALLOWED_SECRET_OVERLAY_KEYS`), redact secrets in `Debug` impls (`secrecy::SecretString`), and skip sensitive fields in `#[tracing::instrument(skip(...))]`.

## 6. Vue 3 Calm Operational Design System (`tokens.css`)
- **9 Canonical Routes**: `/login` + 8 sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).
- **Dual-Theme Discipline**: Use `tokens.css` variables (`:root` + `[data-theme="light"]`). Zero hardcoded neon hex or `rgba(15, 23, 42, ...)` outside `tokens.css`.
- **Operational Anatomy**: Header (Title + 1 Primary CTA) -> optional compact summary strip -> URL-persistent tabs (`?tab=`) -> Filter Toolbar + Clean Operational Table/Cards. Healthy states use a `6px` dot + neutral text; colored pills strictly for warnings/errors. Wrap overlays in `<Teleport to="body">` and pair responsive breakpoints at `768px / 767.98px`. *(Stage 2 UI/UX v2 Overhaul will extend this system cleanly while preserving dual-theme tokens and 5-Gate E2E parity.)*

## 7. Configuration Discipline, Zero Silent Fallbacks & `test-support` Isolation (`LES-007`)
- **Single Env Source (`config/`)**: Parse ALL runtime environment variables exclusively inside `crates/control-plane/src/config/` (`AppConfig` / `MigratorCliConfig`) and `crates/k8s-agent/src/config/` (`AgentConfig`). Runtime constructors MUST consume `AppConfig` / `AgentConfig` — zero hidden `std::env::var` calls in handlers and zero orphaned `::default()` production wiring.
- **Fail-Fast & Fail-Closed Defaults**: `TELEGRAM_API_BASE_URL` enforces `https://` at `AppConfig` startup (unless `test-support`), `S3_AUDITOR_REGION` / `AWS_REGION` are mandatory when S3 keys are configured, `S3_AUDITOR_ENDPOINT_URL` / `AWS_ENDPOINT_URL` (`S3_ENDPOINT_URL`) reject userinfo/query/fragment at config/URL-build time and enforce `https://` when constructing `S3AuditorClient` or signing S3 backup operations (unless `test-support` is enabled), `AGENT_MTLS_PROXY_HEADER_MODE` defaults to `off`, `METRICS_PUBLIC_ALLOW` defaults to `false`, `SECRETS_MANAGER_SECRET_ID` restricts overlays strictly to the 6-key `ALLOWED_SECRET_OVERLAY_KEYS` allowlist, and agent `volume_dir` / `local_nfs` root jails default empty (fail-closed).
- **Zero Silent Tenant Fallbacks**: NEVER fall back to `DEFAULT_WORKSPACE_ID` (`00000000-0000-0000-0000-000000000001`) at runtime. Tenant routes/WS reject missing or blank `X-Workspace-Id` with `400 INVALID_INPUT`. Auth endpoints resolve membership strictly from PostgreSQL (`workspace_members`).
- **`test-support` Feature Isolation**: Gate ALL insecure test helpers, SSRF/TLS relaxations, and synthetic test hooks behind `#[cfg(any(test, feature = "test-support"))]` so production `--release` binaries compile cleanly with zero test bypasses.
- **Dynamic Runtime Probing (`k8s-agent`)**: Detect Linux page size dynamically from `/proc/self/auxv` (`AT_PAGESZ = 6`, optional `AGENT_OS_PAGE_SIZE`), and resolve hostname dynamically (`AGENT_HOSTNAME` -> `HOSTNAME` -> `COMPUTERNAME` -> `/proc/sys/kernel/hostname` -> `/etc/hostname`).
