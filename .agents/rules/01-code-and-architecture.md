# 01 — Code & Architecture Standards

> Binding engineering invariants for all Rust, PostgreSQL 16, and Vue 3 code in `k8sagents-rust`.

## 1. Semantic Navigation First (`LES-005`)
- Always query **`rust-analyzer-mcp`** (hover, definitions, references, diagnostics) and **`codegraph`** (`codegraph_explore` with `projectPath: "d:\\project\\k8sagents-rust"`) **BEFORE** plain text grep/find or reading files blindly.
- Inspect complete symbol definitions, callers/callees, and `Cargo.toml` / `Cargo.lock` crate versions before editing. Cite `file:line` evidence for every change.

## 2. Cohesion-Based Modularity & Runaway Monolith Guard
- **Cohesion Is the Primary Law at ANY Line Count (`LES-009`)**: **1 file = 1 cohesive subject**. Strictly forbid dumping multiple unrelated structs/classes/handlers/repos or `utils`/`helpers` grab-bag functions into one file (P1 blocker even at 200 lines), and **never** perform artificial `foo_part2` line-golf splits. Conversely, a **single genuinely cohesive struct, state machine, or protocol engine up to ~`1,500` prod lines is explicitly welcome together**.
- **Emergency Runaway Safety Ceilings** (enforced by `epistemic-guard v3.1.0` `maxFileLinesGate` and `.github/workflows/ci.yml`):
  - **Production `.rs` / `.ts`** (excluding inline `#[cfg(test)]`): **`<= 1,600` lines**.
  - **Vue 3 Co-location (`.vue` / `.css`)**: `.vue` single-file components keep `<template>`, `<script setup>`, and `<style scoped>` co-located **`<= 1,200` lines** (`.css` **`<= 1,200` lines**). Never create empty pass-through wrapper components or detach component-private CSS into global folders.
  - **Test suites** (`tests/**`, `*.spec.ts`, total `.rs` including inline `#[cfg(test)]`): **`<= 2,400` lines**.

## 3. Canonical 3-Crate Rust 2024 Workspace & Pure-Rust Supply Chain
1. **`crates/common`**:
   - Shared API/agent DTOs, validated domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums (`FrameKind::LogArchiveManifest = 9`), `docker_stacks.rs`, `k8s_relay.rs`, `log_archive.rs` (pure-Rust RFC 8878 `.zst` Raw/RLE + `flate2` `.gz` bounded `<= 16 MiB`), `devsecops.rs` (`CaptureHostBaselineRequest`, `HostBaselineSnapshot`, `RotateAgentTokenRequest`, `AgentTokenRotatedAck`), `InStreamRedactor`, and `common::{s3,pki,ssrf}` (`0` `zstd-sys`).
   - Zero `axum`, `sqlx`, `kube`, `bollard`, `tokio`, or `zstd-sys` runtime leakage into pure domain models.
2. **`crates/control-plane`** (`:8080`, dev Vite UI `:3000`):
   - `axum` + `tower` + `sqlx` PostgreSQL 16 + native pure-Rust `K8sClient` (`hyper` + `tokio-rustls` + `tokio-tungstenite`, NOT `kube-rs`) direct `:6443` / EKS STS & K8s-over-Tunnel NAT relay + Outbound Agent Tunnel Hub + non-blocking `OtelPgSink` (`mpsc(1024)` + `UNNEST`) + Cert Expiry Radar (`alerts/cert_radar.rs`, `CERT_RADAR_*`, `LOCK_CERT_RADAR`) + Host/Cluster Baseline Drift (`inventory/drift.rs`) + Zero-Downtime Dual-Hash Token/API-Key Grace Rotation (`inventory/token_rotation.rs`, `auth/api_keys.rs`) + `rust-embed` Vue 3 UI + `--healthcheck` & `--migrate-only` CLI flags (`0` non-dev `zstd-sys`).
   - **8 Core Domain Modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`** (4-Eyes), **`ha`** (`:8081` HMAC mesh in `mesh.rs` + `mesh_tests.rs`, advisory locks, `LISTEN/NOTIFY`, SIGTERM drain), **`aws`** (SigV4 KMS/SM/STS/RDS IAM), **`crypto`** (v2 envelope/keyring/KMS), **`observability`** (`LOG_FORMAT=json` + OTLP/HTTP JSON + `/observability/traces*`), and optional `:8443` direct mTLS listener (`AGENT_MTLS_BIND_ADDR`).
   - **9 Canonical `/api/v1/*` Route Groups** + `/healthz`, `/readyz` & fail-closed `/metrics` (`METRICS_SCRAPE_TOKEN`).
   - **13 SQLx Migrations (`0001..0013`) & `30` Logical PostgreSQL 16 Tables (`21` `FORCE`-RLS)**: `14` Phase-1 core + `10` Stage-1 HA/Zero-Trust tables (`7` logged + `3` `UNLOGGED`) + `2` Stage 3 `M2` tables (`docker_stacks`, `container_registries`) + `2` Stage 3 `M4` tables (`log_archives`, daily-partitioned `otel_spans` with `OTEL_SPAN_RETENTION_DAYS=7`) + `2` Stage 3 `M5` tables (`cert_radar_endpoints`, `config_drift_baselines`, plus `nodes.{prev_agent_token_hash,prev_token_expires_at}` & `auth_sessions.rotated_from_id`), with `0009` (backups) and `0011` (K8s NAT relay); Stage 3 `M6` `0014` expands `30 -> 33` tables / `24` `FORCE`-RLS via `sqlx::migrate!` + `--migrate-only`.
3. **`crates/k8s-agent`** (static `musl` Linux binary):
   - `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU.
   - **Zero public inbound ports**: loopback-only health on `127.0.0.1:9100` + `--healthcheck`; outbound Keep-Alive WSS/TLS or mTLS tunnel (`k8se_` CSR enrollment, 50% TTL renewal, PG CRL revocation, `AGENT_TOKEN_FILE` `0600` atomic hot token rotation + `LiveAgentToken::is_rotated()`).
   - Telemetry, Collectors & K8s Relay: `/proc` via `tokio::sync::watch`, read-only `baseline.rs` (`BASELINE_SYSCTL_ALLOWLIST` + zero-shell `systemctl`/Docker metadata), `bollard` over `/var/run/docker.sock`, `4 MiB` byte-ring + `inotify` + `memchr` SIMD `8 KB` scanner + `50 GiB` `O(log N)` sparse binary seek + streaming `.gz`/`.zst` rotated reader + S3 cold archive shipper (`AGENT_ALLOWED_LOG_ROOTS` per-open `(dev, ino)` TOCTOU containment, `AGENT_LOG_PATHS` `source=path` + 1-level `*` up to `64`, `DEFAULT_LOG_ARCHIVE_INTERVAL=60s`) + `mpsc::channel(512)` `try_send`, and `k8s_relay.rs` bounded K8s NAT proxy (`<= 4 MiB` raw / `700 KiB` tunnel frame).
   - Fail-closed root jails (`AGENT_ALLOWED_VOLUME_ROOTS`, `AGENT_ALLOWED_LOCAL_NFS_ROOTS`, explicit empty `AGENT_ALLOWED_LOG_ROOTS=""`), `AGENT_ALLOWED_SYSTEMD_UNITS` + permanent denylist, `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` (`AGENT_K8S_SA_DIR`), fail-closed `AGENT_TOKEN_FILE` path checks, and `AGENT_ENABLE_HOST_SHELL=false` default.
4. **Pure-Rust Zero-C Supply-Chain Invariant (`deny.toml`)**:
   - Strictly forbid adding C-linked TLS/AWS/zlib crates (`openssl`, `openssl-sys`, `aws-lc-sys`, `aws-lc-rs`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys`). Use `rustls + ring`, `p256`/`rcgen`/`x509-parser`, `ed25519-dalek`, `flate2` (`rust_backend`), `common::log_archive` pure-Rust RFC 8878 `.zst` Raw/RLE (`0` `zstd-sys` in `crates/common` and non-dev `crates/control-plane`, while Linux/`musl` `crates/k8s-agent` keeps `zstd` for backup streaming & type-2 `.zst` rotated fallback), and in-house SigV4 clients.

## 4. `ponytail` Scope, Readable Rust 2024 & Anti-Toy Invariants (`LES-001`, `LES-008`)
- **Readable Rust (`ponytail` Syntax-Only Scope)**: Write clear, boring Rust readable by developers new to Rust. Prefer concrete structs/enums and plain functions over single-implementation traits, `macro_rules!`/proc-macro magic, complex lifetime gymnastics, or `Pin<Box<dyn Future>>`. **CRITICAL BOUNDARY**: `ponytail` applies strictly to syntax and code simplicity — it **NEVER** justifies bypassing HA state locality, atomic crash recovery, bounded backpressure, PostgreSQL 16 RLS (`app_user` `NOBYPASSRLS`), or 3-Class Real-Boundary Testing with local toy shortcuts.
- **Error Handling**:
  - `crates/common` & domain errors: `#[derive(Debug, thiserror::Error)]`.
  - Binaries & startup: `anyhow::Context` with `?` propagation.
  - Axum HTTP handlers: map domain errors to `AppError` implementing `IntoResponse` (log details via `tracing::error!`, return sanitized client JSON — never raw SQL/file paths).
- **Strictly Forbidden in Production & Test Code (`antiToyEditGate`)**:
  - `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `let _ = fallible()`.
  - `unsafe` blocks without explicit necessity and a `// SAFETY:` invariant proof.
  - Mock/fake/seed-theater code (`Math.random()`, fake `100%` metrics on empty telemetry, synthetic hosts), internal repo/trait mocks (`MockRepo`, `mockall`, `#[automock]`), silent `DATABASE_URL` early-return test skips, and static `fs.readFileSync` source-regex test theater (`LES-002`, `LES-008`). Offline nodes report real offline status and render `--`.
- **Tokio & Concurrency Safety**:
  - Offload sync file I/O, compression, crypto, or CPU work `> 100µs` to `tokio::task::spawn_blocking`.
  - NEVER hold `std::sync::MutexGuard` or `RwLock` guards across `.await`.
  - Bound all ingestion/request channels (`mpsc::channel(cap)` — `mpsc::unbounded_channel()` is blocked by `antiToyEditGate`), enforce timeouts on every DB/network call, and listen to `CancellationToken` on every background task.

## 5. PostgreSQL 16 ACID, RLS & Secret Hygiene (`LES-004`)
- **SQLx Only**: Parameterized `sqlx::query` / `sqlx::query_as` only — zero string-concatenated SQL. Enforce `workspaces` + `workspace_id` `FORCE ROW LEVEL SECURITY` across workspace-scoped tables (`app_user` `NOBYPASSRLS`). Never perform HTTP/RPC calls inside open DB transactions.
- **Zero Secrets**: Never embed passwords, DSNs, private keys, or tokens in code, tests, docs, or scratch scripts. Load runtime config from environment variables (or `ALLOWED_SECRET_OVERLAY_KEYS`), redact secrets in `Debug` impls (`secrecy::SecretString`), and skip sensitive fields in `#[tracing::instrument(skip(...))]`.

## 6. Vue 3 Calm Operational Design System (`tokens.css`)
- **9 Canonical Routes**: `/login` + 8 sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).
- **Dual-Theme Discipline**: Use `tokens.css` variables (`:root` + `[data-theme="light"]`). Zero hardcoded neon hex or `rgba(15, 23, 42, ...)` outside `tokens.css`.
- **Operational Anatomy**: Header (Title + 1 Primary CTA) -> optional compact summary strip -> URL-persistent tabs (`?tab=`) -> Filter Toolbar + Clean Operational Table/Cards. Healthy states use a `6px` dot + neutral text; colored pills strictly for warnings/errors. Wrap overlays in `<Teleport to="body">` with `--z-stepup: 140` (`StepUpTotpModal.vue`) strictly above `--z-drawer: 40` and `--z-modal: 100` (`LES-012`), keep `build.assetsInlineLimit: 0` (`LES-011`), and pair responsive breakpoints at `768px / 767.98px`. (`/workloads` spans 4 sections: `Workloads` [`Resources`, `Helm Releases`, `Topology`, `RBAC`], `Compose Stacks`, `Volumes & Networks`, `Images & Registries`.)

## 7. Configuration Discipline, Zero Silent Fallbacks & `test-support` Isolation (`LES-007`)
- **Single Env Source (`config/`)**: Parse ALL runtime environment variables exclusively inside `crates/control-plane/src/config/` (`AppConfig` / `MigratorCliConfig`) and `crates/k8s-agent/src/config/` (`AgentConfig`). Runtime constructors MUST consume `AppConfig` / `AgentConfig` — zero hidden `std::env::var` calls in handlers and zero orphaned `::default()` production wiring.
- **Fail-Fast & Fail-Closed Defaults**: `TELEGRAM_API_BASE_URL` enforces `https://` at `AppConfig` startup (unless `test-support`), `S3_AUDITOR_REGION` / `AWS_REGION` are mandatory when S3 keys are configured, `S3_AUDITOR_ENDPOINT_URL` / `AWS_ENDPOINT_URL` (`S3_ENDPOINT_URL`) reject userinfo/query/fragment at config/URL-build time and enforce `https://` when constructing `S3AuditorClient` or signing S3 backup operations (unless `test-support` is enabled), `AGENT_MTLS_PROXY_HEADER_MODE` defaults to `off`, `METRICS_PUBLIC_ALLOW` defaults to `false`, `SECRETS_MANAGER_SECRET_ID` restricts overlays strictly to the 6-key `ALLOWED_SECRET_OVERLAY_KEYS` allowlist, agent `volume_dir` / `local_nfs` / Compose root jails default empty (fail-closed), and K8s NAT relay defaults `AGENT_K8S_ALLOW_CIDRS` empty (rejecting loopback/link-local/IMDS/ULA overlap) and `AGENT_K8S_IN_CLUSTER=false` (`AGENT_K8S_SA_DIR=/var/run/secrets/kubernetes.io/serviceaccount`).
- **Zero Silent Tenant Fallbacks**: NEVER fall back to `DEFAULT_WORKSPACE_ID` (`00000000-0000-0000-0000-000000000001`) at runtime. Tenant routes/WS reject missing or blank `X-Workspace-Id` with `400 INVALID_INPUT`. Auth endpoints resolve membership strictly from PostgreSQL (`workspace_members`).
- **`test-support` Feature Isolation**: Gate ALL insecure test helpers, SSRF/TLS relaxations, and synthetic test hooks behind `#[cfg(any(test, feature = "test-support"))]` so production `--release` binaries compile cleanly with zero test bypasses.
- **Dynamic Runtime Probing (`k8s-agent`)**: Detect Linux page size dynamically from `/proc/self/auxv` (`AT_PAGESZ = 6`, optional `AGENT_OS_PAGE_SIZE`), and resolve hostname dynamically (`AGENT_HOSTNAME` -> `HOSTNAME` -> `COMPUTERNAME` -> `/proc/sys/kernel/hostname` -> `/etc/hostname`).

## 8. Principal 5-Axis `[SYSTEM_MODEL]` & 3-Class Real-Boundary Testing (`LES-008`, `DEC-012`)
- **5 Mandatory `[SYSTEM_MODEL]` Axes** (locked via `architect` Mini-ADR for DB/concurrency/tunnel/HA/auth changes and verified on coder dispatch by `systemModelDispatchGate`):
  1. **Topology & HA State Locality**: Single-replica vs `HA_MODE=cluster` (`:8081` HMAC mesh, PG16 advisory leader, `LISTEN/NOTIFY`, `UNLOGGED` coordination tables) — never hide cluster-wide state in process-local RAM.
  2. **Crash & Partial-Failure Atomicity**: Authoritative PG16 truth, explicit short `sqlx` transactions, idempotent retries/leases, fail-closed defaults, zero HTTP/RPC inside open DB transactions.
  3. **Concurrency, Backpressure & Timeouts**: Bounded `mpsc::channel(cap)` (`try_send` drop accounting — never `unbounded_channel`), `spawn_blocking` for `> 100µs` CPU/crypto/sync IO, zero `std::sync::MutexGuard` across `.await`, explicit timeouts & `CancellationToken` drain.
  4. **Blast-Radius & Tenancy/RLS**: Strict `X-Workspace-Id` (`400 INVALID_INPUT`), `app_user` (`NOBYPASSRLS`) + `FORCE ROW LEVEL SECURITY`, Write-Only S3 IAM + `env:` secret refs.
  5. **Real-Boundary 3-Class Testing**: Class 1 (pure domain/wire/crypto invariants), Class 2 (real PG16 `app_user` `NOBYPASSRLS` + LIFO cleanup — zero silent `DATABASE_URL` early-return skips or `MockRepo`/`automock`), Class 3 (real Axum/agent loopback wire boundary + live 5-Gate E2E).
