# 01 — Code & Architecture Standards

> Binding engineering invariants for all Rust, PostgreSQL 16, and Vue 3 code in `k8sagents-rust`.

## 1. Semantic Navigation First (`LES-005`)
- Always query **`rust-analyzer-mcp`** (hover, definitions, references, diagnostics) and **`codegraph`** (`codegraph_explore` with `projectPath: "d:\\project\\k8sagents-rust"`) **BEFORE** plain text grep/find or reading files blindly.
- Inspect complete symbol definitions, callers/callees, and `Cargo.toml` / `Cargo.lock` crate versions before editing. Cite `file:line` evidence for every change.

## 2. File Modularity & Size Ceilings
- Absolute hard ceiling: **`< 500 lines/file`** across `.rs`, `.vue`, `.ts`, and `.css`.
- **Vue 3 Co-location**: `.vue` single-file components keep `<template>`, `<script setup>`, and `<style scoped>` together **`<= 450` lines**. Never create empty pass-through wrapper components or detach component-private CSS into global folders.

## 3. Canonical 3-Crate Rust 2024 Workspace
1. **`crates/common`**:
   - Shared API/agent DTOs, validated domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`, and shared `common::s3` canonicalization/validation (`aws_pct_encode`, `validate_s3_key`, `parse_s3_uri_parts`, `build_s3_object_url`).
   - Zero `axum`, `sqlx`, or `tokio` runtime leakage into pure domain models.
2. **`crates/control-plane`** (`:8080`, dev Vite UI `:3000`):
   - `axum` + `tower` + `sqlx` PostgreSQL 16 + `kube-rs` direct LAN `:6443` + Outbound Agent Tunnel Hub + `rust-embed` Vue 3 UI.
   - **8 Phase-1 Domain Modules**: `auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`.
   - **9 Canonical `/api/v1/*` Route Groups** + `/healthz`, `/readyz` & `/metrics`.
   - **14 PostgreSQL 16 Core Tables**: 4 global identity tables + 10 workspace-scoped RLS / partitioned tables managed via `sqlx::migrate!` (zero external brokers or caches).
3. **`crates/k8s-agent`** (static `musl` Linux binary):
   - `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU.
   - **Zero public inbound ports**: loopback-only health on `127.0.0.1:9100`; all control-plane interaction flows over a persistent Outbound Keep-Alive WSS/TLS stream to `control-plane :8080/api/v1/agents/tunnel`.
   - Telemetry & Collectors: `/proc` metrics via `tokio::sync::watch`, `bollard` over `/var/run/docker.sock` (Docker Standalone & Swarm), `4 MiB` `dmesg`-style byte-ring + `inotify` + `memchr` SIMD `8 KB` log scanner + `mpsc::channel(512)` `try_send`.
   - Host PTY: Opt-in TOTP-gated Host PTY **disabled by default** via `AGENT_ENABLE_HOST_SHELL=false`.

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
- **SQLx Only**: Parameterized `sqlx::query` / `sqlx::query_as` only — zero string-concatenated SQL. Enforce `workspaces` + `workspace_id` Row-Level Security (RLS) across workspace-scoped tables. Never perform HTTP/RPC calls inside open DB transactions.
- **Zero Secrets**: Never embed passwords, DSNs, private keys, or tokens in code, tests, docs, or scratch scripts. Load runtime config from environment variables, redact secrets in `Debug` impls (`secrecy::SecretString`), and skip sensitive fields in `#[tracing::instrument(skip(...))]`.

## 6. Vue 3 Calm Operational Design System (`tokens.css`)
- **9 Canonical Routes**: `/login` + 8 sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).
- **Dual-Theme Discipline**: Use `tokens.css` variables (`:root` + `[data-theme="light"]`). Zero hardcoded neon hex or `rgba(15, 23, 42, ...)` outside `tokens.css`.
- **Operational Anatomy**: Header (Title + 1 Primary CTA) → optional compact summary strip → URL-persistent tabs (`?tab=`) → Filter Toolbar + Clean Operational Table/Cards. Healthy states use a `6px` dot + neutral text; colored pills strictly for warnings/errors. Wrap overlays in `<Teleport to="body">` and pair responsive breakpoints at `768px / 767.98px`.

## 7. Configuration Discipline, Zero Silent Fallbacks & `test-support` Isolation (`LES-007`)
- **Single Env Source (`config/`)**: Parse ALL runtime environment variables exclusively inside `crates/control-plane/src/config/` (`AppConfig`) and `crates/k8s-agent/src/config/` (`AgentConfig`). Runtime constructors (`NotifierClient::from_config`, S3/DB/auth/probe modules) MUST consume `AppConfig` / `AgentConfig` — zero hidden `std::env::var` calls in handlers and zero orphaned `::default()` production wiring. Fail fast on invalid config: `TELEGRAM_API_BASE_URL` enforces `https://` at `AppConfig` startup (unless `test-support` is enabled), `S3_AUDITOR_REGION` / `AWS_REGION` are mandatory when S3 keys are configured, and `S3_AUDITOR_ENDPOINT_URL` / `AWS_ENDPOINT_URL` (`S3_ENDPOINT_URL`) reject userinfo/query/fragment at config/URL-build time and enforce `https://` when constructing `S3AuditorClient` or signing S3 backup operations (unless `test-support` is enabled).
- **Zero Silent Tenant Fallbacks**: NEVER fall back to `DEFAULT_WORKSPACE_ID` (`00000000-0000-0000-0000-000000000001`) at runtime. Tenant-scoped HTTP routes and WebSocket streams MUST enforce explicit `X-Workspace-Id` (or workspace-scoped API key binding) and reject missing/blank headers with `400 INVALID_INPUT`. Auth endpoints (`/api/v1/auth/{login,login/mfa,refresh,logout,me}`) resolve active workspace membership strictly from PostgreSQL (`workspace_members`).
- **`test-support` Feature Isolation**: Gate ALL insecure test helpers, SSRF/TLS relaxations, and synthetic test hooks behind `#[cfg(any(test, feature = "test-support"))]` so production `--release` binaries compile cleanly with zero test bypasses.
- **Dynamic Runtime Probing (`k8s-agent`)**: Detect Linux host memory page size dynamically from `/proc/self/auxv` (`AT_PAGESZ = 6`, optional `AGENT_OS_PAGE_SIZE` override) rather than hardcoding `4096`, and resolve hostname dynamically (`AGENT_HOSTNAME` -> `HOSTNAME` -> `COMPUTERNAME` -> `/proc/sys/kernel/hostname` -> `/etc/hostname`).
