# Architecture Decision Records (ADRs)

> Binding architectural rationale for `k8sagents-rust`. Every decision targets a single-binary self-hosted deployment managing **1–200 nodes** with minimal operational dependencies.

## Summary Matrix

- **Workspace**: **3 crates** (`crates/common`, `crates/control-plane`, `crates/k8s-agent`), **2 binaries** (`control-plane :8080`, `k8s-agent` `127.0.0.1:9100`).
- **Backend & Data**: **8 domain modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`), **14 PostgreSQL 16 core tables** (`workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`).
- **Frontend**: **9 routes** (`/login` + **8 operational sidebar screens**: `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

---

## ADR-001: 3-Crate Rust 2024 Monorepo over Polyglot Microservices

- **Decision**: Organize the system into **3 Cargo crates** producing **2 static/self-contained binaries** (`control-plane` and `k8s-agent`) sharing pure DTOs and typed RPC contracts in `crates/common`.
- **Rationale**:
  - Compile-time checking across `AgentCommand`, `AgentResponse`, and `TunnelFrame` eliminates schema drift between server and agent.
  - Rust 2024 eliminates runtime garbage-collection pauses and lets `k8s-agent` hit `< 20 MiB` RSS and `< 0.5%` idle CPU as a static `musl` binary.
- **Rejected Alternative**: Splitting into independent microservices per domain or running separate language runtimes; introduces serialization overhead, operational sprawl, and zero benefit at 1–200 nodes.

## ADR-002: PostgreSQL 16 as Sole Store (Partitions + `SKIP LOCKED` + RLS)

- **Decision**: Use **PostgreSQL 16** (14 core tables via `sqlx::migrate!`) for relational inventory, daily/monthly partitioned telemetry, `SKIP LOCKED` job scheduling, and append-only audit logs—with **zero** external time-series databases, distributed message brokers, external search clusters, or in-memory cache daemons.
- **Rationale**:
  - At `1–200` nodes (`15s` batch inserts = `~13` rows/sec peak), native PostgreSQL 16 declarative range partitioning (`node_metrics_raw` 7-day, `node_metrics_1m` 90-day, `audit_events` 365-day) keeps ingestion flat and drops expired partitions instantaneously via `DROP TABLE`.
  - `FOR UPDATE SKIP LOCKED` provides atomic, lock-free job claiming for `backups` and `automation` without operating an external queue broker.
- **Trade-off**: Scales cleanly to `<= 200` nodes; beyond `200` nodes, Phase 2 adds optional S3 `.zst` cold log archiving rather than changing the Phase 1 database topology.

## ADR-003: Outbound-Only Agent Tunnel & Disabled-by-Default Host PTY

- **Decision**: `k8s-agent` exposes **zero external listening ports** (only loopback `127.0.0.1:9100` for local health checks) and dials an outbound Keep-Alive WSS/TLS stream to `control-plane :8080/api/v1/agents/tunnel`. Interactive Host PTY is **off by default** (`AGENT_ENABLE_HOST_SHELL=false`).
- **Rationale**:
  - Eliminates SSH keys, bastion hosts, and inbound firewall holes on managed bare-metal or edge nodes.
  - Typed `AgentCommand` enums enforce allowlisted `systemd`/disk/process/Docker actions; even if a user account is compromised, Host PTY cannot execute unless explicitly opted in on the target host and authorized via `admin` + TOTP step-up.

## ADR-004: Direct LAN `:6443` `kube-rs` vs Agent-Tunneled `bollard`

- **Decision**: `control-plane` connects directly to LAN Kubernetes API servers on `:6443` via `Option<kube::Client>`, while Bare-Metal and Docker (Standalone & Swarm) workloads execute through `k8s-agent` (`bollard` over `/var/run/docker.sock`).
- **Rationale**:
  - Direct `kube-rs` avoids proxying multi-megabyte Pod exec/log streams and K8s watch lists through a second WebSocket hop in Phase 1 LAN deployments.
  - Keeping the client optional (`Option<kube::Client>`) allows bare-metal/Docker-only environments to run cleanly without K8s dependencies.
- **Upgrade Path**: NATted Kubernetes clusters without LAN reachability are deferred to **Phase 2** (K8s-over-Tunnel relay).

## ADR-005: Fixed `4 MiB` `dmesg`-Style Ring Buffer & `memchr` SIMD Scanner

- **Decision**: Pre-allocate a single `Box<[u8; 4 * 1024 * 1024]>` circular byte slab in `k8s-agent` (`#[tokio::main(flavor = "current_thread")]`), watch logs via `inotify` (`notify`), scan history backwards in `8 KB` chunks using `memchr::memmem`, coalesce storms (`[repeated xN]`), and bound forwarding with `mpsc::channel(512)` + `try_send` (`dropped_logs_total`).
- **Rationale**:
  - Prevents heap fragmentation and OOM kills during container crash-loops or verbose log bursts while maintaining `< 20 MiB` RSS.
  - `InStreamRedactor` scrubs bearer tokens and secrets inline before micro-batching (`100ms`, `<= 200` lines/tick).

## ADR-006: One-Way `X25519 + AES-256-GCM` Backups & Agent-Local Secret Refs

- **Decision**: Backup policies store only Agent-Local Secret Refs (`env:...`) and an `X25519` public key. `k8s-agent` pipes `pg_dump` or `.tar.zst` through `zstd` + ephemeral `AES-256-GCM` wrapped with `X25519`, uploading artifacts and a `SHA-256` manifest to S3 Write-Only/WORM or Local/NFS.
- **Rationale**:
  - Neither `control-plane` nor PostgreSQL ever stores raw target database passwords or backup decryption keys.
  - Compromising a running host cannot decrypt historical WORM snapshots; restore requires an authorized operator providing the `X25519` private key behind TOTP step-up verification.

## ADR-007: Embedded Vue 3 SPA & Workspace-Scoped RLS from Day 1

- **Decision**: Embed `frontend-vue` inside `control-plane :8080` via `rust-embed` (Vite dev server `:3000`) using the Calm Operational Design System (`tokens.css`), seed initial workspace `00000000-0000-0000-0000-000000000001` in migration `0001` (or `BOOTSTRAP_WORKSPACE_*`), and isolate every tenant query behind PostgreSQL RLS (`SELECT set_config('app.workspace_id', $1, true)`).
- **Rationale**:
  - Single-binary deployment requires zero extra web containers or static CDN setup.
  - Seeding an initial workspace row keeps single-organization bootstrap simple while enforcing strict multi-tenant RLS isolation (extended by `ADR-009` / `DEC-010` to forbid silent runtime fallbacks to `00000000-0000-0000-0000-000000000001`).

## ADR-009: Production Configuration Externalization, Zero-Fallback Tenant Isolation, S3/TOTP Hardening & `test-support` Feature Isolation

> Cross-reference: [`decision_log.jsonl`](../memory/decision_log.jsonl) (`DEC-008` Phase 1 baseline, `DEC-009` Phase 2.1 Multi-DB Backup & DR architecture, **`DEC-010`** implementing `ADR-009`).

- **Decision**:
  1. **Single-Source Configuration & Fail-Fast Validation**: Externalize all runtime knobs (`AppConfig` in `crates/control-plane/src/config/{mod,parsers,sections}.rs`, `AgentConfig` in `crates/k8s-agent/src/config/{mod,parsers}.rs`), eliminate orphaned `::default()` production wiring (e.g., `NotifierClient::from_config`), fail fast at startup when `S3_AUDITOR_REGION` or `AWS_REGION` is omitted with S3 keys or when `TELEGRAM_API_BASE_URL` is non-`https://`, and ensure `S3_AUDITOR_ENDPOINT_URL` / `AWS_ENDPOINT_URL` (`S3_ENDPOINT_URL`) reject userinfo/query/fragment and enforce `https://` when constructing `S3AuditorClient` or signing S3 backup operations (unless `test-support` is enabled).
  2. **Zero Silent Tenant Fallbacks**: Delete `WorkspaceId::default_workspace()` / `DEFAULT_WORKSPACE_ID` fallback usage from production runtime paths. Tenant `/api/v1/*` routes and WebSockets require explicit `X-Workspace-Id` (`400 INVALID_INPUT` when missing/blank) or bound API-key scope; `/api/v1/auth/{login,login/mfa,refresh,logout,me}` resolve workspace membership directly from `workspace_members` (`403 FORBIDDEN` if empty), and `/me` narrows `profile.workspaces` when authenticated via scoped API key.
  3. **Auth, Settings/SLO, S3 & Agent Runtime Hardening**: Reject API-key / non-session callers with `403 FORBIDDEN` on `/api/v1/auth/totp/{enroll,verify}`; expose per-workspace `slo_target_pct` (`(0.0, 100.0]`) and `slo_window_days` (`1..=365`) on `GET/PUT /api/v1/settings` and `GET /api/v1/alerts/slos`; consolidate SigV4/URI encoding (`aws_pct_encode`) and traversal/backslash rejection (`validate_s3_key`) in shared `crates/common::s3`; compute `/readyz` staleness dynamically as `max(READINESS_PROBE_INTERVAL_SECS * 3, 30s)`; detect Linux host memory page size dynamically via `/proc/self/auxv` (`AT_PAGESZ = 6`); and derive enrollment tunnel URLs via `PUBLIC_CONTROL_PLANE_URL`.
  4. **Cargo `test-support` Feature Isolation**: Gate all test-only insecure HTTP/SSRF/loopback relaxations and helpers behind `#[cfg(any(test, feature = "test-support"))]` so release binaries (`cargo build --release --bin control-plane`, `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) ship zero test bypasses while full CI runs clippy on both `--lib --bins` and `--all-targets --all-features`.
- **Rationale**: Prevents cross-tenant fallback bugs, fail-open SSRF/TLS configurations, silent default-config drift, and test helper leakage into release artifacts.

## Phase 1 Core vs Phase 2 Future Backlog

- **Phase 1 Core**: All 3 crates (2 binaries), 8 domain modules, 14 tables, 9 frontend routes, and `PostgreSQL` + `Volume/Directory` streaming encrypted backups.
- **Phase 2 Future Backlog** *(after Phase 1 stabilizes & demand warrants)*:
  1. `MySQL/MariaDB`, `MongoDB`, and `Valkey` (in-memory RDB snapshot) backup drivers on the shared `zstd + X25519 + AES-256-GCM` streaming pipeline.
  2. Helm v3 Release UI/API.
  3. Async LLM Incident RCA assistant.
  4. GitOps auto-PR & interactive Telegram callback bot.
  5. Optional S3 `.zst` cold log archive (>200 nodes) & K8s-over-Tunnel relay (NATted K8s clusters without LAN).
