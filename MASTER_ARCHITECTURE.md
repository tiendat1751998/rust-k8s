# `k8sagents-rust` — Master Architecture

> Single-Source-of-Truth architectural specification for `k8sagents-rust`: a Zero-SSH, self-hosted infrastructure control plane for Bare-Metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes clusters (**1–200 nodes**).

## 1. System Envelope & Design Goals

- **Target Fleet Scale**: **1–200 managed nodes** (bare-metal Linux hosts, Docker Standalone/Swarm engines, and Kubernetes clusters) with zero external caches, message brokers, or external time-series engines.
- **Zero-SSH Control Model**: Managed hosts run a lightweight outbound-only agent (`k8s-agent`) with **zero external listening ports**. Host shell PTY access is disabled by default (`AGENT_ENABLE_HOST_SHELL=false`) and requires explicit opt-in plus TOTP step-up verification.
- **Single-Database Simplicity**: PostgreSQL 16 handles relational inventory, `SKIP LOCKED` job scheduling, partitioned time-series metrics, Row-Level Security (RLS), and append-only audit logs.
- **Canonical Counts (Phase 1 Locked)**: **3 crates** (**2 binaries**), **8 backend domain modules**, **14 PostgreSQL 16 core tables**, and **9 frontend routes** (`/login` + **8 operational sidebar screens**).

## 2. End-to-End Topology

```mermaid
flowchart LR
  Browser["Operator Browser (Vue 3 SPA)"] -->|"HTTPS / WSS / SSE (:8080)"| CP["control-plane (:8080 Axum + Tower)"]
  DevUI["Vite Dev Server (:3000)"] -.->|"Dev Proxy /api/*"| CP
  CP -->|"Direct LAN :6443 (Option kube::Client)"| K8s["Kubernetes API Server (:6443)"]
  CP -->|"SQLx + TLS + RLS + SKIP LOCKED"| PG["PostgreSQL 16 (14 Core Tables)"]
  Agent["k8s-agent (127.0.0.1:9100 health only)"] -->|"Outbound Keep-Alive WSS/TLS (/api/v1/agents/tunnel)"| CP
  Agent -->|"Unix Socket"| Docker["/var/run/docker.sock (Standalone & Swarm)"]
  Agent -->|"Read /proc + inotify 4 MiB Ring"| Host["Bare-Metal Linux Host"]
  Agent -->|"zstd + X25519 + AES-256-GCM Stream"| Backup["S3 Write-Only/WORM or Local/NFS"]
```

## 3. Cargo Workspace (Rust 2024 — 3 Crates, 2 Binaries)

| Crate | Kind | Bind / Footprint | Responsibility |
| :--- | :--- | :--- | :--- |
| `crates/common` | Library | Pure domain (`0` runtime deps) | Shared DTOs, validated domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` RPC enums, `InStreamRedactor`, typed error codes. |
| `crates/control-plane` | Binary | `:8080` (`frontend-vue` dev `:3000`) | Central REST/WS/SSE server (`axum`, `tower`, `tower-http`), PostgreSQL 16 state + `SKIP LOCKED` scheduler (`sqlx` + `rustls` + `sqlx::migrate!`), direct LAN `:6443` `kube-rs` client (`Option<kube::Client>`), Outbound Agent Tunnel Hub, embedded Vue 3 SPA (`rust-embed`). |
| `crates/k8s-agent` | Binary | `127.0.0.1:9100` (health only), **0 external ports** | Static `musl` Linux binary (`#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU), persistent outbound WSS/TLS tunnel to `:8080/api/v1/agents/tunnel`, `/proc` collector (`tokio::sync::watch`), `bollard` Docker/Swarm driver, `4 MiB` circular log ring, streaming encrypted backups, opt-in TOTP Host PTY. |

### Locked Core Crate Stack

- **Async & HTTP**: `tokio`, `axum`, `tower`, `tower-http`, `tokio-tungstenite`
- **Database**: `sqlx` (PostgreSQL 16 + `rustls` + `sqlx::migrate!`)
- **Orchestration & Containers**: `kube` (`kube-rs`), `bollard`
- **Agent Systems & Compression**: `memchr` (`memchr::memmem`), `notify` (`inotify`), `zstd`
- **Security & Auth**: `aes-gcm`, `x25519-dalek` (or `age` envelope), `argon2`, `totp-rs`
- **Diagnostics & Serialization**: `thiserror`, `anyhow`, `tracing`, `serde`

## 4. Exact 8 Phase-1 Backend Domain Modules & API Surface

All backend logic in `crates/control-plane` is organized into **8 domain modules** exposed across **9 canonical `/api/v1/*` route groups** (`auth`, `agents/tunnel`, `hosts` & `clusters`, `workloads`, `metrics`, `logs`, `alerts` & `incidents`, `backups`, `automation` & `settings`/`audit`) plus `/healthz`, `/readyz`, and `/metrics`:

| # | Module | Primary Scope & Protocols |
| :--- | :--- | :--- |
| 1 | `auth` | Argon2id password hashing, JWT + Refresh token rotation, TOTP MFA & `30s` step-up verification (`X-Step-Up-Token`), scoped API keys, Workspace RBAC (`admin` / `operator` / `viewer`, plus `users.is_superadmin`). |
| 2 | `inventory` | Workspaces, Bare-Metal Linux nodes, Outbound Agent Tunnel Hub (`/api/v1/agents/tunnel`), typed `systemd`/disk/process commands, opt-in TOTP Host PTY, K8s & Swarm cluster registry. |
| 3 | `workloads` | K8s Deployments, StatefulSets, DaemonSets, Pods, Jobs, Services, Ingress, ConfigMaps, PVCs (Scale/Restart/Rollback, Node Cordon/Drain, Pod SSE logs & WS exec via `kube-rs`); Docker Containers & Swarm Services/Nodes via `bollard` over agent tunnel. |
| 4 | `telemetry` | `15s` node/container metrics batch insert into partitioned PG16 tables; `10s` background health probe recording explicit `checked_at` (offline nodes render `--`, never fabricated values). |
| 5 | `logs` | Zero-heap `4 MiB` byte-ring + OS-rotated `/var/log/pods`, Docker & `journald` `memchr` scatter-gather + `100ms` WS micro-batching (`<= 200` lines/tick) + `InStreamRedactor`. |
| 6 | `alerts` | Threshold rules, silences, fingerprint-based incident grouping/triage, Webhook & Telegram delivery. |
| 7 | `backups` | Multi-DB (`postgres`, `mysql`, `mongodb`, `valkey`) + `volume_dir` streaming backups over Host CLI or `docker:<container>/...` `bollard` Exec with Agent-Local Secret Refs (`env:...`), `zstd` + `X25519` + `AES-256-GCM`, `statvfs` guard, `bwlimit_kbps`, GFS retention, `auto_verify`, async `202` progress, 3-layer safe rollback, and TOTP-gated cross-node/clone restore. |
| 8 | `automation` | Event-trigger to compiled typed `AgentCommand` actions, pre-approved runbooks, workspace settings, and immutable audit log. |

## 5. Exact 14 PostgreSQL 16 Core Tables

Managed exclusively via `sqlx::migrate!` with `workspace_id` Row-Level Security (RLS) on all 10 workspace-scoped tables:

1. `workspaces` *(Global; seeded default `00000000-0000-0000-0000-000000000001` for seamless single-org & zero-migration multi-tenant scaling)*
2. `users` *(Global)*
3. `workspace_members` *(Global)*
4. `auth_sessions` *(Global)*
5. `clusters` *(RLS)*
6. `nodes` *(RLS)*
7. `node_metrics_raw` *(RLS, Declarative Daily Range Partitioned, 7-day retention via `DROP TABLE`)*
8. `node_metrics_1m` *(RLS, Declarative Monthly Range Partitioned, 90-day retention via `DROP TABLE`)*
9. `alert_rules` *(RLS)*
10. `incidents` *(RLS)*
11. `backup_policies` *(RLS)*
12. `backup_runs` *(RLS)*
13. `automation_playbooks` *(RLS)*
14. `audit_events` *(RLS, Declarative Monthly Range Partitioned, 365-day append-only)*

## 6. Frontend Architecture (Exact 9 Routes)

Embedded inside `crates/control-plane` via `rust-embed` (Vue 3 SPA in `frontend-vue`, Vite dev server `:3000`) using the Calm Operational Design System (`tokens.css` dual-theme Dark/Light variables, `6px` status dots for healthy states, `<Teleport to="body">` modals):

- **Auth Route (1)**: `/login`
- **Operational Sidebar Screens (8)**: `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`

## 7. Agent Memory & Security Invariants

- **Bounded Log Engine**: Pre-allocated `Box<[u8; 4 * 1024 * 1024]>` (`4 MiB` `dmesg`-style circular byte slab), `inotify` watch on host/container logs, SIMD `8 KB` reverse chunk scan via `memchr::memmem`, `[repeated xN]` storm coalescing, and bounded `mpsc::channel(512)` with `try_send` incrementing `dropped_logs_total` under backpressure.
- **Zero-Trust Backup Envelope**: Agent receives only the workspace's `X25519` public key and Agent-Local Secret Ref (`env:PG_BACKUP_DSN`). Raw credentials never cross the control plane, and compromised agents cannot decrypt existing snapshots.
- **Tunnel & Host Shell Safety**: All agent commands are strongly typed `AgentCommand` variants (no arbitrary shell injection). Opt-in Host PTY stays off (`AGENT_ENABLE_HOST_SHELL=false`) unless explicitly enabled on the host and authorized by an `admin` with TOTP step-up.

## 8. Phase 1 Core vs Phase 2 Production Roadmap (2.1 -> 2.5)

| Track | Scope |
| :--- | :--- |
| **Phase 1 Core (Shipped)** | Complete 3 crates (2 binaries), 8 backend domain modules, 14 PostgreSQL 16 tables, 9 frontend routes (`/login` + 8 sidebar screens), `PostgreSQL` + `Volume/Directory` streaming encrypted backups. |
| **Phase 2.1 (Active Design)** | Enterprise Multi-DB Streaming Backup & DR (`postgres`, `mysql`, `mongodb`, `valkey`, `volume_dir`; Host CLI + `docker:<container>/...`; Async `202` + `FrameKind::BackupProgress` lease heartbeat; 3-Layer Safe Rollback + Cross-Node/Clone Restore; `statvfs` disk guard + GFS retention; replica-safe lag check; `auto_verify` + failure incident alerting; `bwlimit_kbps` throttling; see [Phase 2.1 Spec](docs/superpowers/specs/2026-11-25-phase2-1-enterprise-multidb-backup-dr-design.md)). |
| **Phase 2.2 – 2.5 Roadmap** | **2.2**: Multi-path glob logs, giant-file (`50 GB+`) `O(log N)` timestamp seek, `.gz`/`.zst` rotated reader & S3 `.zst` cold archive.<br>**2.3**: Live edge `musl` rollout (`10.10.10.133`), DB replication topology, lag monitoring & Step-Up failover console.<br>**2.4**: DevSecOps posture (TLS cert expiry scanner, host port/config drift audit, zero-downtime `AGENT_AUTH_TOKEN` rotation).<br>**2.5**: K8s-over-Tunnel NAT relay, Helm v3 Release UI/API, async LLM Incident RCA, and GitOps PRs + interactive Telegram approvals. |
