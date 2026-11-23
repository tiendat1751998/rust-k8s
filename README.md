# k8sagents-rust

Zero-SSH, self-hosted infrastructure control plane written in **Rust 2024** for Bare-Metal Linux Hosts, Docker (Standalone & Swarm), and Kubernetes Clusters (**1–200 nodes**).

Single-binary control plane (`axum` + PostgreSQL 16 + embedded Vue 3 SPA) paired with a static `musl` Linux agent (`< 20 MiB` RSS, `< 0.5%` idle CPU, **zero external listening ports**) over a persistent outbound Keep-Alive WSS/TLS tunnel.

## Architecture & Core Counts (Phase 1)

- **Cargo Workspace (3 crates, 2 binaries)**:
  - `crates/common` — Pure DTOs, domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`.
  - `crates/control-plane` (`:8080`) — `axum` + `tower` REST/WS/SSE server, PostgreSQL 16 + `SKIP LOCKED` scheduler (`sqlx` + `rustls` + `sqlx::migrate!`), direct LAN `:6443` `kube-rs` client (`Option<kube::Client>`), Outbound Agent Tunnel Hub, embedded Vue 3 SPA (`frontend-vue`, dev `:3000`).
  - `crates/k8s-agent` (`127.0.0.1:9100` loopback health only) — Static `musl` binary (`#[tokio::main(flavor = "current_thread")]`), `/proc` collector (`tokio::sync::watch`), `bollard` over `/var/run/docker.sock`, `4 MiB` circular byte slab (`memchr` + `inotify` + `mpsc::channel(512)`), `zstd + X25519 + AES-256-GCM` backups, opt-in TOTP Host PTY (`AGENT_ENABLE_HOST_SHELL=false` by default).
- **8 Backend Domain Modules**: `auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`.
- **14 PostgreSQL 16 Core Tables**: `workspaces` (seeded default `00000000-0000-0000-0000-000000000001`), `users`, `workspace_members`, `auth_sessions`, `clusters`, `nodes`, `node_metrics_raw` (7d daily partition), `node_metrics_1m` (90d monthly partition), `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events` (365d monthly append-only partition).
- **9 Frontend Routes**: `/login` + **8 Operational Sidebar Screens** (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

## Tech Stack

- **Backend**: Rust 2024 Edition, `tokio`, `axum`, `tower`, `tower-http`, `sqlx` (PostgreSQL 16 + `rustls`), `kube` (`kube-rs`), `bollard`, `tokio-tungstenite`, `memchr`, `notify`, `zstd`, `aes-gcm`, `x25519-dalek`, `argon2`, `totp-rs`, `thiserror`, `anyhow`, `tracing`, `serde`.
- **Frontend**: Vue 3 + Vite (`frontend-vue`, dev `:3000`, embedded in `control-plane` via `rust-embed`).
- **Database**: PostgreSQL 16 (zero external caches, message brokers, or external TSDBs).

## Documentation Index

| Document | Purpose |
| :--- | :--- |
| [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) | End-to-end topology, crates, modules, 14 tables, and Phase 1 vs Phase 2 roadmap |
| [AGENTS.md](AGENTS.md) | Project constitution, agent routing, and verification gates |
| [.agents/context/architecture.md](.agents/context/architecture.md) | Runtime sequence diagrams, tunnel framing, log ring, and backup crypto details |
| [.agents/context/architecture-decisions.md](.agents/context/architecture-decisions.md) | Architecture Decision Records (ADRs) and rationale |
| [.agents/context/database-schema.md](.agents/context/database-schema.md) | Complete PostgreSQL 16 DDL for all 14 tables, RLS policies, and partitions |
| [.agents/context/coding-standards.md](.agents/context/coding-standards.md) | `ponytail` simplicity ladder, Rust 2024 ownership/error/async rules, SQLx, Vue 3 |
| [.agents/context/api-contracts.md](.agents/context/api-contracts.md) | Canonical `/api/v1/*` REST, WS, SSE, and `TunnelFrame` wire contracts |
| [.agents/context/security-policies.md](.agents/context/security-policies.md) | Argon2id, TOTP MFA & `30s` step-up, RBAC/RLS, and `X25519` backup policies |
| [.agents/context/performance-budgets.md](.agents/context/performance-budgets.md) | Physical latency SLAs, memory ceilings, and 200-node fleet sizing budgets |
| [.agents/context/product-spec.md](.agents/context/product-spec.md) | User personas, Zero-SSH workflows, 9 frontend route criteria, and phase boundaries |
| [.agents/context/business-rules.md](.agents/context/business-rules.md) | Domain state machines, Gherkin acceptance criteria, and anti-toy invariants |
| [.agents/context/deployment-topology.md](.agents/context/deployment-topology.md) | Port matrix, credential boundaries, failure recovery, and deployment profiles |
| [.agents/tasks/000-MASTER-TASK-INDEX.md](.agents/tasks/000-MASTER-TASK-INDEX.md) | 6-Wave `T001..T016` topological task backlog |
| [design-system/k8sselfhost/MASTER.md](design-system/k8sselfhost/MASTER.md) | Calm Operational UI design tokens, component anatomy, and responsive rules |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Static `musl` cross-compilation and `./deploy-agent.sh` rollout runbook |

## Local Development Quick Start

### Prerequisites

- Rust toolchain (`rustup` supporting Rust 2024 Edition)
- PostgreSQL 16 instance
- Node.js 20+ (for `frontend-vue` local Vite dev server on `:3000`)
- Optional: LAN Kubernetes cluster (`:6443`) and `/var/run/docker.sock` for live workload testing

### 1. Configure Environment

Export runtime environment variables (never commit real secrets or DSNs):

**`control-plane` (`:8080`)**
```bash
export DATABASE_URL="postgres://app_user@localhost:5432/k8sagents?sslmode=prefer"
export CONTROL_PLANE_ADDR="0.0.0.0:8080"
export JWT_SECRET="<32+ byte random secret>"
export MASTER_ENCRYPTION_KEY="<64-hex-chars>"
```

**`k8s-agent` (`127.0.0.1:9100`, managed edge nodes)**
```bash
export AGENT_ENABLE_HOST_SHELL="false"
```

### 2. Verify & Run Control Plane

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo run -p control-plane
```

`control-plane` runs `sqlx::migrate!` on startup, seeds the default workspace (`00000000-0000-0000-0000-000000000001`), and listens on `:8080`.

### 3. Frontend Dev Server (`:3000`)

```bash
cd frontend-vue
npm install
npm run dev
```

### 4. Agent Build & Rollout

Local builds do not auto-deploy. Cross-compile `k8s-agent` for static Linux `musl` and deploy managed hosts exclusively via `./deploy-agent.sh` (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

## Phase 1 Core vs Phase 2 Future Backlog

- **Phase 1 Core**: All 3 crates (2 binaries), 8 backend domain modules, 14 PostgreSQL 16 tables, 9 frontend routes, and `PostgreSQL` + `Volume/Directory` streaming encrypted backups.
- **Phase 2 Future Backlog** *(deferred until Phase 1 stabilizes & demand warrants)*:
  1. `MySQL/MariaDB`, `MongoDB`, and `Valkey` (in-memory RDB snapshot) backup drivers on the shared `zstd + X25519 + AES-256-GCM` streaming pipeline.
  2. Helm v3 Release UI/API.
  3. Async LLM Incident RCA assistant.
  4. GitOps auto-PR & interactive Telegram callback bot.
  5. Optional S3 `.zst` cold log archive (>200 nodes) & K8s-over-Tunnel relay (NATted K8s clusters without LAN).
