# Project State — Greenfield Baseline (10 Context Specs, Guardrails & 16 Atomic Tasks Complete)

> Last Updated: `2026-11-23` | Branch: `main` (greenfield) | Phase: **Phase 0/1 — Architecture, Business Rules, Topology, Guardrails & `T001..T016` Backlog Locked**

## 1. Current Workspace State
- **SSoT Documentation & Planning Status**:
  - **10 `.agents/context/*.md` specs** complete (`api-contracts.md`, `architecture.md`, `architecture-decisions.md`, `business-rules.md`, `coding-standards.md`, `database-schema.md`, `deployment-topology.md`, `performance-budgets.md`, `product-spec.md`, `security-policies.md`).
  - **Runtime Guardrails**: `.agents/epistemic-guard.json` (`orchestratorSourceGuard` + `readBeforeEditGate`) and `.agents/hooks.json` (exclusive `rust-backend-coder` routing) active.
  - **Task Backlog**: **16 Atomic Tasks (`T001..T016`) across 6 Waves** under [`.agents/tasks/000-MASTER-TASK-INDEX.md`](../tasks/000-MASTER-TASK-INDEX.md) complete.
  - **Core Docs & Design System**: `AGENTS.md`, `MASTER_ARCHITECTURE.md`, `README.md`, `docs/DEPLOYMENT.md`, `.agents/rules/01..03`, `.agents/memory/*`, and `design-system/k8sselfhost/*` (`MASTER.md` + 9 `pages/*.md`) locked.
- **Source Code Status**: `0` app source files (`crates/*`, `migrations/*`, `frontend-vue/*`, `deploy-agent.sh`) implemented yet on greenfield `main` — ready for code execution plan.

## 2. Locked Canonical Architecture Blueprint
- **Target Scale**: Self-hosted infrastructure control plane for **1–200** Bare-Metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes clusters.
- **Cargo Workspace (Rust 2024, 3 crates, 2 binaries)**:
  1. `crates/common`: shared DTOs, domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`.
  2. `crates/control-plane`: `:8080` (`axum` + `tower` + `sqlx` PG16 + `kube-rs` direct LAN `:6443` + Outbound Agent Tunnel Hub + `rust-embed` Vue 3 UI; dev Vite `:3000`).
  3. `crates/k8s-agent`: static `musl` binary, `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU, loopback-only `127.0.0.1:9100` health/metrics, zero public inbound ports, Outbound Keep-Alive WSS/TLS stream to `:8080/api/v1/agents/tunnel`, `/proc` via `tokio::sync::watch`, `bollard` over `/var/run/docker.sock`, `4 MiB` byte-ring + `inotify` + `memchr` SIMD `8 KB` scanner + `mpsc::channel(512)` `try_send`, `AGENT_ENABLE_HOST_SHELL=false` default.
- **Exact Inventory Targets**:
  - **8 Backend Domain Modules**: `auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`.
  - **14 PostgreSQL 16 Core Tables**: 4 global identity + 10 workspace-scoped RLS / partitioned tables via `sqlx::migrate!` (zero external brokers/caches).
  - **9 Canonical `/api/v1/*` Route Groups** + `/healthz`, `/readyz` & `/metrics`.
  - **9 Total Frontend Routes**: `/login` + **8 Operational Sidebar Screens** (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

## 3. Next Planned Steps
1. Scaffold Cargo workspace (`crates/common`, `crates/control-plane`, `crates/k8s-agent`), `migrations/*` (`sqlx::migrate!`), `frontend-vue/*`, and canonical Phase 1 rollout script `./deploy-agent.sh` via `rust-backend-coder` / `frontend-coder` / `database-engineer` / `devops`.
2. Execute `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` and 5-Gate E2E verification on `:8080` + PG16.
