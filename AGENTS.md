# AGENTS.md — `k8sagents-rust` Project Constitution

> Binding Single-Source-of-Truth constitution for `D:\project\k8sagents-rust`. Applies to the orchestrator and every subagent.

## 1. Canonical System Specification (Locked)
- **Mission**: Zero-SSH Self-Hosted Infrastructure Control Plane for Bare-Metal Linux Hosts, Docker (Standalone & Swarm), and Kubernetes Clusters (target scale: **1–200 nodes**).
- **Cargo Workspace (Rust 2024, 3 crates, 2 binaries)**:
  - `crates/common` — Shared DTOs, domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`, shared `common::s3` canonicalization/validation helpers.
  - `crates/control-plane` — Binary on `:8080` (`axum` + `tower` + `sqlx` PostgreSQL 16 + `kube-rs` direct LAN `:6443` + Outbound Agent Tunnel Hub + `rust-embed` Vue 3 UI; dev Vite UI on `:3000`).
  - `crates/k8s-agent` — Static `musl` Linux binary (`#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU); loopback-only health on `127.0.0.1:9100`, **zero public inbound ports**; persistent Outbound Keep-Alive WSS/TLS stream to `control-plane :8080/api/v1/agents/tunnel`; `/proc` metrics via `tokio::sync::watch`, `bollard` over `/var/run/docker.sock` (Docker Standalone & Swarm), `4 MiB` `dmesg`-style byte-ring + `inotify` + `memchr` SIMD `8 KB` log scanner + `mpsc::channel(512)` `try_send`; opt-in TOTP-gated Host PTY **off by default** (`AGENT_ENABLE_HOST_SHELL=false`).
- **Exact Phase-1 Counts**:
  - **8 Backend Domain Modules**: `auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`.
  - **14 PostgreSQL 16 Core Tables**: 4 global identity + 10 workspace-scoped RLS / partitioned tables via `sqlx::migrate!` (zero external brokers or caches).
  - **9 Canonical `/api/v1/*` Route Groups** + `/healthz`, `/readyz` & `/metrics`.
  - **9 Total Frontend Routes**: `/login` + **8 Operational Sidebar Screens** (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

## 2. Agent Routing, Semantic Navigation & Orchestration
- **Exclusive Rust Routing**: Every Rust task (`Cargo.toml`, `.rs`) MUST be routed **EXCLUSIVELY** to `rust-backend-coder`. NEVER route Rust tasks to generic non-Rust backend coding agents.
- **Semantic Navigation First (`LES-005`)**: Always prioritize **`rust-analyzer-mcp`** and **`codegraph`** (`projectPath: "d:\\project\\k8sagents-rust"`) BEFORE plain text grep/find or blind file reads. Inspect inferred types, trait impls, callers/callees, and cite `file:line` before editing.
- **Orchestrator & Role Separation**:
  - Main thread plans, dispatches, reviews diffs, and merges — never writes app source directly when orchestrating.
  - Implementation (`Workspace: "branch"`, `Model: "pro"`): `rust-backend-coder` (Rust only), `frontend-coder`, `database-engineer`, `devops`, `technical-writer`.
  - Verification & Governance (Read-Only): `reviewer`, `qa-test-engineer`, `security-engineer`, `performance-engineer`, `architect`, `governor`.
  - Fast-Track: Pure docs, config, or `< 50` line file splits use `coder -> reviewer` without unnecessary ceremony.
- **Protected `main`/`master`**: Work strictly on `feat/<name>` or `fix/<name>` branches. After merge, immediately delete feature branches and run `git worktree prune`.

## 3. Hard Rust, Architecture & Quality Invariants
- **`ponytail` & Readable Rust 2024**: Write clear, boring Rust readable by developers new to Rust. Prefer concrete structs/enums and plain functions over single-implementation traits, `macro_rules!`/proc-macro magic, lifetime gymnastics, or `Pin<Box<dyn Future>>`.
- **Zero Production Panics & Zero Theater (`LES-001`, `LES-002`)**: Strictly forbid `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `let _ = fallible()`, unjustified `unsafe` (requires explicit necessity + `// SAFETY:` proof), and ALL mock/fake/seed-theater data in production.
- **Configuration Discipline, Zero Silent Fallbacks & `test-support` Isolation (`LES-007`)**: Parse env vars exclusively in `config/` modules (`AppConfig` / `AgentConfig`) with fail-fast validation and zero orphaned `::default()` wiring; forbid silent `DEFAULT_WORKSPACE_ID` / `00000000-0000-0000-0000-000000000001` runtime fallbacks (tenant routes return `400 INVALID_INPUT` when `X-Workspace-Id` is omitted); isolate test-only TLS/SSRF/loopback overrides behind `#[cfg(any(test, feature = "test-support"))]` so `--release` builds omit `test-support`; derive Linux page size dynamically from `/proc/self/auxv` (`AT_PAGESZ`).
- **Mandatory Pre-Merge Rust Gate**:
  ```bash
  cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
  ```
- **Strict `< 500 lines/file` Ceiling**: Across `.rs`, `.vue`, `.ts`, and `.css`. `.vue` single-file components keep template + script + `<style scoped>` together `<= 450` lines.
- **Calm Operational UI (`tokens.css`) & 5-Gate E2E QA (`LES-003`)**: Dual-theme tokens only (zero neon hex or `rgba(15, 23, 42, ...)` outside `tokens.css`), `6px` dot + neutral text for healthy states, `<Teleport to="body">` modals. `qa-test-engineer` sweeps **8/8** screens + `/login` live against `:8080` + PG16 across `1440x900`, `768x1024`, `375x812` Dark & Light, verifies `F5` reload persistence, and resets viewport to `1440x900`.

## 4. Operational Reality & Documentation Index
- **No Auto CI/CD**: Local builds do not auto-deploy. Cross-compile static `musl` `k8s-agent` and roll out ONLY via the canonical Phase 1 rollout script `./deploy-agent.sh` (documented in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)) — never invent ad-hoc `scp`/`ssh` scripts.
- **Scoped Rules**:
  - [`01-code-and-architecture.md`](.agents/rules/01-code-and-architecture.md)
  - [`02-pipeline-and-quality-gates.md`](.agents/rules/02-pipeline-and-quality-gates.md)
  - [`03-ops-and-deploy-reality.md`](.agents/rules/03-ops-and-deploy-reality.md)
- **Memory, Specs & Task Index**:
  - Active memory: [`project_state.md`](.agents/memory/project_state.md), [`decision_log.jsonl`](.agents/memory/decision_log.jsonl), [`lessons.jsonl`](.agents/memory/lessons.jsonl).
  - Domain & topology specs: [`business-rules.md`](.agents/context/business-rules.md), [`deployment-topology.md`](.agents/context/deployment-topology.md).
  - Execution backlog: [`000-MASTER-TASK-INDEX.md`](.agents/tasks/000-MASTER-TASK-INDEX.md).
  - Deployment Runbook: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).
  - **Archive Isolation**: NEVER load `.agents/memory/archive/` during boot or routine tasks.
