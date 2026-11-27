# AGENTS.md — `k8sagents-rust` Project Constitution

> Binding Single-Source-of-Truth constitution for `D:\project\k8sagents-rust`. Applies to the orchestrator and every subagent.

## 1. Canonical System Specification (Locked)
- **Mission**: Zero-SSH Self-Hosted Infrastructure Control Plane for Bare-Metal Linux Hosts, Docker (Standalone & Swarm), and Kubernetes / AWS EKS Clusters (target scale: **1–200 nodes**).
- **Cargo Workspace (Rust 2024, 3 crates, 2 binaries)**:
  - `crates/common` — Shared DTOs, domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`, shared `common::s3`, `common::pki` (ECDSA P-256/SPIFFE), `common::ssrf`, and `common::sigv4`.
  - `crates/control-plane` — Binary on `:8080` (`axum` + `tower` + `sqlx` PG16 + `kube-rs` direct `:6443`/EKS STS + Outbound Agent Tunnel Hub + `rust-embed` Vue 3 UI; dev Vite on `:3000`), optional `:8081` HMAC cluster mesh (`HA_MODE=cluster`, advisory locks, `LISTEN/NOTIFY`, SIGTERM drain), optional `:8443` direct agent mTLS listener (`AGENT_MTLS_BIND_ADDR`), `--healthcheck`, and `--migrate-only`.
  - `crates/k8s-agent` — Static `musl` Linux binary (`#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU); loopback health on `127.0.0.1:9100` + `--healthcheck`, **zero public inbound ports**; outbound Keep-Alive WSS/TLS or mTLS tunnel (`k8se_` enrollment, 50% TTL renewal, PG CRL); `/proc` via `tokio::sync::watch`, `bollard` (`/var/run/docker.sock`), `4 MiB` byte-ring + `inotify` + `memchr` SIMD `8 KB` scanner + `mpsc::channel(512)` `try_send`; fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` & `AGENT_ALLOWED_SYSTEMD_UNITS`; opt-in TOTP Host PTY **off by default** (`AGENT_ENABLE_HOST_SHELL=false`).
- **Stage 1 Verified Counts & Pure-Rust Supply Chain (`deny.toml`)**:
  - **8 Core Domain Modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`** (4-Eyes), **`ha`**, **`aws`**, **`crypto`**, **`observability`**.
  - **8 SQLx Migrations (`0001..0008`) & `24` PostgreSQL 16 Tables**: `14` Phase-1 core + `10` Stage-1 HA/Zero-Trust tables (`7` logged + `3` `UNLOGGED`: `node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`) via `sqlx::migrate!` + `--migrate-only`.
  - **9 Canonical `/api/v1/*` Route Groups** (incl. `/api/v1/approvals*`, `/api/v1/hosts/enroll-tokens`, `/api/v1/agents/{enroll,renew}`, `/api/v1/hosts/{id}/revoke-cert`) + `/healthz`, `/readyz` & fail-closed `/metrics`.
  - **9 Total Frontend Routes**: `/login` + **8 Operational Sidebar Screens** (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).
  - **Zero-C Supply Chain (`deny.toml`)**: Pure-Rust PKI/AWS/EdDSA/gzip (`rustls + ring`, `p256`/`rcgen`/`x509-parser`, `ed25519-dalek`, `flate2` `rust_backend`, in-house SigV4); `deny.toml` bans `openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys`.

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
- **Configuration Discipline, Zero Silent Fallbacks & `test-support` Isolation (`LES-007`)**: Parse env vars exclusively in `config/` modules (`AppConfig` / `MigratorCliConfig` / `AgentConfig`) with fail-fast validation, fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off`, 6-key `ALLOWED_SECRET_OVERLAY_KEYS`, and zero orphaned `::default()` wiring; forbid silent `DEFAULT_WORKSPACE_ID` / `00000000-0000-0000-0000-000000000001` runtime fallbacks (`400 INVALID_INPUT` when `X-Workspace-Id` is omitted); isolate test-only TLS/SSRF/loopback overrides behind `#[cfg(any(test, feature = "test-support"))]` so `--release` builds omit `test-support`; derive Linux page size dynamically from `/proc/self/auxv` (`AT_PAGESZ`).
- **Mandatory Pre-Merge Rust Gate**:
  ```bash
  cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
  ```
- **Strict `< 500 lines/file` Ceiling**: Across `.rs`, `.vue`, `.ts`, and `.css`. `.vue` single-file components keep template + script + `<style scoped>` together `<= 450` lines.
- **Calm Operational UI (`tokens.css`) & 5-Gate E2E QA (`LES-003`)**: Dual-theme tokens only (zero neon hex or `rgba(15, 23, 42, ...)` outside `tokens.css`), `6px` dot + neutral text for healthy states, `<Teleport to="body">` modals. `qa-test-engineer` sweeps **8/8** screens + `/login` live against `:8080` + PG16 across `1440x900`, `768x1024`, `375x812` Dark & Light, verifies `F5` reload persistence, and resets viewport to `1440x900`.

## 4. Operational Reality, IaC & Roadmap Index
- **No Auto Host Deploy**: Local builds never auto-deploy to bare-metal hosts; cross-compile static `musl` `k8s-agent` and roll out via `./deploy-agent.sh` ([`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)) — never invent ad-hoc `scp`/`ssh` scripts. For AWS EKS, use the 6-module Terraform stack ([`deploy/terraform/aws/`](deploy/terraform/aws/)), Helm charts ([`deploy/helm/k8sagents-control-plane/`](deploy/helm/k8sagents-control-plane/), [`deploy/helm/k8sagents-agent/`](deploy/helm/k8sagents-agent/)), Distroless containers ([`Dockerfile`](Dockerfile), [`deploy/docker/Dockerfile.agent`](deploy/docker/Dockerfile.agent)), and [`docs/AWS_EKS_DEPLOYMENT.md`](docs/AWS_EKS_DEPLOYMENT.md); CI/CD runs in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) & [`release.yml`](.github/workflows/release.yml) with [`deny.toml`](deny.toml).
- **Locked 3-Stage Roadmap**: **Stage 1 COMPLETE** (Waves `1.1–1.5` merged; Wave `1.6` final verification next) -> **Stage 2 NEXT** (Enterprise UI/UX v2 Overhaul) -> **Stage 3 QUEUED** (`M1–M6` superseding/organizing prior `Phase 2.1–2.5` starting at migration `0009`).
- **Scoped Rules, Specs & Memory**: [`01-code-and-architecture.md`](.agents/rules/01-code-and-architecture.md), [`02-pipeline-and-quality-gates.md`](.agents/rules/02-pipeline-and-quality-gates.md), [`03-ops-and-deploy-reality.md`](.agents/rules/03-ops-and-deploy-reality.md), [`business-rules.md`](.agents/context/business-rules.md), [`deployment-topology.md`](.agents/context/deployment-topology.md), [`000-MASTER-TASK-INDEX.md`](.agents/tasks/000-MASTER-TASK-INDEX.md), [`project_state.md`](.agents/memory/project_state.md), [`decision_log.jsonl`](.agents/memory/decision_log.jsonl), [`lessons.jsonl`](.agents/memory/lessons.jsonl). NEVER load `.agents/memory/archive/` during routine tasks.
