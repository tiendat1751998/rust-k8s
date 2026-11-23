# Project State — Phase 1 Core Complete (`16/16` Atomic Tasks Merged on `main`)

> Last Updated: `2026-11-24` | Branch: `main` | Phase: **Phase 1 Core Complete (`T001`–`T016` `16/16` Merged & Archived; Ready for Linux/PG16 Production Rollout)**

## 1. Current Workspace State
- **Task Backlog (`16/16` Completed)**:
  - All 16 atomic tasks (`T001`–`T016`) across Waves `0` through `5B` are implemented, reviewed (`reviewer`, `security-engineer`, `performance-engineer`, `qa-test-engineer`), merged (`--no-ff`) into `main`, and archived under [`.agents/tasks/done/`](../tasks/done/). Zero stranded git worktrees or feature branches remain.
- **Delivered Phase 1 Codebase (`< 500` LOC/file; `.vue <= 450` LOC; `#![forbid(unsafe_code)]`)**:
  1. **`crates/common`**: 9 typed UUID domain IDs (`WorkspaceId` default `00000000-0000-0000-0000-000000000001`), 15 `ErrorCode`s, bounded `<= 1 MiB` `TunnelFrame`, closed `AgentCommand` / `AgentResponse` enums, and streaming `InStreamRedactor`.
  2. **`crates/control-plane` (`:8080`)**:
     - **14 PostgreSQL 16 Core Tables** (`migrations/0001..0005_*.sql`) separating `k8sagents_migrator` (`MIGRATOR_DATABASE_URL`) from `app_user` (`DATABASE_URL`, `NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` (`app.workspace_id`), range-partitioned `node_metrics_raw` / `node_metrics_1m` / `audit_events`, and append-only `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events`.
     - **8 Backend Domain Modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + **9 `/api/v1/*` Route Groups** + lock-free `/healthz`, `/readyz` (`10s` background probe), `/metrics`, and `rust-embed` SPA serving (`crates/control-plane/src/spa.rs`).
  3. **`crates/k8s-agent` (`127.0.0.1:9100` loopback health only, zero external inbound ports)**:
     - `#[tokio::main(flavor = "current_thread")]`, persistent Outbound WSS/TLS tunnel (`wss://` enforced off-loopback), `/proc` `watch` sampler, `4 MiB` `Box<[u8; 4_194_304]>` `dmesg` ring slab + `inotify` + `8 KB` SIMD `memchr` reverse scanner + `mpsc::channel(512)` `try_send`, `bollard` Docker Standalone & Swarm ops (`drain_swarm_node`), `64 KB` streaming `zstd` + one-way `X25519 + HKDF-SHA256 + AES-256-GCM` backup executor (`env:PG_BACKUP_DSN`), and opt-in triple-gated Host PTY (`AGENT_ENABLE_HOST_SHELL=false` default).
  4. **`frontend-vue` (9 Canonical Routes)**:
     - Calm operational UI (`tokens.css` Dark & Light, zero hardcoded hex/rgba outside `tokens.css`) across `/login`, `/`, `/hosts`, `/workloads`, `/logs` (`VirtualWindow.vue` 60 FPS), `/alerts`, `/backups`, `/automation`, and `/settings`, embedded into `control-plane` via `rust-embed`.
  5. **Production Rollout & Packaging**:
     - Canonical `./deploy-agent.sh` (`0700` `mktemp -d` staging, dual SHA-256 binary+unit verification, `0600` `/etc/k8s-agent/secrets.env` preservation, `127.0.0.1:9100`-only listener check, `< 20 MiB` RSS check), hardened `deploy/systemd/{k8s-control-plane,k8s-agent}.service`, SQLi-safe `deploy/postgres/init-roles.sh`, multi-stage `Dockerfile` (`UID 10001`), zero-broker `docker-compose.yml` (`cap_drop: [ALL]`, `read_only: true`), and `.env.example`.

## 2. Verification Status & Host Environment Boundary
- **Verified on Windows Workstation (`x86_64-pc-windows-gnu`)**:
  - `cd frontend-vue && npm ci && npm run type-check && npm run build && npx vitest run`: **PASS** (`208` Vite modules, `5/5` spec files, `19/19` real mounted component/router/Pinia tests, `0` `fs.readFileSync` theater).
  - `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets`: **PASS** (`0` warnings, `120+` unit & integration tests including `spa_routing`, `http_kernel_probes`, `auth`, `tunnel`, `telemetry`, `logs`, `host/docker/pty`, `k8s`, `alerts`, `backups`, `automation`).
  - Live `chrome-devtools-mcp` production bundle (`/login` across `1440x900`, `768x1024`, `375x812` Dark & Light + `F5` theme persistence): **PASS** (`docs/qa-evidence/2026-11-24/phase1-e2e/*.png`).
- **Pending Target Linux / PostgreSQL 16 Environment Execution**:
  - Because this Windows workstation has no PostgreSQL 16 (`:5432`), Docker/Podman, WSL, or `cargo-zigbuild`/`zig`, execute on the target Linux/Docker host before production cutover:
    1. `docker compose up -d` + `MIGRATOR_DATABASE_URL=... DATABASE_URL=... cargo test --all-targets` (runs the live PG16 RLS/partition/audit integration suites and boots `:8080` for authenticated 8/8 screen + `F5` DB mutation E2E).
    2. `./deploy-agent.sh --build-only` (or `./deploy-agent.sh <user>@<node-ip>`) to cross-compile static `x86_64-unknown-linux-musl` `k8s-agent` and validate live Linux `< 20 MiB` RSS.
