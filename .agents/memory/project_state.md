# Project State — Phase 1 Verified (`16/16`) & Phase 2.1 Backlog (`T017`–`T022`) Locked

> Last Updated: `2026-11-25` | Branch: `docs/phase2-1-spec-and-tasks` | Phase: **Phase 1 Complete (`16/16` DONE) -> Phase 2.1 Enterprise Backup & Safe-Recovery Backlog (`T017`–`T022`) + Phases 2.2–2.5 Roadmap Planned**

## 1. Current Workspace & Database State
- **Phase 1 Task Backlog (`16/16` Completed)**:
  - All 16 atomic tasks (`T001`–`T016`) across Waves `0` through `5B` are merged (`--no-ff`) on `main` and archived under [`.agents/tasks/done/`](../tasks/done/) (`0` stranded worktrees or feature branches prior to Phase 2.1 spec worktree).
- **Phase 2.1 Task Backlog (`T017`–`T022` Planned under `Wave 6A`–`6F`)**:
  - Six atomic tasks decomposed under [`.agents/tasks/000-MASTER-TASK-INDEX.md`](../tasks/000-MASTER-TASK-INDEX.md) covering migration `0006` (preserving 14 PG16 tables), `crates/common` 5-driver & `FrameKind::BackupProgress = 8` contracts (`T017`), unified Host/`bollard` Docker exec + `rustix::fs::statvfs` disk guard + `pg_driver`/`volume_tar` atomic swap (`T018`), MySQL/MariaDB + MongoDB + Valkey CRC-64/Jones & AOF-aware stop-swap rollback (`T019`), `202 Accepted` async jobs + lease renewal + Cross-Node/Clone/Pre-Restore/Rollback + GFS + failure incident alerts (`T020`), Vue 3 `/backups` 5-driver/3-layer restore console (`T021`), and live PG16 + 5-Gate E2E (`T022`), plus Master Roadmap Epics `Phase 2.2`–`2.5` (`DEC-009`).
  - **Phase 2.1 Code Status**: `0` Phase 2.1 implementation source files modified yet; ready for Wave `6A` execution (`T017`).
- **Live PostgreSQL 16.14 Database (`10.10.10.133:5432/k8sagents`)**:
  - Provisioned isolated database `k8sagents` (leaving legacy Go `mydatabase` untouched) with dedicated least-privilege roles `k8sagents_migrator` and `app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
  - Applied migrations `0001..0005`: **14 Core Tables** (4 global identity + 10 workspace-scoped `FORCE ROW LEVEL SECURITY` tables) + **12 child partitions** (`node_metrics_raw_*`, `node_metrics_1m_*`, `audit_events_*`) + initial superadmin `admin@k8sagents.local` (`D:\project\k8sagents-rust\.env`, gitignored).

## 2. Complete Verification Matrix (`100%` Green)
1. **Rust Workspace + All 9 Live-PG16 Integration Suites**:
   - `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets -- --test-threads=1` -> **PASS** (`0` Clippy warnings, **`128/128` tests passed**, `0` skipped across `pg_rls_and_partitions`, `auth_pg_flows`, `tunnel_pg_flows`, `telemetry_pipeline`, `k8s_ssrf_and_pg_flows`, `alerts_pg_flows`, `backups_pg_flows`, `backups_pg_tunnel_e2e`, `automation_pg_flows`, `spa_routing`, `http_kernel_probes`, `common`, and `k8s-agent`).
2. **Vue 3 SPA (`frontend-vue`)**:
   - `npm ci && npm run type-check && npm run build && npx vitest run` -> **PASS** (`208` Vite modules + `/favicon.svg` embedded via `rust-embed`, **`5/5` spec files, `20/20` mounted component/router/Pinia tests passed**).
3. **Live 5-Gate Zero-Theater E2E Sweep (`http://127.0.0.1:8080` + `10.10.10.133:5432/k8sagents`)**:
   - **27/27 (`9 routes × 3 viewports`) `scrollWidth <= clientWidth` PASS** across Desktop `1440x900`, Tablet `768x1024`, and Mobile `375x812` in Dark & Light modes (`0` JS console errors, `202/202` HTTP `200` requests, `0` `/favicon` 404s).
   - **Stateful PG16 Mutations + `F5` Hard Reload Persistence PASS**: Alert Rule CRUD, Automation Playbook create/toggle, Workspace Settings rename (with immediate sidebar/HUD sync), immutable `audit_events` ledger, and rotating `HttpOnly; Secure; SameSite=Strict` refresh session continuity.
   - **37 Unblurred E2E Proof PNGs**: Stored under [`docs/qa-evidence/2026-11-25/phase1-e2e/`](../../docs/qa-evidence/2026-11-25/phase1-e2e/).

## 3. Next Operational Step (Edge Node Agent Rollout)
- Cross-compile static `x86_64-unknown-linux-musl` `k8s-agent` on a Linux / `cargo-zigbuild` build host and deploy to target Linux nodes via canonical [`./deploy-agent.sh`](../../deploy-agent.sh) (see [`docs/DEPLOYMENT.md`](../../docs/DEPLOYMENT.md)).
