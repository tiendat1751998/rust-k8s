# Project State — Phase 1 Verified (`16/16`), ADR-009 Production Hardened & Phase 2.1 (`T017`–`T022`) Ready

> Last Updated: `2026-11-25` | Branch: `main` (`d095ff1`+) | Phase: **Phase 1 (`16/16`) + ADR-009 Production Hardening 100% Live PG16 & 5-Gate E2E Verified -> Phase 2.1 (`T017`–`T022`) Ready**

## 1. Current Workspace & Database State
- **Phase 1 Task Backlog (`16/16` Completed)**:
  - All 16 atomic tasks (`T001`–`T016`) across Waves `0` through `5B` are merged on `main` and archived under [`.agents/tasks/done/`](../tasks/done/).
- **ADR-009 Production Hardening (`DEC-010`, Merged at `bb702e1`)**:
  - Externalized complete `AppConfig` (`crates/control-plane/src/config/{mod,parsers,sections,tests}.rs`) and `AgentConfig` (`crates/k8s-agent/src/config/{mod,parsers,tests}.rs`) with fail-fast startup validation (`S3_AUDITOR_REGION`, `AWS_REGION`, `https://` on `TELEGRAM_API_BASE_URL` at startup, TLS cookies/HSTS/CORS, `PUBLIC_CONTROL_PLANE_URL`), plus clean-URL rejection and `https://` enforcement on S3 endpoints when constructing `S3AuditorClient` or signing S3 backup operations (unless `test-support` is enabled).
  - Eliminated all runtime `DEFAULT_WORKSPACE_ID` / `WorkspaceId::default_workspace()` fallbacks: tenant routes and WebSockets reject missing/blank `X-Workspace-Id` with `400 INVALID_INPUT`; `/api/v1/auth/{login,login/mfa,refresh,logout,me}` resolve workspace membership directly from `workspace_members` in PG16 (`profile.workspaces` narrowed for scoped API keys).
  - Hardened TOTP (`403 FORBIDDEN` when scoped API keys call `/api/v1/auth/totp/{enroll,verify}`), wired per-workspace `slo_target_pct` & `slo_window_days` into `/api/v1/settings` and `/api/v1/alerts/slos`, deduplicated S3 helpers in `crates/common::s3`, added dynamic `/readyz` staleness (`max(interval * 3, 30s)`), added dynamic Linux `/proc/self/auxv` (`AT_PAGESZ`) page-size detection, and isolated all test relaxations behind Cargo feature `test-support` (zero `test-support` code in `--release` binaries).
- **Phase 2.1 Task Backlog (`T017`–`T022` `PENDING` under `Wave 6A`–`6F`)**:
  - Six atomic tasks decomposed under [`.agents/tasks/000-MASTER-TASK-INDEX.md`](../tasks/000-MASTER-TASK-INDEX.md) covering migration `0006` (preserving 14 PG16 tables), `crates/common` 5-driver & `FrameKind::BackupProgress = 8` contracts (`T017`), unified Host/`bollard` Docker exec + `rustix::fs::statvfs` disk guard + `pg_driver`/`volume_tar` atomic swap (`T018`), MySQL/MariaDB + MongoDB + Valkey CRC-64/Jones & AOF-aware stop-swap rollback (`T019`), `202 Accepted` async jobs + lease renewal + Cross-Node/Clone/Pre-Restore/Rollback + GFS + failure incident alerts (`T020`), Vue 3 `/backups` 5-driver/3-layer restore console (`T021`), and live PG16 + 5-Gate E2E (`T022`), plus Master Roadmap Epics `Phase 2.2`–`2.5` (`DEC-009`).
- **Live PostgreSQL 16.14 Database (`10.10.10.133:5432/k8sagents`)**:
  - Provisioned isolated database `k8sagents` with dedicated least-privilege roles `k8sagents_migrator` (`MIGRATOR_DATABASE_URL`) and `app_user` (`DATABASE_URL`, `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
  - Applied migrations `0001..0005`: **14 Core Tables** (4 global identity + 10 workspace-scoped `FORCE ROW LEVEL SECURITY` tables) + **12 child partitions** (`node_metrics_raw_*`, `node_metrics_1m_*`, `audit_events_*`).

## 2. Complete Verification Matrix (Post-ADR-009 Baseline)
1. **Rust Workspace + All 9 Live-PG16 Integration Suites**:
   - `cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features -- --test-threads=1` -> **PASS** (`0` Clippy warnings, **`148/148` tests passed**, `0` skipped across all 9 live-PG16 integration suites plus `common`, `control-plane`, and `k8s-agent` unit suites).
   - Release builds (`cargo build --release --bin control-plane` and `cargo build --release --bin k8s-agent` / `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) compile cleanly **without** `test-support` (zero test hooks in production binaries).
2. **Vue 3 SPA (`frontend-vue`)**:
   - `npm ci && npm run type-check && npm run build && npm test` -> **PASS** (Vite production assets embedded via `rust-embed`, **`5/5` spec files, `24/24` mounted Vitest tests passed**).
3. **Live 5-Gate Zero-Theater E2E Sweeps (`http://127.0.0.1:8080` + `10.10.10.133:5432/k8sagents`)**:
   - **27/27 (`9 routes × 3 viewports`) `scrollWidth <= clientWidth` PASS** across Desktop `1440x900`, Tablet `768x1024`, and Mobile `375x812` in Dark & Light modes (`0` console errors, `0` unexpected `4xx/5xx`), verifying `APP_COOKIE_SECURE=false` + `APP_HSTS_ENABLED=false` local HTTP profile, `400 INVALID_INPUT` on missing `X-Workspace-Id`, dynamic DB workspace hydration on `/login`, `slo_target_pct = 99.95%` & `slo_window_days = 14` `F5` reload persistence + `/alerts?tab=slo` precision (`14D ACTUAL`), and `EnrollAgentModal` `/etc/k8s-agent/secrets.env` (`chmod 0600`) + `./deploy-agent.sh` flow.
   - **Evidence Stored**: 37 Phase-1 PNGs under [`docs/qa-evidence/2026-11-25/phase1-e2e/`](../../docs/qa-evidence/2026-11-25/phase1-e2e/) + **18 ADR-009 Production Hardening PNGs** under [`docs/qa-evidence/2026-11-25/adr009-production-hardening/`](../../docs/qa-evidence/2026-11-25/adr009-production-hardening/).

## 3. Next Operational & Development Steps
- Execute Phase 2.1 Wave `6A` (`T017`) sequentially through `T022`.
- Cross-compile static `x86_64-unknown-linux-musl` `k8s-agent` (without `test-support`) and roll out to target Linux nodes via canonical [`./deploy-agent.sh`](../../deploy-agent.sh) (see [`docs/DEPLOYMENT.md`](../../docs/DEPLOYMENT.md)).
