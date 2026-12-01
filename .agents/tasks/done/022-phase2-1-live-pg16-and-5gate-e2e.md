# T022: Stage 3 M1 Live PostgreSQL 16 Migration `0009`, Driver Verification & 5-Gate E2E

- **Task ID**: `T022`
- **Status**: `COMPLETED`
- **Stage / Wave**: `Stage 3 M1 (Wave 6F — supersedes Phase 2.1)`
- **Depends On**:
  - [017-stage3-m1-common-contracts-and-migration-0009.md](./017-stage3-m1-common-contracts-and-migration-0009.md)
  - [018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md](./018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md)
  - [019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md](./019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md)
  - [020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md](./020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md)
  - [021-phase2-1-vue3-enterprise-backups-console.md](./021-phase2-1-vue3-enterprise-backups-console.md)
- **Assigned Specialist**: `rust-backend-coder` + `qa-test-engineer`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`, `qa-test-engineer`
- **Branch**: `feat/T022-stage3-m1-pg16-and-5gate-e2e`

## 1. (a) Goal & Business Purpose

Execute end-to-end verification of Stage 3 `M1` *(formerly Phase 2.1)* across live PostgreSQL 16 (`10.10.10.133:5432/k8sagents`), Rust workspace integration suites, embedded `rust-embed` Vue 3 production bundle, and the **5-Gate Zero-Theater `chrome-devtools-mcp` E2E sweep** on `:8080/backups` (and affected `/alerts` failure incident integration), ensuring zero mock theater, zero leaked DB rows, and 3-viewport Dark/Light UI perfection.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes**:
  - All Stage 3 `M1` implementation artifacts from `T017`–`T021`
  - Existing DB & E2E patterns: `crates/control-plane/tests/{backups_pg_flows.rs, backups_pg_tunnel_e2e.rs}`, `.agents/rules/02-pipeline-and-quality-gates.md`
  - Live database config from `.env` (never hardcode DSNs or credentials in test files or scratch scripts!)
- **Target Files (Cohesion-First: 1 cohesive subject/file; `<= 1,600` prod / `<= 2,400` test lines per `LES-009`)**:
  - `crates/control-plane/tests/stage3_m1_backups_e2e.rs` *(new)* — Live PG16 + `TunnelHub` integration suite covering `0009` RLS (`24` PG16 tables preserved), `202 Accepted` async dispatch, `BackupProgressFrame` lease renewal, `pre_restore` + `/rollback`, GFS retention, `/storage/summary`, and failure incident creation + auto-resolve.
  - `crates/k8s-agent/tests/backup_drivers.rs` *(extended/verified from `T019`)* — 5 drivers, `docker:<container>/...`, `statvfs` disk guard, `bwlimit_kbps`, RDB **CRC-64/Jones** (`0xad93d23594c935a9`) pass & tamper failure, Valkey AOF stop-then-swap rollback simulation.
  - `docs/qa-evidence/<DATE>/stage3-m1-backups-e2e/*.png` — Unblurred live `:8080` Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`) Dark & Light screenshots covering `/backups` (`?tab=snapshots|policies|storage`), `BackupPolicyDrawer`, `BackupJobLogDrawer`, `RestoreBackupModal`, and `/alerts` failure incident.
  - `.agents/memory/project_state.md` & `.agents/tasks/done/` — Archive completed tasks `T017`–`T022` and update verified metrics after merge.

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Live PG16 Migration & LIFO Hygiene (`10.10.10.133:5432/k8sagents`)**:
   - Run `0009_stage3_m1_enterprise_backups.sql` via `k8sagents_migrator`, verify `app_user` (`NOBYPASSRLS`) obeys `FORCE ROW LEVEL SECURITY` on extended `backup_policies` and `backup_runs` across all `24` PG16 tables, and verify all integration tests register cleanup guards (`t.Cleanup` / LIFO teardown) so zero ephemeral test rows remain in `10.10.10.133:5432/k8sagents` after `cargo test`.
2. **Comprehensive Stage 3 `M1` Behavioral Matrix**:
   - **5 Drivers & Exec Transport**: Assert `postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` command specs + `docker:<container>/<db>` (`postgres|mysql|mongodb`) and `docker:<container>:<container_rdb_path>` (`valkey`) exec + zero secrets in CLI args.
   - **CRC-64/Jones & Valkey Rollback**: Assert 1-bit tampered RDB fails verification; assert live swap `PING` failure restores `.pre-restore.<run_id>/` (`dump.rdb` + `appendonlydir/`) and restarts service.
   - **Async Progress & Lease Renewal**: Assert `POST /trigger`, `/restore`, `/rollback` return `202 Accepted`; `BackupProgressFrame` extends `locked_until` and updates `progress_bytes`, `throughput_bps`, `phase`, `run_metadata.log_tail`.
   - **GFS & Alert Bridge**: Assert GFS retains exact daily/weekly/monthly buckets (`>= 1` `succeeded` always kept); failed backup opens deduplicated Critical `Incident` (`backup_policy_failed:<policy_id>`) and next `succeeded` run sets `status = 'resolved'`.
3. **5-Gate Zero-Theater `chrome-devtools-mcp` E2E**:
   - Rebuild `frontend-vue/dist` (`npm run build`), compile production `control-plane` **without** `test-support` (`cargo build --release --bin control-plane`) embedding `rust-embed` assets (and confirm static `k8s-agent` builds without `test-support`), and test live against `http://127.0.0.1:8080` + `10.10.10.133:5432/k8sagents` (zero mock servers; set `APP_COOKIE_SECURE=false` and `APP_HSTS_ENABLED=false` ONLY when testing over plain HTTP `127.0.0.1:8080`).
   - Verify create/edit 5-driver policy, `Trigger Now` (`202` + live progress/logs drawer), `Dry-Run` & 3-layer `RestoreBackupModal`, `StorageTab`, **`F5` hard reload persistence**, `0` unexpected `4xx/5xx`, `0` console errors, `scrollWidth <= clientWidth` across `1440x900`, `768x1024`, `375x812` Dark & Light modes, reset viewport to `1440x900` (`isMobile: false`), and inspect every unblurred PNG via `read_file` on main thread.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Leaving test policies, runs, or `backup_policy_failed:*` incidents inside live `10.10.10.133:5432/k8sagents` after tests complete.
- Hardcoding PG16 passwords or DSNs in test source or scratch scripts (`load .env` via `std::env::var`).
- Spawning mock Node/Axum HTTP servers for Chrome QA instead of testing live `:8080` + PG16.
- Skipping Tablet (`768x1024`), Mobile (`375x812`), Light Mode, `F5` reload checks, or main-thread PNG inspection.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features -- --test-threads=1
cd frontend-vue && npm run type-check && npm run build && npx vitest run
```
- [ ] `cargo fmt`, two-stage `cargo clippy -- -D warnings`, and `cargo test --workspace --all-targets --all-features -- --test-threads=1` pass `100%` (`0` warnings, `0` skipped, `0` leaked PG16 rows).
- [ ] `frontend-vue` type-check, production build, and Vitest behavioral suite pass `100%`.
- [ ] Live `:8080` 5-Gate E2E sweep passes across Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`) Dark & Light modes with `F5` persistence, viewport reset to `1440x900`, and unblurred PNG evidence stored in `docs/qa-evidence/<DATE>/stage3-m1-backups-e2e/` and inspected on main thread.
