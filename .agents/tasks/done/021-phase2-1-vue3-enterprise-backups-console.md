# T021: Stage 3 M1 Vue 3 Enterprise Backups Console (5 Drivers, Live Job Logs, 3-Layer Restore & Storage)

- **Task ID**: `T021`
- **Status**: `COMPLETED`
- **Stage / Wave**: `Stage 3 M1 (Wave 6E — supersedes Phase 2.1)`
- **Depends On**:
  - [020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md](./020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md)
- **Assigned Specialist**: `frontend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T021-vue3-enterprise-backups-console`

## 1. (a) Goal & Business Purpose

Upgrade the `/backups` Calm Operational Console (`frontend-vue`) to expose all Stage 3 `M1` enterprise backup capabilities cleanly without visual clutter: 5-driver policy configuration (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey`, Host vs `docker:<container>/...`, replica-safe, GFS, throttling), live progress bar + phase badges + **Live Job Log Drawer**, a **3-Layer Safe Restore Modal** (Target Selection, Pre-Restore Safety Snapshot + Dry-Run/Key, 30s Step-Up TOTP + 1-Click Rollback), and real-time workspace storage breakdown.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (`T020` API & Existing Design Kernel)**:
  - `T020` REST contracts: `202 Accepted` on `/trigger`, `/restore`, `/rollback`, `GET /api/v1/backups/storage/summary`, extended `BackupPolicyDto` & `BackupRunDto`
  - Existing files: `frontend-vue/src/api/backups.ts` (`238` LOC), `frontend-vue/src/views/BackupsView.vue` (`373` LOC), `frontend-vue/src/components/backups/{BackupPolicyDrawer.vue (262), PoliciesTab.vue (174), SnapshotsTab.vue (265), RestoreBackupModal.vue (220), StorageTab.vue (93)}`
  - Design tokens & shared components: `frontend-vue/src/assets/css/tokens.css`, `SlideOverDrawer.vue`, `StepUpTotpModal.vue`, `StatusDot.vue`
- **Target Files (Cohesion-First per `LES-009`: `<= 1,200` lines per `.vue`/`.css`, `<= 1,600` lines per prod `.ts`, `<= 2,400` lines per test)**:
  - `frontend-vue/src/api/backups.ts` — Add 5-driver DTOs/validators, `BackupJobPhase`, `BackupDriverOptions`, `RetentionPolicySpec`, **`rollbackBackupRun()`** (locking the single API wrapper name), preserve **`RestoreSubmission.secret_ref`**, `getBackupStorageSummary()`, and per-driver `target_path_or_db` validation.
  - `frontend-vue/src/components/backups/BackupPolicyDrawer.vue` — Replace Phase-1-only driver copy, add 5-driver selector, Host vs `docker:<container>/...` helper, conditional driver-options (`prefer_replica`, `max_replica_lag_secs`, `mongo_oplog`, `mysql_gtid_purged_off`, `strip_definer`), `timeout_secs` (`60..14400`), `bwlimit_kbps` (`256..10485760`), `auto_verify`, GFS retention inputs (`daily`, `weekly`, `monthly`, `min_free_bytes`).
  - `frontend-vue/src/components/backups/SnapshotsTab.vue` — Update Phase-1-only copy (`PostgreSQL and Volume Dir`), add live phase badge + progress bar + throughput (`MB/s`), `Verified` badge (`verified_at`), `pre_restore` indicator, `Logs` drawer trigger, and 1-Click `Rollback` action (`pre_restore_run_id`).
  - `frontend-vue/src/components/backups/PoliciesTab.vue` — Update Phase-1-only policy list/empty-state copy to reflect all 5 backup drivers (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey`).
  - `frontend-vue/src/components/backups/BackupJobLogDrawer.vue` *(new, `<Teleport to="body">`)* — Displays `phase`, progress stats, replica/GTID/oplog metadata, and `run_metadata.log_tail` auto-polling while `queued|running`.
  - `frontend-vue/src/components/backups/RestoreBackupModal.vue` (`<Teleport to="body">`, cohesive `<= 1,200` LOC) — **3-Layer Safe Restore Modal** supporting `mode: 'restore' | 'rollback'` (Layer 1: Cross-Node `target_node_id` + Clone-Target `target_path_or_db_override` + `create_pre_restore_snapshot` in `'restore'` mode; Layer 2: `Dry-Run` / Live + transient `X25519` private key + preserved `secret_ref`; Layer 3: `30s` Step-Up TOTP gate).
  - `frontend-vue/src/components/backups/StorageTab.vue` — Consumes `GET /api/v1/backups/storage/summary` to display per-`dest_kind` (`s3_worm`, `local_nfs`) `bytes_compressed`, `total_snapshots`, `verified_count`, `failed_24h`, and `last_verified_at` (`--` when unmeasured).
  - `frontend-vue/src/views/BackupsView.vue` — Update Phase-1-only copy, reduce existing active-run polling interval from `3000ms` to `2000ms`, coordinate `BackupJobLogDrawer`, reuse `RestoreBackupModal.vue` in `'rollback'` mode for `handleRollback`, and call `StorageTab` summary API.
  - `frontend-vue/src/components/__tests__/BackupsView.test.ts` *(or dedicated test file)* — Mounted Vitest behavioral tests (zero `fs.readFileSync` regex theater).

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Cohesive `.vue` SFCs (`<= 1,200` LOC) & Calm Operational UI (`tokens.css`)**:
   - Preserve dual-theme Dark & Light variables exclusively from `tokens.css` (zero neon hexes or `rgba(15, 23, 42, ...)` outside `tokens.css`).
   - Healthy/verified states use `6px` dot + neutral text; reserve warning/error pills strictly for `failed`, `rolled_back`, unverified warnings, or active destructive live-overwrite warnings.
   - Wrap `BackupJobLogDrawer`, `BackupPolicyDrawer`, and `RestoreBackupModal` cleanly in `<Teleport to="body">` with responsive `768px / 767.98px` parity (`scrollWidth <= clientWidth` on `1440x900`, `768x1024`, `375x812`).
2. **Async `202 Accepted` & Transient Secret Hygiene**:
   - `Trigger Now`, `Restore`, and `Rollback` handle `202 Accepted` immediately, insert/refresh the `queued|running` row in UI state, and run `BackupsView.vue` active-run polling at **`2000ms`** (reduced from `3000ms`) while `queued|running` runs exist, stopping automatically on unmount or terminal state.
   - Never persist `x25519_private_key` or `X-Step-Up-Token` in `localStorage`, `sessionStorage`, or URL query strings; clear modal key refs immediately on close/submit while preserving `RestoreSubmission.secret_ref`.
   - Client-side validation mirrors Rust rules: `^env:[A-Z0-9_]+$`, `timeout_secs` `60..=14400`, `bwlimit_kbps` `256..=10485760` (optional), and per-driver `target_path_or_db` / `target_path_or_db_override` formats (`<db>` or `docker:<container>/<db>` for `postgres|mysql|mongodb`, `[systemd:<unit>:]<abs_path>` or `docker:<container>:<rdb_path>` for `valkey`, and host `<abs_dir>` only for `volume_dir`, always rejecting `..` or shell metacharacters).
3. **1-Click Rollback & Clone Safety**:
   - `SnapshotsTab` shows `Rollback` ONLY when `run.pre_restore_run_id` is present (`admin` only) and reuses `RestoreBackupModal.vue` (`mode: 'rollback'`) for Step-Up TOTP + transient `x25519_private_key` confirmation before calling `rollbackBackupRun()` (`POST /api/v1/backups/runs/{id}/rollback`).
   - `RestoreBackupModal` disables destructive in-place warning ONLY when `dry_run === true` or a distinct clone target (`target_path_or_db_override`) / cross-node is selected.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Exceeding `1,200` lines in any `.vue`/`.css` SFC, `1,600` lines in `src/api/backups.ts`, or `2,400` lines in a test file, dumping unrelated grab-bag concerns into one file, or creating artificial pass-through / `foo_part2` splits.
- Using `fs.readFileSync` regex checks inside Vitest instead of mounting real Vue components with mocked fetch boundaries.
- Persisting `x25519_private_key` in Pinia/localStorage across closes, or breaking Mobile `375x812` card parity on `SnapshotsTab` / `PoliciesTab`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust\frontend-vue`:
```bash
npm run type-check && npm run build && npx vitest run
```
- [ ] `npm run type-check`, `npm run build`, and `npx vitest run` pass with `0` errors and `0` skipped tests.
- [ ] All `.vue` files remain `<= 1,200` LOC, `src/api/backups.ts` `<= 1,600` LOC, and tests `<= 2,400` LOC with strict single-subject cohesion (zero grab-bags or `foo_part2` splits).
- [ ] Mounted Vitest tests cover: 5-driver selection & `docker:<container>/<target>` validation, live progress bar + `BackupJobLogDrawer` rendering, 3-layer `RestoreBackupModal` submission (`target_node_id`, `create_pre_restore_snapshot`, `X-Step-Up-Token`), `Rollback` button visibility/dispatch, and `StorageTab` `--` empty state.
