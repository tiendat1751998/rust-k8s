# T020: Stage 3 M1 Control-Plane Async Jobs (`202`), Safe Restore/Rollback, GFS Retention & Failure Alerts

- **Task ID**: `T020`
- **Status**: `COMPLETED`
- **Stage / Wave**: `Stage 3 M1 (Wave 6D — supersedes Phase 2.1)`
- **Depends On**:
  - [017-stage3-m1-common-contracts-and-migration-0009.md](./017-stage3-m1-common-contracts-and-migration-0009.md)
  - [018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md](./018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md)
  - [019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md](./019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`
- **Branch**: `feat/T020-control-plane-async-backups-gfs-alerts`

## 1. (a) Goal & Business Purpose

Upgrade `crates/control-plane` (`backups` module + `TunnelHub` progress routing) from blocking `300s` HTTP calls into a non-blocking, production-grade orchestration engine: **`202 Accepted`** async dispatch (`trigger`, `restore`, new `/rollback`), live `BackupProgressFrame` lease renewal & telemetry persistence up to `policy.timeout_secs` (`60..=14400s`), Cross-Node & Clone-Target restore with automatic `pre_restore` safety snapshots, post-backup `auto_verify`, GFS retention pruning, storage summary metrics, and deduplicated Critical incident alerting with automatic resolution on recovery.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified Existing Code post-`ADR-010` & `T017`)**:
  - `crates/control-plane/src/backups/{mod.rs,policies.rs,runs.rs,restore.rs,scheduler.rs,verify.rs,s3_auditor.rs,net_guard.rs}`
  - `crates/control-plane/src/inventory/tunnel_session.rs:467` (`match frame.kind` `FrameKind::*` arm) and `tunnel_hub.rs` (`922` lines; delegate backup progress persistence to `backups/progress.rs` so tunnel transport stays decoupled from backup domain logic)
  - `crates/control-plane/src/alerts/{incidents.rs,notifiers.rs,evaluator.rs}` (`idx_incidents_open_fp`, `NotifierClient`, `build_incident_notifications`, `SystemEvent::IncidentFired`)
  - From `T017`: migration `0009_stage3_m1_enterprise_backups.sql` columns, `BackupDriver` (5 variants), `BackupJobPhase`, `BackupProgressFrame`, `FrameKind::BackupProgress`, `BackupDriverOptions`, `RetentionPolicySpec`
- **Target Files (Cohesion-First: 1 cohesive subject/file; `<= 1,600` prod / `<= 2,400` test lines per `LES-009`)**:
  - `crates/control-plane/src/backups/{mod.rs,policies.rs,runs.rs}` — Support 5 drivers, `timeout_secs`, `bwlimit_kbps`, `auto_verify`, `retention_policy`, `driver_options`, `docker:<container>/<target>` (`policies.rs` enforces leading `/` under `#[cfg(unix)]` and `Path::is_absolute()` under `#[cfg(windows)]` so Windows `temp_dir` integration tests pass), async `202 Accepted` routes + `/rollback` + `/storage/summary`. (`policies.rs` is `1070` lines — keep new async/GFS/alert logic in dedicated cohesive modules below so every file stays cleanly under `1,600` lines.)
  - `crates/control-plane/src/backups/runs.rs` — Non-blocking `202 Accepted` dispatch (`ApiEnvelope<BackupRunDto>`, `status = "queued"`, `phase = "queued"`) spawning background runner (`timeout_secs`), dedicated `dispatch_ad_hoc_backup` helper for `pre_restore`, `auto_verify` hook (`verified_at = now()`), and failure-alert hook.
  - `crates/control-plane/src/backups/progress.rs` *(new)* — Inbound `FrameKind::BackupProgress` handler renewing `backup_policies.locked_until` (`now() + make_interval(secs => policy.timeout_secs)`) and updating `backup_runs.{phase, progress_bytes, throughput_bps, run_metadata}` inside short RLS TXs.
  - `crates/control-plane/src/inventory/tunnel_session.rs` — Route `FrameKind::BackupProgress` to `backups::progress::handle_backup_progress_frame`.
  - `crates/control-plane/src/backups/restore.rs` & `rollback.rs` *(new)* — Async `202 Accepted` `ApiEnvelope<RestoreRunResponse>` (`run.status = "queued"`, `run.phase = "queued"`; `target_node_id`, `target_path_or_db_override`, `create_pre_restore_snapshot`, S3 presigned TTL `timeout_secs.clamp(300, 3600)`) + `POST /api/v1/backups/runs/{id}/rollback` (`admin` + `StepUpVerified`, allowing `trigger_kind == 'pre_restore'`).
  - `crates/control-plane/src/backups/s3_auditor.rs` — Widen presigned GET TTL bound (`MAX_BACKUP_PRESIGN_SECS = 3600` at `:416`; `presign` at `:481`) from `expires_secs.clamp(1, 300)` to `expires_secs.clamp(1, MAX_BACKUP_PRESIGN_SECS)` so multi-GiB restores remain valid across `timeout_secs.clamp(300, 3600)`.
  - `crates/control-plane/src/backups/{scheduler.rs,gfs_retention.rs}` *(new)* — Unify `scheduler.rs` on `POLICY_COLUMNS` and `locked_until = now() + make_interval(secs => timeout_secs)`, plus GFS (`daily`/`weekly`/`monthly`) retention pruner keeping `>= 1` `succeeded` snapshot and expired-lease recovery.
  - `crates/control-plane/src/backups/storage_summary.rs` *(new)* — `GET /api/v1/backups/storage/summary` (`viewer+`).
  - `crates/control-plane/src/backups/backup_alerts.rs` *(new)* — Deduplicated Critical incident upsert (`fingerprint = "backup_policy_failed:<policy_id>"`, `rule_id: None`) + `workspaces.settings` lookup + post-TX `NotifierClient::dispatch_pending` delivery + auto-resolve on next succeeded run.
  - `crates/control-plane/src/lib.rs`, `crates/control-plane/src/alerts/{evaluator.rs,notifiers.rs}`, `crates/control-plane/src/automation/runner.rs`, `crates/control-plane/tests/{automation_pg_flows,http_kernel_probes}.rs` — Update `IncidentEventPayload.rule_id: Option<RuleId>` (`lib.rs:109`, `runner.rs:83,542,615`) and adjust evaluator, workspace-channel `PendingNotification` builder, and test struct constructors.
  - `crates/control-plane/tests/{backups_pg_tunnel_e2e,backups_pg_flows}.rs` — Update `/trigger` and `/restore` assertions from synchronous `200 OK` to `202 Accepted` async polling to terminal status, plus `pre_restore` + `/rollback` integration coverage.
- **Produces**:

| Endpoint / Function | Role Gate | Behavior |
| :--- | :--- | :--- |
| `POST /api/v1/backups/policies/{id}/trigger` | `operator+` | Returns `202 Accepted` with queued `BackupRunDto`; runs background job up to `policy.timeout_secs` |
| `POST /api/v1/backups/runs/{id}/restore` | `admin` + `StepUpVerified` | Returns `202 Accepted`; supports `target_node_id`, `target_path_or_db_override`, `create_pre_restore_snapshot` |
| `POST /api/v1/backups/runs/{id}/rollback` | `admin` + `StepUpVerified` | Restores `run.pre_restore_run_id` (`409` if missing/not succeeded), appends `audit_events` |
| `GET /api/v1/backups/storage/summary` | `viewer+` | Returns per-`dest_kind` (`s3_worm`, `local_nfs`) `bytes_compressed`, `total_snapshots`, `verified_count`, `failed_24h`, and `last_verified_at` |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Non-Blocking `202 Accepted` & Progress Lease Renewal**:
   - `/trigger` returns **`202 Accepted`** with `ApiEnvelope<BackupRunDto>`; `/restore` and `/rollback` return **`202 Accepted`** with `ApiEnvelope<RestoreRunResponse>` (`run.status = "queued"`, `run.phase = "queued"`). Each commits the `queued` run + `audit_events` row in a short PG16 TX and spawns the background execution task bound to `state.shutdown.child_token()` and bounded semaphore.
   - `scheduler.rs` selects policies via `POLICY_COLUMNS` and claims leases with `locked_until = now() + make_interval(secs => timeout_secs)`. Each inbound `FrameKind::BackupProgress` verifies `(run_id, node_id)` matches an active `running` run in that node's `workspace_id`, coalesces DB writes (`<= 1/sec` or on `phase` transition), extends **`backup_policies.locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => policy.timeout_secs))`**, and updates `backup_runs.{phase, progress_bytes, throughput_bps}` + bounded `run_metadata.log_tail` (`<= 50` lines, max `512` chars/line, already `InStreamRedactor`-scrubbed).
2. **Cross-Node, Clone-Target & Pre-Restore Safety Snapshot**:
   - `RestoreRequest` accepts optional `target_node_id: Option<NodeId>` (verified in active `workspace_id` via `nodes` RLS query), `target_path_or_db_override: Option<String>` (validated per `driver`), and `create_pre_restore_snapshot: Option<bool>` (defaults to `true` when `dry_run == false` for live `postgres`/`mysql`/`mongodb` overwrites).
   - When `create_pre_restore_snapshot && !dry_run`, call the dedicated `dispatch_ad_hoc_backup` helper with `trigger_kind = 'pre_restore'` honoring the effective destination (`target_node_id`, `target_path_or_db_override`, and `secret_ref`), persist `"effective_target_path_or_db"` and `"effective_secret_ref"` in `run_metadata` on the `pre_restore` run, store `pre_restore_run_id` on the restore run, and abort the live restore BEFORE overwriting data if the `pre_restore` snapshot fails!
   - Widen `backups/s3_auditor.rs` presign TTL bound (`MAX_BACKUP_PRESIGN_SECS = 3600`) from `clamp(1, 300)` to `expires_secs.clamp(1, 3600)` so `restore.rs` S3 pre-signed `GET` URL expiration cleanly scales to `u64::from(policy.timeout_secs.clamp(300, 3600))`.
   - **`POST /api/v1/backups/runs/{id}/rollback`**: requires `admin` + `30s` `StepUpVerified` + transient `x25519_private_key`, verifies `source_run.pre_restore_run_id` points to a `succeeded` snapshot where `trigger_kind == 'pre_restore'` in the same workspace (`409 CONFLICT` otherwise), restores to `run_metadata.effective_target_path_or_db` (preserving `effective_secret_ref` or caller `secret_ref`), and dispatches live restore without infinite nested `pre_restore`.
3. **`auto_verify`, GFS Retention & Failure Alerting**:
   - When `policy.auto_verify == true` and backup succeeds, automatically execute verification (recording `trigger_kind = 'verify'`) and stamp `backup_runs.verified_at = now()` on the snapshot run.
   - GFS retention (`gfs_retention.rs`): partitions succeeded `cron`/`manual` snapshots into UTC `YYYY-MM-DD` (`daily`), ISO week (`weekly`), and `YYYY-MM` (`monthly`) buckets keeping newest per active bucket, falling back to `retention_count` when unset; ALWAYS keeps `>= 1` `succeeded` snapshot and preserves `pre_restore` runs referenced by recent restores.
   - Failure Alerting (`backup_alerts.rs`): on `cron`/`manual` `backup_runs.status = 'failed'`, upsert open Critical `Incident` using `fingerprint = format!("backup_policy_failed:{policy_id}")` (`ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' DO NOTHING`), emit `SystemEvent::IncidentFired` with `rule_id: None` (`IncidentEventPayload.rule_id: Option<RuleId>`), load notification channels from `workspaces.settings`, build `PendingNotification` items directly from workspace settings, and deliver Webhook/Telegram notifications via `NotifierClient::dispatch_pending` strictly outside DB TX. On subsequent `succeeded` run for that `policy_id`, resolve matching open `backup_policy_failed:<policy_id>` incidents (`status = 'resolved', resolved_at = now()`).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Holding HTTP connections open for minutes during backup/restore instead of returning `202 Accepted`.
- Overwriting live target DB/volume when `create_pre_restore_snapshot == true` if the `pre_restore` safety backup failed.
- Letting `backup_policies.locked_until` expire during a legitimate `4-hour` (`14400s`) backup because `BackupProgressFrame` failed to renew the lease.
- Sending raw error strings or Webhook notifications inside an open `sqlx` transaction (`app.workspace_id` TX held across HTTP).

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```
- [ ] Trigger/Restore/Rollback endpoints return `202 Accepted` immediately while background runner transitions `queued -> running -> succeeded|failed`.
- [ ] `BackupProgressFrame` test confirms `backup_policies.locked_until` lease renewal and bounded `run_metadata.log_tail` (`<= 50` lines) updates.
- [ ] Pre-restore & Rollback tests verify `pre_restore` failure aborts destructive overwrite, and `/rollback` restores `pre_restore_run_id` (`409` if missing, `403` without `admin` + `StepUpVerified`).
- [ ] GFS pruner test selects exact daily/weekly/monthly buckets and always retains `>= 1` `succeeded` snapshot; backup failure opens 1 deduplicated Critical incident and next `succeeded` run auto-resolves it.
