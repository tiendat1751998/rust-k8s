# T020: Control-Plane Async Jobs (`202`), Safe Restore/Rollback, GFS Retention & Failure Alerts

- **Task ID**: `T020`
- **Status**: `PENDING`
- **Wave**: `Wave 6C`
- **Depends On**:
  - [017-phase2-1-common-contracts-and-migration-0006.md](./017-phase2-1-common-contracts-and-migration-0006.md)
  - [018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md](./018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md)
  - [019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md](./019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`
- **Branch**: `feat/T020-control-plane-async-backups-gfs-alerts`

## 1. (a) Goal & Business Purpose

Upgrade `crates/control-plane` (`backups` module + `TunnelHub` progress routing) from blocking `300s` HTTP calls into a non-blocking, production-grade orchestration engine: **`202 Accepted`** async dispatch (`trigger`, `restore`, new `/rollback`), live `BackupProgressFrame` lease renewal & telemetry persistence up to `policy.timeout_secs` (`60..=14400s`), Cross-Node & Clone-Target restore with automatic `pre_restore` safety snapshots, post-backup `auto_verify`, GFS retention pruning, storage summary metrics, and deduplicated Critical incident alerting with automatic resolution on recovery.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified Existing Code & `T017`)**:
  - `crates/control-plane/src/backups/{mod.rs,dto.rs,policies.rs,dispatch.rs,restore.rs,scheduler.rs,verify.rs,runs.rs,validation.rs,s3_auditor.rs}`
  - `crates/control-plane/src/inventory/tunnel_session.rs:279-335` (`FrameKind::*` match arm) and `tunnel_hub.rs` (`495` LOC — delegate progress handling out to `backups/progress.rs` without bloating `tunnel_hub.rs >= 500` LOC)
  - `crates/control-plane/src/alerts/{incidents.rs,notifiers.rs,evaluator.rs}` (`idx_incidents_open_fp`, `NotifierClient`, `build_incident_notifications`, `SystemEvent::IncidentFired`)
  - From `T017`: migration `0006` columns, `BackupDriver` (5 variants), `BackupJobPhase`, `BackupProgressFrame`, `FrameKind::BackupProgress`, `BackupDriverOptions`, `RetentionPolicySpec`
- **Target Files (`< 500` LOC each)**:
  - `crates/control-plane/src/backups/{mod.rs,dto.rs,validation.rs,policies.rs,runs.rs}` — Support 5 drivers, `timeout_secs`, `bwlimit_kbps`, `auto_verify`, `retention_policy`, `driver_options`, `docker:<container>/<target>`, async `202` routes + `/rollback` + `/storage/summary`.
  - `crates/control-plane/src/backups/dispatch.rs` — Non-blocking `202 Accepted` dispatch spawning background runner (`timeout_secs`), `auto_verify` hook (`verified_at = now()`), and failure-alert hook.
  - `crates/control-plane/src/backups/progress.rs` *(new)* — Inbound `FrameKind::BackupProgress` handler renewing `backup_policies.locked_until` (`now() + 300s`) and updating `backup_runs.{phase, progress_bytes, throughput_bps, run_metadata}` inside short RLS TXs.
  - `crates/control-plane/src/inventory/tunnel_session.rs` — Route `FrameKind::BackupProgress` to `backups::progress::handle_backup_progress_frame`.
  - `crates/control-plane/src/backups/restore.rs` & `rollback.rs` *(new)* — Async `202 Accepted` restore (`target_node_id`, `target_path_or_db_override`, `create_pre_restore_snapshot`, S3 presigned TTL `timeout_secs.clamp(300, 3600)`) + `POST /api/v1/backups/runs/{id}/rollback` (`admin` + `StepUpVerified`).
  - `crates/control-plane/src/backups/{scheduler.rs,gfs_retention.rs}` *(new)* — GFS (`daily`/`weekly`/`monthly`) retention pruner keeping `>= 1` `succeeded` snapshot + expired-lease recovery.
  - `crates/control-plane/src/backups/storage_summary.rs` *(new)* — `GET /api/v1/backups/storage/summary` (`viewer+`).
  - `crates/control-plane/src/backups/backup_alerts.rs` *(new)* — Deduplicated Critical incident upsert (`fingerprint = "backup_policy_failed:<policy_id>"`) + post-TX `NotifierClient` delivery + auto-resolve on next succeeded run.
- **Produces**:

| Endpoint / Function | Role Gate | Behavior |
| :--- | :--- | :--- |
| `POST /api/v1/backups/policies/{id}/trigger` | `operator+` | Returns `202 Accepted` with queued `BackupRunDto`; runs background job up to `policy.timeout_secs` |
| `POST /api/v1/backups/runs/{id}/restore` | `admin` + `StepUpVerified` | Returns `202 Accepted`; supports `target_node_id`, `target_path_or_db_override`, `create_pre_restore_snapshot` |
| `POST /api/v1/backups/runs/{id}/rollback` | `admin` + `StepUpVerified` | Restores `run.pre_restore_run_id` (`409` if missing/not succeeded), appends `audit_events` |
| `GET /api/v1/backups/storage/summary` | `viewer+` | Returns per-`dest_kind` (`s3_worm`, `local_nfs`) `bytes_compressed`, `total_snapshots`, `verified_count`, `failed_24h`, and `last_verified_at` |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Non-Blocking `202 Accepted` & Progress Lease Renewal**:
   - `trigger_policy`, `restore_run`, and `rollback_run` commit the `queued` run + `audit_events` row in a short PG16 TX, spawn the background execution task bound to `state.shutdown.child_token()` and bounded semaphore, and return **`202 Accepted`** immediately.
   - Each inbound `FrameKind::BackupProgress` verifies `(run_id, node_id)` matches an active `running` run in that node's `workspace_id`, coalesces DB writes (`<= 1/sec` or on `phase` transition), extends **`backup_policies.locked_until = GREATEST(COALESCE(locked_until, now()), now() + make_interval(secs => policy.timeout_secs))`**, and updates `backup_runs.{phase, progress_bytes, throughput_bps}` + bounded `run_metadata.log_tail` (`<= 50` lines, max `512` chars/line, already `InStreamRedactor`-scrubbed).
2. **Cross-Node, Clone-Target & Pre-Restore Safety Snapshot**:
   - `RestoreRequest` accepts optional `target_node_id: Option<NodeId>` (verified in active `workspace_id` via `nodes` RLS query), `target_path_or_db_override: Option<String>` (validated per `driver`), and `create_pre_restore_snapshot: Option<bool>` (defaults to `true` when `dry_run == false` for live `postgres`/`mysql`/`mongodb` overwrites).
   - When `create_pre_restore_snapshot && !dry_run`, first run `trigger_kind = 'pre_restore'` targeting the destination (`target_node_id` / `target_path_or_db_override`), store `pre_restore_run_id` on the restore run, and abort the live restore BEFORE overwriting data if the `pre_restore` snapshot fails!
   - S3 pre-signed `GET` URL expiration in `restore.rs` scales to `u64::from(policy.timeout_secs.clamp(300, 3600))`.
   - **`POST /api/v1/backups/runs/{id}/rollback`**: requires `admin` + `30s` `StepUpVerified` + transient `x25519_private_key`, verifies `source_run.pre_restore_run_id` points to a `succeeded` `pre_restore` snapshot in the same workspace (`409 CONFLICT` otherwise), and dispatches live restore without infinite nested `pre_restore`.
3. **`auto_verify`, GFS Retention & Failure Alerting**:
   - When `policy.auto_verify == true` and backup succeeds, automatically execute verification (recording `trigger_kind = 'verify'`) and stamp `backup_runs.verified_at = now()` on the snapshot run.
   - GFS retention (`gfs_retention.rs`): partitions succeeded `cron`/`manual` snapshots into UTC `YYYY-MM-DD` (`daily`), ISO week (`weekly`), and `YYYY-MM` (`monthly`) buckets keeping newest per active bucket, falling back to `retention_count` when unset; ALWAYS keeps `>= 1` `succeeded` snapshot and preserves `pre_restore` runs referenced by recent restores.
   - Failure Alerting (`backup_alerts.rs`): on `cron`/`manual` `backup_runs.status = 'failed'`, upsert open Critical `Incident` using `fingerprint = format!("backup_policy_failed:{policy_id}")` (`ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' DO NOTHING`), emit `SystemEvent::IncidentFired`, and deliver Webhook/Telegram notifications via `NotifierClient` strictly outside DB TX. On subsequent `succeeded` run for that `policy_id`, resolve matching open `backup_policy_failed:<policy_id>` incidents (`status = 'resolved', resolved_at = now()`).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Holding HTTP connections open for minutes during backup/restore instead of returning `202 Accepted`.
- Overwriting live target DB/volume when `create_pre_restore_snapshot == true` if the `pre_restore` safety backup failed.
- Letting `backup_policies.locked_until` expire during a legitimate `4-hour` (`14400s`) backup because `BackupProgressFrame` failed to renew the lease.
- Sending raw error strings or Webhook notifications inside an open `sqlx` transaction (`app.workspace_id` TX held across HTTP).

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```
- [ ] Trigger/Restore/Rollback endpoints return `202 Accepted` immediately while background runner transitions `queued -> running -> succeeded|failed`.
- [ ] `BackupProgressFrame` test confirms `backup_policies.locked_until` lease renewal and bounded `run_metadata.log_tail` (`<= 50` lines) updates.
- [ ] Pre-restore & Rollback tests verify `pre_restore` failure aborts destructive overwrite, and `/rollback` restores `pre_restore_run_id` (`409` if missing, `403` without `admin` + `StepUpVerified`).
- [ ] GFS pruner test selects exact daily/weekly/monthly buckets and always retains `>= 1` `succeeded` snapshot; backup failure opens 1 deduplicated Critical incident and next `succeeded` run auto-resolves it.
