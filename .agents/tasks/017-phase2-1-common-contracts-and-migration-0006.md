# T017: Phase 2.1 Common Contracts & PostgreSQL 16 Migration `0006`

- **Task ID**: `T017`
- **Status**: `PENDING`
- **Wave**: `Wave 6A`
- **Depends On**:
  - [011-backups-x25519-streaming-verify-and-restore.md](./done/011-backups-x25519-streaming-verify-and-restore.md)
- **Assigned Specialist**: `rust-backend-coder` + `database-engineer`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T017-phase2-1-common-migration-0006`

## 1. (a) Goal & Business Purpose

Extend the shared wire contracts in `crates/common` and the PostgreSQL 16 schema via migration `0006` so `control-plane` and `k8s-agent` support all **5 Phase 2.1 backup drivers** (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey`), non-blocking streaming progress telemetry (`FrameKind::BackupProgress = 8`), per-policy timeouts/bandwidth throttling, GFS retention, `auto_verify`, cross-node/clone restore options, and `pre_restore` rollback linkage—while strictly preserving the **14 PostgreSQL 16 core tables** and `app_user` `NOBYPASSRLS` isolation.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified Existing Code)**:
  - `FrameKind` (`1..=7`), `WireRunRestore`, `TunnelFrame`: `crates/common/src/tunnel/mod.rs:54-317`
  - `BackupDriver` (`Postgres`, `VolumeDir`), `AgentCommand::{RunBackup, RunRestore}`: `crates/common/src/tunnel/command.rs:101-196`
  - `InStreamRedactor`: `crates/common/src/redactor/mod.rs`
  - `backup_policies`, `backup_runs` base DDL: `crates/control-plane/migrations/0004_alerts_backups_automation.sql:41-81`
  - RLS & `app_user` grants: `crates/control-plane/migrations/0005_audit_and_rls.sql:86-137`
- **Target Files (Cohesive modules; `<= 1,000` prod / `<= 1,500` test LOC)**:
  - `crates/control-plane/migrations/0006_phase2_1_enterprise_backups.sql` — Forward `ALTER TABLE` migration extending `backup_policies` and `backup_runs` while keeping the exact 14-table count and RLS policies intact.
  - `crates/common/src/tunnel/backup_contracts.rs` *(new — clean domain contract boundary separating `BackupDriver`/options/progress from command dispatch in `command.rs`)* — `BackupDriver` (5 variants), `BackupJobPhase`, `BackupDriverOptions`, `RetentionPolicySpec`, `BackupProgressFrame`.
  - `crates/common/src/tunnel/command.rs` — Re-export `BackupDriver`/`BackupDriverOptions`/`RetentionPolicySpec`, extend `AgentCommand::{RunBackup, RunRestore}` with `bwlimit_kbps`, `timeout_secs`, `driver_options` + `validate()`.
  - `crates/common/src/tunnel/mod.rs` — Add `FrameKind::BackupProgress = 8` (`from_u8`, encode/decode helpers) and extend `WireRunRestore` (`bwlimit_kbps`, `timeout_secs`, `driver_options`).
  - `crates/common/src/tunnel/dto.rs` — Add `#[serde(default)] run_metadata: serde_json::Value` to `BackupManifestInfo`.
  - `crates/control-plane/src/backups/{mod,validation,dispatch,restore}.rs`, `crates/control-plane/src/inventory/tunnel_session.rs`, `crates/k8s-agent/src/{tunnel_client/io.rs,dispatcher/mod.rs,backup/mod.rs}` *(minimal workspace-compatibility match arms)* — Handle new `BackupDriver::{Mysql, Mongodb, Valkey}` variants with `InvalidInput("driver pending Wave 6B")` and `FrameKind::BackupProgress` as a no-op until `T018`–`T020` land, so `T017`'s `cargo test --workspace --all-targets --all-features` compiles and passes cleanly.
  - `crates/common/tests/contracts.rs` — Contract round-trip, `#[serde(deny_unknown_fields)]`, `BackupProgressFrame` redaction, and `FrameKind::BackupProgress = 8` decode tests.
- **Produces**:

| Artifact / Type | Consumer Tasks | Contract Details |
| :--- | :--- | :--- |
| `0006_phase2_1_enterprise_backups.sql` | `T020`, `T022` | Extends `backup_policies` & `backup_runs` without breaking Phase 1 rows |
| `BackupDriver` (`5` variants) | `T018`, `T019`, `T020` | `postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` |
| `BackupJobPhase` (`11` states) & `BackupProgressFrame` | `T018`, `T020`, `T021` | `FrameKind::BackupProgress = 8` (`run_id`, `phase`, `bytes_processed`, `throughput_bps`, scrubbed `log_line`) |
| `BackupDriverOptions` & `RetentionPolicySpec` | `T018`–`T021` | `#[serde(default, deny_unknown_fields)]` typed config & GFS (`daily`, `weekly`, `monthly`, `min_free_bytes`) |
| Extended `AgentCommand::{RunBackup, RunRestore}` & `BackupManifestInfo` | `T018`, `T019`, `T020` | Adds `bwlimit_kbps` (`256..=10_485_760`), `timeout_secs` (`60..=14_400`), `driver_options`, `run_metadata` |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Migration `0006` Schema Extensions (14 Tables Preserved)**:
   - **`backup_policies` (`ALTER TABLE`)**:
     - Drop old `driver` check constraint and enforce `CHECK (driver IN ('postgres', 'volume_dir', 'mysql', 'mongodb', 'valkey'))`.
     - Add `timeout_secs INTEGER NOT NULL DEFAULT 1800 CHECK (timeout_secs BETWEEN 60 AND 14400)`.
     - Add `bwlimit_kbps INTEGER CHECK (bwlimit_kbps IS NULL OR bwlimit_kbps BETWEEN 256 AND 10485760)`.
     - Add `auto_verify BOOLEAN NOT NULL DEFAULT true`.
     - Add `retention_policy JSONB NOT NULL DEFAULT '{}'::jsonb` (`daily`, `weekly`, `monthly`, `min_free_bytes`).
     - Add `driver_options JSONB NOT NULL DEFAULT '{}'::jsonb`.
   - **`backup_runs` (`ALTER TABLE`)**:
     - Drop old `trigger_kind` check constraint and enforce `CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore', 'pre_restore'))`.
     - Add `phase TEXT NOT NULL DEFAULT 'queued' CHECK (phase IN ('queued', 'preflight', 'dumping', 'encrypting', 'uploading', 'verifying', 'restoring', 'swapping', 'rolled_back', 'completed', 'failed'))`.
     - Add `progress_bytes BIGINT NOT NULL DEFAULT 0 CHECK (progress_bytes >= 0)`, `throughput_bps BIGINT CHECK (throughput_bps IS NULL OR throughput_bps >= 0)`, `verified_at TIMESTAMPTZ`, `source_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL`, `pre_restore_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL`, `run_metadata JSONB NOT NULL DEFAULT '{}'::jsonb`.
     - Add indexes: `idx_backup_runs_active` (`WHERE status IN ('queued', 'running')`), `idx_backup_runs_verified` (`WHERE verified_at IS NOT NULL`), and `idx_backup_runs_source` (`WHERE source_run_id IS NOT NULL`).
2. **Strict Wire & Serde Discipline (`#[serde(default, deny_unknown_fields)]`)**:
   - `BackupJobPhase`: `Queued`, `Preflight`, `Dumping`, `Encrypting`, `Uploading`, `Verifying`, `Restoring`, `Swapping`, `RolledBack`, `Completed`, `Failed` (`#[serde(rename_all = "snake_case")]`).
   - `BackupDriverOptions`: `prefer_replica: bool`, `max_replica_lag_secs: Option<u32>`, `mongo_oplog: bool`, `mysql_gtid_purged_off: bool`, `strip_definer: bool`, `create_pre_restore_snapshot: Option<bool>`.
   - `RetentionPolicySpec`: `daily: Option<u16>`, `weekly: Option<u16>`, `monthly: Option<u16>`, `min_free_bytes: Option<u64>` (`validate()` caps GFS buckets `<= 3650` and enforces safe floors).
   - `BackupProgressFrame`: `run_id`, `phase`, `bytes_processed`, `throughput_bps`, `log_line: Option<String>` (passes through `InStreamRedactor::redact_str`, truncated `<= 2048` bytes before framing within `MAX_TUNNEL_FRAME_BYTES` `1 MiB`).
   - `BackupManifestInfo` (`crates/common/src/tunnel/dto.rs`): adds `#[serde(default)] run_metadata: serde_json::Value`.
3. **Backward Compatibility & Zero Panics**:
   - Use `#[serde(default)]` on new fields in `AgentCommand::{RunBackup, RunRestore}` so tests or frames omitting optional Phase 2.1 fields deserialize cleanly without panics (`.unwrap()`, `.expect()`, `panic!()`, and `unimplemented!()` strictly forbidden).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Adding new PostgreSQL tables (breaking the locked **14 PostgreSQL 16 core tables** invariant).
- Putting `FrameKind::BackupProgress` payloads on the wire without running `InStreamRedactor` on `log_line`.
- Accepting unvalidated arbitrary shell flags inside `BackupDriverOptions` or omitting `#[serde(deny_unknown_fields)]`.
- Mixing backup contract schemas with command dispatch into a `> 1,000`-line God-file in `crates/common/src/tunnel/command.rs` instead of keeping a clean `backup_contracts.rs` responsibility boundary.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```
- [ ] `TunnelFrame` binary encode/decode test verifies `FrameKind::BackupProgress = 8` round-trip and rejects unknown kind `9` or oversize frames (`> 1 MiB`).
- [ ] `BackupDriverOptions` and `RetentionPolicySpec` tests reject unknown fields (`deny_unknown_fields`), out-of-range `timeout_secs` (`< 60` / `> 14400`), and out-of-range `bwlimit_kbps` (`< 256` / `> 10_485_760`).
- [ ] `BackupProgressFrame::new_redacted` proves DB URIs and Bearer tokens inside `log_line` are masked before wire serialization.
- [ ] Migration `0006` applies cleanly on top of `0001..0005` under `k8sagents_migrator`, preserving `app_user` `NOBYPASSRLS` and existing Phase 1 rows.
