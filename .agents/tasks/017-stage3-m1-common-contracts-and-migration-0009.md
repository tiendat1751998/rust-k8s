# T017: Stage 3 M1 Common Contracts & PostgreSQL 16 Migration `0009`

- **Task ID**: `T017`
- **Status**: `PENDING`
- **Stage / Wave**: `Stage 3 M1 (Wave 6A — supersedes Phase 2.1)`
- **Depends On**:
  - [011-backups-x25519-streaming-verify-and-restore.md](./done/011-backups-x25519-streaming-verify-and-restore.md)
  - Stage 1 (`Waves 1.1–1.6` + `ADR-010`, migrations `0006..0008`, `24` PostgreSQL 16 tables)
- **Assigned Specialist**: `rust-backend-coder` + `database-engineer`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T017-stage3-m1-common-migration-0009`

## 1. (a) Goal & Business Purpose

Extend the shared wire contracts in `crates/common` and the PostgreSQL 16 schema via migration `0009` (`0009_stage3_m1_enterprise_backups.sql`) so `control-plane` and `k8s-agent` support all **5 Stage 3 `M1` backup drivers** (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey`), non-blocking streaming progress telemetry (`FrameKind::BackupProgress = 8`), per-policy timeouts/bandwidth throttling, GFS retention, `auto_verify`, cross-node/clone restore options, and `pre_restore` rollback linkage—while strictly preserving the **24 PostgreSQL 16 tables** (`0001..0008`), `0006` `'archived'` status, `0008` `ON DELETE RESTRICT` WORM FK, and `app_user` `NOBYPASSRLS` isolation.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified Existing Code on `main` post-`ADR-010`)**:
  - `FrameKind` (`1..=7`, `L22`), `TunnelFrame` (`L48`), `BackupManifestInfo` (`L94`), `BackupDriver` (`Postgres`, `VolumeDir`, `L333`), `AgentCommand::{RunBackup, RunRestore}` (`L361`/`L461`), `WireRunRestore` (`L737`): `crates/common/src/tunnel.rs` (`946` lines)
  - `InStreamRedactor`: `crates/common/src/redactor.rs` (`740` lines)
  - `backup_policies`, `backup_runs` base DDL & WORM/archived constraints: `crates/control-plane/migrations/0004_alerts_backups_automation.sql:41-81`, `0006_aws_ha_and_zero_trust.sql`, `0008_siem_watermark_and_worm_guard.sql`
  - RLS & `app_user` grants: `crates/control-plane/migrations/0005_audit_and_rls.sql:86-137`
- **Target Files (Cohesion-First: 1 cohesive subject/file; `<= 1,600` prod / `<= 2,400` test lines per `LES-009`)**:
  - `crates/control-plane/migrations/0009_stage3_m1_enterprise_backups.sql` — Forward `ALTER TABLE` migration extending `backup_policies` and `backup_runs` while keeping the exact **`24`-table** count, `'archived'` status (`0006`), `ON DELETE RESTRICT` (`0008`), and RLS policies intact.
  - `crates/common/src/backup_contracts.rs` *(new — cohesive domain contract module keeping `tunnel.rs` well under `1,600` lines)* — `BackupDriver` (5 variants), `BackupJobPhase`, `BackupDriverOptions`, `RetentionPolicySpec`, `BackupProgressFrame`.
  - `crates/common/src/tunnel.rs` & `crates/common/src/lib.rs` — Re-export `BackupDriver`/`BackupDriverOptions`/`RetentionPolicySpec`/`BackupJobPhase`/`BackupProgressFrame`, extend `AgentCommand::{RunBackup, RunRestore}` with `bwlimit_kbps`, `timeout_secs`, `driver_options` + `validate()`, add `FrameKind::BackupProgress = 8`, extend `WireRunRestore` (`bwlimit_kbps`, `timeout_secs`, `driver_options`), and add `#[serde(default)] run_metadata: serde_json::Value` to `BackupManifestInfo`.
  - `crates/control-plane/src/backups/{mod,policies,runs,restore}.rs`, `crates/control-plane/src/inventory/tunnel_session.rs`, `crates/k8s-agent/src/{tunnel_client.rs,dispatcher.rs,backup/mod.rs}` *(minimal workspace-compatibility match arms)* — Handle new `BackupDriver::{Mysql, Mongodb, Valkey}` variants with `InvalidInput("driver pending Wave 6B")` and `FrameKind::BackupProgress` as a no-op until `T018`–`T020` land, so `T017`'s `cargo test --workspace --all-targets --all-features` compiles and passes cleanly.
  - `crates/common/tests/contracts.rs` — Contract round-trip, `#[serde(deny_unknown_fields)]`, `BackupProgressFrame` redaction, and `FrameKind::BackupProgress = 8` decode tests.
- **Produces**:

| Artifact / Type | Consumer Tasks | Contract Details |
| :--- | :--- | :--- |
| `0009_stage3_m1_enterprise_backups.sql` | `T020`, `T022` | Extends `backup_policies` & `backup_runs` preserving `24` PG16 tables & `0008` WORM FK |
| `BackupDriver` (`5` variants) | `T018`, `T019`, `T020` | `postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` |
| `BackupJobPhase` (`11` states) & `BackupProgressFrame` | `T018`, `T020`, `T021` | `FrameKind::BackupProgress = 8` (`run_id`, `phase`, `bytes_processed`, `throughput_bps`, scrubbed `log_line`) |
| `BackupDriverOptions` & `RetentionPolicySpec` | `T018`–`T021` | `#[serde(default, deny_unknown_fields)]` typed config & GFS (`daily`, `weekly`, `monthly`, `min_free_bytes`) |
| Extended `AgentCommand::{RunBackup, RunRestore}` & `BackupManifestInfo` | `T018`, `T019`, `T020` | Adds `bwlimit_kbps` (`256..=10_485_760`), `timeout_secs` (`60..=14_400`), `driver_options`, `run_metadata` |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Migration `0009` Schema Extensions (`24` Tables Preserved)**:
   - **`backup_policies` (`ALTER TABLE`)**:
     - Drop old `driver` check constraint and enforce `CHECK (driver IN ('postgres', 'volume_dir', 'mysql', 'mongodb', 'valkey'))`.
     - Add `timeout_secs INTEGER NOT NULL DEFAULT 1800 CHECK (timeout_secs BETWEEN 60 AND 14400)`.
     - Add `bwlimit_kbps INTEGER CHECK (bwlimit_kbps IS NULL OR bwlimit_kbps BETWEEN 256 AND 10485760)`.
     - Add `auto_verify BOOLEAN NOT NULL DEFAULT true`.
     - Add `retention_policy JSONB NOT NULL DEFAULT '{}'::jsonb` (`daily`, `weekly`, `monthly`, `min_free_bytes`).
     - Add `driver_options JSONB NOT NULL DEFAULT '{}'::jsonb`.
   - **`backup_runs` (`ALTER TABLE`)**:
     - Drop old `trigger_kind` check constraint and enforce `CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore', 'pre_restore'))` (preserve `0006` `'archived'` on `status` and `0008` `ON DELETE RESTRICT` on `policy_id`).
     - Add `phase TEXT NOT NULL DEFAULT 'queued' CHECK (phase IN ('queued', 'preflight', 'dumping', 'encrypting', 'uploading', 'verifying', 'restoring', 'swapping', 'rolled_back', 'completed', 'failed'))`.
     - Add `progress_bytes BIGINT NOT NULL DEFAULT 0 CHECK (progress_bytes >= 0)`, `throughput_bps BIGINT CHECK (throughput_bps IS NULL OR throughput_bps >= 0)`, `verified_at TIMESTAMPTZ`, `source_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL`, `pre_restore_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL`, `run_metadata JSONB NOT NULL DEFAULT '{}'::jsonb`.
     - Add indexes: `idx_backup_runs_active` (`WHERE status IN ('queued', 'running')`), `idx_backup_runs_verified` (`WHERE verified_at IS NOT NULL`), and `idx_backup_runs_source` (`WHERE source_run_id IS NOT NULL`).
2. **Strict Wire & Serde Discipline (`#[serde(default, deny_unknown_fields)]`)**:
   - `BackupJobPhase`: `Queued`, `Preflight`, `Dumping`, `Encrypting`, `Uploading`, `Verifying`, `Restoring`, `Swapping`, `RolledBack`, `Completed`, `Failed` (`#[serde(rename_all = "snake_case")]`).
   - `BackupDriverOptions`: `prefer_replica: bool`, `max_replica_lag_secs: Option<u32>`, `mongo_oplog: bool`, `mysql_gtid_purged_off: bool`, `strip_definer: bool`, `create_pre_restore_snapshot: Option<bool>`.
   - `RetentionPolicySpec`: `daily: Option<u16>`, `weekly: Option<u16>`, `monthly: Option<u16>`, `min_free_bytes: Option<u64>` (`validate()` caps GFS buckets `<= 3650` and enforces safe floors).
   - `BackupProgressFrame`: `run_id`, `phase`, `bytes_processed`, `throughput_bps`, `log_line: Option<String>` (passes through `InStreamRedactor::redact_str`, truncated `<= 2048` bytes before framing within `MAX_TUNNEL_FRAME_BYTES` `1 MiB`).
   - `BackupManifestInfo` (`crates/common/src/tunnel.rs:94`): adds `#[serde(default)] run_metadata: serde_json::Value`.
3. **Backward Compatibility & Zero Panics**:
   - Use `#[serde(default)]` on new fields in `AgentCommand::{RunBackup, RunRestore}` so tests or frames omitting optional Stage 3 `M1` fields deserialize cleanly without panics (`.unwrap()`, `.expect()`, `panic!()`, and `unimplemented!()` strictly forbidden).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Adding new PostgreSQL tables (breaking the locked **`24` PostgreSQL 16 tables** invariant from `0001..0008`), or regressing `0006` `'archived'` / `0008` `ON DELETE RESTRICT` WORM constraints.
- Putting `FrameKind::BackupProgress` payloads on the wire without running `InStreamRedactor` on `log_line`.
- Accepting unvalidated arbitrary shell flags inside `BackupDriverOptions` or omitting `#[serde(deny_unknown_fields)]`.
- Turning `crates/common/src/tunnel.rs` into a multi-subject grab-bag or breaking the `<= 1,600` prod-line runaway ceiling instead of placing Stage 3 `M1` backup contracts cleanly in `crates/common/src/backup_contracts.rs`.

## 5. (e) Verification Gate (Definition of Done)

Run from repository root:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```
- [ ] `TunnelFrame` binary encode/decode test verifies `FrameKind::BackupProgress = 8` round-trip and rejects unknown kind `9` or oversize frames (`> 1 MiB`).
- [ ] `BackupDriverOptions` and `RetentionPolicySpec` tests reject unknown fields (`deny_unknown_fields`), out-of-range `timeout_secs` (`< 60` / `> 14400`), and out-of-range `bwlimit_kbps` (`< 256` / `> 10_485_760`).
- [ ] `BackupProgressFrame::new_redacted` proves DB URIs and Bearer tokens inside `log_line` are masked before wire serialization.
- [ ] Migration `0009` applies cleanly on top of `0001..0008` under `k8sagents_migrator`, preserving all `24` tables, `app_user` `NOBYPASSRLS`, `0008` WORM FK, and existing rows.
