# Stage 3 `M1` *(formerly Phase 2.1)* Design Spec: Enterprise Multi-DB Streaming Backup & Disaster Recovery

- **Status**: `QUEUED FOR STAGE 3 M1 (MIGRATION 0009+; SUPERSEDES PHASE 2.1 AFTER STAGE 1 & STAGE 2)`
- **Date**: `2026-11-25` *(Re-aligned `2026-11-27` with Stage 1 + `ADR-010`)*
- **Target Worktree / Branch**: `feat/stage3-m1-multidb-backup-dr` -> merges into `main`
- **Scope Preserved**: **3 Rust crates (`2` binaries, zero-C `deny.toml`)**, **8 core + 5 Stage-1 backend modules**, **`24` PostgreSQL 16 tables (`0001..0008` LIVE on `HEAD`; `0009` preserves table count)**, **9 `/api/v1/*` route groups**, **9 frontend routes** (`/login` + **8 operational sidebar screens**).

---

## 1. Executive Context & Locked 3-Stage Master Roadmap (`Stage 1 DONE -> Stage 2 -> Stage 3 M1–M6`)

`k8sagents-rust` Stage 1 (`Waves 1.1–1.6` + `ADR-010`, migrations `0001..0008`, `24` PostgreSQL 16 tables) delivers bare-metal, Docker/Swarm, direct-LAN/EKS Kubernetes orchestration, Multi-AZ HA `:8081` mesh, Zero-Trust mTLS/OIDC/4-Eyes/KMS, 3-Tier Config Hierarchy, and encrypted `postgres` and `volume_dir` backups (`0006` `'archived'`, `0008` `ON DELETE RESTRICT`). After Stage 2 (`Enterprise UI/UX v2 Overhaul`), Stage 3 extends the platform across `M1–M6` (superseding prior `Phase 2.1–2.5`) so no operational requirement is dropped:

| Stage / Milestone | Scope & Deliverables | Status |
| :--- | :--- | :--- |
| **Stage 1** | Multi-AZ HA (`:8081` mesh, advisory leader, drain, WS/tunnel fencing), Zero-Trust (`EdDSA`, OIDC, 4-Eyes, mTLS PKI/CRL `:8443` + atomic edge commit, HMAC audit + S3 SIEM, Envelope v2/KMS/SM, 3-Tier Config), `0001..0008` (`24` tables), AWS Terraform + EKS Helm, CI/CD. | **Complete (`be0cc1f`)** |
| **Stage 2** | **Enterprise UI/UX v2 Overhaul**: Self-hosted `Inter`/`JetBrains Mono`, `lucide-vue-next`, `uplot`, persistent `@xterm/xterm` bottom dock, WCAG 2.2 AA 4-tier `tokens.css`, single workspace switcher, Notification Center, `Ctrl+K`, Onboarding, Master-Detail Alerts, 2-col Settings, SSO login, 5-Gate E2E. | **Next (Pending)** |
| **Stage 3 `M1` (`T017–T022`)** | **Enterprise Multi-DB Streaming Backup & DR**: `postgres`, `mysql`, `mongodb`, `valkey`, `volume_dir`; Host CLI + `docker:<container>/...` `bollard` Exec; Async `202` + Lease Heartbeat + `FrameKind::BackupProgress`; 3-Layer Safe Rollback + Cross-Node/Clone Restore; Preflight `statvfs` Disk Guard + GFS Retention; Replica-Safe Lag Check; Auto-Verify + Failure Incident Alerting; `bwlimit_kbps` Throttling (migration `0009`). | **Queued (This Spec)** |
| **Stage 3 `M2`** | **Docker Compose/Stacks & Registry Manager**: Compose stack orchestration, volumes, networks & private registry management. | Roadmap |
| **Stage 3 `M3`** | **K8s/EKS YAML, Helm v3, Topology & NAT Relay**: K8s-over-Tunnel NAT relay, Helm v3 Release UI/API (`/workloads?tab=helm`), service topology & RBAC inspector (supersedes `Phase 2.5`). | Roadmap |
| **Stage 3 `M4`** | **Enterprise Log Engine & OTel Traces UI**: Multi-path glob discovery, giant-file (`50 GB+`) `O(log N)` binary-search timestamp seek + SIMD `memchr`, `.gz`/`.zst` rotated reader, S3 `.zst` cold archive (`> 200` nodes), and OTel traces UI (supersedes `Phase 2.2`). | Roadmap |
| **Stage 3 `M5`** | **DevSecOps Posture**: TLS certificate expiry radar, host listening-port & config drift audit, and zero-downtime `AGENT_AUTH_TOKEN` + API key rotation (supersedes `Phase 2.4`). | Roadmap |
| **Stage 3 `M6`** | **DB Replication HA & Incident RCA**: DB replication topology, lag monitoring, Step-Up failover console, async LLM Incident RCA + interactive Telegram/GitOps approvals (supersedes `Phase 2.3` + `2.5`). | Roadmap |

---

## 2. PostgreSQL 16 Migration `0009_stage3_m1_enterprise_backups.sql`

Preserves the exact **`24` PostgreSQL 16 tables** (`0001..0008`, including `0006` `'archived'` on `backup_runs.status` and `0008` `ON DELETE RESTRICT` WORM FK on `backup_runs.policy_id`) while extending `backup_policies` and `backup_runs` under `app.workspace_id` `FORCE ROW LEVEL SECURITY`:

```sql
-- 1. Extend backup_policies (driver, timeout, bandwidth cap, auto-verify, GFS & driver options)
ALTER TABLE backup_policies DROP CONSTRAINT backup_policies_driver_check;
ALTER TABLE backup_policies
  ADD CONSTRAINT backup_policies_driver_check
    CHECK (driver IN ('postgres', 'volume_dir', 'mysql', 'mongodb', 'valkey')),
  ADD COLUMN timeout_secs INTEGER NOT NULL DEFAULT 1800
    CHECK (timeout_secs BETWEEN 60 AND 14400),
  ADD COLUMN bwlimit_kbps INTEGER
    CHECK (bwlimit_kbps IS NULL OR bwlimit_kbps BETWEEN 256 AND 10485760),
  ADD COLUMN auto_verify BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN retention_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN driver_options JSONB NOT NULL DEFAULT '{}'::jsonb;

-- 2. Extend backup_runs (pre_restore trigger, 11-state phase, live progress, lineage & metadata)
ALTER TABLE backup_runs DROP CONSTRAINT backup_runs_trigger_kind_check;
ALTER TABLE backup_runs
  ADD CONSTRAINT backup_runs_trigger_kind_check
    CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore', 'pre_restore')),
  ADD COLUMN phase TEXT NOT NULL DEFAULT 'queued'
    CHECK (phase IN (
      'queued', 'preflight', 'dumping', 'encrypting', 'uploading',
      'verifying', 'restoring', 'swapping', 'rolled_back', 'completed', 'failed'
    )),
  ADD COLUMN progress_bytes BIGINT NOT NULL DEFAULT 0 CHECK (progress_bytes >= 0),
  ADD COLUMN throughput_bps BIGINT CHECK (throughput_bps IS NULL OR throughput_bps >= 0),
  ADD COLUMN verified_at TIMESTAMPTZ,
  ADD COLUMN source_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL,
  ADD COLUMN pre_restore_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL,
  ADD COLUMN run_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX idx_backup_runs_active ON backup_runs (workspace_id, status, started_at DESC)
  WHERE status IN ('queued', 'running');
CREATE INDEX idx_backup_runs_verified ON backup_runs (workspace_id, policy_id, verified_at DESC)
  WHERE verified_at IS NOT NULL;
CREATE INDEX idx_backup_runs_source ON backup_runs (workspace_id, source_run_id)
  WHERE source_run_id IS NOT NULL;
```

- **`retention_policy` JSONB keys**: `{ "daily": 7, "weekly": 4, "monthly": 6, "min_free_bytes": 1073741824 }` (all optional; missing GFS keys fall back cleanly to `retention_count`).
- **`driver_options` JSONB keys**: `{ "prefer_replica": bool, "max_replica_lag_secs": u32, "mongo_oplog": bool, "mysql_gtid_purged_off": bool, "strip_definer": bool, "create_pre_restore_snapshot": bool }`.
- **`run_metadata` JSONB keys**: `binlog_file`, `binlog_pos`, `gtid_executed`, `replica_lag_secs`, `rdb_version`, `rdb_crc64`, `docker_container`, `target_node_id`, `effective_target_path_or_db`, `effective_secret_ref`, and a bounded scrubbed `log_tail` array (`<= 50` lines, max `512` chars/line via `InStreamRedactor`). During Cross-Node or Clone-Target restores, persisting `effective_target_path_or_db` and `effective_secret_ref` ensures `POST /api/v1/backups/runs/{id}/rollback` restores the linked `pre_restore_run_id` onto the exact overridden target and secret ref.

---

## 3. Wire Protocol Extensions (`crates/common`)

To keep `crates/common/src/tunnel.rs` (`946` lines) focused strictly on tunnel framing/dispatch well below the `1,600` prod-line ceiling (`LES-009`), Stage 3 `M1` backup contracts reside cleanly in `crates/common/src/backup_contracts.rs` and re-export through `tunnel.rs` and `lib.rs` while preserving backward compatibility (`#[serde(default)]`) and `MAX_TUNNEL_FRAME_BYTES = 1_048_576`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    Heartbeat = 1, MetricsBatch = 2, LogBatch = 3,
    RpcRequest = 4, RpcResponse = 5, StreamData = 6, StreamClose = 7,
    BackupProgress = 8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDriver { Postgres, VolumeDir, Mysql, Mongodb, Valkey }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupJobPhase {
    Queued, Preflight, Dumping, Encrypting, Uploading,
    Verifying, Restoring, Swapping, RolledBack, Completed, Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupProgressFrame {
    pub run_id: BackupRunId,
    pub phase: BackupJobPhase,
    pub bytes_processed: u64,
    pub throughput_bps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_line: Option<String>, // Scrubbed by InStreamRedactor, <= 2048 bytes
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupDriverOptions {
    pub prefer_replica: bool,
    pub max_replica_lag_secs: Option<u32>,
    pub mongo_oplog: bool,
    pub mysql_gtid_purged_off: bool,
    pub strip_definer: bool,
    pub create_pre_restore_snapshot: Option<bool>,
}
```

- Extend `AgentCommand::RunBackup` and `AgentCommand::RunRestore` (in both `AgentCommand` and `WireRunRestore` in `crates/common/src/tunnel.rs`) with `#[serde(default)] bwlimit_kbps: Option<u32>`, `#[serde(default)] timeout_secs: Option<u32>`, and `#[serde(default)] driver_options: BackupDriverOptions`.
- Extend `BackupManifestInfo` (`crates/common/src/tunnel.rs:94`) with `#[serde(default)] run_metadata: serde_json::Value`.
- `AgentCommand::validate()` rejects `bwlimit_kbps` outside `256..=10_485_760` and `timeout_secs` outside `60..=14_400`.

---

## 4. Unified Host CLI + `bollard` Docker Exec & Zero-`cmdline`-Leak Drivers (`crates/k8s-agent/src/backup/`)

### 4.1 Target Syntax, Validation & Dual Execution Transport
Every database driver supports both **Host CLI** and **Docker Container (`bollard` Exec over `/var/run/docker.sock`)** via shared parser/validation (`control-plane/src/backups/policies.rs` and `k8s-agent/src/backup/exec_transport.rs`), rejecting `..`, `\0`, shell metacharacters, or arbitrary shell strings:

| Driver | Host Target Syntax & Rules | Container Target Syntax (`bollard` Exec) | Secret Env / Isolation |
| :--- | :--- | :--- | :--- |
| `postgres` | `<db>` (alnum/`_`/`-`/`.`, no leading `-`, no `://`) | `docker:<container>/<db>` | `PGPASSWORD` child env / `exec` env |
| `mysql` | `<db>` (alnum/`_`/`-`/`.`, no leading `-`, no `://`) | `docker:<container>/<db>` | `MYSQL_PWD` child env / `exec` env |
| `mongodb` | `<db>` (alnum/`_`/`-`/`.`, no leading `-`, no `://`) | `docker:<container>/<db>` | `0600` temp `--config` YAML (`Drop` unlink + zeroize); `mongosh` via `MONGODB_URI` env |
| `valkey` | `[systemd:<unit>:]<abs_rdb_path>` (leading `/`) | `docker:<container>:<container_rdb_path>` (leading `/`) | `REDISCLI_AUTH` child env / `exec` env |
| `volume_dir` | `<abs_dir>` (leading `/`, no `..`) | — *(Host dir / bind mount)* | None (`tar_guard` containment) |

- **Windows Build & Test Portability**: In `crates/k8s-agent/Cargo.toml`, add `rustix = { version = "1.1", features = ["fs"] }` (`Cargo.lock:2560` resolves `1.1.6`) strictly under `[target.'cfg(unix)'.dependencies]`, alongside existing `bollard`. Gate `bollard` and Unix `statvfs`/ownership syscalls behind `#[cfg(unix)]` in `exec_transport.rs`, `storage_guard.rs`, and `valkey_driver.rs` so `cargo test --workspace --all-targets --all-features` builds and runs cleanly on `x86_64-pc-windows-gnu`. In both agent path checks and `control-plane` `backups/policies.rs`, enforce leading `/` under `#[cfg(unix)]` while accepting `Path::is_absolute()` under `#[cfg(windows)]` so Windows `temp_dir` integration tests (`backups_pg_flows.rs`, `backups_pg_tunnel_e2e.rs`) pass without `400 INVALID_INPUT`.
- **Zero-`cmdline`-Leak Invariant**: Passwords and URIs NEVER appear in `argv`, `/proc/<pid>/cmdline`, or Docker `create_exec` `cmd` arrays. For `mongodb`, `mongodump`/`mongorestore` receives an ephemeral `0600` YAML config (`uri: ...`) written locally (or uploaded into the container via `bollard::Docker::upload_to_container` and removed via cleanup guard on finish/abort), whereas `mongosh` replica-lag checks (since `mongosh` has no `--config` YAML flag) pass `MONGODB_URI` in child/exec env and execute `mongosh --nodb --quiet` reading JS from `stdin` (`db = connect(process.env.MONGODB_URI); ...`).
- **`bollard` Exec Multiplexer**: `docker:<container>/...` spawns `create_exec` (`AttachStdout: true`, `AttachStderr: true`, `AttachStdin: true` for restore) and demuxes Docker's 8-byte multiplexed frames (`StdOut` -> `tx_plain` `64 KB` chunks; `StdErr` -> `InStreamRedactor` -> `FrameKind::BackupProgress` `log_line`).

### 4.2 Preflight `statvfs` Disk Guard, Throttling & CPU/IO Priority
1. **Preflight `statvfs` Guard (`phase = 'preflight'`, `storage_guard.rs`)**: Because `Cargo.toml` sets `unsafe_code = "deny"`, `k8s-agent` calls safe `rustix::fs::statvfs` (`#[cfg(unix)]`). Target filesystem checked by `RunBackup` is `std::env::temp_dir()` for `S3Worm` and `dest_uri` for `LocalNfs`; `Valkey` live `RunRestore` checks the parent directory of the target `.rdb` path. Fails fast if `available_bytes < max(min_free_bytes, 1_073_741_824)` (1 GiB floor) OR filesystem utilization `>= 92.0%`.
2. **Bandwidth Throttling (`bwlimit_kbps`)**: Optional token-bucket wrapper (`RateLimitedPipe` in `storage_guard.rs`) sleeps sub-millisecond intervals between `64 KB` chunks to cap network/disk throughput at `bwlimit_kbps * 1024` bytes/sec without blocking the Tokio current-thread executor (`tokio::time::sleep` in async pump, `std::thread::sleep` inside `spawn_blocking`).
3. **Progress Frame Emission (`BackupProgressEmitter`)**: Emits `FrameKind::BackupProgress = 8` on every `BackupJobPhase` transition and throttles byte-counter heartbeats to **`1s` OR `4 MiB`** intervals via non-blocking `try_send` so tunnel backpressure never stalls disk/network backup pipes.
4. **Host Scheduling Priority (`exec_transport.rs`)**: Host CLI child processes apply best-effort `nice -n 10` (and `ionice -c2 -n7` when available in `PATH`) on Linux so production databases keep I/O priority.

### 4.3 Engine-Specific Backup, Dry-Run & Restore Mechanics
- **`postgres`** (`pg_driver.rs`):
  - Backup: `pg_dump --format=custom --no-password`. When `prefer_replica = true`, checks `SELECT pg_is_in_recovery(), EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp())::bigint`; records `replica_lag_secs` in `run_metadata` and aborts cleanly if standby lag exceeds `max_replica_lag_secs`.
  - Restore: `dry_run = true` pipes decrypted stream into `pg_restore --list`; `dry_run = false` executes `pg_restore --single-transaction --clean --if-exists --no-owner --dbname=<db>`.
- **`mysql`** (`mysql_driver.rs`, `mariadb-dump` / `mysqldump` auto-detected):
  - Backup: `--protocol=TCP --single-transaction --quick --routines --triggers --events --hex-blob --default-character-set=utf8mb4`. When `prefer_replica = true`, probes `SHOW REPLICA STATUS` (fallback `SHOW SLAVE STATUS`) for `Seconds_Behind_Source <= max_replica_lag_secs` and persists `binlog_file`, `binlog_pos`, and `gtid_executed` in `run_metadata`.
  - Restore: `dry_run = true` validates decrypted SQL via a pure-Rust streaming header/statement parser (`-- MySQL` / `-- MariaDB` header, balanced transactions, intact tail); `dry_run = false` pipes into `mysql --protocol=TCP --default-character-set=utf8mb4` with optional streaming filters (`SET @@GLOBAL.GTID_PURGED` strip when `mysql_gtid_purged_off = true`, `DEFINER=` clause strip when `strip_definer = true`).
- **`mongodb`** (`mongo_driver.rs`):
  - Backup: `mongodump --archive` (adding `--oplog` and `--readPreference=secondaryPreferred` when `mongo_oplog = true`; checks replica optime lag via `mongosh --nodb --quiet` reading `process.env.MONGODB_URI` against `max_replica_lag_secs`).
  - Restore: `mongorestore --archive --dryRun` when `dry_run = true`; `mongorestore --archive --drop` (+ `--oplogReplay` when archive includes oplog) when `dry_run = false`.
- **`valkey`** (`valkey_driver.rs`):
  - Backup: `valkey-cli --rdb -` (fallback `redis-cli --rdb -`) streaming directly into `zstd + X25519 + AES-256-GCM`, recording `rdb_version` and `rdb_crc64` in `run_metadata`.
  - Dry-Run (`dry_run = true`): Pure-Rust streaming RDB validator verifies `"REDIS"` 5-byte magic + 4-digit ASCII RDB version + `0xFF` EOF opcode + **CRC-64/Jones (`0xad93d23594c935a9`)** checksum across the entire decrypted RDB stream (`0` server restart).
  - Live Restore (`dry_run = false` — **AOF-Aware Stop-Then-Swap with Auto-Rollback**):
    1. Stage decrypted RDB to `<dir>/.restore.tmp.<run_id>` and verify `"REDIS"` magic + `0xFF` EOF + **CRC-64/Jones** while Valkey remains online (`phase = 'restoring'`).
    2. Stop Valkey (`systemctl stop <unit>` via `ValidatedUnitName` or `bollard::stop_container`) (`phase = 'swapping'`).
    3. Quarantine existing `dump.rdb` AND `appendonlydir/` (if present) into `<dir>/.pre-restore.<run_id>/`.
    4. Atomically `rename` staged `.rdb` -> target `dump.rdb` (preserving ownership/mode) and start Valkey.
    5. Poll `PING` == `PONG` within `15s` (if AOF was active, issue `BGREWRITEAOF` so AOF rebuilds from restored RDB). On any start/ping failure, **auto-rollback** by restoring `.pre-restore.<run_id>/`, restarting Valkey, and setting `phase = 'rolled_back'`.

---

## 5. Async `202`, Lease Heartbeat, 3-Layer Safe DR & Alerting (`crates/control-plane/src/backups/`)

```mermaid
sequenceDiagram
  participant UI as Vue 3 /backups
  participant CP as control-plane (:8080)
  participant DB as PostgreSQL 16 (RLS)
  participant AG as k8s-agent (WSS)

  UI->>CP: POST /api/v1/backups/policies/{id}/trigger
  CP->>DB: INSERT backup_runs (status=queued, phase=queued) + commit
  CP-->>UI: 202 Accepted (ApiEnvelope<BackupRunDto>)
  CP->>AG: TunnelFrame RpcRequest (RunBackup + bwlimit + driver_options)
  loop Streaming chunks
    AG->>CP: FrameKind::BackupProgress (phase, bytes, bps, scrubbed log_line)
    CP->>DB: Update backup_runs + renew backup_policies.locked_until
  end
  AG->>CP: RpcResponse (BackupManifestInfo + run_metadata)
  CP->>DB: Mark succeeded + auto_verify -> stamp verified_at + GFS prune
```

1. **Async `202 Accepted`, Lease Heartbeat & Pre-Signed TTL**:
   - `POST /api/v1/backups/policies/{id}/trigger` (`operator+`) commits the initial `backup_runs` row (`status = 'queued'`, `phase = 'queued'`), spawns a `CancellationToken`-tracked background task in `runs.rs`, and returns **`202 Accepted`** `ApiEnvelope<BackupRunDto>`.
   - `POST /api/v1/backups/runs/{id}/restore` (`admin` + `StepUpVerified`) and `POST /api/v1/backups/runs/{id}/rollback` (`admin` + `StepUpVerified`) both return **`202 Accepted`** `ApiEnvelope<RestoreRunResponse>` (`{ "run": BackupRunDto, "dry_run": bool, "message": Option<String>, "detail": Option<Value> }` with `run.status = "queued"`, `run.phase = "queued"`). `RestoreRequest` preserves `secret_ref: Option<String>` alongside `target_node_id: Option<NodeId>`, `target_path_or_db_override: Option<String>`, and `create_pre_restore_snapshot: Option<bool>`.
   - `inventory/tunnel_session.rs` (`L467`) routes inbound `FrameKind::BackupProgress = 8` frames directly to `backups/progress.rs` (keeping `inventory/tunnel_hub.rs` cohesive at `922` lines). `progress.rs` coalesces PostgreSQL 16 updates (`<= 1/sec` or immediately on `phase` change), advances `phase`/`progress_bytes`/`throughput_bps`/`run_metadata.log_tail` (capped at `<= 50` scrubbed lines), and extends **`backup_policies.locked_until = now() + policy.timeout_secs`**.
   - `restore.rs` sets S3 pre-signed `GET` URL TTL to `policy.timeout_secs.clamp(300, 3600)` and widens `crates/control-plane/src/backups/s3_auditor.rs` (`MAX_BACKUP_PRESIGN_SECS = 3600` at `:416`; `presign` at `:481`) from `expires_secs.clamp(1, 300)` to `expires_secs.clamp(1, 3600)` so multi-GiB restores remain valid.

```json
// POST /api/v1/backups/policies/{id}/trigger -> 202 Accepted (ApiEnvelope<BackupRunDto>)
{
  "data": {
    "id": "019363f2-9b1c-7d2a-81e4-5f9a0c3b1200",
    "workspace_id": "00000000-0000-0000-0000-000000000001",
    "policy_id": "019361a0-2c44-7e11-9001-1a2b3c4d5e6f",
    "node_id": "019360aa-1111-7000-8000-000000000002",
    "trigger_kind": "manual",
    "status": "queued",
    "phase": "queued",
    "progress_bytes": 0,
    "throughput_bps": 0,
    "started_at": "2026-11-25T10:00:00Z"
  },
  "meta": { "request_id": "019363f2-9b1c-7d2a-81e4-5f9a0c3b1201" }
}
```

```json
// POST /api/v1/backups/runs/{id}/restore | /rollback -> 202 Accepted (ApiEnvelope<RestoreRunResponse>)
{
  "data": {
    "run": {
      "id": "01936401-4a12-7b00-9999-000000000010",
      "trigger_kind": "restore",
      "status": "queued",
      "phase": "queued",
      "source_run_id": "019363f2-9b1c-7d2a-81e4-5f9a0c3b1200"
    },
    "dry_run": false,
    "message": "restore queued",
    "detail": null
  },
  "meta": { "request_id": "01936401-4a12-7b00-9999-000000000011" }
}
```

2. **3-Layer Safe Restore & Cross-Node / Clone-Target Restore**:
   - **Layer 1 (`dry_run = true`)**: Validates encryption envelope + engine-level dump integrity (`pg_restore --list`, pure-Rust MySQL SQL validator, `mongorestore --dryRun`, Valkey RDB magic + `0xFF` EOF + CRC-64/Jones) with zero database mutation.
   - **Layer 2 (`pre_restore`, `rollback.rs`)**: When `create_pre_restore_snapshot` is enabled (default `true` for live `postgres`/`mysql`/`mongodb`), control plane executes a `trigger_kind = 'pre_restore'` snapshot of the target first, persists `backup_runs.pre_restore_run_id`, and aborts the live restore if the pre-restore fails.
   - **Layer 3 (Rollback & Cross-Node/Clone)**: `RestoreRequest` accepts optional `target_node_id` (validated within `app.workspace_id`), `target_path_or_db_override` (e.g., cloning `prod_db` -> `prod_db_staging`), and `secret_ref`, persisting `"effective_target_path_or_db"` and `"effective_secret_ref"` in `backup_runs.run_metadata` + `audit_events`. `POST /api/v1/backups/runs/{id}/rollback` (`rollback.rs`, accepting `source_run.trigger_kind == 'pre_restore'`) restores `pre_restore_run_id` (`trigger_kind = 'restore'`) back onto that exact overridden target/node/secret and returns `202 Accepted` `ApiEnvelope<RestoreRunResponse>`.
3. **Auto-Verify, Storage Summary, GFS Retention & Failure Alerting**:
   - **Auto-Verify**: When `policy.auto_verify = true`, successful `cron`/`manual` dumps immediately invoke `execute_verify_run` (`trigger_kind = 'verify'`) and stamp `verified_at = now()` on the source `backup_runs` row.
   - **Storage Summary (`GET /api/v1/backups/storage/summary`, `viewer+` in `storage_summary.rs`)**: Aggregates per-`dest_kind` (`s3_worm`, `local_nfs`) `bytes_compressed`, `total_snapshots`, `verified_count`, `failed_24h`, and `last_verified_at`.
   - **GFS Retention (`gfs_retention.rs`)**: Evaluates `retention_policy` (`daily`, `weekly`, `monthly` UTC calendar buckets) keeping the newest snapshot per active bucket, falling back to `retention_count` when unset, while ALWAYS preserving `>= 1` `succeeded` snapshot and ignoring S3 Object Lock `403`.
   - **Failure Alerting (`backup_alerts.rs` + `lib.rs:109`)**: Update `IncidentEventPayload.rule_id` in `crates/control-plane/src/lib.rs:109` to `Option<RuleId>` (backup failure incidents have `rule_id = NULL`). Failed `cron`/`manual` runs upsert a deduplicated `critical` `Incident` (`fingerprint = "backup_policy_failed:<policy_id>"`) and dispatch SSRF-pinned Webhook/Telegram notifications using `workspaces.settings` + `NotifierClient::dispatch_pending` strictly outside the DB transaction. The next `succeeded` run auto-resolves that incident (`status = 'resolved'`, `resolved_at = now()`).

```json
// GET /api/v1/backups/storage/summary -> 200 OK (ApiEnvelope<BackupStorageSummaryDto>)
{
  "data": {
    "destinations": [
      {
        "dest_kind": "s3_worm",
        "bytes_compressed": 18432051200,
        "total_snapshots": 42,
        "verified_count": 41,
        "failed_24h": 0,
        "last_verified_at": "2026-11-25T09:14:22Z"
      }
    ]
  },
  "meta": { "request_id": "019363f2-9b1c-7d2a-81e4-5f9a0c3b1202" }
}
```

| Failure Mode | Detection Point | Recovery / System Behavior |
| :--- | :--- | :--- |
| Low free disk (`< max(min_free_bytes, 1 GiB)` or `>= 92%`) | Agent `storage_guard.rs` (`phase = 'preflight'`) | Fails fast before dump; opens `backup_policy_failed:<policy_id>` incident |
| Replica lag exceeds `max_replica_lag_secs` | Agent pre-dump query (`postgres`/`mysql`/`mongo`) | Records lag in `run_metadata`; aborts safely without impacting replica |
| Agent disconnect / timeout mid-upload | `TunnelHub` RPC deadline / disconnect | Marks `backup_runs.status = 'failed'`; S3 multipart upload aborted cleanly |
| `valkey` fails `PING` within `15s` after swap | `valkey_driver.rs` post-start health check | Restores `.pre-restore.<run_id>/` + restarts service -> `phase = 'rolled_back'` |
| S3 Object Lock blocks retention delete (`403`) | `gfs_retention.rs` / `scheduler.rs` pruner | Treated as non-fatal WORM lock skip; DB row retention respects lock window |

---

## 6. Target File Layout (Cohesion-First `<= 1,600L` Prod / `<= 1,200L` UI / `<= 2,400L` Tests), Frontend `/backups` & Verification Strategy

- **Rust Backend (`crates/`, 1 cohesive subject/file; emergency runaway ceilings `<= 1,600` prod `.rs` / `<= 2,400` test lines per `LES-009`)**:
  - `crates/common/src/{lib,tunnel,backup_contracts}.rs` — `BackupDriver` (5 variants), `BackupDriverOptions`, `BackupJobPhase`, `FrameKind::BackupProgress = 8`, `BackupProgressFrame`, `bwlimit_kbps` validation, `WireRunRestore`.
  - `crates/control-plane/migrations/0009_stage3_m1_enterprise_backups.sql` — Schema extensions & partial indexes on `backup_policies` / `backup_runs` preserving all `24` PG16 tables (`0001..0008`), `'archived'` status (`0006`), and `ON DELETE RESTRICT` (`0008`).
  - `crates/control-plane/src/lib.rs` (`:109` `IncidentEventPayload.rule_id: Option<RuleId>`) & `crates/control-plane/src/inventory/tunnel_session.rs:467` (`FrameKind::BackupProgress` forwarding).
  - `crates/control-plane/src/backups/{mod,net_guard,policies,runs,progress,scheduler,gfs_retention,verify,restore,rollback,s3_auditor,storage_summary,backup_alerts}.rs` — Async `202` orchestration (`ApiEnvelope<BackupRunDto>` / `ApiEnvelope<RestoreRunResponse>`), `s3_auditor.rs` TTL `clamp(1, 3600)`, coalesced heartbeat + lease renewal, GFS pruner, 3-layer DR + `pre_restore` rollback, storage aggregation, incident dedup/auto-resolve (`workspaces.settings` + `NotifierClient::dispatch_pending`).
  - `crates/k8s-agent/Cargo.toml` (`[target.'cfg(unix)'.dependencies] rustix = { version = "1.1", features = ["fs"] }`) & `crates/k8s-agent/src/backup/{mod,exec_transport,storage_guard,pg_driver,mysql_driver,mongo_driver,valkey_driver}.rs` — `#[cfg(unix)]`-gated Host CLI + `bollard` Docker Exec transport, `rustix::fs::statvfs` preflight, token-bucket `bwlimit_kbps` throttling, zero-`cmdline` secret isolation (`upload_to_container` / `mongosh --nodb --quiet` via `MONGODB_URI`), pure-Rust CRC-64/Jones RDB + AOF swap rollback.
- **Vue 3 `/backups` Console (`frontend-vue/src/`)** (Cohesion-First: `<= 1,200` LOC per `.vue`/`.css`, `<= 1,600` LOC per `.ts`, `<= 2,400` LOC per test):
  - `api/backups.ts` (`202` async trigger/restore/rollback types, 5 drivers, `BackupStorageSummaryDto`).
  - `components/backups/BackupPolicyDrawer.vue` (5 drivers, `docker:<container>/...` helper, `bwlimit_kbps`, `timeout_secs`, `auto_verify`, GFS retention, `driver_options`).
  - `components/backups/SnapshotsTab.vue` & `components/backups/BackupJobLogDrawer.vue` & `views/BackupsView.vue` (live `phase` badge, `progress_bytes`, `throughput_bps`, `verified_at` badge, scrubbed `log_tail` drawer, Step-Up `Rollback` CTA).
  - `components/backups/RestoreBackupModal.vue` (Cross-Node `target_node_id`, Clone-Target override, `create_pre_restore_snapshot` toggle, `StepUpTotpModal`).
  - `components/backups/StorageTab.vue` (live `GET /api/v1/backups/storage/summary` metrics).
- **Verification Strategy**:
  1. **Unit & Wire Contract Tests**: `cargo test -p common -p k8s-agent --all-targets --all-features` covering CRC-64/Jones RDB vectors (`valid`, `bad_magic`, `corrupt_crc`), pure-Rust MySQL SQL validator, zero-`cmdline` secret isolation (`PGPASSWORD`, `MYSQL_PWD`, `0600` Mongo YAML drop cleanup, `REDISCLI_AUTH`), token-bucket `bwlimit_kbps`, `storage_guard` `statvfs` thresholds, `docker:<container>/...` validation, and GFS bucket retention.
  2. **PG16 Integration Tests**: `cargo test -p control-plane --all-targets --all-features` verifying migration `0009` (`24` tables preserved), `app_user` RLS isolation, `202` async trigger + `BackupProgressFrame` `locked_until` lease renewal, `pre_restore` + `/rollback`, `auto_verify` -> `verified_at`, `storage/summary` aggregation, and `backup_policy_failed:<policy_id>` incident dedup + auto-resolve.
  3. **Workspace Gate & Frontend E2E**: `cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features` (plus `--release` builds compiled without `test-support`), Vitest (`frontend-vue`), and live 5-Gate E2E verification (`1440x900`, `768x1024`, `375x812`, Dark & Light, `F5` persistence).
