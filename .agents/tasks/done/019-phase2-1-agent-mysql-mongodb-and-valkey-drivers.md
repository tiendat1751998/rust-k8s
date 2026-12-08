# T019: Stage 3 M1 Agent MySQL/MariaDB, MongoDB & Valkey CRC-64/AOF-Rollback Drivers

- **Task ID**: `T019`
- **Status**: `COMPLETED`
- **Stage / Wave**: `Stage 3 M1 (Wave 6C — supersedes Phase 2.1)`
- **Depends On**:
  - [017-stage3-m1-common-contracts-and-migration-0009.md](./017-stage3-m1-common-contracts-and-migration-0009.md)
  - [018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md](./018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`
- **Branch**: `feat/T019-agent-mysql-mongo-valkey-drivers`

## 1. (a) Goal & Business Purpose

Implement the three new Stage 3 `M1` streaming backup and safe-restore drivers inside `crates/k8s-agent/src/backup/`: **MySQL/MariaDB** (`mysql_driver.rs`), **MongoDB** (`mongo_driver.rs`), and **Valkey** (`valkey_driver.rs`). Every driver streams directly through `T018`'s Host/`bollard` Docker transport, `storage_guard` throttling/progress emitter, and the existing `64 KB` `zstd + X25519 + AES-256-GCM` encryption pipeline with zero plaintext secrets on disk or CLI arguments.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (From `T017` & `T018`, plus Existing Agent Crypto/Secrets)**:
  - From `T017`: `BackupDriver::{Mysql, Mongodb, Valkey}`, `BackupDriverOptions`, `BackupJobPhase`, `BackupProgressFrame`
  - From `T018` (disjoint files; wire into `backup/mod.rs` after `T018` lands): `exec_transport::{ExecSpec, spawn_streaming_exec}`, `storage_guard::{check_disk_headroom, BwLimitedReader, BackupProgressEmitter}`
  - Existing helpers: `crates/k8s-agent/src/backup/crypto_stream.rs`, `crates/k8s-agent/src/backup/mod.rs` (`resolve_agent_secret`), `ValidatedUnitName` (`crates/common/src/tunnel.rs:254`)
- **Target Files (Cohesion-First: 1 cohesive subject/file; `<= 1,600` prod / `<= 2,400` test lines per `LES-009`)**:
  - `crates/k8s-agent/src/backup/mysql_driver.rs` *(new)* — `mariadb-dump`/`mysqldump` & `mariadb`/`mysql` driver (`Host` + `docker:<container>/<db>`).
  - `crates/k8s-agent/src/backup/mongo_driver.rs` *(new)* — `mongodump`/`mongorestore --archive` driver (`Host` + `docker:<container>/<db>`) with `0600` ephemeral `--config` guard.
  - `crates/k8s-agent/src/backup/valkey_driver.rs` *(new)* — `valkey-cli`/`redis-cli --rdb -` driver, pure-Rust `REDIS` magic + `0xFF` + **CRC-64/Jones** (`0xad93d23594c935a9`) verifier, and AOF-aware stop-then-swap with auto-rollback.
  - `crates/k8s-agent/src/backup/mod.rs` — Wire `BackupDriver::{Mysql, Mongodb, Valkey}` dispatch arms (`execute_run_backup` / `execute_run_restore`).
  - `crates/k8s-agent/tests/backup_drivers.rs` *(new)* — Unit & mock-stream/CRC-64/rollback integration tests covering all 3 drivers.
- **Produces**:

| Driver Module | Backup Binary / Protocol | Restore & Verification Behavior |
| :--- | :--- | :--- |
| `mysql_driver.rs` | `mariadb-dump` / `mysqldump` (`MYSQL_PWD`) | Streaming SQL syntax `dry_run`; live `mariadb`/`mysql` with optional `--set-gtid-purged=OFF` & `DEFINER` filter |
| `mongo_driver.rs` | `mongodump --archive` (`0600` temp `--config`) | Native `mongorestore --archive --dryRun`; live `--oplogReplay` with RAII zeroized config cleanup |
| `valkey_driver.rs` | `valkey-cli` / `redis-cli --rdb -` (`REDISCLI_AUTH`) | Pure-Rust `REDIS` + `0xFF` + **CRC-64/Jones** (`0xad93d23594c935a9`) verifier; AOF-aware stop-swap + `15s` `PING=PONG` auto-rollback |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **MySQL / MariaDB (`mysql_driver.rs`)**:
   - Credential isolation: pass password strictly via `MYSQL_PWD` environment variable; reject empty/malformed `env:*` DSNs (`mysql://` / `mariadb://`).
   - Dump arguments: `--protocol=TCP --single-transaction --quick --routines --triggers --events --hex-blob --default-character-set=utf8mb4` (capture `binlog_file`, `binlog_pos`, `gtid_executed` into `run_metadata`).
   - Replica guard: if `driver_options.prefer_replica == true`, query `SHOW REPLICA STATUS` (fallback `SHOW SLAVE STATUS`), verify `Seconds_Behind_Source <= max_replica_lag_secs`, and record `replica_lag_secs` in `run_metadata`.
   - Restore: supports `mysql_gtid_purged_off` (`--set-gtid-purged=OFF` / `SET @@GLOBAL.GTID_PURGED` strip) and streaming `DEFINER=` clause removal when `driver_options.strip_definer == true`; `dry_run = true` streams decrypted SQL through a structural validator checking SQL header/statement delimiters and `-- Dump completed` footer without executing against target DB.
2. **MongoDB (`mongo_driver.rs`)**:
   - Credential isolation: write connection URI/auth ONLY to a `0600` temp YAML `--config` file inside a `0700` temp dir owned by an RAII guard whose `Drop` overwrites bytes with `Zeroizing` zeros and unlinks the file immediately on completion, error, or cancellation; for `docker:<container>/<db>`, gate `bollard` container exec & tar upload behind `#[cfg(unix)]` (returning `InvalidInput` fallback on non-Unix targets so Windows `cargo test --workspace --all-targets --all-features` stays green), upload the `0600` YAML file via `bollard::Docker::upload_to_container` (`0600` tar archive) and remove it in cleanup. Never pass `--uri=mongodb://user:<PASS>@` on CLI argv.
   - Replica & Oplog: append `--oplog` and `--readPreference=secondaryPreferred` when `driver_options.mongo_oplog == true`; when `prefer_replica == true`, note that `mongosh` does NOT accept `--config` YAML, so invoke `mongosh --nodb --quiet` with `MONGODB_URI` strictly in child/exec `env` and feed the `rs.status()` / `replSetGetStatus` lag-check JS over `stdin`, aborting if lag `> max_replica_lag_secs`.
   - Restore: `dry_run = true` runs `mongorestore --archive --dryRun`; live restore supports `--drop` + `--oplogReplay` and `--nsFrom`/`--nsTo` clone target remapping when overriding target DB.
3. **Valkey / RDB + CRC-64/Jones + AOF-Aware Stop-Swap (`valkey_driver.rs`)**:
   - Target syntax: `[systemd:<unit>:]</abs/path/dump.rdb>` (Host; validate host paths using `Path::is_absolute()` so cross-platform unit tests using temp paths stay portable) or `docker:<container>:</container/path/dump.rdb>` (Docker paths start with `/`, `#[cfg(unix)]`-gated `bollard` calls with non-Unix stub fallback).
   - Dump: invoke `valkey-cli` (fallback `redis-cli`) `--rdb -` with `REDISCLI_AUTH` in process env (never `-a`), recording `rdb_version` and `rdb_crc64` in `run_metadata`.
   - Pure-Rust RDB Validator (`verify_rdb_stream`, zero `unsafe`): verify 5-byte `REDIS` magic header + 4 ASCII version digits + `0xFF` EOF opcode + trailing 8-byte little-endian **CRC-64/Jones** (`0xad93d23594c935a9` polynomial) checksum. Used on BOTH `dry_run = true` AND online pre-staging before live swap.
   - **Live Restore State Machine (`dry_run = false`)**:
     1. Check preflight disk headroom (`storage_guard::check_disk_headroom`); decrypt & stream RDB into `<dir>/.restore.tmp.<run_id>` while Valkey remains online and validate full **CRC-64/Jones** checksum (`phase = 'restoring'`).
     2. Stop target container (`#[cfg(unix)]` `bollard::stop_container`) or allowlisted `systemd` unit (`ValidatedUnitName` stop) (`phase = 'swapping'`).
     3. Quarantine existing `dump.rdb` AND `appendonlydir/` (if present) into `<dir>/.pre-restore.<run_id>/`.
     4. Atomically `rename` staged `.rdb` into target `dump.rdb` (preserving mode/ownership).
     5. Start target container / `systemd` unit; if `appendonly` is active, trigger `BGREWRITEAOF` so AOF matches the restored RDB.
     6. Poll `PING` expecting `PONG` within **`15s`**. If `PING` fails or times out, stop service, move `.pre-restore.<run_id>/` files back to original locations, restart service, mark `phase = 'rolled_back'`, and return explicit rollback error.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Exposing credentials in CLI argv (`-p`, `-a`, `--uri=mongodb://user:<PASS>@`) or leaving temp Mongo `--config` files undeleted after errors.
- Accepting RDB restores (`dry_run = true` or live swap) without verifying the full **CRC-64/Jones** (`0xad93d23594c935a9`) checksum.
- Swapping `dump.rdb` while Valkey/AOF is still running or omitting `.pre-restore.<run_id>/` rollback when `PING` fails within `15s`.
- Pulling in heavy C/C++ FFI client crates or violating `unsafe_code = "deny"`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```
- [ ] `mysql_driver` spec tests assert `MYSQL_PWD` env-only auth, `--single-transaction --quick --routines --triggers --events --hex-blob --default-character-set=utf8mb4`, `DEFINER` streaming filter, and streaming SQL `dry_run` checks.
- [ ] `mongo_driver` tests prove `0600` temp `--config` file is zeroized & unlinked on drop (both `Ok` and `Err` paths) and `--dryRun` / `--oplog` flags match `BackupDriverOptions`.
- [ ] `valkey_driver` CRC-64/Jones test validates authentic RDB vectors (`REDIS` + `0xFF` + `0xad93d23594c935a9` CRC) and rejects a single flipped bit.
- [ ] `valkey_driver` AOF stop-then-swap rollback test simulates `PING` timeout after swap and proves `.pre-restore.<run_id>/` (`dump.rdb` + `appendonlydir/`) is restored cleanly before returning error.
