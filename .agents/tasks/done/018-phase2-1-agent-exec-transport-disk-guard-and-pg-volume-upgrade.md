# T018: Stage 3 M1 Agent Exec Transport, `statvfs` Disk Guard, Throttling & PG/Volume Upgrade

- **Task ID**: `T018`
- **Status**: `COMPLETED`
- **Stage / Wave**: `Stage 3 M1 (Wave 6B — supersedes Phase 2.1)`
- **Depends On**:
  - [017-stage3-m1-common-contracts-and-migration-0009.md](./017-stage3-m1-common-contracts-and-migration-0009.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`
- **Branch**: `feat/T018-agent-exec-transport-disk-guard`

## 1. (a) Goal & Business Purpose

Build the shared edge-agent execution and protection layer in `crates/k8s-agent`: unified Host + `bollard` Docker Exec streaming (`docker:<container>/<target>`), preflight `statvfs` disk-space guards, token-bucket bandwidth throttling (`bwlimit_kbps`), and throttled `BackupProgressFrame` streaming—then upgrade `pg_driver.rs` (Docker exec, `--single-transaction`, standby replica lag check) and `volume_tar.rs` (atomic `.pre-restore.<run_id>` rollback swap).

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified Existing Code & `T017`)**:
  - `crates/k8s-agent/src/backup/mod.rs` (`571` lines), `pg_driver.rs` (`343` lines), `volume_tar.rs` (`412` lines), `s3_writer.rs` (`795` lines)
  - `crates/k8s-agent/src/docker_unix.rs` (`417` lines; `CreateExecOptions` `L243`, `StartExecOptions` `L266`)
  - `crates/k8s-agent/src/dispatcher.rs` (`767` lines; `execute_run_backup` `L630`, `execute_run_restore` `L650`), `crates/k8s-agent/src/tunnel_client.rs` (`577` lines; bounded `TunnelFrame` outbound sender)
  - `Cargo.lock:2560` (`rustix 1.1.6` already in lockfile; `crates/k8s-agent/src/lib.rs:3` sets `#![forbid(unsafe_code)]`)
  - From `T017`: `BackupDriverOptions`, `BackupJobPhase`, `BackupProgressFrame`, `FrameKind::BackupProgress`, `bwlimit_kbps`
- **Target Files (Cohesion-First: 1 cohesive subject/file; `<= 1,600` prod / `<= 2,400` test lines per `LES-009`)**:
  - `crates/k8s-agent/Cargo.toml` — Add `[target.'cfg(unix)'.dependencies] rustix = { version = "1.1", features = ["fs"] }` (already in `Cargo.lock`, zero new downloads or `unsafe` required).
  - `crates/k8s-agent/src/backup/exec_transport.rs` *(new)* — Target parser (`Host` vs `docker:<container>/<target>`), Host `tokio::process::Command` (`nice`/`ionice` best-effort) + `#[cfg(unix)]` `bollard` Docker Exec streaming `stdin`/`stdout`/`stderr` adapter with env-only credentials and clean non-Unix fallback (`InvalidInput`) so `cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features` passes cleanly on Windows `x86_64-pc-windows-gnu`.
  - `crates/k8s-agent/src/backup/storage_guard.rs` *(new)* — Preflight `statvfs` disk space guard (`#[cfg(unix)]` `rustix::fs::statvfs`, with safe non-Unix test fallback so `cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features` passes on Windows), token-bucket `bwlimit_kbps` reader/writer wrapper, and `BackupProgressEmitter` (`1s` / `4 MiB` cadence + `InStreamRedactor`).
  - `crates/k8s-agent/src/backup/mod.rs` & `crates/k8s-agent/src/dispatcher.rs` — Wire `BackupRuntimeConfig.docker`, `progress_tx: Option<mpsc::Sender<TunnelFrame>>`, `bwlimit_kbps`, and `driver_options` cleanly (keep `backup/mod.rs` and `dispatcher.rs` cohesive and well below `1,600` lines by delegating transport and throttling to dedicated modules).
  - `crates/k8s-agent/src/backup/pg_driver.rs` — Support `docker:<container>/<db>`, `--single-transaction` on live `pg_restore`, and `pg_is_in_recovery()` + `max_replica_lag_secs` preflight check.
  - `crates/k8s-agent/src/backup/volume_tar.rs` — Add preflight disk guard + atomic staging `.staging.<run_id>` -> `.pre-restore.<run_id>` backup-swap rollback on live `unpack_volume_dir` failure.
- **Produces**:

| Component | Consumer Tasks | Guarantees |
| :--- | :--- | :--- |
| `exec_transport::ExecSpec` & `spawn_streaming_exec()` | `T019` | Host + `bollard` Docker Exec streaming; zero secrets in CLI args or `/proc/<pid>/cmdline` |
| `storage_guard::check_disk_headroom()` | `T019` | `available_bytes >= max(min_free_bytes, 1 GiB)` AND `< 92%` filesystem usage |
| `storage_guard::BwLimitedReader` / `BwLimitedWriter` | `T019` | Enforces `bwlimit_kbps` (`256..=10_485_760`) across `64 KB` chunks |
| `storage_guard::BackupProgressEmitter` | `T019`, `T020` | Throttles `FrameKind::BackupProgress` to `<= 1/s` or `4 MiB` with `InStreamRedactor` |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Unified Host & Docker Exec Transport (`exec_transport.rs`)**:
   - Parse `target_path_or_db` (`Host` vs `docker:<container>/<target>`, or Valkey `[systemd:<unit>:]</abs/path/dump.rdb>` / `docker:<container>:</container/path/dump.rdb>`): validate container identifier `[A-Za-z0-9_.-]{1,128}` (reject `..`, `/`, whitespace, shell metacharacters).
   - Host execution wraps binary with `nice -n 10` (and `ionice -c 2 -n 7` only if binary exists in `PATH`; ignore missing `ionice` gracefully).
   - Docker execution uses `bollard::Docker::connect_with_unix(DOCKER_SOCK, ...)` (`CreateExecOptions` with `env: Some(...)`, `attach_stdin/stdout/stderr: true`) and reads `exec.inspect_exec()` exit code (`!= 0` surfaces redacted `stderr` error).
   - Pass DB passwords exclusively via process/exec `env` pairs — NEVER pass passwords in `cmd` argv.
2. **Preflight Disk Guard & Bandwidth Throttling (`storage_guard.rs`)**:
   - Zero `unsafe` (`crates/k8s-agent/src/lib.rs:3` forbids `unsafe_code`): gate `rustix::fs::statvfs` behind `#[cfg(unix)]` with a clean non-Unix compile/test fallback (`x86_64-pc-windows-gnu` clean); query **`std::env::temp_dir()`** for `S3Worm` backups, **`dest_uri`** for `LocalNfs` backups, and restore target directories, refusing the operation (`phase = 'preflight'`) before dumping or unpacking if `available_bytes < max(min_free_bytes, 1_073_741_824)` OR `used_pct >= 92.0%`.
   - Token-bucket `bwlimit_kbps` (`256..=10_485_760`): pace `64 KB` chunks via `tokio::time::sleep` in async pump (or `std::thread::sleep` inside `spawn_blocking`) without holding locks across `.await`.
   - `BackupProgressEmitter`: emits `BackupProgressFrame` on every `BackupJobPhase` transition plus every **`1s` OR `4 MiB`** processed via non-blocking `try_send` on bounded tunnel channel (never stalls backup I/O if tunnel queue is briefly busy).
3. **`pg_driver.rs` & `volume_tar.rs` Upgrades**:
   - `pg_driver.rs`: when `driver_options.prefer_replica == true`, run preflight query verifying `pg_is_in_recovery() = true` and `EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))::bigint <= max_replica_lag_secs` (recording `replica_lag_secs` in `run_metadata`); live `pg_restore` appends `--single-transaction` so partial failures roll back atomically.
   - `volume_tar.rs`: live restore unpacks into sibling `.staging.<run_id>`, moves existing non-empty target dir to `.pre-restore.<run_id>`, renames staged dir into place, and rolls `.pre-restore.<run_id>` back automatically if rename/sync fails.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Passing DB passwords via CLI flags (`-p`, `--password=`, `postgres://user:<PASS>@`) visible in `/proc/<pid>/cmdline`.
- Using `unsafe { libc::statvfs(...) }` (forbidden by `unsafe_code = "deny"`).
- Emitting `BackupProgressFrame` on every `64 KB` chunk without `1s`/`4 MiB` throttling or without `InStreamRedactor`.
- Overwriting a live directory in `volume_tar.rs` without `.staging.<run_id>` + `.pre-restore.<run_id>` rollback recovery.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```
- [ ] `exec_transport` unit tests verify `docker:<container>/<db>` parsing, metacharacter rejection (`;`, `&&`, `../`), and env-only secret isolation (`Debug` prints `[REDACTED]`).
- [ ] `storage_guard` tests verify refusal below `1 GiB` free / `>= 92%` usage, token-bucket pacing accuracy on `> 256 KiB` stream, and `1s`/`4 MiB` `BackupProgressFrame` throttling with redacted log lines.
- [ ] `pg_driver` tests assert `--single-transaction` on live `pg_restore` and replica-lag rejection when lag exceeds `max_replica_lag_secs`.
- [ ] `volume_tar` atomic swap test simulates post-extract rename failure and asserts `.pre-restore.<run_id>` restores original directory contents intact.
