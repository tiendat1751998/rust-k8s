# T011: Zero-Knowledge `X25519` Streaming Backups, S3 Auditor Verify & Step-Up Restore

- **Task ID**: `T011`
- **Status**: `PENDING`
- **Wave**: `Wave 4B`
- **Depends On**:
  - [004-auth-argon2id-jwt-totp-stepup-and-rbac.md](./004-auth-argon2id-jwt-totp-stepup-and-rbac.md)
  - [005-agent-outbound-tunnel-and-node-registry.md](./005-agent-outbound-tunnel-and-node-registry.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`
- **Branch**: `feat/T011-backups-x25519-verify-restore`

## 1. (a) Goal & Business Purpose

Implement the encrypted backup & recovery pipeline across `crates/k8s-agent` and `crates/control-plane` (`backups` domain module) for Phase 1 drivers (`postgres` `pg_dump`/`pg_restore` and `volume_dir` `.tar.zst`). Compromising `control-plane`, an edge host, or an S3 bucket cannot leak target DB credentials or decrypt existing snapshots thanks to agent-local `env:*` secret refs, `64 KB` streaming `zstd + X25519 + AES-256-GCM`, Write-Only S3 WORM uploads, `control-plane` Read-Only S3 Auditor verification (`trigger_kind = 'verify'`), and `admin` + `StepUpVerified` restore.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - `backup_policies`, `backup_runs`, `SKIP LOCKED`, `trigger_kind`: [database-schema.md](../context/database-schema.md)
  - Group 8 Backups API & S3 Auditor Verify: [api-contracts.md](../context/api-contracts.md)
  - `env:*` refs, `X25519 + AES-256-GCM`, Split S3 IAM: [security-policies.md](../context/security-policies.md)
  - Streaming budget (`64 KB` chunks, `< 20 MiB` RSS): [performance-budgets.md](../context/performance-budgets.md)
  - Split S3 IAM policies & `/etc/k8s-agent/secrets.env` (`0600`): [DEPLOYMENT.md](../../docs/DEPLOYMENT.md)
  - From `T001`..`T005`: `PolicyId`, `BackupRunId`, `AgentCommand::{RunBackup, RunRestore}`, `db::begin_workspace_tx`, `db::record_audit_event`, `AuthUser`, `WorkspaceContext`, `StepUpVerified`, `TunnelHub`.
- **Target Files (`< 500` LOC each)**:
  - `crates/k8s-agent/src/backup/{mod.rs,crypto_stream.rs,volume_tar.rs,s3_writer.rs}` — `env:*` resolver, `pg_dump`/`pg_restore`, Zip-Slip/symlink-safe tar builder/extractor, `64 KB` `zstd + X25519 + AES-256-GCM` stream, Write-Only S3 multipart uploader + `local_nfs` writer.
  - `crates/control-plane/src/backups/mod.rs` — Axum router mounting `/api/v1/backups/*` + scheduler task handle (`CancellationToken`).
  - `crates/control-plane/src/backups/policies.rs` — CRUD `/api/v1/backups/policies` (`^env:[A-Z0-9_]+$` and `driver IN ('postgres','volume_dir')` validation) + manual trigger `dispatch_backup_policy()`.
  - `crates/control-plane/src/backups/scheduler.rs` — `FOR UPDATE SKIP LOCKED` due policy claimer + safe retention pruner.
  - `crates/control-plane/src/backups/runs.rs` — Cursor-paginated `GET /api/v1/backups/runs` (`/{id}`) ledger (`limit <= 100`).
  - `crates/control-plane/src/backups/verify.rs` — `POST /api/v1/backups/runs/{id}/verify` (`trigger_kind = 'verify'`) using dedicated Read-Only S3 Auditor credentials (`s3:HeadObject` + range `s3:GetObject`, explicit `Deny` on `Put*`/`Delete*`).
  - `crates/control-plane/src/backups/restore.rs` — `POST /api/v1/backups/runs/{id}/restore` (`admin` + `StepUpVerified` + transient zeroized `X25519` private key + `db::record_audit_event`).
  - `crates/control-plane/tests/backups_x25519.rs` — Real PG16 + streaming crypto integration tests.
- **Produces**:

| Endpoint / Function | Role / Consumer | Behavior |
| :--- | :--- | :--- |
| `GET/POST/PUT/DELETE /api/v1/backups/policies` | `viewer+` / `admin` | CRUD `backup_policies` enforcing `^env:[A-Z0-9_]+$` and `driver IN ('postgres','volume_dir')` |
| `POST /api/v1/backups/policies/{id}/trigger` | `operator+` | Dispatches manual `RunBackup` (`trigger_kind = 'manual'`) via `TunnelHub` |
| `GET /api/v1/backups/runs` (`/{id}`) | `viewer+` | Cursor-paginated `backup_runs` (`queued|running|succeeded|failed`, `sha256_manifest`) |
| `POST /api/v1/backups/runs/{id}/verify` | `operator+` | Inserts `trigger_kind = 'verify'` run; verifies S3 WORM + `X25519` header via Read-Only auditor |
| `POST /api/v1/backups/runs/{id}/restore` | `admin` + `StepUpVerified` | Supports `dry_run` or live restore with transient zeroized `X25519` private key |
| `dispatch_backup_policy()` | Consumed by `T012`, `T015` | Shared trigger path for `PlaybookCommand::RunBackup` & `/backups` UI |

```text
// Encrypted Artifact Streaming Envelope (64 KB bounded chunks, zero full-dump RAM buffer)
[ Magic "K8SBK1\0\x01" (8B) ]
[ Ephemeral X25519 Sender PubKey (32B) ]
[ Wrapped 256-bit DEK Ciphertext + Tag (48B) ]
[ Base 96-bit Nonce (12B) | Chunk Size = 65536 (4B) ]
-> Repeated Chunk N: AES-256-GCM(DEK, nonce_n, zstd_frame_64KB, aad = workspace_id || run_id || n)
```

```rust
pub struct RestoreRequest {
    pub dry_run: bool,
    pub secret_ref: Option<String>,           // Optional override matching ^env:[A-Z0-9_]+$
    pub x25519_private_key: SecretString,     // Transient only; zeroized immediately on drop
}
```

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Agent-Local Secret Reference Validation (`^env:[A-Z0-9_]+$`)**:
   - `backup_policies.secret_ref` MUST match `^env:[A-Z0-9_]+$` at Axum boundary (`400 INVALID_INPUT`) and PG `CHECK`. Reject raw `postgres://` URIs or passwords.
   - `k8s-agent` checks permissions on `/etc/k8s-agent/secrets.env` (`(mode & 0o077) == 0` on Linux; fails fast if group/world-readable) and resolves the named env var strictly inside agent memory.
2. **`64 KB` Streaming `zstd + X25519 + AES-256-GCM` & `Zeroize` (`crypto_stream.rs`)**:
   - Never buffer whole dumps in RAM (`k8s-agent` ceiling `< 20 MiB` RSS). Pipe `pg_dump --format=custom` or `volume_tar` through **`64 KB`** chunks -> `zstd` -> chunked `AES-256-GCM` (unique per-chunk 96-bit nonce + AAD `workspace_id || run_id || chunk_idx`) -> incremental `SHA-256` digest -> S3/NFS.
   - Ephemeral 256-bit DEK wraps via ephemeral `X25519` ECDH + HKDF-SHA256 to `backup_policies.x25519_public_key`. Plaintext DEKs and transient restore private keys wrap in `zeroize::Zeroizing` (`Drop` zeroes memory).
3. **Zip-Slip & Symlink Escape Defense (`volume_tar.rs`)**:
   - Canonicalize base directory, reject `..` path traversal, reject leading `/` absolute extract paths, and refuse any symlink whose resolved target escapes `target_path_or_db` (both on pack and restore unpack).
4. **Split S3 IAM & `POST /api/v1/backups/runs/{id}/verify` (`verify.rs`)**:
   - Edge `k8s-agent` (`s3_writer.rs`) holds Write-Only IAM (`s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListBucketMultipartUploads`; explicit `Deny` on `s3:GetObject`, `s3:Delete*`, `s3:PutObjectRetention`).
   - `POST /api/v1/backups/runs/{id}/verify` inserts a `backup_runs` row with `trigger_kind = 'verify'`, `status = 'running'`, and uses `control-plane`'s **separate Read-Only S3 Auditor** (`S3_AUDITOR_ACCESS_KEY_ID`, `s3:HeadObject` + range `s3:GetObject`, explicit `Deny` on `Put*`/`Delete*`) or `local_nfs` reader to verify object existence, Object Lock status, valid `X25519` envelope header, and matching `sha256_manifest`, updating `status = 'succeeded'` or `'failed'`.
5. **`FOR UPDATE SKIP LOCKED` Cron & Safe Retention (`scheduler.rs`)**:
   - Scheduler claims due policies via `FOR UPDATE SKIP LOCKED`, sets `locked_until`, inserts `backup_runs` (`status = 'queued'`, `trigger_kind = 'cron'`), commits TX FIRST, then dispatches `TunnelFrame` outside DB TX.
   - Retention cleanup (`retention_count >= 1`) ALWAYS keeps at least **1 latest `status = 'succeeded'`** snapshot and ignores S3 Object Lock `403` retention errors cleanly without failing active runs.
6. **Step-Up TOTP Disaster Recovery (`restore.rs`)**:
   - Requires **`admin`** + **`StepUpVerified`** (`403 FORBIDDEN` for `operator`, `403 STEP_UP_REQUIRED` without `30s` `X-Step-Up-Token`).
   - Transient `x25519_private_key` (`SecretString` -> `Zeroizing<[u8; 32]>`) streams to `k8s-agent` over TLS tunnel and is never written to PG16, disk, or `tracing` logs; appends via `db::record_audit_event` (`step_up = true`).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Buffering full snapshots in `Vec<u8>` or unencrypted temp files before encrypting/uploading.
- Accepting plaintext DB DSNs in `backup_policies`, persisting `X25519` private keys in PG16/logs, or exposing S3 read/delete keys to `k8s-agent`.
- Extracting tar streams without Zip-Slip (`..`, absolute path) and symlink-escape protection.
- Deleting the last surviving `succeeded` backup during retention pruning.
- Allowing `operator` or un-stepped-up `admin` requests to trigger `/restore`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Streaming crypto test pipes `> 10 MiB` via `64 KB` `zstd + X25519 + AES-256-GCM`, decrypts with matching private key, rejects wrong key or tampered chunk AAD, and verifies `Zeroizing` drop cleanup.
- [ ] `volume_tar` security test rejects `../../etc/passwd`, `/absolute/target`, and escaping symlinks.
- [ ] DB/Scheduler test rejects non-`env:*` `secret_ref` (`400`), confirms `SKIP LOCKED` claims each due policy once across 2 concurrent workers, and preserves `>= 1` `succeeded` snapshot under retention.
- [ ] Verify & Restore integration test asserts `POST /runs/{id}/verify` logs `trigger_kind = 'verify'` and validates header + `sha256_manifest` via auditor client, while `/restore` enforces `admin` + `StepUpVerified` (`403`) and calls `db::record_audit_event`.
