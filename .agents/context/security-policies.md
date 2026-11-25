# Security Policies — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Zero-SSH Defense-in-Depth Security Specification.
> Grounded against [database-schema.md](./database-schema.md) and [coding-standards.md](./coding-standards.md).

---

## 1. Threat Model & Trust Boundaries

`k8sagents-rust` manages `1–200` hybrid nodes (`bare_metal`, `docker`, `docker_swarm`, `kubernetes`) without opening inbound SSH or agent ports on managed hosts:
- **Control Plane (`crates/control-plane :8080`)**: TLS-terminated HTTP/WS API + `rust-embed` Vue 3 SPA.
- **Database (PostgreSQL 16)**: 14 core tables (`4` global identity: `workspaces`, `users`, `workspace_members`, `auth_sessions` + `10` workspace-scoped RLS/partitioned: `clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`). Never stores target DB backup credentials or `X25519` private keys.
- **Edge Agent (`crates/k8s-agent`)**: Loopback `127.0.0.1:9100` health/metrics only (`0` external ports); dials outbound TLS 1.3 WSS to `:8080/api/v1/agents/tunnel`.

---

## 2. Authentication, Password Hashing & Session Tokens

### Argon2id Password KDF
- Algorithm: **Argon2id** (`m = 65536 KiB` / 64 MiB, `t = 3`, `p = 1`, 16-byte CSPRNG salt).
- Execution: Offloaded strictly via `tokio::task::spawn_blocking` under a concurrency semaphore ([coding-standards.md](./coding-standards.md)) so Tokio runtime threads never stall.
- Storage: PHC hash string in `users.password_hash`; plaintext secrets zeroized immediately after verification.

### Short-Lived JWT + Rotating SHA-256 Hashed Refresh Tokens
- **Access Token (JWT)**: `15 min` default TTL (`JWT_ACCESS_TTL_SECS=900`, `HS256` only — `alg=none` and alternate `crit` headers rejected), verified on `exp`, `nbf`, `iss`.
- **Refresh & API Keys (`auth_sessions`)**: `token_kind IN ('refresh', 'api_key')`.
  - Database stores ONLY **`SHA-256(token)`** in `auth_sessions.token_hash` — never plaintext.
  - Refresh tokens rotate atomically per `/api/v1/auth/refresh` in `HttpOnly; SameSite=Strict` cookies (`Secure` enforced via `APP_COOKIE_SECURE=true` default in production; `false` permitted strictly for local plain-HTTP dev).
  - **Reuse Detection**: Presenting an already-rotated `refresh` hash revokes the user's active session chain and appends a critical `audit_events` row.

### TOTP 2FA & Mandatory `30s` Step-Up TOTP
- **Enrollment**: RFC 6238 (`6` digits, `30s` period, `totp-rs`). Secret encrypted at rest (`users.totp_secret_enc`) via `AES-256-GCM` with `MASTER_ENCRYPTION_KEY`; single-use recovery codes stored hashed. Both `POST /api/v1/auth/totp/enroll` and `/api/v1/auth/totp/verify` strictly require an interactive user session JWT (`session_id.is_some()`) — workspace API keys and non-session tokens fail with **`403 FORBIDDEN`**.
- **Step-Up TOTP (`30s` freshness window)**: `/api/v1/auth/step-up` verifies a fresh 6-digit TOTP code, stamps `auth_sessions.totp_verified_at`, and issues a single-use `X-Step-Up-Token` valid for **`30 seconds`**.
- **Strictly Required On**:
  1. **Restore Backup** (`POST /api/v1/backups/runs/{id}/restore` — `LIVE on HEAD`)
  2. **Rollback Backup** (`POST /api/v1/backups/runs/{id}/rollback` — `Phase 2.1 Target: T020`)
  3. **Delete Cluster / Node** (`DELETE /api/v1/clusters/{id}`, `DELETE /api/v1/hosts/{id}`)
  4. **Drain Node** (`POST /api/v1/hosts/{id}/drain`)
  5. **Host PTY** (`GET /api/v1/hosts/{id}/pty`)

---

## 3. Authorization (RBAC) & PostgreSQL Row-Level Security (RLS)

### Canonical Workspace Roles (`workspace_members.role`)
| Role | Capabilities ([database-schema.md](./database-schema.md)) |
| :--- | :--- |
| `admin` | Full workspace governance: manage `clusters`, `nodes`, `backup_policies`, `automation_playbooks`, `workspace_members`, `settings`, `audit_events`, Step-Up **Restore Backup** & **Rollback Backup**, **Delete Cluster/Node**, and **Host PTY**. |
| `operator` | Operate workloads (scale/restart/rollback/YAML apply/Exec WS), `Drain Node` (with Step-Up), acknowledge/resolve `incidents`, manage `alert_rules`, trigger backups/verify/playbooks. |
| `viewer` | Read-only access across overview, hosts, workloads, logs, alerts, backup ledger, and SLOs. |

### PostgreSQL 16 RLS & Role Separation (`database-schema.md`)
- **DDL Owner vs Runtime Pool Role**: Schema migrations run under DDL owner **`k8sagents_migrator`** (`MIGRATOR_DATABASE_URL`, optional in runtime when migrations run separately). The `control-plane` runtime SQLx pool connects strictly via `DATABASE_URL` as **`app_user`** (`NOBYPASSRLS`, non-owner) so `FORCE ROW LEVEL SECURITY` and privilege revocations cannot be bypassed at runtime.
- **Zero-Fallback Workspace Resolution**: Client `X-Workspace-Id` is **mandatory on tenant routes** (missing or blank fails fast with `400 INVALID_INPUT` — **zero** silent fallback to `00000000-0000-0000-0000-000000000001`) and is verified against `workspace_members` (or API-key bound workspace) BEFORE opening tenant queries. Auth lifecycle endpoints (`/api/v1/auth/{login,login/mfa,refresh,logout,me}`) resolve workspace membership directly from `workspace_members`, and `/me` narrows `profile.workspaces` when authenticated by a scoped API key.
- Every workspace transaction executes:
  ```sql
  SELECT set_config('app.workspace_id', $1, true);
  ```
- `ENABLE` + `FORCE ROW LEVEL SECURITY` on all **10 workspace-scoped tables** (`clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`):
  ```sql
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  ```
- **SQL Injection Prevention**: Parameterized SQLx queries ONLY (`sqlx::query` / `sqlx::query_as`); zero SQL string concatenation ([coding-standards.md](./coding-standards.md)).

---

## 4. Zero-SSH Edge Node & Agent Execution Controls

### Zero Open Ports on Edge Nodes & Constant-Time Auth
- `crates/k8s-agent` binds ONLY `127.0.0.1:9100` (health/metrics); zero external listening ports.
- Agent enrollment & tunnel bearer tokens are hashed (`SHA-256` -> `nodes.agent_token_hash`) and verified in constant time via `subtle::ConstantTimeEq` (`ct_eq`).

### Compiled Rust `AgentCommand` Enum Allowlist
- Arbitrary shell execution strings (`sh -c`, `bash -c`, `eval`) are **strictly forbidden** in `TunnelFrame` payloads.
- All remote agent operations compile into closed variants of `crates/common::AgentCommand`:
  - `InspectHost`, `ReadJournal`, `StreamLogs`
  - `RestartContainer`, `ScaleSwarmService`, `ExecContainer`, `DrainNode`
  - `RunBackup`, `RunRestore` (`postgres` / `volume_dir` `LIVE on HEAD`; `mysql` / `mongodb` / `valkey` + `docker:<container>/...` exec targets `(Phase 2.1 Target: T017–T019)`)
  - `OpenHostPty`

### Default-Disabled Host Shell (`AGENT_ENABLE_HOST_SHELL=false`)
- `k8s-agent` defaults to `AGENT_ENABLE_HOST_SHELL=false` (`nodes.host_shell_enabled = false`).
- `OpenHostPty` returns `403 HOST_SHELL_DISABLED` unless the edge host explicitly sets `AGENT_ENABLE_HOST_SHELL=true` in local host env AND an **`admin`** supplies a valid `30s` Step-Up TOTP token.

---

## 5. Backup Secret Isolation & Anti-Ransomware Architecture

### Agent-Local Secret References (`env:*`) & Zero-`cmdline` Isolation
- `backup_policies.secret_ref` enforces `CHECK (secret_ref LIKE 'env:%')` (`LIVE on HEAD`: `env:PG_BACKUP_DSN` injected via `PGPASSWORD`; **`(Phase 2.1 Target: T017–T019)`**: `env:MYSQL_BACKUP_DSN`, `env:MONGO_BACKUP_URI`, `env:VALKEY_AUTH` injected via `MYSQL_PWD`, `REDISCLI_AUTH`, ephemeral `0600` Mongo YAML config + `upload_to_container` cleanup guard, or `MONGODB_URI` env + stdin JS for `mongosh --nodb --quiet`). Target DB credentials live strictly on the edge node in `/etc/k8s-agent/secrets.env` (`0600`) and NEVER appear in `argv`, `/proc/<pid>/cmdline`, Docker `create_exec` args, or central PG16 metadata.

### One-Way Public-Key Backup Encryption (`X25519` + `AES-256-GCM`)
- `backup_policies.x25519_public_key` holds ONLY the workspace **`X25519` public key**. The **`X25519` private key stays offline** with the human administrator.
- During `RunBackup`:
  1. `k8s-agent` streams `postgres` / `volume_dir` (`LIVE on HEAD`; `mysql` / `mongodb` / `valkey` `(Phase 2.1 Target: T019)`) in `64 KB` chunks -> `zstd` compression -> chunked `AES-256-GCM` encryption using an ephemeral 256-bit DEK.
  2. Wraps the DEK via ephemeral `X25519` ECDH + HKDF to the workspace `X25519` public key and computes `sha256_manifest`.
  3. Plaintext DEK and stream buffers are zeroized immediately.
- Compromising `control-plane`, `k8s-agent`, or S3 cannot decrypt existing backups. **`POST /api/v1/backups/runs/{id}/restore`** (`LIVE on HEAD`) and **`POST /api/v1/backups/runs/{id}/rollback`** (`Phase 2.1 Target: T020`) require **`admin`** + **`30s` Step-Up TOTP** + transient user-provided `X25519` private key.

### Split S3 IAM Roles, Shared `common::s3`, Bounded Pre-Signed TTL & S3 Object Lock (WORM)
- **Canonical S3 URI/Path Hygiene (`crates/common::s3`)**: Both `control-plane` and `k8s-agent` share `common::s3` (`aws_pct_encode`, `validate_s3_key`, `parse_s3_uri_parts`, `build_s3_object_url`), rejecting backslashes, empty segments, and `..` traversal, enforcing `S3_AUDITOR_REGION` / `AWS_REGION` at startup when keys are configured, and rejecting userinfo/query/fragment plus enforcing `https://` when constructing `S3AuditorClient` or signing S3 backup operations unless `test-support` is enabled.
- **Edge-Node (`k8s-agent`) S3 Writer IAM**: Grants ONLY `s3:PutObject`, `s3:AbortMultipartUpload`, and `s3:ListBucketMultipartUploads`, and explicitly **`Deny`**s `s3:GetObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, and `s3:PutObjectRetention`. Compromised edge hosts cannot read or delete historical backups.
- **Control-Plane Read-Only S3 Auditor IAM & Pre-Signed Restore URLs**: Dedicated credential held exclusively on `control-plane` granting `s3:HeadObject` and range `s3:GetObject` (explicit **`Deny`** on `Put*` and `Delete*`) for `POST /api/v1/backups/runs/{id}/verify` (`LIVE on HEAD`; `auto_verify` `(Phase 2.1 Target: T020)`), and issuing single-object pre-signed `GET` URLs scoped up to **`<= 300s`** on `HEAD` (`s3_sigv4.rs:90`; raised to `policy.timeout_secs.clamp(300, 3600)` in `(Phase 2.1 Target: T020)`).
- Buckets enforce **S3 Object Lock (WORM)** (`403` Object Lock skips non-fatally; GFS `retention_policy` rules are `(Phase 2.1 Target: T020)`).

---

## 6. Log Scrubbing (`InStreamRedactor`), Feature Isolation & Transport Hardening

- **`InStreamRedactor` (`crates/common`)**: Scans every `8 KB` log chunk inline via `memchr` SIMD before entering the `4 MiB` byte-ring slab or WSS tunnel, masking Bearer/JWT tokens, DB URI passwords (`postgres://user:pass@` -> `postgres://user:[REDACTED]@`), AWS keys (`AKIA...`), PEM private keys, and `password=`/`secret=`/`token=` assignments.
- **Memory & Secrets Hygiene**: Zero `unsafe` without explicit `// SAFETY:` proof ([coding-standards.md](./coding-standards.md)); `secrecy::SecretString` for keys/tokens and `#[tracing::instrument(skip(...))]` on auth/crypto paths.
- **Cargo `test-support` Feature Isolation**: Release binaries (`cargo build --release --bin control-plane`, `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) omit `test-support` completely, ensuring zero test-only HTTP/TLS/SSRF/loopback bypasses compile into production artifacts.
- **HTTP Headers & CORS**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security` (`APP_HSTS_ENABLED=true` default), restrictive `Content-Security-Policy`, same-origin default with explicit `APP_CORS_ORIGINS` allowlist (`*` rejected at startup).
- **Append-Only `audit_events`**: `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;` enforced against runtime non-owner role `app_user`.
