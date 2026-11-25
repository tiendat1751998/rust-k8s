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
- **Access Token (JWT)**: `15 min` TTL (`EdDSA` Ed25519 or `HS256`, never `alg=none`), verified on `exp`, `nbf`, `iss`.
- **Refresh & API Keys (`auth_sessions`)**: `token_kind IN ('refresh', 'api_key')`.
  - Database stores ONLY **`SHA-256(token)`** in `auth_sessions.token_hash` — never plaintext.
  - Refresh tokens rotate atomically per `/api/v1/auth/refresh` in `HttpOnly; Secure; SameSite=Strict` cookies.
  - **Reuse Detection**: Presenting an already-rotated `refresh` hash revokes the user's active session chain and appends a critical `audit_events` row.

### TOTP 2FA & Mandatory `30s` Step-Up TOTP
- **Enrollment**: RFC 6238 (`6` digits, `30s` period, `totp-rs`). Secret encrypted at rest (`users.totp_secret_enc`) via `AES-256-GCM` with `MASTER_ENCRYPTION_KEY`; single-use recovery codes stored hashed.
- **Step-Up TOTP (`30s` freshness window)**: `/api/v1/auth/step-up` verifies a fresh 6-digit TOTP code, stamps `auth_sessions.totp_verified_at`, and issues a single-use `X-Step-Up-Token` valid for **`30 seconds`**.
- **Strictly Required On**:
  1. **Restore Backup** (`POST /api/v1/backups/runs/{id}/restore`)
  2. **Rollback Backup** (`POST /api/v1/backups/runs/{id}/rollback`)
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
- **DDL Owner vs Runtime Pool Role**: Schema migrations run under DDL owner **`k8sagents_migrator`**. The `control-plane` runtime SQLx pool connects strictly as **`app_user`** (`NOBYPASSRLS`, non-owner) so `FORCE ROW LEVEL SECURITY` and privilege revocations cannot be bypassed at runtime.
- Client `X-Workspace-Id` (defaulting to `00000000-0000-0000-0000-000000000001`) is **verified against `workspace_members` for `jwt.sub` BEFORE opening tenant queries**.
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
  - `RunBackup` (`postgres` / `mysql` / `mongodb` / `valkey` / `volume_dir`), `RunRestore` (supporting validated `docker:<container>/...` exec targets)
  - `OpenHostPty`

### Default-Disabled Host Shell (`AGENT_ENABLE_HOST_SHELL=false`)
- `k8s-agent` defaults to `AGENT_ENABLE_HOST_SHELL=false` (`nodes.host_shell_enabled = false`).
- `OpenHostPty` returns `403 HOST_SHELL_DISABLED` unless the edge host explicitly sets `AGENT_ENABLE_HOST_SHELL=true` in local host env AND an **`admin`** supplies a valid `30s` Step-Up TOTP token.

---

## 5. Backup Secret Isolation & Anti-Ransomware Architecture

### Agent-Local Secret References (`env:*`) & Zero-`cmdline` Isolation
- `backup_policies.secret_ref` enforces `CHECK (secret_ref LIKE 'env:%')` (e.g., `env:PG_BACKUP_DSN`, `env:MYSQL_BACKUP_DSN`, `env:MONGO_BACKUP_URI`, `env:VALKEY_AUTH`).
- Target database credentials live exclusively on the edge node in `/etc/k8s-agent/secrets.env` (file mode **`0600`**) and are injected ONLY via `PGPASSWORD`, `MYSQL_PWD`, `REDISCLI_AUTH`, ephemeral `0600` Mongo YAML config (`upload_to_container` + cleanup guard for `mongodump`/`mongorestore`), or `MONGODB_URI` env + stdin JS (`mongosh --nodb --quiet`). Credentials NEVER appear in `argv`, `/proc/<pid>/cmdline`, Docker `create_exec` args, or central PostgreSQL 16 metadata.

### One-Way Public-Key Backup Encryption (`X25519` + `AES-256-GCM`)
- `backup_policies.x25519_public_key` holds ONLY the workspace **`X25519` public key**. The **`X25519` private key stays offline** with the human administrator.
- During `RunBackup`:
  1. `k8s-agent` streams `postgres`, `mysql`, `mongodb`, `valkey`, or `volume_dir` (`64 KB` chunks) -> `zstd` compression -> chunked `AES-256-GCM` encryption using an ephemeral 256-bit DEK.
  2. Wraps the DEK via ephemeral `X25519` ECDH + HKDF to the workspace `X25519` public key and computes `sha256_manifest`.
  3. Plaintext DEK and stream buffers are zeroized immediately.
- Compromising `control-plane`, `k8s-agent`, or S3 cannot decrypt existing backups. Both **`POST /api/v1/backups/runs/{id}/restore`** and **`POST /api/v1/backups/runs/{id}/rollback`** require **`admin`** + **`30s` Step-Up TOTP** + transient user-provided `X25519` private key.

### Split S3 IAM Roles, Bounded Pre-Signed TTL & S3 Object Lock (WORM)
- **Edge-Node (`k8s-agent`) S3 Writer IAM**: Grants ONLY `s3:PutObject`, `s3:AbortMultipartUpload`, and `s3:ListBucketMultipartUploads`, and explicitly **`Deny`**s `s3:GetObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, and `s3:PutObjectRetention`. Compromised edge hosts cannot read or delete historical backups.
- **Control-Plane Read-Only S3 Auditor IAM & Pre-Signed Restore URLs**: Dedicated credential held exclusively on `control-plane` granting `s3:HeadObject` and range `s3:GetObject` (explicit **`Deny`** on `Put*` and `Delete*`) for `POST /api/v1/backups/runs/{id}/verify` (and `auto_verify`), and issuing single-object pre-signed `GET` URLs scoped up to **`<= 3600s`** matched to `policy.timeout_secs.clamp(300, 3600)` (`s3_sigv4` `clamp(1, 3600)`).
- Buckets enforce **S3 Object Lock (WORM)** matching `retention_count` and GFS `retention_policy` rules against ransomware deletion/overwrite (`403` Object Lock skips non-fatally).

---

## 6. Log Scrubbing (`InStreamRedactor`) & Transport Hardening

- **`InStreamRedactor` (`crates/common`)**: Scans every `8 KB` log chunk inline via `memchr` SIMD before entering the `4 MiB` byte-ring slab or WSS tunnel, masking Bearer/JWT tokens, DB URI passwords (`postgres://user:pass@` -> `postgres://user:[REDACTED]@`), AWS keys (`AKIA...`), PEM private keys, and `password=`/`secret=`/`token=` assignments.
- **Memory & Secrets Hygiene**: Zero `unsafe` without explicit `// SAFETY:` proof ([coding-standards.md](./coding-standards.md)); `secrecy::SecretString` for keys/tokens and `#[tracing::instrument(skip(...))]` on auth/crypto paths.
- **HTTP Headers & CORS**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security`, restrictive `Content-Security-Policy`, explicit CORS allowlist.
- **Append-Only `audit_events`**: `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;` enforced against runtime non-owner role `app_user`.
