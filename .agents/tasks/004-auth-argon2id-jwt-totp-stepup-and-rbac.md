# T004: Auth (`Argon2id`), Rotating Refresh JWT, `30s` Step-Up TOTP & RBAC

- **Task ID**: `T004`
- **Status**: `PENDING`
- **Wave**: `Wave 2`
- **Depends On**: [002-postgres16-migrations-rls-and-partitions.md](./002-postgres16-migrations-rls-and-partitions.md), [003-control-plane-http-kernel-and-probes.md](./003-control-plane-http-kernel-and-probes.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T004-auth-argon2-jwt-totp-rbac`

## 1. (a) Goal & Business Purpose

Implement the complete `auth` backend domain module (Route Group 1 + scoped `api_key` management): `Argon2id` password verification with timing-safe unknown-user protection, short-lived `15m` JWTs, rotating `SHA-256` refresh cookies with reuse-detection family revocation, RFC 6238 TOTP MFA (`users.totp_last_step` anti-replay + `users.recovery_codes_hash`), single-use `30s` `X-Step-Up-Token` + `ws-ticket` issuance, and Workspace RBAC extractors (`admin`, `operator`, `viewer`).

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- Tables `workspaces`, `users`, `workspace_members`, `auth_sessions`, `audit_events`: [database-schema.md](../context/database-schema.md#L9-L60), [database-schema.md](../context/database-schema.md#L241-L255)
- Group 1 endpoints, headers & WS tickets: [api-contracts.md](../context/api-contracts.md#L20-L25), [api-contracts.md](../context/api-contracts.md#L89-L104), [api-contracts.md](../context/api-contracts.md#L176)
- Argon2id, JWT, TOTP, Step-Up & Reuse Detection rules: [security-policies.md](../context/security-policies.md#L17-L57)
- Concurrency semaphore SLA (`50–150 ms`): [performance-budgets.md](../context/performance-budgets.md#L47)
- From `T001`/`T002`/`T003`: IDs, `AppError`, `AppConfig`, `AppState::ephemeral_tokens`, `begin_workspace_tx`, `db::record_audit_event`

### Target Files (`< 500` LOC each)
- `crates/control-plane/src/auth/mod.rs` — Module exports, Axum sub-router, auth rate limiter & semaphore state.
- `crates/control-plane/src/auth/password.rs` — `Argon2id` hash/verify offloaded to `spawn_blocking` + semaphore + dummy PHC hash.
- `crates/control-plane/src/auth/jwt.rs` — `15m` JWT access sign/verify (`alg=none` rejected), `mfa_challenge_token`, single-use `30s` `ws-ticket` store (`WsScope`).
- `crates/control-plane/src/auth/totp.rs` — `totp-rs` enroll/verify, `AES-256-GCM` encryption (`totp_secret_enc`), `totp_last_step` replay lock, `recovery_codes_hash` (`JSONB`).
- `crates/control-plane/src/auth/rbac.rs` — `AuthUser`, `WorkspaceContext`, `StepUpVerified` Axum extractors + role helpers (`require_role`).
- `crates/control-plane/src/auth/handlers.rs` — All Group 1 `/api/v1/auth/*` endpoints + bootstrap first-admin guard.
- `crates/control-plane/tests/auth_security_flows.rs` — Real PG16 + Axum integration test suite.

### Produces
- Axum extractors for `T005`–`T012`:
  - `AuthUser { pub user_id: UserId, pub is_superadmin: bool, pub session_id: Uuid }`
  - `WorkspaceContext { pub workspace_id: WorkspaceId, pub role: WorkspaceRole }` (`Admin | Operator | Viewer`)
  - `StepUpVerified` (validates & atomically consumes single-use `30s` `X-Step-Up-Token` via `ephemeral_tokens`)
- Scoped ticket helper consumed by `T007`, `T008`, `T009`:
```rust
pub enum WsScope { Logs, Exec, Pty }

pub async fn consume_ws_ticket(
    state: &AppState,
    ticket: &str,
    expected_scope: WsScope,
    workspace_id: WorkspaceId,
) -> Result<(AuthUser, bool), AppError>;
```
- Endpoints (`handlers.rs`):

| Method | Path | Gate | Behavior Summary |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Public (rate-limited) | Argon2id check + dummy hash on missing email; returns tokens or `mfa_challenge_token` |
| `POST` | `/api/v1/auth/login/mfa` | `mfa_challenge_token` | Verifies 6-digit TOTP (`totp_last_step`) or single-use recovery code |
| `POST` | `/api/v1/auth/refresh` | Refresh Cookie | `FOR UPDATE` rotation; reuse revokes all active user refresh rows + logs critical audit |
| `POST` | `/api/v1/auth/logout` | `AuthUser` | Sets `revoked_at = now()` on current session and clears cookie |
| `GET` | `/api/v1/auth/me` | `AuthUser` + `WorkspaceContext` | Returns user profile, active `workspace_id`, `role`, and `totp_enabled` |
| `POST` | `/api/v1/auth/totp/{enroll,verify}` | `AuthUser` | Encrypts TOTP secret (`AES-256-GCM`) and hashes 8 recovery codes |
| `POST` | `/api/v1/auth/step-up` | `AuthUser` | Verifies fresh TOTP (`totp_last_step`) and issues single-use `30s` `X-Step-Up-Token` |
| `POST` | `/api/v1/auth/ws-ticket` | `AuthUser` | Issues single-use `30s` WebSocket ticket (never puts JWT in URL) |
| `GET/POST/DELETE` | `/api/v1/auth/api-keys` (`/{id}`) | `admin` | Lists masked keys, issues secret once (`SHA-256` stored), or revokes key |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Argon2id Semaphore & Constant-Path Unknown Email**:
   - Parameters: `m = 65536 KiB` (`64 MiB`), `t = 3`, `p = 1`, 16-byte CSPRNG salt.
   - Every hash/verify runs via `tokio::task::spawn_blocking` holding a permit from `Arc<tokio::sync::Semaphore>` sized `max(2, available_parallelism)` so concurrent login bursts cannot exhaust CPU or memory.
   - On unknown email in `POST /api/v1/auth/login`, execute Argon2id verify against a pre-computed static dummy PHC hash before returning `401 UNAUTHORIZED` so attackers cannot enumerate emails via response latency.
   - Enforce per-IP/email rate limit (`429 RATE_LIMITED` with `Retry-After`) against brute-force login or TOTP guesses.
2. **JWT (`15m`) & Atomic Refresh Token Rotation + Reuse Detection**:
   - Sign access JWT (`15m` TTL) using `HS256` (`JWT_SECRET`) or `EdDSA`; verification enforces explicit algorithm allowlist (`alg=none` rejected), `exp`, `nbf`, and `iss`.
   - `auth_sessions` stores ONLY `SHA-256(token)` (`token_kind IN ('refresh', 'api_key')`). Refresh cookies use `HttpOnly; Secure; SameSite=Strict`.
   - `POST /api/v1/auth/refresh` runs in a transaction: locks `auth_sessions` row by `token_hash` (`FOR UPDATE`). If `revoked_at IS NOT NULL`, **token reuse detected**: atomically revoke ALL active refresh rows for `user_id` (`UPDATE auth_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`) and call `db::record_audit_event` (`action = "auth.refresh.reuse_detected"`), then commit and return `401 UNAUTHORIZED`. Otherwise mark current token revoked and insert replacement row.
3. **TOTP MFA, `users.totp_last_step` Anti-Replay & `30s` Step-Up**:
   - Encrypt `totp_secret_enc` with `AES-256-GCM` using `MASTER_ENCRYPTION_KEY` (96-bit nonce + AAD `user_id`). Generate 8 single-use recovery codes, return plaintext **once**, and store salted hashes in `users.recovery_codes_hash` (`JSONB`).
   - Every TOTP verification computes `current_step = unix_timestamp / 30` (allowing +/-1 step clock drift, rejecting `step <= totp_last_step`). Conditional SQL `UPDATE users SET totp_last_step = $1 WHERE id = $2 AND (totp_last_step IS NULL OR totp_last_step < $1)` atomically blocks replaying the same 6-digit code within the same `30s` window!
   - `POST /api/v1/auth/step-up` verifies fresh TOTP, stamps `auth_sessions.totp_verified_at = now()`, and returns a single-use `30s` `X-Step-Up-Token` via `ephemeral_tokens`. `StepUpVerified` atomically consumes it once (`403 STEP_UP_REQUIRED` on missing, expired `> 30s`, or replayed token).
   - `POST /api/v1/auth/ws-ticket` binds a single-use `30s` ticket to `{ user_id, workspace_id, scope: WsScope, step_up_verified }`. `consume_ws_ticket` enforces exact `expected_scope` and workspace membership (`403 FORBIDDEN` on scope/workspace mismatch) so WebSockets never pass JWTs in URL query strings.
4. **Workspace RBAC & Scoped API Keys**:
   - `WorkspaceContext` reads `X-Workspace-Id` (default `00000000-0000-0000-0000-000000000001`), verifies membership in `workspace_members` (or `users.is_superadmin`) BEFORE setting `app.workspace_id`, returning `403 FORBIDDEN` on non-members.
   - `POST /api/v1/auth/api-keys` (`admin`) generates CSPRNG token returned **once**, stores `SHA-256` hash in `auth_sessions` (`token_kind = 'api_key'`). `AuthUser` accepts either Bearer JWT or valid non-revoked, non-expired `api_key`.
   - Role matrix enforced via `WorkspaceContext::require(WorkspaceRole)`:

| Role | Allowed Operations | Step-Up (`30s`) Required On |
| :--- | :--- | :--- |
| `admin` | Full workspace config, `api-keys`, `members`, `clusters`, `hosts`, `backups`, `automation`, `audit` | `Restore Backup`, `Delete Cluster/Node`, `Host PTY` |
| `operator` | Workloads scale/restart/rollback/apply/exec, `alert_rules`, `incidents`, trigger backups/verify/playbooks | `Drain Node` |
| `viewer` | Read-only `/metrics`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups/runs`, `/automation` | None (mutations `403 FORBIDDEN`) |

   - Note: `T012` mounts `/api/v1/workspaces/members` CRUD + `LAST ADMIN` `FOR UPDATE` guard; `T004` exposes shared `WorkspaceRole` & `revoke_workspace_user_sessions` helpers.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Running Argon2id directly on Tokio async worker threads without `spawn_blocking` + concurrency semaphore, or skipping dummy hash on unknown email.
- Accepting `alg=none` JWTs or storing plaintext refresh tokens, API keys, TOTP secrets, or recovery codes in PostgreSQL.
- Allowing the same 6-digit TOTP code twice inside `30s` (omitting `users.totp_last_step`) or letting `X-Step-Up-Token` / `ws-ticket` be reused.
- Skipping session-family revocation and `audit_events` logging upon refresh token reuse.
- Accepting client `X-Workspace-Id` without verifying `workspace_members` / `is_superadmin`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Real PG16 + Axum integration tests verify login (`Argon2id` via semaphore), unknown-email constant dummy path, `15m` JWT auth, and `alg=none` rejection.
- [ ] Integration test proves single-use refresh rotation and confirms replaying an already-rotated token revokes all user refresh sessions and appends an `audit_events` entry.
- [ ] Integration test proves TOTP enroll -> verify -> `login/mfa`, single-use `recovery_codes_hash` consumption, and `users.totp_last_step` rejection of same-window TOTP replay.
- [ ] Integration test proves `POST /api/v1/auth/step-up` (`30s` single-use `X-Step-Up-Token`), `POST /api/v1/auth/ws-ticket` (`30s` single-use), `api_key` auth/revocation, and `403 FORBIDDEN` on unauthorized `X-Workspace-Id`.
