# T012: Automation Playbooks, Workspace Settings & Immutable Audit Ledger

- **Task ID**: `T012`
- **Status**: `PENDING`
- **Wave**: `Wave 4C`
- **Depends On**:
  - [004-auth-argon2id-jwt-totp-stepup-and-rbac.md](./004-auth-argon2id-jwt-totp-stepup-and-rbac.md)
  - [005-agent-outbound-tunnel-and-node-registry.md](./005-agent-outbound-tunnel-and-node-registry.md)
  - [010-alerts-hysteresis-incidents-and-notifiers.md](./010-alerts-hysteresis-incidents-and-notifiers.md)
  - [011-backups-x25519-streaming-verify-and-restore.md](./011-backups-x25519-streaming-verify-and-restore.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T012-automation-settings-audit`

## 1. (a) Goal & Business Purpose

Implement the `automation` backend domain module: event/cron-triggered playbooks compiled strictly into a safe `AgentCommand` subset (zero arbitrary shell scripts), workspace settings management with masked notification channel secrets and test delivery, `workspace_members` CRUD with `FOR UPDATE` `LAST ADMIN` safeguards (deferred here by `T004`), and the cursor-paginated `GET /api/v1/audit` reader over append-only `audit_events`.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - Tables `automation_playbooks`, `workspaces`, `workspace_members`, `audit_events` (`REVOKE UPDATE, DELETE, TRUNCATE ... FROM app_user`): [database-schema.md](../context/database-schema.md)
  - Group 9 Automation/Settings/Members/Audit API (`limit <= 100`): [api-contracts.md](../context/api-contracts.md)
  - `AgentCommand` allowlist, cooldown & `LAST ADMIN` rules: [business-rules.md](../context/business-rules.md), [security-policies.md](../context/security-policies.md)
  - From `T001`..`T005`: `PlaybookId`, `AgentCommand`, `db::begin_workspace_tx`, `db::record_audit_event`, `AppState.event_tx` (`SystemEvent`), `AuthUser`, `WorkspaceContext`, `TunnelHub`, and `T004` `WorkspaceRole` / session revocation helpers.
  - From `T010`: `SystemEvent::IncidentFired` broadcast & `NotifierClient`.
- **Target Files (`< 500` LOC each)**:
  - `crates/control-plane/src/automation/mod.rs` — Axum router mounting `/api/v1/automation/playbooks*`, `/api/v1/settings*`, `/api/v1/workspaces/members*`, `/api/v1/audit`, plus runner task handle (`CancellationToken`).
  - `crates/control-plane/src/automation/playbooks.rs` — `#[serde(deny_unknown_fields)]` `PlaybookCommand` validator, `trigger_filter->>'cooldown_secs'` validation, CRUD, and manual trigger (`operator+`).
  - `crates/control-plane/src/automation/runner.rs` — Subscribes to `AppState.event_tx` (`SystemEvent::IncidentFired`, `NodeOffline`), runs `FOR UPDATE SKIP LOCKED` `cron` loop, enforces `pre_approved` gate & cooldown anti-loop, and dispatches `TunnelHub` RPCs.
  - `crates/control-plane/src/automation/settings.rs` — `GET/PUT /api/v1/settings` (`workspaces.settings` JSONB with `X25519` public key & masked channel secrets) and `POST /api/v1/settings/channels/test` via `T010` `NotifierClient`.
  - `crates/control-plane/src/automation/members.rs` — Sole owner of `GET/POST/PATCH/DELETE /api/v1/workspaces/members` (`/{user_id}`) with `SELECT ... FOR UPDATE` `LAST ADMIN` protection + `auth_sessions` revocation.
  - `crates/control-plane/src/automation/audit.rs` — Read-only cursor-paginated `GET /api/v1/audit` (`admin`, `limit <= 100`, `step_up`, `action`, `actor_user_id` filters); relies on `T002`'s `db::record_audit_event` for writes.
  - `crates/control-plane/tests/automation_settings_audit.rs` — Real PG16 RLS integration suite.
- **Produces**:

| Endpoint | Role Gate | Behavior |
| :--- | :--- | :--- |
| `GET/POST/PUT/DELETE /api/v1/automation/playbooks` | `viewer+` / `admin` | CRUD `automation_playbooks` validating `#[serde(deny_unknown_fields)]` `PlaybookCommand` |
| `POST /api/v1/automation/playbooks/{id}/trigger` | `operator+` | Dispatches allowlisted `AgentCommand` via `TunnelHub` + calls `db::record_audit_event` |
| `GET/PUT /api/v1/settings` | `admin` | Masks Webhook/Telegram secrets (`****abcd`) on read; preserves masked secrets on `PUT` |
| `POST /api/v1/settings/channels/test` | `admin` | Executes SSRF-hardened synthetic test delivery outside DB TX via `NotifierClient` |
| `GET/POST/PATCH/DELETE /api/v1/workspaces/members` | `admin` | Workspace RBAC management with `SELECT ... FOR UPDATE` `LAST ADMIN` `409` guard |
| `GET /api/v1/audit` | `admin` | Read-only cursor-paginated `audit_events` (`limit <= 100`, `step_up` filter) |

```rust
// Closed Automation Subset — OpenHostPty, RunRestore, and DrainNode CANNOT be expressed
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlaybookCommand {
    RestartContainer { node_id: NodeId, container_id: String },
    ScaleSwarmService { node_id: NodeId, service_id: String, replicas: u16 },
    RunBackup { policy_id: PolicyId },
    InspectHost { node_id: NodeId },
    ReadJournal { node_id: NodeId, unit: ValidatedUnitName, lines: u16 },
}

pub struct WorkspaceSettingsDto {
    pub x25519_public_key: Option<String>, // Public key only; PEM private keys rejected (400)
    pub webhook_url: Option<String>,
    pub webhook_secret_masked: Option<String>, // "****abcd" on GET; preserved if unchanged on PUT
    pub telegram_bot_token_masked: Option<String>,
    pub telegram_chat_id: Option<String>,
}

pub struct WorkspaceMemberUpdate {
    pub role: WorkspaceRole, // Admin | Operator | Viewer; FOR UPDATE guards LAST ADMIN
}
```

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **`#[serde(deny_unknown_fields)]` Playbook Command Subset (`playbooks.rs`)**:
   - Deserialize `automation_playbooks.compiled_command` strictly into `PlaybookCommand` (`#[serde(deny_unknown_fields, tag = "kind")]`), permitting ONLY `RestartContainer`, `ScaleSwarmService` (`0..=500`), `RunBackup`, `InspectHost`, and `ReadJournal` (`lines <= 200`).
   - **Explicitly forbidden** in `automation_playbooks`: `OpenHostPty`, `RunRestore`, `DrainNode`, unknown JSON keys, or raw shell strings (`400 INVALID_INPUT` on CRUD AND rejected defensively before `TunnelHub` dispatch).
2. **`pre_approved` Execution & `trigger_filter->>'cooldown_secs'` Anti-Loop (`runner.rs`)**:
   - Event triggers (`SystemEvent` via `AppState.event_tx`) and `cron` schedules execute unattended **ONLY** when `enabled = true AND pre_approved = true`.
   - Unapproved matches (`pre_approved = false`) log via `db::record_audit_event` (`action = 'automation.skipped_unapproved'`) and await manual `operator+` trigger (`POST .../trigger`).
   - Store and validate cooldown inside `automation_playbooks.trigger_filter->>'cooldown_secs'` JSONB (`default = 300`, `min = 60`, matching `database-schema.md` without adding DDL columns). Enforce atomically via SQL: `UPDATE automation_playbooks SET last_triggered_at = now() WHERE id = $1 AND (last_triggered_at IS NULL OR last_triggered_at <= now() - (COALESCE((trigger_filter->>'cooldown_secs')::int, 300) * interval '1 second')) RETURNING id`.
   - `cron` playbooks claim due rows via `FOR UPDATE SKIP LOCKED` (`locked_until`), commit DB TX FIRST, then call `TunnelHub` (`5s` deadline).
3. **`LAST ADMIN` Lock (`members.rs`) & Settings Secret Masking (`settings.rs`)**:
   - `PATCH` / `DELETE /api/v1/workspaces/members/{user_id}` locks workspace admins with `SELECT user_id FROM workspace_members WHERE workspace_id = $1 AND role = 'admin' FOR UPDATE` inside TX; removing or demoting the sole remaining `admin` returns `409 CONFLICT` (`Cannot remove or demote the last workspace admin`). Removing a member revokes their `auth_sessions` in that workspace.
   - `GET /api/v1/settings` masks Webhook HMAC secrets and Telegram bot tokens (`"****" + last4`). `PUT /api/v1/settings` retains existing stored secrets when incoming values match `"****..."` or are omitted, and rejects private key PEMs pasted into `x25519_public_key`.
   - `POST /api/v1/settings/channels/test` invokes `T010` `NotifierClient` (`Policy::none()`, DNS IP-pinning) outside DB TX.
4. **Read-Only Audit Endpoint (`audit.rs`)**:
   - `GET /api/v1/audit` (`admin`) supports cursor pagination (`limit <= 100`), `step_up=true`, `action`, and `actor_user_id` filters.
   - Zero `PUT`/`PATCH`/`DELETE` handlers exist on `/api/v1/audit`; writes go strictly through `T002`'s `db::record_audit_event`, and runtime `app_user` cannot mutate `audit_events`.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Allowing `OpenHostPty`, `RunRestore`, `DrainNode`, or unknown JSON keys in `automation_playbooks.compiled_command`.
- Executing unattended automation when `pre_approved = false` or omitting atomic `trigger_filter->>'cooldown_secs'` cooldown.
- Returning plaintext Webhook secrets or Telegram tokens in `GET /api/v1/settings`, or storing `X25519` private keys in settings JSON.
- Implementing `LAST ADMIN` check without row-level `FOR UPDATE` locking, or forgetting `auth_sessions` revocation on member removal.
- Exposing `UPDATE`/`DELETE` capabilities on `audit_events` for `app_user` or HTTP routes.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Playbook test asserts `PlaybookCommand` rejects `OpenHostPty`, `RunRestore`, `DrainNode`, unknown JSON keys, and raw strings with `400 INVALID_INPUT`, and rejects `cooldown_secs < 60`.
- [ ] Runner test proves `pre_approved = false` skips unattended run (`automation.skipped_unapproved`), `trigger_filter->>'cooldown_secs'` blocks rapid second trigger on duplicate `SystemEvent`, and `SKIP LOCKED` claims `cron` rows once.
- [ ] Member/Settings test verifies concurrent `LAST ADMIN` removal/demotion returns `409 CONFLICT`, member removal revokes sessions, `GET /settings` masks secrets (`****abcd`), `PUT /settings` preserves masked secrets, and `POST /channels/test` blocks loopback/metadata SSRF.
- [ ] Audit test validates `GET /api/v1/audit` cursor pagination (`limit <= 100`, `step_up` filter) and proves `app_user` cannot `UPDATE`/`DELETE` `audit_events`.
