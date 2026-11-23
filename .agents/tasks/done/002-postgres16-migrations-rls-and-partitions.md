# T002: PostgreSQL 16 Migrations, RLS (`app_user`) & Partition Lifecycle

- **Task ID**: `T002`
- **Status**: `PENDING`
- **Wave**: `Wave 1`
- **Depends On**: [001-cargo-workspace-and-common-contracts.md](./001-cargo-workspace-and-common-contracts.md)
- **Assigned Specialist**: `database-engineer` (SQL DDL) + `rust-backend-coder` (`db.rs` & SQLx integration tests)
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T002-pg16-migrations-rls-partitions`

## 1. (a) Goal & Business Purpose

Implement the authoritative **14-table PostgreSQL 16 schema** via `sqlx::migrate!`, enforce workspace tenant isolation at the database engine layer via `FORCE ROW LEVEL SECURITY` (`app.workspace_id`) and least-privilege runtime role separation (`k8sagents_migrator` vs `app_user` `NOBYPASSRLS`), and provide deterministic daily/monthly range partition pre-creation and instant `DROP TABLE` pruning for telemetry and immutable audit logs.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- 14 Core Tables, columns, constraints & RLS SQL: [database-schema.md](../context/database-schema.md#L7-L283)
- Role separation (`k8sagents_migrator` vs `app_user` `NOBYPASSRLS`): [security-policies.md](../context/security-policies.md#L51-L63), [security-policies.md](../context/security-policies.md#L113)
- SQLx RLS transaction contract (`SELECT set_config('app.workspace_id', $1, true)`): [coding-standards.md](../context/coding-standards.md#L58-L76)
- `WorkspaceId` & `NodeId` from `T001` (`crates/common`)

### Target Files (`< 500` LOC each)
- `crates/control-plane/migrations/0001_identity_and_rbac.sql` — `workspaces` (seeded default `00000000-0000-0000-0000-000000000001`), `users` (including `is_superadmin`, `recovery_codes_hash`, `totp_last_step`), `workspace_members`, `auth_sessions`.
- `crates/control-plane/migrations/0002_inventory_clusters_nodes.sql` — `clusters`, `nodes`.
- `crates/control-plane/migrations/0003_telemetry_partitioned.sql` — `node_metrics_raw` (daily range partitioned) & `node_metrics_1m` (monthly range partitioned) + initial child partitions.
- `crates/control-plane/migrations/0004_alerts_backups_automation.sql` — `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`.
- `crates/control-plane/migrations/0005_audit_and_rls.sql` — `audit_events` (monthly range partitioned), `ENABLE`/`FORCE ROW LEVEL SECURITY` on tables 5–14, role grants for `app_user`, and `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user`.
- `crates/control-plane/src/db.rs` — SQLx `PgPool` builder (`min=5`, `max=25`, `acquire_timeout=3s`), `run_migrations`, `begin_workspace_tx`, partition pre-creator & pruner.
- `crates/control-plane/tests/pg_rls_and_partitions.rs` — Real PostgreSQL 16 integration suite with LIFO teardown.

### Produces
```rust
pub struct AuditEventInsert<'a> {
    pub workspace_id: WorkspaceId,
    pub actor_user_id: Option<UserId>,
    pub request_id: Option<Uuid>,
    pub step_up: bool,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub metadata: serde_json::Value,
    pub ip_addr: Option<std::net::IpAddr>,
}

pub async fn build_pg_pool(database_url: &str) -> Result<sqlx::PgPool, anyhow::Error>;
pub async fn run_migrations(migrator_url: &str) -> Result<(), anyhow::Error>;
pub async fn begin_workspace_tx(
    pool: &sqlx::PgPool,
    workspace_id: WorkspaceId,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, sqlx::Error>;
pub async fn record_audit_event(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    input: AuditEventInsert<'_>,
) -> Result<(), sqlx::Error>;
pub async fn ensure_upcoming_partitions(pool: &sqlx::PgPool, now: DateTime<Utc>) -> Result<(), sqlx::Error>;
pub async fn prune_expired_partitions(pool: &sqlx::PgPool, now: DateTime<Utc>) -> Result<u64, sqlx::Error>;
```
- Shared `db::record_audit_event` exported from Wave 1 so `T004`–`T012` append immutable audit rows inside active transactions with zero circular dependency on `T012`.

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Exact 14 Tables & Critical Column Parity**:
   - **Tables 1–4 (Global)**:
     - `workspaces`: seeded `00000000-0000-0000-0000-000000000001` (`slug = 'default'`) via `ON CONFLICT (id) DO NOTHING`.
     - `users`: includes `is_superadmin BOOLEAN NOT NULL DEFAULT false`, `totp_secret_enc BYTEA`, `totp_enabled BOOLEAN NOT NULL DEFAULT false`, **`recovery_codes_hash JSONB NOT NULL DEFAULT '[]'::jsonb`** (single-use recovery hashes matching `database-schema.md` & `business-rules.md`), and **`totp_last_step BIGINT`** (for `T004` 30s TOTP replay rejection).
     - `workspace_members`: `role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer'))`.
     - `auth_sessions`: `token_kind TEXT NOT NULL CHECK (token_kind IN ('refresh', 'api_key'))`, `token_hash TEXT NOT NULL UNIQUE`, `totp_verified_at TIMESTAMPTZ`.
   - **Tables 5–6 (RLS Inventory)**:
     - `clusters`: `kind CHECK (kind IN ('kubernetes', 'docker_swarm'))`, `status CHECK (status IN ('healthy', 'degraded', 'unreachable', 'unknown'))`, `checked_at TIMESTAMPTZ`, `kubeconfig_enc BYTEA`.
     - `nodes`: `runtime_kind CHECK (runtime_kind IN ('bare_metal', 'docker', 'docker_swarm', 'kubernetes'))`, `agent_token_hash TEXT NOT NULL UNIQUE`, `status CHECK (status IN ('online', 'degraded', 'offline'))`, `host_shell_enabled BOOLEAN NOT NULL DEFAULT false`, `last_heartbeat_at TIMESTAMPTZ`, `checked_at TIMESTAMPTZ`.
   - **Tables 7–8 (RLS Partitioned Telemetry)**:
     - `node_metrics_raw`: `PARTITION BY RANGE (recorded_at)`, PK `(workspace_id, node_id, recorded_at)` with zero outgoing foreign keys so partition drops never lock parent tables.
     - `node_metrics_1m`: `PARTITION BY RANGE (bucket_at)`, PK `(workspace_id, node_id, bucket_at)`.
   - **Tables 9–14 (RLS Operations & Governance)**:
     - `alert_rules`: `window_secs INTEGER NOT NULL DEFAULT 60 CHECK (window_secs > 0)`, `silenced_until TIMESTAMPTZ`.
     - `incidents`: `status CHECK (status IN ('open', 'acknowledged', 'resolved'))`, partial unique `idx_incidents_open_fp ON incidents (workspace_id, fingerprint) WHERE status <> 'resolved'`.
     - `backup_policies`: `driver CHECK (driver IN ('postgres', 'volume_dir'))`, `secret_ref CHECK (secret_ref LIKE 'env:%')`, `dest_kind CHECK (dest_kind IN ('s3_worm', 'local_nfs'))`, partial `idx_backup_policies_due` on `(next_run_at) WHERE enabled = true` for `SKIP LOCKED`.
     - `backup_runs`: `trigger_kind CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore'))`, `status CHECK (status IN ('queued', 'running', 'succeeded', 'failed'))`.
     - `automation_playbooks`: `trigger_kind CHECK (trigger_kind IN ('incident', 'node_offline', 'cron'))`, `compiled_command JSONB NOT NULL`, `pre_approved BOOLEAN NOT NULL DEFAULT false`.
     - `audit_events`: `PARTITION BY RANGE (occurred_at)`, `request_id UUID`, `step_up BOOLEAN NOT NULL DEFAULT false`.
2. **Role Separation & Non-Bypassable RLS (`0005_audit_and_rls.sql`)**:
   - DDL migrations execute as schema owner **`k8sagents_migrator`**; runtime pool connects strictly as **`app_user`** (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
   - Grant DML to `app_user` only if role exists (`DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN ... END IF; END $$;`), revoking `UPDATE, DELETE, TRUNCATE` on `audit_events` from `app_user`.
   - Enable + `FORCE ROW LEVEL SECURITY` on all **10 workspace-scoped tables** using:
     `workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid)`.
3. **Partition Pre-Creation & Instant `DROP TABLE` Retention**:
   - `ensure_upcoming_partitions`: creates `node_metrics_raw_YYYY_MM_DD` (`today..today+3d`), `node_metrics_1m_YYYY_MM`, and `audit_events_YYYY_MM` (`this_month..+2mo`) using validated integer UTC dates (`NaiveDate`)—zero user-controlled identifier interpolation.
   - `prune_expired_partitions`: executes `DROP TABLE IF EXISTS` for partitions strictly older than **7 days** (`node_metrics_raw`), **90 days** (`node_metrics_1m`), and **365 days** (`audit_events`).

### Partition Naming & Retention Matrix

| Parent Table | Child Pattern | Pre-Create Horizon | Drop Retention |
| :--- | :--- | :--- | :--- |
| `node_metrics_raw` | `node_metrics_raw_YYYY_MM_DD` | `today .. today + 3 days` | `> 7 days` (`DROP TABLE IF EXISTS`) |
| `node_metrics_1m` | `node_metrics_1m_YYYY_MM` | `month .. month + 2 months` | `> 90 days` (`DROP TABLE IF EXISTS`) |
| `audit_events` | `audit_events_YYYY_MM` | `month .. month + 2 months` | `> 365 days` (`DROP TABLE IF EXISTS`) |

4. **Edge Cases & Test Hygiene**:
   - `begin_workspace_tx` binds `workspace_id.to_string()` into `SELECT set_config('app.workspace_id', $1, true)` inside the transaction (`is_local = true`) so pooled connections never leak tenant context across requests.
   - Unset or empty `app.workspace_id` yields `0` rows on `SELECT` and rejects `INSERT` cleanly without UUID parse errors.
   - Integration tests tear down created rows/partitions in reverse LIFO order (`audit_events` / child rows -> `nodes` -> `clusters` -> `auth_sessions` -> `workspace_members` -> `users` -> `workspaces`) via drop/cleanup guards.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Connecting runtime `control-plane` tests as `postgres` superuser or `k8sagents_migrator` instead of proving RLS against `app_user` (`NOBYPASSRLS`).
- Omitting `FORCE ROW LEVEL SECURITY`, `users.recovery_codes_hash`, `users.totp_last_step`, `alert_rules.window_secs`, or `backup_runs.trigger_kind = 'verify'`.
- Using `DELETE FROM node_metrics_raw WHERE recorded_at < ...` instead of `DROP TABLE` partition pruning.
- Calling `set_config('app.workspace_id', ..., false)` (session-scoped) instead of `true` (transaction-local), risking connection-pool tenant bleed.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Real PG16 test runs `sqlx::migrate!("./migrations")` as `k8sagents_migrator`, confirms all 14 tables, indexes, and seeded workspace `00000000-0000-0000-0000-000000000001`.
- [ ] Integration test connects as `app_user` (`NOBYPASSRLS`) and proves Workspace A cannot `SELECT`/`INSERT` Workspace B rows across `nodes`, `incidents`, `backup_policies`, and `audit_events`, and empty `app.workspace_id` returns `0` rows.
- [ ] Integration test proves `app_user` receives permission error on `UPDATE` / `DELETE` / `TRUNCATE` against `audit_events`.
- [ ] Integration test verifies partition pre-creation (+3d / +2mo), row insertion, and instant `DROP TABLE` pruning beyond 7d / 90d / 365d with clean LIFO teardown.
