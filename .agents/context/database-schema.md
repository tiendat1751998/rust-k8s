# PostgreSQL 16 Database Schema (24 Tables across Migrations `0001..0008` LIVE on `HEAD`)

> Authoritative DDL reference for `sqlx::migrate!` (`--migrate-only` via `k8sagents_migrator`). Covers **`14` Phase-1 core tables** (`4` global identity + `10` workspace-scoped RLS/partitioned, `0001..0005`) plus **`10` Stage-1 HA & Zero-Trust tables** (`7` logged + `3` `UNLOGGED`, `0006..0008`) across **3 crates** (`crates/common`, `crates/control-plane`, `crates/k8s-agent`; **2 binaries**), **8 core domain modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`**, **`ha`**, **`aws`**, **`crypto`**, **`observability`**, and **9 frontend routes** (`/login` + **8 operational sidebar screens**: `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

## 1. Global Identity & RBAC Tables (1–4)

```sql
-- 1. workspaces (seeded default enables zero-config Single-Org AND zero-migration Multi-Tenant)
CREATE TABLE workspaces (
  id         UUID PRIMARY KEY,
  slug       TEXT NOT NULL UNIQUE,
  name       TEXT NOT NULL,
  settings   JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO workspaces (id, slug, name)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'Default Workspace')
ON CONFLICT (id) DO NOTHING;

-- 2. users
CREATE TABLE users (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email               TEXT NOT NULL UNIQUE,
  display_name        TEXT NOT NULL,
  password_hash       TEXT NOT NULL,
  totp_secret_enc     BYTEA,
  totp_enabled        BOOLEAN NOT NULL DEFAULT false,
  totp_last_step      BIGINT,
  recovery_codes_hash JSONB NOT NULL DEFAULT '[]'::jsonb,
  is_superadmin       BOOLEAN NOT NULL DEFAULT false,
  is_active           BOOLEAN NOT NULL DEFAULT true,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. workspace_members
CREATE TABLE workspace_members (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role         TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id)
);
CREATE INDEX idx_workspace_members_user ON workspace_members (user_id);

-- 4. auth_sessions (refresh tokens, step-up TOTP timestamp, and scoped API keys)
CREATE TABLE auth_sessions (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_kind       TEXT NOT NULL CHECK (token_kind IN ('refresh', 'api_key')),
  token_hash       TEXT NOT NULL UNIQUE,
  label            TEXT,
  totp_verified_at TIMESTAMPTZ,
  expires_at       TIMESTAMPTZ NOT NULL,
  revoked_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_auth_sessions_active ON auth_sessions (user_id, expires_at)
  WHERE revoked_at IS NULL;
```

## 2. Inventory & Topology Tables (5–6, RLS)

```sql
-- 5. clusters (K8s direct LAN :6443 + Docker Swarm via agent tunnel)
CREATE TABLE clusters (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('kubernetes', 'docker_swarm')),
  api_endpoint   TEXT,
  kubeconfig_enc BYTEA,
  status         TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('healthy', 'degraded', 'unreachable', 'unknown')),
  checked_at     TIMESTAMPTZ,
  last_error     TEXT,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);
CREATE INDEX idx_clusters_workspace ON clusters (workspace_id, kind);

-- 6. nodes (Bare-Metal Linux, Docker hosts, Swarm & K8s nodes)
CREATE TABLE nodes (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  cluster_id         UUID REFERENCES clusters(id) ON DELETE SET NULL,
  hostname           TEXT NOT NULL,
  runtime_kind       TEXT NOT NULL CHECK (runtime_kind IN ('bare_metal', 'docker', 'docker_swarm', 'kubernetes')),
  agent_token_hash   TEXT NOT NULL UNIQUE,
  agent_version      TEXT,
  os_arch            TEXT,
  status             TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'degraded', 'offline')),
  host_shell_enabled BOOLEAN NOT NULL DEFAULT false,
  last_heartbeat_at  TIMESTAMPTZ,
  checked_at         TIMESTAMPTZ,
  metadata           JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, hostname)
);
CREATE INDEX idx_nodes_workspace_status ON nodes (workspace_id, status);
CREATE INDEX idx_nodes_cluster ON nodes (cluster_id) WHERE cluster_id IS NOT NULL;
```

## 3. Time-Series Telemetry Tables (7–8, RLS + Declarative Partitioning)

> Outgoing foreign keys are omitted on partitioned metrics tables so retention workers drop expired child partitions via instant `DROP TABLE` without locking parent tables.

```sql
-- 7. node_metrics_raw (Daily range partitioned on recorded_at; 7-day retention via DROP TABLE)
CREATE TABLE node_metrics_raw (
  workspace_id       UUID NOT NULL,
  node_id            UUID NOT NULL,
  recorded_at        TIMESTAMPTZ NOT NULL,
  checked_at         TIMESTAMPTZ NOT NULL,
  cpu_pct            REAL NOT NULL,
  mem_used_bytes     BIGINT NOT NULL,
  mem_total_bytes    BIGINT NOT NULL,
  disk_used_bytes    BIGINT NOT NULL,
  disk_total_bytes   BIGINT NOT NULL,
  net_rx_bytes_sec   BIGINT NOT NULL DEFAULT 0,
  net_tx_bytes_sec   BIGINT NOT NULL DEFAULT 0,
  load_1m            REAL NOT NULL DEFAULT 0,
  dropped_logs_total BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (workspace_id, node_id, recorded_at)
) PARTITION BY RANGE (recorded_at);
CREATE INDEX idx_node_metrics_raw_node ON node_metrics_raw (node_id, recorded_at DESC);

-- 8. node_metrics_1m (Monthly range partitioned on bucket_at; 90-day retention via DROP TABLE)
CREATE TABLE node_metrics_1m (
  workspace_id   UUID NOT NULL,
  node_id        UUID NOT NULL,
  bucket_at      TIMESTAMPTZ NOT NULL,
  cpu_avg_pct    REAL NOT NULL,
  cpu_max_pct    REAL NOT NULL,
  mem_avg_bytes  BIGINT NOT NULL,
  mem_max_bytes  BIGINT NOT NULL,
  disk_max_bytes BIGINT NOT NULL,
  sample_count   INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, node_id, bucket_at)
) PARTITION BY RANGE (bucket_at);
CREATE INDEX idx_node_metrics_1m_node ON node_metrics_1m (node_id, bucket_at DESC);
```

## 4. Alerts, Backups, Automation & Audit Tables (9–14, RLS)

```sql
-- 9. alert_rules
CREATE TABLE alert_rules (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  metric_name     TEXT NOT NULL,
  operator        TEXT NOT NULL CHECK (operator IN ('gt', 'gte', 'lt', 'lte', 'eq')),
  threshold       DOUBLE PRECISION NOT NULL,
  window_secs     INTEGER NOT NULL DEFAULT 60 CHECK (window_secs > 0),
  severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  target_scope    JSONB NOT NULL DEFAULT '{}'::jsonb,
  notify_channels JSONB NOT NULL DEFAULT '[]'::jsonb,
  silenced_until  TIMESTAMPTZ,
  enabled         BOOLEAN NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alert_rules_active ON alert_rules (workspace_id, enabled);

-- 10. incidents
CREATE TABLE incidents (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  rule_id         UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
  node_id         UUID REFERENCES nodes(id) ON DELETE SET NULL,
  fingerprint     TEXT NOT NULL,
  severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
  title           TEXT NOT NULL,
  summary         TEXT NOT NULL,
  acknowledged_by UUID REFERENCES users(id) ON DELETE SET NULL,
  opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at     TIMESTAMPTZ
);
CREATE UNIQUE INDEX idx_incidents_open_fp ON incidents (workspace_id, fingerprint) WHERE status <> 'resolved';
CREATE INDEX idx_incidents_feed ON incidents (workspace_id, status, opened_at DESC);

-- 11. backup_policies (LIVE on HEAD 0004: 'postgres','volume_dir'; Stage 3 M1 Target [migration 0009+, superseding Phase 2.1 T017] adds 3 drivers + columns marked below)
CREATE TABLE backup_policies (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id           UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name              TEXT NOT NULL,
  driver            TEXT NOT NULL CHECK (driver IN ('postgres', 'volume_dir' /* Stage 3 M1 Target (0009+, superseding Phase 2.1 T017): 'mysql', 'mongodb', 'valkey' */)),
  target_path_or_db TEXT NOT NULL,
  secret_ref        TEXT NOT NULL CHECK (secret_ref LIKE 'env:%'),
  x25519_public_key TEXT NOT NULL,
  dest_kind         TEXT NOT NULL CHECK (dest_kind IN ('s3_worm', 'local_nfs')),
  dest_uri          TEXT NOT NULL,
  cron_expr         TEXT NOT NULL,
  retention_count   INTEGER NOT NULL DEFAULT 14 CHECK (retention_count >= 1),
  -- Stage 3 M1 Target (migration 0009+, superseding Phase 2.1 T017 — PENDING, not yet in 0001..0008 on HEAD):
  timeout_secs      INTEGER NOT NULL DEFAULT 1800 CHECK (timeout_secs BETWEEN 60 AND 14400),
  bwlimit_kbps      INTEGER CHECK (bwlimit_kbps IS NULL OR bwlimit_kbps BETWEEN 256 AND 10485760),
  auto_verify       BOOLEAN NOT NULL DEFAULT true,
  retention_policy  JSONB NOT NULL DEFAULT '{}'::jsonb,
  driver_options    JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- LIVE on HEAD (0004):
  enabled           BOOLEAN NOT NULL DEFAULT true,
  next_run_at       TIMESTAMPTZ NOT NULL,
  locked_until      TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_backup_policies_due ON backup_policies (next_run_at) WHERE enabled = true;

-- 12. backup_runs (LIVE on HEAD: 0004 columns + 0006 'archived' status + 0008 ON DELETE RESTRICT FK; Stage 3 M1 Target [migration 0009+, superseding Phase 2.1 T017] adds pre_restore + progress/lineage columns marked below)
CREATE TABLE backup_runs (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  policy_id          UUID NOT NULL REFERENCES backup_policies(id) ON DELETE RESTRICT, -- 0008 WORM guard (replaces 0004 ON DELETE CASCADE)
  node_id            UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  trigger_kind       TEXT NOT NULL CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore' /* Stage 3 M1 Target (0009+, superseding Phase 2.1 T017): 'pre_restore' */)),
  status             TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'archived' /* 'archived' LIVE via 0006 */)),
  -- Stage 3 M1 Target (migration 0009+, superseding Phase 2.1 T017 — PENDING, not yet in 0001..0008 on HEAD):
  phase              TEXT NOT NULL DEFAULT 'queued' CHECK (phase IN (
    'queued', 'preflight', 'dumping', 'encrypting', 'uploading',
    'verifying', 'restoring', 'swapping', 'rolled_back', 'completed', 'failed'
  )),
  progress_bytes     BIGINT NOT NULL DEFAULT 0 CHECK (progress_bytes >= 0),
  throughput_bps     BIGINT CHECK (throughput_bps IS NULL OR throughput_bps >= 0),
  -- LIVE on HEAD (0004):
  artifact_uri       TEXT,
  sha256_manifest    TEXT,
  bytes_uncompressed BIGINT,
  bytes_compressed   BIGINT,
  -- Stage 3 M1 Target (migration 0009+, superseding Phase 2.1 T017 — PENDING):
  verified_at        TIMESTAMPTZ,
  source_run_id      UUID REFERENCES backup_runs(id) ON DELETE SET NULL,
  pre_restore_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL,
  run_metadata       JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- LIVE on HEAD (0004):
  error_message      TEXT,
  started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at        TIMESTAMPTZ
);
CREATE INDEX idx_backup_runs_policy ON backup_runs (workspace_id, policy_id, started_at DESC);
-- Stage 3 M1 Target (migration 0009+, superseding Phase 2.1 T017 — PENDING):
CREATE INDEX idx_backup_runs_active ON backup_runs (workspace_id, status, started_at DESC)
  WHERE status IN ('queued', 'running');
CREATE INDEX idx_backup_runs_verified ON backup_runs (workspace_id, policy_id, verified_at DESC)
  WHERE verified_at IS NOT NULL;
CREATE INDEX idx_backup_runs_source ON backup_runs (workspace_id, source_run_id)
  WHERE source_run_id IS NOT NULL;

-- 13. automation_playbooks (Event-trigger -> compiled typed AgentCommand)
CREATE TABLE automation_playbooks (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name              TEXT NOT NULL,
  trigger_kind      TEXT NOT NULL CHECK (trigger_kind IN ('incident', 'node_offline', 'cron')),
  trigger_filter    JSONB NOT NULL DEFAULT '{}'::jsonb,
  compiled_command  JSONB NOT NULL,
  pre_approved      BOOLEAN NOT NULL DEFAULT false,
  enabled           BOOLEAN NOT NULL DEFAULT true,
  next_run_at       TIMESTAMPTZ,
  locked_until      TIMESTAMPTZ,
  last_triggered_at TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_playbooks_dispatch ON automation_playbooks (workspace_id, trigger_kind) WHERE enabled = true;

-- 14. audit_events (Monthly range partitioned on occurred_at; 365-day append-only)
CREATE TABLE audit_events (
  id            UUID NOT NULL DEFAULT gen_random_uuid(),
  workspace_id  UUID NOT NULL,
  actor_user_id UUID,
  request_id    UUID,
  step_up       BOOLEAN NOT NULL DEFAULT false,
  action        TEXT NOT NULL,
  target_type   TEXT NOT NULL,
  target_id     TEXT NOT NULL,
  metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_addr       INET,
  occurred_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, occurred_at, id)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX idx_audit_events_ws_time ON audit_events (workspace_id, occurred_at DESC);
```

## 5. Stage-1 HA & Zero-Trust Schema (`0006..0008` LIVE on `HEAD`, Tables 15–24)

Migrations `0006_aws_ha_and_zero_trust.sql`, `0007_change_requests_approval_check.sql`, and `0008_siem_watermark_and_worm_guard.sql` add **10 Stage-1 tables** (**7 logged** + **3 `UNLOGGED`**), sequence `tunnel_generation_seq`, and security/HA column & constraint extensions on Phase-1 tables:

### 5.1 Seven Logged Stage-1 Tables (`15–21`)

| # | Table | Key Columns & Constraints | RLS / Grants |
| :--- | :--- | :--- | :--- |
| 15 | `control_plane_replicas` | `replica_id UUID PK`, `internal_url TEXT`, `draining BOOLEAN DEFAULT false`, `heartbeat_at TIMESTAMPTZ` (paired with `tunnel_generation_seq`) | Cluster-global (`app_user` DML) |
| 16 | `user_identities` | `id UUID PK`, `user_id UUID FK -> users(id) ON DELETE CASCADE`, `issuer TEXT`, `subject TEXT`, `email TEXT`, `created_at TIMESTAMPTZ`, `UNIQUE (issuer, subject)` | Identity-global (`app_user` DML) |
| 17 | `workspace_invitations` | `id UUID PK`, `workspace_id UUID FK`, `email TEXT`, `role IN ('admin','operator','viewer')`, `token_hash BYTEA UNIQUE`, `invited_by UUID FK -> users`, `expires_at`, `accepted_at`, `created_at` | `FORCE ROW LEVEL SECURITY` |
| 18 | `change_requests` | `id UUID PK`, `workspace_id UUID FK`, `action_kind TEXT`, `target_id TEXT`, `payload_sha256 BYTEA`, `requested_by`, `approved_by`, `status IN ('pending','approved','rejected','consumed','expired')`, `reason`, `created_at`, `decided_at`, `expires_at`; `CHECK (approved_by IS NULL OR approved_by <> requested_by)`; **`0007` `change_requests_approved_requires_approver`**: `CHECK (status NOT IN ('approved', 'consumed') OR approved_by IS NOT NULL)` | `FORCE ROW LEVEL SECURITY` |
| 19 | `enroll_tokens` | `token_hash BYTEA PK`, `workspace_id UUID FK`, `node_name TEXT`, `created_by UUID FK -> users`, `expires_at`, `used_at`, `created_at` | `FORCE ROW LEVEL SECURITY` |
| 20 | `node_certificates` | `serial TEXT PK`, `workspace_id UUID FK`, `node_id UUID FK -> nodes`, `spiffe_id TEXT`, `not_before`, `not_after`, `revoked_at`, `created_at` | `FORCE ROW LEVEL SECURITY` |
| 21 | `audit_chain_state` | `workspace_id UUID PK FK -> workspaces`, `last_seq BIGINT DEFAULT 0`, `last_hash BYTEA DEFAULT '\x00'`, **`0008` `siem_last_seq BIGINT NOT NULL DEFAULT 0`** | `FORCE ROW LEVEL SECURITY`; `app_user` `SELECT, INSERT, UPDATE` only (`REVOKE DELETE, TRUNCATE`) |

### 5.2 Three `UNLOGGED` Ephemeral Coordination Tables (`22–24`)

| # | Table (`UNLOGGED`) | Purpose & Key Columns | Isolation / Indexing |
| :--- | :--- | :--- | :--- |
| 22 | `node_tunnel_routes` | Multi-replica HA tunnel routing: `node_id UUID PK`, `workspace_id UUID`, `replica_id UUID FK -> control_plane_replicas(replica_id) ON DELETE CASCADE`, `internal_url TEXT`, `generation BIGINT`, `rtt_ms`, `dropped_logs_total`, `host_shell_enabled`, `docker_available`, `swarm_active`, `connected_at`, `heartbeat_at` | Intentionally no RLS so background replica heartbeat/fencing queries across workspaces as `app_user` while tenant paths filter `workspace_id`; `(workspace_id, heartbeat_at)` |
| 23 | `ephemeral_tokens` | Cross-replica single-use Step-Up / WS ticket / OIDC state store: `token_hash BYTEA PK`, `kind TEXT`, `payload JSONB`, `expires_at TIMESTAMPTZ` | `idx_ephemeral_tokens_expires` |
| 24 | `auth_rate_limits` | Distributed auth throttling buckets: `bucket_key TEXT PK`, `window_start TIMESTAMPTZ`, `hit_count INT DEFAULT 1` | `idx_auth_rate_limits_window` |

### 5.3 Stage-1 `ALTER TABLE` Extensions (`0006..0008`)

- **`users`** (`0006`): `failed_login_count INT NOT NULL DEFAULT 0`, `locked_until TIMESTAMPTZ`, `totp_key_version SMALLINT NOT NULL DEFAULT 1`.
- **`auth_sessions`** (`0006`): `max_role TEXT CHECK (max_role IS NULL OR max_role IN ('admin','operator','viewer'))`, `allowed_cidrs INET[]`, `last_used_at TIMESTAMPTZ`.
- **`workspace_members`** (`0006`): `allowed_namespaces TEXT[]`, `allowed_cluster_ids UUID[]`.
- **`nodes`** (`0006`): `host_shell_approved BOOLEAN NOT NULL DEFAULT false`.
- **`clusters`** (`0006`): `auth_mode TEXT NOT NULL DEFAULT 'kubeconfig' CHECK (auth_mode IN ('kubeconfig','eks_sts'))`, `eks_cluster_name TEXT`, `aws_region TEXT`, `eks_assume_role_arn TEXT`, `eks_external_id TEXT`, `kubeconfig_key_version SMALLINT NOT NULL DEFAULT 1`.
- **`audit_events`** (`0006`): `chain_seq BIGINT`, `prev_hash BYTEA`, `entry_hash BYTEA` (HMAC-SHA256 tamper-evident ledger).
- **`backup_runs`** (`0006` + `0008`): `status` CHECK includes `'archived'` (`0006`); `backup_runs_policy_id_fkey` changed to `ON DELETE RESTRICT` (`0008`) to protect WORM/archived backup audit lineage.

## 6. Row-Level Security (RLS) & Partition Retention Policy

DDL migrations run as schema owner `k8sagents_migrator` (`--migrate-only` or startup), while `control-plane` connects at runtime as least-privilege role `app_user` (`NOBYPASSRLS`) so `app_user` cannot bypass RLS or re-grant revoked permissions. `ENABLE` + `FORCE ROW LEVEL SECURITY` protects all **15 workspace-scoped tables**: the **10 Phase-1 tables** (`clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`) plus **5 Stage-1 tables** (`workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`). Wrapping `current_setting` in `SELECT` ensures PostgreSQL evaluates the workspace ID once per query instead of per row:

```sql
-- Example applied uniformly across all 15 workspace-scoped RLS tables (owned by k8sagents_migrator; queried by app_user NOBYPASSRLS)
ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE nodes FORCE ROW LEVEL SECURITY;
CREATE POLICY nodes_ws_isolation ON nodes
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

-- Append-only enforcement on audit_events & audit_chain_state (app_user cannot delete/truncate)
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;
REVOKE DELETE, TRUNCATE ON audit_chain_state FROM app_user;
```

### Partition Pre-Creation & Instant `DROP TABLE` Retention

| Table | Partition Interval | Retention Window | Cleanup Mechanism |
| :--- | :--- | :--- | :--- |
| `node_metrics_raw` | Daily (`YYYY_MM_DD`) | **7 days** | Scheduler / `--migrate-only` runs `DROP TABLE IF EXISTS node_metrics_raw_YYYY_MM_DD;` |
| `node_metrics_1m` | Monthly (`YYYY_MM`) | **90 days** | Scheduler / `--migrate-only` runs `DROP TABLE IF EXISTS node_metrics_1m_YYYY_MM;` |
| `audit_events` | Monthly (`YYYY_MM`) | **365 days** | Scheduler / `--migrate-only` runs `DROP TABLE IF EXISTS audit_events_YYYY_MM;` |

The `control-plane` maintenance loop (and EKS `partition-cronjob` via `--migrate-only`) pre-creates partitions 3 days/2 months ahead; background workers claim due `backup_policies` / `automation_playbooks` rows via `FOR UPDATE SKIP LOCKED` (gated by advisory leadership in `HA_MODE=cluster`).

## 7. Stage 3 Schema Evolution Note (`Migration 0009+`, Superseding Prior `Phase 2.1` `0006` Numbering)

On `HEAD`, **8 SQLx migrations (`0001..0008`) and `24` PostgreSQL 16 tables** are implemented and live (`14` Phase-1 core + `10` Stage-1 HA/Zero-Trust tables). **Stage 2 (Enterprise UI/UX v2 Overhaul)** requires zero database migrations. **Stage 3 `M1`** (starting at **migration `0009`**, explicitly superseding the prior `Phase 2.1` `0006` numbering) will add the multi-DB backup drivers (`mysql`, `mongodb`, `valkey`), `pre_restore` / `phase` / progress / lineage columns, `bwlimit_kbps`, `timeout_secs`, `auto_verify`, and `retention_policy` / `driver_options` JSONB directly onto `backup_policies` (table 11) and `backup_runs` (table 12).
