# PostgreSQL 16 Database Schema (33 Logical Tables across Migrations `0001..0014` LIVE on `HEAD`)

> Authoritative DDL reference for `sqlx::migrate!` (`--migrate-only` via `k8sagents_migrator`). Covers **`14` Phase-1 core tables** (`4` global identity + `10` workspace-scoped RLS/partitioned, `0001..0005`), **`10` Stage-1 HA & Zero-Trust tables** (`7` logged + `3` `UNLOGGED`, `0006..0008`), **Stage 3 `M1` `0009`** (extending `backup_policies` + `backup_runs`), **Stage 3 `M2` `0010`** (`docker_stacks` + `container_registries` -> `26` tables, `17` `FORCE`-RLS), **Stage 3 `M3` `0011`** (extending `clusters.{connection_mode,relay_node_id}` & `in_cluster_sa`), **Stage 3 `M4` `0012`** (`log_archives` + daily-partitioned `otel_spans` -> `28` tables, `19` `FORCE`-RLS), **Stage 3 `M5` `0013`** (`cert_radar_endpoints` + `config_drift_baselines` + `nodes.{prev_agent_token_hash,prev_token_expires_at}` + `auth_sessions.rotated_from_id` -> `30` tables, `21` `FORCE`-RLS), and **Stage 3 `M6` `0014_stage3_m6_db_ha_and_incident_rca.sql`** (`pg_ha_clusters` + `incident_rca_reports` + `gitops_webhook_endpoints` + `workspace_members.telegram_user_id` -> **`33` logical tables**, **`24` `FORCE`-RLS tables**; Stage 3 `M7` adds `0` SQL migrations and reuses `UNLOGGED ephemeral_tokens` `k8s_rescue_lease` CAS) across **3 crates** (**2 binaries**), **8 core + 5 Stage-1 backend modules**, and **9 frontend routes**.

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

-- 11. backup_policies (LIVE on HEAD: 0004 base + 0009 Stage 3 M1 5-driver/GFS/throttle/timeout extensions)
CREATE TABLE backup_policies (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id           UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name              TEXT NOT NULL,
  driver            TEXT NOT NULL CHECK (driver IN ('postgres', 'volume_dir', 'mysql', 'mongodb', 'valkey')), -- 0009 expands 2 -> 5 drivers
  target_path_or_db TEXT NOT NULL,
  secret_ref        TEXT NOT NULL CHECK (secret_ref LIKE 'env:%'),
  x25519_public_key TEXT NOT NULL,
  dest_kind         TEXT NOT NULL CHECK (dest_kind IN ('s3_worm', 'local_nfs')),
  dest_uri          TEXT NOT NULL,
  cron_expr         TEXT NOT NULL,
  retention_count   INTEGER NOT NULL DEFAULT 14 CHECK (retention_count >= 1),
  -- Stage 3 M1 extensions LIVE via migration 0009:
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

-- 12. backup_runs (LIVE on HEAD: 0004 columns + 0006 'archived' + 0008 ON DELETE RESTRICT + 0009 Stage 3 M1 pre_restore/progress/lineage extensions)
CREATE TABLE backup_runs (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  policy_id          UUID NOT NULL REFERENCES backup_policies(id) ON DELETE RESTRICT, -- 0008 WORM guard (replaces 0004 ON DELETE CASCADE)
  node_id            UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  trigger_kind       TEXT NOT NULL CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore', 'pre_restore')), -- 'pre_restore' LIVE via 0009
  status             TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'archived')), -- 'archived' LIVE via 0006
  -- Stage 3 M1 extensions LIVE via migration 0009:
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
  -- Stage 3 M1 extensions LIVE via migration 0009:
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
-- Stage 3 M1 partial indexes LIVE via migration 0009:
CREATE INDEX idx_backup_runs_active ON backup_runs (workspace_id, started_at DESC)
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

### 5.4 Stage 3 `M2` Docker Stacks & Container Registries (`0010` LIVE on `HEAD`, Tables 25–26, RLS)

Migration `0010_stage3_m2_docker_stacks_and_registries.sql` adds **2 workspace-scoped tables** with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_ws_isolation`) and `SELECT, INSERT, UPDATE, DELETE` grants for `app_user` (`24 -> 26` PG16 tables; `15 -> 17` FORCE-RLS tables):

```sql
-- 25. docker_stacks (Persistent Compose specifications, desired-state tracking & CAS lease)
CREATE TABLE IF NOT EXISTS docker_stacks (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id            UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name               TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 63),
  compose_yaml       TEXT NOT NULL CHECK (octet_length(compose_yaml) <= 262144),
  normalized_spec    JSONB NOT NULL,
  spec_sha256        TEXT NOT NULL CHECK (char_length(spec_sha256) = 64),
  status             TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'reconciling', 'running', 'degraded', 'failed', 'stopped', 'removed')),
  services_count     INTEGER NOT NULL DEFAULT 0 CHECK (services_count BETWEEN 0 AND 32),
  last_error         TEXT,
  last_reconciled_at TIMESTAMPTZ,
  locked_until       TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, node_id, name)
);
CREATE INDEX IF NOT EXISTS idx_docker_stacks_ws_node_updated
  ON docker_stacks (workspace_id, node_id, updated_at DESC);

-- 26. container_registries (Encrypted private container registries via EnvelopeCipher v2)
CREATE TABLE IF NOT EXISTS container_registries (
  id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id            UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  server_address          TEXT NOT NULL CHECK (char_length(btrim(server_address)) BETWEEN 1 AND 255),
  username                TEXT CHECK (username IS NULL OR char_length(btrim(username)) BETWEEN 1 AND 255),
  credentials_enc         BYTEA,
  credentials_key_version SMALLINT NOT NULL DEFAULT 1,
  tls_verify              BOOLEAN NOT NULL DEFAULT true,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);
CREATE INDEX IF NOT EXISTS idx_container_registries_ws_created
  ON container_registries (workspace_id, created_at DESC);
```

### 5.5 Stage 3 `M3` Kubernetes NAT Relay & `in_cluster_sa` Extensions (`0011` LIVE on `HEAD`, Preserving 26 Tables)

Migration `0011_stage3_m3_k8s_nat_relay_and_helm.sql` extends `clusters` while preserving **26 PG16 tables** and **17 `FORCE`-RLS tables**:

```sql
ALTER TABLE clusters DROP CONSTRAINT IF EXISTS clusters_auth_mode_check;
ALTER TABLE clusters
  ADD COLUMN connection_mode TEXT NOT NULL DEFAULT 'direct'
    CHECK (connection_mode IN ('direct', 'agent_tunnel')),
  ADD COLUMN relay_node_id UUID REFERENCES nodes(id) ON DELETE SET NULL,
  ADD CONSTRAINT clusters_auth_mode_check
    CHECK (auth_mode IN ('kubeconfig', 'eks_sts', 'in_cluster_sa')),
  ADD CONSTRAINT clusters_relay_mode_chk CHECK (
    (connection_mode = 'direct' AND relay_node_id IS NULL AND auth_mode <> 'in_cluster_sa')
    OR (connection_mode = 'agent_tunnel' AND kind = 'kubernetes')
  );
CREATE INDEX idx_clusters_ws_relay_node
  ON clusters (workspace_id, relay_node_id) WHERE relay_node_id IS NOT NULL;
```

### 5.6 Stage 3 `M4` Cold S3 Log Archives & Daily-Partitioned OTel Spans (`0012` LIVE on `HEAD`, Tables 27–28, RLS)

Migration `0012_stage3_m4_logs_archive_and_otel_spans.sql` adds **2 workspace-scoped tables** with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_ws_isolation`) and `SELECT, INSERT, UPDATE, DELETE` grants for `app_user` (`26 -> 28` logical PG16 tables; `17 -> 19` FORCE-RLS tables):

```sql
-- 27. log_archives (S3 cold log archive manifest index populated by FrameKind::LogArchiveManifest = 9 / ship RPC)
CREATE TABLE log_archives (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id          UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  source           TEXT NOT NULL CHECK (char_length(btrim(source)) BETWEEN 1 AND 512),
  bucket           TEXT NOT NULL CHECK (char_length(btrim(bucket)) BETWEEN 1 AND 255),
  object_key       TEXT NOT NULL CHECK (char_length(btrim(object_key)) BETWEEN 1 AND 1024),
  codec            TEXT NOT NULL CHECK (codec IN ('gzip', 'zstd')),
  min_ts           TIMESTAMPTZ NOT NULL,
  max_ts           TIMESTAMPTZ NOT NULL CHECK (max_ts >= min_ts),
  line_count       BIGINT NOT NULL CHECK (line_count >= 0),
  raw_bytes        BIGINT NOT NULL CHECK (raw_bytes >= 0),
  compressed_bytes BIGINT NOT NULL CHECK (compressed_bytes >= 0),
  sha256_hex       TEXT NOT NULL CHECK (char_length(sha256_hex) = 64),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, bucket, object_key)
);
CREATE INDEX idx_log_archives_ws_node_max_ts
  ON log_archives (workspace_id, node_id, max_ts DESC);

-- 28. otel_spans (Daily UTC range-partitioned on started_at; OTEL_SPAN_RETENTION_DAYS=7 via DROP TABLE)
CREATE TABLE otel_spans (
  started_at     TIMESTAMPTZ NOT NULL,
  trace_id       TEXT NOT NULL CHECK (char_length(trace_id) = 32),
  span_id        TEXT NOT NULL CHECK (char_length(span_id) = 16),
  parent_span_id TEXT CHECK (parent_span_id IS NULL OR char_length(parent_span_id) = 16),
  workspace_id   UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  service_name   TEXT NOT NULL CHECK (char_length(btrim(service_name)) BETWEEN 1 AND 128),
  span_name      TEXT NOT NULL CHECK (char_length(btrim(span_name)) BETWEEN 1 AND 256),
  http_method    TEXT,
  http_route     TEXT,
  http_status    SMALLINT,
  status_code    TEXT NOT NULL DEFAULT 'unset' CHECK (status_code IN ('unset', 'ok', 'error')),
  duration_us    BIGINT NOT NULL CHECK (duration_us >= 0),
  attributes     JSONB NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (started_at, trace_id, span_id)
) PARTITION BY RANGE (started_at);
CREATE INDEX idx_otel_spans_ws_started ON otel_spans (workspace_id, started_at DESC);
CREATE INDEX idx_otel_spans_ws_trace_started ON otel_spans (workspace_id, trace_id, started_at ASC);
```

### 5.7 Stage 3 `M5` Cert Expiry Radar, Baseline Drift & Dual-Hash Token/API-Key Grace Rotation (`0013` LIVE on `HEAD`, Tables 29–30, RLS)

Migration `0013_stage3_m5_cert_radar_drift_and_rotation.sql` extends `nodes` (`prev_agent_token_hash`, `prev_token_expires_at`, `nodes_prev_token_pair_chk`) and `auth_sessions` (`rotated_from_id`), and adds **2 workspace-scoped tables** with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_ws_isolation`) and `SELECT, INSERT, UPDATE, DELETE` grants for `app_user` (`28 -> 30` logical PG16 tables; `19 -> 21` `FORCE`-RLS tables):

```sql
ALTER TABLE nodes
  ADD COLUMN prev_agent_token_hash TEXT,
  ADD COLUMN prev_token_expires_at TIMESTAMPTZ,
  ADD CONSTRAINT nodes_prev_token_pair_chk
    CHECK ((prev_agent_token_hash IS NULL) = (prev_token_expires_at IS NULL));

ALTER TABLE auth_sessions
  ADD COLUMN rotated_from_id UUID REFERENCES auth_sessions(id) ON DELETE SET NULL;

-- 29. cert_radar_endpoints (SSRF-hardened HTTPS TLS targets probed by alerts/cert_radar.rs)
CREATE TABLE cert_radar_endpoints (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  url             TEXT NOT NULL CHECK (url LIKE 'https://%' AND char_length(url) <= 512),
  last_serial     TEXT,
  last_issuer     TEXT,
  last_subject    TEXT,
  last_not_after  TIMESTAMPTZ,
  days_remaining  INTEGER,
  status          TEXT NOT NULL DEFAULT 'unknown'
    CHECK (status IN ('ok', 'warning', 'critical', 'error', 'unknown')),
  last_checked_at TIMESTAMPTZ,
  last_error      TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);
CREATE INDEX idx_cert_radar_endpoints_ws_status
  ON cert_radar_endpoints (workspace_id, status, days_remaining);

-- 30. config_drift_baselines (SHA-256 accepted baselines & diffs for nodes & clusters)
CREATE TABLE config_drift_baselines (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  target_kind          TEXT NOT NULL CHECK (target_kind IN ('node', 'cluster')),
  node_id              UUID REFERENCES nodes(id) ON DELETE CASCADE,
  cluster_id           UUID REFERENCES clusters(id) ON DELETE CASCADE,
  baseline_sha256      TEXT NOT NULL CHECK (char_length(baseline_sha256) = 64),
  baseline_json        JSONB NOT NULL,
  last_observed_sha256 TEXT,
  last_observed_json   JSONB,
  last_diff_json       JSONB,
  drift_status         TEXT NOT NULL DEFAULT 'in_sync'
    CHECK (drift_status IN ('in_sync', 'drifted', 'pending', 'error')),
  last_error           TEXT,
  checked_at           TIMESTAMPTZ,
  approved_by          UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (
    (target_kind = 'node' AND node_id IS NOT NULL AND cluster_id IS NULL)
    OR (target_kind = 'cluster' AND cluster_id IS NOT NULL AND node_id IS NULL)
  )
);
CREATE UNIQUE INDEX idx_config_drift_baselines_ws_node
  ON config_drift_baselines (workspace_id, node_id) WHERE node_id IS NOT NULL;
CREATE UNIQUE INDEX idx_config_drift_baselines_ws_cluster
  ON config_drift_baselines (workspace_id, cluster_id) WHERE cluster_id IS NOT NULL;
```

### 5.8 Stage 3 `M6` PG Streaming Replication HA, Incident RCA & GitOps/Telegram 4-Eyes (`0014` LIVE on `HEAD`, Tables 31–33, RLS)

Migration `0014_stage3_m6_db_ha_and_incident_rca.sql` extends `workspace_members` (`telegram_user_id BIGINT CHECK (telegram_user_id IS NULL OR telegram_user_id > 0)` + partial unique `(workspace_id, telegram_user_id)`) and adds **3 workspace-scoped tables** with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`*_ws_isolation`) and `SELECT, INSERT, UPDATE, DELETE` grants for `app_user` (`30 -> 33` logical PG16 tables; `21 -> 24` `FORCE`-RLS tables):

```sql
-- 31. pg_ha_clusters (Managed PostgreSQL streaming replication topologies & CAS failover lease)
CREATE TABLE pg_ha_clusters (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name             TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  primary_node_id  UUID NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  standby_node_ids JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(standby_node_ids) = 'array'),
  dsn_secret_ref   TEXT NOT NULL CHECK (dsn_secret_ref LIKE 'env:%' AND char_length(dsn_secret_ref) BETWEEN 5 AND 128),
  pg_data_dir      TEXT CHECK (pg_data_dir IS NULL OR (pg_data_dir LIKE '/%' AND char_length(pg_data_dir) <= 512)),
  max_lag_bytes    BIGINT NOT NULL DEFAULT 16777216 CHECK (max_lag_bytes >= 0),
  status           TEXT NOT NULL DEFAULT 'unknown'
    CHECK (status IN ('healthy', 'degraded', 'failover_in_progress', 'unreachable', 'unknown')),
  last_telemetry   JSONB,
  last_error       TEXT,
  locked_until     TIMESTAMPTZ,
  checked_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);

-- 32. incident_rca_reports (Bounded async root-cause analysis reports, UNIQUE per incident)
CREATE TABLE incident_rca_reports (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  incident_id        UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  status             TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  engine             TEXT NOT NULL DEFAULT 'deterministic' CHECK (engine IN ('deterministic', 'llm')),
  root_cause_summary TEXT,
  timeline_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
  remediation_steps  JSONB NOT NULL DEFAULT '[]'::jsonb,
  error_message      TEXT,
  locked_until       TIMESTAMPTZ,
  requested_by       UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at       TIMESTAMPTZ,
  UNIQUE (workspace_id, incident_id)
);

-- 33. gitops_webhook_endpoints (EnvelopeCipher v2 HMAC-SHA256 webhook triggers)
CREATE TABLE gitops_webhook_endpoints (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name               TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  target_kind        TEXT NOT NULL CHECK (target_kind IN ('docker_stack', 'k8s_cluster', 'playbook')),
  target_id          UUID NOT NULL,
  secret_hmac_enc    BYTEA NOT NULL,
  secret_key_version SMALLINT NOT NULL DEFAULT 1,
  require_approval   BOOLEAN NOT NULL DEFAULT true,
  is_enabled         BOOLEAN NOT NULL DEFAULT true,
  created_by         UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  last_delivery_at   TIMESTAMPTZ,
  last_status        TEXT,
  last_error         TEXT,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);
```

> **Stage 3 `M7` (`0` SQL Migrations)**: Kubernetes Node & Kubelet Rescue reuses existing `UNLOGGED` table **`ephemeral_tokens`** (`kind = 'k8s_rescue_lease'`, hashed key `k8s_rescue_lease:{ws}:{node}`) for cross-replica CAS node-mutation locking with fenced owner release (`try_acquire_lease_async` / `release_lease_async` in `crates/control-plane/src/ephemeral.rs`), preserving all `33` logical PG16 tables and `24` `FORCE`-RLS policies.

## 6. Row-Level Security (RLS) & Partition Retention Policy

DDL migrations run as schema owner `k8sagents_migrator` (`--migrate-only` or startup), while `control-plane` connects at runtime as least-privilege role `app_user` (`NOBYPASSRLS`) so `app_user` cannot bypass RLS or re-grant revoked permissions. `ENABLE` + `FORCE ROW LEVEL SECURITY` protects all **24 workspace-scoped tables** (`0001..0014` LIVE): the **10 Phase-1 tables** (`clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`), **5 Stage-1 tables** (`workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`), **2 Stage 3 `M2` tables** (`docker_stacks`, `container_registries`), **2 Stage 3 `M4` tables** (`log_archives`, daily-partitioned `otel_spans`), **2 Stage 3 `M5` tables** (`cert_radar_endpoints`, `config_drift_baselines`), and **3 Stage 3 `M6` tables** (`pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`). Wrapping `current_setting` in `SELECT` ensures PostgreSQL evaluates the workspace ID once per query instead of per row:

```sql
-- Example applied uniformly across all 24 workspace-scoped RLS tables (owned by k8sagents_migrator; queried by app_user NOBYPASSRLS)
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
| `otel_spans` | Daily (`YYYY_MM_DD`) | **7 days** (`OTEL_SPAN_RETENTION_DAYS=7`, `1..=90`) | Scheduler / `--migrate-only` runs `DROP TABLE IF EXISTS otel_spans_YYYY_MM_DD;` |
| `node_metrics_1m` | Monthly (`YYYY_MM`) | **90 days** | Scheduler / `--migrate-only` runs `DROP TABLE IF EXISTS node_metrics_1m_YYYY_MM;` |
| `audit_events` | Monthly (`YYYY_MM`) | **365 days** | Scheduler / `--migrate-only` runs `DROP TABLE IF EXISTS audit_events_YYYY_MM;` |

The `control-plane` maintenance loop (and EKS `partition-cronjob` via `--migrate-only`) pre-creates partitions 3 days/2 months ahead; background workers claim due `backup_policies` / `automation_playbooks` rows via `FOR UPDATE SKIP LOCKED` (gated by advisory leadership in `HA_MODE=cluster`).

## 7. Stage 3 Schema Evolution (`0001..0014` LIVE on `main@456aa68`)

On `main@456aa68`, **14 SQLx migrations (`0001..0014`) and `33` logical PostgreSQL 16 tables** (`24` `FORCE`-RLS tables) are implemented and live (`14` Phase-1 core + `10` Stage-1 HA/Zero-Trust + `2` `M2` [`docker_stacks`, `container_registries`] + `2` `M4` [`log_archives`, daily-partitioned `otel_spans`] + `2` `M5` [`cert_radar_endpoints`, `config_drift_baselines`] + `3` `M6` [`pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`, plus `workspace_members.telegram_user_id`]). **Stage 3 `M7`** (`37a8644`, `ccffc73`, `456aa68`) adds **`0` SQL migrations** and reuses `UNLOGGED ephemeral_tokens` (`k8s_rescue_lease`) for CAS locking.
