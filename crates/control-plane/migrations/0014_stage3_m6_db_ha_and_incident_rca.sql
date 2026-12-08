-- 0014: Stage 3 M6 PostgreSQL Streaming HA, Async Incident RCA & GitOps/Telegram 4-Eyes (`30 -> 33` tables, `21 -> 24` FORCE-RLS tables)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Telegram Chatops Identity Binding (`workspace_members`)
-- =============================================================================

ALTER TABLE workspace_members
  ADD COLUMN telegram_user_id BIGINT
    CHECK (telegram_user_id IS NULL OR telegram_user_id > 0);

CREATE UNIQUE INDEX idx_workspace_members_telegram_uid
  ON workspace_members (workspace_id, telegram_user_id)
  WHERE telegram_user_id IS NOT NULL;

-- =============================================================================
-- 2. Managed PostgreSQL Streaming Replication HA Clusters (`FORCE` RLS)
-- =============================================================================

CREATE TABLE pg_ha_clusters (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name             TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  primary_node_id  UUID NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
  standby_node_ids JSONB NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(standby_node_ids) = 'array'),
  dsn_secret_ref   TEXT NOT NULL
    CHECK (dsn_secret_ref LIKE 'env:%' AND char_length(dsn_secret_ref) BETWEEN 5 AND 128),
  pg_data_dir      TEXT
    CHECK (pg_data_dir IS NULL OR (pg_data_dir LIKE '/%' AND char_length(pg_data_dir) <= 512)),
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

CREATE INDEX idx_pg_ha_clusters_ws_status
  ON pg_ha_clusters (workspace_id, status);

-- =============================================================================
-- 3. Async Incident Root-Cause Analysis Reports (`FORCE` RLS)
-- =============================================================================

CREATE TABLE incident_rca_reports (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  incident_id        UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  status             TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  engine             TEXT NOT NULL DEFAULT 'deterministic'
    CHECK (engine IN ('deterministic', 'llm')),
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

CREATE INDEX idx_incident_rca_reports_ws_status
  ON incident_rca_reports (workspace_id, status, locked_until, created_at);

-- =============================================================================
-- 4. HMAC-Verified GitOps Sync Webhook Endpoints (`FORCE` RLS)
-- =============================================================================

CREATE TABLE gitops_webhook_endpoints (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name               TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  target_kind        TEXT NOT NULL
    CHECK (target_kind IN ('docker_stack', 'k8s_cluster', 'playbook')),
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

CREATE INDEX idx_gitops_webhook_endpoints_ws_target
  ON gitops_webhook_endpoints (workspace_id, target_kind, target_id);

-- =============================================================================
-- 5. Strict Non-Bypassable Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

ALTER TABLE pg_ha_clusters ENABLE ROW LEVEL SECURITY;
ALTER TABLE pg_ha_clusters FORCE ROW LEVEL SECURITY;
CREATE POLICY pg_ha_clusters_ws_isolation ON pg_ha_clusters
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE incident_rca_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_rca_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY incident_rca_reports_ws_isolation ON incident_rca_reports
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE gitops_webhook_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE gitops_webhook_endpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY gitops_webhook_endpoints_ws_isolation ON gitops_webhook_endpoints
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      pg_ha_clusters,
      incident_rca_reports,
      gitops_webhook_endpoints
    TO app_user;
  END IF;
END $$;
