-- 0013: Stage 3 M5 DevSecOps Certificate Radar, Drift Baselines & Zero-Downtime Dual-Hash Grace Rotation (`28 -> 30` tables, `19 -> 21` FORCE-RLS tables)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Zero-Downtime Agent Token Dual-Hash Grace Window (`nodes`)
-- =============================================================================

ALTER TABLE nodes
  ADD COLUMN prev_agent_token_hash TEXT,
  ADD COLUMN prev_token_expires_at TIMESTAMPTZ,
  ADD CONSTRAINT nodes_prev_token_pair_chk
    CHECK ((prev_agent_token_hash IS NULL) = (prev_token_expires_at IS NULL));

CREATE UNIQUE INDEX idx_nodes_prev_token_hash
  ON nodes (prev_agent_token_hash)
  WHERE prev_agent_token_hash IS NOT NULL;

-- =============================================================================
-- 2. API-Key Grace Rotation Lineage (`auth_sessions`)
-- =============================================================================

ALTER TABLE auth_sessions
  ADD COLUMN rotated_from_id UUID REFERENCES auth_sessions(id) ON DELETE SET NULL;

CREATE INDEX idx_auth_sessions_rotated_from
  ON auth_sessions (rotated_from_id)
  WHERE rotated_from_id IS NOT NULL;

-- =============================================================================
-- 3. Monitored HTTPS Endpoints for Certificate Expiry Radar (`FORCE` RLS)
-- =============================================================================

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

-- =============================================================================
-- 4. Host & Cluster Configuration Baseline Drift Detection (`FORCE` RLS)
-- =============================================================================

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
  ON config_drift_baselines (workspace_id, node_id)
  WHERE node_id IS NOT NULL;

CREATE UNIQUE INDEX idx_config_drift_baselines_ws_cluster
  ON config_drift_baselines (workspace_id, cluster_id)
  WHERE cluster_id IS NOT NULL;

-- =============================================================================
-- 5. Strict Non-Bypassable Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

ALTER TABLE cert_radar_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE cert_radar_endpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY cert_radar_endpoints_ws_isolation ON cert_radar_endpoints
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE config_drift_baselines ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_drift_baselines FORCE ROW LEVEL SECURITY;
CREATE POLICY config_drift_baselines_ws_isolation ON config_drift_baselines
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      cert_radar_endpoints,
      config_drift_baselines
    TO app_user;
  END IF;
END $$;
