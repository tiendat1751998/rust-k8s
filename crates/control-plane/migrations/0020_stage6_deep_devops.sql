-- 0020: Stage 6 Track 3A Deep DevOps — Blue-Green Git-to-Deploy, Release Cancellation,
-- HTTP Uptime Probes (`42 -> 43` logical tables, `33 -> 34` FORCE-RLS), and Track 3B Alert Metrics.
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Extend `deploy_apps` for Blue-Green, Healthchecks, Resources & Volumes
-- =============================================================================

ALTER TABLE deploy_apps
  ADD COLUMN IF NOT EXISTS healthcheck_kind TEXT NOT NULL DEFAULT 'tcp'
    CHECK (healthcheck_kind IN ('http', 'tcp', 'container')),
  ADD COLUMN IF NOT EXISTS healthcheck_path TEXT NOT NULL DEFAULT '/healthz'
    CHECK (char_length(btrim(healthcheck_path)) BETWEEN 1 AND 256),
  ADD COLUMN IF NOT EXISTS healthcheck_timeout_secs INTEGER NOT NULL DEFAULT 15,
  ADD COLUMN IF NOT EXISTS nginx_auto_proxy BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS public_domain TEXT NULL,
  ADD COLUMN IF NOT EXISTS active_slot TEXT NULL
    CHECK (active_slot IS NULL OR active_slot IN ('blue', 'green')),
  ADD COLUMN IF NOT EXISTS active_upstream_port INTEGER NULL
    CHECK (active_upstream_port IS NULL OR active_upstream_port BETWEEN 1 AND 65535),
  ADD COLUMN IF NOT EXISTS memory_mb INTEGER NULL
    CHECK (memory_mb IS NULL OR memory_mb BETWEEN 64 AND 65536),
  ADD COLUMN IF NOT EXISTS cpu_millicores INTEGER NULL
    CHECK (cpu_millicores IS NULL OR cpu_millicores BETWEEN 100 AND 64000),
  ADD COLUMN IF NOT EXISTS docker_network TEXT NULL
    CHECK (docker_network IS NULL OR char_length(btrim(docker_network)) BETWEEN 1 AND 128),
  ADD COLUMN IF NOT EXISTS volume_bindings_json JSONB NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(volume_bindings_json) = 'array'),
  ADD COLUMN IF NOT EXISTS allow_existing_volumes BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE deploy_apps
  ALTER COLUMN healthcheck_timeout_secs SET DEFAULT 15;
ALTER TABLE deploy_apps DROP CONSTRAINT IF EXISTS deploy_apps_healthcheck_timeout_secs_check;
ALTER TABLE deploy_apps
  ADD CONSTRAINT deploy_apps_healthcheck_timeout_secs_check
  CHECK (healthcheck_timeout_secs BETWEEN 1 AND 120);

ALTER TABLE deploy_apps DROP CONSTRAINT IF EXISTS deploy_apps_last_status_check;
ALTER TABLE deploy_apps
  ADD CONSTRAINT deploy_apps_last_status_check
  CHECK (last_status IN (
    'idle', 'queued', 'building', 'deploying', 'succeeded', 'failed', 'rolled_back', 'cancelled'
  ));

-- =============================================================================
-- 2. Extend `deploy_releases` for Blue-Green Slots, Nginx Vhost & Cancellation
-- =============================================================================

ALTER TABLE deploy_releases
  ADD COLUMN IF NOT EXISTS slot TEXT NULL
    CHECK (slot IS NULL OR slot IN ('blue', 'green')),
  ADD COLUMN IF NOT EXISTS upstream_port INTEGER NULL
    CHECK (upstream_port IS NULL OR upstream_port BETWEEN 1 AND 65535),
  ADD COLUMN IF NOT EXISTS nginx_vhost_filename TEXT NULL
    CHECK (nginx_vhost_filename IS NULL OR char_length(btrim(nginx_vhost_filename)) BETWEEN 1 AND 128),
  ADD COLUMN IF NOT EXISTS cancelled_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ NULL;

ALTER TABLE deploy_releases DROP CONSTRAINT IF EXISTS deploy_releases_status_check;
ALTER TABLE deploy_releases
  ADD CONSTRAINT deploy_releases_status_check
  CHECK (status IN (
    'queued', 'building', 'deploying', 'succeeded', 'failed', 'rolled_back', 'cancelled'
  ));

-- =============================================================================
-- 3. HTTP Uptime Probes (`FORCE` RLS — Track 3B Ready, Zero Extra Migrations)
-- =============================================================================

CREATE TABLE IF NOT EXISTS http_uptime_probes (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name                 TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  url                  TEXT NOT NULL CHECK (char_length(btrim(url)) BETWEEN 1 AND 2048),
  method               TEXT NOT NULL DEFAULT 'GET' CHECK (method IN ('GET', 'HEAD')),
  expected_status      INTEGER NOT NULL DEFAULT 200 CHECK (expected_status BETWEEN 100 AND 599),
  interval_secs        INTEGER NOT NULL DEFAULT 60 CHECK (interval_secs BETWEEN 10 AND 3600),
  timeout_ms           INTEGER NOT NULL DEFAULT 5000 CHECK (timeout_ms BETWEEN 500 AND 30000),
  enabled              BOOLEAN NOT NULL DEFAULT TRUE,
  last_status_code     INTEGER CHECK (last_status_code IS NULL OR last_status_code BETWEEN 100 AND 599),
  last_latency_ms      INTEGER CHECK (last_latency_ms IS NULL OR last_latency_ms >= 0),
  last_ok              BOOLEAN,
  last_error           TEXT CHECK (last_error IS NULL OR char_length(last_error) <= 2048),
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  last_checked_at      TIMESTAMPTZ,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);

CREATE INDEX IF NOT EXISTS idx_http_uptime_probes_ws_enabled
  ON http_uptime_probes (workspace_id, enabled, created_at DESC, id DESC);

-- =============================================================================
-- 4. Widen `alert_rules.metric_name` CHECK for Track 3B Monitoring Metrics
--    (Notification channels are stored as JSONB in `alert_rules.notify_channels`
--    and `workspaces.settings`; no separate SQL `notification_channels` table exists.)
-- =============================================================================

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_metric_name_check;
ALTER TABLE alert_rules
  ADD CONSTRAINT alert_rules_metric_name_check
  CHECK (metric_name IN (
    'cpu_pct',
    'mem_pct',
    'disk_pct',
    'load_1m',
    'node_offline',
    'container_stopped',
    'container_oom',
    'k8s_pod_crashloop',
    'systemd_unit_failed',
    'http_endpoint_down',
    'backup_failed'
  ));

-- =============================================================================
-- 5. Strict Non-Bypassable Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

DO $$
DECLARE
  tbl TEXT := 'http_uptime_probes';
  pol TEXT := 'http_uptime_probes_ws_isolation';
BEGIN
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
  IF NOT EXISTS (
    SELECT 1
    FROM pg_policies
    WHERE schemaname = current_schema()
      AND tablename = tbl
      AND policyname = pol
  ) THEN
    EXECUTE format(
      'CREATE POLICY %I ON %I '
      'USING (workspace_id = (SELECT NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid)) '
      'WITH CHECK (workspace_id = (SELECT NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid))',
      pol,
      tbl
    );
  END IF;
END
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE
      ON http_uptime_probes
      TO app_user;
  END IF;
END
$$;
