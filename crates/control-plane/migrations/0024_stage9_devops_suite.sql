-- 0024: Stage 9 DevOps Suite — Maintenance Windows, Alert Auto-Resolve, Rich Uptime Probes,
-- Deploy Path/Tag Filters, Etcd + Standard S3 Backups, and Scheduled Script Runner.
-- (`48 -> 49` logical PG16 tables, `39 -> 40` ENABLE + FORCE RLS tenant tables + `9` global tables).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Alert Maintenance Windows (`alert_maintenance_windows` — `FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS alert_maintenance_windows (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name            TEXT NOT NULL CHECK (char_length(trim(name)) BETWEEN 1 AND 128),
  scope_kind      TEXT NOT NULL CHECK (scope_kind IN ('workspace', 'cluster', 'node', 'deploy_app')),
  scope_target_id UUID NULL,
  reason          TEXT NOT NULL DEFAULT '' CHECK (char_length(reason) <= 512),
  source_kind     TEXT NOT NULL CHECK (source_kind IN ('manual', 'scheduled', 'auto_deploy', 'auto_drain')),
  starts_at       TIMESTAMPTZ NOT NULL,
  ends_at         TIMESTAMPTZ NOT NULL,
  cron_expr       TEXT NULL CHECK (cron_expr IS NULL OR char_length(cron_expr) <= 128),
  duration_secs   INT NULL CHECK (duration_secs IS NULL OR duration_secs BETWEEN 60 AND 86400),
  next_run_at     TIMESTAMPTZ NULL,
  created_by      UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  cancelled_at    TIMESTAMPTZ NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT alert_maint_window_bounds_check CHECK (ends_at > starts_at),
  CONSTRAINT alert_maint_scope_target_check CHECK (
    (scope_kind = 'workspace' AND scope_target_id IS NULL)
    OR (scope_kind <> 'workspace' AND scope_target_id IS NOT NULL)
  ),
  CONSTRAINT alert_maint_scheduled_fields_check CHECK (
    source_kind <> 'scheduled' OR (cron_expr IS NOT NULL AND duration_secs IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_alert_maint_ws_active
  ON alert_maintenance_windows (workspace_id, starts_at, ends_at)
  WHERE cancelled_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_alert_maint_sched_due
  ON alert_maintenance_windows (next_run_at)
  WHERE source_kind = 'scheduled' AND cancelled_at IS NULL AND next_run_at IS NOT NULL;

ALTER TABLE alert_maintenance_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_maintenance_windows FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_alert_maintenance_windows ON alert_maintenance_windows;
CREATE POLICY tenant_isolation_alert_maintenance_windows ON alert_maintenance_windows
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON alert_maintenance_windows TO app_user;
  END IF;
END
$$;

-- =============================================================================
-- 2. Alert Auto-Resolve Hysteresis (`alert_rules` & `incidents`)
-- =============================================================================

ALTER TABLE alert_rules
  ADD COLUMN IF NOT EXISTS resolve_consecutive_cycles INT NOT NULL DEFAULT 2
    CHECK (resolve_consecutive_cycles BETWEEN 1 AND 20),
  ADD COLUMN IF NOT EXISTS notify_on_resolve BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE incidents
  ADD COLUMN IF NOT EXISTS recovery_streak INT NOT NULL DEFAULT 0
    CHECK (recovery_streak >= 0),
  ADD COLUMN IF NOT EXISTS auto_resolved BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS resolved_value DOUBLE PRECISION NULL,
  ADD COLUMN IF NOT EXISTS duration_secs BIGINT NULL
    CHECK (duration_secs IS NULL OR duration_secs >= 0);

-- =============================================================================
-- 3. Rich HTTP Uptime Probes (`http_uptime_probes`)
-- =============================================================================

ALTER TABLE http_uptime_probes
  ADD COLUMN IF NOT EXISTS expected_body_contains TEXT NULL
    CHECK (expected_body_contains IS NULL OR char_length(expected_body_contains) <= 1024),
  ADD COLUMN IF NOT EXISTS request_headers_ciphertext BYTEA NULL,
  ADD COLUMN IF NOT EXISTS request_headers_key_version SMALLINT NULL
    CHECK (request_headers_key_version IS NULL OR request_headers_key_version >= 1),
  ADD COLUMN IF NOT EXISTS request_header_names TEXT[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS tls_expiry_days INT NULL,
  ADD COLUMN IF NOT EXISTS tls_warn_days INT NOT NULL DEFAULT 14
    CHECK (tls_warn_days BETWEEN 1 AND 365),
  ADD COLUMN IF NOT EXISTS recent_samples_json JSONB NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(recent_samples_json) = 'array' AND jsonb_array_length(recent_samples_json) <= 30);

-- =============================================================================
-- 4. Deploy Apps Path & Tag Filtering (`deploy_apps`)
-- =============================================================================

ALTER TABLE deploy_apps
  ADD COLUMN IF NOT EXISTS watch_paths TEXT[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS tag_pattern TEXT NULL
    CHECK (tag_pattern IS NULL OR char_length(tag_pattern) <= 128);

-- =============================================================================
-- 5. Enterprise Backups — Etcd Driver, Standard S3 & Docker Volume Target (`backup_policies`)
-- =============================================================================

DO $$
DECLARE
  chk RECORD;
BEGIN
  FOR chk IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_attribute a
      ON a.attrelid = c.conrelid
     AND a.attnum = ANY(c.conkey)
    WHERE c.conrelid = 'backup_policies'::regclass
      AND c.contype = 'c'
      AND a.attname IN ('driver', 'dest_kind')
  LOOP
    EXECUTE format('ALTER TABLE backup_policies DROP CONSTRAINT %I', chk.conname);
  END LOOP;
END
$$;

ALTER TABLE backup_policies
  ADD CONSTRAINT backup_policies_driver_check
    CHECK (driver IN ('postgres', 'volume_dir', 'mysql', 'mongodb', 'valkey', 'etcd')),
  ADD CONSTRAINT backup_policies_dest_kind_check
    CHECK (dest_kind IN ('s3_worm', 's3_standard', 'local_nfs')),
  ADD COLUMN IF NOT EXISTS docker_volume_name TEXT NULL
    CHECK (docker_volume_name IS NULL OR char_length(docker_volume_name) <= 128);

-- =============================================================================
-- 6. Scheduled Script Runner (`script_templates`)
-- =============================================================================

ALTER TABLE script_templates
  ADD COLUMN IF NOT EXISTS cron_expr TEXT NULL
    CHECK (cron_expr IS NULL OR char_length(cron_expr) <= 128),
  ADD COLUMN IF NOT EXISTS cron_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS cron_target_node_ids UUID[] NOT NULL DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS schedule_actor_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS last_scheduled_run_at TIMESTAMPTZ NULL,
  ADD COLUMN IF NOT EXISTS next_run_at TIMESTAMPTZ NULL,
  ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'script_templates_cron_valid_check'
      AND conrelid = 'script_templates'::regclass
  ) THEN
    ALTER TABLE script_templates
      ADD CONSTRAINT script_templates_cron_valid_check CHECK (
        cardinality(cron_target_node_ids) <= 200
        AND (NOT cron_enabled OR (cron_expr IS NOT NULL AND cardinality(cron_target_node_ids) >= 1))
      );
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_script_templates_cron_due
  ON script_templates (next_run_at)
  WHERE cron_enabled = TRUE AND next_run_at IS NOT NULL;
