-- 0009: Stage 3 M1 Enterprise Backups (5 drivers, GFS retention, progress telemetry, pre_restore rollback)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Extend `backup_policies` (preserve 24 PG16 tables & FORCE RLS)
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
      AND a.attname = 'driver'
  LOOP
    EXECUTE format('ALTER TABLE backup_policies DROP CONSTRAINT %I', chk.conname);
  END LOOP;
END
$$;

ALTER TABLE backup_policies
  ADD CONSTRAINT backup_policies_driver_check
    CHECK (driver IN ('postgres', 'volume_dir', 'mysql', 'mongodb', 'valkey')),
  ADD COLUMN IF NOT EXISTS timeout_secs INTEGER NOT NULL DEFAULT 1800
    CHECK (timeout_secs BETWEEN 60 AND 14400),
  ADD COLUMN IF NOT EXISTS bwlimit_kbps INTEGER
    CHECK (bwlimit_kbps IS NULL OR bwlimit_kbps BETWEEN 256 AND 10485760),
  ADD COLUMN IF NOT EXISTS auto_verify BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS retention_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS driver_options JSONB NOT NULL DEFAULT '{}'::jsonb;

-- =============================================================================
-- 2. Extend `backup_runs` (preserve 0006 `'archived'` & 0008 `ON DELETE RESTRICT` WORM FK)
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
    WHERE c.conrelid = 'backup_runs'::regclass
      AND c.contype = 'c'
      AND a.attname = 'trigger_kind'
  LOOP
    EXECUTE format('ALTER TABLE backup_runs DROP CONSTRAINT %I', chk.conname);
  END LOOP;
END
$$;

ALTER TABLE backup_runs
  ADD CONSTRAINT backup_runs_trigger_kind_check
    CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore', 'pre_restore')),
  ADD COLUMN IF NOT EXISTS phase TEXT NOT NULL DEFAULT 'queued'
    CHECK (phase IN (
      'queued', 'preflight', 'dumping', 'encrypting', 'uploading',
      'verifying', 'restoring', 'swapping', 'rolled_back', 'completed', 'failed'
    )),
  ADD COLUMN IF NOT EXISTS progress_bytes BIGINT NOT NULL DEFAULT 0
    CHECK (progress_bytes >= 0),
  ADD COLUMN IF NOT EXISTS throughput_bps BIGINT
    CHECK (throughput_bps IS NULL OR throughput_bps >= 0),
  ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS source_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS pre_restore_run_id UUID REFERENCES backup_runs(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS run_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_backup_runs_active
  ON backup_runs (workspace_id, started_at DESC)
  WHERE status IN ('queued', 'running');

CREATE INDEX IF NOT EXISTS idx_backup_runs_verified
  ON backup_runs (workspace_id, policy_id, verified_at DESC)
  WHERE verified_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_backup_runs_source
  ON backup_runs (workspace_id, source_run_id)
  WHERE source_run_id IS NOT NULL;
