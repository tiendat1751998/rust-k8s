-- 0025: Stage 9 DevOps Suite Hardening — Additive forward-only CHECK constraint tightenings
-- for `http_uptime_probes` encrypted-header pairing and `cron_expr` blank-string rejection
-- on `alert_maintenance_windows` and `script_templates` (immutable `0024` preserved;
-- logical PG16 table count remains `49` = `40` `FORCE`-RLS + `9` global).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Enforce `http_uptime_probes` ciphertext/key_version pairing invariant
-- =============================================================================

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'http_uptime_probes_headers_enc_pair_check'
      AND conrelid = 'http_uptime_probes'::regclass
  ) THEN
    ALTER TABLE http_uptime_probes
      ADD CONSTRAINT http_uptime_probes_headers_enc_pair_check CHECK (
        (request_headers_ciphertext IS NULL) = (request_headers_key_version IS NULL)
      );
  END IF;
END
$$;

-- =============================================================================
-- 2. Tighten single-column `cron_expr` CHECK on `alert_maintenance_windows`
--    (preserves multi-column `alert_maint_scheduled_fields_check`)
-- =============================================================================

DO $$
DECLARE
  chk RECORD;
BEGIN
  FOR chk IN
    SELECT DISTINCT c.conname
    FROM pg_constraint c
    JOIN pg_attribute a
      ON a.attrelid = c.conrelid
     AND c.conkey = ARRAY[a.attnum]
    WHERE c.conrelid = 'alert_maintenance_windows'::regclass
      AND c.contype = 'c'
      AND a.attname = 'cron_expr'
  LOOP
    EXECUTE format(
      'ALTER TABLE alert_maintenance_windows DROP CONSTRAINT IF EXISTS %I',
      chk.conname
    );
  END LOOP;
END
$$;

ALTER TABLE alert_maintenance_windows
  ADD CONSTRAINT alert_maintenance_windows_cron_expr_check
    CHECK (cron_expr IS NULL OR char_length(btrim(cron_expr)) BETWEEN 1 AND 128);

-- =============================================================================
-- 3. Tighten single-column `cron_expr` CHECK on `script_templates`
--    (preserves multi-column `script_templates_cron_valid_check`)
-- =============================================================================

DO $$
DECLARE
  chk RECORD;
BEGIN
  FOR chk IN
    SELECT DISTINCT c.conname
    FROM pg_constraint c
    JOIN pg_attribute a
      ON a.attrelid = c.conrelid
     AND c.conkey = ARRAY[a.attnum]
    WHERE c.conrelid = 'script_templates'::regclass
      AND c.contype = 'c'
      AND a.attname = 'cron_expr'
  LOOP
    EXECUTE format(
      'ALTER TABLE script_templates DROP CONSTRAINT IF EXISTS %I',
      chk.conname
    );
  END LOOP;
END
$$;

ALTER TABLE script_templates
  ADD CONSTRAINT script_templates_cron_expr_check
    CHECK (cron_expr IS NULL OR char_length(btrim(cron_expr)) BETWEEN 1 AND 128);
