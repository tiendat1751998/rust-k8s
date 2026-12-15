-- 0027: Stage 10 Wave 10.2 — Forward-only additive CHECK constraint widenings enabling
-- `vault:<uuid>` secret references on `backup_policies` and `pg_ha_clusters` plus governed
-- read-write (`read_only_only = false`) connections in `db_connections`.
-- Logical PG16 table count remains `51` (`42` `ENABLE+FORCE` RLS + `9` global non-RLS).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Widen `backup_policies.secret_ref` to allow `env:...` OR `vault:<uuid>`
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
    WHERE c.conrelid = 'backup_policies'::regclass
      AND c.contype = 'c'
      AND a.attname = 'secret_ref'
  LOOP
    EXECUTE format(
      'ALTER TABLE backup_policies DROP CONSTRAINT IF EXISTS %I',
      chk.conname
    );
  END LOOP;
END
$$;

ALTER TABLE backup_policies
  ADD CONSTRAINT backup_policies_secret_ref_check CHECK (
    (secret_ref LIKE 'env:%' OR secret_ref ~ '^vault:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
    AND char_length(secret_ref) BETWEEN 5 AND 128
  );

-- =============================================================================
-- 2. Widen `pg_ha_clusters.dsn_secret_ref` to allow `env:...` OR `vault:<uuid>`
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
    WHERE c.conrelid = 'pg_ha_clusters'::regclass
      AND c.contype = 'c'
      AND a.attname = 'dsn_secret_ref'
  LOOP
    EXECUTE format(
      'ALTER TABLE pg_ha_clusters DROP CONSTRAINT IF EXISTS %I',
      chk.conname
    );
  END LOOP;
END
$$;

ALTER TABLE pg_ha_clusters
  ADD CONSTRAINT pg_ha_clusters_dsn_secret_ref_check CHECK (
    (dsn_secret_ref LIKE 'env:%' OR dsn_secret_ref ~ '^vault:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
    AND char_length(dsn_secret_ref) BETWEEN 5 AND 128
  );

-- =============================================================================
-- 3. Drop legacy `read_only_only = true` CHECK on `db_connections` to unlock
--    governed ReadWrite (`read_only_only = false`) connections (Step-Up + 4-Eyes)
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
    WHERE c.conrelid = 'db_connections'::regclass
      AND c.contype = 'c'
      AND a.attname = 'read_only_only'
  LOOP
    EXECUTE format(
      'ALTER TABLE db_connections DROP CONSTRAINT IF EXISTS %I',
      chk.conname
    );
  END LOOP;
END
$$;

-- =============================================================================
-- 4. Shared HA-safe monotonic sequence for Ed25519 SignedRpcAuth anti-replay
--    (`relkind = 'S'`; preserves the 51 logical table invariant)
-- =============================================================================

CREATE SEQUENCE IF NOT EXISTS rpc_auth_seq AS BIGINT START WITH 1 MINVALUE 1 NO CYCLE;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT USAGE, SELECT ON SEQUENCE rpc_auth_seq TO app_user;
  END IF;
END
$$;
