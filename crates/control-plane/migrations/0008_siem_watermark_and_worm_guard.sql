-- 0008: Persist SIEM export watermark per workspace and guard WORM backup runs against policy cascade-delete
SET LOCAL lock_timeout = '5s';

ALTER TABLE audit_chain_state
  ADD COLUMN IF NOT EXISTS siem_last_seq BIGINT NOT NULL DEFAULT 0;

DO $$
DECLARE
  fk RECORD;
  has_restrict BOOLEAN := false;
BEGIN
  FOR fk IN
    SELECT c.conname, c.confdeltype
    FROM pg_constraint c
    WHERE c.conrelid = 'backup_runs'::regclass
      AND c.confrelid = 'backup_policies'::regclass
      AND c.contype = 'f'
  LOOP
    IF fk.confdeltype = 'r' THEN
      has_restrict := true;
    ELSE
      EXECUTE format('ALTER TABLE backup_runs DROP CONSTRAINT %I', fk.conname);
    END IF;
  END LOOP;

  IF NOT has_restrict THEN
    ALTER TABLE backup_runs
      ADD CONSTRAINT backup_runs_policy_id_fkey
        FOREIGN KEY (policy_id) REFERENCES backup_policies(id) ON DELETE RESTRICT;
  END IF;
END
$$;
