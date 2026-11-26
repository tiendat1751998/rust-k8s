-- 0007: Enforce 4-Eyes approver presence on approved/consumed change_requests
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint c
    JOIN pg_class rel ON rel.oid = c.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = current_schema()
      AND rel.relname = 'change_requests'
      AND c.conname = 'change_requests_approved_requires_approver'
  ) THEN
    ALTER TABLE change_requests
      ADD CONSTRAINT change_requests_approved_requires_approver
        CHECK (status NOT IN ('approved', 'consumed') OR approved_by IS NOT NULL);
  END IF;
END
$$;
