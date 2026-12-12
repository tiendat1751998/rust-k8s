-- 0023: Stage 8 M8.4 — 2-Stage Alert Escalation (column-only; 48 logical tables / 39 FORCE-RLS + 9 global preserved).
SET LOCAL lock_timeout = '5s';

ALTER TABLE alert_rules
  ADD COLUMN IF NOT EXISTS escalation_after_mins INTEGER NULL
    CHECK (escalation_after_mins IS NULL OR escalation_after_mins BETWEEN 1 AND 1440),
  ADD COLUMN IF NOT EXISTS escalation_channels JSONB NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(escalation_channels) = 'array');

ALTER TABLE incidents
  ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ NULL;

CREATE INDEX IF NOT EXISTS idx_incidents_escalation_due
  ON incidents (workspace_id, opened_at ASC)
  WHERE status = 'open' AND escalated_at IS NULL AND rule_id IS NOT NULL;
