-- 14. audit_events (Monthly range partitioned on occurred_at; 365-day append-only)
CREATE TABLE audit_events (
  id            UUID NOT NULL DEFAULT gen_random_uuid(),
  workspace_id  UUID NOT NULL,
  actor_user_id UUID,
  request_id    UUID,
  step_up       BOOLEAN NOT NULL DEFAULT false,
  action        TEXT NOT NULL,
  target_type   TEXT NOT NULL,
  target_id     TEXT NOT NULL,
  metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_addr       INET,
  occurred_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, occurred_at, id)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX idx_audit_events_ws_time ON audit_events (workspace_id, occurred_at DESC);

-- Initial child partitions covering this_month..+2 months in UTC
DO $$
DECLARE
  base_month DATE := date_trunc('month', now() AT TIME ZONE 'UTC')::date;
  m          DATE;
  next_m     DATE;
  part_name  TEXT;
  from_ts    TEXT;
  to_ts      TEXT;
BEGIN
  FOR offset_month IN 0..2 LOOP
    m := (base_month + make_interval(months => offset_month))::date;
    next_m := (m + interval '1 month')::date;
    part_name := format('audit_events_%s', to_char(m, 'YYYY_MM'));
    from_ts := to_char(m, 'YYYY-MM-DD') || 'T00:00:00Z';
    to_ts := to_char(next_m, 'YYYY-MM-DD') || 'T00:00:00Z';
    EXECUTE format(
      'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)',
      part_name,
      from_ts,
      to_ts
    );
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part_name);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
      EXECUTE format('REVOKE ALL ON %I FROM app_user', part_name);
    END IF;
  END LOOP;
END
$$;

-- Enforce non-bypassable Row-Level Security across all 10 workspace-scoped tables (5..14)
ALTER TABLE clusters ENABLE ROW LEVEL SECURITY;
ALTER TABLE clusters FORCE ROW LEVEL SECURITY;
CREATE POLICY clusters_ws_isolation ON clusters
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE nodes FORCE ROW LEVEL SECURITY;
CREATE POLICY nodes_ws_isolation ON nodes
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE node_metrics_raw ENABLE ROW LEVEL SECURITY;
ALTER TABLE node_metrics_raw FORCE ROW LEVEL SECURITY;
CREATE POLICY node_metrics_raw_ws_isolation ON node_metrics_raw
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE node_metrics_1m ENABLE ROW LEVEL SECURITY;
ALTER TABLE node_metrics_1m FORCE ROW LEVEL SECURITY;
CREATE POLICY node_metrics_1m_ws_isolation ON node_metrics_1m
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE alert_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_rules_ws_isolation ON alert_rules
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY incidents_ws_isolation ON incidents
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE backup_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY backup_policies_ws_isolation ON backup_policies
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE backup_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY backup_runs_ws_isolation ON backup_runs
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE automation_playbooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE automation_playbooks FORCE ROW LEVEL SECURITY;
CREATE POLICY automation_playbooks_ws_isolation ON automation_playbooks
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_ws_isolation ON audit_events
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

-- Least-privilege runtime DML grants for `app_user` (NOBYPASSRLS) + append-only `audit_events`
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT USAGE ON SCHEMA public TO app_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      workspaces,
      users,
      workspace_members,
      auth_sessions,
      clusters,
      nodes,
      node_metrics_raw,
      node_metrics_1m,
      alert_rules,
      incidents,
      backup_policies,
      backup_runs,
      automation_playbooks
    TO app_user;
    GRANT SELECT, INSERT ON audit_events TO app_user;
    REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;
    IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
      GRANT SELECT ON _sqlx_migrations TO app_user;
    END IF;
  END IF;
END
$$;
