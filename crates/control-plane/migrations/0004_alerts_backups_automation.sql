-- 9. alert_rules
CREATE TABLE alert_rules (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  metric_name     TEXT NOT NULL,
  operator        TEXT NOT NULL CHECK (operator IN ('gt', 'gte', 'lt', 'lte', 'eq')),
  threshold       DOUBLE PRECISION NOT NULL,
  window_secs     INTEGER NOT NULL DEFAULT 60 CHECK (window_secs > 0),
  severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  target_scope    JSONB NOT NULL DEFAULT '{}'::jsonb,
  notify_channels JSONB NOT NULL DEFAULT '[]'::jsonb,
  silenced_until  TIMESTAMPTZ,
  enabled         BOOLEAN NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_alert_rules_active ON alert_rules (workspace_id, enabled);

-- 10. incidents
CREATE TABLE incidents (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  rule_id         UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
  node_id         UUID REFERENCES nodes(id) ON DELETE SET NULL,
  fingerprint     TEXT NOT NULL,
  severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
  title           TEXT NOT NULL,
  summary         TEXT NOT NULL,
  acknowledged_by UUID REFERENCES users(id) ON DELETE SET NULL,
  opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at     TIMESTAMPTZ
);

CREATE UNIQUE INDEX idx_incidents_open_fp ON incidents (workspace_id, fingerprint)
  WHERE status <> 'resolved';
CREATE INDEX idx_incidents_feed ON incidents (workspace_id, status, opened_at DESC);

-- 11. backup_policies (Phase 1 drivers: postgres, volume_dir; scheduled via SKIP LOCKED)
CREATE TABLE backup_policies (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id           UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name              TEXT NOT NULL,
  driver            TEXT NOT NULL CHECK (driver IN ('postgres', 'volume_dir')),
  target_path_or_db TEXT NOT NULL,
  secret_ref        TEXT NOT NULL CHECK (secret_ref LIKE 'env:%'),
  x25519_public_key TEXT NOT NULL,
  dest_kind         TEXT NOT NULL CHECK (dest_kind IN ('s3_worm', 'local_nfs')),
  dest_uri          TEXT NOT NULL,
  cron_expr         TEXT NOT NULL,
  retention_count   INTEGER NOT NULL DEFAULT 14 CHECK (retention_count >= 1),
  enabled           BOOLEAN NOT NULL DEFAULT true,
  next_run_at       TIMESTAMPTZ NOT NULL,
  locked_until      TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_backup_policies_due ON backup_policies (next_run_at)
  WHERE enabled = true;

-- 12. backup_runs
CREATE TABLE backup_runs (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  policy_id          UUID NOT NULL REFERENCES backup_policies(id) ON DELETE CASCADE,
  node_id            UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  trigger_kind       TEXT NOT NULL CHECK (trigger_kind IN ('cron', 'manual', 'verify', 'restore')),
  status             TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
  artifact_uri       TEXT,
  sha256_manifest    TEXT,
  bytes_uncompressed BIGINT,
  bytes_compressed   BIGINT,
  error_message      TEXT,
  started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at        TIMESTAMPTZ
);

CREATE INDEX idx_backup_runs_policy ON backup_runs (workspace_id, policy_id, started_at DESC);

-- 13. automation_playbooks (Event-trigger -> compiled typed AgentCommand)
CREATE TABLE automation_playbooks (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name              TEXT NOT NULL,
  trigger_kind      TEXT NOT NULL CHECK (trigger_kind IN ('incident', 'node_offline', 'cron')),
  trigger_filter    JSONB NOT NULL DEFAULT '{}'::jsonb,
  compiled_command  JSONB NOT NULL,
  pre_approved      BOOLEAN NOT NULL DEFAULT false,
  enabled           BOOLEAN NOT NULL DEFAULT true,
  next_run_at       TIMESTAMPTZ,
  locked_until      TIMESTAMPTZ,
  last_triggered_at TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_playbooks_dispatch ON automation_playbooks (workspace_id, trigger_kind)
  WHERE enabled = true;
