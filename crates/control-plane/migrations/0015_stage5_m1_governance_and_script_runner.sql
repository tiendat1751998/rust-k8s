-- 0015: Stage 5 M1 Flexible Governance (`solo_devops` vs `team_four_eyes`), Host Capabilities, and Multi-Host Script Runner (`33 -> 36` tables, `24 -> 27` FORCE-RLS tables)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Workspace Governance Mode & Host Capability Flags
-- =============================================================================

ALTER TABLE workspaces
  ADD COLUMN governance_mode TEXT NOT NULL DEFAULT 'team_four_eyes'
    CHECK (governance_mode IN ('solo_devops', 'team_four_eyes'));

ALTER TABLE nodes
  ADD COLUMN script_runner_enabled BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN file_manager_enabled  BOOLEAN NOT NULL DEFAULT false;

-- =============================================================================
-- 2. Reusable Multi-Host Script Templates (`FORCE` RLS)
-- =============================================================================

CREATE TABLE script_templates (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name         TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  description  TEXT CHECK (description IS NULL OR char_length(description) <= 500),
  shell        TEXT NOT NULL DEFAULT 'sh' CHECK (shell IN ('sh', 'bash')),
  script_body  TEXT NOT NULL CHECK (char_length(script_body) BETWEEN 1 AND 65536),
  timeout_secs SMALLINT NOT NULL DEFAULT 60 CHECK (timeout_secs BETWEEN 1 AND 300),
  working_dir  TEXT CHECK (working_dir IS NULL OR char_length(working_dir) BETWEEN 1 AND 4096),
  created_by   UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);

CREATE INDEX idx_script_templates_ws_updated
  ON script_templates (workspace_id, updated_at DESC, id DESC);

-- =============================================================================
-- 3. Immutable Multi-Host Script Run History (`FORCE` RLS, no DELETE/TRUNCATE for app_user)
-- =============================================================================

CREATE TABLE script_runs (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  template_id      UUID REFERENCES script_templates(id) ON DELETE SET NULL,
  name             TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 160),
  shell            TEXT NOT NULL CHECK (shell IN ('sh', 'bash')),
  script_sha256    TEXT NOT NULL CHECK (char_length(script_sha256) = 64),
  script_body      TEXT NOT NULL CHECK (char_length(script_body) BETWEEN 1 AND 65536),
  timeout_secs     SMALLINT NOT NULL CHECK (timeout_secs BETWEEN 1 AND 300),
  working_dir      TEXT CHECK (working_dir IS NULL OR char_length(working_dir) BETWEEN 1 AND 4096),
  status           TEXT NOT NULL DEFAULT 'running'
    CHECK (status IN ('running', 'succeeded', 'partial_failure', 'failed', 'cancelled')),
  target_count     INTEGER NOT NULL CHECK (target_count BETWEEN 1 AND 200),
  succeeded_count  INTEGER NOT NULL DEFAULT 0 CHECK (succeeded_count >= 0),
  failed_count     INTEGER NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
  owner_replica_id UUID NOT NULL,
  triggered_by     UUID REFERENCES users(id) ON DELETE SET NULL,
  started_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at      TIMESTAMPTZ
);

CREATE INDEX idx_script_runs_ws_started
  ON script_runs (workspace_id, started_at DESC, id DESC);

CREATE INDEX idx_script_runs_running_stale
  ON script_runs (workspace_id, started_at)
  WHERE status IN ('running', 'cancelled');

CREATE TABLE script_run_targets (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id           UUID NOT NULL REFERENCES script_runs(id) ON DELETE CASCADE,
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id          UUID REFERENCES nodes(id) ON DELETE SET NULL,
  hostname         TEXT NOT NULL CHECK (char_length(hostname) BETWEEN 1 AND 255),
  status           TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'timed_out', 'cancelled', 'unreachable')),
  exit_code        INTEGER,
  stdout_text      TEXT NOT NULL DEFAULT '',
  stderr_text      TEXT NOT NULL DEFAULT '',
  stdout_truncated BOOLEAN NOT NULL DEFAULT false,
  stderr_truncated BOOLEAN NOT NULL DEFAULT false,
  duration_ms      BIGINT,
  error_message    TEXT,
  started_at       TIMESTAMPTZ,
  finished_at      TIMESTAMPTZ,
  UNIQUE (run_id, node_id)
);

CREATE INDEX idx_script_run_targets_run
  ON script_run_targets (workspace_id, run_id, hostname ASC, id ASC);

CREATE INDEX idx_script_run_targets_node
  ON script_run_targets (workspace_id, node_id)
  WHERE node_id IS NOT NULL;

-- =============================================================================
-- 4. Strict Non-Bypassable Workspace Row-Level Security & Least-Privilege `app_user` Grants
-- =============================================================================

ALTER TABLE script_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE script_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY script_templates_ws_isolation ON script_templates
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE script_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE script_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY script_runs_ws_isolation ON script_runs
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE script_run_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE script_run_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY script_run_targets_ws_isolation ON script_run_targets
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON script_templates TO app_user;
    GRANT SELECT, INSERT, UPDATE ON script_runs, script_run_targets TO app_user;
    REVOKE DELETE, TRUNCATE ON script_runs, script_run_targets FROM app_user;
  END IF;
END $$;
