-- 0016: Stage 5 M2 Linux System Ops host capability & immutable Nginx revision history (`36 -> 37` tables, `27 -> 28` FORCE-RLS tables)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Host SysOps Capability Flag (persisted from TunnelHeartbeat)
-- =============================================================================

ALTER TABLE nodes
  ADD COLUMN sysops_enabled BOOLEAN NOT NULL DEFAULT false;

-- =============================================================================
-- 2. Immutable Nginx Virtual Host Revision Ledger (`FORCE` RLS, append-only for `app_user`)
-- =============================================================================

CREATE TABLE host_nginx_revisions (
  id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id              UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id                   UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  layout                    TEXT NOT NULL CHECK (layout IN ('sites_available', 'conf_d')),
  vhost_name                TEXT NOT NULL CHECK (char_length(vhost_name) BETWEEN 1 AND 128),
  revision_num              INT NOT NULL CHECK (revision_num >= 1),
  change_kind               TEXT NOT NULL CHECK (change_kind IN ('apply', 'rollback', 'delete', 'snapshot')),
  enabled                   BOOLEAN NOT NULL,
  content_utf8              TEXT NOT NULL CHECK (octet_length(content_utf8) <= 262144),
  content_sha256            TEXT NOT NULL CHECK (char_length(content_sha256) = 64),
  actor_user_id             UUID REFERENCES users(id) ON DELETE SET NULL,
  restored_from_revision_id UUID REFERENCES host_nginx_revisions(id) ON DELETE SET NULL,
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, node_id, layout, vhost_name, revision_num)
);

CREATE INDEX idx_host_nginx_revisions_lookup
  ON host_nginx_revisions (workspace_id, node_id, layout, vhost_name, revision_num DESC);

CREATE INDEX idx_host_nginx_revisions_node_created
  ON host_nginx_revisions (workspace_id, node_id, created_at DESC, revision_num DESC);

-- =============================================================================
-- 3. Strict Non-Bypassable Workspace Row-Level Security & Append-Only `app_user` Grants
-- =============================================================================

ALTER TABLE host_nginx_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE host_nginx_revisions FORCE ROW LEVEL SECURITY;
CREATE POLICY host_nginx_revisions_ws_isolation ON host_nginx_revisions
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT ON host_nginx_revisions TO app_user;
    REVOKE UPDATE, DELETE, TRUNCATE ON host_nginx_revisions FROM app_user;
  END IF;
END $$;
