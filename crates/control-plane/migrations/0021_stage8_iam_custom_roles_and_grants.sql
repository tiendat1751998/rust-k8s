-- 0021: Stage 8 Milestone 8.1 — Granular Custom IAM Roles & Resource-Scoped Grants
-- (`43 -> 46` logical PG16 tables, `34 -> 37` ENABLE + FORCE RLS tenant tables + `9` global tables).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Extend `workspace_members` with strict zero-trust `custom_policy_only` flag
-- =============================================================================

ALTER TABLE workspace_members
  ADD COLUMN IF NOT EXISTS custom_policy_only BOOLEAN NOT NULL DEFAULT false;

-- =============================================================================
-- 2. Custom Workspace IAM Roles (`iam_roles` — `FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS iam_roles (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  slug         TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$'),
  name         TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  description  TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 512),
  capabilities TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[] CHECK (cardinality(capabilities) <= 64),
  is_builtin   BOOLEAN NOT NULL DEFAULT false,
  created_by   UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, slug),
  UNIQUE (workspace_id, name)
);

CREATE INDEX IF NOT EXISTS idx_iam_roles_workspace
  ON iam_roles (workspace_id, created_at ASC, id ASC);

-- =============================================================================
-- 3. Member-to-Role Assignments (`iam_member_roles` — `FORCE` RLS + Composite Cross-Tenant FKs)
-- =============================================================================

CREATE TABLE IF NOT EXISTS iam_member_roles (
  workspace_id UUID NOT NULL,
  user_id      UUID NOT NULL,
  role_id      UUID NOT NULL,
  assigned_by  UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  assigned_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id, role_id),
  FOREIGN KEY (workspace_id, user_id)
    REFERENCES workspace_members(workspace_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, role_id)
    REFERENCES iam_roles(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_iam_member_roles_ws_role
  ON iam_member_roles (workspace_id, role_id);

-- =============================================================================
-- 4. Resource-Scoped Allow/Deny Grants (`iam_resource_grants` — `FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS iam_resource_grants (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id  UUID NOT NULL,
  user_id       UUID NOT NULL,
  capability    TEXT NOT NULL CHECK (char_length(btrim(capability)) BETWEEN 1 AND 64),
  resource_kind TEXT NOT NULL CHECK (resource_kind IN (
    '*', 'node', 'cluster', 'deploy_app', 'db_connection', 'git_provider', 'nginx_vhost', 'docker_stack'
  )),
  resource_id   TEXT NULL,
  effect        TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
  granted_by    UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (
    (resource_kind = '*' AND resource_id IS NULL)
    OR (
      resource_kind <> '*'
      AND (resource_id IS NULL OR char_length(btrim(resource_id)) BETWEEN 1 AND 256)
    )
  ),
  UNIQUE NULLS NOT DISTINCT (workspace_id, user_id, capability, resource_kind, resource_id, effect),
  FOREIGN KEY (workspace_id, user_id)
    REFERENCES workspace_members(workspace_id, user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_iam_resource_grants_ws_user
  ON iam_resource_grants (workspace_id, user_id, capability);

-- =============================================================================
-- 5. Strict Non-Bypassable Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

DO $$
DECLARE
  tbl TEXT;
  pol TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['iam_roles', 'iam_member_roles', 'iam_resource_grants']
  LOOP
    pol := tbl || '_ws_isolation';
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    IF NOT EXISTS (
      SELECT 1
      FROM pg_policies
      WHERE schemaname = current_schema()
        AND tablename = tbl
        AND policyname = pol
    ) THEN
      EXECUTE format(
        'CREATE POLICY %I ON %I '
        'USING (workspace_id = (SELECT NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid)) '
        'WITH CHECK (workspace_id = (SELECT NULLIF(current_setting(''app.workspace_id'', true), '''')::uuid))',
        pol,
        tbl
      );
    END IF;
  END LOOP;
END
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE
      ON iam_roles, iam_member_roles, iam_resource_grants
      TO app_user;
  END IF;
END
$$;
