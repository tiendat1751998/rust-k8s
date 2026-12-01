-- 0010: Stage 3 M2 Docker Compose Stacks and Private Container Registries (24 -> 26 PG16 tables)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Persistent Docker Stack Specifications & Desired-State Tracking
-- =============================================================================

CREATE TABLE IF NOT EXISTS docker_stacks (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id            UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name               TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 63),
  compose_yaml       TEXT NOT NULL CHECK (octet_length(compose_yaml) <= 262144),
  normalized_spec    JSONB NOT NULL,
  spec_sha256        TEXT NOT NULL CHECK (char_length(spec_sha256) = 64),
  status             TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'reconciling', 'running', 'degraded', 'failed', 'stopped', 'removed')),
  services_count     INTEGER NOT NULL DEFAULT 0 CHECK (services_count BETWEEN 0 AND 32),
  last_error         TEXT,
  last_reconciled_at TIMESTAMPTZ,
  locked_until       TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, node_id, name)
);

CREATE INDEX IF NOT EXISTS idx_docker_stacks_ws_node_updated
  ON docker_stacks (workspace_id, node_id, updated_at DESC);

-- =============================================================================
-- 2. Encrypted Private Container Registries (EnvelopeCipher v2)
-- =============================================================================

CREATE TABLE IF NOT EXISTS container_registries (
  id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id            UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  server_address          TEXT NOT NULL CHECK (char_length(btrim(server_address)) BETWEEN 1 AND 255),
  username                TEXT CHECK (username IS NULL OR char_length(btrim(username)) BETWEEN 1 AND 255),
  credentials_enc         BYTEA,
  credentials_key_version SMALLINT NOT NULL DEFAULT 1,
  tls_verify              BOOLEAN NOT NULL DEFAULT true,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);

CREATE INDEX IF NOT EXISTS idx_container_registries_ws_created
  ON container_registries (workspace_id, created_at DESC);

-- =============================================================================
-- 3. Strict Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

DO $$
DECLARE
  tbl TEXT;
  pol TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['docker_stacks', 'container_registries'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    pol := tbl || '_ws_isolation';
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
    GRANT SELECT, INSERT, UPDATE, DELETE ON docker_stacks, container_registries TO app_user;
  END IF;
END
$$;
