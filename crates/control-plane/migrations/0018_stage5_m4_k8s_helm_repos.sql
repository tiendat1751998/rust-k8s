-- 0018: Stage 5 M4 Helm Chart Repositories (`37 -> 38` PG16 tables, `28 -> 29` FORCE-RLS)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Workspace-Isolated Helm Repositories (EnvelopeCipher v2 Auth + Optional CA)
-- =============================================================================

CREATE TABLE IF NOT EXISTS helm_repositories (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id      UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name              TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  url               TEXT NOT NULL CHECK (char_length(btrim(url)) BETWEEN 1 AND 1024),
  auth_kind         TEXT NOT NULL DEFAULT 'none'
    CHECK (auth_kind IN ('none', 'basic', 'bearer')),
  username          TEXT CHECK (username IS NULL OR char_length(btrim(username)) BETWEEN 1 AND 255),
  auth_enc          BYTEA,
  auth_key_version  SMALLINT NOT NULL DEFAULT 1 CHECK (auth_key_version >= 1),
  ca_cert_pem       TEXT CHECK (ca_cert_pem IS NULL OR octet_length(ca_cert_pem) <= 65536),
  last_synced_at    TIMESTAMPTZ,
  last_sync_status  TEXT CHECK (last_sync_status IS NULL OR last_sync_status IN ('ok', 'error')),
  last_sync_error   TEXT CHECK (last_sync_error IS NULL OR char_length(last_sync_error) <= 1024),
  charts_count      INTEGER NOT NULL DEFAULT 0 CHECK (charts_count >= 0),
  index_etag        TEXT CHECK (index_etag IS NULL OR char_length(index_etag) <= 256),
  index_sha256      TEXT CHECK (index_sha256 IS NULL OR char_length(index_sha256) = 64),
  created_by        UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name),
  CONSTRAINT helm_repositories_auth_consistency_chk CHECK (
    (auth_kind = 'none' AND username IS NULL AND auth_enc IS NULL)
    OR (auth_kind = 'basic' AND username IS NOT NULL AND auth_enc IS NOT NULL)
    OR (auth_kind = 'bearer' AND username IS NULL AND auth_enc IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_helm_repositories_ws_created
  ON helm_repositories (workspace_id, created_at DESC, id DESC);

-- =============================================================================
-- 2. Strict Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

DO $$
DECLARE
  tbl TEXT := 'helm_repositories';
  pol TEXT := 'helm_repositories_ws_isolation';
BEGIN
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
END
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON helm_repositories TO app_user;
  END IF;
END
$$;
