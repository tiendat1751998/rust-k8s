-- 0019: Stage 5 M5 Coolify Git-to-Deploy CI/CD & Quick PG/Redis DB Ops (`38 -> 42` tables, `29 -> 33` FORCE-RLS)
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Coolify-Style Git-to-Deploy Applications (`FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS deploy_apps (
  id                         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id               UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name                       TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  slug                       TEXT NOT NULL
    CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,47}$' AND right(slug, 1) ~ '^[a-z0-9]$'),
  build_kind                 TEXT NOT NULL
    CHECK (build_kind IN ('dockerfile', 'compose', 'k8s_manifest')),
  node_id                    UUID REFERENCES nodes(id) ON DELETE CASCADE,
  cluster_id                 UUID REFERENCES clusters(id) ON DELETE CASCADE,
  k8s_namespace              TEXT
    CHECK (k8s_namespace IS NULL OR char_length(btrim(k8s_namespace)) BETWEEN 1 AND 63),
  repo_url                   TEXT NOT NULL CHECK (char_length(btrim(repo_url)) BETWEEN 1 AND 2048),
  branch                     TEXT NOT NULL DEFAULT 'main'
    CHECK (char_length(btrim(branch)) BETWEEN 1 AND 128),
  git_username               TEXT
    CHECK (git_username IS NULL OR char_length(btrim(git_username)) BETWEEN 1 AND 256),
  dockerfile_path            TEXT
    CHECK (dockerfile_path IS NULL OR char_length(btrim(dockerfile_path)) BETWEEN 1 AND 512),
  compose_path               TEXT
    CHECK (compose_path IS NULL OR char_length(btrim(compose_path)) BETWEEN 1 AND 512),
  manifest_path              TEXT
    CHECK (manifest_path IS NULL OR char_length(btrim(manifest_path)) BETWEEN 1 AND 512),
  build_context_dir          TEXT NOT NULL DEFAULT '.'
    CHECK (char_length(btrim(build_context_dir)) BETWEEN 1 AND 512),
  target_port                INTEGER CHECK (target_port IS NULL OR target_port BETWEEN 1 AND 65535),
  host_port                  INTEGER CHECK (host_port IS NULL OR host_port BETWEEN 1 AND 65535),
  public_domain              TEXT
    CHECK (public_domain IS NULL OR char_length(btrim(public_domain)) BETWEEN 1 AND 253),
  allow_bind_mounts          BOOLEAN NOT NULL DEFAULT false,
  auto_deploy                BOOLEAN NOT NULL DEFAULT false,
  require_approval           BOOLEAN NOT NULL DEFAULT false,
  deploy_token_enc           BYTEA,
  deploy_token_key_version   SMALLINT NOT NULL DEFAULT 1 CHECK (deploy_token_key_version >= 1),
  webhook_secret_enc         BYTEA NOT NULL,
  webhook_secret_key_version SMALLINT NOT NULL DEFAULT 1 CHECK (webhook_secret_key_version >= 1),
  active_release_id          UUID,
  last_status                TEXT NOT NULL DEFAULT 'idle'
    CHECK (last_status IN ('idle', 'queued', 'building', 'deploying', 'succeeded', 'failed', 'rolled_back')),
  last_commit_sha            TEXT
    CHECK (last_commit_sha IS NULL OR last_commit_sha ~ '^[0-9a-fA-F]{40}$'),
  last_deployed_at           TIMESTAMPTZ,
  last_webhook_at            TIMESTAMPTZ,
  created_by                 UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, slug),
  UNIQUE (workspace_id, name),
  CONSTRAINT deploy_apps_ports_chk CHECK (host_port IS NULL OR target_port IS NOT NULL),
  CONSTRAINT deploy_apps_target_mode_chk CHECK (
    (
      build_kind IN ('dockerfile', 'compose')
      AND node_id IS NOT NULL
      AND cluster_id IS NULL
      AND k8s_namespace IS NULL
    )
    OR (
      build_kind = 'k8s_manifest'
      AND cluster_id IS NOT NULL
      AND k8s_namespace IS NOT NULL
      AND manifest_path IS NOT NULL
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_deploy_apps_ws_created
  ON deploy_apps (workspace_id, created_at DESC, id DESC);

-- =============================================================================
-- 2. Encrypted Deploy App Environment Variables (`EnvelopeCipher` v2, `FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS deploy_env_vars (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  app_id       UUID NOT NULL REFERENCES deploy_apps(id) ON DELETE CASCADE,
  env_key      TEXT NOT NULL CHECK (char_length(btrim(env_key)) BETWEEN 1 AND 256),
  value_enc    BYTEA NOT NULL,
  key_version  SMALLINT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
  is_secret    BOOLEAN NOT NULL DEFAULT true,
  is_build_arg BOOLEAN NOT NULL DEFAULT false,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (app_id, env_key),
  CONSTRAINT deploy_env_vars_no_secret_build_arg_chk CHECK (NOT (is_secret AND is_build_arg))
);

CREATE INDEX IF NOT EXISTS idx_deploy_env_vars_ws_app
  ON deploy_env_vars (workspace_id, app_id, env_key);

-- =============================================================================
-- 3. Immutable Deploy Release Ledger (`FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS deploy_releases (
  id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id             UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  app_id                   UUID NOT NULL REFERENCES deploy_apps(id) ON DELETE CASCADE,
  release_number           INTEGER NOT NULL CHECK (release_number >= 1),
  trigger_kind             TEXT NOT NULL CHECK (trigger_kind IN ('manual', 'webhook', 'rollback')),
  status                   TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued', 'building', 'deploying', 'succeeded', 'failed', 'rolled_back')),
  branch                   TEXT NOT NULL CHECK (char_length(btrim(branch)) BETWEEN 1 AND 128),
  commit_sha               TEXT CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-fA-F]{40}$'),
  image_tag                TEXT
    CHECK (image_tag IS NULL OR char_length(btrim(image_tag)) BETWEEN 1 AND 256),
  rollback_from_release_id UUID REFERENCES deploy_releases(id) ON DELETE SET NULL,
  build_log                TEXT NOT NULL DEFAULT '' CHECK (octet_length(build_log) <= 262144),
  log_truncated            BOOLEAN NOT NULL DEFAULT false,
  error_message            TEXT CHECK (error_message IS NULL OR char_length(error_message) <= 4096),
  duration_ms              BIGINT CHECK (duration_ms IS NULL OR duration_ms >= 0),
  triggered_by             UUID REFERENCES users(id) ON DELETE SET NULL,
  started_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at              TIMESTAMPTZ,
  UNIQUE (app_id, release_number)
);

CREATE INDEX IF NOT EXISTS idx_deploy_releases_ws_app_rel
  ON deploy_releases (workspace_id, app_id, release_number DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_deploy_releases_active_stale
  ON deploy_releases (workspace_id, started_at ASC)
  WHERE status IN ('queued', 'building', 'deploying');

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'fk_deploy_apps_active_release'
      AND conrelid = 'deploy_apps'::regclass
  ) THEN
    ALTER TABLE deploy_apps
      ADD CONSTRAINT fk_deploy_apps_active_release
      FOREIGN KEY (active_release_id) REFERENCES deploy_releases(id) ON DELETE SET NULL;
  END IF;
END
$$;

-- =============================================================================
-- 4. Quick PostgreSQL & Redis Read-Only DB Connections (`FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS db_connections (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id              UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name                 TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  db_engine            TEXT NOT NULL CHECK (db_engine IN ('postgres', 'redis')),
  access_mode          TEXT NOT NULL CHECK (access_mode IN ('docker_container', 'host_tcp')),
  container_name       TEXT
    CHECK (container_name IS NULL OR char_length(btrim(container_name)) BETWEEN 1 AND 128),
  host                 TEXT NOT NULL DEFAULT '127.0.0.1'
    CHECK (char_length(btrim(host)) BETWEEN 1 AND 255),
  port                 INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  database_name        TEXT
    CHECK (database_name IS NULL OR char_length(btrim(database_name)) BETWEEN 1 AND 128),
  username             TEXT
    CHECK (username IS NULL OR char_length(btrim(username)) BETWEEN 1 AND 128),
  password_enc         BYTEA,
  password_key_version SMALLINT NOT NULL DEFAULT 1 CHECK (password_key_version >= 1),
  tls_mode             TEXT NOT NULL DEFAULT 'prefer'
    CHECK (tls_mode IN ('disable', 'prefer', 'require', 'verify_ca', 'verify_full', 'tls')),
  read_only_only       BOOLEAN NOT NULL DEFAULT true CHECK (read_only_only = true),
  last_inspected_at    TIMESTAMPTZ,
  last_status          TEXT NOT NULL DEFAULT 'unknown'
    CHECK (last_status IN ('healthy', 'unreachable', 'unknown')),
  last_error           TEXT CHECK (last_error IS NULL OR char_length(last_error) <= 2048),
  created_by           UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name),
  CONSTRAINT db_connections_access_mode_chk CHECK (
    (access_mode = 'docker_container' AND container_name IS NOT NULL)
    OR (access_mode = 'host_tcp' AND container_name IS NULL)
  ),
  CONSTRAINT db_connections_engine_tls_chk CHECK (
    (db_engine = 'postgres' AND tls_mode IN ('disable', 'prefer', 'require', 'verify_ca', 'verify_full'))
    OR (db_engine = 'redis' AND tls_mode IN ('disable', 'prefer', 'require', 'verify_ca', 'verify_full', 'tls'))
  )
);

CREATE INDEX IF NOT EXISTS idx_db_connections_ws_created
  ON db_connections (workspace_id, created_at DESC, id DESC);

-- =============================================================================
-- 5. Strict Non-Bypassable Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

DO $$
DECLARE
  tbl TEXT;
  pol TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['deploy_apps', 'deploy_env_vars', 'deploy_releases', 'db_connections'] LOOP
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
    GRANT SELECT, INSERT, UPDATE, DELETE
      ON deploy_apps, deploy_env_vars, deploy_releases, db_connections
      TO app_user;
  END IF;
END
$$;
