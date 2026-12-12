-- 0022: Stage 8 Milestone 8.2 — Git Providers, Repo Bindings & Webhook Deliveries
-- (`46 -> 48` logical PG16 tables, `37 -> 39` ENABLE + FORCE RLS tenant tables + `9` global tables).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Prerequisite Composite Uniqueness on `deploy_apps` & `deploy_releases`
-- =============================================================================

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'uq_deploy_apps_ws_id'
      AND conrelid = 'deploy_apps'::regclass
  ) THEN
    ALTER TABLE deploy_apps
      ADD CONSTRAINT uq_deploy_apps_ws_id UNIQUE (workspace_id, id);
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'uq_deploy_releases_ws_id'
      AND conrelid = 'deploy_releases'::regclass
  ) THEN
    ALTER TABLE deploy_releases
      ADD CONSTRAINT uq_deploy_releases_ws_id UNIQUE (workspace_id, id);
  END IF;
END
$$;

-- =============================================================================
-- 2. Workspace Git Providers (`git_providers` — `FORCE` RLS, Envelope Encrypted)
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_providers (
  id                         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id               UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name                       TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
  provider_kind              TEXT NOT NULL CHECK (provider_kind IN ('github', 'gitlab', 'gitea')),
  api_base_url               TEXT NOT NULL CHECK (char_length(btrim(api_base_url)) BETWEEN 1 AND 2048),
  auth_token_ciphertext      BYTEA NOT NULL,
  auth_token_key_version     SMALLINT NOT NULL DEFAULT 1 CHECK (auth_token_key_version >= 1),
  webhook_secret_ciphertext  BYTEA NOT NULL,
  webhook_secret_key_version SMALLINT NOT NULL DEFAULT 1 CHECK (webhook_secret_key_version >= 1),
  account_login              TEXT NULL
    CHECK (account_login IS NULL OR char_length(btrim(account_login)) BETWEEN 1 AND 256),
  last_verified_at           TIMESTAMPTZ NULL,
  last_error                 TEXT NULL CHECK (last_error IS NULL OR char_length(last_error) <= 2048),
  created_by                 UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name),
  UNIQUE (workspace_id, id)
);

CREATE INDEX IF NOT EXISTS idx_git_providers_ws_created
  ON git_providers (workspace_id, created_at DESC, id DESC);

-- =============================================================================
-- 3. Additive `deploy_apps` Provider Binding + PG16 Column-Scoped Composite FK
-- =============================================================================

ALTER TABLE deploy_apps
  ADD COLUMN IF NOT EXISTS git_provider_id UUID NULL,
  ADD COLUMN IF NOT EXISTS repo_full_name TEXT NULL
    CHECK (repo_full_name IS NULL OR char_length(btrim(repo_full_name)) BETWEEN 1 AND 256);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'fk_deploy_apps_ws_git_provider'
      AND conrelid = 'deploy_apps'::regclass
  ) THEN
    ALTER TABLE deploy_apps
      ADD CONSTRAINT fk_deploy_apps_ws_git_provider
      FOREIGN KEY (workspace_id, git_provider_id)
      REFERENCES git_providers(workspace_id, id)
      ON DELETE SET NULL (git_provider_id);
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_deploy_apps_ws_git_provider
  ON deploy_apps (workspace_id, git_provider_id, lower(repo_full_name), branch)
  WHERE git_provider_id IS NOT NULL;

-- =============================================================================
-- 4. Signed Inbound Webhook Deliveries Ledger (`git_webhook_deliveries` — `FORCE` RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS git_webhook_deliveries (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id         UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider_id          UUID NOT NULL,
  external_delivery_id TEXT NULL
    CHECK (external_delivery_id IS NULL OR char_length(btrim(external_delivery_id)) BETWEEN 1 AND 128),
  event_kind           TEXT NOT NULL CHECK (char_length(btrim(event_kind)) BETWEEN 1 AND 64),
  repo_full_name       TEXT NULL
    CHECK (repo_full_name IS NULL OR char_length(btrim(repo_full_name)) BETWEEN 1 AND 256),
  ref_name             TEXT NULL
    CHECK (ref_name IS NULL OR char_length(btrim(ref_name)) BETWEEN 1 AND 256),
  commit_sha           TEXT NULL
    CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-fA-F]{40}$'),
  actor_login          TEXT NULL
    CHECK (actor_login IS NULL OR char_length(btrim(actor_login)) BETWEEN 1 AND 128),
  signature_valid      BOOLEAN NOT NULL DEFAULT false,
  linked_deploy_app_id UUID NULL,
  linked_release_id    UUID NULL,
  status               TEXT NOT NULL CHECK (status IN (
    'received', 'matched', 'deploy_queued', 'approval_pending', 'ignored', 'duplicate', 'failed'
  )),
  payload_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb
    CHECK (octet_length(payload_summary_json::text) <= 16384),
  received_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (workspace_id, provider_id)
    REFERENCES git_providers(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, linked_deploy_app_id)
    REFERENCES deploy_apps(workspace_id, id) ON DELETE SET NULL (linked_deploy_app_id),
  FOREIGN KEY (workspace_id, linked_release_id)
    REFERENCES deploy_releases(workspace_id, id) ON DELETE SET NULL (linked_release_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_git_webhook_deliveries_dedup
  ON git_webhook_deliveries (workspace_id, provider_id, external_delivery_id)
  WHERE external_delivery_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_git_webhook_deliveries_ws_received
  ON git_webhook_deliveries (workspace_id, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_git_webhook_deliveries_ws_provider
  ON git_webhook_deliveries (workspace_id, provider_id, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_git_webhook_deliveries_ws_app
  ON git_webhook_deliveries (workspace_id, linked_deploy_app_id, received_at DESC, id DESC)
  WHERE linked_deploy_app_id IS NOT NULL;

-- =============================================================================
-- 5. Strict Non-Bypassable Workspace Row-Level Security & `app_user` Grants
-- =============================================================================

DO $$
DECLARE
  tbl TEXT;
  pol TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['git_providers', 'git_webhook_deliveries']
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
      ON git_providers, git_webhook_deliveries
      TO app_user;
  END IF;
END
$$;
