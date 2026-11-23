-- 1. workspaces (seeded default enables zero-config Single-Org AND zero-migration Multi-Tenant)
CREATE TABLE workspaces (
  id         UUID PRIMARY KEY,
  slug       TEXT NOT NULL UNIQUE,
  name       TEXT NOT NULL,
  settings   JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO workspaces (id, slug, name)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'Default Workspace')
ON CONFLICT (id) DO NOTHING;

-- 2. users
CREATE TABLE users (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email               TEXT NOT NULL UNIQUE,
  display_name        TEXT NOT NULL,
  password_hash       TEXT NOT NULL,
  totp_secret_enc     BYTEA,
  totp_enabled        BOOLEAN NOT NULL DEFAULT false,
  totp_last_step      BIGINT,
  recovery_codes_hash JSONB NOT NULL DEFAULT '[]'::jsonb,
  is_superadmin       BOOLEAN NOT NULL DEFAULT false,
  is_active           BOOLEAN NOT NULL DEFAULT true,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. workspace_members
CREATE TABLE workspace_members (
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role         TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id)
);

CREATE INDEX idx_workspace_members_user ON workspace_members (user_id);

-- 4. auth_sessions (refresh tokens, step-up TOTP timestamp, and scoped API keys)
CREATE TABLE auth_sessions (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_kind       TEXT NOT NULL CHECK (token_kind IN ('refresh', 'api_key')),
  token_hash       TEXT NOT NULL UNIQUE,
  label            TEXT,
  totp_verified_at TIMESTAMPTZ,
  expires_at       TIMESTAMPTZ NOT NULL,
  revoked_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_auth_sessions_active ON auth_sessions (user_id, expires_at)
  WHERE revoked_at IS NULL;
