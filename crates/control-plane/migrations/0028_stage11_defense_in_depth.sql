-- 0028: Stage 11 Defense-in-Depth — UA-Bound Refresh Sessions, IP Metadata & Vault Rotation Metadata.
-- Forward-only, column-only & index-only migration preserving exact `51` logical PG16 tables
-- (`42` `ENABLE+FORCE` RLS tenant tables + `9` global non-RLS tables).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. UA-Bound & IP-Tracked Refresh Sessions (`auth_sessions`, global non-RLS)
-- =============================================================================

ALTER TABLE auth_sessions
  ADD COLUMN IF NOT EXISTS user_agent_hash TEXT NULL
    CHECK (user_agent_hash IS NULL OR char_length(user_agent_hash) = 64),
  ADD COLUMN IF NOT EXISTS user_agent_hint TEXT NULL
    CHECK (user_agent_hint IS NULL OR char_length(user_agent_hint) <= 128),
  ADD COLUMN IF NOT EXISTS created_ip INET NULL,
  ADD COLUMN IF NOT EXISTS last_ip INET NULL;

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_active_refresh
  ON auth_sessions (user_id, created_at ASC, id ASC)
  WHERE token_kind = 'refresh' AND revoked_at IS NULL;

-- =============================================================================
-- 2. In-Place Vault Secret Rotation Metadata (`vault_secrets`, `FORCE` RLS #42)
-- =============================================================================

ALTER TABLE vault_secrets
  ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMPTZ NULL,
  ADD COLUMN IF NOT EXISTS rotated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL;
