-- 0006: Multi-AZ HA coordination, Zero-Trust Identity/OIDC/RBAC/4-Eyes, mTLS PKI/CRL, EKS STS, Audit Hash-Chain & S3 WORM Archival
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Multi-AZ HA Coordination
-- =============================================================================

CREATE TABLE IF NOT EXISTS control_plane_replicas (
  replica_id   UUID PRIMARY KEY,
  internal_url TEXT NOT NULL,
  draining     BOOLEAN NOT NULL DEFAULT false,
  heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE SEQUENCE IF NOT EXISTS tunnel_generation_seq START 1;

-- Internal-mesh HA routing table (intentionally no RLS: background replica heartbeat/fencing
-- queries all replicas across workspaces as `app_user`, while tenant paths filter `workspace_id`).
CREATE UNLOGGED TABLE IF NOT EXISTS node_tunnel_routes (
  node_id            UUID PRIMARY KEY,
  workspace_id       UUID NOT NULL,
  replica_id         UUID NOT NULL REFERENCES control_plane_replicas(replica_id) ON DELETE CASCADE,
  internal_url       TEXT NOT NULL,
  generation         BIGINT NOT NULL,
  rtt_ms             INT,
  dropped_logs_total BIGINT NOT NULL DEFAULT 0,
  host_shell_enabled BOOLEAN NOT NULL DEFAULT false,
  docker_available   BOOLEAN NOT NULL DEFAULT false,
  swarm_active       BOOLEAN NOT NULL DEFAULT false,
  connected_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  heartbeat_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_node_tunnel_routes_ws_hb
  ON node_tunnel_routes (workspace_id, heartbeat_at);

CREATE UNLOGGED TABLE IF NOT EXISTS ephemeral_tokens (
  token_hash BYTEA PRIMARY KEY,
  kind       TEXT NOT NULL,
  payload    JSONB NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ephemeral_tokens_expires
  ON ephemeral_tokens (expires_at);

CREATE UNLOGGED TABLE IF NOT EXISTS auth_rate_limits (
  bucket_key   TEXT PRIMARY KEY,
  window_start TIMESTAMPTZ NOT NULL,
  hit_count    INT NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_window
  ON auth_rate_limits (window_start);

-- =============================================================================
-- 2. Zero-Trust Identity, OIDC SSO, Scoped RBAC, Invitations & 4-Eyes Approvals
-- =============================================================================

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS failed_login_count INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS locked_until       TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS totp_key_version   SMALLINT NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS user_identities (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  issuer     TEXT NOT NULL,
  subject    TEXT NOT NULL,
  email      TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (issuer, subject)
);

CREATE INDEX IF NOT EXISTS idx_user_identities_user
  ON user_identities (user_id);

ALTER TABLE auth_sessions
  ADD COLUMN IF NOT EXISTS max_role      TEXT CHECK (max_role IS NULL OR max_role IN ('admin', 'operator', 'viewer')),
  ADD COLUMN IF NOT EXISTS allowed_cidrs INET[],
  ADD COLUMN IF NOT EXISTS last_used_at  TIMESTAMPTZ;

ALTER TABLE workspace_members
  ADD COLUMN IF NOT EXISTS allowed_namespaces  TEXT[],
  ADD COLUMN IF NOT EXISTS allowed_cluster_ids UUID[];

CREATE TABLE IF NOT EXISTS workspace_invitations (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  email        TEXT NOT NULL,
  role         TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  token_hash   BYTEA NOT NULL UNIQUE,
  invited_by   UUID NOT NULL REFERENCES users(id),
  expires_at   TIMESTAMPTZ NOT NULL,
  accepted_at  TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_workspace_invitations_ws
  ON workspace_invitations (workspace_id, expires_at)
  WHERE accepted_at IS NULL;

CREATE TABLE IF NOT EXISTS change_requests (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  action_kind    TEXT NOT NULL,
  target_id      TEXT NOT NULL,
  payload_sha256 BYTEA NOT NULL,
  requested_by   UUID NOT NULL REFERENCES users(id),
  approved_by    UUID REFERENCES users(id),
  status         TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'rejected', 'consumed', 'expired')),
  reason         TEXT,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at     TIMESTAMPTZ,
  expires_at     TIMESTAMPTZ NOT NULL,
  CHECK (approved_by IS NULL OR approved_by <> requested_by)
);

CREATE INDEX IF NOT EXISTS idx_change_requests_ws_status
  ON change_requests (workspace_id, status, created_at DESC);

-- =============================================================================
-- 3. mTLS Agent PKI/CRL, Node Shell Approval, EKS STS, Audit Chain & Archival
-- =============================================================================

CREATE TABLE IF NOT EXISTS enroll_tokens (
  token_hash   BYTEA PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_name    TEXT,
  created_by   UUID NOT NULL REFERENCES users(id),
  expires_at   TIMESTAMPTZ NOT NULL,
  used_at      TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_enroll_tokens_ws_expires
  ON enroll_tokens (workspace_id, expires_at)
  WHERE used_at IS NULL;

-- Handshake extracts `workspace_id` from the peer cert's `spiffe_id` SAN URI (mirroring
-- `k8sa_<workspace_uuid>_...` in `tokens.rs`) before entering `WorkspaceTx` (`app.workspace_id`)
-- to query `node_certificates` for CRL/validity checks under strict FORCE RLS.
CREATE TABLE IF NOT EXISTS node_certificates (
  serial       TEXT PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id      UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  spiffe_id    TEXT NOT NULL,
  not_before   TIMESTAMPTZ NOT NULL,
  not_after    TIMESTAMPTZ NOT NULL,
  revoked_at   TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_node_certificates_node
  ON node_certificates (workspace_id, node_id, revoked_at);

ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS host_shell_approved BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE clusters
  ADD COLUMN IF NOT EXISTS auth_mode              TEXT NOT NULL DEFAULT 'kubeconfig'
    CHECK (auth_mode IN ('kubeconfig', 'eks_sts')),
  ADD COLUMN IF NOT EXISTS eks_cluster_name       TEXT,
  ADD COLUMN IF NOT EXISTS aws_region             TEXT,
  ADD COLUMN IF NOT EXISTS eks_assume_role_arn    TEXT,
  ADD COLUMN IF NOT EXISTS eks_external_id        TEXT,
  ADD COLUMN IF NOT EXISTS kubeconfig_key_version SMALLINT NOT NULL DEFAULT 1;

ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS chain_seq  BIGINT,
  ADD COLUMN IF NOT EXISTS prev_hash  BYTEA,
  ADD COLUMN IF NOT EXISTS entry_hash BYTEA;

CREATE TABLE IF NOT EXISTS audit_chain_state (
  workspace_id UUID PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  last_seq     BIGINT NOT NULL DEFAULT 0,
  last_hash    BYTEA NOT NULL DEFAULT '\x00'::bytea
);

-- Widen `backup_runs.status` to support S3 WORM archival; keep `policy_id ON DELETE CASCADE`
-- intact so existing `BackupRunDto` (`policy_id: PolicyId`) and `delete_policy` remain compatible.
ALTER TABLE backup_runs DROP CONSTRAINT IF EXISTS backup_runs_status_check;
ALTER TABLE backup_runs
  ADD CONSTRAINT backup_runs_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'archived'));

-- =============================================================================
-- 4. Workspace Row-Level Security (matching 0005 `app.workspace_id` pattern)
-- =============================================================================

DO $$
DECLARE
  tbl TEXT;
  pol TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'workspace_invitations',
    'change_requests',
    'enroll_tokens',
    'node_certificates',
    'audit_chain_state'
  ] LOOP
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

-- =============================================================================
-- 5. Least-Privilege Runtime Grants for `app_user` (`NOBYPASSRLS`)
-- =============================================================================

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT USAGE ON SCHEMA public TO app_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      control_plane_replicas,
      node_tunnel_routes,
      ephemeral_tokens,
      auth_rate_limits,
      user_identities,
      workspace_invitations,
      change_requests,
      enroll_tokens,
      node_certificates
    TO app_user;
    GRANT SELECT, INSERT, UPDATE ON audit_chain_state TO app_user;
    REVOKE DELETE, TRUNCATE ON audit_chain_state FROM app_user;
    GRANT USAGE, SELECT ON SEQUENCE tunnel_generation_seq TO app_user;
  END IF;
END
$$;
