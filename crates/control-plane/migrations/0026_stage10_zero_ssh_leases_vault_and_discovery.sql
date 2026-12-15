-- 0026: Stage 10 Zero-SSH Platform — Signed Node Capability Leases, Workspace Vault Secrets,
-- Agent X25519 Public Key & Auto-Discovery Telemetry, and Host-Local Kubeconfig Auth Mode.
-- (`49 -> 51` logical PG16 tables, `40 -> 42` ENABLE + FORCE RLS tenant tables + `9` global tables).
SET LOCAL lock_timeout = '5s';

-- =============================================================================
-- 1. Signed Node Capability Leases (`node_capability_leases` — `FORCE` RLS #41)
-- =============================================================================

CREATE TABLE IF NOT EXISTS node_capability_leases (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id  UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  node_id       UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  capabilities  TEXT[] NOT NULL CHECK (cardinality(capabilities) BETWEEN 1 AND 16),
  lease_mode    TEXT NOT NULL CHECK (lease_mode IN ('jit', 'workspace_managed')),
  reason        TEXT NOT NULL DEFAULT '' CHECK (char_length(reason) <= 512),
  granted_by    UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  issued_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at    TIMESTAMPTZ NOT NULL,
  revoked_at    TIMESTAMPTZ NULL,
  lease_seq     BIGINT NOT NULL CHECK (lease_seq >= 1),
  signature_hex TEXT NOT NULL CHECK (char_length(signature_hex) = 128),
  UNIQUE (workspace_id, node_id, lease_seq),
  CONSTRAINT node_cap_lease_bounds_check CHECK (expires_at > issued_at)
);

CREATE INDEX IF NOT EXISTS idx_node_cap_leases_active
  ON node_capability_leases (workspace_id, node_id, expires_at)
  WHERE revoked_at IS NULL;

ALTER TABLE node_capability_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE node_capability_leases FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_node_capability_leases ON node_capability_leases;
CREATE POLICY tenant_isolation_node_capability_leases ON node_capability_leases
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON node_capability_leases TO app_user;
  END IF;
END
$$;

-- =============================================================================
-- 2. Workspace Secret Vault (`vault_secrets` — `FORCE` RLS #42)
-- =============================================================================

CREATE TABLE IF NOT EXISTS vault_secrets (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name           TEXT NOT NULL CHECK (char_length(trim(name)) BETWEEN 1 AND 128),
  secret_kind    TEXT NOT NULL CHECK (secret_kind IN ('postgres_dsn', 'redis_url', 's3_access_secret', 'bearer_token', 'generic_secret')),
  scoped_node_id UUID NULL REFERENCES nodes(id) ON DELETE CASCADE,
  ciphertext     BYTEA NOT NULL,
  key_version    SMALLINT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
  secret_hint    TEXT NOT NULL DEFAULT '' CHECK (char_length(secret_hint) <= 64),
  created_by     UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (workspace_id, name)
);

CREATE INDEX IF NOT EXISTS idx_vault_secrets_scoped_node
  ON vault_secrets (workspace_id, scoped_node_id)
  WHERE scoped_node_id IS NOT NULL;

ALTER TABLE vault_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_secrets FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_vault_secrets ON vault_secrets;
CREATE POLICY tenant_isolation_vault_secrets ON vault_secrets
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON vault_secrets TO app_user;
  END IF;
END
$$;

-- =============================================================================
-- 3. Additive `nodes` Discovery, X25519 Ephemeral Sealing Key & mTLS Subject DN
-- =============================================================================

ALTER TABLE nodes
  ADD COLUMN IF NOT EXISTS agent_x25519_pubkey_hex TEXT NULL
    CHECK (agent_x25519_pubkey_hex IS NULL OR char_length(agent_x25519_pubkey_hex) = 64),
  ADD COLUMN IF NOT EXISTS discovered_capabilities JSONB NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(discovered_capabilities) = 'object'),
  ADD COLUMN IF NOT EXISTS mtls_subject_dn TEXT NULL
    CHECK (mtls_subject_dn IS NULL OR char_length(mtls_subject_dn) <= 512);

-- =============================================================================
-- 4. Widen `clusters.auth_mode` to Support `host_local_kubeconfig` (Tunnel-Only)
-- =============================================================================

DO $$
DECLARE
  chk RECORD;
BEGIN
  FOR chk IN
    SELECT DISTINCT c.conname
    FROM pg_constraint c
    JOIN pg_attribute a
      ON a.attrelid = c.conrelid
     AND c.conkey = ARRAY[a.attnum]
    WHERE c.conrelid = 'clusters'::regclass
      AND c.contype = 'c'
      AND a.attname = 'auth_mode'
  LOOP
    EXECUTE format('ALTER TABLE clusters DROP CONSTRAINT IF EXISTS %I', chk.conname);
  END LOOP;
END
$$;

ALTER TABLE clusters DROP CONSTRAINT IF EXISTS clusters_relay_mode_chk;

ALTER TABLE clusters
  ADD CONSTRAINT clusters_auth_mode_check
    CHECK (auth_mode IN ('kubeconfig', 'eks_sts', 'in_cluster_sa', 'host_local_kubeconfig')),
  ADD CONSTRAINT clusters_relay_mode_chk CHECK (
    (
      connection_mode = 'direct'
      AND relay_node_id IS NULL
      AND auth_mode NOT IN ('in_cluster_sa', 'host_local_kubeconfig')
    )
    OR (connection_mode = 'agent_tunnel' AND kind = 'kubernetes')
  );
