-- 5. clusters (K8s direct LAN :6443 + Docker Swarm via agent tunnel)
CREATE TABLE clusters (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id   UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('kubernetes', 'docker_swarm')),
  api_endpoint   TEXT,
  kubeconfig_enc BYTEA,
  status         TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('healthy', 'degraded', 'unreachable', 'unknown')),
  checked_at     TIMESTAMPTZ,
  last_error     TEXT,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, name)
);

CREATE INDEX idx_clusters_workspace ON clusters (workspace_id, kind);

-- 6. nodes (Bare-Metal Linux, Docker hosts, Swarm & K8s nodes)
CREATE TABLE nodes (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  cluster_id         UUID REFERENCES clusters(id) ON DELETE SET NULL,
  hostname           TEXT NOT NULL,
  runtime_kind       TEXT NOT NULL CHECK (runtime_kind IN ('bare_metal', 'docker', 'docker_swarm', 'kubernetes')),
  agent_token_hash   TEXT NOT NULL UNIQUE,
  agent_version      TEXT,
  os_arch            TEXT,
  status             TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'degraded', 'offline')),
  host_shell_enabled BOOLEAN NOT NULL DEFAULT false,
  last_heartbeat_at  TIMESTAMPTZ,
  checked_at         TIMESTAMPTZ,
  metadata           JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, hostname)
);

CREATE INDEX idx_nodes_workspace_status ON nodes (workspace_id, status);
CREATE INDEX idx_nodes_cluster ON nodes (cluster_id) WHERE cluster_id IS NOT NULL;
