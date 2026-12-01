-- Stage 3 M3-A: Kubernetes NAT Relay (connection_mode, relay_node_id) & in_cluster_sa auth mode
-- Preserves 26 logical PG16 tables (zero new tables added in M3-A).
SET LOCAL lock_timeout = '5s';

ALTER TABLE clusters DROP CONSTRAINT IF EXISTS clusters_auth_mode_check;

ALTER TABLE clusters
  ADD COLUMN connection_mode TEXT NOT NULL DEFAULT 'direct'
    CHECK (connection_mode IN ('direct', 'agent_tunnel')),
  ADD COLUMN relay_node_id UUID REFERENCES nodes(id) ON DELETE SET NULL,
  ADD CONSTRAINT clusters_auth_mode_check
    CHECK (auth_mode IN ('kubeconfig', 'eks_sts', 'in_cluster_sa')),
  ADD CONSTRAINT clusters_relay_mode_chk CHECK (
    (connection_mode = 'direct' AND relay_node_id IS NULL AND auth_mode <> 'in_cluster_sa')
    OR (connection_mode = 'agent_tunnel' AND kind = 'kubernetes')
  );

CREATE INDEX idx_clusters_ws_relay_node
  ON clusters (workspace_id, relay_node_id)
  WHERE relay_node_id IS NOT NULL;
