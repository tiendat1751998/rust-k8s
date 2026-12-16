import { reactive } from 'vue';

/**
 * Browser-tab-local reactive revision map synchronizing sibling `AgentLeaseQuickBar`
 * instances mounted for the same `nodeId` (e.g., `NodeCockpitDrawer` header bar and
 * embedded `K8sNodeRescueDrawer` / `HostSecurityHardeningPanel`).
 * Authoritative lease state remains in PostgreSQL via `/api/v1/hosts/:id/capability-leases`.
 */
const leaseRevisionByNode = reactive<Record<string, number>>({});

export function getAgentLeaseRevision(nodeId: string): number {
  const key = nodeId.trim();
  return key ? (leaseRevisionByNode[key] ?? 0) : 0;
}

export function bumpAgentLeaseRevision(nodeId: string): number {
  const key = nodeId.trim();
  if (!key) return 0;
  const next = (leaseRevisionByNode[key] ?? 0) + 1;
  leaseRevisionByNode[key] = next;
  return next;
}
