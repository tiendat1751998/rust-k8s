import {
  HELM_REPO_AUTH_KIND,
  HELM_REPO_SYNC_STATUS,
  K8S_OPS_EXPLORER_KIND,
  type HelmChartSummaryDto,
  type HelmRepoDto,
} from '@/api/k8sOps';
import type { K8sExplorerItemDto } from '@/api/workloads';
import type { ClusterSummaryDto } from '@/api/hosts';
import type { AuthUserProfile } from '@/stores/authStore';

export const WS_ID = 'bbbbbbbb-1111-4222-8333-444444444401';
export const WS_ID_B = 'bbbbbbbb-1111-4222-8333-444444444402';
export const CLUSTER_ID = 'cccccccc-1111-4222-8333-444444444401';
export const REPO_ID = 'dddddddd-1111-4222-8333-444444444401';
export const APR_UUID = 'eeeeeeee-1111-4222-8333-444444444401';

export const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

export function makeProfile(overrides: Partial<AuthUserProfile> = {}): AuthUserProfile {
  const role = overrides.role ?? 'admin';
  const governance_mode = overrides.governance_mode ?? 'solo_devops';
  const require_mfa = overrides.require_mfa ?? false;
  return {
    id: 'u-m4-admin',
    email: 'ops@example.com',
    display_name: 'K8s Admin',
    role,
    workspace_id: WS_ID,
    totp_enabled: overrides.totp_enabled ?? false,
    is_superadmin: false,
    governance_mode,
    active_admin_count: governance_mode === 'solo_devops' ? 1 : 2,
    require_mfa,
    workspaces: [
      {
        id: WS_ID,
        slug: 'prod',
        name: 'Prod Cluster',
        role,
        governance_mode,
        active_admin_count: governance_mode === 'solo_devops' ? 1 : 2,
        require_mfa,
      },
    ],
    ...overrides,
  };
}

export function makeCluster(): ClusterSummaryDto {
  return {
    id: CLUSTER_ID,
    name: 'eks-prod-1',
    kind: 'kubernetes',
    status: 'healthy',
    api_endpoint: 'https://example.com/k8s',
    has_credentials: true,
    checked_at: '2026-12-10T00:00:00Z',
    last_error: null,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
  };
}

export function makeExplorerItem(overrides: Partial<K8sExplorerItemDto> = {}): K8sExplorerItemDto {
  return {
    cluster_id: CLUSTER_ID,
    kind: K8S_OPS_EXPLORER_KIND.DEPLOYMENT,
    namespace: 'apps',
    name: 'api-gateway',
    status: 'Ready',
    summary: '2/2 ready (2 available)',
    created_at: '2026-12-10T01:00:00Z',
    unschedulable: null,
    containers: ['api'],
    node_name: null,
    reason: null,
    message: null,
    event_type: null,
    count: null,
    involved_object: null,
    ...overrides,
  };
}

export function makeHelmRepo(overrides: Partial<HelmRepoDto> = {}): HelmRepoDto {
  return {
    id: REPO_ID,
    workspace_id: WS_ID,
    name: 'bitnami-internal',
    url: 'https://charts.example.com/internal',
    auth_kind: HELM_REPO_AUTH_KIND.NONE,
    username: null,
    has_auth: false,
    auth_key_version: 1,
    has_ca_cert: false,
    last_synced_at: '2026-12-10T05:00:00Z',
    last_sync_status: HELM_REPO_SYNC_STATUS.OK,
    last_sync_error: null,
    charts_count: 2,
    index_etag: '"etag-1"',
    index_sha256: 'a'.repeat(64),
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T05:00:00Z',
    ...overrides,
  };
}

export function makeHelmChart(overrides: Partial<HelmChartSummaryDto> = {}): HelmChartSummaryDto {
  return {
    name: 'nginx-ingress',
    latest_version: '1.2.3',
    app_version: '1.27.0',
    description: 'NGINX Ingress Controller',
    versions: [
      {
        version: '1.2.3',
        app_version: '1.27.0',
        description: 'NGINX Ingress Controller',
        created: '2026-12-09T00:00:00Z',
        digest: 'b'.repeat(64),
        urls: ['charts/nginx-ingress-1.2.3.tgz'],
      },
      {
        version: '1.2.2',
        app_version: '1.26.2',
        description: 'Previous release',
        created: '2026-12-01T00:00:00Z',
        digest: 'c'.repeat(64),
        urls: ['charts/nginx-ingress-1.2.2.tgz'],
      },
    ],
    ...overrides,
  };
}
