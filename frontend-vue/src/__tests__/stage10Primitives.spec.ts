import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import {
  ACTION_HOST_CAPABILITY_LEASE_GRANT,
  NODE_LEASE_CAPABILITY,
  NODE_LEASE_MODE,
} from '@/api/approvals';
import { CAPABILITY, GRANT_EFFECT, RESOURCE_KIND } from '@/api/iam';
import { VAULT_SECRET_KIND } from '@/api/vault';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import KpiTelemetryRibbon from '@/components/common/KpiTelemetryRibbon.vue';
import ByteUnitInput from '@/components/common/ByteUnitInput.vue';
import DurationUnitInput from '@/components/common/DurationUnitInput.vue';
import X25519KeygenField, {
  deriveX25519PublicKeyHex,
} from '@/components/common/X25519KeygenField.vue';
import SecretVaultSelect from '@/components/common/SecretVaultSelect.vue';
import EntityTargetSelect from '@/components/common/EntityTargetSelect.vue';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';

const WS_A = 'aaaaaaaa-1111-4111-8111-111111111101';
const WS_B = 'bbbbbbbb-2222-4222-8222-222222222202';
const NODE_1 = '11111111-1111-4111-8111-111111111101';
const SECRET_1 = '99999999-1111-4111-8111-111111111101';
const SECRET_2 = '99999999-2222-4222-8222-222222222202';
const LEASE_1 = '77777777-1111-4111-8111-111111111101';
const LEASE_2 = '77777777-2222-4222-8222-222222222202';

const TEST_JWT = ['jwt', 'stage10', 'primitives'].join('-');

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAdmin(wsId = WS_A): void {
  const auth = useAuthStore();
  auth.setSession(TEST_JWT, {
    id: 'user-adm-1',
    email: 'admin@local',
    display_name: 'Admin',
    role: 'admin',
    workspace_id: wsId,
    totp_enabled: true,
    is_superadmin: false,
    governance_mode: 'solo_devops',
    workspaces: [
      { id: WS_A, name: 'Prod Ops', role: 'admin', governance_mode: 'solo_devops' },
      { id: WS_B, name: 'Staging Ops', role: 'admin', governance_mode: 'solo_devops' },
    ],
  });
}

describe('Stage 10 Wave 10.3A — 7 Human-First Shared Primitives', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('KpiTelemetryRibbon renders inline telemetry items, mutes zero neutral values, preserves data-accent, and renders sparkline', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/');
    await router.isReady();

    const wrap = mount(KpiTelemetryRibbon, {
      props: {
        items: [
          { key: 'nodes', label: 'Nodes Online', value: '3 / 3', tone: 'success', accent: 'emerald', to: '/hosts' },
          { key: 'cpu', label: 'Avg CPU', value: '28.5%', tone: 'neutral', accent: 'sky', sparkline: [12, 24, 28.5] },
          { key: 'alerts', label: 'Firing Alerts', value: 0, tone: 'neutral' },
          { key: 'risks', label: 'Critical Risks', value: 2, tone: 'danger', badge: true },
        ],
      },
      global: { plugins: [router, ui] },
    });

    const items = wrap.findAll('.kpi-ribbon-item');
    expect(items).toHaveLength(4);
    expect(items.map((el) => el.attributes('data-accent'))).toEqual([
      'emerald',
      'sky',
      'sky',
      'rose',
    ]);
    expect(items[1].find('svg.kpi-spark').exists()).toBe(true);
    expect(items[2].find('.kpi-value').classes()).toContain('is-muted-zero');
    expect(items[3].find('.badge-rose').text()).toBe('2');
    wrap.unmount();
  });

  it('ByteUnitInput converts exact integer bytes <-> MiB / GiB / TiB without precision drift', async () => {
    const wrap = mount(ByteUnitInput, {
      props: {
        modelValue: 2 * 1024 ** 3, // 2 GiB
        testId: 'backup-min-free',
      },
    });

    const numInput = wrap.find<HTMLInputElement>('[data-testid="backup-min-free-value"]');
    const unitSelect = wrap.find<HTMLSelectElement>('[data-testid="backup-min-free-unit"]');
    expect(numInput.element.value).toBe('2');
    expect(unitSelect.element.value).toBe('GiB');

    // Change numeric value to 512 and switch unit to MiB
    await unitSelect.setValue('MiB');
    await numInput.setValue('512');
    const emitted = wrap.emitted('update:modelValue') ?? [];
    expect(emitted[emitted.length - 1]?.[0]).toBe(512 * 1024 ** 2);

    // Switch to TiB -> 1 TiB
    await unitSelect.setValue('TiB');
    await numInput.setValue('1');
    const emittedTiB = wrap.emitted('update:modelValue') ?? [];
    expect(emittedTiB[emittedTiB.length - 1]?.[0]).toBe(1024 ** 4);

    wrap.unmount();
  });

  it('DurationUnitInput converts exact integer seconds <-> s / m / h and supports presets', async () => {
    const wrap = mount(DurationUnitInput, {
      props: {
        modelValue: 14_400, // 4h
        minSecs: 60,
        maxSecs: 86_400,
        testId: 'lease-ttl',
      },
    });

    const numInput = wrap.find<HTMLInputElement>('[data-testid="lease-ttl-value"]');
    const unitSelect = wrap.find<HTMLSelectElement>('[data-testid="lease-ttl-unit"]');
    expect(numInput.element.value).toBe('4');
    expect(unitSelect.element.value).toBe('h');

    await unitSelect.setValue('m');
    await numInput.setValue('15');
    const emitted = wrap.emitted('update:modelValue') ?? [];
    expect(emitted[emitted.length - 1]?.[0]).toBe(900);

    await unitSelect.setValue('s');
    await numInput.setValue('120');
    const emittedSecs = wrap.emitted('update:modelValue') ?? [];
    expect(emittedSecs[emittedSecs.length - 1]?.[0]).toBe(120);

    wrap.unmount();
  });

  it('X25519KeygenField matches RFC 7748 Section 6.1 test vector, generates 64-hex pubkey, and wipes private key on workspace switch / unmount', async () => {
    // RFC 7748 Section 6.1 Alice private scalar -> expected public key
    const rfcAlicePrivHex = [
      '77076d0a7318a57d3c16c17251b26645',
      'df4c2f87ebc0992ab177fba51db92c2a',
    ].join('');
    const rfcAlicePriv = new Uint8Array(
      rfcAlicePrivHex.match(/.{2}/g)!.map((b) => Number.parseInt(b, 16)),
    );
    const expectedAlicePub = [
      '8520f0098930a754748b7ddcb43ef75a',
      '0dbf3a0d26381af4eba4a98eaa9b4e6a',
    ].join('');
    expect(deriveX25519PublicKeyHex(rfcAlicePriv)).toBe(expectedAlicePub);

    seedAdmin();
    const wrap = mount(X25519KeygenField, {
      props: { modelValue: '', testId: 'x25519-test' },
    });

    await wrap.find('[data-testid="x25519-test-generate-btn"]').trigger('click');
    await vi.waitFor(() => {
      expect((wrap.emitted('update:modelValue') ?? []).length).toBeGreaterThan(0);
    });
    await nextTick();

    const alertEl = wrap.find('[role="alert"]');
    expect(alertEl.exists() ? alertEl.text() : '').toBe('');
    const emitted = wrap.emitted('update:modelValue') ?? [];
    const pubHex = String(emitted[emitted.length - 1]?.[0] ?? '');
    expect(pubHex).toMatch(/^[0-9a-f]{64}$/);
    expect(wrap.find('[data-testid="x25519-test-recovery-banner"]').exists()).toBe(true);

    // LES-030: parent resetting modelValue or changing it away from generated pubkey auto-wipes private key
    await wrap.setProps({ modelValue: pubHex });
    await nextTick();
    expect(wrap.find('[data-testid="x25519-test-recovery-banner"]').exists()).toBe(true);
    await wrap.setProps({ modelValue: '' });
    await nextTick();
    expect(wrap.find('[data-testid="x25519-test-recovery-banner"]').exists()).toBe(false);

    // Regenerate then switch workspace -> LES-030 wipes private recovery banner
    await wrap.find('[data-testid="x25519-test-generate-btn"]').trigger('click');
    await vi.waitFor(() => {
      expect(wrap.find('[data-testid="x25519-test-recovery-banner"]').exists()).toBe(true);
    });
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(wrap.find('[data-testid="x25519-test-recovery-banner"]').exists()).toBe(false);

    wrap.unmount();
  });

  it('SecretVaultSelect loads vault secrets, creates inline secret with Step-Up, emits vault:<uuid>, and wipes drafts on workspace switch (LES-030)', async () => {
    seedAdmin(WS_A);
    const app = useAppStore();
    const createdBodies: Record<string, unknown>[] = [];
    const synthDsn = ['postgres://', 'user_ops:', 'pw_stage10_test', '@10.10.10.133:5432/app'].join('');

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/vault/secrets') && method === 'GET') {
        return jsonRes({
          data: [
            {
              id: SECRET_1,
              secret_ref: `vault:${SECRET_1}`,
              workspace_id: WS_A,
              name: 'prod-pg-dsn',
              secret_kind: VAULT_SECRET_KIND.POSTGRES_DSN,
              scoped_node_id: null,
              key_version: 1,
              secret_hint: 'postgres://***@10.10.10.133:5432/prod',
              created_by: 'user-adm-1',
              created_at: '2026-12-15T00:00:00Z',
              updated_at: '2026-12-15T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-vlist' },
        });
      }
      if (url.endsWith('/api/v1/vault/secrets') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        createdBodies.push(body);
        return jsonRes(
          {
            data: {
              id: SECRET_2,
              secret_ref: `vault:${SECRET_2}`,
              workspace_id: WS_A,
              name: body.name,
              secret_kind: body.secret_kind,
              scoped_node_id: body.scoped_node_id ?? null,
              key_version: 1,
              secret_hint: 'postgres://***@10.10.10.133:5432/app',
              created_by: 'user-adm-1',
              created_at: '2026-12-15T00:01:00Z',
              updated_at: '2026-12-15T00:01:00Z',
            },
            meta: { request_id: 'r-vcreate' },
          },
          201,
        );
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(SecretVaultSelect, {
      props: {
        modelValue: '',
        secretKind: VAULT_SECRET_KIND.POSTGRES_DSN,
        testId: 'vault-picker',
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Existing vault secret listed with hint
    const selectEl = wrap.find<HTMLSelectElement>('[data-testid="vault-picker-select"]');
    expect(selectEl.text()).toContain('prod-pg-dsn');
    await selectEl.setValue(`vault:${SECRET_1}`);
    expect(wrap.emitted('update:modelValue')?.at(-1)?.[0]).toBe(`vault:${SECRET_1}`);

    // Inline create form + LES-030 workspace wipe check before submit
    await wrap.find('[data-testid="vault-picker-new-btn"]').trigger('click');
    await wrap.find('[data-testid="vault-picker-new-name"]').setValue('app-pg-dsn');
    await wrap.find('[data-testid="vault-picker-new-value"]').setValue(synthDsn);

    // Switch workspace -> wipes draft immediately & collapses form
    useAuthStore().setWorkspaceId(WS_B);
    await flushPromises();
    await nextTick();
    expect(wrap.find('[data-testid="vault-picker-new-form"]').exists()).toBe(false);

    // Re-open inline create & submit with Step-Up
    useAuthStore().setWorkspaceId(WS_A);
    await flushPromises();
    await wrap.find('[data-testid="vault-picker-new-btn"]').trigger('click');
    await wrap.find('[data-testid="vault-picker-new-name"]').setValue('app-pg-dsn');
    await wrap.find('[data-testid="vault-picker-new-value"]').setValue(synthDsn);
    const savePromise = wrap.find('[data-testid="vault-picker-new-save"]').trigger('click');
    await nextTick();
    app.confirmSoloDirect();
    await savePromise;
    await flushPromises();

    expect(createdBodies).toHaveLength(1);
    expect(createdBodies[0]).toMatchObject({
      name: 'app-pg-dsn',
      secret_kind: VAULT_SECRET_KIND.POSTGRES_DSN,
      secret_value: synthDsn,
    });
    expect(wrap.emitted('update:modelValue')?.at(-1)?.[0]).toBe(`vault:${SECRET_2}`);
    expect(wrap.find('[data-testid="vault-picker-new-form"]').exists()).toBe(false);

    wrap.unmount();
  });

  it('EntityTargetSelect binds UUID while displaying human-readable entity labels', async () => {
    seedAdmin();
    const wrap = mount(EntityTargetSelect, {
      props: {
        modelValue: '',
        entityKind: 'node',
        items: [
          { id: NODE_1, name: 'k8smater', meta: 'Kubernetes · Online' },
        ],
        testId: 'target-node',
      },
      global: { plugins: [ui] },
    });

    const selectEl = wrap.find<HTMLSelectElement>('[data-testid="target-node"]');
    expect(selectEl.text()).toContain('k8smater');
    expect(selectEl.text()).toContain('Kubernetes · Online');
    await selectEl.setValue(NODE_1);
    expect(wrap.emitted('update:modelValue')?.at(-1)?.[0]).toBe(NODE_1);

    wrap.unmount();
  });

  it('AgentLeaseQuickBar fetches active leases, grants 4h JIT lease with canonical v18 payload, and revokes lease', async () => {
    seedAdmin();
    const app = useAppStore();
    const putPayloads: Record<string, unknown>[] = [];
    const deletedUrls: string[] = [];

    let activeLease: Record<string, unknown> | null = {
      id: LEASE_1,
      workspace_id: WS_A,
      node_id: NODE_1,
      capabilities: [NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE],
      lease_mode: NODE_LEASE_MODE.JIT,
      reason: 'Initial check',
      granted_by: 'user-adm-1',
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
      revoked_at: null,
      lease_seq: 1,
      active: true,
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/capability-leases`) && method === 'GET') {
        return jsonRes({
          data: {
            node_id: NODE_1,
            active_lease: activeLease,
            history: activeLease ? [activeLease] : [],
          },
          meta: { request_id: 'r-lget' },
        });
      }
      if (url.endsWith(`/api/v1/hosts/${NODE_1}/capability-leases`) && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        putPayloads.push(body);
        activeLease = {
          id: LEASE_2,
          workspace_id: WS_A,
          node_id: NODE_1,
          capabilities: body.capabilities,
          lease_mode: body.lease_mode,
          reason: body.reason,
          granted_by: 'user-adm-1',
          issued_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + body.ttl_secs * 1000).toISOString(),
          revoked_at: null,
          lease_seq: 2,
          active: true,
        };
        return jsonRes({ data: activeLease, meta: { request_id: 'r-lput' } });
      }
      if (url.includes(`/api/v1/hosts/${NODE_1}/capability-leases/`) && method === 'DELETE') {
        deletedUrls.push(url);
        activeLease = null;
        return jsonRes({
          data: { id: LEASE_2, node_id: NODE_1, revoked: true },
          meta: { request_id: 'r-ldel' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrap = mount(AgentLeaseQuickBar, {
      props: {
        nodeId: NODE_1,
        hostname: 'k8smater',
        requiredCapabilities: [
          NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
          NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE,
        ],
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    // Renders active lease badge & sequence
    expect(wrap.text()).toContain('JIT Lease');
    expect(wrap.text()).toContain('#1');

    // Open 4h JIT Grant tray & submit
    await wrap.find('[data-testid="lease-grant-jit-btn"]').trigger('click');
    await nextTick();
    await wrap.find('[data-testid="lease-reason-input"]').setValue('Zero-SSH rescue window');
    const grantClick = wrap.find('[data-testid="lease-submit-btn"]').trigger('click');
    await nextTick();
    expect(app.stepUpPrompt?.action).toBe(ACTION_HOST_CAPABILITY_LEASE_GRANT);
    app.confirmSoloDirect();
    await grantClick;
    await flushPromises();

    expect(putPayloads).toHaveLength(1);
    expect(putPayloads[0]).toEqual({
      capabilities: [
        NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
        NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE,
      ],
      lease_mode: NODE_LEASE_MODE.JIT,
      ttl_secs: 14_400,
      reason: 'Zero-SSH rescue window',
    });
    expect(wrap.text()).toContain('#2');

    // Revoke active lease
    const revokeClick = wrap.find('[data-testid="lease-revoke-btn"]').trigger('click');
    await nextTick();
    app.confirmSoloDirect();
    await revokeClick;
    await flushPromises();

    expect(deletedUrls.some((u) => u.endsWith(`/capability-leases/${LEASE_2}`))).toBe(true);
    expect(wrap.text()).toContain('No active capability lease');

    // Adversarial IAM check: scoped user without HOSTS_READ or SETTINGS_MANAGE makes zero fetches
    vi.clearAllMocks();
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    useAuthStore().setPermissions({
      workspace_id: WS_A,
      user_id: 'u-scoped',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.DEPLOY_READ],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.DEPLOY_READ,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });
    const deniedWrap = mount(AgentLeaseQuickBar, {
      props: { nodeId: NODE_1, hostname: 'k8smater' },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(fetchSpy).not.toHaveBeenCalled();
    deniedWrap.unmount();
    wrap.unmount();
  });

  it('Review regressions (LES-029/LES-030): SecretVaultSelect hides New Secret for backups:write non-admin & aborts cross-ws create; EntityTargetSelect cluster skips fetch for hosts:read-only', async () => {
    // 1. backups:write non-admin operator can list secrets, CANNOT see New Secret button
    const auth = useAuthStore();
    auth.setSession(['jwt', 'stage10', 'scoped'].join('-'), {
      id: 'user-op-backups',
      email: 'ops-backups@local',
      display_name: 'Backups Operator',
      role: 'operator',
      workspace_id: WS_A,
      totp_enabled: false,
      governance_mode: 'team_four_eyes',
      workspaces: [
        { id: WS_A, name: 'Workspace A', role: 'operator', governance_mode: 'team_four_eyes' },
        { id: WS_B, name: 'Workspace B', role: 'operator', governance_mode: 'team_four_eyes' },
      ],
    });
    auth.setPermissions({
      workspace_id: WS_A,
      user_id: 'user-op-backups',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.BACKUPS_WRITE],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.BACKUPS_WRITE,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });

    const seenUrls: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.endsWith('/api/v1/vault/secrets')) {
        return jsonRes({
          data: [
            {
              id: SECRET_1,
              secret_ref: `vault:${SECRET_1}`,
              workspace_id: WS_A,
              name: 's3-backup-key',
              secret_kind: VAULT_SECRET_KIND.S3_ACCESS_SECRET,
              scoped_node_id: null,
              key_version: 1,
              secret_hint: '***abcd',
              created_by: 'user-adm-1',
              created_at: '2026-12-15T00:00:00Z',
              updated_at: '2026-12-15T00:00:00Z',
            },
          ],
          meta: { request_id: 'r-vl' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const vaultWrap = mount(SecretVaultSelect, {
      props: {
        modelValue: '',
        secretKind: VAULT_SECRET_KIND.S3_ACCESS_SECRET,
        testId: 'vault-op',
      },
      global: { plugins: [ui] },
    });
    await flushPromises();

    expect(vaultWrap.find('[data-testid="vault-op-select"]').text()).toContain('s3-backup-key');
    expect(vaultWrap.find('[data-testid="vault-op-new-btn"]').exists()).toBe(false);
    vaultWrap.unmount();

    // 2. hosts:read-only persona mounting EntityTargetSelect(entityKind="cluster") emits ZERO /api/v1/clusters requests
    seenUrls.length = 0;
    auth.setPermissions({
      workspace_id: WS_A,
      user_id: 'user-op-hosts',
      base_role: 'operator',
      is_superadmin: false,
      custom_policy_only: true,
      allowed_cluster_ids: null,
      allowed_namespaces: null,
      assigned_roles: [],
      effective_capabilities: [CAPABILITY.HOSTS_READ],
      grants: [
        {
          effect: GRANT_EFFECT.ALLOW,
          capability: CAPABILITY.HOSTS_READ,
          resource_kind: RESOURCE_KIND.WILDCARD,
          resource_id: null,
        },
      ],
    });
    const clusterPicker = mount(EntityTargetSelect, {
      props: {
        modelValue: '',
        entityKind: 'cluster',
        testId: 'cluster-picker-denied',
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(seenUrls.some((u) => u.includes('/api/v1/clusters'))).toBe(false);
    clusterPicker.unmount();

    // 3. In-flight SecretVaultSelect POST aborted on workspace switch never emits prior-workspace secret_ref
    auth.setPermissions(null);
    seedAdmin(WS_A);
    const app = useAppStore();
    let createStarted = false;
    let createAborted = false;
    let resolveCreate!: (res: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith('/api/v1/vault/secrets') && (init?.method ?? 'GET') === 'POST') {
        createStarted = true;
        init?.signal?.addEventListener('abort', () => {
          createAborted = true;
        });
        return new Promise<Response>((resolve) => {
          resolveCreate = resolve;
        });
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const raceWrap = mount(SecretVaultSelect, {
      props: {
        modelValue: '',
        secretKind: VAULT_SECRET_KIND.GENERIC_SECRET,
        testId: 'vault-race',
      },
      global: { plugins: [ui] },
    });
    await flushPromises();
    await raceWrap.find('[data-testid="vault-race-new-btn"]').trigger('click');
    await raceWrap.find('[data-testid="vault-race-new-name"]').setValue('ws-a-secret');
    await raceWrap.find('[data-testid="vault-race-new-value"]').setValue(['synth', 'val', '123456'].join('-'));
    const clickP = raceWrap.find('[data-testid="vault-race-new-save"]').trigger('click');
    await nextTick();
    app.confirmSoloDirect();
    await vi.waitFor(() => {
      expect(createStarted).toBe(true);
    });
    // Switch workspace while POST is in-flight
    useAuthStore().setWorkspaceId(WS_B);
    await nextTick();
    expect(createAborted).toBe(true);
    resolveCreate?.(
      jsonRes({
        data: {
          id: SECRET_2,
          secret_ref: `vault:${SECRET_2}`,
          workspace_id: WS_A,
          name: 'ws-a-secret',
          secret_kind: VAULT_SECRET_KIND.GENERIC_SECRET,
          scoped_node_id: null,
          key_version: 1,
          secret_hint: '***3456',
          created_by: 'user-adm-1',
          created_at: '2026-12-15T00:00:00Z',
          updated_at: '2026-12-15T00:00:00Z',
        },
        meta: { request_id: 'r-late' },
      }),
    );
    await clickP;
    await flushPromises();
    expect(raceWrap.emitted('update:modelValue')).toBeUndefined();
    expect(raceWrap.emitted('created')).toBeUndefined();
    raceWrap.unmount();
  });
});
