import { nextTick } from 'vue';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ui from '@nuxt/ui/vue-plugin';
import type { BackupPolicyDto, BackupRunDto, BackupStorageSummaryDto } from '@/api/backups';
import type { IncidentRcaReportDto, TelegramMemberDto } from '@/api/m6Gov';
import { TIER3_SETTINGS_SPECS, type WorkspaceSettingsDto } from '@/api/settings';
import BackupsView from '@/views/BackupsView.vue';
import AlertsView from '@/views/AlertsView.vue';
import AutomationView from '@/views/AutomationView.vue';
import SettingsView from '@/views/SettingsView.vue';
import BackupJobLogDrawer from '@/components/backups/BackupJobLogDrawer.vue';
import BackupPolicyDrawer from '@/components/backups/BackupPolicyDrawer.vue';
import PoliciesTab from '@/components/backups/PoliciesTab.vue';
import SnapshotsTab from '@/components/backups/SnapshotsTab.vue';
import StorageTab from '@/components/backups/StorageTab.vue';
import AlertRuleModal from '@/components/alerts/AlertRuleModal.vue';
import AlertRulesTab from '@/components/alerts/AlertRulesTab.vue';
import IncidentDetailDrawer from '@/components/alerts/IncidentDetailDrawer.vue';
import IncidentsTab from '@/components/alerts/IncidentsTab.vue';
import IncidentRcaPanel from '@/components/alerts/IncidentRcaPanel.vue';
import SloTab from '@/components/alerts/SloTab.vue';
import CertExpiryRadarTab from '@/components/alerts/CertExpiryRadarTab.vue';
import CreateGitOpsWebhookModal from '@/components/automation/CreateGitOpsWebhookModal.vue';
import GitOpsWebhooksTab from '@/components/automation/GitOpsWebhooksTab.vue';
import PlaybookEditorDrawer from '@/components/automation/PlaybookEditorDrawer.vue';
import ExecutionOutputDrawer from '@/components/automation/ExecutionOutputDrawer.vue';
import BindTelegramUidModal from '@/components/settings/BindTelegramUidModal.vue';
import GeneralSecurityTab from '@/components/settings/GeneralSecurityTab.vue';
import RbacAccessTab from '@/components/settings/RbacAccessTab.vue';
import RotateApiKeyModal from '@/components/settings/RotateApiKeyModal.vue';
import ChannelsTab from '@/components/settings/ChannelsTab.vue';
import AuditLedgerTab from '@/components/settings/AuditLedgerTab.vue';
import { createAppRouter } from '@/router';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';

const WS_ID = '11111111-2222-4333-8444-555555555555';
const ADMIN_ID = 'aaaa1111-2222-4333-8444-555555555555';
const NODE_ID = 'bbbb1111-2222-4333-8444-555555555555';
const POLICY_ID = 'cccc1111-2222-4333-8444-555555555555';
const INC_ID = 'dddd1111-2222-4333-8444-555555555555';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function seedAdmin(): void {
  const auth = useAuthStore();
  auth.setSession('tok-admin', {
    id: ADMIN_ID,
    email: 'admin@local',
    display_name: 'Admin',
    role: 'admin',
    workspace_id: WS_ID,
    totp_enabled: true,
    workspaces: [{ id: WS_ID, name: 'Ops Core', role: 'admin' }],
  });
}

function makeSettings(overrides: Partial<WorkspaceSettingsDto> = {}): WorkspaceSettingsDto {
  return {
    workspace_id: WS_ID,
    name: 'Ops Core',
    x25519_public_key: null,
    webhook_url: null,
    webhook_secret_masked: null,
    telegram_bot_token_masked: null,
    telegram_chat_id: null,
    require_mfa: true,
    require_four_eyes: true,
    slo_target_pct: 99.9,
    slo_window_days: 30,
    retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 },
    ...overrides,
  };
}

describe('UI v4 Wave B2 Governance Views', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
    seedAdmin();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('BackupsView renders mapped lucide:database SVG on PG HA link, Bento summary icons/subtitles, honest ratios, and MetricBar/EmptyState in tabs', async () => {
    const policies: BackupPolicyDto[] = [
      {
        id: POLICY_ID,
        workspace_id: WS_ID,
        node_id: NODE_ID,
        name: 'pg-main',
        driver: 'postgres',
        target_path_or_db: 'app_prod',
        secret_ref: 'env:PG_BACKUP_DSN',
        x25519_public_key: '11'.repeat(32),
        dest_kind: 's3_worm',
        dest_uri: 's3://corp-backups',
        cron_expr: '0 2 * * *',
        retention_count: 14,
        enabled: true,
        next_run_at: '2026-12-08T02:00:00Z',
        locked_until: null,
        timeout_secs: 1800,
        bwlimit_kbps: null,
        auto_verify: true,
        retention_policy: {},
        driver_options: {},
        created_at: '2026-12-01T00:00:00Z',
      },
      {
        id: 'pol-2',
        workspace_id: WS_ID,
        node_id: NODE_ID,
        name: 'vol-disabled',
        driver: 'volume_dir',
        target_path_or_db: '/var/lib/app',
        secret_ref: 'env:VOL_KEY',
        x25519_public_key: '22'.repeat(32),
        dest_kind: 'local_nfs',
        dest_uri: '/mnt/nfs-backups',
        cron_expr: '0 3 * * *',
        retention_count: 7,
        enabled: false,
        next_run_at: '2026-12-08T03:00:00Z',
        locked_until: null,
        timeout_secs: 1800,
        bwlimit_kbps: null,
        auto_verify: false,
        retention_policy: {},
        driver_options: {},
        created_at: '2026-12-01T00:00:00Z',
      },
    ];
    const runs: BackupRunDto[] = [
      {
        id: 'run-ok-1',
        workspace_id: WS_ID,
        policy_id: POLICY_ID,
        node_id: NODE_ID,
        trigger_kind: 'cron',
        status: 'succeeded',
        phase: 'completed',
        progress_bytes: 1024,
        throughput_bps: 512,
        artifact_uri: 's3://corp-backups/1.k8sbk',
        sha256_manifest: 'aa'.repeat(32),
        bytes_uncompressed: 2048,
        bytes_compressed: 1024,
        error_message: null,
        started_at: '2026-12-07T01:00:00Z',
        finished_at: '2026-12-07T01:01:00Z',
        verified_at: '2026-12-07T01:02:00Z',
        source_run_id: null,
        pre_restore_run_id: null,
        run_metadata: {},
      },
      {
        id: 'run-active-2',
        workspace_id: WS_ID,
        policy_id: POLICY_ID,
        node_id: NODE_ID,
        trigger_kind: 'manual',
        status: 'running',
        phase: 'uploading',
        progress_bytes: 512,
        throughput_bps: 256,
        artifact_uri: null,
        sha256_manifest: null,
        bytes_uncompressed: null,
        bytes_compressed: null,
        error_message: null,
        started_at: '2026-12-07T02:00:00Z',
        finished_at: null,
        verified_at: null,
        source_run_id: null,
        pre_restore_run_id: null,
        run_metadata: {},
      },
    ];
    const storageSum: BackupStorageSummaryDto = {
      destinations: [
        {
          dest_kind: 's3_worm',
          bytes_compressed: 1024,
          total_snapshots: 2,
          verified_count: 1,
          failed_24h: 0,
          last_verified_at: '2026-12-07T01:02:00Z',
        },
      ],
      total_bytes_compressed: 1024,
      total_snapshots: 2,
      verified_count: 1,
      failed_24h: 0,
      last_verified_at: '2026-12-07T01:02:00Z',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/backups/runs')) {
        return Promise.resolve(jsonRes({ data: runs, meta: { request_id: 'r1', has_more: false } }));
      }
      if (url.includes('/api/v1/backups/policies')) {
        return Promise.resolve(jsonRes({ data: policies, meta: { request_id: 'r2', has_more: false } }));
      }
      if (url.includes('/api/v1/backups/storage/summary')) {
        return Promise.resolve(jsonRes({ data: storageSum, meta: { request_id: 'r3' } }));
      }
      if (url.includes('/api/v1/settings')) {
        return Promise.resolve(jsonRes({ data: makeSettings(), meta: { request_id: 'r4' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x' } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=snapshots');
    await router.isReady();

    const wrapper = mount(BackupsView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();

    // Verify PG HA link renders Lucide database SVG (ellipse + path, never hollow fallback circle)
    const pgHaSvg = wrapper.find('[data-testid="backups-pg-ha-link"] svg');
    expect(pgHaSvg.exists()).toBe(true);
    expect(pgHaSvg.findAll('ellipse, path').length).toBeGreaterThanOrEqual(2);
    expect(pgHaSvg.findAll('circle')).toHaveLength(0);

    // Crisp PageHeader (no boilerplate essay description)
    expect(wrapper.find('.view-desc').exists()).toBe(false);

    // Bento summary strip icons, honest numeric-only subtitles & ratios (50% runs, 50% policies)
    const tiles = wrapper.findAll('.summary-item');
    expect(tiles).toHaveLength(4);
    for (const tile of tiles) {
      expect(tile.find('.summary-icon svg').exists()).toBe(true);
    }
    expect(tiles[0].find('.summary-subtitle').text()).toBe('1 verified');
    expect(tiles[1].find('.summary-subtitle').text()).toBe('1 auto-verify · 1 paused');
    expect(tiles[2].find('.summary-subtitle').exists()).toBe(false);
    expect(tiles[3].find('.summary-subtitle').exists()).toBe(true);
    expect(tiles[0].find('[role="meter"]').attributes('aria-valuenow')).toBe('50');
    expect(tiles[1].find('[role="meter"]').attributes('aria-valuenow')).toBe('50');

    // Active run progress uses Wave A MetricBar (role="meter")
    const snapTab = wrapper.findComponent(SnapshotsTab);
    expect(snapTab.find('[role="meter"]').exists()).toBe(true);
    expect(snapTab.find('.mini-progress-track').exists()).toBe(false);

    wrapper.unmount();

    // Empty BackupsView must NOT fabricate fake 100% ratios and aborts pending fetches on unmount
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-empty', has_more: false } })),
    );
    const emptyWrap = mount(BackupsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(emptyWrap.findAll('.summary-subtitle')).toHaveLength(0);
    expect(emptyWrap.findAll('.summary-strip [role="meter"]')).toHaveLength(0);
    expect(emptyWrap.find('.empty-panel').exists()).toBe(true);
    expect(emptyWrap.findAll('.empty-icon-badge svg path, .empty-icon-badge svg ellipse').length).toBeGreaterThan(0);

    // PoliciesTab empty state renders EmptyState (icon="shield")
    await emptyWrap.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(emptyWrap.find('.empty-panel').exists()).toBe(true);
    expect(emptyWrap.text()).toContain('No backup policies configured');
    emptyWrap.unmount();

    // Unmounting mid-flight aborts pending AbortController signals
    const signals: AbortSignal[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) => {
      if (init?.signal) signals.push(init.signal);
      return new Promise<Response>(() => {});
    });
    const abortWrap = mount(BackupsView, { global: { plugins: [router, ui] } });
    await nextTick();
    expect(signals.length).toBeGreaterThan(0);
    expect(signals.every((s) => !s.aborted)).toBe(true);
    abortWrap.unmount();
    expect(signals.every((s) => s.aborted)).toBe(true);

    // StorageTab has zero textbook IAM essay cards, zero filler subtitles, and renders EmptyState
    const storageEmpty = mount(StorageTab, {
      props: { policies: [], settings: null, summary: null, loading: false, error: null },
      global: { plugins: [ui] },
    });
    expect(storageEmpty.text()).not.toContain('Edge-Node Write-Only S3 Posture');
    expect(storageEmpty.text()).not.toContain('Control-Plane Read-Only S3 Auditor');
    expect(storageEmpty.text()).not.toContain('s3:PutObject');
    expect(storageEmpty.findAll('.summary-subtitle')).toHaveLength(0);
    expect(storageEmpty.findAll('.empty-panel').length).toBeGreaterThanOrEqual(2);
    expect(storageEmpty.text()).toContain('No X25519 public keys configured');
    storageEmpty.unmount();

    // BackupPolicyDrawer uses 36px .input, .input-unit-group, and .ui-switch controls
    const bpDrawer = mount(BackupPolicyDrawer, {
      props: { open: true, policy: null, hosts: [], defaultPublicKey: null },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelectorAll('#backup-policy-form .input-sm')).toHaveLength(0);
    expect(document.body.querySelectorAll('#backup-policy-form .input-unit-group').length).toBeGreaterThanOrEqual(2);
    expect(document.body.querySelectorAll('#backup-policy-form input[type="checkbox"].ui-switch').length).toBeGreaterThanOrEqual(2);
    bpDrawer.unmount();
  });

  it('AlertsView, IncidentsTab, IncidentRcaPanel, SloTab, and CertExpiryRadarTab adopt Bento summary, EmptyState, and MetricBar', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/alerts/rules')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                id: 'rule-1',
                workspace_id: WS_ID,
                name: 'CPU > 90%',
                metric_name: 'cpu_pct',
                operator: 'gt',
                threshold: 90,
                window_secs: 60,
                severity: 'critical',
                target_scope: {},
                notify_channels: ['webhook'],
                silenced_until: null,
                enabled: true,
                created_at: '2026-12-01T00:00:00Z',
                updated_at: '2026-12-01T00:00:00Z',
              },
            ],
            meta: { request_id: 'r-rule', has_more: false },
          }),
        );
      }
      if (url.includes('/api/v1/alerts/certs')) {
        return Promise.resolve(
          jsonRes({
            data: {
              items: [],
              summary: { total: 0, ok: 0, warning: 0, critical: 0, error: 0, unknown: 0 },
            },
            meta: { request_id: 'r-cert' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/alerts?tab=incidents');
    await router.isReady();

    const alertsWrap = mount(AlertsView, { global: { plugins: [router, ui] } });
    await flushPromises();

    // Crisp PageHeader & Bento summary icons with zero filler subtitles
    expect(alertsWrap.find('.view-desc').exists()).toBe(false);
    const alertTiles = alertsWrap.findAll('.summary-item');
    expect(alertTiles).toHaveLength(4);
    for (const tile of alertTiles) {
      expect(tile.find('.summary-icon svg').exists()).toBe(true);
    }
    expect(alertsWrap.findAll('.summary-subtitle')).toHaveLength(0);
    expect(alertTiles[2].find('[role="meter"]').attributes('aria-valuenow')).toBe('100');
    expect(alertTiles[2].find('.metric-bar-root').classes()).toContain('tone-sky');
    expect(alertTiles[2].find('.metric-bar-root').classes()).not.toContain('tone-danger');

    // Empty IncidentsTab uses Wave A EmptyState
    const incEmpty = alertsWrap.findComponent(IncidentsTab).find('.empty-panel');
    expect(incEmpty.exists()).toBe(true);
    expect(incEmpty.find('.empty-icon-badge svg').exists()).toBe(true);
    expect(incEmpty.text()).toContain('All systems nominal — 0 active incidents');

    // Empty AlertRulesTab uses Wave A EmptyState when rules list is empty
    await alertsWrap.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    expect(alertsWrap.text()).toContain('CPU > 90%');

    // CertExpiryRadarTab uses Bento icons + EmptyState
    await alertsWrap.findAll('[role="tab"]')[3].trigger('click');
    await flushPromises();
    const certTab = alertsWrap.findComponent(CertExpiryRadarTab);
    expect(certTab.findAll('.summary-icon svg')).toHaveLength(4);
    for (const svg of certTab.findAll('.summary-icon svg')) {
      expect(svg.findAll('path, ellipse, rect, line, polyline, polygon').length).toBeGreaterThan(0);
    }
    expect(certTab.findAll('.summary-subtitle')).toHaveLength(0);
    expect(certTab.find('.empty-panel').exists()).toBe(true);

    alertsWrap.unmount();

    // AlertRuleModal contains zero Rust ..= syntax, uses .input-unit-group + .ui-switch, and masks inline channel secrets
    const ruleModal = mount(AlertRuleModal, {
      props: {
        open: true,
        rule: {
          id: 'rule-edit-secret-mask',
          workspace_id: WS_ID,
          name: 'High CPU',
          metric_name: 'cpu_pct',
          operator: 'gt',
          threshold: 85,
          window_secs: 60,
          severity: 'warning',
          notify_channels: [
            { kind: 'webhook', url: 'https://hooks.example.com/alert', secret: '****wh01' },
            { kind: 'telegram', chat_id: '-100123', bot_token: '****tg02' },
          ],
          target_scope: {},
          silenced_until: null,
          enabled: true,
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        },
        hosts: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.textContent).not.toContain('..=');
    expect(document.body.querySelectorAll('.rule-dialog .input-unit-group').length).toBeGreaterThanOrEqual(1);
    expect(document.body.querySelectorAll('.rule-dialog input[type="checkbox"].ui-switch').length).toBeGreaterThanOrEqual(3);
    const ruleSecrets = document.body.querySelectorAll<HTMLInputElement>('.rule-dialog .input-secret-group input');
    expect(ruleSecrets).toHaveLength(2);
    expect(ruleSecrets[0]?.getAttribute('type')).toBe('password');
    expect(ruleSecrets[1]?.getAttribute('type')).toBe('password');
    const ruleWhToggle = document.body.querySelector<HTMLButtonElement>('[data-testid="toggle-rule-webhook-secret"]');
    const ruleTgToggle = document.body.querySelector<HTMLButtonElement>('[data-testid="toggle-rule-telegram-token"]');
    expect(ruleWhToggle?.getAttribute('aria-pressed')).toBe('false');
    expect(ruleTgToggle?.getAttribute('aria-pressed')).toBe('false');
    ruleWhToggle?.click();
    await nextTick();
    expect(ruleSecrets[0]?.getAttribute('type')).toBe('text');
    expect(ruleWhToggle?.getAttribute('aria-pressed')).toBe('true');
    ruleTgToggle?.click();
    await nextTick();
    expect(ruleSecrets[1]?.getAttribute('type')).toBe('text');
    expect(ruleTgToggle?.getAttribute('aria-pressed')).toBe('true');
    ruleModal.unmount();

    // IncidentRcaPanel compact EmptyState + completed timeline preserving started_at/otel_error_span/incident_opened
    const completedRca: IncidentRcaReportDto = {
      id: 'rca-1',
      workspace_id: WS_ID,
      incident_id: INC_ID,
      status: 'completed',
      engine: 'deterministic',
      root_cause_summary: 'Disk pressure correlated with failed OTel requests.',
      timeline_json: [
        { ts: '2026-12-07T01:00:00Z', kind: 'incident_opened', severity: 'critical', title: 'High Disk' },
        { ts: '2026-12-07T01:00:30Z', kind: 'otel_error_span', service: 'api', span: 'POST /write', http_status: 500, duration_us: 12000 },
      ],
      evidence_json: {
        otel_spans: [
          { started_at: '2026-12-07T01:00:30Z', service_name: 'api', span_name: 'POST /write', http_status: 500, duration_us: 12000 },
        ],
      },
      remediation_steps: ['Prune expired log archives'],
      error_message: null,
      locked_until: null,
      requested_by: ADMIN_ID,
      created_at: '2026-12-07T01:01:00Z',
      completed_at: '2026-12-07T01:01:05Z',
    };

    let returnCompletedRca = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      if (!returnCompletedRca) {
        return Promise.resolve(jsonRes({ error: { code: 'NOT_FOUND', message: 'Missing', request_id: 'r404' } }, 404));
      }
      return Promise.resolve(jsonRes({ data: completedRca, meta: { request_id: 'r-ok' } }));
    });

    const incObj = {
      id: INC_ID,
      workspace_id: WS_ID,
      rule_id: 'rule-1',
      node_id: NODE_ID,
      fingerprint: 'fp-disk',
      severity: 'critical' as const,
      status: 'open' as const,
      title: 'High Disk',
      summary: 'disk_pct > 90',
      acknowledged_by: null,
      opened_at: '2026-12-07T01:00:00Z',
      resolved_at: null,
    };

    const rcaEmptyWrap = mount(IncidentRcaPanel, {
      props: { incident: incObj, isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();
    const rcaEmptyEl = rcaEmptyWrap.find('[data-testid="rca-empty-state"]');
    expect(rcaEmptyEl.exists()).toBe(true);
    expect(rcaEmptyEl.classes()).toContain('empty-panel');
    expect(rcaEmptyEl.classes()).toContain('is-compact');
    expect(rcaEmptyEl.text()).toContain('InStreamRedactor');
    rcaEmptyWrap.unmount();

    returnCompletedRca = true;
    const rcaDoneWrap = mount(IncidentRcaPanel, {
      props: { incident: incObj, isOperatorOrHigher: true },
      global: { plugins: [ui] },
    });
    await flushPromises();
    expect(rcaDoneWrap.text()).toContain('Incident Opened');
    expect(rcaDoneWrap.text()).toContain('OTel Error Span');
    expect(rcaDoneWrap.text()).toContain('2026-12-07 01:00:30 UTC');
    rcaDoneWrap.unmount();

    // SloTab uses MetricBar with semantic tones (emerald, warning, danger) and EmptyState
    const sloWrap = mount(SloTab, {
      props: {
        slos: [
          { target_id: 'workspace', target_pct: 99.9, actual_pct: 99.98, error_budget_remaining_pct: 80, measured_samples: 50 },
          { target_id: 'cluster:burn', target_pct: 99.9, actual_pct: 99.85, error_budget_remaining_pct: 25, measured_samples: 50 },
          { target_id: 'cluster:exhausted', target_pct: 99.9, actual_pct: 99.1, error_budget_remaining_pct: 0, measured_samples: 50 },
          { target_id: 'cluster:zero', target_pct: 99.9, actual_pct: null, error_budget_remaining_pct: null, measured_samples: 0 },
        ],
        loading: false,
        error: null,
      },
      global: { plugins: [ui] },
    });
    const meters = sloWrap.findAll('table.operational-table [role="meter"]');
    expect(meters).toHaveLength(3);
    expect(sloWrap.findAll('.mobile-cards [role="meter"]')).toHaveLength(3);
    expect(meters[0].attributes('aria-valuenow')).toBe('80');
    expect(sloWrap.findAll('table.operational-table .metric-bar-root')[0].classes()).toContain('tone-emerald');
    expect(sloWrap.findAll('table.operational-table .metric-bar-root')[1].classes()).toContain('tone-warning');
    expect(sloWrap.findAll('table.operational-table .metric-bar-root')[2].classes()).toContain('tone-danger');
    expect(sloWrap.findAll('table.operational-table tbody tr')[3].text()).toContain('--');
    sloWrap.unmount();

    const sloEmpty = mount(SloTab, {
      props: { slos: [], loading: false, error: null },
      global: { plugins: [ui] },
    });
    expect(sloEmpty.find('.empty-panel').exists()).toBe(true);
    sloEmpty.unmount();
  });

  it('AutomationView, GitOpsWebhooksTab, PlaybookEditorDrawer, and ExecutionOutputDrawer render Bento icons, EmptyState, and SystemdOp drawer', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } })),
    );

    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=playbooks');
    await router.isReady();

    const autoWrap = mount(AutomationView, {
      global: { plugins: [router, ui] },
    });
    await flushPromises();
    expect(autoWrap.find('.view-desc').exists()).toBe(false);
    expect(autoWrap.findAll('.summary-icon svg')).toHaveLength(4);
    expect(autoWrap.findAll('.summary-subtitle')).toHaveLength(0);
    expect(autoWrap.find('.empty-panel').exists()).toBe(true);

    // GitOps tab
    await autoWrap.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    const gitopsTab = autoWrap.findComponent(GitOpsWebhooksTab);
    expect(gitopsTab.findAll('.summary-icon svg')).toHaveLength(4);
    expect(gitopsTab.findAll('.summary-subtitle')).toHaveLength(0);
    expect(gitopsTab.find('.empty-panel').exists()).toBe(true);
    autoWrap.unmount();

    // PlaybookEditorDrawer preserves systemd_op, z-[120], .ui-switch, .input-unit-group, and zero ..= Rust syntax
    const drawer = mount(PlaybookEditorDrawer, {
      props: {
        open: true,
        playbook: {
          id: 'pb-sys',
          workspace_id: WS_ID,
          name: 'Restart Kubelet',
          trigger_kind: 'incident',
          trigger_filter: { cooldown_secs: 120 },
          compiled_command: {
            kind: 'systemd_op',
            node_id: NODE_ID,
            unit: 'kubelet.service',
            action: 'restart',
          },
          pre_approved: true,
          enabled: true,
          next_run_at: null,
          locked_until: null,
          last_triggered_at: null,
          created_at: '2026-12-01T00:00:00Z',
        },
        hosts: [],
        policies: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.textContent).not.toContain('..=');
    expect(document.body.textContent).not.toContain('Closed AgentCommand allowlist');
    expect(document.body.textContent).not.toContain('blocks permanently denylisted units');
    expect(document.body.querySelectorAll('.drawer-panel .input-unit-group').length).toBeGreaterThanOrEqual(1);
    expect(document.body.querySelectorAll('.drawer-panel input[type="checkbox"].ui-switch').length).toBeGreaterThanOrEqual(2);
    expect(document.body.querySelector('[data-testid="playbook-systemd-unit-input"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="playbook-systemd-action-select"]')).not.toBeNull();
    drawer.unmount();

    // ExecutionOutputDrawer renders clean metadata inside SlideOverDrawer
    const outDrawer = mount(ExecutionOutputDrawer, {
      props: {
        open: true,
        entry: {
          id: 'exec-1',
          playbookName: 'Restart Kubelet',
          commandKind: 'systemd_op',
          nodeLabel: 'edge-01',
          triggerSource: 'manual',
          durationMs: 48,
          status: 'succeeded',
          occurredAt: '2026-12-07T02:00:00Z',
          compiledCommand: { kind: 'systemd_op', node_id: NODE_ID, unit: 'kubelet.service', action: 'restart' },
          output: 'restarted kubelet.service',
          error: null,
          detail: null,
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelector('.drawer-panel')?.textContent).toContain('restarted kubelet.service');
    outDrawer.unmount();
  });

  it('GitOpsWebhooksTab and AutomationView positive coverage metrics never render danger tone at 90-100%', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/automation/gitops/webhooks')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                id: 'wh-1',
                workspace_id: WS_ID,
                name: 'qa-gitops-sync',
                target_kind: 'playbook',
                target_id: 'pb-1',
                require_approval: true,
                is_enabled: true,
                last_triggered_at: null,
                last_status: null,
                last_error: null,
                created_at: '2026-12-07T00:00:00Z',
              },
            ],
            meta: { request_id: 'r-wh', has_more: false },
          }),
        );
      }
      if (url.includes('/api/v1/automation/playbooks')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                id: 'pb-1',
                workspace_id: WS_ID,
                name: 'Restart Kubelet',
                trigger_kind: 'manual',
                trigger_filter: { cooldown_secs: 60 },
                compiled_command: { kind: 'systemd_op', node_id: NODE_ID, unit: 'kubelet.service', action: 'restart' },
                pre_approved: true,
                enabled: true,
                next_run_at: null,
                locked_until: null,
                last_triggered_at: null,
                created_at: '2026-12-07T00:00:00Z',
              },
            ],
            meta: { request_id: 'r-pb', has_more: false },
          }),
        );
      }
      if (url.includes('/api/v1/audit')) {
        const events = Array.from({ length: 10 }, (_, idx) => ({
          id: `aud-${idx}`,
          workspace_id: WS_ID,
          actor_id: ADMIN_ID,
          action: idx === 0 ? 'automation.playbook.failed' : 'automation.playbook.executed',
          target_type: 'playbook',
          target_id: 'pb-1',
          metadata: {
            playbook_id: 'pb-1',
            playbook_name: 'Restart Kubelet',
            command_kind: 'systemd_op',
            status: idx === 0 ? 'failed' : 'succeeded',
            duration_ms: 42,
          },
          occurred_at: '2026-12-07T01:00:00Z',
        }));
        return Promise.resolve(jsonRes({ data: events, meta: { request_id: 'r-aud', has_more: false } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });

    const router = createAppRouter(createMemoryHistory());
    await router.push('/automation?tab=playbooks');
    await router.isReady();

    const autoWrap = mount(AutomationView, { global: { plugins: [router, ui] } });
    await flushPromises();

    // AutomationView: Active Playbooks (100%) & Success Rate (9/10 = 90%, neutral tile tone) never turn red
    const autoTiles = autoWrap.findAll('.summary-item');
    expect(autoTiles[0].find('[role="meter"]').attributes('aria-valuenow')).toBe('100');
    expect(autoTiles[0].find('.metric-bar-root').classes()).toContain('tone-sky');
    expect(autoTiles[0].find('.metric-bar-root').classes()).not.toContain('tone-danger');
    expect(autoTiles[2].find('[role="meter"]').attributes('aria-valuenow')).toBe('90');
    expect(autoTiles[2].find('.metric-bar-root').classes()).toContain('tone-emerald');
    expect(autoTiles[2].find('.metric-bar-root').classes()).not.toContain('tone-danger');

    // GitOpsWebhooksTab: Enabled (1/1 = 100%) and 4-Eyes Protected (1/1 = 100%) never render danger
    await autoWrap.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    const gitopsTab = autoWrap.findComponent(GitOpsWebhooksTab);
    const gitopsTiles = gitopsTab.findAll('.summary-item');
    expect(gitopsTiles[1].find('.summary-label').text()).toContain('Enabled');
    expect(gitopsTiles[1].find('[role="meter"]').attributes('aria-valuenow')).toBe('100');
    expect(gitopsTiles[1].find('.metric-bar-root').classes()).toContain('tone-emerald');
    expect(gitopsTiles[1].find('.metric-bar-root').classes()).not.toContain('tone-danger');

    expect(gitopsTiles[2].find('.summary-label').text()).toContain('4-Eyes Protected');
    expect(gitopsTiles[2].find('[role="meter"]').attributes('aria-valuenow')).toBe('100');
    expect(gitopsTiles[2].find('.metric-bar-root').classes()).toContain('tone-sky');
    expect(gitopsTiles[2].find('.metric-bar-root').classes()).not.toContain('tone-danger');

    autoWrap.unmount();
  });

  it('SettingsView, GeneralSecurityTab, RbacAccessTab, ChannelsTab, and AuditLedgerTab use Wave A tonal cards and EmptyState', async () => {
    const tgMembers: TelegramMemberDto[] = [
      {
        user_id: ADMIN_ID,
        email: 'admin@local',
        display_name: 'Admin',
        role: 'admin',
        is_active: true,
        telegram_user_id: 987654321,
        created_at: '2026-12-01T00:00:00Z',
      },
    ];
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/settings')) {
        return Promise.resolve(
          jsonRes({
            data: makeSettings({
              webhook_url: 'https://hooks.example.com/alerts',
              webhook_secret_masked: '****wh01',
              telegram_chat_id: '-10012345',
              telegram_bot_token_masked: '****tg02',
            }),
            meta: { request_id: 'r-set' },
          }),
        );
      }
      if (url.includes('/api/v1/workspaces/members')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                workspace_id: WS_ID,
                user_id: ADMIN_ID,
                email: 'admin@local',
                display_name: 'Admin',
                role: 'admin',
                totp_enabled: true,
                is_active: true,
                created_at: '2026-12-01T00:00:00Z',
              },
            ],
            meta: { request_id: 'r-mem', has_more: false },
          }),
        );
      }
      if (url.includes('/api/v1/automation/telegram/members')) {
        return Promise.resolve(jsonRes({ data: tgMembers, meta: { request_id: 'r-tg' } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });

    const settingsWrap = mount(SettingsView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(settingsWrap.find('.view-desc').exists()).toBe(false);

    // GeneralSecurityTab renders config-container, 2-col SLO & guard switch-cards, and Tier-3 .input-unit-group tiles
    expect(TIER3_SETTINGS_SPECS.every((s) => !s.label.includes('(secs)') && !s.label.includes('(days)'))).toBe(true);
    const genTab = settingsWrap.findComponent(GeneralSecurityTab);
    expect(genTab.find('.gen-stack').classes()).toContain('config-container');
    expect(genTab.find('.slo-grid').exists()).toBe(true);
    expect(genTab.findAll('.slo-grid .input-unit-group')).toHaveLength(2);
    expect(genTab.findAll('.guard-checks .switch-card')).toHaveLength(1);
    expect(genTab.find('[data-testid="require-mfa-checkbox"]').classes()).toContain('ui-switch');
    expect(genTab.find('[data-testid="governance-mode-team_four_eyes"]').exists()).toBe(true);
    expect(genTab.find('[data-testid="governance-mode-solo_devops"]').exists()).toBe(true);
    expect(genTab.findAll('.policy-rows .input-unit-group')).toHaveLength(12);
    expect(genTab.findAll('.helper-copy')).toHaveLength(0);
    expect(genTab.findAll('.settings-card-icon svg').length).toBeGreaterThanOrEqual(1);

    // RbacAccessTab renders Telegram 4-Eyes pill & EmptyState on empty API keys
    await settingsWrap.findAll('[role="tab"]')[1].trigger('click');
    await flushPromises();
    const rbacTab = settingsWrap.findComponent(RbacAccessTab);
    expect(rbacTab.text()).toContain('987654321');
    expect(rbacTab.text()).toContain('4-Eyes Ready');
    expect(rbacTab.find('.empty-panel').exists()).toBe(true);

    // ChannelsTab renders config-container, .tg-access-link, and masked secret password inputs with reveal toggles
    await settingsWrap.findAll('[role="tab"]')[2].trigger('click');
    await flushPromises();
    const chTab = settingsWrap.findComponent(ChannelsTab);
    expect(chTab.find('.ch-stack').classes()).toContain('config-container');
    expect(chTab.find('.tg-access-link').exists()).toBe(true);
    expect(chTab.findAll('.ch-card-icon svg')).toHaveLength(2);
    expect(chTab.findAll('.helper-copy')).toHaveLength(0);

    const secretInputs = chTab.findAll<HTMLInputElement>('.input-secret-group input');
    expect(secretInputs).toHaveLength(2);
    expect(secretInputs[0].attributes('type')).toBe('password');
    expect(secretInputs[1].attributes('type')).toBe('password');

    const whToggle = chTab.find('[data-testid="toggle-webhook-secret"]');
    const tgToggle = chTab.find('[data-testid="toggle-telegram-token"]');
    expect(whToggle.attributes('aria-pressed')).toBe('false');
    expect(tgToggle.attributes('aria-pressed')).toBe('false');

    await whToggle.trigger('click');
    expect(secretInputs[0].attributes('type')).toBe('text');
    expect(whToggle.attributes('aria-pressed')).toBe('true');
    await whToggle.trigger('click');
    expect(secretInputs[0].attributes('type')).toBe('password');
    expect(whToggle.attributes('aria-pressed')).toBe('false');

    await tgToggle.trigger('click');
    expect(secretInputs[1].attributes('type')).toBe('text');
    expect(tgToggle.attributes('aria-pressed')).toBe('true');
    await tgToggle.trigger('click');
    expect(secretInputs[1].attributes('type')).toBe('password');
    expect(tgToggle.attributes('aria-pressed')).toBe('false');

    // AuditLedgerTab renders EmptyState when no events exist
    await settingsWrap.findAll('[role="tab"]')[3].trigger('click');
    await flushPromises();
    expect(settingsWrap.findComponent(AuditLedgerTab).find('.empty-panel').exists()).toBe(true);

    settingsWrap.unmount();

    // ChannelsTab with null settings renders compact EmptyState
    const chNull = mount(ChannelsTab, {
      props: { settings: null, boundAdminCount: 0 },
      global: { plugins: [router, ui] },
    });
    expect(chNull.find('.empty-panel.is-compact').exists()).toBe(true);
    chNull.unmount();
  });

  it('Wave D4: fresh PlaybookEditorDrawer & BackupPolicyDrawer suppress premature empty-name alert until touched/blurred/submitted, while GeneralSecurityTab mounts .config-container & .readonly-box', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() =>
      Promise.resolve(jsonRes({ data: {}, meta: { request_id: 'r-d4' } })),
    );

    const sampleHost = {
      id: NODE_ID,
      workspace_id: WS_ID,
      cluster_id: null,
      hostname: 'edge-01',
      runtime_kind: 'docker' as const,
      status: 'online' as const,
      agent_version: '0.2.0',
      os_arch: 'linux/amd64',
      host_shell_enabled: false,
      last_heartbeat_at: '2026-12-07T00:00:00Z',
      checked_at: '2026-12-07T00:00:00Z',
      metadata: {},
      tunnel_connected: true,
      tunnel_rtt_ms: 4,
      dropped_logs_total: 0,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-07T00:00:00Z',
    };

    // 1. PlaybookEditorDrawer (create mode: playbook = null)
    const pbDrawer = mount(PlaybookEditorDrawer, {
      props: {
        open: true,
        playbook: null,
        hosts: [sampleHost],
        policies: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    const pbSubmitBtn = document.body.querySelector<HTMLButtonElement>('button[form="playbook-editor-form"]');
    expect(pbSubmitBtn?.disabled).toBe(true);
    expect(document.body.querySelectorAll('.drawer-panel [role="alert"]')).toHaveLength(0);
    expect(document.body.textContent).not.toContain('Playbook name is required.');

    // Blurring empty name reveals alert while keeping submit disabled
    const pbNameInput = document.body.querySelector<HTMLInputElement>('[data-testid="playbook-name-input"]');
    expect(pbNameInput).not.toBeNull();
    expect(pbNameInput?.getAttribute('aria-invalid')).toBe('false');
    pbNameInput?.dispatchEvent(new FocusEvent('blur'));
    await nextTick();
    expect(pbNameInput?.getAttribute('aria-invalid')).toBe('true');
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Playbook name is required.');
    expect(pbSubmitBtn?.disabled).toBe(true);

    // Reopening drawer resets touched state so no red alert flashes
    await pbDrawer.setProps({ open: false });
    await nextTick();
    await pbDrawer.setProps({ open: true });
    await nextTick();
    expect(document.body.querySelectorAll('.drawer-panel [role="alert"]')).toHaveLength(0);
    expect(document.body.querySelector<HTMLButtonElement>('button[form="playbook-editor-form"]')?.disabled).toBe(true);

    // Submitting untouched empty-name form reveals error and sends zero network calls
    document.body.querySelector<HTMLFormElement>('#playbook-editor-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Playbook name is required.');

    // Re-query input after SlideOverDrawer v-if reopen and verify valid name surfaces non-name error (missing container ID)
    const pbNameAfterReopen = document.body.querySelector<HTMLInputElement>('[data-testid="playbook-name-input"]');
    expect(pbNameAfterReopen).not.toBeNull();
    if (pbNameAfterReopen) {
      pbNameAfterReopen.value = 'Restart Nginx';
      pbNameAfterReopen.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(pbNameAfterReopen?.getAttribute('aria-invalid')).toBe('false');
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Container ID or name is required.');
    expect(document.body.querySelector<HTMLButtonElement>('button[form="playbook-editor-form"]')?.disabled).toBe(true);

    // Clearing name back to empty after touch keeps empty-name error visible
    if (pbNameAfterReopen) {
      pbNameAfterReopen.value = '';
      pbNameAfterReopen.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Playbook name is required.');
    pbDrawer.unmount();
    document.body.innerHTML = '';

    // 2. BackupPolicyDrawer (create mode: policy = null)
    const bpDrawer = mount(BackupPolicyDrawer, {
      props: {
        open: true,
        policy: null,
        hosts: [sampleHost],
        defaultPublicKey: '11'.repeat(32),
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();

    const bpSubmitBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="policy-save-btn"]');
    expect(bpSubmitBtn?.disabled).toBe(true);
    expect(document.body.querySelectorAll('.drawer-panel [role="alert"]')).toHaveLength(0);
    expect(document.body.textContent).not.toContain('Policy name is required.');

    // Blurring empty policy name reveals alert while keeping submit disabled
    const bpNameInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-name-input"]');
    expect(bpNameInput).not.toBeNull();
    bpNameInput?.dispatchEvent(new FocusEvent('blur'));
    await nextTick();
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Policy name is required.');
    expect(bpSubmitBtn?.disabled).toBe(true);

    // Reopening drawer resets touched state
    await bpDrawer.setProps({ open: false });
    await nextTick();
    await bpDrawer.setProps({ open: true });
    await nextTick();
    expect(document.body.querySelectorAll('.drawer-panel [role="alert"]')).toHaveLength(0);

    // Direct submit while untouched reveals error and makes zero network requests
    document.body.querySelector<HTMLFormElement>('#backup-policy-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Policy name is required.');

    // Re-query input after SlideOverDrawer v-if reopen; entering valid name clears alert and enables submit
    const bpNameAfterReopen = document.body.querySelector<HTMLInputElement>('[data-testid="policy-name-input"]');
    expect(bpNameAfterReopen).not.toBeNull();
    if (bpNameAfterReopen) {
      bpNameAfterReopen.value = 'pg-nightly';
      bpNameAfterReopen.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.querySelectorAll('.drawer-panel [role="alert"]')).toHaveLength(0);
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="policy-save-btn"]')?.disabled).toBe(false);

    // Non-name validation error renders immediately once name is populated
    const bpTimeoutInput = document.body.querySelector<HTMLInputElement>('[data-testid="policy-timeout-input"]');
    if (bpTimeoutInput) {
      bpTimeoutInput.value = '5';
      bpTimeoutInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.querySelector('.drawer-panel [role="alert"]')?.textContent).toContain('Job timeout must be an integer between 60 and 14400 seconds.');
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="policy-save-btn"]')?.disabled).toBe(true);
    bpDrawer.unmount();
    document.body.innerHTML = '';

    // 3. GeneralSecurityTab mounts with .config-container and .readonly-box displaying full 36-char Workspace ID
    const genTab = mount(GeneralSecurityTab, {
      props: { isAdmin: true, settings: makeSettings() },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(genTab.find('.gen-stack.config-container').exists()).toBe(true);
    expect(genTab.find('.setting-row-h.is-wide').exists()).toBe(true);
    const readonlyBox = genTab.find('.copy-row .readonly-box');
    expect(readonlyBox.exists()).toBe(true);
    expect(readonlyBox.text()).toBe(WS_ID);
    genTab.unmount();
  });

  it('Wave E2-B: enforces 36px form/modal/drawer height parity, 32px header-extra button parity, 8px spacing classes, and >= 24px switch targets across Governance views', async () => {
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=general');
    await router.isReady();

    // 1. GeneralSecurityTab: .copy-row Copy button & form CTAs use 36px .btn (no .btn-sm)
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    const genTab = mount(GeneralSecurityTab, {
      props: { isAdmin: true, settings: makeSettings() },
      global: { plugins: [ui] },
    });
    await nextTick();
    const copyWsBtn = genTab.find('.copy-row button');
    expect(copyWsBtn.exists()).toBe(true);
    expect(copyWsBtn.classes()).toContain('btn');
    expect(copyWsBtn.classes()).toContain('btn-secondary');
    expect(copyWsBtn.classes()).not.toContain('btn-sm');
    await copyWsBtn.trigger('click');
    expect(writeText).toHaveBeenCalledWith(WS_ID);

    const saveDefaultsBtn = genTab.find('form.setting-form button[type="submit"]');
    expect(saveDefaultsBtn.classes()).toContain('btn');
    expect(saveDefaultsBtn.classes()).not.toContain('btn-sm');
    const disableTotpBtn = genTab.find('.disable-wrap button');
    expect(disableTotpBtn.classes()).toContain('btn');
    expect(disableTotpBtn.classes()).not.toContain('btn-sm');
    genTab.unmount();

    // 2. ChannelsTab: Test Delivery uses 32px .btn-sm; Save Channel Settings uses 36px .btn (no .btn-sm)
    const chTab = mount(ChannelsTab, {
      props: {
        settings: makeSettings({
          webhook_url: 'https://hooks.example.com/alerts',
          telegram_chat_id: '-10012345',
        }),
        boundAdminCount: 1,
      },
      global: { plugins: [router, ui] },
    });
    await nextTick();
    const testDeliveryBtns = chTab.findAll('.ch-head button');
    expect(testDeliveryBtns).toHaveLength(2);
    for (const btn of testDeliveryBtns) {
      expect(btn.classes()).toContain('btn');
      expect(btn.classes()).toContain('btn-sm');
      expect(btn.classes()).not.toContain('btn-xs');
    }
    const saveChBtn = chTab.find('[data-testid="save-channels-btn"]');
    expect(saveChBtn.classes()).toContain('btn');
    expect(saveChBtn.classes()).not.toContain('btn-sm');
    chTab.unmount();

    // 3. RbacAccessTab: inline Invite Member & Issue API Key submit buttons use 36px .btn (no .btn-sm)
    const rbacTab = mount(RbacAccessTab, {
      props: {
        members: [],
        telegramMembers: [],
        apiKeys: [],
        loading: false,
        error: null,
      },
      global: { plugins: [ui] },
    });
    await rbacTab.find('[data-testid="invite-member-toggle-btn"]').trigger('click');
    await nextTick();
    const inviteSubmit = rbacTab.find('[data-testid="member-submit-form"] button[type="submit"]');
    expect(inviteSubmit.classes()).toContain('btn');
    expect(inviteSubmit.classes()).not.toContain('btn-sm');

    const createKeyToggle = rbacTab.findAll('button').find((b) => b.text().trim() === 'Create API Key');
    await createKeyToggle?.trigger('click');
    await nextTick();
    const issueKeyBtn = rbacTab.findAll('form.inline-form button[type="submit"]').find((b) => b.text().trim() === 'Issue Key');
    expect(issueKeyBtn).toBeDefined();
    expect(issueKeyBtn?.classes()).toContain('btn');
    expect(issueKeyBtn?.classes()).not.toContain('btn-sm');
    rbacTab.unmount();

    // 4. PlaybookEditorDrawer & BackupPolicyDrawer: footers use 36px .btn (no .btn-sm); preset chips use .preset-chip-btn
    const pbDrawer = mount(PlaybookEditorDrawer, {
      props: {
        open: true,
        playbook: {
          id: 'pb-sys-2',
          workspace_id: WS_ID,
          name: 'Restart Kubelet',
          trigger_kind: 'incident',
          trigger_filter: { cooldown_secs: 60 },
          compiled_command: { kind: 'systemd_op', node_id: NODE_ID, unit: 'kubelet.service', action: 'restart' },
          pre_approved: false,
          enabled: true,
          next_run_at: null,
          locked_until: null,
          last_triggered_at: null,
          created_at: '2026-12-01T00:00:00Z',
        },
        hosts: [],
        policies: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const pbFooterBtns = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.drawer-panel > footer button'));
    expect(pbFooterBtns).toHaveLength(2);
    for (const btn of pbFooterBtns) {
      expect(btn.classList.contains('btn')).toBe(true);
      expect(btn.classList.contains('btn-sm')).toBe(false);
    }
    const presetChips = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.preset-chips button'));
    expect(presetChips.length).toBeGreaterThan(0);
    for (const chip of presetChips) {
      expect(chip.classList.contains('preset-chip-btn')).toBe(true);
    }
    pbDrawer.unmount();
    document.body.innerHTML = '';

    const bpDrawer = mount(BackupPolicyDrawer, {
      props: { open: true, policy: null, hosts: [], defaultPublicKey: '11'.repeat(32) },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const bpFooterBtns = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.drawer-panel > footer button'));
    expect(bpFooterBtns).toHaveLength(2);
    for (const btn of bpFooterBtns) {
      expect(btn.classList.contains('btn')).toBe(true);
      expect(btn.classList.contains('btn-sm')).toBe(false);
    }
    bpDrawer.unmount();
    document.body.innerHTML = '';

    // 5. BackupJobLogDrawer: header-extra refresh button matches 32px SlideOverDrawer close button (.btn-sm.icon-btn.w-8.h-8.max-md:h-11.max-md:w-11)
    const logDrawer = mount(BackupJobLogDrawer, {
      props: {
        open: true,
        run: {
          id: 'run-log-1',
          workspace_id: WS_ID,
          policy_id: POLICY_ID,
          node_id: NODE_ID,
          trigger_kind: 'manual',
          status: 'succeeded',
          phase: 'completed',
          progress_bytes: 1024,
          throughput_bps: 512,
          artifact_uri: 's3://corp/1.k8sbk',
          sha256_manifest: 'aa'.repeat(32),
          bytes_uncompressed: 2048,
          bytes_compressed: 1024,
          error_message: null,
          started_at: '2026-12-07T01:00:00Z',
          finished_at: '2026-12-07T01:01:00Z',
          verified_at: '2026-12-07T01:02:00Z',
          source_run_id: null,
          pre_restore_run_id: null,
          run_metadata: { log_tail: ['ok'] },
        },
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const refreshLogsBtn = document.body.querySelector<HTMLButtonElement>('button[aria-label="Refresh job logs"]');
    expect(refreshLogsBtn).not.toBeNull();
    expect(refreshLogsBtn?.classList.contains('btn-sm')).toBe(true);
    expect(refreshLogsBtn?.classList.contains('icon-btn')).toBe(true);
    expect(refreshLogsBtn?.classList.contains('w-8')).toBe(true);
    expect(refreshLogsBtn?.classList.contains('h-8')).toBe(true);
    expect(refreshLogsBtn?.classList.contains('max-md:h-11')).toBe(true);
    expect(refreshLogsBtn?.classList.contains('max-md:w-11')).toBe(true);
    expect(refreshLogsBtn?.classList.contains('btn-xs')).toBe(false);
    logDrawer.unmount();
    document.body.innerHTML = '';

    // 6. AlertRuleModal: .silence-row Clear button uses 36px .btn (no .btn-xs) and clears value cleanly
    const ruleModal = mount(AlertRuleModal, {
      props: {
        open: true,
        rule: {
          id: 'rule-silenced',
          workspace_id: WS_ID,
          name: 'Silenced Rule',
          metric_name: 'cpu_pct',
          operator: 'gt',
          threshold: 90,
          window_secs: 60,
          severity: 'warning',
          notify_channels: ['webhook'],
          target_scope: {},
          silenced_until: '2026-12-10T12:00:00Z',
          enabled: true,
          created_at: '2026-12-07T00:00:00Z',
          updated_at: '2026-12-07T00:00:00Z',
        },
        hosts: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const silenceClearBtn = document.body.querySelector<HTMLButtonElement>('.silence-row button');
    expect(silenceClearBtn).not.toBeNull();
    expect(silenceClearBtn?.classList.contains('btn')).toBe(true);
    expect(silenceClearBtn?.classList.contains('btn-xs')).toBe(false);
    silenceClearBtn?.click();
    await nextTick();
    expect(document.body.querySelector<HTMLInputElement>('.silence-row input')?.value).toBe('');
    ruleModal.unmount();
    document.body.innerHTML = '';

    // 7. RotateApiKeyModal: .exp-row Clear button uses 36px .btn (no .btn-xs) & Step 2 footer Done uses 36px .btn (no .btn-sm)
    vi.spyOn(useAppStore(), 'requestStepUp').mockResolvedValue('sup-e2b-ak');
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      if (String(input).includes('/api/v1/auth/api-keys/ak-1/rotate') && init?.method === 'POST') {
        return Promise.resolve(
          jsonRes({
            data: {
              id: 'ak-2',
              rotated_from_id: 'ak-1',
              label: 'ci-key',
              api_key: 'k8s_e2b_rotated_tok_test',
              workspace_id: WS_ID,
              max_role: 'operator',
              allowed_cidrs: [],
              grace_secs: 3600,
              grace_expires_at: '2026-12-08T04:00:00Z',
              expires_at: '2027-03-01T00:00:00Z',
              created_at: '2026-12-08T03:00:00Z',
            },
            meta: { request_id: 'r-rot-e2b' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0' } }));
    });
    const rotModal = mount(RotateApiKeyModal, {
      props: {
        open: true,
        apiKey: {
          id: 'ak-1',
          label: 'ci-key',
          user_id: ADMIN_ID,
          workspace_id: WS_ID,
          key_preview: 'k8s_••••1234',
          max_role: 'operator',
          allowed_cidrs: [],
          rotated_from_id: null,
          last_used_at: null,
          expires_at: '2027-03-01T00:00:00Z',
          revoked_at: null,
          created_at: '2026-12-01T00:00:00Z',
        },
        requireFourEyes: false,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    const expInput = document.body.querySelector<HTMLInputElement>('[data-testid="apikey-expires-at-input"]');
    expect(expInput).not.toBeNull();
    if (expInput) {
      expInput.value = '2027-06-15T14:30';
      expInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    const expClearBtn = document.body.querySelector<HTMLButtonElement>('.exp-row button');
    expect(expClearBtn).not.toBeNull();
    expect(expClearBtn?.classList.contains('btn')).toBe(true);
    expect(expClearBtn?.classList.contains('btn-xs')).toBe(false);
    expClearBtn?.click();
    await nextTick();
    expect(expInput?.value).toBe('');
    for (const btn of Array.from(document.body.querySelectorAll<HTMLButtonElement>('.rotate-ak-dialog .modal-actions button'))) {
      expect(btn.classList.contains('btn')).toBe(true);
      expect(btn.classList.contains('btn-sm')).toBe(false);
    }
    document.body.querySelector<HTMLFormElement>('[data-testid="rotate-apikey-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    const doneBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="apikey-rotate-done-btn"]');
    expect(doneBtn).not.toBeNull();
    expect(doneBtn?.classList.contains('btn')).toBe(true);
    expect(doneBtn?.classList.contains('btn-sm')).toBe(false);
    rotModal.unmount();
    document.body.innerHTML = '';

    // 8. CreateGitOpsWebhookModal, BindTelegramUidModal, GitOpsWebhooksTab execute modal, and IncidentDetailDrawer use 36px .btn footers
    const gitModal = mount(CreateGitOpsWebhookModal, {
      props: { open: true, workspaceId: WS_ID, playbooks: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    for (const btn of Array.from(document.body.querySelectorAll<HTMLButtonElement>('.gitops-modal .modal-foot button'))) {
      expect(btn.classList.contains('btn')).toBe(true);
      expect(btn.classList.contains('btn-sm')).toBe(false);
    }
    gitModal.unmount();
    document.body.innerHTML = '';

    const tgModal = mount(BindTelegramUidModal, {
      props: {
        open: true,
        member: {
          user_id: ADMIN_ID,
          email: 'admin@local',
          display_name: 'Admin',
          role: 'admin',
          is_active: true,
          telegram_user_id: null,
          created_at: '2026-12-01T00:00:00Z',
        },
        currentUserId: ADMIN_ID,
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    for (const btn of Array.from(document.body.querySelectorAll<HTMLButtonElement>('.tg-modal .modal-foot button'))) {
      expect(btn.classList.contains('btn')).toBe(true);
      expect(btn.classList.contains('btn-sm')).toBe(false);
    }
    tgModal.unmount();
    document.body.innerHTML = '';

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.includes('/api/v1/automation/gitops/webhooks')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                id: 'wh-e2b',
                workspace_id: WS_ID,
                name: 'deploy-hook',
                target_kind: 'playbook',
                target_id: 'pb-1',
                require_approval: true,
                is_enabled: true,
                last_delivery_at: null,
                last_status: null,
                last_error: null,
                created_at: '2026-12-01T00:00:00Z',
                updated_at: '2026-12-01T00:00:00Z',
              },
            ],
            meta: { request_id: 'r-wh' },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0' } }));
    });
    const gitopsWrap = mount(GitOpsWebhooksTab, {
      props: { isAdmin: true, isOperatorOrHigher: true, workspaceId: WS_ID, playbooks: [] },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await flushPromises();
    await gitopsWrap.find('[data-testid="gitops-execute-wh-e2b"]').trigger('click');
    await nextTick();
    const rawHashBtn = document.body.querySelector<HTMLButtonElement>('.raw-row button');
    expect(rawHashBtn).not.toBeNull();
    expect(rawHashBtn?.classList.contains('btn')).toBe(true);
    expect(rawHashBtn?.classList.contains('btn-xs')).toBe(false);
    for (const btn of Array.from(document.body.querySelectorAll<HTMLButtonElement>('.exec-modal .modal-foot button'))) {
      expect(btn.classList.contains('btn')).toBe(true);
      expect(btn.classList.contains('btn-sm')).toBe(false);
    }
    gitopsWrap.unmount();
    document.body.innerHTML = '';

    const incDrawer = mount(IncidentDetailDrawer, {
      props: {
        open: true,
        incident: {
          id: INC_ID,
          workspace_id: WS_ID,
          rule_id: 'rule-1',
          node_id: NODE_ID,
          fingerprint: 'fp-1',
          severity: 'critical',
          status: 'open',
          title: 'High CPU',
          summary: 'cpu > 90',
          acknowledged_by: null,
          opened_at: '2026-12-07T01:00:00Z',
          resolved_at: null,
        },
        isOperatorOrHigher: true,
        busy: false,
      },
      global: { plugins: [router, ui] },
      attachTo: document.body,
    });
    await nextTick();
    for (const el of Array.from(document.body.querySelectorAll<HTMLElement>('.drawer-panel > footer .btn'))) {
      expect(el.classList.contains('btn-sm')).toBe(false);
    }
    incDrawer.unmount();
    document.body.innerHTML = '';

    // 9. Standalone table switch controls (AlertRulesTab, PoliciesTab, AutomationView) expose .switch-track inside >=24px .switch-btn
    const rulesTab = mount(AlertRulesTab, {
      props: {
        rules: [
          {
            id: 'r-sw',
            workspace_id: WS_ID,
            name: 'CPU Rule',
            metric_name: 'cpu_pct',
            operator: 'gt',
            threshold: 90,
            window_secs: 60,
            severity: 'warning',
            target_scope: {},
            notify_channels: ['webhook'],
            silenced_until: null,
            enabled: true,
            created_at: '2026-12-01T00:00:00Z',
            updated_at: '2026-12-01T00:00:00Z',
          },
        ],
        loading: false,
        error: null,
        hasMore: false,
        busyId: null,
        isOperatorOrHigher: true,
        search: '',
        severityFilter: 'all',
      },
      global: { plugins: [ui] },
    });
    expect(rulesTab.find('button[role="switch"].switch-btn .switch-track .switch-thumb').exists()).toBe(true);
    rulesTab.unmount();

    const polTab = mount(PoliciesTab, {
      props: {
        policies: [
          {
            id: POLICY_ID,
            workspace_id: WS_ID,
            node_id: NODE_ID,
            name: 'pg-nightly',
            driver: 'postgres',
            target_path_or_db: 'app_prod',
            secret_ref: 'env:PG_DSN',
            x25519_public_key: '11'.repeat(32),
            dest_kind: 's3_worm',
            dest_uri: 's3://bk',
            cron_expr: '0 2 * * *',
            retention_count: 7,
            enabled: true,
            next_run_at: '2026-12-08T02:00:00Z',
            locked_until: null,
            timeout_secs: 1800,
            bwlimit_kbps: null,
            auto_verify: true,
            retention_policy: {},
            driver_options: {},
            created_at: '2026-12-01T00:00:00Z',
          },
        ],
        hostNames: new Map([[NODE_ID, 'edge-01']]),
        loading: false,
        error: null,
        busyPolicyId: null,
        isAdmin: true,
        isOperatorOrHigher: true,
        search: '',
      },
      global: { plugins: [ui] },
    });
    expect(polTab.find('button[role="switch"].switch-btn .switch-track .switch-thumb').exists()).toBe(true);
    polTab.unmount();

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      if (String(input).includes('/api/v1/automation/playbooks')) {
        return Promise.resolve(
          jsonRes({
            data: [
              {
                id: 'pb-sw',
                workspace_id: WS_ID,
                name: 'Restart Kubelet',
                trigger_kind: 'incident',
                trigger_filter: { cooldown_secs: 60 },
                compiled_command: { kind: 'systemd_op', node_id: NODE_ID, unit: 'kubelet.service', action: 'restart' },
                pre_approved: true,
                enabled: true,
                next_run_at: null,
                locked_until: null,
                last_triggered_at: null,
                created_at: '2026-12-01T00:00:00Z',
              },
            ],
            meta: { request_id: 'r-pb', has_more: false },
          }),
        );
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-0', has_more: false } }));
    });
    await router.push('/automation?tab=playbooks');
    await router.isReady();
    const autoWrap = mount(AutomationView, { global: { plugins: [router, ui] } });
    await flushPromises();
    expect(autoWrap.find('button[role="switch"].switch-btn .switch-track .switch-thumb').exists()).toBe(true);
    autoWrap.unmount();
  });

  it('UI v5 Wave 2B: GeneralSecurityTab uses 2-column split settings panels, SettingsView non-admin renders split TOTP, and governance drawers use hairline fieldsets without double-nested boxes', async () => {
    // 1. Admin GeneralSecurityTab: 5 two-column .split-section blocks (.split-rail + unified .split-panel), zero legacy .settings-card
    const adminGen = mount(GeneralSecurityTab, {
      props: {
        isAdmin: true,
        settings: makeSettings({ require_four_eyes: true }),
      },
      global: { plugins: [ui] },
    });
    await nextTick();

    expect(adminGen.find('.gen-stack').classes()).toContain('config-container');
    expect(adminGen.findAll('.settings-card')).toHaveLength(0);
    const splitSections = adminGen.findAll('.split-section');
    expect(splitSections).toHaveLength(5);
    for (const sec of splitSections) {
      expect(sec.find('.split-rail .split-title').exists()).toBe(true);
      expect(sec.find('.split-rail .split-desc').exists()).toBe(true);
      expect(sec.find('.split-panel').exists()).toBe(true);
    }
    expect(adminGen.text()).not.toContain('..=');

    // SLO + Governance guards + 4-Eyes approval input sit inside ONE unified .split-panel
    const sloPanel = splitSections[1].find('.split-panel');
    expect(sloPanel.find('.slo-grid').exists()).toBe(true);
    expect(sloPanel.find('.guard-checks').exists()).toBe(true);
    expect(sloPanel.find('[data-testid="approval-request-id-input"]').exists()).toBe(true);
    expect(adminGen.find('form.setting-form button[type="submit"].btn.btn-primary').exists()).toBe(true);
    adminGen.unmount();

    // 2. Non-admin SettingsView (/settings?tab=security): renders .settings-nonadmin with Personal TOTP .split-section
    const auth = useAuthStore();
    auth.setSession('tok-op', {
      id: ADMIN_ID,
      email: 'op@local',
      display_name: 'Operator',
      role: 'operator',
      workspace_id: WS_ID,
      totp_enabled: false,
      workspaces: [{ id: WS_ID, name: 'Ops Core', role: 'operator' }],
    });
    const router = createAppRouter(createMemoryHistory());
    await router.push('/settings?tab=security');
    await router.isReady();
    const nonAdminWrap = mount(SettingsView, { global: { plugins: [router, ui] } });
    await flushPromises();

    const nonAdminBox = nonAdminWrap.find('.settings-nonadmin');
    expect(nonAdminBox.exists()).toBe(true);
    expect(nonAdminBox.findAll('.split-section')).toHaveLength(1);
    expect(nonAdminBox.find('.split-panel [data-testid="enroll-totp-btn"].btn.btn-primary').exists()).toBe(true);
    nonAdminWrap.unmount();

    // 3. PlaybookEditorDrawer: semantic <fieldset class="pb-fieldset"> without double-nested .pb-section/.cmd-box
    const pbDrawer = mount(PlaybookEditorDrawer, {
      props: {
        open: true,
        playbook: null,
        hosts: [],
        policies: [],
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelectorAll('.drawer-panel .pb-section, .drawer-panel .cmd-box')).toHaveLength(0);
    expect(document.body.querySelectorAll('.drawer-panel fieldset.pb-fieldset').length).toBeGreaterThanOrEqual(2);
    expect(document.body.querySelector('.drawer-panel > footer button[type="submit"].btn.btn-primary')).not.toBeNull();
    pbDrawer.unmount();
    document.body.innerHTML = '';

    // 4. BackupPolicyDrawer: groups top identity + conditional driver + destination + retention inside fieldset.bp-fieldset
    const bpDrawer = mount(BackupPolicyDrawer, {
      props: {
        open: true,
        policy: null,
        hosts: [],
        defaultPublicKey: '11'.repeat(32),
      },
      global: { plugins: [ui] },
      attachTo: document.body,
    });
    await nextTick();
    expect(document.body.querySelectorAll('#backup-policy-form fieldset.bp-fieldset')).toHaveLength(4);
    expect(document.body.querySelector('.drawer-panel > footer button[data-testid="policy-save-btn"].btn.btn-primary')).not.toBeNull();
    bpDrawer.unmount();
  });
});
