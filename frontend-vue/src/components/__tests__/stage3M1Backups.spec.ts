import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { nextTick } from 'vue';
import {
  validateBwlimitKbps,
  validateDriverOptions,
  validateRetentionPolicy,
  validateTargetPathOrDb,
  validateTimeoutSecs,
  type BackupPolicyDto,
  type BackupRunDto,
  type BackupStorageSummaryDto,
} from '@/api/backups';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import AppShell from '@/components/layout/AppShell.vue';
import BackupsView from '@/views/BackupsView.vue';
import BackupPolicyDrawer from '@/components/backups/BackupPolicyDrawer.vue';
import BackupJobLogDrawer from '@/components/backups/BackupJobLogDrawer.vue';
import RestoreBackupModal from '@/components/backups/RestoreBackupModal.vue';
import StorageTab from '@/components/backups/StorageTab.vue';

const WS_ID = '11111111-2222-4333-8444-555555555555';
const WS_ALT_ID = '99999999-8888-4777-8666-555555555555';
const APPROVAL_UUID = '01935a7b-4f10-7000-8000-000000000099';
const VALID_PUB = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const VALID_PRIV = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

const jsonRes = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const adminUser = {
  id: 'u-admin',
  email: 'admin@local',
  display_name: 'Admin',
  role: 'admin' as const,
  workspace_id: WS_ID,
  totp_enabled: true,
  workspaces: [
    { id: WS_ID, name: 'Primary Ops', role: 'admin' as const },
    { id: WS_ALT_ID, name: 'Secondary Ops', role: 'admin' as const },
  ],
};

const makeHost = (id: string, hostname: string) => ({
  id,
  workspace_id: WS_ID,
  cluster_id: null,
  hostname,
  runtime_kind: 'docker' as const,
  status: 'online' as const,
  agent_version: '0.2.0',
  os_arch: 'linux/amd64',
  host_shell_enabled: false,
  last_heartbeat_at: '2026-12-01T12:00:00Z',
  checked_at: '2026-12-01T12:00:00Z',
  metadata: {},
  tunnel_connected: true,
  tunnel_rtt_ms: 4,
  dropped_logs_total: 0,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T12:00:00Z',
});

const makePolicy = (overrides: Partial<BackupPolicyDto> = {}): BackupPolicyDto => ({
  id: 'pol-1',
  workspace_id: WS_ID,
  node_id: 'node-1',
  name: 'pg-nightly',
  driver: 'postgres',
  target_path_or_db: 'app_prod',
  secret_ref: 'env:PG_BACKUP_DSN',
  x25519_public_key: VALID_PUB,
  dest_kind: 's3_worm',
  dest_uri: 's3://corp-backups/pg',
  cron_expr: '0 2 * * *',
  retention_count: 14,
  enabled: true,
  next_run_at: '2026-12-02T02:00:00Z',
  locked_until: null,
  timeout_secs: 1800,
  bwlimit_kbps: null,
  auto_verify: true,
  retention_policy: {},
  driver_options: {},
  created_at: '2026-12-01T00:00:00Z',
  ...overrides,
});

const makeRun = (overrides: Partial<BackupRunDto> = {}): BackupRunDto => ({
  id: 'run-1',
  workspace_id: WS_ID,
  policy_id: 'pol-1',
  node_id: 'node-1',
  trigger_kind: 'cron',
  status: 'succeeded',
  phase: 'completed',
  progress_bytes: 524_288,
  throughput_bps: null,
  artifact_uri: 's3://corp-backups/pg/run-1.k8sbk1',
  sha256_manifest: 'aa'.repeat(32),
  bytes_uncompressed: 1_048_576,
  bytes_compressed: 524_288,
  error_message: null,
  started_at: '2026-12-01T12:00:00Z',
  finished_at: '2026-12-01T12:01:00Z',
  verified_at: '2026-12-01T12:02:00Z',
  source_run_id: null,
  pre_restore_run_id: null,
  run_metadata: {},
  ...overrides,
});

async function submitStepUpOtp(code: string): Promise<void> {
  await nextTick();
  const input = document.body.querySelector<HTMLInputElement>('#step-up-totp-code');
  expect(input).not.toBeNull();
  if (input) {
    input.value = code;
    input.dispatchEvent(new Event('input'));
  }
  await nextTick();
  input?.closest('form')?.dispatchEvent(new Event('submit', { cancelable: true }));
  await flushPromises();
}

describe('Stage 3 M1 Enterprise Backups Console (T021)', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('Class 1: validates all 5 backup drivers, timeout, bwlimit, driver_options, and GFS retention specs accurately', () => {
    for (const dbDriver of ['postgres', 'mysql', 'mongodb'] as const) {
      expect(validateTargetPathOrDb(dbDriver, 'orders_db')).toBeNull();
      expect(validateTargetPathOrDb(dbDriver, 'docker:db-ctr-1/orders_db')).toBeNull();
      expect(validateTargetPathOrDb(dbDriver, 'postgres://user:pass@localhost/db')).not.toBeNull();
      expect(validateTargetPathOrDb(dbDriver, 'docker:/orders_db')).not.toBeNull();
      expect(validateTargetPathOrDb(dbDriver, 'docker:ctr/db;whoami')).not.toBeNull();
      expect(validateTargetPathOrDb(dbDriver, '-flag')).not.toBeNull();
    }

    expect(validateTargetPathOrDb('valkey', '/var/lib/valkey/dump.rdb')).toBeNull();
    expect(validateTargetPathOrDb('valkey', 'systemd:valkey-server:/var/lib/valkey/dump.rdb')).toBeNull();
    expect(validateTargetPathOrDb('valkey', 'docker:valkey_1:/data/dump.rdb')).toBeNull();
    expect(validateTargetPathOrDb('valkey', 'dump.rdb')).not.toBeNull();
    expect(validateTargetPathOrDb('valkey', 'docker:valkey_1/data/dump.rdb')).not.toBeNull();
    expect(validateTargetPathOrDb('valkey', 'docker:valkey_1:/etc/shadow')).not.toBeNull();
    expect(validateTargetPathOrDb('valkey', 'systemd:../bad:/var/lib/valkey/dump.rdb')).not.toBeNull();
    expect(validateTargetPathOrDb('valkey', 'redis://127.0.0.1:6379/0')).not.toBeNull();

    expect(validateTargetPathOrDb('volume_dir', '/var/lib/app-data')).toBeNull();
    expect(validateTargetPathOrDb('volume_dir', '/etc/cron.d')).not.toBeNull();
    expect(validateTargetPathOrDb('volume_dir', 'docker:app/var/data')).not.toBeNull();
    expect(validateTargetPathOrDb('volume_dir', 'relative/dir')).not.toBeNull();
    expect(validateTargetPathOrDb('volume_dir', '/var/lib/../etc/passwd')).not.toBeNull();

    expect(validateTimeoutSecs(60)).toBeNull();
    expect(validateTimeoutSecs(14_400)).toBeNull();
    expect(validateTimeoutSecs(59)).not.toBeNull();
    expect(validateTimeoutSecs(14_401)).not.toBeNull();

    expect(validateBwlimitKbps('')).toBeNull();
    expect(validateBwlimitKbps(256)).toBeNull();
    expect(validateBwlimitKbps(10_485_760)).toBeNull();
    expect(validateBwlimitKbps(255)).not.toBeNull();
    expect(validateBwlimitKbps(10_485_761)).not.toBeNull();

    expect(validateDriverOptions('mysql', { prefer_replica: true, max_replica_lag_secs: 30, mysql_gtid_purged_off: true, strip_definer: true })).toBeNull();
    expect(validateDriverOptions('postgres', { mysql_gtid_purged_off: true })).not.toBeNull();
    expect(validateDriverOptions('mysql', { mongo_oplog: true })).not.toBeNull();
    expect(validateDriverOptions('valkey', { prefer_replica: true })).not.toBeNull();
    expect(validateDriverOptions('mongodb', { prefer_replica: true, max_replica_lag_secs: 0, mongo_oplog: true })).not.toBeNull();

    expect(validateRetentionPolicy({ daily: 7, weekly: 4, monthly: 12, min_free_bytes: 1_073_741_824 })).toBeNull();
    expect(validateRetentionPolicy({ daily: 0 })).not.toBeNull();
    expect(validateRetentionPolicy({ weekly: 3651 })).not.toBeNull();
  });

  it('Class 2: BackupPolicyDrawer supports all 5 drivers, conditional driver options, timeout/bwlimit/GFS, clears bwlimit on edit, and preserves dirty edits on 409', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const createdPayloads: Record<string, unknown>[] = [];
    const updatedPayloads: Record<string, unknown>[] = [];
    let failPut = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.includes('/api/v1/backups/policies') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        createdPayloads.push(body);
        return jsonRes({ data: makePolicy(body as Partial<BackupPolicyDto>), meta: { request_id: 'r-c' } }, 201);
      }
      if (url.includes('/api/v1/backups/policies/pol-mysql') && method === 'PUT') {
        if (failPut) {
          return jsonRes({ error: { code: 'CONFLICT', message: 'Policy changed concurrently', request_id: 'r-409' } }, 409);
        }
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        updatedPayloads.push(body);
        return jsonRes({ data: makePolicy({ id: 'pol-mysql', ...(body as Partial<BackupPolicyDto>) }), meta: { request_id: 'r-u' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r-x' } });
    });

    const createWrap = mount(BackupPolicyDrawer, {
      props: {
        open: true,
        policy: null,
        hosts: [makeHost('node-1', 'db-01')],
        defaultPublicKey: VALID_PUB,
      },
      attachTo: document.body,
    });
    await nextTick();

    const selectNuxtOptionInBody = async (triggerSelector: string, optionLabel: string) => {
      const trigger = document.body.querySelector<HTMLElement>(triggerSelector);
      expect(trigger).not.toBeNull();
      trigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await nextTick();
      const option = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
        (el) => el.textContent?.trim() === optionLabel,
      );
      expect(option).toBeDefined();
      option?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushPromises();
    };

    const driverTrigger = document.body.querySelector<HTMLElement>('[data-testid="policy-driver-select"]');
    expect(driverTrigger).not.toBeNull();
    driverTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    expect(
      Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).map((o) => o.textContent?.trim()),
    ).toEqual([
      'PostgreSQL',
      'MySQL / MariaDB',
      'MongoDB',
      'Valkey / Redis',
      'Volume Directory',
      'etcd (Kubernetes Control Plane)',
    ]);
    driverTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await nextTick();
    expect(document.body.textContent).not.toContain('pg_dump');

    // MongoDB shows mongo_oplog + replica options, hides mysql options
    await selectNuxtOptionInBody('[data-testid="policy-driver-select"]', 'MongoDB');
    expect(document.body.querySelector('[data-testid="policy-mongo-oplog"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="policy-mysql-gtid-off"]')).toBeNull();

    // Valkey hides replica/mysql/mongo options and enforces valkey target syntax
    await selectNuxtOptionInBody('[data-testid="policy-driver-select"]', 'Valkey / Redis');
    expect(document.body.querySelector('[data-testid="policy-prefer-replica"]')).toBeNull();

    // Switch to MySQL and configure Docker target, GTID/DEFINER, timeout, bwlimit, auto_verify=false, and GFS
    await selectNuxtOptionInBody('[data-testid="policy-driver-select"]', 'MySQL / MariaDB');
    expect(document.body.querySelector('[data-testid="policy-mysql-gtid-off"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="policy-mongo-oplog"]')).toBeNull();

    const setInput = (sel: string, val: string) => {
      const el = document.body.querySelector<HTMLInputElement>(sel);
      expect(el).not.toBeNull();
      if (el) {
        el.value = val;
        el.dispatchEvent(new Event('input'));
      }
    };
    const setCheck = (sel: string, val: boolean) => {
      const el = document.body.querySelector<HTMLInputElement>(sel);
      expect(el).not.toBeNull();
      if (el) {
        el.checked = val;
        el.dispatchEvent(new Event('change'));
      }
    };

    setInput('[data-testid="policy-name-input"]', 'mysql-orders');
    setInput('[data-testid="policy-target-input"]', 'docker:mysql-ctr/orders');
    setInput('[data-testid="policy-secret-ref-input"]', 'env:MYSQL_DSN');
    setCheck('[data-testid="policy-prefer-replica"]', true);
    setInput('[data-testid="policy-max-replica-lag"]', '30');
    setCheck('[data-testid="policy-mysql-gtid-off"]', true);
    setCheck('[data-testid="policy-strip-definer"]', true);
    setInput('[data-testid="policy-timeout-input"]', '3600');
    setInput('[data-testid="policy-bwlimit-input"]', '65536');
    setCheck('[data-testid="policy-auto-verify"]', false);
    setInput('[data-testid="policy-gfs-daily"]', '7');
    setInput('[data-testid="policy-gfs-weekly"]', '4');
    setInput('[data-testid="policy-gfs-monthly"]', '12');
    setInput('[data-testid="policy-min-free-bytes"]', '1073741824');
    await nextTick();

    document.body.querySelector('#backup-policy-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();

    expect(createdPayloads).toHaveLength(1);
    expect(createdPayloads[0]).toMatchObject({
      name: 'mysql-orders',
      driver: 'mysql',
      target_path_or_db: 'docker:mysql-ctr/orders',
      secret_ref: 'env:MYSQL_DSN',
      timeout_secs: 3600,
      bwlimit_kbps: 65536,
      auto_verify: false,
      retention_policy: {
        daily: 7,
        weekly: 4,
        monthly: 12,
        min_free_bytes: 1073741824,
      },
      driver_options: {
        prefer_replica: true,
        max_replica_lag_secs: 30,
        mongo_oplog: false,
        mysql_gtid_purged_off: true,
        strip_definer: true,
      },
    });
    createWrap.unmount();

    // Edit policy: 409 error preserves dirty target; clearing bwlimit sends null; switching mysql -> postgres clears mysql flags
    failPut = true;
    const editWrap = mount(BackupPolicyDrawer, {
      props: {
        open: true,
        policy: makePolicy({
          id: 'pol-mysql',
          driver: 'mysql',
          bwlimit_kbps: 1024,
          driver_options: { prefer_replica: true, mysql_gtid_purged_off: true, strip_definer: true },
        }),
        hosts: [makeHost('node-1', 'db-01')],
      },
      attachTo: document.body,
    });
    await nextTick();

    setInput('[data-testid="policy-bwlimit-input"]', '');
    await selectNuxtOptionInBody('[data-testid="policy-driver-select"]', 'PostgreSQL');
    setInput('[data-testid="policy-target-input"]', 'prod_pg');
    await nextTick();
    document.body.querySelector('#backup-policy-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(document.body.querySelector('[role="alert"]')?.textContent).toContain('Policy changed concurrently');
    expect(document.body.querySelector<HTMLInputElement>('[data-testid="policy-target-input"]')?.value).toBe('prod_pg');

    failPut = false;
    document.body.querySelector('#backup-policy-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    expect(updatedPayloads).toHaveLength(1);
    expect(updatedPayloads[0]).toMatchObject({
      driver: 'postgres',
      target_path_or_db: 'prod_pg',
      bwlimit_kbps: null,
      driver_options: {
        prefer_replica: true,
        mysql_gtid_purged_off: false,
        strip_definer: false,
        mongo_oplog: false,
      },
    });
    editWrap.unmount();
  });

  it('Class 2 & 3: BackupsView polls active runs at 2000ms, BackupJobLogDrawer auto-polls log_tail + driver metadata, and aborts/cleans up on terminal & unmount', async () => {
    vi.useFakeTimers();
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=snapshots');
    await router.isReady();

    let runsListFetches = 0;
    let singleRunFetches = 0;
    let capturedAbortSignal: AbortSignal | undefined;
    let activeRun = makeRun({
      id: 'run-live',
      trigger_kind: 'manual',
      status: 'running',
      phase: 'dumping',
      progress_bytes: 12 * 1024 * 1024,
      throughput_bps: 4 * 1024 * 1024,
      verified_at: null,
      artifact_uri: null,
      sha256_manifest: null,
      bytes_compressed: null,
      bytes_uncompressed: null,
      finished_at: null,
      run_metadata: {
        replica_lag_secs: 2,
        binlog_file: 'mysql-bin.000142',
        binlog_pos: 91234,
        gtid_executed: '3E11FA47-71CA-11E1-9E33-C80AA9429562:1-50',
        rdb_crc64: '0x0011223344556677',
        log_tail: ['[preflight] disk headroom ok (42 GiB free)', '[dumping] streaming chunk 1'],
      },
    });

    const summaryDto: BackupStorageSummaryDto = {
      destinations: [
        { dest_kind: 's3_worm', bytes_compressed: 524_288, total_snapshots: 2, verified_count: 1, failed_24h: 0, last_verified_at: '2026-12-01T12:02:00Z' },
        { dest_kind: 'local_nfs', bytes_compressed: 0, total_snapshots: 0, verified_count: 0, failed_24h: 0, last_verified_at: null },
      ],
      total_bytes_compressed: 524_288,
      total_snapshots: 2,
      verified_count: 1,
      failed_24h: 0,
      last_verified_at: '2026-12-01T12:02:00Z',
    };

    const completedPre = makeRun({
      id: 'run-pre',
      trigger_kind: 'pre_restore',
      status: 'succeeded',
      phase: 'completed',
      verified_at: '2026-12-01T12:05:00Z',
    });
    const rolledBackFailed = makeRun({
      id: 'run-rb-fail',
      trigger_kind: 'restore',
      status: 'failed',
      phase: 'rolled_back',
      error_message: 'Valkey PING timed out; rolled back cleanly',
      verified_at: null,
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/backups/runs/run-live') && (init?.method ?? 'GET') === 'GET') {
        singleRunFetches += 1;
        capturedAbortSignal = init?.signal ?? undefined;
        return jsonRes({ data: activeRun, meta: { request_id: 'r-one' } });
      }
      if (url.includes('/api/v1/backups/runs')) {
        runsListFetches += 1;
        return jsonRes({ data: [activeRun, completedPre, rolledBackFailed], meta: { request_id: 'r-runs', has_more: false } });
      }
      if (url.includes('/api/v1/backups/policies')) return jsonRes({ data: [makePolicy({ driver: 'mysql' })], meta: { request_id: 'r-pol', has_more: false } });
      if (url.includes('/api/v1/backups/storage/summary')) return jsonRes({ data: summaryDto, meta: { request_id: 'r-sum' } });
      if (url.includes('/api/v1/hosts')) return jsonRes({ data: [makeHost('node-1', 'db-01')], meta: { request_id: 'r-h' } });
      if (url.includes('/api/v1/settings')) {
        return jsonRes({ data: { workspace_id: WS_ID, name: 'Primary Ops', x25519_public_key: VALID_PUB, require_four_eyes: false, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } }, meta: { request_id: 'r-set' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(BackupsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // No raw snake_case leaks (pre_restore, rolled_back, volume_dir) or duplicate Pre-Restore text+badge
    expect(wrapper.text()).toContain('Dumping');
    expect(wrapper.text()).toContain('12.0 MiB');
    expect(wrapper.text()).toContain('4.0 MiB/s');
    expect(wrapper.text()).toContain('Pre-Restore');
    expect(wrapper.find('table.operational-table tbody').text()).not.toMatch(/Pre-Restore\s*Pre-Restore/);
    expect(wrapper.text()).toContain('Rolled Back');
    expect(wrapper.text()).toContain('Verified');
    expect(wrapper.text()).not.toContain('pre_restore');
    expect(wrapper.text()).not.toContain('rolled_back');

    // Polls at 2000ms (at 2100ms a second poll must have fired)
    expect(runsListFetches).toBe(1);
    vi.advanceTimersByTime(2100);
    await flushPromises();
    expect(runsListFetches).toBe(2);

    // Open BackupJobLogDrawer on active run -> displays metadata + log_tail + polls every 2000ms
    await wrapper.find('[data-testid="backup-logs-btn"]').trigger('click');
    await flushPromises();
    const drawer = document.body.querySelector('.drawer-panel');
    expect(drawer).not.toBeNull();
    expect(drawer?.textContent).toContain('mysql-bin.000142');
    expect(drawer?.textContent).toContain('3E11FA47');
    expect(drawer?.textContent).toContain('0x0011223344556677');
    expect(drawer?.textContent).toContain('[dumping] streaming chunk 1');

    // Update activeRun to terminal succeeded -> next 2000ms poll fetches terminal run and stops timer
    const singleCountBefore = singleRunFetches;
    activeRun = {
      ...activeRun,
      status: 'succeeded',
      phase: 'completed',
      run_metadata: {
        ...activeRun.run_metadata,
        log_tail: ['[completed] uploaded & verified'],
      },
    };
    vi.advanceTimersByTime(2100);
    await flushPromises();
    expect(singleRunFetches).toBe(singleCountBefore + 1);
    expect(drawer?.textContent).toContain('[completed] uploaded & verified');

    const countAtTerminal = singleRunFetches;
    const listCountAtTerminal = runsListFetches;
    vi.advanceTimersByTime(6000);
    await flushPromises();
    expect(singleRunFetches).toBe(countAtTerminal);
    expect(runsListFetches).toBe(listCountAtTerminal);
    expect(capturedAbortSignal).toBeDefined();

    wrapper.unmount();

    // Standalone BackupJobLogDrawer aborts / stops timer cleanly on unmount
    const standalone = mount(BackupJobLogDrawer, {
      props: { open: true, run: makeRun({ id: 'run-live', status: 'running', phase: 'uploading' }) },
      attachTo: document.body,
    });
    await flushPromises();
    const fetchesBeforeClose = singleRunFetches;
    standalone.unmount();
    vi.advanceTimersByTime(5000);
    await flushPromises();
    expect(singleRunFetches).toBe(fetchesBeforeClose);
  });

  it('Class 2 & 3: RestoreBackupModal supports 3-Layer Restore (cross-node, clone target, pre_restore, 4-Eyes, Step-Up, warning suppression), 1-Click Rollback, and double-submit guard', async () => {
    useAuthStore().setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=snapshots');
    await router.isReady();

    const stepUpPayloads: Record<string, unknown>[] = [];
    const restoreCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const rollbackCalls: { headers: Headers; body: Record<string, unknown> }[] = [];
    const restoreDeferred: { resolve: ((r: Response) => void) | null } = { resolve: null };

    const restorableRun = makeRun({
      id: 'run-snap-1',
      policy_id: 'pol-pg',
      node_id: 'node-1',
      trigger_kind: 'manual',
      status: 'succeeded',
      phase: 'completed',
    });
    const rollbackableRun = makeRun({
      id: 'run-restored-2',
      policy_id: 'pol-pg',
      node_id: 'node-1',
      trigger_kind: 'restore',
      status: 'succeeded',
      phase: 'completed',
      source_run_id: 'run-snap-1',
      pre_restore_run_id: 'run-pre-9',
      run_metadata: { effective_target_path_or_db: 'app_prod' },
    });
    const runningRestoreWithPre = makeRun({
      id: 'run-rst-active',
      policy_id: 'pol-pg',
      node_id: 'node-1',
      trigger_kind: 'restore',
      status: 'running',
      phase: 'restoring',
      source_run_id: 'run-snap-1',
      pre_restore_run_id: 'run-pre-9',
    });
    const failedPreRun = makeRun({
      id: 'run-pre-bad',
      policy_id: 'pol-pg',
      node_id: 'node-1',
      trigger_kind: 'pre_restore',
      status: 'failed',
      phase: 'failed',
    });
    const restoreWithFailedPre = makeRun({
      id: 'run-rst-badpre',
      policy_id: 'pol-pg',
      node_id: 'node-1',
      trigger_kind: 'restore',
      status: 'failed',
      phase: 'failed',
      pre_restore_run_id: 'run-pre-bad',
    });
    const nonRestoreWithPre = makeRun({
      id: 'run-manual-pre',
      policy_id: 'pol-pg',
      node_id: 'node-1',
      trigger_kind: 'manual',
      status: 'succeeded',
      phase: 'completed',
      pre_restore_run_id: 'run-pre-9',
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/auth/step-up') && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        stepUpPayloads.push(body);
        return jsonRes({ data: { step_up_token: `sup-${body.action}` }, meta: { request_id: 'r-su' } });
      }
      if (url.includes('/api/v1/backups/runs/run-snap-1/restore') && method === 'POST') {
        restoreCalls.push({ headers, body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown> });
        return new Promise<Response>((resolve) => {
          restoreDeferred.resolve = resolve;
        });
      }
      if (url.includes('/api/v1/backups/runs/run-restored-2/rollback') && method === 'POST') {
        rollbackCalls.push({ headers, body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown> });
        return jsonRes({
          data: { run: makeRun({ id: 'run-rb-new', status: 'queued', phase: 'queued', trigger_kind: 'restore' }), dry_run: false, message: null, detail: null },
          meta: { request_id: 'r-rb' },
        }, 202);
      }
      if (url.includes('/api/v1/backups/runs')) {
        return jsonRes({
          data: [restorableRun, rollbackableRun, runningRestoreWithPre, failedPreRun, restoreWithFailedPre, nonRestoreWithPre],
          meta: { request_id: 'r-runs', has_more: false },
        });
      }
      if (url.includes('/api/v1/backups/policies')) {
        return jsonRes({ data: [makePolicy({ id: 'pol-pg', driver: 'postgres', target_path_or_db: 'app_prod' })], meta: { request_id: 'r-pol', has_more: false } });
      }
      if (url.includes('/api/v1/backups/storage/summary')) {
        return jsonRes({
          data: { destinations: [], total_bytes_compressed: 0, total_snapshots: 0, verified_count: 0, failed_24h: 0, last_verified_at: null },
          meta: { request_id: 'r-sum' },
        });
      }
      if (url.includes('/api/v1/hosts')) {
        return jsonRes({ data: [makeHost('node-1', 'db-01'), makeHost('node-2', 'db-02')], meta: { request_id: 'r-h' } });
      }
      if (url.includes('/api/v1/settings')) {
        return jsonRes({
          data: { workspace_id: WS_ID, name: 'Primary Ops', x25519_public_key: VALID_PUB, require_four_eyes: true, retention: { raw_metrics_days: 7, metrics_1m_days: 90, audit_events_days: 365 } },
          meta: { request_id: 'r-set' },
        });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x' } });
    });

    const wrapper = mount(AppShell, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();

    // Only run-restored-2 has pre_restore_run_id -> exactly 1 Rollback button on desktop table
    const rollbackBtns = wrapper.findAll('table.operational-table [data-testid="backup-rollback-btn"]');
    expect(rollbackBtns).toHaveLength(1);

    // Open RestoreBackupModal on run-snap-1
    const restoreBtns = wrapper.findAll('table.operational-table [data-testid="backup-restore-btn"]');
    await restoreBtns[0].trigger('click');
    await nextTick();

    // Initially dry_run=true -> live overwrite warning must be hidden
    expect(document.body.querySelector('[data-testid="restore-destructive-warning"]')).toBeNull();

    // Switch to Live Restore -> live overwrite warning appears and create_pre_restore_snapshot defaults true for Postgres
    const liveRadio = document.body.querySelector<HTMLInputElement>('[data-testid="restore-mode-live"]');
    if (liveRadio) {
      liveRadio.checked = true;
      liveRadio.dispatchEvent(new Event('change'));
    }
    await nextTick();
    expect(document.body.querySelector('[data-testid="restore-destructive-warning"]')).not.toBeNull();
    const preSnapBox = document.body.querySelector<HTMLInputElement>('[data-testid="restore-pre-snapshot-checkbox"]');
    expect(preSnapBox?.checked).toBe(true);

    // Selecting distinct clone target disables destructive in-place warning
    const overrideInput = document.body.querySelector<HTMLInputElement>('[data-testid="restore-target-override"]');
    if (overrideInput) {
      overrideInput.value = 'app_clone';
      overrideInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.querySelector('[data-testid="restore-destructive-warning"]')).toBeNull();

    // Cross-node select via <USelect>
    const nodeTrigger = document.body.querySelector<HTMLElement>('[data-testid="restore-target-node"]');
    expect(nodeTrigger).not.toBeNull();
    nodeTrigger?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await nextTick();
    const nodeOpt = Array.from(document.body.querySelectorAll<HTMLElement>('[role="option"]')).find(
      (el) => el.textContent?.trim() === 'db-02',
    );
    expect(nodeOpt).toBeDefined();
    nodeOpt?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushPromises();

    // Invalid approval UUID blocks submit; valid UUID passes
    const approvalInput = document.body.querySelector<HTMLInputElement>('[data-testid="restore-approval-request-id"]');
    expect(approvalInput).not.toBeNull();
    if (approvalInput) {
      approvalInput.value = 'bad-uuid';
      approvalInput.dispatchEvent(new Event('input'));
    }
    const keyInput = document.body.querySelector<HTMLInputElement>('[data-testid="restore-private-key"]');
    if (keyInput) {
      keyInput.value = VALID_PRIV;
      keyInput.dispatchEvent(new Event('input'));
    }
    await nextTick();
    expect(document.body.querySelector<HTMLButtonElement>('[data-testid="restore-submit-btn"]')?.disabled).toBe(true);

    if (approvalInput) {
      approvalInput.value = ` ${APPROVAL_UUID} `;
      approvalInput.dispatchEvent(new Event('input'));
    }
    const secretOverride = document.body.querySelector<HTMLInputElement>('[data-testid="restore-secret-ref"]');
    if (secretOverride) {
      secretOverride.value = 'env:PG_CLONE_DSN';
      secretOverride.dispatchEvent(new Event('input'));
    }
    await nextTick();

    // Submit -> Step-Up TOTP (backup.restore) -> in-flight POST -> second submit ignored (idempotency)
    document.body.querySelector('[data-testid="restore-modal-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('111222');

    expect(restoreCalls).toHaveLength(1);
    document.body.querySelector('[data-testid="restore-modal-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    expect(restoreCalls).toHaveLength(1);

    restoreDeferred.resolve?.(jsonRes({
      data: { run: makeRun({ id: 'run-rst-queued', status: 'queued', phase: 'queued' }), dry_run: false, message: null, detail: null },
      meta: { request_id: 'r-202' },
    }, 202));
    await flushPromises();

    expect(stepUpPayloads[0]).toEqual({ totp_code: '111222', action: 'backup.restore', target_id: 'run-snap-1' });
    expect(restoreCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-backup.restore');
    expect(restoreCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(restoreCalls[0].body).toMatchObject({
      dry_run: false,
      secret_ref: 'env:PG_CLONE_DSN',
      target_node_id: 'node-2',
      target_path_or_db_override: 'app_clone',
      create_pre_restore_snapshot: true,
      x25519_private_key: VALID_PRIV,
    });
    expect(document.body.querySelector('[data-testid="restore-private-key"]')).toBeNull();

    // 1-Click Rollback flow on run-restored-2
    await rollbackBtns[0].trigger('click');
    await nextTick();
    expect(document.body.textContent).toContain('run-pre-');

    const rbKey = document.body.querySelector<HTMLInputElement>('[data-testid="restore-private-key"]');
    if (rbKey) {
      rbKey.value = VALID_PRIV;
      rbKey.dispatchEvent(new Event('input'));
    }
    const rbApproval = document.body.querySelector<HTMLInputElement>('[data-testid="restore-approval-request-id"]');
    if (rbApproval) {
      rbApproval.value = APPROVAL_UUID;
      rbApproval.dispatchEvent(new Event('input'));
    }
    await nextTick();

    document.body.querySelector('[data-testid="restore-modal-form"]')?.dispatchEvent(new Event('submit', { cancelable: true }));
    await flushPromises();
    await submitStepUpOtp('333444');

    expect(stepUpPayloads[1]).toEqual({ totp_code: '333444', action: 'backup.rollback', target_id: 'run-restored-2' });
    expect(rollbackCalls).toHaveLength(1);
    expect(rollbackCalls[0].headers.get('X-Step-Up-Token')).toBe('sup-backup.rollback');
    expect(rollbackCalls[0].headers.get('X-Approval-Request-Id')).toBe(APPROVAL_UUID);
    expect(rollbackCalls[0].body).toEqual({ x25519_private_key: VALID_PRIV });

    // Key zeroization when modal closed without submitting
    const standaloneModal = mount(RestoreBackupModal, {
      props: { open: true, run: restorableRun },
      attachTo: document.body,
    });
    await nextTick();
    const tmpKey = document.body.querySelector<HTMLInputElement>('[data-testid="restore-private-key"]');
    if (tmpKey) {
      tmpKey.value = VALID_PRIV;
      tmpKey.dispatchEvent(new Event('input'));
    }
    await nextTick();
    document.body.querySelector<HTMLButtonElement>('[aria-label="Close modal"]')?.click();
    await nextTick();
    standaloneModal.unmount();
    expect(localStorage.getItem('x25519_private_key')).toBeNull();
    expect(sessionStorage.getItem('x25519_private_key')).toBeNull();

    wrapper.unmount();
  });

  it('Class 2: StorageTab renders GET /api/v1/backups/storage/summary per-dest metrics and "--" when unmeasured, plus workspace switch resets BackupsView', async () => {
    const emptySummary: BackupStorageSummaryDto = {
      destinations: [
        { dest_kind: 's3_worm', bytes_compressed: 0, total_snapshots: 0, verified_count: 0, failed_24h: 0, last_verified_at: null },
        { dest_kind: 'local_nfs', bytes_compressed: 2_097_152, total_snapshots: 3, verified_count: 2, failed_24h: 1, last_verified_at: '2026-12-01T10:00:00Z' },
      ],
      total_bytes_compressed: 2_097_152,
      total_snapshots: 3,
      verified_count: 2,
      failed_24h: 1,
      last_verified_at: '2026-12-01T10:00:00Z',
    };

    const stWrap = mount(StorageTab, {
      props: {
        policies: [makePolicy()],
        settings: null,
        summary: emptySummary,
      },
    });
    expect(stWrap.text()).toContain('S3 WORM');
    expect(stWrap.text()).toContain('Local NFS');
    expect(stWrap.text()).toContain('2.0 MiB');
    expect(stWrap.text()).toContain('--');
    expect(stWrap.text()).not.toContain('s3_worm');
    expect(stWrap.text()).not.toContain('local_nfs');
    stWrap.unmount();

    const nullWrap = mount(StorageTab, {
      props: { policies: [], settings: null, summary: null },
    });
    expect(nullWrap.text()).toContain('--');
    nullWrap.unmount();

    // Workspace switch inside BackupsView triggers AbortController + reload for new workspace
    const auth = useAuthStore();
    auth.setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=storage');
    await router.isReady();

    const seenWorkspaces: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.includes('/api/v1/backups/storage/summary')) {
        seenWorkspaces.push(headers.get('X-Workspace-Id') ?? '');
        return jsonRes({ data: emptySummary, meta: { request_id: 'r-sum' } });
      }
      return jsonRes({ data: [], meta: { request_id: 'r-x', has_more: false } });
    });

    const bv = mount(BackupsView, { global: { plugins: [router] } });
    await flushPromises();
    expect(seenWorkspaces).toEqual([WS_ID]);

    auth.setWorkspaceId(WS_ALT_ID);
    await flushPromises();
    expect(seenWorkspaces).toEqual([WS_ID, WS_ALT_ID]);
    bv.unmount();
  });

  it('P1 & P3: workspace switch clears prior workspace runs and restarts 2000ms polling across active-run workspaces; BackupJobLogDrawer ignores stale late polls', async () => {
    vi.useFakeTimers();
    const auth = useAuthStore();
    auth.setSession('jwt-adm', adminUser);
    const router = createAppRouter(createMemoryHistory());
    await router.push('/backups?tab=snapshots');
    await router.isReady();

    const wsARun = makeRun({ id: 'run-wsa-active', workspace_id: WS_ID, status: 'running', phase: 'dumping', verified_at: null });
    const wsBRun = makeRun({ id: 'run-wsb-active', workspace_id: WS_ALT_ID, status: 'queued', phase: 'queued', verified_at: null });
    const wsRunPolls: Record<string, number> = { [WS_ID]: 0, [WS_ALT_ID]: 0 };
    const wsBGate: { resolve: ((r: Response) => void) | null } = { resolve: null };
    let holdWsB = false;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const url = String(input);
      const wsHeader = new Headers(init?.headers).get('X-Workspace-Id') ?? '';
      if (url.includes('/api/v1/backups/runs')) {
        wsRunPolls[wsHeader] = (wsRunPolls[wsHeader] ?? 0) + 1;
        if (wsHeader === WS_ALT_ID && holdWsB) {
          holdWsB = false;
          return new Promise<Response>((resolve) => {
            wsBGate.resolve = resolve;
          });
        }
        const items = wsHeader === WS_ALT_ID ? [wsBRun] : [wsARun];
        return Promise.resolve(jsonRes({ data: items, meta: { request_id: 'r-runs', has_more: false } }));
      }
      return Promise.resolve(jsonRes({ data: [], meta: { request_id: 'r-x', has_more: false } }));
    });

    const bv = mount(BackupsView, { global: { plugins: [router] }, attachTo: document.body });
    await flushPromises();
    expect(bv.text()).toContain('run-wsa-');
    expect(wsRunPolls[WS_ID]).toBe(1);

    // Active polling works on Workspace A
    vi.advanceTimersByTime(2100);
    await flushPromises();
    expect(wsRunPolls[WS_ID]).toBe(2);

    // Switch to Workspace B while holding B's initial load -> Workspace A data must vanish immediately
    holdWsB = true;
    auth.setWorkspaceId(WS_ALT_ID);
    await nextTick();
    expect(bv.text()).not.toContain('run-wsa-');

    wsBGate.resolve?.(jsonRes({ data: [wsBRun], meta: { request_id: 'r-b-init', has_more: false } }));
    await flushPromises();
    expect(bv.text()).toContain('run-wsb-');
    expect(wsRunPolls[WS_ALT_ID]).toBe(1);

    // Active 2000ms polling MUST restart for Workspace B despite both workspaces having active runs
    vi.advanceTimersByTime(2100);
    await flushPromises();
    expect(wsRunPolls[WS_ALT_ID]).toBe(2);
    bv.unmount();

    // BackupJobLogDrawer ignores stale in-flight poll response if closed before resolution
    const staleDeferred: { resolve: ((r: Response) => void) | null } = { resolve: null };
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      if (String(input).includes('/api/v1/backups/runs/run-stale')) {
        return new Promise<Response>((resolve) => {
          staleDeferred.resolve = resolve;
        });
      }
      return Promise.resolve(jsonRes({ data: {}, meta: { request_id: 'r-x' } }));
    });

    const drawerWrap = mount(BackupJobLogDrawer, {
      props: { open: true, run: makeRun({ id: 'run-stale', status: 'running', phase: 'dumping', run_metadata: { log_tail: ['fresh'] } }) },
      attachTo: document.body,
    });
    await nextTick();
    vi.advanceTimersByTime(2100);
    await nextTick();

    // Switch drawer to another run while first poll is still pending, then resolve stale response
    await drawerWrap.setProps({ run: makeRun({ id: 'run-fresh', status: 'succeeded', phase: 'completed', run_metadata: { log_tail: ['new-run-line'] } }) });
    await nextTick();
    staleDeferred.resolve?.(jsonRes({
      data: makeRun({ id: 'run-stale', status: 'succeeded', phase: 'completed', run_metadata: { log_tail: ['STALE_LEAK_LINE'] } }),
      meta: { request_id: 'r-stale' },
    }));
    await flushPromises();
    expect(document.body.querySelector('[data-testid="job-log-tail"]')?.textContent).toContain('new-run-line');
    expect(document.body.querySelector('[data-testid="job-log-tail"]')?.textContent).not.toContain('STALE_LEAK_LINE');
    expect(drawerWrap.emitted('updated')).toBeUndefined();
    drawerWrap.unmount();
  });
});
