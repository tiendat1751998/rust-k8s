<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId } from 'vue';
import {
  HTTP_PROBE_METHOD,
  MAX_PROBE_INTERVAL_SECS,
  MAX_PROBE_STATUS_CODE,
  MAX_PROBE_TIMEOUT_MS,
  MIN_PROBE_INTERVAL_SECS,
  MIN_PROBE_STATUS_CODE,
  MIN_PROBE_TIMEOUT_MS,
  PROBE_STATUS,
  createUptimeProbe,
  deleteUptimeProbe,
  deriveUptimeProbeStatus,
  listUptimeProbes,
  runUptimeProbe,
  updateUptimeProbe,
  validateUptimeProbeUrl,
  type HttpProbeMethod,
  type HttpUptimeProbeDto,
  type UptimeProbeStatus,
} from '@/api/alerts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { formatRelativeTime, isAbortError } from '@/utils/format';

const props = defineProps<{
  isOperatorOrHigher: boolean;
}>();

const uid = useId();
const nameInputId = `up-name-${uid}`;
const urlInputId = `up-url-${uid}`;
const methodInputId = `up-method-${uid}`;
const statusInputId = `up-status-${uid}`;
const intervalInputId = `up-interval-${uid}`;
const timeoutInputId = `up-timeout-${uid}`;

const probes = ref<HttpUptimeProbeDto[]>([]);
const loading = ref(true);
const busyId = ref<string | null>(null);
const errorMessage = ref<string | null>(null);
const noticeMessage = ref<string | null>(null);

const formOpen = ref(false);
const editingProbe = ref<HttpUptimeProbeDto | null>(null);
const nameDraft = ref('');
const urlDraft = ref('');
const methodDraft = ref<HttpProbeMethod>(HTTP_PROBE_METHOD.GET);
const expectedStatusDraft = ref(200);
const intervalDraft = ref(60);
const timeoutMsDraft = ref(5_000);
const enabledDraft = ref(true);
const saving = ref(false);

let loadCtrl: AbortController | null = null;
let actionCtrl: AbortController | null = null;
let epoch = 0;

const asProbe = (row: Record<string, unknown>): HttpUptimeProbeDto => row as unknown as HttpUptimeProbeDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Endpoint Probe' },
  { key: 'status', label: 'Status' },
  { key: 'http', label: 'HTTP / Latency', mono: true },
  { key: 'failures', label: 'Failures', align: 'right', mono: true },
  { key: 'checked', label: 'Last Checked', mono: true },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const formValidationError = computed(() => {
  const cleanName = nameDraft.value.trim();
  if (!cleanName || cleanName.length > 128) return 'Probe name must be 1 to 128 characters.';
  const urlErr = validateUptimeProbeUrl(urlDraft.value);
  if (urlErr) return urlErr;
  if (
    !Number.isInteger(expectedStatusDraft.value) ||
    expectedStatusDraft.value < MIN_PROBE_STATUS_CODE ||
    expectedStatusDraft.value > MAX_PROBE_STATUS_CODE
  ) {
    return `Expected HTTP status must be ${MIN_PROBE_STATUS_CODE}–${MAX_PROBE_STATUS_CODE}.`;
  }
  if (
    !Number.isInteger(intervalDraft.value) ||
    intervalDraft.value < MIN_PROBE_INTERVAL_SECS ||
    intervalDraft.value > MAX_PROBE_INTERVAL_SECS
  ) {
    return `Interval must be ${MIN_PROBE_INTERVAL_SECS}–${MAX_PROBE_INTERVAL_SECS} seconds.`;
  }
  if (
    !Number.isInteger(timeoutMsDraft.value) ||
    timeoutMsDraft.value < MIN_PROBE_TIMEOUT_MS ||
    timeoutMsDraft.value > MAX_PROBE_TIMEOUT_MS
  ) {
    return `Timeout must be ${MIN_PROBE_TIMEOUT_MS}–${MAX_PROBE_TIMEOUT_MS} ms.`;
  }
  return null;
});

function probeStatus(probe: HttpUptimeProbeDto): UptimeProbeStatus {
  return deriveUptimeProbeStatus(probe.last_ok);
}

function statusBadgeClass(st: UptimeProbeStatus): string {
  if (st === PROBE_STATUS.UP) return 'badge-emerald';
  if (st === PROBE_STATUS.DOWN) return 'badge-rose';
  return 'badge-neutral';
}

function statusLabel(st: UptimeProbeStatus): string {
  if (st === PROBE_STATUS.UP) return 'UP';
  if (st === PROBE_STATUS.DOWN) return 'DOWN';
  return 'UNKNOWN';
}

function openCreate(): void {
  editingProbe.value = null;
  nameDraft.value = '';
  urlDraft.value = '';
  methodDraft.value = HTTP_PROBE_METHOD.GET;
  expectedStatusDraft.value = 200;
  intervalDraft.value = 60;
  timeoutMsDraft.value = 5_000;
  enabledDraft.value = true;
  formOpen.value = true;
  errorMessage.value = null;
}

function openEdit(probe: HttpUptimeProbeDto): void {
  editingProbe.value = probe;
  nameDraft.value = probe.name;
  urlDraft.value = probe.url;
  methodDraft.value = probe.method;
  expectedStatusDraft.value = probe.expected_status;
  intervalDraft.value = probe.interval_secs;
  timeoutMsDraft.value = probe.timeout_ms;
  enabledDraft.value = probe.enabled;
  formOpen.value = true;
  errorMessage.value = null;
}

async function loadProbes(): Promise<void> {
  const myEpoch = epoch;
  loadCtrl?.abort();
  const ctrl = new AbortController();
  loadCtrl = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listUptimeProbes(ctrl.signal);
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    probes.value = Array.isArray(res.data) ? res.data : [];
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load HTTP uptime probes.';
  } finally {
    if (myEpoch === epoch) loading.value = false;
  }
}

async function handleSave(): Promise<void> {
  if (!props.isOperatorOrHigher || saving.value || formValidationError.value) return;
  saving.value = true;
  errorMessage.value = null;
  noticeMessage.value = null;
  const payload = {
    name: nameDraft.value.trim(),
    url: urlDraft.value.trim(),
    method: methodDraft.value,
    expected_status: Number(expectedStatusDraft.value),
    interval_secs: Number(intervalDraft.value),
    timeout_ms: Number(timeoutMsDraft.value),
    enabled: enabledDraft.value,
  };
  try {
    if (editingProbe.value) {
      const res = await updateUptimeProbe(editingProbe.value.id, payload);
      probes.value = probes.value.map((p) => (p.id === editingProbe.value?.id ? res.data : p));
      noticeMessage.value = `Updated uptime probe "${res.data.name}".`;
    } else {
      const res = await createUptimeProbe(payload);
      probes.value = [res.data, ...probes.value];
      noticeMessage.value = `Created uptime probe "${res.data.name}".`;
    }
    formOpen.value = false;
    editingProbe.value = null;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save uptime probe.';
  } finally {
    saving.value = false;
  }
}

async function handleRunNow(probe: HttpUptimeProbeDto): Promise<void> {
  if (!props.isOperatorOrHigher || busyId.value) return;
  busyId.value = probe.id;
  errorMessage.value = null;
  noticeMessage.value = null;
  actionCtrl?.abort();
  const ctrl = new AbortController();
  actionCtrl = ctrl;
  try {
    const res = await runUptimeProbe(probe.id, ctrl.signal);
    const updated = res.data;
    probes.value = probes.value.map((p) => (p.id === probe.id ? updated : p));
    const st = probeStatus(updated);
    const latencyLabel = updated.last_latency_ms !== null ? `${updated.last_latency_ms} ms` : '--';
    noticeMessage.value = `Probe "${updated.name}": ${statusLabel(st)} (${updated.last_status_code ?? 'err'} · ${latencyLabel}).`;
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to run uptime check.';
  } finally {
    busyId.value = null;
  }
}

async function handleToggleEnabled(probe: HttpUptimeProbeDto): Promise<void> {
  if (!props.isOperatorOrHigher || busyId.value) return;
  busyId.value = probe.id;
  errorMessage.value = null;
  try {
    const res = await updateUptimeProbe(probe.id, { enabled: !probe.enabled });
    probes.value = probes.value.map((p) => (p.id === probe.id ? res.data : p));
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to toggle uptime probe.';
  } finally {
    busyId.value = null;
  }
}

async function handleDelete(probe: HttpUptimeProbeDto): Promise<void> {
  if (!props.isOperatorOrHigher || busyId.value) return;
  busyId.value = probe.id;
  errorMessage.value = null;
  noticeMessage.value = null;
  try {
    await deleteUptimeProbe(probe.id);
    probes.value = probes.value.filter((p) => p.id !== probe.id);
    noticeMessage.value = `Deleted uptime probe "${probe.name}".`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to delete uptime probe.';
  } finally {
    busyId.value = null;
  }
}

onMounted(() => void loadProbes());
onBeforeUnmount(() => {
  epoch += 1;
  loadCtrl?.abort();
  actionCtrl?.abort();
});

defineExpose({ loadProbes });
</script>

<template>
  <section class="uptime-stack" aria-label="HTTP Uptime Probes" data-testid="http-uptime-probes-panel">
    <header class="uptime-head">
      <div class="head-copy">
        <h2 class="section-title">HTTP Uptime Probes</h2>
        <span class="sub-copy">SSRF-hardened synthetic HTTP/HTTPS availability checks</span>
      </div>
      <div class="head-actions">
        <button
          v-if="isOperatorOrHigher"
          type="button"
          class="btn btn-primary btn-sm"
          data-testid="uptime-add-btn"
          @click="openCreate"
        >
          <BaseIcon name="plus" :size="14" />
          <span>Add Probe</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="loadProbes">
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="refresh" :size="14" />
          <span>Refresh</span>
        </button>
      </div>
    </header>

    <div v-if="noticeMessage" class="notice-banner" role="status">
      <span>{{ noticeMessage }}</span>
      <button type="button" class="btn btn-ghost btn-xs" @click="noticeMessage = null">Dismiss</button>
    </div>

    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="loadProbes">Retry</button>
    </div>

    <form v-if="formOpen && isOperatorOrHigher" class="card probe-form" @submit.prevent="handleSave">
      <div class="form-head">
        <strong class="section-title">{{ editingProbe ? 'Edit Uptime Probe' : 'New HTTP Uptime Probe' }}</strong>
        <button type="button" class="btn btn-ghost btn-xs" @click="formOpen = false; editingProbe = null">
          Cancel
        </button>
      </div>

      <div class="form-grid-2">
        <div class="field-group">
          <label :for="nameInputId" class="field-label">Probe Name</label>
          <input
            :id="nameInputId"
            v-model="nameDraft"
            type="text"
            class="input"
            maxlength="128"
            placeholder="Public API Health"
            data-testid="uptime-name-input"
            required
          />
        </div>
        <div class="field-group">
          <label :for="urlInputId" class="field-label">Endpoint URL (http/https)</label>
          <input
            :id="urlInputId"
            v-model="urlDraft"
            type="url"
            class="input font-mono"
            placeholder="https://example.com/healthz"
            data-testid="uptime-url-input"
            required
          />
        </div>
      </div>

      <div class="form-grid-4">
        <div class="field-group">
          <label :for="methodInputId" class="field-label">Method</label>
          <select :id="methodInputId" v-model="methodDraft" class="select font-mono" data-testid="uptime-method-select">
            <option :value="HTTP_PROBE_METHOD.GET">GET</option>
            <option :value="HTTP_PROBE_METHOD.HEAD">HEAD</option>
          </select>
        </div>
        <div class="field-group">
          <label :for="statusInputId" class="field-label">Expected HTTP</label>
          <input
            :id="statusInputId"
            v-model.number="expectedStatusDraft"
            type="number"
            :min="MIN_PROBE_STATUS_CODE"
            :max="MAX_PROBE_STATUS_CODE"
            class="input font-mono"
            data-testid="uptime-expected-status-input"
          />
        </div>
        <div class="field-group">
          <label :for="intervalInputId" class="field-label">Interval (s)</label>
          <input
            :id="intervalInputId"
            v-model.number="intervalDraft"
            type="number"
            :min="MIN_PROBE_INTERVAL_SECS"
            :max="MAX_PROBE_INTERVAL_SECS"
            class="input font-mono"
          />
        </div>
        <div class="field-group">
          <label :for="timeoutInputId" class="field-label">Timeout (ms)</label>
          <input
            :id="timeoutInputId"
            v-model.number="timeoutMsDraft"
            type="number"
            :min="MIN_PROBE_TIMEOUT_MS"
            :max="MAX_PROBE_TIMEOUT_MS"
            step="100"
            class="input font-mono"
            data-testid="uptime-timeout-ms-input"
          />
        </div>
      </div>

      <label class="switch-card probe-switch">
        <span>Probe Enabled</span>
        <input v-model="enabledDraft" type="checkbox" class="ui-switch" />
      </label>

      <p v-if="formValidationError && (nameDraft.trim() || urlDraft.trim())" class="field-err" role="alert">
        {{ formValidationError }}
      </p>

      <div class="form-actions">
        <button type="button" class="btn btn-secondary" :disabled="saving" @click="formOpen = false; editingProbe = null">
          Cancel
        </button>
        <button
          type="submit"
          class="btn btn-primary"
          data-testid="uptime-save-btn"
          :disabled="saving || Boolean(formValidationError)"
        >
          <span v-if="saving" class="spinner" aria-hidden="true" />
          <span>{{ editingProbe ? 'Save Probe' : 'Create Probe' }}</span>
        </button>
      </div>
    </form>

    <OperationalTable
      :columns="columns"
      :rows="(probes as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="errorMessage"
      @retry="loadProbes"
    >
      <template #empty>
        <EmptyState
          compact
          icon="globe"
          title="No HTTP uptime probes configured"
          description="Monitor external APIs and ingress endpoints for HTTP status and latency regressions."
        >
          <template v-if="isOperatorOrHigher" #actions>
            <button type="button" class="btn btn-secondary btn-sm" @click="openCreate">
              Add First Probe
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asProbe(row).name }}</span>
          <span class="sub-copy font-mono">{{ asProbe(row).method }} {{ asProbe(row).url }}</span>
        </div>
      </template>

      <template #cell-status="{ row }">
        <div class="cell-inline">
          <span class="badge font-mono" :class="statusBadgeClass(probeStatus(asProbe(row)))">
            {{ statusLabel(probeStatus(asProbe(row))) }}
          </span>
          <span v-if="!asProbe(row).enabled" class="badge badge-neutral">Paused</span>
        </div>
      </template>

      <template #cell-http="{ row }">
        <div class="cell-col">
          <span>
            {{ asProbe(row).last_status_code ?? '--' }}
            ·
            {{ asProbe(row).last_latency_ms !== null ? `${asProbe(row).last_latency_ms} ms` : '--' }}
          </span>
          <span v-if="asProbe(row).last_error" class="err-hint">{{ asProbe(row).last_error }}</span>
        </div>
      </template>

      <template #cell-failures="{ row }">
        <span :class="asProbe(row).consecutive_failures > 0 ? 'badge badge-rose font-mono' : 'font-mono'">
          {{ asProbe(row).consecutive_failures }}
        </span>
      </template>

      <template #cell-checked="{ row }">{{ formatRelativeTime(asProbe(row).last_checked_at) }}</template>

      <template #cell-actions="{ row }">
        <div v-if="isOperatorOrHigher" class="row-actions">
          <button
            type="button"
            class="btn btn-primary btn-xs"
            :data-testid="`uptime-run-${asProbe(row).id}`"
            :disabled="busyId === asProbe(row).id"
            @click="handleRunNow(asProbe(row))"
          >
            Run Check Now
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyId === asProbe(row).id"
            @click="handleToggleEnabled(asProbe(row))"
          >
            {{ asProbe(row).enabled ? 'Pause' : 'Resume' }}
          </button>
          <button type="button" class="btn btn-secondary btn-xs" @click="openEdit(asProbe(row))">
            Edit
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :data-testid="`uptime-delete-${asProbe(row).id}`"
            :disabled="busyId === asProbe(row).id"
            @click="handleDelete(asProbe(row))"
          >
            Delete
          </button>
        </div>
        <span v-else class="sub-copy">Read-only</span>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold">{{ asProbe(row).name }}</span>
          <span class="badge font-mono" :class="statusBadgeClass(probeStatus(asProbe(row)))">
            {{ statusLabel(probeStatus(asProbe(row))) }}
          </span>
        </div>
        <div class="sub-copy font-mono">
          {{ asProbe(row).method }} {{ asProbe(row).url }}
        </div>
        <div class="sub-copy font-mono">
          HTTP {{ asProbe(row).last_status_code ?? '--' }} ·
          {{ asProbe(row).last_latency_ms !== null ? `${asProbe(row).last_latency_ms} ms` : '--' }} ·
          {{ formatRelativeTime(asProbe(row).last_checked_at) }}
        </div>
        <div v-if="isOperatorOrHigher" class="row-actions mobile-actions">
          <button
            type="button"
            class="btn btn-primary btn-xs"
            :disabled="busyId === asProbe(row).id"
            @click="handleRunNow(asProbe(row))"
          >
            Run Check Now
          </button>
          <button type="button" class="btn btn-secondary btn-xs" @click="openEdit(asProbe(row))">Edit</button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyId === asProbe(row).id"
            @click="handleDelete(asProbe(row))"
          >
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>
  </section>
</template>

<style scoped>
.uptime-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; margin-top: 8px; }
.uptime-head, .form-head, .m-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.head-copy, .cell-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.head-actions, .row-actions, .cell-inline, .form-actions { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.row-actions { justify-content: flex-end; }
.mobile-actions { justify-content: flex-start; }
.form-actions { justify-content: flex-end; width: 100%; }
.section-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.err-hint { font-size: 11px; color: var(--color-status-offline); overflow-wrap: anywhere; }
.probe-form { padding: 16px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.form-grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
.probe-switch { align-self: end; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin: 0; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-radius: var(--rounded-lg); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.err-copy { flex: 1; }
@media (max-width: 767.98px) {
  .form-grid-2, .form-grid-4 { grid-template-columns: 1fr; }
}
</style>
