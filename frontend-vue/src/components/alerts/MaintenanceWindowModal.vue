<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  MAINTENANCE_SCOPE_KIND,
  MAINTENANCE_SOURCE_KIND,
  MAX_MAINTENANCE_CRON_LEN,
  MAX_MAINTENANCE_DURATION_SECS,
  MAX_MAINTENANCE_NAME_LEN,
  MAX_MAINTENANCE_REASON_LEN,
  MIN_MAINTENANCE_DURATION_SECS,
  createMaintenanceWindow,
  maintenanceScopeLabel,
  updateMaintenanceWindow,
  validateMaintenanceWindowDraft,
  type CreateMaintenanceWindowRequest,
  type MaintenanceScopeKind,
  type MaintenanceSourceKind,
  type MaintenanceWindowDto,
  type UpdateMaintenanceWindowRequest,
} from '@/api/alertMaintenance';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EntityTargetSelect, {
  ENTITY_TARGET_KIND,
  type EntityTargetItem,
  type EntityTargetKind,
} from '@/components/common/EntityTargetSelect.vue';

export interface MaintenanceTargetOption {
  id: string;
  label: string;
}

const DURATION_PRESETS: readonly { label: string; secs: number }[] = [
  { label: '15m', secs: 900 },
  { label: '30m', secs: 1_800 },
  { label: '1h', secs: 3_600 },
  { label: '2h', secs: 7_200 },
  { label: '4h', secs: 14_400 },
];

const DEFAULT_DURATION_SECS = 3_600;

const props = withDefaults(
  defineProps<{
    open: boolean;
    windowItem: MaintenanceWindowDto | null;
    nodes?: MaintenanceTargetOption[];
    clusters?: MaintenanceTargetOption[];
    deployApps?: MaintenanceTargetOption[];
  }>(),
  {
    nodes: () => [],
    clusters: () => [],
    deployApps: () => [],
  },
);

const emit = defineEmits<{
  close: [];
  saved: [win: MaintenanceWindowDto];
}>();

const uid = useId();
const titleId = `mw-title-${uid}`;
const nameId = `mw-name-${uid}`;
const scopeId = `mw-scope-${uid}`;
const targetId = `mw-target-${uid}`;
const reasonId = `mw-reason-${uid}`;
const startsId = `mw-starts-${uid}`;
const endsId = `mw-ends-${uid}`;
const cronId = `mw-cron-${uid}`;
const durId = `mw-dur-${uid}`;

const name = ref('');
const scopeKind = ref<MaintenanceScopeKind>(MAINTENANCE_SCOPE_KIND.WORKSPACE);
const scopeTargetId = ref('');
const sourceKind = ref<MaintenanceSourceKind>(MAINTENANCE_SOURCE_KIND.MANUAL);
const reason = ref('');
const startsAtLocal = ref('');
const endsAtLocal = ref('');
const cronExpr = ref('');
const durationSecsRaw = ref(String(DEFAULT_DURATION_SECS));
const useCustomEndTime = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const scopeEntityKind = computed<EntityTargetKind>(() => {
  if (scopeKind.value === MAINTENANCE_SCOPE_KIND.CLUSTER) return ENTITY_TARGET_KIND.CLUSTER;
  if (scopeKind.value === MAINTENANCE_SCOPE_KIND.DEPLOY_APP) return ENTITY_TARGET_KIND.DEPLOY_APP;
  return ENTITY_TARGET_KIND.NODE;
});

const scopeEntityItems = computed<readonly EntityTargetItem[] | undefined>(() => {
  if (scopeKind.value === MAINTENANCE_SCOPE_KIND.NODE) {
    return props.nodes.length > 0
      ? props.nodes.map((n) => ({ id: n.id, name: n.label }))
      : undefined;
  }
  if (scopeKind.value === MAINTENANCE_SCOPE_KIND.CLUSTER) {
    return props.clusters.length > 0
      ? props.clusters.map((c) => ({ id: c.id, name: c.label }))
      : undefined;
  }
  if (scopeKind.value === MAINTENANCE_SCOPE_KIND.DEPLOY_APP) {
    return props.deployApps.length > 0
      ? props.deployApps.map((a) => ({ id: a.id, name: a.label }))
      : undefined;
  }
  return undefined;
});

const isScheduled = computed(() => sourceKind.value === MAINTENANCE_SOURCE_KIND.SCHEDULED);
const needsTarget = computed(() => scopeKind.value !== MAINTENANCE_SCOPE_KIND.WORKSPACE);

function toLocalDatetimeInput(iso: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function toOptionalIso(localVal: string): string | null {
  const clean = localVal.trim();
  if (!clean) return null;
  const parsed = new Date(clean);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

function resetDraft(): void {
  name.value = '';
  scopeKind.value = MAINTENANCE_SCOPE_KIND.WORKSPACE;
  scopeTargetId.value = '';
  sourceKind.value = MAINTENANCE_SOURCE_KIND.MANUAL;
  reason.value = '';
  startsAtLocal.value = '';
  endsAtLocal.value = '';
  cronExpr.value = '';
  durationSecsRaw.value = String(DEFAULT_DURATION_SECS);
  useCustomEndTime.value = false;
  errorMessage.value = null;
}

function populateFromWindow(win: MaintenanceWindowDto | null): void {
  resetDraft();
  if (!win) return;
  name.value = win.name;
  scopeKind.value = win.scope_kind;
  scopeTargetId.value = win.scope_target_id ?? '';
  sourceKind.value =
    win.source_kind === MAINTENANCE_SOURCE_KIND.SCHEDULED
      ? MAINTENANCE_SOURCE_KIND.SCHEDULED
      : MAINTENANCE_SOURCE_KIND.MANUAL;
  reason.value = win.reason ?? '';
  startsAtLocal.value = toLocalDatetimeInput(win.starts_at);
  endsAtLocal.value = toLocalDatetimeInput(win.ends_at);
  cronExpr.value = win.cron_expr ?? '';
  if (win.duration_secs !== null && win.duration_secs !== undefined) {
    durationSecsRaw.value = String(win.duration_secs);
    useCustomEndTime.value = false;
  } else if (win.ends_at) {
    useCustomEndTime.value = true;
  }
}

watch(scopeKind, (next) => {
  if (next === MAINTENANCE_SCOPE_KIND.WORKSPACE) {
    scopeTargetId.value = '';
  }
});

const parsedDuration = computed<number | null>(() => {
  const raw = String(durationSecsRaw.value ?? '').trim();
  if (!raw) return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : Number.NaN;
});

const validationError = computed(() => {
  const startsIso = toOptionalIso(startsAtLocal.value);
  const endsIso = !isScheduled.value && useCustomEndTime.value ? toOptionalIso(endsAtLocal.value) : null;
  const durVal = isScheduled.value || !useCustomEndTime.value ? parsedDuration.value : null;
  return validateMaintenanceWindowDraft({
    name: name.value,
    scope_kind: scopeKind.value,
    scope_target_id: needsTarget.value ? scopeTargetId.value : null,
    reason: reason.value,
    source_kind: sourceKind.value,
    starts_at: startsIso,
    ends_at: endsIso,
    cron_expr: isScheduled.value ? cronExpr.value : null,
    duration_secs: durVal,
  });
});

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.windowItem],
  ([isOpen, item]) => {
    if (isOpen) {
      populateFromWindow(item);
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
      resetDraft();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  resetDraft();
});

async function handleSubmit(): Promise<void> {
  if (submitting.value || validationError.value) return;
  submitting.value = true;
  errorMessage.value = null;
  const startsIso = toOptionalIso(startsAtLocal.value);
  const endsIso = !isScheduled.value && useCustomEndTime.value ? toOptionalIso(endsAtLocal.value) : null;
  const durVal = isScheduled.value || !useCustomEndTime.value ? parsedDuration.value : null;

  try {
    if (props.windowItem) {
      let computedEndsAt: string | null = null;
      if (!isScheduled.value) {
        if (useCustomEndTime.value) {
          computedEndsAt = endsIso;
        } else if (durVal !== null && Number.isFinite(durVal)) {
          const baseStartsMs = startsIso
            ? Date.parse(startsIso)
            : Date.parse(props.windowItem.starts_at);
          const anchorMs = Number.isNaN(baseStartsMs) ? Date.now() : baseStartsMs;
          computedEndsAt = new Date(anchorMs + durVal * 1_000).toISOString();
        }
      }
      const payload: UpdateMaintenanceWindowRequest = {
        name: name.value.trim(),
        scope_kind: scopeKind.value,
        scope_target_id: needsTarget.value ? scopeTargetId.value.trim() : null,
        reason: reason.value.trim(),
        source_kind: sourceKind.value,
        ...(startsIso ? { starts_at: startsIso } : {}),
        ends_at: computedEndsAt,
        cron_expr: isScheduled.value ? cronExpr.value.trim() : null,
        duration_secs: durVal,
      };
      const res = await updateMaintenanceWindow(props.windowItem.id, payload);
      emit('saved', res.data);
      emit('close');
    } else {
      const payload: CreateMaintenanceWindowRequest = {
        name: name.value.trim(),
        scope_kind: scopeKind.value,
        ...(needsTarget.value ? { scope_target_id: scopeTargetId.value.trim() } : {}),
        ...(reason.value.trim() ? { reason: reason.value.trim() } : {}),
        source_kind: sourceKind.value,
        ...(startsIso ? { starts_at: startsIso } : {}),
        ...(endsIso ? { ends_at: endsIso } : {}),
        ...(isScheduled.value ? { cron_expr: cronExpr.value.trim() } : {}),
        ...(durVal !== null ? { duration_secs: durVal } : {}),
      };
      const res = await createMaintenanceWindow(payload);
      emit('saved', res.data);
      emit('close');
    }
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save maintenance window.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="!submitting && emit('close')">
      <section class="modal-dialog mw-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId" data-testid="mw-modal">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">
            {{ windowItem ? 'Edit Maintenance Window' : 'Schedule Maintenance Window' }}
          </h2>
          <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" :disabled="submitting" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="mw-form" data-testid="mw-form" @submit.prevent="handleSubmit">
          <div class="field-group">
            <label :for="nameId" class="field-label">Window Name</label>
            <input
              :id="nameId"
              v-model="name"
              type="text"
              class="input"
              :maxlength="MAX_MAINTENANCE_NAME_LEN"
              placeholder="DB kernel patch window"
              data-testid="mw-name-input"
              required
            />
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="scopeId" class="field-label">Suppression Scope</label>
              <select :id="scopeId" v-model="scopeKind" class="select" data-testid="mw-scope-select">
                <option :value="MAINTENANCE_SCOPE_KIND.WORKSPACE">Workspace (All Alerts)</option>
                <option :value="MAINTENANCE_SCOPE_KIND.CLUSTER">Cluster</option>
                <option :value="MAINTENANCE_SCOPE_KIND.NODE">Node</option>
                <option :value="MAINTENANCE_SCOPE_KIND.DEPLOY_APP">Deploy App</option>
              </select>
            </div>

            <div class="field-group">
              <span class="field-label">Schedule Mode</span>
              <div class="segmented-control" role="group" aria-label="Maintenance mode">
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': !isScheduled }"
                  data-testid="mw-mode-manual"
                  @click="sourceKind = MAINTENANCE_SOURCE_KIND.MANUAL"
                >
                  One-Time
                </button>
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': isScheduled }"
                  data-testid="mw-mode-scheduled"
                  @click="sourceKind = MAINTENANCE_SOURCE_KIND.SCHEDULED"
                >
                  Recurring Cron
                </button>
              </div>
            </div>
          </div>

          <div v-if="needsTarget" class="field-group">
            <label :for="targetId" class="field-label">{{ maintenanceScopeLabel(scopeKind) }} Target</label>
            <EntityTargetSelect
              :id="targetId"
              v-model="scopeTargetId"
              :entity-kind="scopeEntityKind"
              :items="scopeEntityItems"
              :placeholder="`Select ${maintenanceScopeLabel(scopeKind).toLowerCase()}...`"
              :disabled="submitting"
              test-id="mw-target-select"
            />
          </div>

          <template v-if="isScheduled">
            <div class="form-grid-2">
              <div class="field-group">
                <label :for="cronId" class="field-label">UTC Cron (5-field)</label>
                <input
                  :id="cronId"
                  v-model="cronExpr"
                  type="text"
                  class="input font-mono"
                  :maxlength="MAX_MAINTENANCE_CRON_LEN"
                  placeholder="0 2 * * 0"
                  data-testid="mw-cron-input"
                />
              </div>
              <div class="field-group">
                <label :for="durId" class="field-label">Duration (seconds)</label>
                <input
                  :id="durId"
                  v-model="durationSecsRaw"
                  type="number"
                  :min="MIN_MAINTENANCE_DURATION_SECS"
                  :max="MAX_MAINTENANCE_DURATION_SECS"
                  class="input font-mono"
                  data-testid="mw-duration-input"
                />
              </div>
            </div>
          </template>

          <template v-else>
            <div class="field-group">
              <label :for="startsId" class="field-label">Starts At (Optional, defaults to now)</label>
              <input :id="startsId" v-model="startsAtLocal" type="datetime-local" class="input font-mono" data-testid="mw-starts-input" />
            </div>

            <div class="preset-bar">
              <span class="field-label">Duration</span>
              <div class="preset-chips">
                <button
                  v-for="p in DURATION_PRESETS"
                  :key="p.secs"
                  type="button"
                  class="btn btn-xs"
                  :class="!useCustomEndTime && Number(durationSecsRaw) === p.secs ? 'btn-primary' : 'btn-secondary'"
                  @click="useCustomEndTime = false; durationSecsRaw = String(p.secs)"
                >
                  {{ p.label }}
                </button>
                <button
                  type="button"
                  class="btn btn-xs"
                  :class="useCustomEndTime ? 'btn-primary' : 'btn-secondary'"
                  @click="useCustomEndTime = !useCustomEndTime"
                >
                  Custom End Time
                </button>
              </div>
            </div>

            <div v-if="useCustomEndTime" class="field-group">
              <label :for="endsId" class="field-label">Ends At</label>
              <input :id="endsId" v-model="endsAtLocal" type="datetime-local" class="input font-mono" data-testid="mw-ends-input" />
            </div>
            <div v-else class="field-group">
              <label :for="durId" class="field-label">Duration ({{ MIN_MAINTENANCE_DURATION_SECS }}–{{ MAX_MAINTENANCE_DURATION_SECS }}s)</label>
              <input
                :id="durId"
                v-model="durationSecsRaw"
                type="number"
                :min="MIN_MAINTENANCE_DURATION_SECS"
                :max="MAX_MAINTENANCE_DURATION_SECS"
                class="input font-mono"
                data-testid="mw-duration-input"
              />
            </div>
          </template>

          <div class="field-group">
            <label :for="reasonId" class="field-label">Reason / Change Ticket (Optional)</label>
            <textarea
              :id="reasonId"
              v-model="reason"
              rows="2"
              class="input"
              :maxlength="MAX_MAINTENANCE_REASON_LEN"
              placeholder="Suppress alerts during planned failover or kernel upgrade"
              data-testid="mw-reason-input"
            />
          </div>

          <p v-if="validationError && name.trim()" class="field-err" role="alert">{{ validationError }}</p>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">Cancel</button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="mw-save-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ windowItem ? 'Save Window' : 'Create Window' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.mw-dialog { width: min(560px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; margin: 0; }
.modal-alert { margin-top: 12px; }
.mw-form { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.preset-bar { display: flex; flex-direction: column; gap: 6px; }
.preset-chips { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin: 0; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
