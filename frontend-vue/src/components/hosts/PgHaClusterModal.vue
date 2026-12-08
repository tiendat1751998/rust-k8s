<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  DEFAULT_MAX_LAG_BYTES,
  MAX_PG_REPLICAS,
  createPgHaCluster,
  updatePgHaCluster,
  validateMaxLagBytes,
  validatePgClusterName,
  validatePgDataDir,
  validatePgDsnSecretRef,
  validatePgStandbyNodeIds,
  type PgHaClusterDto,
} from '@/api/pgHa';
import type { HostSummaryDto } from '@/api/hosts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { useAppStore } from '@/stores/appStore';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const modalSelectUi = { ...MODAL_SELECT_UI };

const NODE_ONLINE_STATE = 'online' as const;

const props = defineProps<{
  open: boolean;
  editing: PgHaClusterDto | null;
  hosts: HostSummaryDto[];
  workspaceId: string;
}>();

const emit = defineEmits<{
  close: [];
  saved: [cluster: PgHaClusterDto];
}>();

const app = useAppStore();

const name = ref('');
const primaryNodeId = ref('');
const standbyNodeIds = ref<string[]>([]);
const dsnSecretRef = ref('');
const pgDataDir = ref('');
const maxLagBytes = ref<number>(DEFAULT_MAX_LAG_BYTES);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const isEditMode = computed(() => Boolean(props.editing));

const sortedHosts = computed(() =>
  [...props.hosts].sort((a, b) => {
    const aOn = a.status === NODE_ONLINE_STATE ? 0 : 1;
    const bOn = b.status === NODE_ONLINE_STATE ? 0 : 1;
    if (aOn !== bOn) return aOn - bOn;
    return a.hostname.localeCompare(b.hostname);
  }),
);

const primaryHostItems = computed(() =>
  sortedHosts.value.map((h) => ({
    value: h.id,
    label: `${h.hostname} (${h.status})`,
  })),
);

const availableStandbyHosts = computed(() =>
  sortedHosts.value.filter((h) => h.id !== primaryNodeId.value),
);

function resetForm(): void {
  errorMessage.value = null;
  if (props.editing) {
    name.value = props.editing.name;
    primaryNodeId.value = props.editing.primary_node_id;
    standbyNodeIds.value = [...props.editing.standby_node_ids];
    dsnSecretRef.value = props.editing.dsn_secret_ref;
    pgDataDir.value = props.editing.pg_data_dir ?? '';
    maxLagBytes.value = props.editing.max_lag_bytes;
    return;
  }
  name.value = '';
  primaryNodeId.value = sortedHosts.value[0]?.id ?? '';
  standbyNodeIds.value = [];
  dsnSecretRef.value = '';
  pgDataDir.value = '';
  maxLagBytes.value = DEFAULT_MAX_LAG_BYTES;
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => [props.open, props.editing?.id ?? null] as const,
  ([isOpen]) => {
    if (isOpen) {
      window.addEventListener('keydown', onKeydown);
      resetForm();
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

watch(
  () => props.workspaceId,
  () => {
    resetForm();
  },
);

watch(primaryNodeId, (nextPrimary) => {
  standbyNodeIds.value = standbyNodeIds.value.filter((id) => id !== nextPrimary);
});

const nameError = computed(() => (name.value.trim() ? validatePgClusterName(name.value) : null));
const dsnError = computed(() =>
  dsnSecretRef.value.trim() ? validatePgDsnSecretRef(dsnSecretRef.value) : null,
);
const dataDirError = computed(() => validatePgDataDir(pgDataDir.value));
const standbyError = computed(() =>
  primaryNodeId.value ? validatePgStandbyNodeIds(primaryNodeId.value, standbyNodeIds.value) : null,
);
const lagError = computed(() => validateMaxLagBytes(maxLagBytes.value));

const canSubmit = computed(() => {
  if (submitting.value) return false;
  if (!primaryNodeId.value) return false;
  return (
    validatePgClusterName(name.value) === null &&
    validatePgDsnSecretRef(dsnSecretRef.value) === null &&
    dataDirError.value === null &&
    standbyError.value === null &&
    lagError.value === null
  );
});

function toggleStandby(nodeId: string, checked: boolean): void {
  if (checked) {
    if (!standbyNodeIds.value.includes(nodeId) && standbyNodeIds.value.length < MAX_PG_REPLICAS) {
      standbyNodeIds.value = [...standbyNodeIds.value, nodeId];
    }
  } else {
    standbyNodeIds.value = standbyNodeIds.value.filter((id) => id !== nodeId);
  }
}

function handleClose(): void {
  if (submitting.value) return;
  app.cancelStepUp();
  emit('close');
}

async function handleSubmit(): Promise<void> {
  if (!canSubmit.value) return;
  submitting.value = true;
  errorMessage.value = null;
  try {
    const cleanName = name.value.trim();
    const action = props.editing ? 'pg.update_cluster' : 'pg.create_cluster';
    const targetId = props.editing ? props.editing.id : cleanName;
    const stepUpToken = await app.requestStepUp({
      actionSummary: props.editing
        ? `Update PostgreSQL HA cluster ${cleanName}`
        : `Register PostgreSQL HA cluster ${cleanName}`,
      resourceId: targetId,
      action,
      targetId,
    });
    if (!stepUpToken) return;

    const cleanDataDir = pgDataDir.value.trim() ? pgDataDir.value.trim() : null;
    const payload = {
      name: cleanName,
      primary_node_id: primaryNodeId.value,
      standby_node_ids: standbyNodeIds.value,
      dsn_secret_ref: dsnSecretRef.value.trim(),
      pg_data_dir: cleanDataDir,
      max_lag_bytes: Math.trunc(Number(maxLagBytes.value)),
    };
    const res = props.editing
      ? await updatePgHaCluster(props.editing.id, payload, stepUpToken)
      : await createPgHaCluster(payload, stepUpToken);
    emit('saved', res.data);
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save PG HA cluster.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="modal-backdrop z-100"
      data-testid="pg-ha-cluster-dialog"
      @click.self="handleClose"
    >
      <section class="modal-dialog pg-cluster-modal" role="dialog" aria-modal="true" aria-label="PostgreSQL HA Cluster">
        <header class="modal-head">
          <h2 class="modal-title">{{ isEditMode ? 'Edit PostgreSQL HA Cluster' : 'Register PostgreSQL HA Cluster' }}</h2>
          <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="pg-form" data-testid="pg-ha-cluster-form" @submit.prevent="handleSubmit">
          <div class="form-row-2">
            <div class="field-group">
              <label for="pg-ha-name" class="field-label">Cluster Name</label>
              <input
                id="pg-ha-name"
                v-model="name"
                type="text"
                class="input"
                data-testid="pg-ha-name-input"
                placeholder="prod-orders-pg"
                :disabled="submitting"
                required
              />
              <span v-if="nameError" class="field-err">{{ nameError }}</span>
            </div>

            <div class="field-group">
              <span class="field-label">Primary Host</span>
              <USelectMenu
                v-model="primaryNodeId"
                :items="primaryHostItems"
                value-key="value"
                label-key="label"
                :search-input="false"
                size="sm"
                color="neutral"
                variant="outline"
                placeholder="Select primary host..."
                data-testid="pg-ha-primary-select"
                aria-label="Primary host"
                :disabled="submitting || primaryHostItems.length === 0"
                :ui="modalSelectUi"
              />
            </div>
          </div>

          <div class="form-row-2">
            <div class="field-group">
              <label for="pg-ha-dsn" class="field-label">DSN Secret Ref</label>
              <input
                id="pg-ha-dsn"
                v-model="dsnSecretRef"
                type="text"
                class="input font-mono"
                data-testid="pg-ha-dsn-input"
                placeholder="env:PG_HA_ADMIN_DSN"
                :disabled="submitting"
                required
              />
              <span v-if="dsnError" class="field-err">{{ dsnError }}</span>
            </div>

            <div class="field-group">
              <label for="pg-ha-maxlag" class="field-label">Max Replay Lag</label>
              <div class="input-unit-group">
                <input
                  id="pg-ha-maxlag"
                  v-model.number="maxLagBytes"
                  type="number"
                  min="0"
                  step="1"
                  class="input font-mono"
                  data-testid="pg-ha-maxlag-input"
                  :disabled="submitting"
                  required
                />
                <span class="input-unit-addon font-mono">B</span>
              </div>
              <span v-if="lagError" class="field-err">{{ lagError }}</span>
            </div>
          </div>

          <div class="field-group">
            <label for="pg-ha-datadir" class="field-label">PGDATA Path</label>
            <input
              id="pg-ha-datadir"
              v-model="pgDataDir"
              type="text"
              class="input font-mono"
              data-testid="pg-ha-datadir-input"
              placeholder="/var/lib/postgresql/16/main"
              :disabled="submitting"
            />
            <span v-if="dataDirError" class="field-err">{{ dataDirError }}</span>
          </div>

          <div class="field-group">
            <span class="field-label">Streaming Standby Nodes (max {{ MAX_PG_REPLICAS }})</span>
            <div v-if="availableStandbyHosts.length === 0" class="sub-caption">
              Enroll additional hosts to assign standbys.
            </div>
            <div v-else class="standby-list">
              <label
                v-for="host in availableStandbyHosts"
                :key="host.id"
                class="standby-option"
              >
                <input
                  type="checkbox"
                  class="ui-switch"
                  :checked="standbyNodeIds.includes(host.id)"
                  :data-testid="`pg-ha-standby-${host.id}`"
                  :disabled="submitting"
                  @change="toggleStandby(host.id, ($event.target as HTMLInputElement).checked)"
                />
                <span class="font-mono">{{ host.hostname }}</span>
                <span class="badge badge-neutral font-mono">{{ host.status }}</span>
              </label>
            </div>
            <span v-if="standbyError" class="field-err">{{ standbyError }}</span>
          </div>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="pg-ha-cluster-submit"
              :disabled="!canSubmit"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ isEditMode ? 'Save Changes (Step-Up)' : 'Register Cluster (Step-Up)' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.pg-cluster-modal { width: min(620px, 100%); display: flex; flex-direction: column; gap: 12px; }
.pg-form { display: flex; flex-direction: column; gap: 12px; }
.form-row-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.standby-list { display: flex; flex-direction: column; gap: 8px; max-height: 180px; overflow-y: auto; padding: 8px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); }
.standby-option { display: flex; min-height: 24px; align-items: center; gap: 8px; font-size: 12px; color: var(--text-primary); cursor: pointer; }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.field-err { font-size: 11px; color: var(--color-status-offline); }
.sub-caption { font-size: 11px; color: var(--text-muted); }

@media (max-width: 639.98px) {
  .form-row-2 { grid-template-columns: minmax(0, 1fr); }
}
</style>
