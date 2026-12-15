<script lang="ts">
export const ENTITY_TARGET_KIND = {
  NODE: 'node',
  CLUSTER: 'cluster',
  DEPLOY_APP: 'deploy_app',
  DB_CONNECTION: 'db_connection',
  PLAYBOOK: 'playbook',
} as const;

export type EntityTargetKind =
  (typeof ENTITY_TARGET_KIND)[keyof typeof ENTITY_TARGET_KIND];

export interface EntityTargetItem {
  id: string;
  name: string;
  meta?: string;
  disabled?: boolean;
}
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { listPlaybooks } from '@/api/automation';
import { listDbConnections } from '@/api/dbOps';
import { listDeployApps } from '@/api/deployApps';
import { listClusters, listHosts } from '@/api/hosts';
import { CAPABILITY } from '@/api/iam';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

const SEARCH_SHOW_THRESHOLD = 6;
const DEFAULT_FETCH_LIMIT = 100;

const props = withDefaults(
  defineProps<{
    modelValue: string;
    entityKind: EntityTargetKind;
    items?: readonly EntityTargetItem[];
    placeholder?: string;
    allowEmpty?: boolean;
    searchable?: boolean;
    disabled?: boolean;
    testId?: string;
    id?: string;
  }>(),
  {
    items: undefined,
    placeholder: undefined,
    allowEmpty: true,
    searchable: true,
    disabled: false,
    testId: 'entity-target-select',
    id: undefined,
  },
);

const emit = defineEmits<{ 'update:modelValue': [value: string] }>();

const auth = useAuthStore();
const uid = useId();
const selectId = computed(() => props.id ?? `entity-sel-${uid}`);
const searchQuery = ref('');
const fetchedItems = ref<EntityTargetItem[]>([]);
const loading = ref(false);
const loadError = ref<string | null>(null);

let ctrl: AbortController | null = null;
let epoch = 0;

const defaultPlaceholder = computed(() => {
  switch (props.entityKind) {
    case ENTITY_TARGET_KIND.NODE:
      return 'Select a managed node...';
    case ENTITY_TARGET_KIND.CLUSTER:
      return 'Select a cluster...';
    case ENTITY_TARGET_KIND.DEPLOY_APP:
      return 'Select a deploy app...';
    case ENTITY_TARGET_KIND.DB_CONNECTION:
      return 'Select a database connection...';
    case ENTITY_TARGET_KIND.PLAYBOOK:
      return 'Select a playbook...';
    default:
      return 'Select target...';
  }
});

const allItems = computed<readonly EntityTargetItem[]>(() =>
  props.items !== undefined ? props.items : fetchedItems.value,
);

const showSearch = computed(
  () => props.searchable && allItems.value.length > SEARCH_SHOW_THRESHOLD,
);

const filteredItems = computed<readonly EntityTargetItem[]>(() => {
  const q = searchQuery.value.trim().toLowerCase();
  if (!q) return allItems.value;
  return allItems.value.filter(
    (item) =>
      item.id === props.modelValue ||
      item.name.toLowerCase().includes(q) ||
      (item.meta?.toLowerCase().includes(q) ?? false),
  );
});

const hasOrphanSelection = computed(() => {
  const current = props.modelValue.trim();
  if (!current) return false;
  return !allItems.value.some((item) => item.id === current);
});

function formatOptionLabel(item: EntityTargetItem): string {
  return item.meta ? `${item.name} — ${item.meta}` : item.name;
}

async function loadEntities(): Promise<void> {
  if (props.items !== undefined) {
    loading.value = false;
    loadError.value = null;
    return;
  }

  epoch += 1;
  const myEpoch = epoch;
  ctrl?.abort();
  ctrl = null;

  if (!auth.isAuthenticated) {
    fetchedItems.value = [];
    loading.value = false;
    return;
  }

  const nextCtrl = new AbortController();
  ctrl = nextCtrl;
  loading.value = true;
  loadError.value = null;

  try {
    let loaded: EntityTargetItem[] = [];
    if (props.entityKind === ENTITY_TARGET_KIND.NODE) {
      if (auth.can(CAPABILITY.HOSTS_READ)) {
        const res = await listHosts({ limit: DEFAULT_FETCH_LIMIT }, nextCtrl.signal);
        loaded = (res.data ?? []).map((h) => ({
          id: h.id,
          name: h.hostname,
          meta: `${h.runtime_kind} · ${h.status}`,
        }));
      }
    } else if (props.entityKind === ENTITY_TARGET_KIND.CLUSTER) {
      if (auth.can(CAPABILITY.K8S_READ)) {
        const res = await listClusters(DEFAULT_FETCH_LIMIT, nextCtrl.signal);
        loaded = (res.data ?? []).map((c) => ({
          id: c.id,
          name: c.name,
          meta: `${c.kind} · ${c.status}`,
        }));
      }
    } else if (props.entityKind === ENTITY_TARGET_KIND.DEPLOY_APP) {
      if (auth.can(CAPABILITY.DEPLOY_READ)) {
        const res = await listDeployApps({ limit: DEFAULT_FETCH_LIMIT }, nextCtrl.signal);
        loaded = (res.data ?? []).map((a) => ({
          id: a.id,
          name: a.name,
          meta: `${a.build_kind} · ${a.branch}`,
        }));
      }
    } else if (props.entityKind === ENTITY_TARGET_KIND.DB_CONNECTION) {
      if (
        auth.canAny([
          CAPABILITY.DB_CONNECTIONS_MANAGE,
          CAPABILITY.POSTGRES_READ,
          CAPABILITY.REDIS_READ,
        ])
      ) {
        const res = await listDbConnections({ limit: DEFAULT_FETCH_LIMIT }, nextCtrl.signal);
        loaded = (res.data ?? []).map((d) => ({
          id: d.id,
          name: d.name,
          meta: `${d.db_engine} · ${d.host}:${d.port}`,
        }));
      }
    } else if (props.entityKind === ENTITY_TARGET_KIND.PLAYBOOK) {
      if (auth.can(CAPABILITY.AUTOMATION_READ)) {
        const res = await listPlaybooks({ limit: DEFAULT_FETCH_LIMIT }, nextCtrl.signal);
        loaded = (res.data ?? []).map((p) => ({
          id: p.id,
          name: p.name,
          meta: p.trigger_kind,
        }));
      }
    }

    if (myEpoch !== epoch || nextCtrl.signal.aborted) return;
    fetchedItems.value = loaded;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    loadError.value = err instanceof Error ? err.message : 'Unable to load targets.';
  } finally {
    if (myEpoch === epoch) {
      loading.value = false;
    }
  }
}

function onChange(event: Event): void {
  const val = (event.target as HTMLSelectElement | null)?.value ?? '';
  emit('update:modelValue', val);
}

watch(
  [() => props.entityKind, () => props.items, () => auth.workspaceId],
  () => {
    searchQuery.value = '';
    void loadEntities();
  },
  { immediate: true },
);

onUnmounted(() => {
  epoch += 1;
  ctrl?.abort();
  ctrl = null;
});
</script>

<template>
  <div class="entity-target-select">
    <input
      v-if="showSearch"
      v-model="searchQuery"
      type="search"
      class="input entity-target-filter"
      placeholder="Filter by name..."
      :disabled="disabled"
      :data-testid="`${testId}-search`"
      aria-label="Filter target options"
    />
    <select
      :id="selectId"
      class="select h-9"
      :value="modelValue"
      :disabled="disabled || loading"
      :data-testid="testId"
      @change="onChange"
    >
      <option v-if="allowEmpty" value="">
        {{ loading ? 'Loading targets...' : (placeholder ?? defaultPlaceholder) }}
      </option>
      <option
        v-for="item in filteredItems"
        :key="item.id"
        :value="item.id"
        :disabled="item.disabled"
      >
        {{ formatOptionLabel(item) }}
      </option>
      <option v-if="hasOrphanSelection" :value="modelValue">
        Current target ({{ modelValue.slice(0, 8) }})
      </option>
    </select>
    <span v-if="loadError" class="entity-target-err" role="alert">{{ loadError }}</span>
  </div>
</template>

<style scoped>
.entity-target-select {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-width: 520px;
}

.entity-target-filter {
  height: var(--control-h-sm);
  font-size: var(--text-caption);
}

.entity-target-err {
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}
</style>
