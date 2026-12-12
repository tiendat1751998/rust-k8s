<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue';
import {
  DEFAULT_REDIS_BROWSE_COUNT,
  MAX_REDIS_BROWSE_COUNT,
  REDIS_KEY_TYPE,
  REDIS_MUTATE_ACTION,
  browseHostRedisKeys,
  getHostRedisKey,
  type DbConnectionDto,
  type RedisGetKeyResult,
  type RedisKeyPreviewDto,
  type RedisMutateAction,
  type RedisMutateKeyResult,
} from '@/api/dbOps';
import {
  REDIS_PTTL_TICK_MS,
  formatRedisPttlDisplay,
} from '@/api/dbStudio';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import RedisCollectionEditor, {
  type RedisKeyPaginationPatch,
} from '@/components/backups/db/RedisCollectionEditor.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatBytes, isAbortError } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const SCAN_COUNT_ITEMS = [
  { label: '25 keys', value: 25 },
  { label: '50 keys', value: 50 },
  { label: '100 keys', value: 100 },
  { label: `${MAX_REDIS_BROWSE_COUNT} keys`, value: MAX_REDIS_BROWSE_COUNT },
];

const props = withDefaults(
  defineProps<{
    connection: DbConnectionDto;
    canWriteDb: boolean;
    open?: boolean;
  }>(),
  { open: true },
);

const auth = useAuthStore();
const uid = useId();
const patternInputId = `rds-pat-${uid}`;
const countSelectId = `rds-cnt-${uid}`;

const patternDraft = ref('*');
const scanCount = ref<number>(DEFAULT_REDIS_BROWSE_COUNT);
const keys = ref<RedisKeyPreviewDto[]>([]);
const nextCursor = ref(0);
const scanning = ref(false);
const scanError = ref<string | null>(null);

const selectedKeyName = ref<string | null>(null);
const keyDetail = ref<RedisGetKeyResult | null>(null);
const loadingKey = ref(false);
const keyError = ref<string | null>(null);
const createMode = ref(false);
const requestedAction = ref<{ action: RedisMutateAction; seq: number } | null>(null);
let quickActionSeq = 0;

const livePttlMs = ref<number | null>(null);

let scanCtrl: AbortController | null = null;
let keyCtrl: AbortController | null = null;
let pttlTimer: ReturnType<typeof setInterval> | null = null;
let epoch = 0;

function stopPttlTimer(): void {
  if (pttlTimer !== null) {
    clearInterval(pttlTimer);
    pttlTimer = null;
  }
}

function startPttlTicker(detail: RedisGetKeyResult | null): void {
  stopPttlTimer();
  if (!detail || !detail.exists) {
    livePttlMs.value = null;
    return;
  }
  const initialMs =
    detail.pttl_ms !== null && detail.pttl_ms !== undefined
      ? detail.pttl_ms
      : detail.ttl_secs >= 0
        ? detail.ttl_secs * 1000
        : detail.ttl_secs;
  livePttlMs.value = initialMs;
  if (initialMs <= 0) return;

  pttlTimer = setInterval(() => {
    if (livePttlMs.value === null || livePttlMs.value <= 0) {
      stopPttlTimer();
      return;
    }
    const next = livePttlMs.value - REDIS_PTTL_TICK_MS;
    livePttlMs.value = next > 0 ? next : 0;
    if (livePttlMs.value <= 0) {
      stopPttlTimer();
    }
  }, REDIS_PTTL_TICK_MS);
}

const pttlDisplay = computed(() => {
  if (!keyDetail.value) return '--';
  return formatRedisPttlDisplay(livePttlMs.value, keyDetail.value.ttl_secs);
});

const hasPositiveTtl = computed(
  () => livePttlMs.value !== null && livePttlMs.value > 0,
);

function keyTypeBadgeClass(rawType: string): string {
  const norm = rawType.trim().toLowerCase();
  if (norm === REDIS_KEY_TYPE.STRING) return 'badge-sky';
  if (norm === REDIS_KEY_TYPE.HASH) return 'badge-emerald';
  if (norm === REDIS_KEY_TYPE.LIST) return 'badge-amber';
  if (norm === REDIS_KEY_TYPE.SET) return 'badge-docker';
  if (norm === REDIS_KEY_TYPE.ZSET) return 'badge-sky';
  if (norm === REDIS_KEY_TYPE.STREAM) return 'badge-rose';
  return 'badge-neutral';
}

function abortAll(): void {
  epoch += 1;
  stopPttlTimer();
  scanCtrl?.abort();
  scanCtrl = null;
  keyCtrl?.abort();
  keyCtrl = null;
  scanning.value = false;
  loadingKey.value = false;
}

async function scanKeys(append: boolean): Promise<void> {
  if (scanning.value && !append) return;
  const myEpoch = epoch;
  const conn = props.connection;
  const cursor = append ? nextCursor.value : 0;
  const pattern = patternDraft.value.trim() || '*';
  scanCtrl?.abort();
  const ctrl = new AbortController();
  scanCtrl = ctrl;
  scanning.value = true;
  scanError.value = null;

  try {
    const res = await browseHostRedisKeys(
      conn.node_id,
      { connection_id: conn.id, cursor, pattern, count: scanCount.value },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    if (append) {
      const seen = new Set(keys.value.map((k) => k.key));
      const merged = [...keys.value];
      for (const item of res.data.keys) {
        if (!seen.has(item.key)) {
          seen.add(item.key);
          merged.push(item);
        }
      }
      keys.value = merged;
    } else {
      keys.value = res.data.keys;
    }
    nextCursor.value = res.data.next_cursor;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    scanError.value = err instanceof Error ? err.message : 'Redis SCAN failed.';
  } finally {
    if (myEpoch === epoch) scanning.value = false;
  }
}

async function inspectKey(keyName: string, patch: RedisKeyPaginationPatch = {}): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  createMode.value = false;
  requestedAction.value = null;
  selectedKeyName.value = keyName;
  keyCtrl?.abort();
  const ctrl = new AbortController();
  keyCtrl = ctrl;
  loadingKey.value = true;
  keyError.value = null;

  try {
    const res = await getHostRedisKey(
      conn.node_id,
      {
        connection_id: conn.id,
        key: keyName,
        ...patch,
      },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    keyDetail.value = res.data;
    startPttlTicker(res.data);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    stopPttlTimer();
    livePttlMs.value = null;
    keyError.value = err instanceof Error ? err.message : 'Failed to inspect Redis key.';
  } finally {
    if (myEpoch === epoch) loadingKey.value = false;
  }
}

function openCreateKey(): void {
  if (!props.canWriteDb) return;
  stopPttlTimer();
  createMode.value = true;
  selectedKeyName.value = null;
  keyDetail.value = null;
  keyError.value = null;
  requestedAction.value = null;
}

function handleQuickAction(action: RedisMutateAction): void {
  if (!props.canWriteDb) return;
  quickActionSeq += 1;
  requestedAction.value = { action, seq: quickActionSeq };
}

function handleMutated(res: RedisMutateKeyResult): void {
  createMode.value = false;
  void inspectKey(res.key);
  if (!keys.value.some((k) => k.key === res.key)) {
    void scanKeys(false);
  }
}

function handleDeletedKey(deleted: string): void {
  keys.value = keys.value.filter((k) => k.key !== deleted);
  if (selectedKeyName.value === deleted) {
    selectedKeyName.value = null;
    keyDetail.value = null;
    stopPttlTimer();
  }
}

function handlePaginate(patch: RedisKeyPaginationPatch): void {
  if (!selectedKeyName.value) return;
  void inspectKey(selectedKeyName.value, patch);
}

watch(
  () => [props.connection.id, auth.workspaceId] as const,
  () => {
    abortAll();
    patternDraft.value = '*';
    keys.value = [];
    nextCursor.value = 0;
    selectedKeyName.value = null;
    keyDetail.value = null;
    createMode.value = false;
    requestedAction.value = null;
    if (props.open) {
      void scanKeys(false);
    }
  },
);

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) {
      abortAll();
    } else if (keys.value.length === 0) {
      void scanKeys(false);
    }
  },
);

onMounted(() => {
  if (props.open) void scanKeys(false);
});
onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="studio-shell">
    <form class="scan-toolbar" @submit.prevent="scanKeys(false)">
      <div class="scan-inputs">
        <div class="pattern-wrap">
          <label :for="patternInputId" class="sr-only">SCAN MATCH pattern</label>
          <input
            :id="patternInputId"
            v-model="patternDraft"
            type="text"
            class="input input-sm font-mono"
            placeholder="MATCH pattern (e.g. session:*)"
            data-testid="redis-studio-pattern-input"
          />
        </div>
        <div class="count-wrap">
          <label :for="countSelectId" class="sr-only">SCAN COUNT</label>
          <USelect
            :id="countSelectId"
            v-model="scanCount"
            :items="SCAN_COUNT_ITEMS"
            value-key="value"
            label-key="label"
            aria-label="Redis scan count"
            data-testid="redis-studio-count-select"
            :ui="{ ...MODAL_SELECT_UI }"
          />
        </div>
      </div>
      <div class="toolbar-actions">
        <button type="submit" class="btn btn-primary btn-sm" data-testid="redis-studio-scan-btn" :disabled="scanning">
          <span v-if="scanning" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="search" :size="13" />
          <span>SCAN</span>
        </button>
        <button
          v-if="canWriteDb"
          type="button"
          class="btn btn-secondary btn-sm"
          data-testid="redis-studio-new-key-btn"
          @click="openCreateKey"
        >
          <BaseIcon name="plus" :size="13" />
          <span>New Key</span>
        </button>
      </div>
    </form>

    <div v-if="scanError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" />
      <span class="err-copy">{{ scanError }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="scanKeys(false)">Retry</button>
    </div>

    <div class="studio-split">
      <!-- Left SCAN Key Sidebar -->
      <aside class="card key-sidebar" aria-label="Redis 8 keys">
        <header class="sidebar-head">
          <span class="field-label font-mono">Keys ({{ keys.length }})</span>
          <span v-if="nextCursor !== 0" class="badge badge-sky font-mono">Cursor {{ nextCursor }}</span>
        </header>

        <div v-if="scanning && keys.length === 0" class="sidebar-empty">Scanning keyspace...</div>
        <div v-else-if="keys.length === 0" class="sidebar-empty">No keys matched pattern.</div>
        <ul v-else class="key-list">
          <li v-for="item in keys" :key="item.key">
            <button
              type="button"
              class="key-row-btn"
              :class="{ 'is-active': selectedKeyName === item.key && !createMode }"
              :data-testid="`redis-studio-key-${item.key}`"
              @click="inspectKey(item.key)"
            >
              <span class="key-name font-mono">{{ item.key }}</span>
              <span class="key-meta">
                <span class="badge font-mono" :class="keyTypeBadgeClass(item.key_type)">{{ item.key_type }}</span>
                <span class="ttl-text font-mono">{{ formatRedisPttlDisplay(null, item.ttl_secs) }}</span>
              </span>
            </button>
          </li>
        </ul>

        <button
          v-if="nextCursor !== 0"
          type="button"
          class="btn btn-secondary btn-xs load-more-btn"
          data-testid="redis-studio-load-more-btn"
          :disabled="scanning"
          @click="scanKeys(true)"
        >
          Load More (Cursor {{ nextCursor }})
        </button>
      </aside>

      <!-- Right Deep Inspector + 6-Structure Editor -->
      <div class="inspector-col">
        <section class="card pad-card">
          <EmptyState
            v-if="!selectedKeyName && !createMode"
            compact
            icon="zap"
            title="Select a Redis key"
            description="Inspect string, hash, list, set, sorted set, or stream entries with live PTTL & MEMORY USAGE telemetry."
          />

          <div v-else-if="keyError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="16" />
            <span class="err-copy">{{ keyError }}</span>
          </div>

          <div v-else-if="loadingKey && !keyDetail && !createMode" class="sub-copy">
            Loading Redis key metadata and structure...
          </div>

          <template v-else>
            <header v-if="keyDetail && !createMode" class="key-head">
              <div class="key-title-wrap">
                <strong class="font-mono key-title">{{ keyDetail.key }}</strong>
                <CopyButton :value="keyDetail.key" size="xs" />
              </div>

              <div class="chip-row">
                <span class="badge font-mono" :class="keyTypeBadgeClass(keyDetail.key_type)">
                  {{ keyDetail.key_type }}
                </span>
                <span
                  v-if="keyDetail.memory_bytes !== null && keyDetail.memory_bytes !== undefined"
                  class="badge badge-neutral font-mono"
                  data-testid="redis-key-memory-pill"
                >
                  MEM: {{ formatBytes(keyDetail.memory_bytes) }}
                </span>
                <span class="badge badge-sky font-mono" data-testid="redis-key-pttl-pill">
                  TTL: {{ pttlDisplay }}
                </span>
                <span class="badge badge-neutral font-mono">{{ keyDetail.total_items }} items</span>
                <span v-if="keyDetail.truncated" class="badge badge-amber">Truncated</span>
              </div>

              <div v-if="canWriteDb && keyDetail.exists" class="quick-ttl-bar">
                <button
                  type="button"
                  class="btn btn-secondary btn-xs"
                  data-testid="redis-quick-expire-btn"
                  @click="handleQuickAction(REDIS_MUTATE_ACTION.EXPIRE)"
                >
                  Set TTL
                </button>
                <button
                  v-if="hasPositiveTtl"
                  type="button"
                  class="btn btn-secondary btn-xs"
                  data-testid="redis-quick-persist-btn"
                  @click="handleQuickAction(REDIS_MUTATE_ACTION.PERSIST)"
                >
                  Persist
                </button>
                <button
                  type="button"
                  class="btn btn-danger btn-xs"
                  data-testid="redis-quick-del-btn"
                  @click="handleQuickAction(REDIS_MUTATE_ACTION.DELETE)"
                >
                  Delete Key
                </button>
              </div>
            </header>

            <div v-if="keyDetail && !keyDetail.exists && !createMode" class="sub-copy">
              Key no longer exists in Redis.
            </div>

            <RedisCollectionEditor
              :connection="connection"
              :key-detail="keyDetail"
              :can-write-db="canWriteDb"
              :create-mode="createMode"
              :requested-action="requestedAction"
              :open="open"
              @mutated="handleMutated"
              @deleted-key="handleDeletedKey"
              @paginate="handlePaginate"
            />
          </template>
        </section>
      </div>
    </div>
  </div>
</template>

<style scoped>
.studio-shell, .inspector-col { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.scan-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.scan-inputs, .toolbar-actions, .quick-ttl-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.scan-inputs { flex: 1; min-width: 0; }
.pattern-wrap { flex: 1; min-width: 180px; }
.count-wrap { width: 132px; }
.studio-split { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 12px; min-width: 0; align-items: start; }
.key-sidebar { padding: 10px; display: flex; flex-direction: column; gap: 8px; max-height: 560px; overflow: hidden; }
.sidebar-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); }
.sidebar-empty { padding: 14px 8px; font-size: var(--text-caption); color: var(--text-muted); text-align: center; }
.key-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px; overflow-y: auto; }
.key-row-btn { width: 100%; text-align: left; padding: 8px 10px; border-radius: var(--rounded-md); border: 1px solid transparent; background: transparent; color: var(--text-primary); display: flex; flex-direction: column; gap: 4px; cursor: pointer; }
.key-row-btn:hover { background-color: var(--bg-tonal-subtle); }
.key-row-btn:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.key-row-btn.is-active { background-color: var(--color-surface-active); border-color: var(--border-interactive-hover); }
.key-name { font-size: var(--text-caption); font-weight: 600; overflow-wrap: anywhere; }
.key-meta { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.ttl-text, .sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.load-more-btn { width: 100%; }
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 12px; }
.key-head { display: flex; flex-direction: column; gap: 8px; padding-bottom: 10px; border-bottom: 1px solid var(--color-border-subtle); }
.key-title-wrap, .chip-row { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.key-title { font-size: var(--text-body-sm); overflow-wrap: anywhere; }
.err-copy { flex: 1; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); border: 0; }
@media (max-width: 767.98px) {
  .studio-split { grid-template-columns: 1fr; }
  .key-sidebar { max-height: 220px; }
}
</style>
