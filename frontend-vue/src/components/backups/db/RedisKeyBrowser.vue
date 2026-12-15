<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX, NODE_LEASE_CAPABILITY } from '@/api/approvals';
import {
  ACTION_DB_REDIS_MUTATE,
  DEFAULT_REDIS_BROWSE_COUNT,
  MAX_REDIS_BROWSE_COUNT,
  MAX_REDIS_MUTATE_VALUE_BYTES,
  MAX_REDIS_TTL_SECS,
  REDIS_KEY_TYPE,
  REDIS_MUTATE_ACTION,
  browseHostRedisKeys,
  buildHostRedisMutateApprovalPayload,
  computeDbTargetSha256,
  computeUtf8Sha256Hex,
  dbConnectionToTargetShaInput,
  getHostRedisKey,
  isDbMutationsDisabledError,
  mutateHostRedisKey,
  parseRedisDbIndex,
  validateRedisKeyInput,
  type DbConnectionDto,
  type RedisGetKeyResult,
  type RedisKeyPreviewDto,
  type RedisMutateAction,
} from '@/api/dbOps';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { isAbortError } from '@/utils/format';

const DB_MUTATION_REQUIRED_CAPS = [NODE_LEASE_CAPABILITY.DB_MUTATIONS] as const;
const SCAN_COUNT_OPTIONS = [25, 50, 100, MAX_REDIS_BROWSE_COUNT] as const;

const props = defineProps<{
  connection: DbConnectionDto;
  isAdmin: boolean;
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const patternInputId = `rd-pat-${uid}`;
const countSelectId = `rd-cnt-${uid}`;
const mutKeyId = `rd-mkey-${uid}`;
const mutValId = `rd-mval-${uid}`;
const mutTtlId = `rd-mttl-${uid}`;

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

const mutateAction = ref<RedisMutateAction>(REDIS_MUTATE_ACTION.SET);
const mutateKey = ref('');
const mutateValue = ref('');
const mutateValueSha256 = ref<string | null>(null);
const targetSha256 = ref<string | null>(null);
const mutateTtlRaw = ref('');
const mutateApprovalId = ref('');
const mutating = ref(false);
const mutateError = ref<string | null>(null);
const mutateNotice = ref<string | null>(null);
const mutationsDisabled = ref(false);

let scanCtrl: AbortController | null = null;
let keyCtrl: AbortController | null = null;
let mutCtrl: AbortController | null = null;
let epoch = 0;
let valueHashSeq = 0;
let targetHashSeq = 0;
let awaitingStepUp = false;

const hashEntriesList = computed(() =>
  keyDetail.value ? Object.entries(keyDetail.value.hash_entries ?? {}) : [],
);

const mutateTtlText = computed(() => String(mutateTtlRaw.value ?? '').trim());

const mutateValidationError = computed(() => {
  const keyErr = validateRedisKeyInput(mutateKey.value.trim());
  if (keyErr) return keyErr;

  if (mutateAction.value === REDIS_MUTATE_ACTION.SET) {
    if (new TextEncoder().encode(mutateValue.value).length > MAX_REDIS_MUTATE_VALUE_BYTES) {
      return 'Value exceeds 64 KiB cap.';
    }
    if (mutateValue.value.includes('\0')) {
      return 'Value cannot contain NUL bytes.';
    }
    if (mutateTtlText.value) {
      const ttl = Number(mutateTtlText.value);
      if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_REDIS_TTL_SECS) {
        return `TTL must be an integer between 1 and ${MAX_REDIS_TTL_SECS} seconds.`;
      }
    }
  } else if (mutateAction.value === REDIS_MUTATE_ACTION.EXPIRE) {
    const ttl = Number(mutateTtlText.value);
    if (!mutateTtlText.value || !Number.isInteger(ttl) || ttl < 1 || ttl > MAX_REDIS_TTL_SECS) {
      return `Expire requires an integer TTL between 1 and ${MAX_REDIS_TTL_SECS} seconds.`;
    }
  }
  return null;
});

watch(
  [mutateAction, mutateValue],
  async ([action, val]) => {
    const seq = ++valueHashSeq;
    if (action !== REDIS_MUTATE_ACTION.SET) {
      mutateValueSha256.value = null;
      return;
    }
    const sha = await computeUtf8Sha256Hex(val);
    if (seq === valueHashSeq) {
      mutateValueSha256.value = sha;
    }
  },
  { immediate: true },
);

watch(
  () => [
    props.connection.node_id,
    props.connection.db_engine,
    props.connection.access_mode,
    props.connection.container_name,
    props.connection.host,
    props.connection.port,
    props.connection.database_name,
  ],
  async () => {
    const seq = ++targetHashSeq;
    try {
      const sha = await computeDbTargetSha256(dbConnectionToTargetShaInput(props.connection));
      if (seq === targetHashSeq) {
        targetSha256.value = sha;
      }
    } catch {
      if (seq === targetHashSeq) {
        targetSha256.value = null;
      }
    }
  },
  { immediate: true },
);

const mutateApprovalPayload = computed<Record<string, unknown> | null>(() => {
  const cleanKey = mutateKey.value.trim();
  if (!cleanKey || !targetSha256.value) return null;
  if (mutateAction.value === REDIS_MUTATE_ACTION.SET && mutateValueSha256.value === null) {
    return null;
  }
  const parsedTtl = mutateTtlText.value ? Number(mutateTtlText.value) : null;
  const ttlSecs =
    mutateAction.value === REDIS_MUTATE_ACTION.DELETE
      ? null
      : parsedTtl !== null && Number.isInteger(parsedTtl)
        ? parsedTtl
        : null;
  return buildHostRedisMutateApprovalPayload({
    node_id: props.connection.node_id,
    redis_db: parseRedisDbIndex(props.connection.database_name),
    key: cleanKey,
    action: mutateAction.value,
    value_sha256: mutateAction.value === REDIS_MUTATE_ACTION.SET ? mutateValueSha256.value : null,
    ttl_secs: ttlSecs,
    target_sha256: targetSha256.value,
  });
});

function formatTtl(secs: number): string {
  if (secs === -1) return 'No expiry';
  if (secs === -2) return 'Expired';
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ${secs % 60}s`;
  return `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m`;
}

function keyTypeBadgeClass(rawType: string): string {
  const norm = rawType.trim().toLowerCase();
  if (norm === REDIS_KEY_TYPE.STRING) return 'badge-sky';
  if (norm === REDIS_KEY_TYPE.HASH) return 'badge-emerald';
  if (norm === REDIS_KEY_TYPE.LIST || norm === REDIS_KEY_TYPE.SET) return 'badge-amber';
  if (norm === REDIS_KEY_TYPE.ZSET) return 'badge-docker';
  return 'badge-neutral';
}

function abortAll(): void {
  epoch += 1;
  scanCtrl?.abort();
  scanCtrl = null;
  keyCtrl?.abort();
  keyCtrl = null;
  mutCtrl?.abort();
  mutCtrl = null;
  scanning.value = false;
  loadingKey.value = false;
  mutating.value = false;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

async function scanKeys(append: boolean): Promise<void> {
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

async function inspectKey(keyName: string): Promise<void> {
  const myEpoch = epoch;
  const conn = props.connection;
  selectedKeyName.value = keyName;
  mutateKey.value = keyName;
  keyCtrl?.abort();
  const ctrl = new AbortController();
  keyCtrl = ctrl;
  loadingKey.value = true;
  keyError.value = null;

  try {
    const res = await getHostRedisKey(
      conn.node_id,
      { connection_id: conn.id, key: keyName },
      ctrl.signal,
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;
    keyDetail.value = res.data;
    if (res.data.key_type === REDIS_KEY_TYPE.STRING && res.data.string_value !== null && res.data.string_value !== undefined) {
      mutateValue.value = res.data.string_value;
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    keyError.value = err instanceof Error ? err.message : 'Failed to inspect Redis key.';
  } finally {
    if (myEpoch === epoch) loadingKey.value = false;
  }
}

async function handleMutate(): Promise<void> {
  if (!props.isAdmin || mutating.value || mutateValidationError.value) return;
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(mutateApprovalId.value.trim())) {
    mutateError.value = 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
    return;
  }

  const myEpoch = epoch;
  const conn = props.connection;
  const cleanKey = mutateKey.value.trim();
  const action = mutateAction.value;
  const parsedTtl = mutateTtlText.value ? Number(mutateTtlText.value) : undefined;

  mutating.value = true;
  mutateError.value = null;
  mutateNotice.value = null;
  mutationsDisabled.value = false;
  mutCtrl?.abort();
  const ctrl = new AbortController();
  mutCtrl = ctrl;

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      const mutateTarget = `${conn.node_id}:${cleanKey}`;
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `Redis ${action.toUpperCase()} (${cleanKey})`,
        resourceId: mutateTarget,
        action: ACTION_DB_REDIS_MUTATE,
        targetId: mutateTarget,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== epoch) return;

    const res = await mutateHostRedisKey(
      conn.node_id,
      {
        connection_id: conn.id,
        key: cleanKey,
        action,
        ...(action === REDIS_MUTATE_ACTION.SET ? { value: mutateValue.value } : {}),
        ...(action !== REDIS_MUTATE_ACTION.DELETE && parsedTtl !== undefined ? { ttl_secs: parsedTtl } : {}),
      },
      stepUpToken,
      { approvalRequestId: mutateApprovalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;

    mutateNotice.value = `Redis ${res.data.action.toUpperCase()} "${res.data.key}" applied (${res.data.duration_ms} ms).`;
    mutateApprovalId.value = '';
    if (action === REDIS_MUTATE_ACTION.DELETE) {
      keys.value = keys.value.filter((k) => k.key !== cleanKey);
      if (selectedKeyName.value === cleanKey) {
        selectedKeyName.value = null;
        keyDetail.value = null;
      }
    } else {
      void inspectKey(cleanKey);
    }
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    mutationsDisabled.value = isDbMutationsDisabledError(err);
    mutateError.value = err instanceof Error ? err.message : 'Redis mutation failed.';
  } finally {
    if (myEpoch === epoch) mutating.value = false;
  }
}

watch(
  () => props.connection.id,
  () => {
    abortAll();
    patternDraft.value = '*';
    keys.value = [];
    nextCursor.value = 0;
    selectedKeyName.value = null;
    keyDetail.value = null;
    mutateKey.value = '';
    mutateValue.value = '';
    mutateTtlRaw.value = '';
    mutateError.value = null;
    mutateNotice.value = null;
    mutationsDisabled.value = false;
    void scanKeys(false);
  },
);

onMounted(() => void scanKeys(false));
onBeforeUnmount(() => abortAll());
</script>

<template>
  <div class="redis-shell">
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
            data-testid="redis-pattern-input"
          />
        </div>
        <div class="count-wrap">
          <label :for="countSelectId" class="sr-only">SCAN COUNT</label>
          <select
            :id="countSelectId"
            v-model.number="scanCount"
            class="select select-sm font-mono"
            data-testid="redis-count-select"
          >
            <option v-for="c in SCAN_COUNT_OPTIONS" :key="c" :value="c">{{ c }} keys</option>
          </select>
        </div>
      </div>
      <button type="submit" class="btn btn-primary btn-sm" data-testid="redis-scan-btn" :disabled="scanning">
        <span v-if="scanning" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="search" :size="13" />
        <span>SCAN</span>
      </button>
    </form>

    <div v-if="scanError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ scanError }}</span>
    </div>

    <div class="redis-split">
      <!-- Key List -->
      <aside class="card key-sidebar" aria-label="Redis keys">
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
              :class="{ 'is-active': selectedKeyName === item.key }"
              :data-testid="`redis-key-row-${item.key}`"
              @click="inspectKey(item.key)"
            >
              <span class="key-name font-mono">{{ item.key }}</span>
              <span class="key-meta">
                <span class="badge font-mono" :class="keyTypeBadgeClass(item.key_type)">{{ item.key_type }}</span>
                <span class="ttl-text font-mono">{{ formatTtl(item.ttl_secs) }}</span>
              </span>
            </button>
          </li>
        </ul>

        <button
          v-if="nextCursor !== 0"
          type="button"
          class="btn btn-secondary btn-xs load-more-btn"
          data-testid="redis-load-more-btn"
          :disabled="scanning"
          @click="scanKeys(true)"
        >
          Load More (Cursor {{ nextCursor }})
        </button>
      </aside>

      <!-- Value Inspector + Admin Mutate -->
      <div class="inspector-col">
        <section class="card pad-card">
          <EmptyState
            v-if="!selectedKeyName"
            compact
            icon="zap"
            title="Select a Redis key"
            description="Inspect string, hash, list, set, or sorted set entries without blocking Redis."
          />
          <div v-else-if="keyError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="16" /><span>{{ keyError }}</span>
          </div>
          <div v-else-if="loadingKey && !keyDetail" class="sub-copy">Loading key value...</div>
          <template v-else-if="keyDetail">
            <header class="key-head">
              <div class="key-title-wrap">
                <strong class="font-mono key-title">{{ keyDetail.key }}</strong>
                <CopyButton :value="keyDetail.key" size="xs" />
              </div>
              <div class="chip-row">
                <span class="badge font-mono" :class="keyTypeBadgeClass(keyDetail.key_type)">{{ keyDetail.key_type }}</span>
                <span class="badge badge-neutral font-mono">TTL: {{ formatTtl(keyDetail.ttl_secs) }}</span>
                <span class="badge badge-neutral font-mono">{{ keyDetail.total_items }} items</span>
                <span v-if="keyDetail.truncated" class="badge badge-amber">Truncated</span>
              </div>
            </header>

            <div v-if="!keyDetail.exists" class="sub-copy">Key no longer exists in Redis.</div>

            <!-- String -->
            <div v-else-if="keyDetail.key_type === REDIS_KEY_TYPE.STRING" class="val-stack">
              <pre class="val-pre font-mono">{{ keyDetail.string_value ?? '' }}</pre>
            </div>

            <!-- Hash -->
            <div v-else-if="keyDetail.key_type === REDIS_KEY_TYPE.HASH" class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr><th scope="col">Field</th><th scope="col">Value</th></tr>
                </thead>
                <tbody>
                  <tr v-for="[field, val] in hashEntriesList" :key="field">
                    <td class="font-mono">{{ field }}</td>
                    <td class="font-mono break-cell">{{ val }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- List / Set -->
            <div
              v-else-if="keyDetail.key_type === REDIS_KEY_TYPE.LIST || keyDetail.key_type === REDIS_KEY_TYPE.SET"
              class="table-scroll-wrapper"
            >
              <table class="operational-table">
                <thead>
                  <tr>
                    <th scope="col">{{ keyDetail.key_type === REDIS_KEY_TYPE.LIST ? 'Index' : '#' }}</th>
                    <th scope="col">Member</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="(val, idx) in keyDetail.list_values" :key="idx">
                    <td class="font-mono">{{ idx }}</td>
                    <td class="font-mono break-cell">{{ val }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <!-- ZSet -->
            <div v-else-if="keyDetail.key_type === REDIS_KEY_TYPE.ZSET" class="table-scroll-wrapper">
              <table class="operational-table">
                <thead>
                  <tr><th scope="col">Member</th><th scope="col" class="text-right">Score</th></tr>
                </thead>
                <tbody>
                  <tr v-for="(entry, idx) in keyDetail.zset_entries" :key="idx">
                    <td class="font-mono break-cell">{{ entry.member }}</td>
                    <td class="text-right font-mono">{{ entry.score }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <pre v-else class="val-pre font-mono">{{ keyDetail.string_value ?? '(unsupported type preview)' }}</pre>
          </template>
        </section>

        <!-- Admin Key Mutation Panel -->
        <section v-if="isAdmin" class="card pad-card" data-testid="redis-mutate-panel">
          <header class="mut-head">
            <strong class="field-label">Admin Key Mutation (Step-Up &amp; 4-Eyes)</strong>
            <div class="segmented-control" role="group" aria-label="Redis mutation action">
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': mutateAction === REDIS_MUTATE_ACTION.SET }"
                data-testid="redis-action-set"
                @click="mutateAction = REDIS_MUTATE_ACTION.SET"
              >
                Set Value
              </button>
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': mutateAction === REDIS_MUTATE_ACTION.EXPIRE }"
                data-testid="redis-action-expire"
                @click="mutateAction = REDIS_MUTATE_ACTION.EXPIRE"
              >
                Update TTL
              </button>
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': mutateAction === REDIS_MUTATE_ACTION.DELETE }"
                data-testid="redis-action-delete"
                @click="mutateAction = REDIS_MUTATE_ACTION.DELETE"
              >
                Delete Key
              </button>
            </div>
          </header>

          <div v-if="mutateNotice" class="notice-banner" role="status">{{ mutateNotice }}</div>
          <div v-if="mutateError" class="alert-banner" role="alert">
            <BaseIcon name="alert-circle" :size="15" /><span>{{ mutateError }}</span>
          </div>
          <div
            v-if="mutationsDisabled"
            class="card guidance-card"
            role="status"
            data-testid="redis-mutations-disabled-hint"
          >
            <strong>Agent DB Mutations Lease Required</strong>
            <p class="sub-copy">
              Zero-SSH fail-closed guard: grant a signed <strong>DB Mutations</strong> capability lease on this node
              to enable Redis mutations.
            </p>
            <AgentLeaseQuickBar
              :node-id="connection.node_id"
              :required-capabilities="DB_MUTATION_REQUIRED_CAPS"
              compact
              test-id="redis-browser-lease-bar"
            />
          </div>

          <div class="field-group">
            <label :for="mutKeyId" class="field-label">Key Name</label>
            <input
              :id="mutKeyId"
              v-model="mutateKey"
              type="text"
              class="input input-sm font-mono"
              placeholder="namespace:key"
              data-testid="redis-mutate-key-input"
              :disabled="mutating"
            />
          </div>

          <div v-if="mutateAction === REDIS_MUTATE_ACTION.SET" class="field-group">
            <label :for="mutValId" class="field-label">String Value (max 64 KiB)</label>
            <textarea
              :id="mutValId"
              v-model="mutateValue"
              rows="3"
              class="textarea font-mono"
              data-testid="redis-mutate-value-input"
              :disabled="mutating"
            />
          </div>

          <div v-if="mutateAction !== REDIS_MUTATE_ACTION.DELETE" class="field-group">
            <label :for="mutTtlId" class="field-label">
              {{ mutateAction === REDIS_MUTATE_ACTION.EXPIRE ? 'TTL Seconds (Required)' : 'TTL Seconds (Optional)' }}
            </label>
            <input
              :id="mutTtlId"
              v-model="mutateTtlRaw"
              type="number"
              min="1"
              :max="MAX_REDIS_TTL_SECS"
              class="input input-sm font-mono"
              placeholder="e.g. 3600"
              data-testid="redis-mutate-ttl-input"
              :disabled="mutating"
            />
          </div>

          <FourEyesApprovalBar
            v-model="mutateApprovalId"
            :action-kind="ACTION_DB_REDIS_MUTATE"
            :target-id="`${connection.node_id}:${mutateKey.trim() || 'key'}`"
            :payload="mutateApprovalPayload"
            input-test-id="redis-mutate-approval-input"
            mandatory
            :disabled="mutating"
          />

          <p v-if="mutateValidationError && mutateKey.trim()" class="field-err" role="alert">
            {{ mutateValidationError }}
          </p>

          <div class="mut-footer">
            <button
              type="button"
              class="btn btn-sm"
              :class="mutateAction === REDIS_MUTATE_ACTION.DELETE ? 'btn-danger' : 'btn-primary'"
              data-testid="redis-mutate-submit-btn"
              :disabled="mutating || Boolean(mutateValidationError)"
              @click="handleMutate"
            >
              <span v-if="mutating" class="spinner" aria-hidden="true" />
              <span v-if="mutateAction === REDIS_MUTATE_ACTION.SET">Apply SET</span>
              <span v-else-if="mutateAction === REDIS_MUTATE_ACTION.EXPIRE">Apply EXPIRE</span>
              <span v-else>Delete Key</span>
            </button>
          </div>
        </section>
      </div>
    </div>
  </div>
</template>

<style scoped>
.redis-shell, .inspector-col, .val-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.scan-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.scan-inputs { display: flex; align-items: center; gap: 8px; flex: 1; min-width: 0; flex-wrap: wrap; }
.pattern-wrap { flex: 1; min-width: 180px; }
.count-wrap { width: 112px; }
.redis-split { display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: 12px; min-width: 0; align-items: start; }
.key-sidebar { padding: 10px; display: flex; flex-direction: column; gap: 8px; max-height: 520px; overflow: hidden; }
.sidebar-head, .key-head, .mut-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.sidebar-head { padding-bottom: 6px; border-bottom: 1px solid var(--color-border-subtle); }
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
.pad-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.key-title-wrap, .chip-row { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.key-title { font-size: var(--text-body-sm); overflow-wrap: anywhere; }
.val-pre { margin: 0; padding: 10px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; max-height: 220px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.break-cell { word-break: break-word; max-width: 280px; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.guidance-card { padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; background-color: var(--color-status-warning-bg); border-color: var(--color-status-warning-border); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin: 0; }
.mut-footer { display: flex; justify-content: flex-end; gap: 8px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); border: 0; }
@media (max-width: 767.98px) {
  .redis-split { grid-template-columns: 1fr; }
  .key-sidebar { max-height: 220px; }
}
</style>
