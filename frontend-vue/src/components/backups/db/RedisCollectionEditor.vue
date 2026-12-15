<script setup lang="ts">
import { computed, onBeforeUnmount, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX, NODE_LEASE_CAPABILITY } from '@/api/approvals';
import {
  ACTION_DB_REDIS_MUTATE, MAX_REDIS_MUTATE_VALUE_BYTES, MAX_REDIS_TTL_SECS,
  REDIS_KEY_TYPE, REDIS_MUTATE_ACTION, computeDbTargetSha256, dbConnectionToTargetShaInput,
  isDbMutationsDisabledError, mutateHostRedisKey, parseRedisDbIndex, validateRedisKeyInput,
  type DbConnectionDto, type RedisGetKeyResult, type RedisMutateAction,
  type RedisMutateKeyResult, type RedisStreamFieldDto,
} from '@/api/dbOps';
import {
  buildHostRedisStudioMutateApprovalPayload,
  isValidRedisDecimalScore,
  isValidRedisStreamEntryId,
} from '@/api/dbStudio';
import AgentLeaseQuickBar from '@/components/common/AgentLeaseQuickBar.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import { CODE_LANGUAGE } from '@/utils/codeTokenizer';
import { isAbortError } from '@/utils/format';

export interface RedisKeyPaginationPatch {
  cursor?: number;
  list_offset?: number;
  field_pattern?: string | null;
  stream_start?: string | null;
  stream_end?: string | null;
  stream_reverse?: boolean;
  zset_use_scan?: boolean;
}

interface ActionTabOption { value: RedisMutateAction; label: string; danger?: boolean }

const DB_MUTATION_REQUIRED_CAPS = [NODE_LEASE_CAPABILITY.DB_MUTATIONS] as const;
const STREAM_DEFAULT_ID = '*';
const MAX_STREAM_PAIR_ROWS = 16;

const VALUE_INPUT_ACTIONS = new Set<RedisMutateAction>([
  REDIS_MUTATE_ACTION.HSET, REDIS_MUTATE_ACTION.LPUSH, REDIS_MUTATE_ACTION.RPUSH,
  REDIS_MUTATE_ACTION.LSET, REDIS_MUTATE_ACTION.LREM, REDIS_MUTATE_ACTION.SADD,
  REDIS_MUTATE_ACTION.SREM, REDIS_MUTATE_ACTION.ZADD, REDIS_MUTATE_ACTION.ZREM,
]);
const DANGER_ACTIONS = new Set<RedisMutateAction>([
  REDIS_MUTATE_ACTION.DELETE, REDIS_MUTATE_ACTION.HDEL, REDIS_MUTATE_ACTION.LREM,
  REDIS_MUTATE_ACTION.SREM, REDIS_MUTATE_ACTION.ZREM, REDIS_MUTATE_ACTION.XDEL,
]);
const LIFECYCLE_ACTIONS: readonly ActionTabOption[] = [
  { value: REDIS_MUTATE_ACTION.EXPIRE, label: 'EXPIRE' },
  { value: REDIS_MUTATE_ACTION.PERSIST, label: 'PERSIST' },
  { value: REDIS_MUTATE_ACTION.DELETE, label: 'DEL', danger: true },
];
const CREATE_ACTIONS: readonly ActionTabOption[] = [
  { value: REDIS_MUTATE_ACTION.SET, label: 'SET (String)' },
  { value: REDIS_MUTATE_ACTION.HSET, label: 'HSET (Hash)' },
  { value: REDIS_MUTATE_ACTION.LPUSH, label: 'LPUSH (List)' },
  { value: REDIS_MUTATE_ACTION.RPUSH, label: 'RPUSH (List)' },
  { value: REDIS_MUTATE_ACTION.SADD, label: 'SADD (Set)' },
  { value: REDIS_MUTATE_ACTION.ZADD, label: 'ZADD (ZSet)' },
  { value: REDIS_MUTATE_ACTION.XADD, label: 'XADD (Stream)' },
];
const ACTIONS_BY_TYPE: Record<string, readonly ActionTabOption[]> = {
  [REDIS_KEY_TYPE.STRING]: [{ value: REDIS_MUTATE_ACTION.SET, label: 'SET' }],
  [REDIS_KEY_TYPE.HASH]: [
    { value: REDIS_MUTATE_ACTION.HSET, label: 'HSET' },
    { value: REDIS_MUTATE_ACTION.HDEL, label: 'HDEL', danger: true },
  ],
  [REDIS_KEY_TYPE.LIST]: [
    { value: REDIS_MUTATE_ACTION.LPUSH, label: 'LPUSH' },
    { value: REDIS_MUTATE_ACTION.RPUSH, label: 'RPUSH' },
    { value: REDIS_MUTATE_ACTION.LSET, label: 'LSET' },
    { value: REDIS_MUTATE_ACTION.LREM, label: 'LREM', danger: true },
  ],
  [REDIS_KEY_TYPE.SET]: [
    { value: REDIS_MUTATE_ACTION.SADD, label: 'SADD' },
    { value: REDIS_MUTATE_ACTION.SREM, label: 'SREM', danger: true },
  ],
  [REDIS_KEY_TYPE.ZSET]: [
    { value: REDIS_MUTATE_ACTION.ZADD, label: 'ZADD' },
    { value: REDIS_MUTATE_ACTION.ZREM, label: 'ZREM', danger: true },
  ],
  [REDIS_KEY_TYPE.STREAM]: [
    { value: REDIS_MUTATE_ACTION.XADD, label: 'XADD' },
    { value: REDIS_MUTATE_ACTION.XDEL, label: 'XDEL', danger: true },
  ],
};
const DEFAULT_ACTION_BY_TYPE: Record<string, RedisMutateAction> = {
  [REDIS_KEY_TYPE.HASH]: REDIS_MUTATE_ACTION.HSET,
  [REDIS_KEY_TYPE.LIST]: REDIS_MUTATE_ACTION.RPUSH,
  [REDIS_KEY_TYPE.SET]: REDIS_MUTATE_ACTION.SADD,
  [REDIS_KEY_TYPE.ZSET]: REDIS_MUTATE_ACTION.ZADD,
  [REDIS_KEY_TYPE.STREAM]: REDIS_MUTATE_ACTION.XADD,
};

const props = withDefaults(
  defineProps<{
    connection: DbConnectionDto;
    keyDetail: RedisGetKeyResult | null;
    canWriteDb: boolean;
    createMode?: boolean;
    requestedAction?: { action: RedisMutateAction; seq: number } | null;
    open?: boolean;
  }>(),
  { createMode: false, requestedAction: null, open: true },
);

const emit = defineEmits<{
  mutated: [result: RedisMutateKeyResult];
  'deleted-key': [key: string];
  paginate: [patch: RedisKeyPaginationPatch];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const ids = {
  key: `rds-key-${uid}`, field: `rds-fld-${uid}`, val: `rds-val-${uid}`, ttl: `rds-ttl-${uid}`,
  idx: `rds-idx-${uid}`, cnt: `rds-cnt-${uid}`, score: `rds-scr-${uid}`, sid: `rds-sid-${uid}`,
  fpat: `rds-fpat-${uid}`, sstart: `rds-sstart-${uid}`, send: `rds-send-${uid}`,
};

const keyNameDraft = ref('');
const mutateAction = ref<RedisMutateAction>(REDIS_MUTATE_ACTION.SET);
const fieldDraft = ref('');
const valueDraft = ref('');
const ttlRaw = ref('');
const indexRaw = ref('0');
const countRaw = ref('1');
const scoreDraft = ref('0');
const streamIdDraft = ref(STREAM_DEFAULT_ID);
const streamFieldsDraft = ref<RedisStreamFieldDto[]>([{ field: '', value: '' }]);
const approvalId = ref('');

const fieldPatternDraft = ref('*');
const zsetUseScan = ref(false);
const streamStartDraft = ref('-');
const streamEndDraft = ref('+');
const streamReverseDraft = ref(false);

const targetSha256 = ref<string | null>(null);
const approvalPayload = ref<Record<string, unknown> | null>(null);
const mutating = ref(false);
const mutateError = ref<string | null>(null);
const mutateNotice = ref<string | null>(null);
const mutationsDisabled = ref(false);

let mutCtrl: AbortController | null = null;
let epoch = 0;
let targetSeq = 0;
let payloadSeq = 0;
let awaitingStepUp = false;

const activeKeyType = computed(() => props.keyDetail?.key_type ?? null);
const hashEntriesList = computed(() => props.keyDetail ? Object.entries(props.keyDetail.hash_entries ?? {}) : []);
const streamEntriesList = computed(() => props.keyDetail?.stream_entries ?? []);

const stringEditorLang = computed(() => {
  const sample = (valueDraft.value || props.keyDetail?.string_value || '').trim();
  const isJsonLike = (sample.startsWith('{') && sample.endsWith('}')) || (sample.startsWith('[') && sample.endsWith(']'));
  return isJsonLike ? CODE_LANGUAGE.JSON : CODE_LANGUAGE.TEXT;
});

const availableActions = computed<readonly ActionTabOption[]>(() => {
  if (props.createMode || !props.keyDetail) return CREATE_ACTIONS;
  const typed = ACTIONS_BY_TYPE[props.keyDetail.key_type] ?? ACTIONS_BY_TYPE[REDIS_KEY_TYPE.STRING];
  return [...typed, ...LIFECYCLE_ACTIONS];
});

const needsFieldInput = computed(() =>
  mutateAction.value === REDIS_MUTATE_ACTION.HSET || mutateAction.value === REDIS_MUTATE_ACTION.HDEL,
);
const needsValueInput = computed(() => VALUE_INPUT_ACTIONS.has(mutateAction.value));
const needsTtlInput = computed(() =>
  mutateAction.value === REDIS_MUTATE_ACTION.SET || mutateAction.value === REDIS_MUTATE_ACTION.EXPIRE,
);
const isDangerAction = computed(() => DANGER_ACTIONS.has(mutateAction.value));
const normalizedStreamFields = computed<RedisStreamFieldDto[]>(() =>
  streamFieldsDraft.value.map((p) => ({ field: p.field.trim(), value: p.value })).filter((p) => p.field.length > 0),
);

const valueFieldLabel = computed(() => {
  if (mutateAction.value === REDIS_MUTATE_ACTION.HSET) return 'Field Value';
  if (
    mutateAction.value === REDIS_MUTATE_ACTION.SADD || mutateAction.value === REDIS_MUTATE_ACTION.SREM ||
    mutateAction.value === REDIS_MUTATE_ACTION.ZADD || mutateAction.value === REDIS_MUTATE_ACTION.ZREM
  ) return 'Member';
  return 'Element Value';
});

const validationError = computed<string | null>(() => {
  const keyErr = validateRedisKeyInput(keyNameDraft.value.trim());
  if (keyErr) return keyErr;
  const act = mutateAction.value;
  if (act === REDIS_MUTATE_ACTION.SET || needsValueInput.value) {
    if (new TextEncoder().encode(valueDraft.value).length > MAX_REDIS_MUTATE_VALUE_BYTES) return 'Value exceeds 64 KiB cap.';
    if (valueDraft.value.includes('\0')) return 'Value cannot contain NUL bytes.';
  }
  if (needsFieldInput.value && !fieldDraft.value.trim()) return 'Hash field name is required.';
  if (act === REDIS_MUTATE_ACTION.LSET && (!String(indexRaw.value).trim() || !Number.isInteger(Number(indexRaw.value)))) {
    return 'LSET requires an integer list index.';
  }
  if (act === REDIS_MUTATE_ACTION.LREM && (!String(countRaw.value).trim() || !Number.isInteger(Number(countRaw.value)))) {
    return 'LREM requires an integer count (0 removes all matches).';
  }
  if (act === REDIS_MUTATE_ACTION.ZADD && !isValidRedisDecimalScore(scoreDraft.value)) {
    return 'ZADD requires a valid decimal score string (e.g. 99.5).';
  }
  if (act === REDIS_MUTATE_ACTION.XADD) {
    const sid = streamIdDraft.value.trim();
    if (sid && sid !== STREAM_DEFAULT_ID && !isValidRedisStreamEntryId(sid)) {
      return 'XADD stream ID must be "*" or "<ms>-<seq>" (e.g. 1765500000000-0).';
    }
    if (normalizedStreamFields.value.length === 0) return 'XADD requires at least one non-empty field/value pair.';
    const bytes = new TextEncoder().encode(JSON.stringify(normalizedStreamFields.value.map((p) => [p.field, p.value]))).length;
    if (bytes > MAX_REDIS_MUTATE_VALUE_BYTES) return 'Stream entry payload exceeds 64 KiB cap.';
  }
  if (act === REDIS_MUTATE_ACTION.XDEL && !isValidRedisStreamEntryId(streamIdDraft.value)) {
    return 'XDEL requires a concrete stream entry ID matching <ms>-<seq> (never "*").';
  }
  const ttlText = String(ttlRaw.value ?? '').trim();
  const ttlNum = Number(ttlText);
  if (act === REDIS_MUTATE_ACTION.EXPIRE && (!ttlText || !Number.isInteger(ttlNum) || ttlNum < 1 || ttlNum > MAX_REDIS_TTL_SECS)) {
    return `EXPIRE requires an integer TTL between 1 and ${MAX_REDIS_TTL_SECS} seconds.`;
  }
  if (act === REDIS_MUTATE_ACTION.SET && ttlText && (!Number.isInteger(ttlNum) || ttlNum < 1 || ttlNum > MAX_REDIS_TTL_SECS)) {
    return `TTL must be an integer between 1 and ${MAX_REDIS_TTL_SECS} seconds.`;
  }
  return null;
});

function wipeDrafts(): void {
  fieldDraft.value = '';
  valueDraft.value = '';
  ttlRaw.value = '';
  indexRaw.value = '0';
  countRaw.value = '1';
  scoreDraft.value = '0';
  streamIdDraft.value = STREAM_DEFAULT_ID;
  streamFieldsDraft.value = [{ field: '', value: '' }];
  approvalId.value = '';
  mutateError.value = null;
  mutateNotice.value = null;
  mutationsDisabled.value = false;
}

function abortAll(): void {
  epoch += 1;
  mutCtrl?.abort();
  mutCtrl = null;
  mutating.value = false;
  if (awaitingStepUp) { awaitingStepUp = false; appStore.cancelStepUp(); }
}

function prefillAction(
  action: RedisMutateAction,
  patch: { field?: string; value?: string; index?: number; count?: number; score?: string; streamId?: string } = {},
): void {
  mutateAction.value = action;
  if (patch.field !== undefined) fieldDraft.value = patch.field;
  if (patch.value !== undefined) valueDraft.value = patch.value;
  if (patch.index !== undefined) indexRaw.value = String(patch.index);
  if (patch.count !== undefined) countRaw.value = String(patch.count);
  if (patch.score !== undefined) scoreDraft.value = patch.score;
  if (patch.streamId !== undefined) streamIdDraft.value = patch.streamId;
}

watch(
  () => [
    props.connection.node_id, props.connection.db_engine, props.connection.access_mode,
    props.connection.container_name, props.connection.host, props.connection.port, props.connection.database_name,
  ],
  async () => {
    const seq = ++targetSeq;
    targetSha256.value = null;
    try {
      const sha = await computeDbTargetSha256(dbConnectionToTargetShaInput(props.connection));
      if (seq === targetSeq) targetSha256.value = sha;
    } catch {
      if (seq === targetSeq) targetSha256.value = null;
    }
  },
  { immediate: true },
);

function resetViewerFilters(): void {
  fieldPatternDraft.value = '*';
  zsetUseScan.value = false;
  streamStartDraft.value = '-';
  streamEndDraft.value = '+';
  streamReverseDraft.value = false;
}

watch(
  () => [props.keyDetail?.key, props.keyDetail?.key_type, props.createMode] as const,
  ([key, keyType, createMode], prev) => {
    const keyChanged = prev === undefined || key !== prev[0] || keyType !== prev[1] || createMode !== prev[2];
    if (!keyChanged) return;
    resetViewerFilters();
    mutateError.value = null;
    mutateNotice.value = null;
    approvalId.value = '';
    if (createMode || !props.keyDetail) {
      keyNameDraft.value = '';
      mutateAction.value = REDIS_MUTATE_ACTION.SET;
      valueDraft.value = '';
      fieldDraft.value = '';
      streamFieldsDraft.value = [{ field: '', value: '' }];
      return;
    }
    keyNameDraft.value = key ?? '';
    mutateAction.value = (keyType ? DEFAULT_ACTION_BY_TYPE[keyType] : undefined) ?? REDIS_MUTATE_ACTION.SET;
    valueDraft.value = keyType === REDIS_KEY_TYPE.STRING ? (props.keyDetail.string_value ?? '') : '';
    fieldDraft.value = '';
    streamIdDraft.value = STREAM_DEFAULT_ID;
    streamFieldsDraft.value = [{ field: '', value: '' }];
  },
  { immediate: true },
);

watch(mutateAction, (act) => {
  if (act === REDIS_MUTATE_ACTION.XDEL && streamIdDraft.value.trim() === STREAM_DEFAULT_ID) {
    streamIdDraft.value = '';
  } else if (act === REDIS_MUTATE_ACTION.XADD && !streamIdDraft.value.trim()) {
    streamIdDraft.value = STREAM_DEFAULT_ID;
  }
});

watch(() => props.requestedAction, (req) => {
  if (!req) return;
  mutateAction.value = req.action;
  mutateError.value = null;
});

watch(() => [props.open, auth.workspaceId, props.connection.id] as const, ([isOpen, wsId, connId], prev) => {
  if (!isOpen || (prev !== undefined && (wsId !== prev[1] || connId !== prev[2]))) {
    abortAll();
    wipeDrafts();
    resetViewerFilters();
  }
});

watch(
  [
    () => props.canWriteDb, keyNameDraft, mutateAction, fieldDraft, valueDraft,
    ttlRaw, indexRaw, countRaw, scoreDraft, streamIdDraft, streamFieldsDraft, targetSha256,
  ],
  async () => {
    const seq = ++payloadSeq;
    approvalPayload.value = null;
    const cleanKey = keyNameDraft.value.trim();
    if (!props.canWriteDb || !cleanKey || !targetSha256.value) return;
    const ttlText = String(ttlRaw.value ?? '').trim();
    const parsedTtl = ttlText && Number.isInteger(Number(ttlText)) ? Number(ttlText) : null;
    const parsedIdx = String(indexRaw.value).trim() && Number.isInteger(Number(indexRaw.value)) ? Number(indexRaw.value) : null;
    const parsedCnt = String(countRaw.value).trim() && Number.isInteger(Number(countRaw.value)) ? Number(countRaw.value) : null;
    try {
      const built = await buildHostRedisStudioMutateApprovalPayload({
        node_id: props.connection.node_id,
        redis_db: parseRedisDbIndex(props.connection.database_name),
        key: cleanKey,
        action: mutateAction.value,
        value: valueDraft.value,
        ttl_secs: parsedTtl,
        field: fieldDraft.value,
        index: parsedIdx,
        count: parsedCnt,
        score: scoreDraft.value,
        stream_id: mutateAction.value === REDIS_MUTATE_ACTION.XADD
          ? streamIdDraft.value.trim() || STREAM_DEFAULT_ID
          : streamIdDraft.value.trim() || null,
        stream_fields: normalizedStreamFields.value,
        target_sha256: targetSha256.value,
      });
      if (seq === payloadSeq) approvalPayload.value = built;
    } catch {
      if (seq === payloadSeq) approvalPayload.value = null;
    }
  },
  { immediate: true, deep: true },
);

function formatStringJson(): void {
  try { valueDraft.value = JSON.stringify(JSON.parse(valueDraft.value), null, 2); }
  catch { mutateError.value = 'Value is not valid JSON.'; }
}

function addStreamFieldPair(): void {
  if (streamFieldsDraft.value.length < MAX_STREAM_PAIR_ROWS) {
    streamFieldsDraft.value = [...streamFieldsDraft.value, { field: '', value: '' }];
  }
}

function removeStreamFieldPair(idx: number): void {
  if (streamFieldsDraft.value.length > 1) {
    streamFieldsDraft.value = streamFieldsDraft.value.filter((_, i) => i !== idx);
  }
}

function applyCollectionFilter(): void {
  if (activeKeyType.value === REDIS_KEY_TYPE.ZSET && !zsetUseScan.value) {
    emit('paginate', { cursor: 0, list_offset: 0, field_pattern: null, zset_use_scan: false });
    return;
  }
  emit('paginate', {
    cursor: 0,
    field_pattern: fieldPatternDraft.value.trim() || '*',
    ...(activeKeyType.value === REDIS_KEY_TYPE.ZSET ? { zset_use_scan: true } : {}),
  });
}

function loadNextCursorPage(): void {
  if (!props.keyDetail?.next_cursor) return;
  emit('paginate', {
    cursor: props.keyDetail.next_cursor,
    field_pattern: fieldPatternDraft.value.trim() || '*',
    ...(activeKeyType.value === REDIS_KEY_TYPE.ZSET ? { zset_use_scan: zsetUseScan.value } : {}),
  });
}

function stepListOffset(delta: number): void {
  const nextOffset = Math.max(0, (props.keyDetail?.list_offset ?? 0) + delta);
  if (activeKeyType.value === REDIS_KEY_TYPE.ZSET) {
    emit('paginate', { cursor: 0, list_offset: nextOffset, field_pattern: null, zset_use_scan: false });
    return;
  }
  emit('paginate', { list_offset: nextOffset });
}

function applyStreamQuery(): void {
  emit('paginate', { stream_start: streamStartDraft.value.trim() || '-', stream_end: streamEndDraft.value.trim() || '+', stream_reverse: streamReverseDraft.value });
}

async function handleMutate(): Promise<void> {
  if (!props.canWriteDb || mutating.value || validationError.value) return;
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(approvalId.value.trim())) {
    mutateError.value = 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
    return;
  }
  const myEpoch = epoch;
  const conn = props.connection;
  const cleanKey = keyNameDraft.value.trim();
  const act = mutateAction.value;
  const ttlText = String(ttlRaw.value ?? '').trim();
  const parsedTtl = ttlText ? Number(ttlText) : undefined;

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
      const targetBinding = `${conn.node_id}:${cleanKey}`;
      stepUpToken = await appStore.requestStepUp({
        actionSummary: `Redis ${act.toUpperCase()} (${cleanKey})`,
        resourceId: targetBinding,
        action: ACTION_DB_REDIS_MUTATE,
        targetId: targetBinding,
      });
    } finally { awaitingStepUp = false; }
    if (!stepUpToken || myEpoch !== epoch || ctrl.signal.aborted) return;

    const res = await mutateHostRedisKey(
      conn.node_id,
      {
        connection_id: conn.id,
        key: cleanKey,
        action: act,
        ...(act === REDIS_MUTATE_ACTION.SET || needsValueInput.value ? { value: valueDraft.value } : {}),
        ...(needsTtlInput.value && parsedTtl !== undefined ? { ttl_secs: parsedTtl } : {}),
        ...(needsFieldInput.value ? { field: fieldDraft.value } : {}),
        ...(act === REDIS_MUTATE_ACTION.LSET ? { index: Number(indexRaw.value) } : {}),
        ...(act === REDIS_MUTATE_ACTION.LREM ? { count: Number(countRaw.value) } : {}),
        ...(act === REDIS_MUTATE_ACTION.ZADD ? { score: scoreDraft.value.trim() } : {}),
        ...(act === REDIS_MUTATE_ACTION.XADD
          ? { stream_id: streamIdDraft.value.trim() || STREAM_DEFAULT_ID, stream_fields: normalizedStreamFields.value }
          : {}),
        ...(act === REDIS_MUTATE_ACTION.XDEL ? { stream_id: streamIdDraft.value.trim() } : {}),
      },
      stepUpToken,
      { approvalRequestId: approvalId.value.trim() || undefined, signal: ctrl.signal },
    );
    if (myEpoch !== epoch || ctrl.signal.aborted) return;

    const suffix = res.data.stream_entry_id ? ` -> ID ${res.data.stream_entry_id}` : '';
    mutateNotice.value = `Redis ${res.data.action.toUpperCase()} "${res.data.key}" applied${suffix} (${res.data.duration_ms} ms).`;
    approvalId.value = '';
    if (act === REDIS_MUTATE_ACTION.DELETE) emit('deleted-key', cleanKey);
    else emit('mutated', res.data);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== epoch) return;
    mutationsDisabled.value = isDbMutationsDisabledError(err);
    mutateError.value = err instanceof Error ? err.message : 'Redis studio mutation failed.';
  } finally {
    if (myEpoch === epoch) mutating.value = false;
  }
}

onBeforeUnmount(() => { targetSeq += 1; payloadSeq += 1; abortAll(); wipeDrafts(); });
</script>

<template>
  <div class="editor-stack">
    <!-- 1. STRUCTURED VIEWER BY REDIS TYPE -->
    <template v-if="keyDetail && keyDetail.exists && !createMode">
      <div v-if="activeKeyType === REDIS_KEY_TYPE.STRING" class="viewer-block">
        <div v-if="canWriteDb" class="viewer-toolbar">
          <span class="sub-copy">Inline String Editor (JSON auto-detected)</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="formatStringJson">Format JSON</button>
        </div>
        <CodeEditor v-model="valueDraft" :language="stringEditorLang" :readonly="!canWriteDb" aria-label="Redis string value" textarea-test-id="redis-string-code-editor" min-height="160px" max-height="280px" />
      </div>

      <div v-else-if="activeKeyType === REDIS_KEY_TYPE.HASH" class="viewer-block">
        <form class="viewer-toolbar" @submit.prevent="applyCollectionFilter">
          <label :for="ids.fpat" class="sr-only">Hash field filter</label>
          <input :id="ids.fpat" v-model="fieldPatternDraft" type="text" class="input input-sm font-mono filter-in" placeholder="HSCAN MATCH pattern (e.g. user_*)" />
          <button type="submit" class="btn btn-secondary btn-xs">Filter</button>
          <button v-if="keyDetail.next_cursor" type="button" class="btn btn-secondary btn-xs" @click="loadNextCursorPage">Next Page ({{ keyDetail.next_cursor }})</button>
        </form>
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead><tr><th scope="col">Field</th><th scope="col">Value</th><th v-if="canWriteDb" scope="col" class="text-right">Actions</th></tr></thead>
            <tbody>
              <tr v-if="hashEntriesList.length === 0"><td :colspan="canWriteDb ? 3 : 2" class="empty-cell">No hash fields returned.</td></tr>
              <tr v-for="[fld, val] in hashEntriesList" :key="fld">
                <td class="font-mono">{{ fld }}</td>
                <td class="font-mono break-cell">{{ val }}</td>
                <td v-if="canWriteDb" class="text-right">
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.HSET, { field: fld, value: val })">Edit</button>
                    <button type="button" class="btn btn-danger btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.HDEL, { field: fld })">HDEL</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-else-if="activeKeyType === REDIS_KEY_TYPE.LIST" class="viewer-block">
        <div class="viewer-toolbar">
          <span class="sub-copy font-mono">Offset {{ keyDetail.list_offset ?? 0 }} · {{ keyDetail.total_items }} items</span>
          <div class="row-actions">
            <button type="button" class="btn btn-secondary btn-xs" :disabled="(keyDetail.list_offset ?? 0) <= 0" @click="stepListOffset(-50)">Prev 50</button>
            <button type="button" class="btn btn-secondary btn-xs" :disabled="(keyDetail.list_offset ?? 0) + keyDetail.list_values.length >= keyDetail.total_items" @click="stepListOffset(50)">Next 50</button>
          </div>
        </div>
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead><tr><th scope="col">Index</th><th scope="col">Element</th><th v-if="canWriteDb" scope="col" class="text-right">Actions</th></tr></thead>
            <tbody>
              <tr v-if="keyDetail.list_values.length === 0"><td :colspan="canWriteDb ? 3 : 2" class="empty-cell">List slice is empty.</td></tr>
              <tr v-for="(val, idx) in keyDetail.list_values" :key="idx">
                <td class="font-mono">{{ (keyDetail.list_offset ?? 0) + idx }}</td>
                <td class="font-mono break-cell">{{ val }}</td>
                <td v-if="canWriteDb" class="text-right">
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.LSET, { index: (keyDetail.list_offset ?? 0) + idx, value: val })">LSET</button>
                    <button type="button" class="btn btn-danger btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.LREM, { count: 1, value: val })">LREM</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-else-if="activeKeyType === REDIS_KEY_TYPE.SET" class="viewer-block">
        <form class="viewer-toolbar" @submit.prevent="applyCollectionFilter">
          <label :for="ids.fpat" class="sr-only">Set member pattern</label>
          <input :id="ids.fpat" v-model="fieldPatternDraft" type="text" class="input input-sm font-mono filter-in" placeholder="SSCAN MATCH pattern" />
          <button type="submit" class="btn btn-secondary btn-xs">Filter</button>
          <button v-if="keyDetail.next_cursor" type="button" class="btn btn-secondary btn-xs" @click="loadNextCursorPage">Next Page</button>
        </form>
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead><tr><th scope="col">#</th><th scope="col">Member</th><th v-if="canWriteDb" scope="col" class="text-right">Actions</th></tr></thead>
            <tbody>
              <tr v-if="keyDetail.list_values.length === 0"><td :colspan="canWriteDb ? 3 : 2" class="empty-cell">No set members returned.</td></tr>
              <tr v-for="(member, idx) in keyDetail.list_values" :key="idx">
                <td class="font-mono">{{ idx + 1 }}</td>
                <td class="font-mono break-cell">{{ member }}</td>
                <td v-if="canWriteDb" class="text-right">
                  <button type="button" class="btn btn-danger btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.SREM, { value: member })">SREM</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-else-if="activeKeyType === REDIS_KEY_TYPE.ZSET" class="viewer-block">
        <form class="viewer-toolbar" @submit.prevent="applyCollectionFilter">
          <div class="segmented-control" role="group" aria-label="Sorted set browse mode">
            <button type="button" class="segmented-btn" :class="{ 'is-active': !zsetUseScan }" data-testid="redis-zset-mode-zrange" @click="zsetUseScan = false; applyCollectionFilter()">ZRANGE</button>
            <button type="button" class="segmented-btn" :class="{ 'is-active': zsetUseScan }" data-testid="redis-zset-mode-zscan" @click="zsetUseScan = true; applyCollectionFilter()">ZSCAN</button>
          </div>
          <div v-if="!zsetUseScan" class="row-actions">
            <span class="sub-copy font-mono">Offset {{ keyDetail.list_offset ?? 0 }} · {{ keyDetail.total_items }} items</span>
            <button type="button" class="btn btn-secondary btn-xs" data-testid="redis-zset-prev-btn" :disabled="(keyDetail.list_offset ?? 0) <= 0" @click="stepListOffset(-50)">Prev 50</button>
            <button type="button" class="btn btn-secondary btn-xs" data-testid="redis-zset-next-btn" :disabled="(keyDetail.list_offset ?? 0) + keyDetail.zset_entries.length >= keyDetail.total_items" @click="stepListOffset(50)">Next 50</button>
          </div>
          <template v-else>
            <input v-model="fieldPatternDraft" type="text" class="input input-sm font-mono filter-in" aria-label="ZSCAN match pattern" placeholder="ZSCAN MATCH pattern" />
            <button type="submit" class="btn btn-secondary btn-xs">Scan</button>
            <button v-if="keyDetail.next_cursor" type="button" class="btn btn-secondary btn-xs" @click="loadNextCursorPage">Next Page</button>
          </template>
        </form>
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead><tr><th scope="col">Member</th><th scope="col" class="text-right">Score</th><th v-if="canWriteDb" scope="col" class="text-right">Actions</th></tr></thead>
            <tbody>
              <tr v-if="keyDetail.zset_entries.length === 0"><td :colspan="canWriteDb ? 3 : 2" class="empty-cell">No sorted set members returned.</td></tr>
              <tr v-for="(entry, idx) in keyDetail.zset_entries" :key="idx">
                <td class="font-mono break-cell">{{ entry.member }}</td>
                <td class="text-right font-mono">{{ entry.score }}</td>
                <td v-if="canWriteDb" class="text-right">
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.ZADD, { value: entry.member, score: entry.score })">Score</button>
                    <button type="button" class="btn btn-danger btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.ZREM, { value: entry.member })">ZREM</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-else-if="activeKeyType === REDIS_KEY_TYPE.STREAM" class="viewer-block">
        <form class="viewer-toolbar" @submit.prevent="applyStreamQuery">
          <label :for="ids.sstart" class="sr-only">Stream start ID</label>
          <input :id="ids.sstart" v-model="streamStartDraft" type="text" class="input input-sm font-mono stream-bound" placeholder="-" />
          <label :for="ids.send" class="sr-only">Stream end ID</label>
          <input :id="ids.send" v-model="streamEndDraft" type="text" class="input input-sm font-mono stream-bound" placeholder="+" />
          <label class="toggle-inline"><input v-model="streamReverseDraft" type="checkbox" class="ui-switch" /><span>XREVRANGE</span></label>
          <button type="submit" class="btn btn-secondary btn-xs">Range</button>
        </form>
        <div class="table-scroll-wrapper">
          <table class="operational-table">
            <thead><tr><th scope="col">Entry ID</th><th scope="col">Fields</th><th v-if="canWriteDb" scope="col" class="text-right">Actions</th></tr></thead>
            <tbody>
              <tr v-if="streamEntriesList.length === 0"><td :colspan="canWriteDb ? 3 : 2" class="empty-cell">No stream entries in range.</td></tr>
              <tr v-for="entry in streamEntriesList" :key="entry.id">
                <td class="font-mono">{{ entry.id }}</td>
                <td>
                  <div class="chip-wrap">
                    <span v-for="(pair, pIdx) in entry.fields" :key="pIdx" class="badge badge-neutral font-mono">{{ pair.field }}={{ pair.value }}</span>
                  </div>
                </td>
                <td v-if="canWriteDb" class="text-right">
                  <button type="button" class="btn btn-danger btn-xs" @click="prefillAction(REDIS_MUTATE_ACTION.XDEL, { streamId: entry.id })">XDEL</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>

    <!-- 2. WRITE EDITOR (STRICTLY GATED BY canWriteDb) -->
    <section v-if="canWriteDb" class="card editor-card" data-testid="redis-studio-write-panel">
      <header class="editor-head">
        <strong class="field-label">{{ createMode ? 'Create Redis Key (Step-Up & 4-Eyes)' : 'Structure Mutation (Step-Up & 4-Eyes)' }}</strong>
        <div class="segmented-control" role="group" aria-label="Redis studio mutation verb">
          <button
            v-for="opt in availableActions"
            :key="opt.value"
            type="button"
            class="segmented-btn"
            :class="{ 'is-active': mutateAction === opt.value }"
            :data-testid="`redis-studio-verb-${opt.value}`"
            @click="mutateAction = opt.value"
          >
            {{ opt.label }}
          </button>
        </div>
      </header>

      <div v-if="mutateNotice" class="notice-banner" role="status">{{ mutateNotice }}</div>
      <div v-if="mutateError" class="alert-banner" role="alert"><BaseIcon name="alert-circle" :size="15" /><span>{{ mutateError }}</span></div>
      <div v-if="mutationsDisabled" class="card guidance-card" role="status" data-testid="redis-studio-mutations-disabled-hint">
        <strong>Agent DB Mutations Lease Required</strong>
        <p class="sub-copy">Zero-SSH fail-closed guard: grant a signed <strong>DB Mutations</strong> capability lease on this node to enable Redis studio mutations.</p>
        <AgentLeaseQuickBar
          :node-id="connection.node_id"
          :required-capabilities="DB_MUTATION_REQUIRED_CAPS"
          compact
          test-id="redis-studio-lease-bar"
        />
      </div>

      <div class="field-group">
        <label :for="ids.key" class="field-label">Key Name</label>
        <input :id="ids.key" v-model="keyNameDraft" type="text" class="input input-sm font-mono" placeholder="namespace:entity:id" data-testid="redis-editor-key-input" :disabled="mutating" />
      </div>

      <div v-if="mutateAction === REDIS_MUTATE_ACTION.SET && (createMode || !keyDetail)" class="field-group">
        <label :for="ids.val" class="field-label">String Value (max 64 KiB)</label>
        <textarea :id="ids.val" v-model="valueDraft" rows="3" class="textarea font-mono" data-testid="redis-editor-value-input" :disabled="mutating" />
      </div>

      <div v-if="needsFieldInput" class="field-group">
        <label :for="ids.field" class="field-label">Hash Field</label>
        <input :id="ids.field" v-model="fieldDraft" type="text" class="input input-sm font-mono" placeholder="e.g. plan" data-testid="redis-editor-field-input" :disabled="mutating" />
      </div>

      <div v-if="mutateAction === REDIS_MUTATE_ACTION.LSET" class="field-group">
        <label :for="ids.idx" class="field-label">List Index (0-based or negative)</label>
        <input :id="ids.idx" v-model="indexRaw" type="number" class="input input-sm font-mono" data-testid="redis-editor-index-input" :disabled="mutating" />
      </div>

      <div v-if="mutateAction === REDIS_MUTATE_ACTION.LREM" class="field-group">
        <label :for="ids.cnt" class="field-label">Count (0 = all matches, &gt;0 head, &lt;0 tail)</label>
        <input :id="ids.cnt" v-model="countRaw" type="number" class="input input-sm font-mono" data-testid="redis-editor-count-input" :disabled="mutating" />
      </div>

      <div v-if="mutateAction === REDIS_MUTATE_ACTION.ZADD" class="field-group">
        <label :for="ids.score" class="field-label">Score (Exact Decimal String)</label>
        <input :id="ids.score" v-model="scoreDraft" type="text" class="input input-sm font-mono" placeholder="e.g. 99.5" data-testid="redis-editor-score-input" :disabled="mutating" />
      </div>

      <div v-if="needsValueInput" class="field-group">
        <label :for="ids.val" class="field-label">{{ valueFieldLabel }}</label>
        <input :id="ids.val" v-model="valueDraft" type="text" class="input input-sm font-mono" data-testid="redis-editor-value-input" :disabled="mutating" />
      </div>

      <div v-if="mutateAction === REDIS_MUTATE_ACTION.XADD || mutateAction === REDIS_MUTATE_ACTION.XDEL" class="field-group">
        <label :for="ids.sid" class="field-label">{{ mutateAction === REDIS_MUTATE_ACTION.XADD ? 'Stream Entry ID (* = auto)' : 'Entry ID to Delete' }}</label>
        <input :id="ids.sid" v-model="streamIdDraft" type="text" class="input input-sm font-mono" placeholder="* or 1765500000000-0" data-testid="redis-editor-stream-id-input" :disabled="mutating" />
      </div>

      <div v-if="mutateAction === REDIS_MUTATE_ACTION.XADD" class="field-group">
        <div class="pair-head">
          <span class="field-label">Stream Field / Value Pairs</span>
          <button type="button" class="btn btn-secondary btn-xs" :disabled="mutating || streamFieldsDraft.length >= MAX_STREAM_PAIR_ROWS" @click="addStreamFieldPair">+ Add Field</button>
        </div>
        <div v-for="(pair, idx) in streamFieldsDraft" :key="idx" class="pair-row">
          <input v-model="pair.field" type="text" class="input input-sm font-mono" placeholder="field" :aria-label="`Stream field ${idx + 1}`" :data-testid="`redis-stream-field-${idx}`" :disabled="mutating" />
          <input v-model="pair.value" type="text" class="input input-sm font-mono" placeholder="value" :aria-label="`Stream value ${idx + 1}`" :data-testid="`redis-stream-val-${idx}`" :disabled="mutating" />
          <button v-if="streamFieldsDraft.length > 1" type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Remove stream field pair" :disabled="mutating" @click="removeStreamFieldPair(idx)"><BaseIcon name="x" :size="14" /></button>
        </div>
      </div>

      <div v-if="needsTtlInput" class="field-group">
        <label :for="ids.ttl" class="field-label">{{ mutateAction === REDIS_MUTATE_ACTION.EXPIRE ? 'TTL Seconds (Required)' : 'TTL Seconds (Optional)' }}</label>
        <input :id="ids.ttl" v-model="ttlRaw" type="number" min="1" :max="MAX_REDIS_TTL_SECS" class="input input-sm font-mono" placeholder="e.g. 3600" data-testid="redis-editor-ttl-input" :disabled="mutating" />
      </div>

      <FourEyesApprovalBar
        v-model="approvalId"
        :action-kind="ACTION_DB_REDIS_MUTATE"
        :target-id="`${connection.node_id}:${keyNameDraft.trim() || 'key'}`"
        :payload="approvalPayload"
        input-test-id="redis-studio-approval-input"
        mandatory
        :disabled="mutating"
      />

      <p v-if="validationError && keyNameDraft.trim()" class="field-err" role="alert">{{ validationError }}</p>

      <div class="editor-footer">
        <button type="button" class="btn btn-sm" :class="isDangerAction ? 'btn-danger' : 'btn-primary'" data-testid="redis-editor-submit-btn" :disabled="mutating || Boolean(validationError)" @click="handleMutate">
          <span v-if="mutating" class="spinner" aria-hidden="true" />
          <span>Apply {{ mutateAction.toUpperCase() }}</span>
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.editor-stack, .viewer-block { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.viewer-toolbar, .editor-head, .pair-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.filter-in { flex: 1 1 160px; min-width: 140px; }
.stream-bound { width: 110px; }
.toggle-inline { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-caption); color: var(--text-primary); }
.chip-wrap, .row-actions { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
.editor-card { padding: 14px; display: flex; flex-direction: column; gap: 10px; }
.pair-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto; gap: 8px; align-items: center; }
.break-cell { word-break: break-word; max-width: 280px; }
.empty-cell { text-align: center; color: var(--text-muted); padding: 14px 10px; }
.notice-banner { padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.guidance-card { padding: 10px 12px; display: flex; flex-direction: column; gap: 4px; background-color: var(--color-status-warning-bg); border-color: var(--color-status-warning-border); }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); margin: 0; }
.editor-footer { display: flex; justify-content: flex-end; gap: 8px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); border: 0; }
</style>
