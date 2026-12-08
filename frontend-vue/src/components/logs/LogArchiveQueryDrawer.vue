<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue';
import { ApiError } from '@/api/client';
import {
  queryLogArchive,
  type ArchiveQueryResponse,
  type LogArchiveDto,
} from '@/api/logs';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import {
  formatBytes,
  formatUtcTimestamp,
  isAbortError,
  splitRedactedSegments,
  truncateDigest,
} from '@/utils/format';
import { FORM_SELECT_UI } from '@/utils/selectUi';

const formSelectUi = {
  ...FORM_SELECT_UI,
  base: `${FORM_SELECT_UI.base} max-md:h-11 max-md:min-h-11`,
};

type ArchiveLevelOption = 'ALL' | 'ERROR' | 'WARN' | 'INFO' | 'DEBUG' | 'TRACE';

const props = withDefaults(
  defineProps<{
    open: boolean;
    archive: LogArchiveDto | null;
    hostName?: string;
    workspaceId: string;
  }>(),
  {
    hostName: undefined,
  },
);

const emit = defineEmits<{
  close: [];
}>();

const qInputId = `arch-q-${useId()}`;
const lvlSelectId = `arch-lvl-${useId()}`;

const queryText = ref('');
const levelFilter = ref<ArchiveLevelOption>('ALL');
const loading = ref(false);
const queryError = ref<string | null>(null);
const result = ref<ArchiveQueryResponse | null>(null);

let controller: AbortController | null = null;
let queryEpoch = 0;

function resetState(): void {
  queryEpoch += 1;
  controller?.abort();
  controller = null;
  loading.value = false;
  queryError.value = null;
  result.value = null;
}

async function runQuery(): Promise<void> {
  if (!props.open || !props.archive) return;
  const archiveId = props.archive.id;
  const wsAtStart = props.workspaceId;

  controller?.abort();
  const ctrl = new AbortController();
  controller = ctrl;
  const epoch = ++queryEpoch;

  loading.value = true;
  queryError.value = null;

  try {
    const res = await queryLogArchive(
      archiveId,
      {
        q: queryText.value,
        level: levelFilter.value,
        limit: 100,
      },
      ctrl.signal,
    );
    if (
      ctrl.signal.aborted ||
      epoch !== queryEpoch ||
      props.workspaceId !== wsAtStart ||
      props.archive?.id !== archiveId
    ) {
      return;
    }
    result.value = res.data ?? null;
  } catch (err) {
    if (isAbortError(err) || ctrl.signal.aborted || epoch !== queryEpoch) return;
    queryError.value =
      err instanceof ApiError
        ? err.message
        : 'Failed to read or verify S3 cold log archive.';
  } finally {
    if (epoch === queryEpoch) {
      loading.value = false;
    }
  }
}

watch(
  () => [props.open, props.archive?.id] as const,
  ([isOpen, nextId]) => {
    resetState();
    queryText.value = '';
    levelFilter.value = 'ALL';
    if (isOpen && nextId) {
      void runQuery();
    }
  },
  { immediate: true },
);

watch(
  () => props.workspaceId,
  (nextWs, prevWs) => {
    if (nextWs !== prevWs) {
      resetState();
    }
  },
);

onUnmounted(() => {
  resetState();
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="archive ? `Cold Archive · ${archive.source}` : 'Cold Archive Search'"
    :subtitle="archive ? `${hostName ?? archive.node_id.slice(0, 8)} · ${archive.codec.toUpperCase()} · ${formatBytes(archive.compressed_bytes)}` : undefined"
    width="min(700px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="archive" class="archive-drawer-stack">
      <dl class="kv-grid">
        <div class="kv-row kv-row-stacked">
          <dt>Bucket &amp; Object Key</dt>
          <dd class="font-mono kv-uri-val inline-flex items-center gap-2 flex-wrap">
            <span>s3://{{ archive.bucket }}/{{ archive.object_key }}</span>
            <CopyButton :value="`s3://${archive.bucket}/${archive.object_key}`" size="xs" aria-label="Copy S3 archive URI" />
          </dd>
        </div>
        <div class="kv-row">
          <dt>Window</dt>
          <dd class="font-mono">
            {{ formatUtcTimestamp(archive.min_ts) }} → {{ formatUtcTimestamp(archive.max_ts) }}
          </dd>
        </div>
        <div class="kv-row">
          <dt>SHA-256 Digest</dt>
          <dd class="font-mono" :title="archive.sha256_hex">
            {{ truncateDigest(archive.sha256_hex, 20) }} ({{ archive.line_count.toLocaleString('en-US') }} lines)
          </dd>
        </div>
      </dl>

      <form class="query-form" data-testid="archive-query-form" @submit.prevent="runQuery">
        <div class="query-field">
          <label :for="qInputId" class="sr-only">Search archive content</label>
          <input
            :id="qInputId"
            v-model="queryText"
            type="search"
            class="input font-mono"
            placeholder="Search message, pod, trace ID..."
            data-testid="archive-query-q-input"
          />
        </div>
        <div class="level-field">
          <USelectMenu
            :id="lvlSelectId"
            v-model="levelFilter"
            :items="[
              { value: 'ALL', label: 'All Levels' },
              { value: 'ERROR', label: 'Error' },
              { value: 'WARN', label: 'Warn' },
              { value: 'INFO', label: 'Info' },
              { value: 'DEBUG', label: 'Debug' },
              { value: 'TRACE', label: 'Trace' },
            ]"
            value-key="value"
            label-key="label"
            :search-input="false"
            size="sm"
            color="neutral"
            variant="outline"
            aria-label="Archive log level filter"
            data-testid="archive-query-level-select"
            :ui="formSelectUi"
          />
        </div>
        <button
          type="submit"
          class="btn btn-primary"
          :disabled="loading"
          data-testid="archive-query-submit-btn"
        >
          <span v-if="loading" class="spinner" aria-hidden="true" />
          <BaseIcon v-else name="search" :size="14" />
          <span>Search</span>
        </button>
      </form>

      <div v-if="queryError" class="alert-banner" role="alert">
        <BaseIcon name="alert-circle" :size="16" />
        <span class="err-copy">{{ queryError }}</span>
        <button type="button" class="btn btn-secondary btn-xs" @click="runQuery">
          Retry
        </button>
      </div>

      <div v-else-if="loading && !result" class="archive-loading" aria-busy="true">
        Verifying SHA-256 digest and decompressing archive stream...
      </div>

      <template v-else-if="result">
        <div class="result-meta-row">
          <span class="badge badge-neutral font-mono">
            SHA-256 Verified · InStreamRedactor Scrubbed
          </span>
          <span class="meta-count font-mono">
            <template v-if="result.truncated">
              Showing {{ result.items.length }} of {{ result.total_matched }} matches
            </template>
            <template v-else>
              {{ result.total_matched }} match{{ result.total_matched === 1 ? '' : 'es' }}
            </template>
          </span>
        </div>

        <div class="archive-terminal font-mono">
          <div v-if="result.items.length === 0" class="terminal-empty">
            No log lines matched your filter inside this cold archive.
          </div>
          <div
            v-for="item in result.items"
            :key="item.line_number"
            class="archive-line-row"
            data-testid="archive-line-row"
          >
            <span class="line-num">{{ item.line_number }}</span>
            <span class="line-text">
              <template v-for="(seg, idx) in splitRedactedSegments(item.line)" :key="idx">
                <span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span>
                <template v-else>{{ seg.text }}</template>
              </template>
            </span>
          </div>
        </div>
      </template>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.archive-drawer-stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}

.kv-grid {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}

.kv-row {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
  min-width: 0;
}

.kv-row-stacked {
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
}

.kv-row dt {
  color: var(--text-muted);
  flex-shrink: 0;
}

.kv-row dd {
  margin: 0;
  color: var(--text-primary);
  text-align: right;
  min-width: 0;
  overflow-wrap: anywhere;
}

.kv-row-stacked dd.kv-uri-val {
  width: 100%;
  text-align: left;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.query-form {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.query-field {
  flex: 1 1 220px;
  min-width: 0;
}

.level-field {
  min-width: 120px;
}

.err-copy {
  flex: 1;
}

.archive-loading {
  padding: 24px 12px;
  text-align: center;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.result-meta-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.meta-count {
  font-size: var(--text-caption);
  color: var(--text-secondary);
}

.archive-terminal {
  max-height: 420px;
  overflow: auto;
  padding: 8px 0;
  background-color: var(--bg-terminal);
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  font-size: 12px;
  line-height: 1.5;
}

.terminal-empty {
  padding: 24px 12px;
  text-align: center;
  color: var(--text-muted);
}

.archive-line-row {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 2px 12px;
  border-bottom: 1px solid var(--color-border-subtle);
}

.archive-line-row:last-child {
  border-bottom: 0;
}

.line-num {
  min-width: 44px;
  text-align: right;
  color: var(--text-muted);
  user-select: none;
  flex-shrink: 0;
}

.line-text {
  color: var(--text-primary);
  word-break: break-word;
  white-space: pre-wrap;
}

.redacted-chip {
  display: inline-block;
  padding: 0 5px;
  margin: 0 1px;
  border-radius: var(--rounded-sm);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: 11px;
  font-weight: 600;
}
</style>
