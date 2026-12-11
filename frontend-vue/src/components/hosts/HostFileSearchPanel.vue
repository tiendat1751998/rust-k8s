<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import {
  DEFAULT_HOST_SEARCH_DEPTH,
  DEFAULT_HOST_SEARCH_RESULTS,
  HOST_FILE_ENTRY_KIND,
  MAX_HOST_SEARCH_DEPTH,
  MAX_HOST_SEARCH_RESULTS,
  searchHostFiles,
  type HostFileSearchHit,
  type HostFileSearchResult,
} from '@/api/hostFiles';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { formatBytes, isAbortError, splitRedactedSegments } from '@/utils/format';

const props = defineProps<{
  nodeId: string;
  rootPath: string;
  workspaceId: string;
}>();

const emit = defineEmits<{
  'open-hit': [hit: HostFileSearchHit];
  close: [];
}>();

const nameQuery = ref('');
const contentQuery = ref('');
const caseSensitive = ref(false);
const maxDepth = ref(DEFAULT_HOST_SEARCH_DEPTH);
const maxResults = ref(DEFAULT_HOST_SEARCH_RESULTS);
const searching = ref(false);
const errorMessage = ref<string | null>(null);
const result = ref<HostFileSearchResult | null>(null);

let searchController: AbortController | null = null;

const canSearch = computed(
  () =>
    Boolean(props.nodeId) &&
    !searching.value &&
    (nameQuery.value.trim().length > 0 || contentQuery.value.trim().length > 0),
);

async function runSearch(): Promise<void> {
  if (!canSearch.value) return;
  searchController?.abort();
  const ctrl = new AbortController();
  searchController = ctrl;
  searching.value = true;
  errorMessage.value = null;
  try {
    const res = await searchHostFiles(
      props.nodeId,
      {
        root_path: props.rootPath,
        name_query: nameQuery.value.trim() || undefined,
        content_query: contentQuery.value.trim() || undefined,
        case_sensitive: caseSensitive.value,
        max_depth: maxDepth.value,
        max_results: maxResults.value,
      },
      ctrl.signal,
    );
    if (searchController !== ctrl || ctrl.signal.aborted) return;
    result.value = res.data;
  } catch (err) {
    if (isAbortError(err) || searchController !== ctrl) return;
    errorMessage.value = err instanceof Error ? err.message : 'Recursive search failed.';
  } finally {
    if (searchController === ctrl) {
      searchController = null;
      searching.value = false;
    }
  }
}

function cancelSearch(): void {
  searchController?.abort();
  searchController = null;
  searching.value = false;
}

watch(
  () => [props.nodeId, props.workspaceId] as const,
  () => {
    cancelSearch();
    result.value = null;
    errorMessage.value = null;
  },
);

onUnmounted(() => {
  cancelSearch();
});
</script>

<template>
  <section class="card search-panel" data-testid="host-file-search-panel">
    <header class="search-head">
      <div class="search-title-wrap">
        <BaseIcon name="search" :size="15" />
        <h3 class="search-title">Recursive Search inside <code class="font-mono">{{ rootPath }}</code></h3>
      </div>
      <button
        type="button"
        class="btn btn-ghost btn-xs"
        aria-label="Close recursive search"
        @click="emit('close')"
      >
        <BaseIcon name="x" :size="14" />
      </button>
    </header>

    <form class="search-form" @submit.prevent="runSearch">
      <div class="search-fields">
        <input
          v-model="nameQuery"
          type="text"
          class="input input-sm font-mono"
          placeholder="Filename pattern (e.g. nginx, *.conf)"
          aria-label="Filename query"
          data-testid="files-recursive-name-input"
        />
        <input
          v-model="contentQuery"
          type="text"
          class="input input-sm font-mono"
          placeholder="Content grep (secrets auto-redacted)"
          aria-label="Content query"
          data-testid="files-recursive-content-input"
        />
      </div>
      <div class="search-options">
        <label class="search-opt">
          <input v-model="caseSensitive" type="checkbox" class="ui-switch" data-testid="files-recursive-case" />
          <span>Case sensitive</span>
        </label>
        <label class="search-opt font-mono">
          <span>Depth</span>
          <input
            v-model.number="maxDepth"
            type="number"
            min="1"
            :max="MAX_HOST_SEARCH_DEPTH"
            class="input input-sm num-input font-mono"
            data-testid="files-recursive-depth"
          />
        </label>
        <label class="search-opt font-mono">
          <span>Limit</span>
          <input
            v-model.number="maxResults"
            type="number"
            min="1"
            :max="MAX_HOST_SEARCH_RESULTS"
            class="input input-sm num-input font-mono"
            data-testid="files-recursive-limit"
          />
        </label>
        <div class="search-submit-group">
          <button
            v-if="searching"
            type="button"
            class="btn btn-secondary btn-sm"
            @click="cancelSearch"
          >
            Cancel
          </button>
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            data-testid="files-recursive-submit-btn"
            :disabled="!canSearch"
          >
            <span v-if="searching" class="spinner" aria-hidden="true" />
            <span>{{ searching ? 'Searching...' : 'Search' }}</span>
          </button>
        </div>
      </div>
    </form>

    <div v-if="errorMessage" class="alert-banner" role="alert" data-testid="files-recursive-error">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ errorMessage }}</span>
    </div>

    <div v-if="result" class="search-results" data-testid="files-recursive-results">
      <div class="search-meta font-mono">
        <span>{{ result.hits.length }} hit(s)</span>
        <span>· {{ result.visited_entries }} entries scanned</span>
        <span>· {{ result.duration_ms }}ms</span>
        <span v-if="result.truncated" class="badge badge-amber">Truncated</span>
        <span v-if="result.timed_out" class="badge badge-amber">Timed out</span>
      </div>

      <div v-if="result.hits.length === 0" class="search-empty">
        No matching files or content snippets found under <code>{{ result.root_path }}</code>.
      </div>

      <ul v-else class="hit-list">
        <li
          v-for="(hit, idx) in result.hits"
          :key="`${hit.path}:${hit.line_number ?? idx}`"
          class="hit-row"
          data-testid="files-search-hit"
        >
          <div class="hit-main">
            <div class="hit-path-row">
              <BaseIcon :name="hit.kind === HOST_FILE_ENTRY_KIND.DIR ? 'lucide:folder' : 'file-text'" :size="14" />
              <span class="hit-path font-mono">{{ hit.path }}</span>
              <span v-if="hit.line_number" class="badge badge-neutral font-mono">L{{ hit.line_number }}</span>
              <span v-if="hit.kind !== HOST_FILE_ENTRY_KIND.DIR" class="hit-size font-mono">{{ formatBytes(hit.size_bytes) }}</span>
            </div>
            <p v-if="hit.snippet" class="hit-snippet font-mono">
              <template v-for="(seg, sIdx) in splitRedactedSegments(hit.snippet)" :key="sIdx">
                <span v-if="seg.redacted" class="redacted-chip" data-testid="search-redacted-chip">[REDACTED]</span>
                <template v-else>{{ seg.text }}</template>
              </template>
            </p>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="files-search-hit-open-btn"
            @click="emit('open-hit', hit)"
          >
            {{ hit.kind === HOST_FILE_ENTRY_KIND.DIR ? 'Navigate' : 'Open' }}
          </button>
        </li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.search-panel { display: flex; flex-direction: column; gap: 10px; padding: 14px 16px; }
.search-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.search-title-wrap { display: flex; align-items: center; gap: 8px; color: var(--text-primary); }
.search-title { font-size: var(--text-body-sm); font-weight: 600; margin: 0; }
.search-form { display: flex; flex-direction: column; gap: 8px; }
.search-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.search-options { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.search-opt { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-secondary); }
.num-input { width: 74px; }
.search-submit-group { display: flex; align-items: center; gap: 8px; margin-left: auto; }
.search-results { display: flex; flex-direction: column; gap: 8px; border-top: 1px solid var(--color-border-subtle); padding-top: 10px; }
.search-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 11px; color: var(--text-muted); }
.search-empty { font-size: var(--text-caption); color: var(--text-muted); padding: 8px 0; }
.hit-list { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 6px; max-height: 260px; overflow-y: auto; }
.hit-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; padding: 8px 10px; border-radius: var(--rounded-sm); border: 1px solid var(--color-border-subtle); background: var(--surface-1); }
.hit-main { display: flex; flex-direction: column; gap: 4px; min-width: 0; flex: 1; }
.hit-path-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; color: var(--text-primary); }
.hit-path { font-size: 12px; font-weight: 500; word-break: break-all; }
.hit-size { font-size: 11px; color: var(--text-muted); }
.hit-snippet { margin: 0; font-size: 11px; color: var(--text-secondary); white-space: pre-wrap; word-break: break-word; background: var(--bg-field); padding: 4px 8px; border-radius: var(--rounded-sm); }
.redacted-chip { display: inline-block; padding: 0 4px; border-radius: var(--rounded-sm); background: var(--bg-pill-amber); color: var(--fg-pill-amber); border: 1px solid var(--border-pill-amber); font-weight: 600; }
@media (max-width: 767.98px) { .search-fields { grid-template-columns: minmax(0, 1fr); } }
</style>
