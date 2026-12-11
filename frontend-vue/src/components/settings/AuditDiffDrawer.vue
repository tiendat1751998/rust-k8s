<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import type { AuditEventDto } from '@/api/settings';
import CopyButton from '@/components/common/CopyButton.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { formatActorReference, formatUtcTimestamp } from '@/utils/format';
import {
  DIFF_KIND,
  computeJsonDiff,
  extractAuditBeforeAfter,
  sanitizeForDisplay,
  type DiffKind,
} from '@/utils/jsonDiff';

const DIFF_VIEW_MODE = {
  SIDE_BY_SIDE: 'side_by_side',
  UNIFIED: 'unified',
} as const;
type DiffViewMode = (typeof DIFF_VIEW_MODE)[keyof typeof DIFF_VIEW_MODE];

const props = defineProps<{
  open: boolean;
  event: AuditEventDto | null;
}>();

const emit = defineEmits<{
  close: [];
}>();

const hideUnchangedId = `aud-hide-${useId()}`;
const viewMode = ref<DiffViewMode>(DIFF_VIEW_MODE.SIDE_BY_SIDE);
const hideUnchanged = ref(false);
const showRawMetadata = ref(false);

watch(
  () => [props.open, props.event?.id] as const,
  () => {
    viewMode.value = DIFF_VIEW_MODE.SIDE_BY_SIDE;
    hideUnchanged.value = false;
    showRawMetadata.value = false;
  },
);

const resolvedUserAgent = computed(() => {
  if (!props.event) return null;
  if (props.event.user_agent) return props.event.user_agent;
  const metaUa = props.event.metadata?.user_agent;
  return typeof metaUa === 'string' && metaUa.trim() ? metaUa.trim() : null;
});

const resolvedCorrelationId = computed(() => {
  if (!props.event) return null;
  if (props.event.correlation_id) return props.event.correlation_id;
  const metaCorr = props.event.metadata?.correlation_id;
  if (typeof metaCorr === 'string' && metaCorr.trim()) return metaCorr.trim();
  return props.event.request_id ?? null;
});

const extractedDiff = computed(() => extractAuditBeforeAfter(props.event?.metadata ?? null));

const diffSummary = computed(() => {
  if (!extractedDiff.value.hasDiff) return null;
  return computeJsonDiff(extractedDiff.value.before, extractedDiff.value.after);
});

const visibleEntries = computed(() => {
  if (!diffSummary.value) return [];
  if (!hideUnchanged.value) return diffSummary.value.entries;
  return diffSummary.value.entries.filter((e) => e.kind !== DIFF_KIND.UNCHANGED);
});

const sanitizedMetadataJson = computed(() => {
  if (!props.event) return '{}';
  return JSON.stringify(sanitizeForDisplay(props.event.metadata ?? {}), null, 2);
});

function rowToneClass(kind: DiffKind): string {
  if (kind === DIFF_KIND.ADDED) return 'diff-added';
  if (kind === DIFF_KIND.REMOVED) return 'diff-removed';
  if (kind === DIFF_KIND.CHANGED) return 'diff-changed';
  return 'diff-unchanged';
}

function diffSymbol(kind: DiffKind): string {
  if (kind === DIFF_KIND.ADDED) return '+';
  if (kind === DIFF_KIND.REMOVED) return '-';
  if (kind === DIFF_KIND.CHANGED) return '~';
  return ' ';
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="event ? event.action : 'Audit Event Diff'"
    :subtitle="event ? `${event.target_type}:${event.target_id}` : undefined"
    width="min(820px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="event" class="audit-stack">
      <div class="badge-row">
        <span class="badge font-mono" :class="event.step_up ? 'badge-amber' : 'badge-neutral'">
          {{ event.step_up ? 'Step-Up Verified' : 'Standard Auth' }}
        </span>
        <span class="badge badge-neutral font-mono">Immutable Ledger</span>
        <template v-if="diffSummary">
          <span class="badge badge-emerald font-mono">+{{ diffSummary.added }} added</span>
          <span class="badge badge-rose font-mono">-{{ diffSummary.removed }} removed</span>
          <span class="badge badge-amber font-mono">~{{ diffSummary.changed }} changed</span>
        </template>
      </div>

      <dl class="kv-grid card meta-card">
        <div class="kv-row">
          <dt>Event ID</dt>
          <dd class="font-mono dd-inline">
            <span>{{ event.id }}</span>
            <CopyButton :value="event.id" size="xs" />
          </dd>
        </div>
        <div class="kv-row">
          <dt>Occurred At (UTC)</dt>
          <dd class="font-mono">{{ formatUtcTimestamp(event.occurred_at) }}</dd>
        </div>
        <div class="kv-row">
          <dt>Actor</dt>
          <dd class="font-mono" :title="event.actor_email ?? event.actor_user_id ?? undefined">
            {{
              event.actor_email ??
              (event.actor_user_id ? formatActorReference(event.actor_user_id).text : 'System')
            }}
            <span v-if="event.actor_display_name" class="actor-sub">({{ event.actor_display_name }})</span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>Client IP</dt>
          <dd class="font-mono">{{ event.ip_addr ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>User-Agent</dt>
          <dd class="font-mono">{{ resolvedUserAgent ?? '--' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Correlation / Request ID</dt>
          <dd class="font-mono dd-inline">
            <span>{{ resolvedCorrelationId ?? '--' }}</span>
            <CopyButton v-if="resolvedCorrelationId" :value="resolvedCorrelationId" size="xs" />
          </dd>
        </div>
      </dl>

      <!-- Structured Before vs After JSON Diff -->
      <section v-if="diffSummary" class="diff-section" data-testid="audit-structured-diff">
        <div class="diff-toolbar">
          <h3 class="meta-label font-mono">STRUCTURAL BEFORE / AFTER DIFF</h3>
          <div class="diff-controls">
            <label :for="hideUnchangedId" class="hide-check">
              <input
                :id="hideUnchangedId"
                v-model="hideUnchanged"
                type="checkbox"
                class="ui-switch"
                data-testid="audit-diff-hide-unchanged"
              />
              <span>Changes Only</span>
            </label>
            <div class="segmented-control" role="group" aria-label="Diff view layout">
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': viewMode === DIFF_VIEW_MODE.SIDE_BY_SIDE }"
                data-testid="audit-diff-mode-side"
                @click="viewMode = DIFF_VIEW_MODE.SIDE_BY_SIDE"
              >
                Side-by-Side
              </button>
              <button
                type="button"
                class="segmented-btn"
                :class="{ 'is-active': viewMode === DIFF_VIEW_MODE.UNIFIED }"
                data-testid="audit-diff-mode-unified"
                @click="viewMode = DIFF_VIEW_MODE.UNIFIED"
              >
                Unified
              </button>
            </div>
          </div>
        </div>

        <p v-if="diffSummary.truncated" class="sub-copy">
          Diff output was truncated at safety cap; inspect raw sanitized metadata below for full payload.
        </p>

        <!-- Side-by-Side View -->
        <div
          v-if="viewMode === DIFF_VIEW_MODE.SIDE_BY_SIDE"
          class="table-scroll-wrapper"
          data-testid="audit-diff-side-by-side"
        >
          <table class="operational-table diff-table">
            <thead>
              <tr>
                <th scope="col">Path</th>
                <th scope="col">Before</th>
                <th scope="col">After</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="visibleEntries.length === 0">
                <td colspan="3" class="empty-cell">No field differences in current filter.</td>
              </tr>
              <tr
                v-for="entry in visibleEntries"
                :key="entry.path"
                :class="rowToneClass(entry.kind)"
                :data-testid="`audit-diff-row-${entry.path}`"
              >
                <td class="font-mono path-cell">
                  <div class="path-wrap">
                    <span class="diff-sign" aria-hidden="true">{{ diffSymbol(entry.kind) }}</span>
                    <span>{{ entry.path }}</span>
                  </div>
                </td>
                <td class="font-mono val-cell before-cell">
                  <span v-if="entry.kind === DIFF_KIND.ADDED" class="empty-dash">--</span>
                  <span v-else>{{ entry.beforeText }}</span>
                </td>
                <td class="font-mono val-cell after-cell">
                  <span v-if="entry.kind === DIFF_KIND.REMOVED" class="empty-dash">--</span>
                  <span v-else>{{ entry.afterText }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Unified View -->
        <div v-else class="unified-list card font-mono" data-testid="audit-diff-unified">
          <div v-if="visibleEntries.length === 0" class="empty-cell">
            No field differences in current filter.
          </div>
          <template v-for="entry in visibleEntries" :key="entry.path">
            <div
              v-if="entry.kind === DIFF_KIND.REMOVED || entry.kind === DIFF_KIND.CHANGED"
              class="unified-line diff-removed"
            >
              <span class="u-sign">-</span>
              <span class="u-path">{{ entry.path }}:</span>
              <span class="u-val">{{ entry.beforeText }}</span>
            </div>
            <div
              v-if="entry.kind === DIFF_KIND.ADDED || entry.kind === DIFF_KIND.CHANGED"
              class="unified-line diff-added"
            >
              <span class="u-sign">+</span>
              <span class="u-path">{{ entry.path }}:</span>
              <span class="u-val">{{ entry.afterText }}</span>
            </div>
            <div v-if="entry.kind === DIFF_KIND.UNCHANGED" class="unified-line diff-unchanged">
              <span class="u-sign">&nbsp;</span>
              <span class="u-path">{{ entry.path }}:</span>
              <span class="u-val">{{ entry.afterText }}</span>
            </div>
          </template>
        </div>
      </section>

      <!-- Raw Sanitized Metadata JSONB -->
      <div class="meta-block">
        <div class="diff-toolbar">
          <h3 class="meta-label font-mono">SANITIZED METADATA JSONB</h3>
          <button
            v-if="diffSummary"
            type="button"
            class="btn btn-ghost btn-xs"
            @click="showRawMetadata = !showRawMetadata"
          >
            {{ showRawMetadata ? 'Hide Raw JSON' : 'Show Raw JSON' }}
          </button>
        </div>
        <pre v-if="!diffSummary || showRawMetadata" class="meta-pre font-mono">{{ sanitizedMetadataJson }}</pre>
      </div>
    </div>
  </SlideOverDrawer>
</template>

<style scoped>
.audit-stack, .diff-section, .meta-block { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.badge-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.meta-card { padding: 12px 14px; }
.kv-grid { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; justify-content: space-between; gap: 12px; padding-bottom: 8px; border-bottom: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.kv-row:last-child { padding-bottom: 0; border-bottom: 0; }
.kv-row dt { color: var(--text-muted); flex-shrink: 0; }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; word-break: break-word; }
.dd-inline { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.actor-sub { color: var(--text-muted); margin-left: 4px; }
.diff-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.diff-controls { display: inline-flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.hide-check { display: inline-flex; align-items: center; gap: 6px; font-size: var(--text-caption); color: var(--text-secondary); cursor: pointer; }
.meta-label { font-size: 11px; font-weight: 600; color: var(--text-muted); margin: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; }
.path-wrap { display: inline-flex; align-items: center; gap: 6px; }
.diff-sign { font-weight: 700; width: 12px; display: inline-block; text-align: center; }
.val-cell { word-break: break-word; max-width: 260px; font-size: 12px; }
.path-cell { font-size: 12px; word-break: break-word; }
.empty-dash { color: var(--text-muted); }
.diff-added { background-color: var(--color-status-online-bg); color: var(--color-status-online); }
.diff-removed { background-color: var(--color-status-offline-bg); color: var(--color-status-offline); }
.diff-changed .before-cell { background-color: var(--color-status-offline-bg); color: var(--color-status-offline); }
.diff-changed .after-cell { background-color: var(--color-status-online-bg); color: var(--color-status-online); }
.diff-changed .path-cell { color: var(--color-status-warning); font-weight: 600; }
.diff-unchanged { color: var(--text-secondary); }
.unified-list { padding: 8px; display: flex; flex-direction: column; gap: 4px; font-size: 12px; overflow-x: auto; }
.unified-line { display: flex; gap: 8px; padding: 4px 8px; border-radius: var(--rounded-sm); word-break: break-word; }
.u-sign { font-weight: 700; flex-shrink: 0; width: 12px; }
.u-path { font-weight: 600; flex-shrink: 0; }
.u-val { overflow-wrap: anywhere; }
.empty-cell { text-align: center; color: var(--text-muted); padding: 16px 12px; }
.meta-pre { margin: 0; padding: 12px; border-radius: var(--rounded-md); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
</style>
