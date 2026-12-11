<script setup lang="ts">
import { reactive, watch } from 'vue';
import {
  SCRIPT_TARGET_STATUS,
  isTerminalScriptRunStatus,
  scriptRunStatusLabel,
  scriptRunStatusTone,
  scriptTargetStatusLabel,
  scriptTargetStatusTone,
  type ScriptRunDetailDto,
  type ScriptRunTargetDto,
} from '@/api/scripts';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import ScriptTargetLiveStream from '@/components/automation/ScriptTargetLiveStream.vue';
import { formatRelativeTime, splitRedactedSegments } from '@/utils/format';

const STREAM_TAB = {
  STDOUT: 'stdout',
  STDERR: 'stderr',
} as const;
type StreamTab = (typeof STREAM_TAB)[keyof typeof STREAM_TAB];

const props = defineProps<{
  run: ScriptRunDetailDto;
  isAdmin: boolean;
  polling: boolean;
  cancelling: boolean;
}>();

const emit = defineEmits<{
  cancel: [];
  'refresh-run': [];
}>();

const expandedMap = reactive<Record<string, boolean>>({});
const streamTabMap = reactive<Record<string, StreamTab>>({});

watch(
  () => props.run.id,
  () => {
    for (const k of Object.keys(expandedMap)) delete expandedMap[k];
    for (const k of Object.keys(streamTabMap)) delete streamTabMap[k];
    for (const t of props.run.targets) {
      expandedMap[t.id] = true;
      streamTabMap[t.id] = STREAM_TAB.STDOUT;
    }
  },
  { immediate: true },
);

watch(
  () => props.run.targets,
  (targets) => {
    for (const t of targets) {
      if (expandedMap[t.id] === undefined) expandedMap[t.id] = true;
      if (streamTabMap[t.id] === undefined) streamTabMap[t.id] = STREAM_TAB.STDOUT;
    }
  },
);

function isExpanded(targetId: string): boolean {
  return expandedMap[targetId] !== false;
}

function toggleExpanded(targetId: string): void {
  expandedMap[targetId] = !isExpanded(targetId);
}

function activeStream(targetId: string): StreamTab {
  return streamTabMap[targetId] ?? STREAM_TAB.STDOUT;
}

function setStream(targetId: string, tab: StreamTab): void {
  streamTabMap[targetId] = tab;
}

function streamText(t: ScriptRunTargetDto): string {
  return activeStream(t.id) === STREAM_TAB.STDERR ? t.stderr_text : t.stdout_text;
}

function isStreamTruncated(t: ScriptRunTargetDto): boolean {
  return activeStream(t.id) === STREAM_TAB.STDERR ? t.stderr_truncated : t.stdout_truncated;
}

function isTargetStreamActive(t: ScriptRunTargetDto): boolean {
  return (
    Boolean(t.node_id) &&
    !isTerminalScriptRunStatus(props.run.status) &&
    (t.status === SCRIPT_TARGET_STATUS.PENDING || t.status === SCRIPT_TARGET_STATUS.RUNNING)
  );
}
</script>

<template>
  <section class="card monitor-card" data-testid="script-run-monitor">
    <header class="monitor-head">
      <div class="monitor-title-col">
        <div class="monitor-title-row">
          <h3 class="monitor-title">{{ run.name }}</h3>
          <StatusDot
            :status="run.status"
            :variant="scriptRunStatusTone(run.status)"
            :label="scriptRunStatusLabel(run.status)"
          />
          <span class="badge badge-neutral font-mono">{{ run.shell }}</span>
          <span class="badge badge-neutral font-mono">{{ run.timeout_secs }}s timeout</span>
          <span v-if="polling" class="badge badge-sky font-mono">Polling 1s…</span>
        </div>
        <div class="sub-copy font-mono">
          Run {{ run.id.slice(0, 8) }} · Started {{ formatRelativeTime(run.started_at) }}
          <template v-if="run.working_dir"> · cwd {{ run.working_dir }}</template>
        </div>
      </div>

      <button
        v-if="isAdmin && !isTerminalScriptRunStatus(run.status)"
        type="button"
        class="btn btn-danger btn-sm"
        data-testid="scripts-cancel-run-btn"
        :disabled="cancelling"
        @click="emit('cancel')"
      >
        <span v-if="cancelling" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="x" :size="14" />
        <span>{{ cancelling ? 'Cancelling…' : 'Cancel Run' }}</span>
      </button>
    </header>

    <div class="kpi-strip font-mono">
      <div class="kpi-pill">
        <span class="kpi-lbl">Targets</span>
        <strong class="kpi-val">{{ run.target_count }}</strong>
      </div>
      <div class="kpi-pill kpi-ok">
        <span class="kpi-lbl">Succeeded</span>
        <strong class="kpi-val">{{ run.succeeded_count }}</strong>
      </div>
      <div class="kpi-pill" :class="{ 'kpi-err': run.failed_count > 0 }">
        <span class="kpi-lbl">Failed</span>
        <strong class="kpi-val">{{ run.failed_count }}</strong>
      </div>
    </div>

    <div class="target-cards">
      <article
        v-for="(t, idx) in run.targets"
        :key="t.id"
        class="target-card"
        :data-testid="`script-target-card-${idx}`"
      >
        <button
          type="button"
          class="target-card-head"
          :aria-expanded="isExpanded(t.id)"
          @click="toggleExpanded(t.id)"
        >
          <div class="target-head-left">
            <BaseIcon :name="isExpanded(t.id) ? 'chevron-down' : 'chevron-right'" :size="14" />
            <span class="font-mono font-semibold">{{ t.hostname }}</span>
            <StatusDot
              :status="t.status"
              :variant="scriptTargetStatusTone(t.status)"
              :label="scriptTargetStatusLabel(t.status)"
            />
          </div>
          <div class="target-head-right font-mono">
            <span v-if="t.exit_code !== null && t.exit_code !== undefined" class="badge" :class="t.exit_code === 0 ? 'badge-agent' : 'badge-rose'">
              exit {{ t.exit_code }}
            </span>
            <span v-if="t.duration_ms !== null && t.duration_ms !== undefined" class="sub-copy tabular-nums">
              {{ t.duration_ms }} ms
            </span>
            <span v-if="t.stdout_truncated || t.stderr_truncated" class="badge badge-amber">
              truncated
            </span>
          </div>
        </button>

        <div v-if="isExpanded(t.id)" class="target-card-body">
          <div v-if="t.error_message" class="alert-banner target-err" role="alert">
            <BaseIcon name="alert-circle" :size="14" />
            <span>{{ t.error_message }}</span>
          </div>

          <div class="stream-bar">
            <div class="segmented-control" role="tablist" :aria-label="`Output stream for ${t.hostname}`">
              <button
                type="button"
                role="tab"
                class="segmented-btn"
                :class="{ 'is-active': activeStream(t.id) === STREAM_TAB.STDOUT }"
                :aria-selected="activeStream(t.id) === STREAM_TAB.STDOUT"
                :data-testid="`script-target-stdout-tab-${idx}`"
                @click="setStream(t.id, STREAM_TAB.STDOUT)"
              >
                stdout
              </button>
              <button
                type="button"
                role="tab"
                class="segmented-btn"
                :class="{ 'is-active': activeStream(t.id) === STREAM_TAB.STDERR }"
                :aria-selected="activeStream(t.id) === STREAM_TAB.STDERR"
                :data-testid="`script-target-stderr-tab-${idx}`"
                @click="setStream(t.id, STREAM_TAB.STDERR)"
              >
                stderr<template v-if="t.stderr_text"> ({{ t.stderr_text.length }}B)</template>
              </button>
            </div>
            <CopyButton
              :value="streamText(t)"
              size="xs"
              label="Copy"
              :aria-label="`Copy ${activeStream(t.id)} for ${t.hostname}`"
            />
          </div>

          <div v-if="isStreamTruncated(t)" class="trunc-banner font-mono" role="status">
            <BaseIcon name="alert-triangle" :size="13" />
            <span>Output was truncated at the 256 KiB per-stream agent capture limit.</span>
          </div>

          <ScriptTargetLiveStream
            v-if="t.node_id && isTargetStreamActive(t)"
            :run-id="run.id"
            :node-id="t.node_id"
            :hostname="t.hostname"
            :active="isTargetStreamActive(t)"
            :fd-filter="activeStream(t.id)"
            @done="emit('refresh-run')"
          />

          <pre class="stream-pre font-mono"><template v-if="streamText(t)"><template v-for="(seg, sIdx) in splitRedactedSegments(streamText(t))" :key="sIdx"><span v-if="seg.redacted" class="redacted-chip">[REDACTED]</span><template v-else>{{ seg.text }}</template></template></template><template v-else><span class="empty-out">(no {{ activeStream(t.id) }} output)</span></template></pre>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.monitor-card { display: flex; flex-direction: column; gap: 12px; padding: 14px 16px; min-width: 0; }
.monitor-head, .monitor-title-row, .target-head-left, .target-head-right, .stream-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.monitor-head, .stream-bar { justify-content: space-between; }
.monitor-title-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.monitor-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.kpi-strip { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
.kpi-pill { display: flex; align-items: center; justify-content: space-between; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); font-size: 12px; }
.kpi-ok { border-color: var(--border-pill-emerald); background-color: var(--bg-pill-emerald); color: var(--fg-pill-emerald); }
.kpi-err { border-color: var(--border-pill-rose); background-color: var(--bg-pill-rose); color: var(--fg-pill-rose); }
.kpi-lbl { font-size: 11px; color: var(--text-muted); }
.kpi-val { font-size: 14px; }
.target-cards { display: flex; flex-direction: column; gap: 8px; }
.target-card { border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--surface-1); overflow: hidden; }
.target-card-head { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 10px 12px; background: transparent; border: 0; color: var(--text-primary); cursor: pointer; text-align: left; }
.target-card-head:hover { background-color: var(--bg-tonal-subtle); }
.target-card-head:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: -2px; }
.target-card-body { display: flex; flex-direction: column; gap: 8px; padding: 10px 12px; border-top: 1px solid var(--color-border-subtle); }
.target-err { padding: 8px 10px; font-size: var(--text-caption); }
.trunc-banner { display: flex; align-items: center; gap: 6px; padding: 6px 10px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; }
.stream-pre { margin: 0; padding: 10px 12px; border-radius: var(--rounded-sm); background-color: var(--bg-terminal); border: 1px solid var(--color-border-subtle); font-size: 12px; line-height: 1.45; max-height: 260px; overflow: auto; white-space: pre-wrap; word-break: break-word; }
.empty-out { color: var(--text-muted); font-style: italic; }
.redacted-chip { display: inline-block; padding: 0 5px; margin: 0 1px; border-radius: var(--rounded-sm); background-color: var(--color-status-warning-bg); border: 1px solid var(--color-status-warning-border); color: var(--color-status-warning); font-size: 11px; font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
@media (max-width: 639.98px) {
  .kpi-strip { grid-template-columns: minmax(0, 1fr); }
}
</style>
