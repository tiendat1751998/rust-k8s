<script setup lang="ts">
import { computed, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import type { MetricsRange } from '@/api/telemetry';
import { DASHBOARD_TIME_RANGES, isDashboardTimeRange } from '@/api/observabilityDash';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { formatTimeHms } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    modelValue: MetricsRange;
    live?: boolean;
    showLive?: boolean;
    liveLabel?: string;
    lastUpdated?: string | number | null;
    loading?: boolean;
    syncUrl?: boolean;
    queryParam?: string;
    ranges?: readonly MetricsRange[];
    refreshTestId?: string;
  }>(),
  {
    live: false,
    showLive: true,
    liveLabel: 'Live (10s)',
    lastUpdated: null,
    loading: false,
    syncUrl: false,
    queryParam: 'range',
    ranges: () => DASHBOARD_TIME_RANGES,
    refreshTestId: 'time-range-refresh-btn',
  },
);

const emit = defineEmits<{
  'update:modelValue': [range: MetricsRange];
  'update:live': [live: boolean];
  refresh: [];
}>();

const route = useRoute();
const router = useRouter();

const formattedUpdated = computed<string>(() => {
  if (props.lastUpdated === null || props.lastUpdated === undefined) return '--:--:--';
  const iso =
    typeof props.lastUpdated === 'number'
      ? new Date(props.lastUpdated).toISOString()
      : props.lastUpdated;
  return formatTimeHms(iso);
});

watch(
  () => (props.syncUrl && route ? route.query[props.queryParam] : undefined),
  (rawQuery) => {
    if (!props.syncUrl) return;
    if (isDashboardTimeRange(rawQuery) && props.ranges.includes(rawQuery) && rawQuery !== props.modelValue) {
      emit('update:modelValue', rawQuery);
    }
  },
  { immediate: true },
);

async function selectRange(nextRange: MetricsRange): Promise<void> {
  if (nextRange !== props.modelValue) {
    emit('update:modelValue', nextRange);
  }
  if (props.syncUrl && route && router && route.query[props.queryParam] !== nextRange) {
    await router.replace({
      query: { ...route.query, [props.queryParam]: nextRange },
    });
  }
}

function toggleLive(): void {
  emit('update:live', !props.live);
}
</script>

<template>
  <div class="time-range-bar" data-testid="time-range-bar" role="region" aria-label="Dashboard time controls">
    <div class="segmented-control range-group" role="group" aria-label="Time range window">
      <button
        v-for="r in ranges"
        :key="r"
        type="button"
        class="segmented-btn range-btn font-mono"
        :class="{ 'is-active': modelValue === r }"
        :aria-pressed="modelValue === r"
        :data-testid="`time-range-${r}`"
        @click="selectRange(r)"
      >
        {{ r }}
      </button>
    </div>

    <div class="bar-controls">
      <button
        v-if="showLive"
        type="button"
        class="btn btn-secondary btn-sm live-toggle-btn font-mono"
        :class="{ 'is-live': live }"
        :aria-pressed="live"
        data-testid="time-range-live-toggle"
        @click="toggleLive"
      >
        <span class="live-dot" :class="{ 'is-pulsing': live }" aria-hidden="true" />
        <span>{{ liveLabel }}</span>
      </button>

      <button
        type="button"
        class="btn btn-secondary btn-sm"
        :data-testid="refreshTestId"
        :disabled="loading"
        @click="emit('refresh')"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="14" />
        <span>Refresh</span>
      </button>

      <span class="updated-pill font-mono tabular-nums" data-testid="time-range-last-updated">
        Updated {{ formattedUpdated }}
      </span>
    </div>
  </div>
</template>

<style scoped>
.time-range-bar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
  max-width: 100%;
}

.range-group {
  flex-shrink: 0;
}

.range-btn {
  min-width: 38px;
  padding: 0 10px;
}

.bar-controls {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}

.live-toggle-btn {
  gap: 6px;
}

.live-toggle-btn.is-live {
  border-color: var(--border-pill-emerald);
  background-color: var(--color-status-online-bg);
  color: var(--color-status-online);
}

.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background-color: var(--text-muted);
  flex-shrink: 0;
}

.live-dot.is-pulsing {
  background-color: var(--color-status-online);
  box-shadow: 0 0 0 0 var(--color-status-online-bg);
  animation: live-dot-pulse 2.2s ease-out infinite;
}

.updated-pill {
  display: inline-flex;
  align-items: center;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  font-size: 11px;
  color: var(--text-muted);
  white-space: nowrap;
}

@keyframes live-dot-pulse {
  0% {
    box-shadow: 0 0 0 0 var(--color-status-online-bg);
  }
  70% {
    box-shadow: 0 0 0 6px transparent;
  }
  100% {
    box-shadow: 0 0 0 0 transparent;
  }
}

@media (prefers-reduced-motion: reduce) {
  .live-dot.is-pulsing {
    animation: none;
  }
}

@media (max-width: 767.98px) {
  .time-range-bar {
    justify-content: flex-start;
    width: 100%;
  }

  .range-group {
    min-height: 44px;
    padding: 4px;
  }

  .range-btn {
    min-height: 36px;
    height: 36px;
    min-width: 44px;
  }

  .live-toggle-btn,
  .bar-controls .btn {
    min-height: 44px;
  }
}
</style>
