<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue';
import {
  MUTE_DURATION,
  alertMetricDisplayLabel,
  type AlertRuleDto,
  type AlertSeverity,
  type MuteDurationOption,
  type NotifyChannelConfig,
} from '@/api/alerts';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { alertOperatorSymbol, capitalizeLabel, formatRelativeTime } from '@/utils/format';
import { PAGE_SELECT_UI } from '@/utils/selectUi';

const MUTE_OPTIONS: readonly { value: MuteDurationOption; label: string }[] = [
  { value: MUTE_DURATION.M15, label: 'Mute 15m' },
  { value: MUTE_DURATION.H1, label: 'Mute 1h' },
  { value: MUTE_DURATION.H8, label: 'Mute 8h' },
  { value: MUTE_DURATION.H24, label: 'Mute 24h' },
];

const RULE_SEVERITY_ITEMS: { label: string; value: 'all' | AlertSeverity }[] = [
  { label: 'All Severities', value: 'all' },
  { label: 'Critical', value: 'critical' },
  { label: 'Warning', value: 'warning' },
  { label: 'Info', value: 'info' },
];

const props = defineProps<{
  rules: AlertRuleDto[];
  loading: boolean;
  error: string | null;
  hasMore: boolean;
  busyId: string | null;
  isOperatorOrHigher: boolean;
  search: string;
  severityFilter: 'all' | AlertSeverity;
}>();

const emit = defineEmits<{
  'update:search': [value: string];
  'update:severityFilter': [value: 'all' | AlertSeverity];
  'toggle-enabled': [rule: AlertRuleDto];
  'toggle-silence': [rule: AlertRuleDto];
  mute: [rule: AlertRuleDto, duration: MuteDurationOption];
  edit: [rule: AlertRuleDto];
  delete: [rule: AlertRuleDto];
  create: [];
  retry: [];
  'load-more': [];
}>();

const openMuteMenuId = ref<string | null>(null);

function closeMuteMenu(): void {
  openMuteMenuId.value = null;
  window.removeEventListener('keydown', handleWindowKeydown);
  document.removeEventListener('click', handleDocumentClick);
}

function handleWindowKeydown(ev: KeyboardEvent): void {
  if (ev.key === 'Escape' && openMuteMenuId.value) {
    closeMuteMenu();
  }
}

function handleDocumentClick(ev: MouseEvent): void {
  if (!openMuteMenuId.value) return;
  const target = ev.target as HTMLElement | null;
  if (target?.closest('.mute-menu-wrap')) return;
  closeMuteMenu();
}

function toggleMuteMenu(ruleId: string): void {
  if (openMuteMenuId.value === ruleId) {
    closeMuteMenu();
    return;
  }
  openMuteMenuId.value = ruleId;
  window.addEventListener('keydown', handleWindowKeydown);
  document.addEventListener('click', handleDocumentClick);
}

function pickMuteDuration(rule: AlertRuleDto, duration: MuteDurationOption): void {
  closeMuteMenu();
  emit('mute', rule, duration);
}

onUnmounted(() => {
  closeMuteMenu();
});

const asRule = (row: Record<string, unknown>): AlertRuleDto => row as unknown as AlertRuleDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Rule Name' },
  { key: 'condition', label: 'Condition', mono: true },
  { key: 'severity', label: 'Severity' },
  { key: 'silenced', label: 'Silenced', mono: true },
  { key: 'channels', label: 'Channels' },
  { key: 'enabled', label: 'Enabled' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredRules = computed(() => {
  const q = props.search.trim().toLowerCase();
  return props.rules.filter((rule) => {
    if (props.severityFilter !== 'all' && rule.severity !== props.severityFilter) return false;
    return (
      !q ||
      rule.name.toLowerCase().includes(q) ||
      rule.metric_name.toLowerCase().includes(q) ||
      rule.severity.toLowerCase().includes(q)
    );
  });
});

function channelLabels(channels: NotifyChannelConfig[]): string[] {
  if (!Array.isArray(channels) || channels.length === 0) return ['None'];
  return channels.map((entry) => {
    const raw = typeof entry === 'string' ? entry : entry.kind;
    if (raw === 'pagerduty') return 'PagerDuty';
    return capitalizeLabel(raw);
  });
}

function isSilencedNow(silencedUntil: string | null): boolean {
  if (!silencedUntil) return false;
  const ms = Date.parse(silencedUntil);
  return !Number.isNaN(ms) && ms > Date.now();
}

function severityBadgeClass(sev: AlertSeverity): string {
  if (sev === 'critical') return 'badge-rose';
  if (sev === 'warning') return 'badge-amber';
  return 'badge-neutral';
}
</script>

<template>
  <div class="tab-stack">
    <FilterToolbar
      :search="search"
      search-placeholder="Search rules by name or metric..."
      @update:search="emit('update:search', $event)"
    >
      <template #filters>
        <USelect
          :model-value="severityFilter"
          :items="RULE_SEVERITY_ITEMS"
          value-key="value"
          label-key="label"
          size="sm"
          class="sev-sel"
          :ui="{ ...PAGE_SELECT_UI }"
          aria-label="Rule severity filter"
          data-testid="rule-severity-filter"
          @update:model-value="emit('update:severityFilter', ($event ?? 'all') as 'all' | AlertSeverity)"
        />
      </template>
    </FilterToolbar>

    <OperationalTable
      :columns="columns"
      :rows="(filteredRules as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      @retry="emit('retry')"
    >
      <template #empty>
        <EmptyState
          icon="bell"
          title="No alert rules configured"
          description="Create metric threshold rules for node alerting."
        >
          <template v-if="isOperatorOrHigher" #actions>
            <button type="button" class="btn btn-secondary btn-sm" @click="emit('create')">
              Create First Rule
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <span class="font-semibold">{{ asRule(row).name }}</span>
      </template>

      <template #cell-condition="{ row }">
        <div class="cond-col">
          <span>
            {{ alertMetricDisplayLabel(asRule(row).metric_name) }} {{ alertOperatorSymbol(asRule(row).operator) }} {{ asRule(row).threshold }} / {{ asRule(row).window_secs }}s
          </span>
          <span v-if="asRule(row).resolve_consecutive_cycles" class="sub-copy">
            Resolve: {{ asRule(row).resolve_consecutive_cycles }}x{{ asRule(row).notify_on_resolve === false ? ' (silent)' : '' }}
          </span>
        </div>
      </template>

      <template #cell-severity="{ row }">
        <span class="badge" :class="severityBadgeClass(asRule(row).severity)">
          {{ capitalizeLabel(asRule(row).severity) }}
        </span>
      </template>

      <template #cell-silenced="{ row }">
        <span v-if="isSilencedNow(asRule(row).silenced_until)" class="badge badge-amber font-mono">
          Muted ({{ formatRelativeTime(asRule(row).silenced_until) }})
        </span>
        <span v-else>-</span>
      </template>

      <template #cell-channels="{ row }">
        <div class="channel-list">
          <span v-for="ch in channelLabels(asRule(row).notify_channels)" :key="ch" class="badge badge-neutral">
            {{ ch }}
          </span>
        </div>
      </template>

      <template #cell-enabled="{ row }">
        <button
          type="button"
          role="switch"
          class="switch-btn"
          :class="{ 'is-on': asRule(row).enabled }"
          :aria-checked="asRule(row).enabled"
          :aria-label="`Toggle ${asRule(row).name}`"
          :disabled="!isOperatorOrHigher || busyId === asRule(row).id"
          @click="emit('toggle-enabled', asRule(row))"
        >
          <span class="switch-track"><span class="switch-thumb" /></span>
        </button>
      </template>

      <template #cell-actions="{ row }">
        <div v-if="isOperatorOrHigher" class="row-actions">
          <div class="mute-menu-wrap">
            <button
              type="button"
              class="btn btn-secondary btn-xs"
              aria-haspopup="menu"
              :aria-expanded="openMuteMenuId === asRule(row).id"
              :data-testid="`rule-mute-menu-btn-${asRule(row).id}`"
              :disabled="busyId === asRule(row).id"
              @click="toggleMuteMenu(asRule(row).id)"
            >
              {{ isSilencedNow(asRule(row).silenced_until) ? 'Muted ▾' : 'Mute ▾' }}
            </button>
            <div v-if="openMuteMenuId === asRule(row).id" class="mute-popover card" role="menu">
              <button
                v-for="opt in MUTE_OPTIONS"
                :key="opt.value"
                type="button"
                role="menuitem"
                class="mute-opt-btn"
                :data-testid="`rule-mute-opt-${opt.value}`"
                @click="pickMuteDuration(asRule(row), opt.value)"
              >
                {{ opt.label }}
              </button>
              <button
                v-if="isSilencedNow(asRule(row).silenced_until)"
                type="button"
                role="menuitem"
                class="mute-opt-btn is-unmute"
                data-testid="rule-mute-opt-unmute"
                @click="pickMuteDuration(asRule(row), MUTE_DURATION.UNMUTE)"
              >
                Unmute
              </button>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="rule-edit-btn"
            @click="emit('edit', asRule(row))"
          >
            Edit
          </button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyId === asRule(row).id"
            @click="emit('delete', asRule(row))"
          >
            Delete
          </button>
        </div>
        <span v-else class="sub-copy">Read-only</span>
      </template>

      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold">{{ asRule(row).name }}</span>
          <span class="badge" :class="severityBadgeClass(asRule(row).severity)">
            {{ capitalizeLabel(asRule(row).severity) }}
          </span>
        </div>
        <div class="sub-copy font-mono">
          {{ alertMetricDisplayLabel(asRule(row).metric_name) }} {{ alertOperatorSymbol(asRule(row).operator) }} {{ asRule(row).threshold }} / {{ asRule(row).window_secs }}s
        </div>
        <div v-if="isOperatorOrHigher" class="row-actions mobile-actions">
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyId === asRule(row).id"
            @click="emit('toggle-enabled', asRule(row))"
          >
            {{ asRule(row).enabled ? 'Disable' : 'Enable' }}
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyId === asRule(row).id"
            @click="pickMuteDuration(asRule(row), isSilencedNow(asRule(row).silenced_until) ? MUTE_DURATION.UNMUTE : MUTE_DURATION.H1)"
          >
            {{ isSilencedNow(asRule(row).silenced_until) ? 'Unmute' : 'Mute 1h' }}
          </button>
          <button type="button" class="btn btn-secondary btn-xs" @click="emit('edit', asRule(row))">Edit</button>
          <button
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyId === asRule(row).id"
            @click="emit('delete', asRule(row))"
          >
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>

    <div v-if="hasMore" class="load-more-row">
      <button type="button" class="btn btn-secondary btn-sm" :disabled="loading" @click="emit('load-more')">
        Load More Rules
      </button>
    </div>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.sev-sel { width: auto; min-width: 130px; max-width: 100%; }
.channel-list { display: inline-flex; gap: 4px; flex-wrap: wrap; }
.cond-col { display: flex; flex-direction: column; gap: 2px; }
.sub-copy { font-size: var(--text-caption); color: var(--text-muted); overflow-wrap: anywhere; }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.load-more-row { display: flex; justify-content: center; }
.mute-menu-wrap { display: inline-flex; align-items: center; gap: 4px; flex-wrap: wrap; }
.mute-popover { display: inline-flex; align-items: center; gap: 2px; padding: 2px 4px; background-color: var(--bg-elevated); border: 1px solid var(--color-border-strong); border-radius: var(--rounded-md); box-shadow: var(--shadow-xs); flex-wrap: wrap; }
.mute-opt-btn { padding: 4px 6px; border: 0; border-radius: var(--rounded-sm); background: transparent; color: var(--text-primary); font-size: var(--text-caption); white-space: nowrap; cursor: pointer; }
.mute-opt-btn:hover { background-color: var(--bg-tonal-subtle); }
.mute-opt-btn:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.mute-opt-btn.is-unmute { color: var(--color-primary); font-weight: 600; }

.switch-btn {
  min-width: 36px;
  min-height: 24px;
  padding: 2px 0;
  border: 0;
  border-radius: 999px;
  background: transparent;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.switch-btn:focus-visible {
  outline: var(--focus-ring-width) solid var(--focus-ring);
  outline-offset: 1px;
}

.switch-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.switch-track {
  width: 36px;
  height: 20px;
  padding: 2px;
  border-radius: 999px;
  border: 1px solid var(--color-border-strong);
  background-color: var(--bg-field);
  display: inline-flex;
  align-items: center;
  transition: background-color 0.14s ease, border-color 0.14s ease;
}

.switch-btn.is-on .switch-track {
  background-color: var(--color-primary);
  border-color: var(--color-primary);
  justify-content: flex-end;
}

.switch-thumb {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  background-color: var(--color-primary-contrast);
  box-shadow: var(--shadow-xs);
}

@media (max-width: 767.98px) {
  .switch-btn {
    min-width: 44px;
    min-height: 44px;
  }
}
</style>
