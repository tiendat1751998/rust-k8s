<script lang="ts">
export const FACET_TONE = {
  NEUTRAL: 'neutral', SKY: 'sky', EMERALD: 'emerald',
  TEAL: 'teal', AMBER: 'amber', ROSE: 'rose',
} as const;

export type FacetTone = (typeof FACET_TONE)[keyof typeof FACET_TONE];

export interface FacetOption {
  value: string;
  label: string;
  count: number;
  tone?: FacetTone;
}

export interface FacetGroup {
  id: string;
  label: string;
  multiple?: boolean;
  options: FacetOption[];
  defaultExpanded?: boolean;
}
</script>

<script setup lang="ts">
import { computed, ref, useId } from 'vue';
import BaseIcon from './BaseIcon.vue';

const props = withDefaults(
  defineProps<{
    groups: FacetGroup[];
    modelValue: Record<string, string[]>;
    title?: string;
    testIdPrefix?: string;
  }>(),
  { title: 'Filters', testIdPrefix: 'facet' },
);

const emit = defineEmits<{
  'update:modelValue': [value: Record<string, string[]>];
  clear: [];
}>();

const uid = useId();
const mobilePanelId = `facet-rail-panel-${uid}`;
const mobileOpen = ref(false);
const collapsedGroups = ref<Record<string, boolean>>({});

const activeCount = computed(() =>
  props.groups.reduce((sum, g) => sum + (props.modelValue[g.id]?.length ?? 0), 0),
);
const groupSelection = (groupId: string): string[] => props.modelValue[groupId] ?? [];
const isSelected = (groupId: string, value: string): boolean => groupSelection(groupId).includes(value);
const isGroupExpanded = (group: FacetGroup): boolean =>
  group.id in collapsedGroups.value ? !collapsedGroups.value[group.id] : group.defaultExpanded !== false;

function toggleGroup(group: FacetGroup): void {
  collapsedGroups.value = { ...collapsedGroups.value, [group.id]: isGroupExpanded(group) };
}

function toggleOption(group: FacetGroup, value: string): void {
  const current = groupSelection(group.id);
  const selected = current.includes(value);
  const nextValues = group.multiple === false
    ? (selected ? [] : [value])
    : (selected ? current.filter((v) => v !== value) : [...current, value]);
  emit('update:modelValue', { ...props.modelValue, [group.id]: nextValues });
}

function clearAll(): void {
  const cleared: Record<string, string[]> = {};
  for (const group of props.groups) cleared[group.id] = [];
  emit('update:modelValue', cleared);
  emit('clear');
}

function dotToneClass(tone: FacetTone | undefined): string {
  if (tone === FACET_TONE.EMERALD) return 'dot-success';
  if (tone === FACET_TONE.AMBER) return 'dot-warning';
  if (tone === FACET_TONE.ROSE) return 'dot-danger';
  if (tone === FACET_TONE.SKY) return 'dot-sky';
  if (tone === FACET_TONE.TEAL) return 'dot-teal';
  return 'dot-neutral';
}
</script>

<template>
  <aside
    class="facet-rail"
    :class="{ 'is-mobile-open': mobileOpen }"
    :aria-label="title"
    :data-testid="`${testIdPrefix}-rail`"
  >
    <div class="facet-mobile-bar">
      <button
        type="button"
        class="facet-mobile-toggle"
        :aria-expanded="mobileOpen"
        :aria-controls="mobilePanelId"
        :data-testid="`${testIdPrefix}-mobile-toggle`"
        @click="mobileOpen = !mobileOpen"
      >
        <span class="facet-title-cluster">
          <BaseIcon name="filter" :size="14" />
          <span>{{ title }}</span>
          <span
            v-if="activeCount > 0"
            class="facet-count-pill font-mono tabular-nums"
          >
            {{ activeCount }}
          </span>
        </span>
        <BaseIcon :name="mobileOpen ? 'chevron-up' : 'chevron-down'" :size="14" />
      </button>
    </div>

    <div :id="mobilePanelId" class="facet-rail-body">
      <header class="facet-header">
        <div class="facet-title-cluster">
          <BaseIcon name="filter" :size="13" />
          <span class="facet-heading font-mono">{{ title }}</span>
          <span
            v-if="activeCount > 0"
            class="facet-count-pill font-mono tabular-nums"
            :data-testid="`${testIdPrefix}-active-count`"
          >
            {{ activeCount }}
          </span>
        </div>
        <button
          v-if="activeCount > 0"
          type="button"
          class="facet-clear-btn"
          :data-testid="`${testIdPrefix}-clear-all`"
          @click="clearAll"
        >
          Clear all
        </button>
      </header>

      <div class="facet-groups">
        <section v-for="group in groups" :key="group.id" class="facet-group">
          <button
            type="button"
            class="facet-group-trigger"
            :aria-expanded="isGroupExpanded(group)"
            :aria-controls="`facet-grp-${uid}-${group.id}`"
            :data-testid="`${testIdPrefix}-group-toggle-${group.id}`"
            @click="toggleGroup(group)"
          >
            <span class="facet-group-label truncate">{{ group.label }}</span>
            <span class="facet-group-meta">
              <span
                v-if="groupSelection(group.id).length > 0"
                class="facet-group-badge font-mono tabular-nums"
              >
                {{ groupSelection(group.id).length }}
              </span>
              <BaseIcon
                :name="isGroupExpanded(group) ? 'chevron-down' : 'chevron-right'"
                :size="13"
              />
            </span>
          </button>

          <ul
            v-show="isGroupExpanded(group)"
            :id="`facet-grp-${uid}-${group.id}`"
            class="facet-option-list"
          >
            <li v-for="opt in group.options" :key="opt.value">
              <button
                type="button"
                class="facet-option-btn"
                :class="{ 'is-selected': isSelected(group.id, opt.value) }"
                :aria-pressed="isSelected(group.id, opt.value)"
                :data-testid="`${testIdPrefix}-opt-${group.id}-${opt.value}`"
                @click="toggleOption(group, opt.value)"
              >
                <span class="facet-option-main">
                  <span class="facet-check" aria-hidden="true">
                    <BaseIcon v-if="isSelected(group.id, opt.value)" name="check" :size="11" />
                  </span>
                  <span
                    v-if="opt.tone"
                    class="status-dot-6px"
                    :class="dotToneClass(opt.tone)"
                    aria-hidden="true"
                  />
                  <span class="facet-option-label truncate">{{ opt.label }}</span>
                </span>
                <span class="facet-option-count font-mono tabular-nums">{{ opt.count }}</span>
              </button>
            </li>
          </ul>
        </section>
      </div>
    </div>
  </aside>
</template>

<style scoped>
.facet-rail {
  width: 224px;
  min-width: 0;
  max-width: 100%;
  box-sizing: border-box;
  position: sticky;
  top: calc(var(--topbar-height) + 12px);
  align-self: start;
  background-color: var(--bg-surface);
  border: 1px solid var(--border-whisper);
  border-radius: var(--rounded-lg);
  box-shadow: var(--shadow-tonal-card);
  overflow: hidden;
}

.facet-mobile-bar { display: none; }
.facet-rail-body { display: flex; flex-direction: column; min-width: 0; }
.facet-header { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 12px; border-bottom: 1px solid var(--color-border-row); }
.facet-title-cluster { display: inline-flex; align-items: center; gap: 6px; min-width: 0; color: var(--text-secondary); }
.facet-heading { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted); }
.facet-count-pill { display: inline-flex; align-items: center; justify-content: center; min-width: 18px; height: 18px; padding: 0 5px; border-radius: 999px; background-color: var(--bg-pill-sky); color: var(--fg-pill-sky); font-size: 10.5px; font-weight: 600; }
.facet-clear-btn { border: 0; padding: 2px 6px; border-radius: var(--rounded-sm); background: transparent; color: var(--color-primary); font-size: 11px; font-weight: 600; white-space: nowrap; transition: background-color var(--duration-micro) var(--ease-fluid); }
.facet-clear-btn:hover { background-color: var(--bg-pill-sky); }
.facet-groups { display: flex; flex-direction: column; padding: 6px; gap: 6px; }
.facet-group { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.facet-group + .facet-group { padding-top: 6px; border-top: 1px solid var(--color-border-row); }
.facet-group-trigger { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 6px; border: 0; border-radius: var(--rounded-sm); background: transparent; color: var(--text-secondary); font-size: 11.5px; font-weight: 600; text-align: left; transition: background-color var(--duration-micro) var(--ease-fluid), color var(--duration-micro) var(--ease-fluid); }
.facet-group-trigger:hover { background-color: var(--surface-tonal-hover); color: var(--text-primary); }
.facet-group-label { min-width: 0; }
.facet-group-meta { display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0; color: var(--text-muted); }
.facet-group-badge { padding: 0 5px; border-radius: 999px; background-color: var(--bg-pill-sky); color: var(--fg-pill-sky); font-size: 10px; line-height: 16px; }
.facet-option-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; }
.facet-option-btn { width: 100%; min-height: 28px; padding: 4px 6px; border: 1px solid transparent; border-radius: var(--rounded-sm); background: transparent; color: var(--text-secondary); display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: var(--text-caption); text-align: left; transition: background-color var(--duration-micro) var(--ease-fluid), border-color var(--duration-micro) var(--ease-fluid), color var(--duration-micro) var(--ease-fluid); }
.facet-option-btn:hover { background-color: var(--surface-tonal-hover); color: var(--text-primary); }
.facet-option-btn.is-selected { background-color: var(--color-primary-subtle); border-color: var(--border-pill-sky); color: var(--text-primary); font-weight: 600; }
.facet-option-main { display: inline-flex; align-items: center; gap: 6px; min-width: 0; flex: 1; }
.facet-check { width: 14px; height: 14px; flex-shrink: 0; border-radius: 4px; border: 1px solid var(--border-interactive); background-color: var(--bg-field); display: inline-flex; align-items: center; justify-content: center; color: var(--color-primary-contrast); transition: background-color var(--duration-micro) var(--ease-fluid), border-color var(--duration-micro) var(--ease-fluid); }
.facet-option-btn.is-selected .facet-check { background-color: var(--color-primary); border-color: var(--color-primary); }
.facet-option-label { min-width: 0; }
.facet-option-count { flex-shrink: 0; font-size: 11px; color: var(--text-muted); }
.facet-option-btn.is-selected .facet-option-count { color: var(--fg-pill-sky); }
.dot-sky { background-color: var(--color-primary); }
.dot-teal { background-color: var(--color-accent-teal); }

@media (max-width: 1023.98px) {
  .facet-rail { position: static; width: 100%; }
  .facet-mobile-bar { display: block; }
  .facet-mobile-toggle { width: 100%; min-height: 36px; padding: 6px 12px; border: 0; background: transparent; color: var(--text-primary); font-size: var(--text-caption); font-weight: 600; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .facet-rail-body { display: none; border-top: 1px solid var(--color-border-row); max-height: 46dvh; overflow-y: auto; }
  .facet-rail.is-mobile-open .facet-rail-body { display: flex; }
}

@media (max-width: 767.98px) {
  .facet-mobile-toggle,
  .facet-group-trigger,
  .facet-option-btn,
  .facet-clear-btn { min-height: 44px; }
}
</style>
