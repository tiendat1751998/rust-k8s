<script setup lang="ts">
import { ref } from 'vue';
import PageHeader from '@/components/common/PageHeader.vue';
import CompactSummaryStrip, {
  type SummaryStripItem,
} from '@/components/common/CompactSummaryStrip.vue';
import UnderlineTabs, { type TabOption } from '@/components/common/UnderlineTabs.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';

const props = defineProps<{
  title: string;
  description: string;
  defaultTabs?: TabOption[];
}>();

const search = ref('');
const activeTab = ref(props.defaultTabs?.[0]?.id ?? '');

const summaryItems: SummaryStripItem[] = [
  { key: 'workspace', label: 'Workspace Scope', value: 'RLS Isolated', tone: 'success' },
  { key: 'telemetry', label: 'Measured Nodes', value: '--', tone: 'neutral' },
];

const columns: TableColumn[] = [
  { key: 'resource', label: 'Resource' },
  { key: 'status', label: 'Status' },
  { key: 'checked_at', label: 'Checked At', mono: true },
];
</script>

<template>
  <div class="view-container">
    <PageHeader :title="title" :description="description" />
    <CompactSummaryStrip :items="summaryItems" />
    <UnderlineTabs v-if="defaultTabs && defaultTabs.length > 0" v-model="activeTab" :tabs="defaultTabs" />
    <FilterToolbar v-model:search="search" search-placeholder="Search resources..." />
    <OperationalTable
      :columns="columns"
      :rows="[]"
      empty-title="Awaiting backend view integration"
      empty-description="This operational module is scaffolded cleanly on the T013 shell and primitives."
    />
  </div>
</template>
