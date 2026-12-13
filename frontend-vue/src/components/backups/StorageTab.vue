<script setup lang="ts">
import { computed } from 'vue';
import {
  formatBackupDestLabel,
  type BackupPolicyDto,
  type BackupStorageSummaryDto,
} from '@/api/backups';
import type { WorkspaceSettingsDto } from '@/api/settings';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { computeRatioPct, formatBytes, formatRelativeTime, formatUtcTimestamp } from '@/utils/format';

const props = withDefaults(
  defineProps<{
    policies: BackupPolicyDto[];
    settings: WorkspaceSettingsDto | null;
    summary?: BackupStorageSummaryDto | null;
    loading?: boolean;
    error?: string | null;
  }>(),
  {
    summary: null,
    loading: false,
    error: null,
  },
);

const emit = defineEmits<{
  retry: [];
}>();

const summaryStripItems = computed<SummaryStripItem[]>(() => {
  const s = props.summary;
  const failedCount = s?.failed_24h ?? null;
  const verifiedRatio = s && s.total_snapshots > 0 ? computeRatioPct(s.verified_count, s.total_snapshots) : undefined;
  return [
    {
      key: 'bytes',
      label: 'Vault Compressed',
      value: s ? formatBytes(s.total_bytes_compressed) : '--',
      tone: 'neutral',
      icon: 'database',
      ...(destinationRows.value.length > 0 ? { subtitle: `${destinationRows.value.length} target(s)` } : {}),
    },
    {
      key: 'snapshots',
      label: 'Active Snapshots',
      value: s ? s.total_snapshots : '--',
      tone: 'neutral',
      icon: 'layers',
    },
    {
      key: 'verified',
      label: 'Verified Snapshots',
      value: s ? s.verified_count : '--',
      tone: s && s.verified_count > 0 ? 'success' : 'neutral',
      icon: 'shield',
      ...(s && s.total_snapshots > 0 ? { subtitle: `${s.verified_count} / ${s.total_snapshots} verified` } : {}),
      ratioTone: 'emerald',
      ...(verifiedRatio !== undefined ? { ratio: verifiedRatio } : {}),
    },
    {
      key: 'failed',
      label: 'Failures (24h)',
      value: s ? s.failed_24h : '--',
      tone: failedCount !== null && failedCount > 0 ? 'danger' : 'neutral',
      pill: failedCount !== null && failedCount > 0,
      icon: 'alert-triangle',
      ...(failedCount && failedCount > 0 ? { subtitle: `${failedCount} failed` } : {}),
    },
    {
      key: 'last_verified',
      label: 'Last Verified',
      value: formatUtcTimestamp(s?.last_verified_at),
      tone: 'neutral',
      icon: 'check-circle',
      ...(s?.last_verified_at ? { subtitle: formatRelativeTime(s.last_verified_at) } : {}),
    },
  ];
});

const destColumns: TableColumn[] = [
  { key: 'dest_kind', label: 'Storage Target' },
  { key: 'bytes_compressed', label: 'Compressed Size', align: 'right', mono: true },
  { key: 'total_snapshots', label: 'Snapshots', align: 'right', mono: true },
  { key: 'verified_count', label: 'Verified', align: 'right', mono: true },
  { key: 'failed_24h', label: 'Failed (24h)', align: 'right', mono: true },
  { key: 'last_verified_at', label: 'Last Verified', mono: true },
];

const destinationRows = computed(() => {
  if (!props.summary || !Array.isArray(props.summary.destinations)) return [];
  return props.summary.destinations.map((d) => ({
    id: d.dest_kind,
    ...d,
  }));
});

const keyFingerprints = computed(() => {
  const list: { label: string; key: string; dest: string }[] = [];
  if (props.settings?.x25519_public_key) {
    list.push({
      label: 'Workspace Default Public Key',
      key: props.settings.x25519_public_key,
      dest: 'Workspace Policy Default',
    });
  }
  for (const p of props.policies) {
    list.push({
      label: `Policy: ${p.name}`,
      key: p.x25519_public_key,
      dest: `${formatBackupDestLabel(p.dest_kind)} (${p.dest_uri})`,
    });
  }
  return list;
});

function formatFingerprint(pubKey: string): string {
  return pubKey.length <= 24 ? pubKey : `${pubKey.slice(0, 16)}...${pubKey.slice(-12)}`;
}
</script>

<template>
  <div class="storage-stack">
    <CompactSummaryStrip :items="summaryStripItems" />

    <OperationalTable
      :columns="destColumns"
      :rows="(destinationRows as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      @retry="emit('retry')"
    >
      <template #empty>
        <EmptyState
          icon="hard-drive"
          title="Storage summary unmeasured"
          description="Storage metrics appear after backup runs complete."
        />
      </template>
      <template #cell-dest_kind="{ row }">
        <span class="font-semibold">{{ formatBackupDestLabel(String(row.dest_kind)) }}</span>
      </template>
      <template #cell-bytes_compressed="{ row }">
        {{ formatBytes(Number(row.bytes_compressed)) }}
      </template>
      <template #cell-failed_24h="{ row }">
        <span v-if="Number(row.failed_24h) > 0" class="badge badge-rose">{{ row.failed_24h }}</span>
        <span v-else>{{ row.failed_24h }}</span>
      </template>
      <template #cell-last_verified_at="{ row }">
        {{ formatUtcTimestamp((row.last_verified_at as string | null) ?? null) }}
      </template>
    </OperationalTable>

    <section class="card storage-card">
      <header class="card-head">
        <div class="card-title-group">
          <span class="card-icon-badge" aria-hidden="true"><BaseIcon name="key-round" :size="14" /></span>
          <h2 class="card-title">Configured X25519 Public Keys</h2>
        </div>
        <span class="badge badge-neutral">
          <BaseIcon name="key-round" :size="12" />
          <span>Private Keys Stay Offline</span>
        </span>
      </header>
      <EmptyState
        v-if="keyFingerprints.length === 0"
        compact
        icon="key-round"
        title="No X25519 public keys configured"
        description="Add a backup policy or workspace key in Settings."
      />
      <div v-else class="key-list">
        <div v-for="(item, idx) in keyFingerprints" :key="`${item.label}-${idx}`" class="key-row">
          <div class="key-meta">
            <div class="font-semibold">{{ item.label }}</div>
            <div class="sub-copy font-mono">{{ item.dest }}</div>
          </div>
          <div class="key-fp-wrap">
            <code class="font-mono key-fp">{{ formatFingerprint(item.key) }}</code>
            <CopyButton :value="item.key" size="xs" :aria-label="`Copy public key for ${item.label}`" />
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.storage-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.storage-card {
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  background-color: var(--surface-2);
  border-radius: var(--rounded-xl);
  box-shadow: var(--shadow-card-specular);
  min-width: 0;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--color-border-subtle);
}
.card-title-group { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.card-icon-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-tonal-subtle);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-secondary);
}
.card-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.key-list { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.key-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px;
  border-radius: var(--rounded-lg);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-xs);
  flex-wrap: wrap;
  min-width: 0;
}
.key-meta { min-width: 0; }
.sub-copy { font-size: 11px; color: var(--text-muted); overflow-wrap: anywhere; }
.key-fp-wrap { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.key-fp {
  padding: 4px 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-field);
  border: 1px solid var(--color-border-row);
  font-size: var(--text-caption);
  color: var(--text-primary);
}
</style>
