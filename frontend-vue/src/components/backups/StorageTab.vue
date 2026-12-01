<script setup lang="ts">
import { computed } from 'vue';
import type { BackupPolicyDto, BackupStorageSummaryDto } from '@/api/backups';
import type { WorkspaceSettingsDto } from '@/api/settings';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CompactSummaryStrip, { type SummaryStripItem } from '@/components/common/CompactSummaryStrip.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { backupDestLabel, formatBytes, formatUtcTimestamp } from '@/utils/format';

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
  return [
    {
      key: 'bytes',
      label: 'Vault Compressed',
      value: s ? formatBytes(s.total_bytes_compressed) : '--',
      tone: 'neutral',
    },
    {
      key: 'snapshots',
      label: 'Active Snapshots',
      value: s ? s.total_snapshots : '--',
      tone: 'neutral',
    },
    {
      key: 'verified',
      label: 'Verified Snapshots',
      value: s ? s.verified_count : '--',
      tone: s && s.verified_count > 0 ? 'success' : 'neutral',
    },
    {
      key: 'failed',
      label: 'Failures (24h)',
      value: s ? s.failed_24h : '--',
      tone: failedCount !== null && failedCount > 0 ? 'danger' : 'neutral',
      pill: failedCount !== null && failedCount > 0,
    },
    {
      key: 'last_verified',
      label: 'Last Verified',
      value: formatUtcTimestamp(s?.last_verified_at),
      tone: 'neutral',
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
      dest: `${backupDestLabel(p.dest_kind)} (${p.dest_uri})`,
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
      empty-title="Storage summary unmeasured"
      empty-description="Storage metrics populate once backup policies and snapshots are recorded for this workspace."
      @retry="emit('retry')"
    >
      <template #cell-dest_kind="{ row }">
        <span class="font-semibold">{{ backupDestLabel(String(row.dest_kind)) }}</span>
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

    <div class="storage-grid">
      <section class="card storage-card">
        <header class="card-head">
          <h2 class="card-title">Edge-Node Write-Only S3 Posture</h2>
          <StatusDot status="online" label="Write-Only IAM" />
        </header>
        <p class="card-desc">
          Edge agents stream <code>zstd + X25519 + AES-256-GCM</code> <code>K8SBK1</code> chunks directly to S3 WORM using write-only IAM credentials (<code>s3:PutObject</code>, <code>s3:AbortMultipartUpload</code>, <code>s3:ListBucketMultipartUploads</code>) with explicit <code>Deny</code> on <code>GetObject</code>, <code>Delete*</code>, and <code>PutObjectRetention</code>.
        </p>
      </section>

      <section class="card storage-card">
        <header class="card-head">
          <h2 class="card-title">Control-Plane Read-Only S3 Auditor</h2>
          <StatusDot status="online" label="Verify Auditor" />
        </header>
        <p class="card-desc">
          The control plane never stores decryption keys and holds a separate Read-Only S3 Auditor role (<code>s3:HeadObject</code>, range <code>s3:GetObject</code> 0..255 for header checks, streaming SHA-256 digest verification, and short-lived pre-signed GET URLs for recovery).
        </p>
      </section>

      <section class="card storage-card full-span">
        <header class="card-head">
          <h2 class="card-title">Configured X25519 Public Keys</h2>
          <span class="badge badge-neutral">
            <BaseIcon name="key-round" :size="12" />
            <span>Private Keys Stay Offline</span>
          </span>
        </header>
        <p v-if="keyFingerprints.length === 0" class="card-desc">
          No X25519 public keys configured yet. Add a policy or set a workspace default key in Settings.
        </p>
        <div v-else class="key-list">
          <div v-for="(item, idx) in keyFingerprints" :key="`${item.label}-${idx}`" class="key-row">
            <div>
              <div class="font-semibold">{{ item.label }}</div>
              <div class="sub-copy font-mono">{{ item.dest }}</div>
            </div>
            <code class="font-mono key-fp">{{ formatFingerprint(item.key) }}</code>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.storage-stack { display: flex; flex-direction: column; gap: 14px; }
.storage-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.storage-card { padding: 16px; display: flex; flex-direction: column; gap: 10px; }
.full-span { grid-column: 1 / -1; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; }
.card-desc { font-size: var(--text-body-sm); color: var(--text-secondary); }
.key-list { display: flex; flex-direction: column; gap: 8px; }
.key-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.key-fp { font-size: var(--text-caption); color: var(--text-primary); }
@media (max-width: 767.98px) {
  .storage-grid { grid-template-columns: 1fr; }
}
</style>
