<script setup lang="ts">
import { computed } from 'vue';
import {
  formatBackupDestLabel,
  formatBackupDriverLabel,
  type BackupPolicyDto,
} from '@/api/backups';
import EmptyState from '@/components/common/EmptyState.vue';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';

const props = defineProps<{
  policies: BackupPolicyDto[];
  hostNames: Map<string, string>;
  loading: boolean;
  error: string | null;
  busyPolicyId: string | null;
  isAdmin: boolean;
  isOperatorOrHigher: boolean;
  search: string;
}>();

const emit = defineEmits<{
  'update:search': [value: string];
  create: [];
  edit: [policy: BackupPolicyDto];
  delete: [policy: BackupPolicyDto];
  trigger: [policy: BackupPolicyDto];
  'toggle-enabled': [policy: BackupPolicyDto];
  retry: [];
}>();

const asPolicy = (row: Record<string, unknown>): BackupPolicyDto => row as unknown as BackupPolicyDto;

const columns: TableColumn[] = [
  { key: 'name', label: 'Policy Name' },
  { key: 'node', label: 'Target Node', mono: true },
  { key: 'driver', label: 'Driver' },
  { key: 'secret_ref', label: 'Secret Ref', mono: true },
  { key: 'cron_expr', label: 'Schedule & Retention', mono: true },
  { key: 'dest', label: 'Dest' },
  { key: 'enabled', label: 'Enabled' },
  { key: 'actions', label: 'Actions', align: 'right' },
];

const filteredPolicies = computed(() => {
  const q = props.search.trim().toLowerCase();
  return props.policies.filter((p) => {
    if (!q) return true;
    const host = props.hostNames.get(p.node_id) ?? p.node_id;
    return (
      p.name.toLowerCase().includes(q) ||
      p.target_path_or_db.toLowerCase().includes(q) ||
      p.secret_ref.toLowerCase().includes(q) ||
      formatBackupDriverLabel(p.driver).toLowerCase().includes(q) ||
      host.toLowerCase().includes(q)
    );
  });
});

function formatGfsSummary(pol: BackupPolicyDto): string {
  const gfs = pol.retention_policy;
  const parts: string[] = [`${pol.retention_count} base`];
  if (gfs?.daily) parts.push(`${gfs.daily}D`);
  if (gfs?.weekly) parts.push(`${gfs.weekly}W`);
  if (gfs?.monthly) parts.push(`${gfs.monthly}M`);
  return parts.join(' · ');
}

function driverMetaTags(pol: BackupPolicyDto): string {
  const parts: string[] = [];
  if (pol.driver_options?.prefer_replica) parts.push('Replica');
  if (pol.driver_options?.mongo_oplog) parts.push('Oplog');
  if (pol.driver_options?.mysql_gtid_purged_off) parts.push('GTID Off');
  if (pol.docker_volume_name || pol.driver_options?.docker_volume_name) {
    parts.push(`Vol: ${pol.docker_volume_name ?? pol.driver_options?.docker_volume_name}`);
  }
  if (pol.auto_verify ?? true) parts.push('Auto-Verify');
  if (pol.bwlimit_kbps) parts.push(`${pol.bwlimit_kbps} kbps`);
  return parts.join(' · ');
}
</script>

<template>
  <div class="tab-stack">
    <FilterToolbar
      :search="search"
      search-placeholder="Search backup policies..."
      @update:search="emit('update:search', $event)"
    />

    <OperationalTable
      :columns="columns"
      :rows="(filteredPolicies as unknown as Record<string, unknown>[])"
      :loading="loading"
      :error="error"
      @retry="emit('retry')"
    >
      <template #empty>
        <EmptyState
          icon="shield"
          title="No backup policies configured"
          description="Create encrypted backup policies using Zero-SSH Vault secrets (vault:*) and X25519 recipient keys."
        >
          <template v-if="isAdmin" #actions>
            <button type="button" class="btn btn-secondary btn-sm" @click="emit('create')">
              New Backup Policy
            </button>
          </template>
        </EmptyState>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asPolicy(row).name }}</span>
          <span class="sub-copy font-mono">{{ asPolicy(row).target_path_or_db }}</span>
        </div>
      </template>
      <template #cell-node="{ row }">{{ hostNames.get(asPolicy(row).node_id) ?? asPolicy(row).node_id.slice(0, 8) }}</template>
      <template #cell-driver="{ row }">
        <div class="cell-col">
          <span>{{ formatBackupDriverLabel(asPolicy(row).driver) }}</span>
          <span v-if="driverMetaTags(asPolicy(row))" class="sub-copy">{{ driverMetaTags(asPolicy(row)) }}</span>
        </div>
      </template>
      <template #cell-secret_ref="{ row }">
        <span class="badge badge-neutral font-mono">{{ asPolicy(row).secret_ref }}</span>
      </template>
      <template #cell-cron_expr="{ row }">
        <div class="cell-col">
          <span>{{ asPolicy(row).cron_expr }}</span>
          <span class="sub-copy">{{ formatGfsSummary(asPolicy(row)) }}</span>
        </div>
      </template>
      <template #cell-dest="{ row }">
        <div class="cell-col">
          <span>{{ formatBackupDestLabel(asPolicy(row).dest_kind) }}</span>
          <span class="sub-copy">{{ asPolicy(row).dest_uri }}</span>
        </div>
      </template>
      <template #cell-enabled="{ row }">
        <button
          type="button"
          role="switch"
          class="switch-btn"
          :class="{ 'is-on': asPolicy(row).enabled }"
          :aria-checked="asPolicy(row).enabled"
          :aria-label="`Toggle ${asPolicy(row).name}`"
          :disabled="!isAdmin || busyPolicyId === asPolicy(row).id"
          @click="emit('toggle-enabled', asPolicy(row))"
        >
          <span class="switch-track"><span class="switch-thumb" /></span>
        </button>
      </template>
      <template #cell-actions="{ row }">
        <div class="row-actions mobile-actions">
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyPolicyId === asPolicy(row).id"
            @click="emit('trigger', asPolicy(row))"
          >
            Trigger Now
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-secondary btn-xs"
            @click="emit('edit', asPolicy(row))"
          >
            Edit
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyPolicyId === asPolicy(row).id"
            @click="emit('delete', asPolicy(row))"
          >
            Delete
          </button>
        </div>
      </template>
      <template #mobile-card="{ row }">
        <div class="m-head">
          <span class="font-semibold">{{ asPolicy(row).name }}</span>
          <span class="badge badge-neutral font-mono">{{ asPolicy(row).secret_ref }}</span>
        </div>
        <div class="sub-copy font-mono">
          {{ formatBackupDriverLabel(asPolicy(row).driver) }} · {{ formatBackupDestLabel(asPolicy(row).dest_kind) }} · {{ asPolicy(row).cron_expr }}
        </div>
        <div class="sub-copy font-mono">{{ asPolicy(row).target_path_or_db }} · {{ formatGfsSummary(asPolicy(row)) }}</div>
        <div class="row-actions mobile-actions">
          <button
            v-if="isOperatorOrHigher"
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="busyPolicyId === asPolicy(row).id"
            @click="emit('trigger', asPolicy(row))"
          >
            Trigger Now
          </button>
          <button v-if="isAdmin" type="button" class="btn btn-secondary btn-xs" @click="emit('edit', asPolicy(row))">
            Edit
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-danger btn-xs"
            :disabled="busyPolicyId === asPolicy(row).id"
            @click="emit('delete', asPolicy(row))"
          >
            Delete
          </button>
        </div>
      </template>
    </OperationalTable>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; }
.cell-col { display: flex; flex-direction: column; gap: 4px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.mobile-actions { justify-content: flex-start; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.switch-btn {
  min-width: 36px; min-height: 24px; padding: 2px 0; border: 0; border-radius: 999px;
  background: transparent; display: inline-flex; align-items: center; justify-content: center;
}
.switch-btn:focus-visible { outline: var(--focus-ring-width) solid var(--focus-ring); outline-offset: 1px; }
.switch-btn:disabled { opacity: 0.55; cursor: not-allowed; }
.switch-track {
  width: 36px; height: 20px; padding: 2px; border-radius: 999px;
  border: 1px solid var(--color-border-strong); background-color: var(--bg-field);
  display: inline-flex; align-items: center; transition: background-color 0.14s ease, border-color 0.14s ease;
}
.switch-btn.is-on .switch-track { background-color: var(--color-primary); border-color: var(--color-primary); justify-content: flex-end; }
.switch-thumb { width: 14px; height: 14px; border-radius: 50%; background-color: var(--color-primary-contrast); box-shadow: var(--shadow-xs); }
@media (max-width: 767.98px) {
  .switch-btn { min-width: 44px; min-height: 44px; }
}
</style>
