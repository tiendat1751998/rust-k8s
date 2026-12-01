<script setup lang="ts">
import { computed } from 'vue';
import type { BackupPolicyDto } from '@/api/backups';
import FilterToolbar from '@/components/common/FilterToolbar.vue';
import OperationalTable, { type TableColumn } from '@/components/common/OperationalTable.vue';
import { backupDestLabel, backupDriverLabel } from '@/utils/format';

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
  { key: 'driver', label: 'Driver', mono: true },
  { key: 'secret_ref', label: 'Secret Ref', mono: true },
  { key: 'cron_expr', label: 'Cron (UTC)', mono: true },
  { key: 'retention', label: 'Retention', align: 'right', mono: true },
  { key: 'dest', label: 'Dest', mono: true },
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
      p.secret_ref.toLowerCase().includes(q) ||
      host.toLowerCase().includes(q)
    );
  });
});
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
      empty-title="No backup policies configured"
      empty-description="Define encrypted PostgreSQL or volume policies referencing env:VAR_NAME secrets."
      @retry="emit('retry')"
    >
      <template #empty-actions>
        <button v-if="isAdmin" type="button" class="btn btn-secondary btn-sm" @click="emit('create')">
          New Backup Policy
        </button>
      </template>

      <template #cell-name="{ row }">
        <div class="cell-col">
          <span class="font-semibold">{{ asPolicy(row).name }}</span>
          <span class="sub-copy font-mono">{{ asPolicy(row).target_path_or_db }}</span>
        </div>
      </template>
      <template #cell-node="{ row }">{{ hostNames.get(asPolicy(row).node_id) ?? asPolicy(row).node_id.slice(0, 8) }}</template>
      <template #cell-driver="{ row }">{{ backupDriverLabel(asPolicy(row).driver) }}</template>
      <template #cell-secret_ref="{ row }">
        <span class="badge badge-neutral font-mono">{{ asPolicy(row).secret_ref }}</span>
      </template>
      <template #cell-cron_expr="{ row }">{{ asPolicy(row).cron_expr }}</template>
      <template #cell-retention="{ row }">{{ asPolicy(row).retention_count }}</template>
      <template #cell-dest="{ row }">
        <div class="cell-col">
          <span>{{ backupDestLabel(asPolicy(row).dest_kind) }}</span>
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
          <span class="switch-thumb" />
        </button>
      </template>
      <template #cell-actions="{ row }">
        <div class="row-actions">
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
        <div class="sub-copy font-mono">{{ backupDriverLabel(asPolicy(row).driver) }} · {{ backupDestLabel(asPolicy(row).dest_kind) }} · {{ asPolicy(row).cron_expr }}</div>
        <div class="row-actions">
          <button v-if="isOperatorOrHigher" type="button" class="btn btn-secondary btn-xs" @click="emit('trigger', asPolicy(row))">
            Trigger Now
          </button>
          <button v-if="isAdmin" type="button" class="btn btn-secondary btn-xs" @click="emit('edit', asPolicy(row))">
            Edit
          </button>
        </div>
      </template>
    </OperationalTable>
  </div>
</template>

<style scoped>
.tab-stack { display: flex; flex-direction: column; gap: 12px; }
.cell-col { display: flex; flex-direction: column; gap: 2px; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.row-actions { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; }
.m-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.switch-btn {
  width: 36px; height: 20px; padding: 2px; border-radius: 999px;
  border: 1px solid var(--color-border-strong); background-color: var(--color-surface-inset);
  display: inline-flex; align-items: center; transition: background-color 0.14s ease, border-color 0.14s ease;
}
.switch-btn.is-on { background-color: var(--color-primary); border-color: var(--color-primary); justify-content: flex-end; }
.switch-thumb { width: 14px; height: 14px; border-radius: 50%; background-color: var(--color-primary-contrast); }
</style>
