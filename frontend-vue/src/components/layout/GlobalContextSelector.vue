<script setup lang="ts">
import { computed } from 'vue';
import { useAppStore } from '@/stores/appStore';

const app = useAppStore();

const hasClusters = computed(() => app.availableClusters.length > 0);

const clusterOptions = computed(() => [
  { id: 'all', label: 'cluster: all' },
  ...app.availableClusters.map((c) => ({
    id: c.id,
    label: `cluster: ${c.name}`,
  })),
]);

const namespaceOptions = computed(() => [
  { id: 'all', label: 'ns: all' },
  ...app.availableNamespaces.map((ns) => ({
    id: ns,
    label: `ns: ${ns}`,
  })),
]);

function onClusterChange(nextId: unknown): void {
  if (typeof nextId === 'string' && nextId.trim()) {
    app.selectedClusterId = nextId;
  }
}

function onNamespaceChange(nextNs: unknown): void {
  if (typeof nextNs === 'string' && nextNs.trim()) {
    app.selectedNamespace = nextNs;
  }
}
</script>

<template>
  <div v-if="hasClusters" class="context-selector" aria-label="Operational Scope">
    <USelectMenu
      id="hud-cluster-select"
      :model-value="app.selectedClusterId"
      :items="clusterOptions"
      value-key="id"
      label-key="label"
      :search-input="app.availableClusters.length > 5"
      size="xs"
      color="neutral"
      variant="outline"
      aria-label="Cluster selector"
      class="context-pill font-mono text-xs"
      :ui="{
        base: 'h-8 min-h-8 max-w-[165px] justify-between rounded-lg bg-[var(--bg-btn-tonal)] border border-transparent text-[var(--text-primary)] hover:bg-[var(--bg-btn-tonal-hover)] hover:border-[var(--color-border-subtle)]',
        content:
          'z-[60] min-w-[180px] rounded-xl bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-drawer)]',
      }"
      @update:model-value="onClusterChange"
    />

    <USelectMenu
      id="hud-namespace-select"
      :model-value="app.selectedNamespace"
      :items="namespaceOptions"
      value-key="id"
      label-key="label"
      :search-input="app.availableNamespaces.length > 5"
      size="xs"
      color="neutral"
      variant="outline"
      aria-label="Namespace selector"
      class="context-pill namespace-pill font-mono text-xs"
      :ui="{
        base: 'h-8 min-h-8 max-w-[155px] justify-between rounded-lg bg-[var(--bg-btn-tonal)] border border-transparent text-[var(--text-primary)] hover:bg-[var(--bg-btn-tonal-hover)] hover:border-[var(--color-border-subtle)]',
        content:
          'z-[60] min-w-[180px] rounded-xl bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] shadow-[var(--shadow-drawer)]',
      }"
      @update:model-value="onNamespaceChange"
    />
  </div>
</template>

<style scoped>
.context-selector {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.context-pill {
  width: auto;
  max-width: 165px;
}

@media (max-width: 1023.98px) {
  .context-selector {
    gap: 8px;
    min-width: 0;
  }

  .context-pill {
    max-width: 118px;
    min-width: 0;
  }
}

@media (max-width: 767.98px) {
  .context-selector {
    display: none;
  }
}
</style>
