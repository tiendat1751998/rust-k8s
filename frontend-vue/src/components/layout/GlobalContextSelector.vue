<script setup lang="ts">
import { useAuthStore } from '@/stores/authStore';
import { useAppStore } from '@/stores/appStore';

const auth = useAuthStore();
const app = useAppStore();

function onWorkspaceChange(event: Event): void {
  auth.setWorkspaceId((event.target as HTMLSelectElement).value);
}

function onClusterChange(event: Event): void {
  app.selectedClusterId = (event.target as HTMLSelectElement).value;
}

function onNamespaceChange(event: Event): void {
  app.selectedNamespace = (event.target as HTMLSelectElement).value;
}
</script>

<template>
  <div class="context-selector" aria-label="Operational Scope">
    <label for="hud-workspace-select" class="sr-only">Workspace</label>
    <select
      id="hud-workspace-select"
      :value="auth.workspaceId"
      class="select select-sm context-pill font-mono"
      aria-label="Workspace selector"
      @change="onWorkspaceChange"
    >
      <option
        v-for="ws in auth.availableWorkspaces"
        :key="ws.id"
        :value="ws.id"
      >
        ws: {{ ws.name }}
      </option>
    </select>

    <label for="hud-cluster-select" class="sr-only">Cluster</label>
    <select
      id="hud-cluster-select"
      :value="app.selectedClusterId"
      class="select select-sm context-pill font-mono"
      aria-label="Cluster selector"
      @change="onClusterChange"
    >
      <option value="all">cluster: all</option>
      <option v-for="c in app.availableClusters" :key="c.id" :value="c.id">
        cluster: {{ c.name }}
      </option>
    </select>

    <label for="hud-namespace-select" class="sr-only">Namespace</label>
    <select
      id="hud-namespace-select"
      :value="app.selectedNamespace"
      class="select select-sm context-pill namespace-pill font-mono"
      aria-label="Namespace selector"
      @change="onNamespaceChange"
    >
      <option value="all">ns: all</option>
      <option v-for="ns in app.availableNamespaces" :key="ns" :value="ns">
        ns: {{ ns }}
      </option>
    </select>
  </div>
</template>

<style scoped>
.context-selector {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.context-pill {
  width: auto;
  max-width: 150px;
}

@media (max-width: 1023.98px) {
  .context-selector {
    gap: 4px;
    min-width: 0;
  }

  .context-pill {
    max-width: 112px;
    min-width: 0;
    padding: 0 6px;
    text-overflow: ellipsis;
  }
}

@media (max-width: 767.98px) {
  .context-selector {
    display: none;
  }
}
</style>
