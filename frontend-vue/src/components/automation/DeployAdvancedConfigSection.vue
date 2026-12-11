<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import {
  DEFAULT_DEPLOY_HEALTHCHECK_PATH,
  DEPLOY_HEALTHCHECK_KIND,
  MAX_DEPLOY_CPU_MILLICORES,
  MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
  MAX_DEPLOY_MEMORY_MB,
  MAX_DEPLOY_VOLUME_BINDINGS,
  MIN_DEPLOY_CPU_MILLICORES,
  MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
  MIN_DEPLOY_MEMORY_MB,
  isDeployVolumeBindMount,
  type DeployVolumeBinding,
  type HealthcheckKind,
} from '@/api/deployApps';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  isDockerfile: boolean;
  allowBindMounts: boolean;
  disabled: boolean;
  healthcheckKind: HealthcheckKind;
  healthcheckPath: string;
  healthcheckTimeoutSecs: string | number;
  nginxAutoProxy: boolean;
  memoryMb: string | number;
  cpuMillicores: string | number;
  dockerNetwork: string;
  volumeBindings: DeployVolumeBinding[];
  allowExistingVolumes: boolean;
}>();

const emit = defineEmits<{
  'update:healthcheckKind': [val: HealthcheckKind];
  'update:healthcheckPath': [val: string];
  'update:healthcheckTimeoutSecs': [val: string | number];
  'update:nginxAutoProxy': [val: boolean];
  'update:memoryMb': [val: string | number];
  'update:cpuMillicores': [val: string | number];
  'update:dockerNetwork': [val: string];
  'update:volumeBindings': [val: DeployVolumeBinding[]];
  'update:allowExistingVolumes': [val: boolean];
}>();

const uid = useId();
const hcKindId = `dep-hck-${uid}`;
const hcPathId = `dep-hcp-${uid}`;
const hcTimeId = `dep-hct-${uid}`;
const memId = `dep-mem-${uid}`;
const cpuId = `dep-cpu-${uid}`;
const netId = `dep-net-${uid}`;

const localVolumes = ref<DeployVolumeBinding[]>(props.volumeBindings.map((v) => ({ ...v })));

watch(
  () => props.volumeBindings,
  (next) => {
    localVolumes.value = next.map((v) => ({ ...v }));
  },
);

const isHttpCheck = computed(() => props.healthcheckKind === DEPLOY_HEALTHCHECK_KIND.HTTP);
const hasBindSource = computed(() =>
  localVolumes.value.some((v) => isDeployVolumeBindMount(v.source)),
);

const summaryTags = computed(() => {
  const tags: string[] = [];
  if (props.nginxAutoProxy) tags.push('Blue-Green Nginx');
  tags.push(`HC: ${props.healthcheckKind.toUpperCase()}`);
  if (String(props.memoryMb ?? '').trim()) tags.push(`${props.memoryMb} MiB`);
  if (String(props.cpuMillicores ?? '').trim()) tags.push(`${props.cpuMillicores} mCPU`);
  if (props.dockerNetwork.trim()) tags.push(`net:${props.dockerNetwork.trim()}`);
  if (localVolumes.value.length > 0) tags.push(`${localVolumes.value.length} vol`);
  return tags;
});

function addVolumeRow(): void {
  if (props.disabled || localVolumes.value.length >= MAX_DEPLOY_VOLUME_BINDINGS) return;
  const next = [...localVolumes.value, { source: '', target: '', read_only: false }];
  localVolumes.value = next;
  emit('update:volumeBindings', next);
}

function removeVolumeRow(index: number): void {
  if (props.disabled) return;
  const next = localVolumes.value.filter((_, idx) => idx !== index);
  localVolumes.value = next;
  emit('update:volumeBindings', next);
}

function updateVolumeField(
  index: number,
  field: keyof DeployVolumeBinding,
  value: string | boolean,
): void {
  const next = localVolumes.value.map((item, idx) =>
    idx === index ? { ...item, [field]: value } : item,
  );
  localVolumes.value = next;
  emit('update:volumeBindings', next);
}
</script>

<template>
  <div class="adv-stack">
    <label class="switch-card">
      <div class="toggle-copy">
        <span class="toggle-title">
          Zero-Downtime Auto-Proxy (Blue-Green Nginx)
          <span class="badge badge-sky">Zero-Downtime</span>
        </span>
        <span class="toggle-sub">
          Provisions a managed Nginx reverse proxy for Public Domain and switches traffic atomically between BLUE/GREEN slots after readiness checks pass.
        </span>
      </div>
      <input
        :checked="nginxAutoProxy"
        type="checkbox"
        class="ui-switch"
        data-testid="deploy-nginx-auto-proxy-toggle"
        :disabled="disabled"
        @change="emit('update:nginxAutoProxy', ($event.target as HTMLInputElement).checked)"
      />
    </label>

    <details class="disclosure-card" open data-testid="deploy-healthcheck-section">
      <summary class="disclosure-summary">
        <span class="summary-title">Readiness Healthcheck &amp; Resource Limits</span>
        <span class="summary-pills font-mono">
          <span v-for="tag in summaryTags" :key="tag" class="badge badge-neutral">{{ tag }}</span>
        </span>
      </summary>

      <div class="disclosure-body">
        <div class="form-grid-3">
          <div class="field-group">
            <label :for="hcKindId" class="field-label">Healthcheck Strategy</label>
            <select
              :id="hcKindId"
              :value="healthcheckKind"
              class="select select-sm"
              data-testid="deploy-hc-kind-select"
              :disabled="disabled"
              @change="emit('update:healthcheckKind', ($event.target as HTMLSelectElement).value as HealthcheckKind)"
            >
              <option :value="DEPLOY_HEALTHCHECK_KIND.TCP">TCP Port Probe (Default)</option>
              <option :value="DEPLOY_HEALTHCHECK_KIND.HTTP">HTTP 2xx/3xx Endpoint</option>
              <option :value="DEPLOY_HEALTHCHECK_KIND.CONTAINER">Container Running State</option>
            </select>
          </div>
          <div class="field-group">
            <label :for="hcPathId" class="field-label">HTTP Probe Path</label>
            <input
              :id="hcPathId"
              :value="healthcheckPath"
              type="text"
              class="input input-sm font-mono"
              :placeholder="DEFAULT_DEPLOY_HEALTHCHECK_PATH"
              data-testid="deploy-hc-path-input"
              :disabled="disabled || !isHttpCheck"
              @input="emit('update:healthcheckPath', ($event.target as HTMLInputElement).value)"
            />
          </div>
          <div class="field-group">
            <label :for="hcTimeId" class="field-label">
              Timeout ({{ MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS }}–{{ MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS }}s)
            </label>
            <input
              :id="hcTimeId"
              :value="healthcheckTimeoutSecs"
              type="number"
              :min="MIN_DEPLOY_HEALTHCHECK_TIMEOUT_SECS"
              :max="MAX_DEPLOY_HEALTHCHECK_TIMEOUT_SECS"
              class="input input-sm font-mono"
              data-testid="deploy-hc-timeout-input"
              :disabled="disabled"
              @input="emit('update:healthcheckTimeoutSecs', ($event.target as HTMLInputElement).value)"
            />
          </div>
        </div>

        <div class="form-grid-3">
          <div class="field-group">
            <label :for="memId" class="field-label">
              Memory Limit (MiB, {{ MIN_DEPLOY_MEMORY_MB }}–{{ MAX_DEPLOY_MEMORY_MB }})
            </label>
            <input
              :id="memId"
              :value="memoryMb"
              type="number"
              :min="MIN_DEPLOY_MEMORY_MB"
              :max="MAX_DEPLOY_MEMORY_MB"
              class="input input-sm font-mono"
              placeholder="Optional (e.g. 512)"
              data-testid="deploy-memory-mb-input"
              :disabled="disabled"
              @input="emit('update:memoryMb', ($event.target as HTMLInputElement).value)"
            />
          </div>
          <div class="field-group">
            <label :for="cpuId" class="field-label">
              CPU Limit (mCPU, {{ MIN_DEPLOY_CPU_MILLICORES }}–{{ MAX_DEPLOY_CPU_MILLICORES }})
            </label>
            <input
              :id="cpuId"
              :value="cpuMillicores"
              type="number"
              :min="MIN_DEPLOY_CPU_MILLICORES"
              :max="MAX_DEPLOY_CPU_MILLICORES"
              class="input input-sm font-mono"
              placeholder="Optional (1000 = 1 vCPU)"
              data-testid="deploy-cpu-mcores-input"
              :disabled="disabled"
              @input="emit('update:cpuMillicores', ($event.target as HTMLInputElement).value)"
            />
          </div>
          <div class="field-group">
            <label :for="netId" class="field-label">Docker Network (Optional)</label>
            <input
              :id="netId"
              :value="dockerNetwork"
              type="text"
              class="input input-sm font-mono"
              placeholder="bridge or app-net"
              data-testid="deploy-docker-network-input"
              :disabled="disabled"
              @input="emit('update:dockerNetwork', ($event.target as HTMLInputElement).value)"
            />
          </div>
        </div>
      </div>
    </details>

    <details
      v-if="isDockerfile"
      class="disclosure-card"
      :open="localVolumes.length > 0 || allowExistingVolumes"
      data-testid="deploy-volumes-section"
    >
      <summary class="disclosure-summary">
        <span class="summary-title">Persistent Volume Bindings ({{ localVolumes.length }})</span>
        <span class="sub-copy font-mono">Named Docker volumes or confined host bind mounts</span>
      </summary>

      <div class="disclosure-body">
        <div class="vol-head">
          <span class="sub-copy">
            Attach persistent named volumes (e.g. <code>app-data</code> -&gt; <code>/data</code>) or host paths inside agent-allowed roots.
          </span>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            data-testid="deploy-add-volume-btn"
            :disabled="disabled || localVolumes.length >= MAX_DEPLOY_VOLUME_BINDINGS"
            @click="addVolumeRow"
          >
            <BaseIcon name="plus" :size="12" /><span>Add Volume</span>
          </button>
        </div>

        <div v-for="(vol, idx) in localVolumes" :key="idx" class="vol-row">
          <input
            :value="vol.source"
            type="text"
            class="input input-sm font-mono"
            placeholder="Source volume or /var/lib/..."
            :aria-label="`Volume ${idx + 1} source`"
            :data-testid="`deploy-vol-source-${idx}`"
            :disabled="disabled"
            @input="updateVolumeField(idx, 'source', ($event.target as HTMLInputElement).value)"
          />
          <input
            :value="vol.target"
            type="text"
            class="input input-sm font-mono"
            placeholder="/app/data"
            :aria-label="`Volume ${idx + 1} container target`"
            :data-testid="`deploy-vol-target-${idx}`"
            :disabled="disabled"
            @input="updateVolumeField(idx, 'target', ($event.target as HTMLInputElement).value)"
          />
          <label class="ro-check">
            <input
              :checked="vol.read_only"
              type="checkbox"
              :data-testid="`deploy-vol-ro-${idx}`"
              :disabled="disabled"
              @change="updateVolumeField(idx, 'read_only', ($event.target as HTMLInputElement).checked)"
            />
            <span>RO</span>
          </label>
          <button
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            :aria-label="`Remove volume ${idx + 1}`"
            :disabled="disabled"
            @click="removeVolumeRow(idx)"
          >
            <BaseIcon name="trash" :size="13" />
          </button>
        </div>

        <p v-if="hasBindSource && !allowBindMounts" class="bind-hint" role="status">
          Host path bind mounts require enabling "Allow Host Bind Mounts (Admin-Only)" below.
        </p>

        <label class="switch-card">
          <div class="toggle-copy">
            <span class="toggle-title">
              Allow Pre-Existing Named Volumes
              <span class="badge badge-amber">Security Hint</span>
            </span>
            <span class="toggle-sub">
              Permits attaching existing Docker named volumes not originally created by this app. Enable only for trusted data volumes you intentionally share across deploys.
            </span>
          </div>
          <input
            :checked="allowExistingVolumes"
            type="checkbox"
            class="ui-switch"
            data-testid="deploy-allow-existing-volumes-checkbox"
            :disabled="disabled"
            @change="emit('update:allowExistingVolumes', ($event.target as HTMLInputElement).checked)"
          />
        </label>
      </div>
    </details>
  </div>
</template>

<style scoped>
.adv-stack { display: flex; flex-direction: column; gap: 10px; }
.toggle-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.toggle-title { display: inline-flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.toggle-sub, .sub-copy { font-size: 11px; color: var(--text-muted); }
.disclosure-card { border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--surface-1); overflow: hidden; }
.disclosure-summary { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; padding: 10px 12px; cursor: pointer; user-select: none; list-style: none; }
.disclosure-summary::-webkit-details-marker { display: none; }
.summary-title { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.summary-pills { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.disclosure-body { display: flex; flex-direction: column; gap: 10px; padding: 10px 12px 12px; border-top: 1px solid var(--color-border-subtle); }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.vol-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.vol-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto auto; gap: 8px; align-items: center; }
.ro-check { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--text-secondary); cursor: pointer; white-space: nowrap; }
.bind-hint { margin: 0; font-size: 11px; color: var(--color-status-warning); }
@media (max-width: 767.98px) {
  .form-grid-3 { grid-template-columns: 1fr; }
  .vol-row { grid-template-columns: 1fr; }
}
</style>
