<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import type { AlertSeverity } from '@/api/alerts';
import {
  ALLOWED_PLAYBOOK_COMMANDS,
  DEFAULT_COOLDOWN_SECS,
  MAX_COOLDOWN_SECS,
  MIN_COOLDOWN_SECS,
  createPlaybook,
  updatePlaybook,
  type PlaybookCommand,
  type PlaybookCommandKind,
  type PlaybookDto,
  type PlaybookTriggerFilter,
  type PlaybookTriggerKind,
} from '@/api/automation';
import { validateCronFiveFields, type BackupPolicyDto } from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { playbookCommandLabel } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  playbook: PlaybookDto | null;
  hosts: HostSummaryDto[];
  policies: BackupPolicyDto[];
}>();

const emit = defineEmits<{
  close: [];
  saved: [];
}>();

const nameId = `pb-name-${useId()}`;
const trigKindId = `pb-tk-${useId()}`;
const cooldownId = `pb-cd-${useId()}`;
const cronId = `pb-cron-${useId()}`;
const sevId = `pb-sev-${useId()}`;
const fNodeId = `pb-fnode-${useId()}`;
const cmdKindId = `pb-cmd-${useId()}`;
const cmdNodeId = `pb-cnode-${useId()}`;
const containerIdInput = `pb-ctr-${useId()}`;
const serviceIdInput = `pb-svc-${useId()}`;
const replicasIdInput = `pb-rep-${useId()}`;
const policyIdInput = `pb-pol-${useId()}`;
const unitIdInput = `pb-unit-${useId()}`;
const linesIdInput = `pb-lines-${useId()}`;

const name = ref('');
const triggerKind = ref<PlaybookTriggerKind>('incident');
const cooldownSecs = ref(String(DEFAULT_COOLDOWN_SECS));
const filterSeverity = ref<'' | AlertSeverity>('');
const filterNodeId = ref('');
const cronExpr = ref('*/15 * * * *');
const commandKind = ref<PlaybookCommandKind>('restart_container');
const cmdNodeIdVal = ref('');
const containerId = ref('');
const serviceId = ref('');
const replicas = ref('1');
const policyIdVal = ref('');
const journalUnit = ref('docker.service');
const journalLines = ref('50');
const preApproved = ref(false);
const enabled = ref(true);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

watch(
  () => [props.open, props.playbook] as const,
  ([isOpen, pb]) => {
    if (!isOpen) return;
    errorMessage.value = null;
    const defaultHost = props.hosts[0]?.id ?? '';
    const defaultPolicy = props.policies[0]?.id ?? '';
    if (!pb) {
      name.value = '';
      triggerKind.value = 'incident';
      cooldownSecs.value = String(DEFAULT_COOLDOWN_SECS);
      filterSeverity.value = 'critical';
      filterNodeId.value = '';
      cronExpr.value = '*/15 * * * *';
      commandKind.value = 'restart_container';
      cmdNodeIdVal.value = defaultHost;
      containerId.value = '';
      serviceId.value = '';
      replicas.value = '1';
      policyIdVal.value = defaultPolicy;
      journalUnit.value = 'docker.service';
      journalLines.value = '50';
      preApproved.value = false;
      enabled.value = true;
      return;
    }

    name.value = pb.name;
    triggerKind.value = pb.trigger_kind;
    cooldownSecs.value = String(pb.trigger_filter?.cooldown_secs ?? DEFAULT_COOLDOWN_SECS);
    filterSeverity.value = pb.trigger_filter?.severity ?? '';
    filterNodeId.value = pb.trigger_filter?.node_id ?? '';
    cronExpr.value = pb.trigger_filter?.cron_expr ?? '*/15 * * * *';
    preApproved.value = pb.pre_approved;
    enabled.value = pb.enabled;

    const cmd = pb.compiled_command;
    commandKind.value = cmd.kind;
    cmdNodeIdVal.value = 'node_id' in cmd ? cmd.node_id : defaultHost;
    containerId.value = cmd.kind === 'restart_container' ? cmd.container_id : '';
    serviceId.value = cmd.kind === 'scale_swarm_service' ? cmd.service_id : '';
    replicas.value = cmd.kind === 'scale_swarm_service' ? String(cmd.replicas) : '1';
    policyIdVal.value = cmd.kind === 'run_backup' ? cmd.policy_id : defaultPolicy;
    journalUnit.value = cmd.kind === 'read_journal' ? cmd.unit : 'docker.service';
    journalLines.value = cmd.kind === 'read_journal' ? String(cmd.lines) : '50';
  },
  { immediate: true },
);

const validationError = computed(() => {
  if (!name.value.trim()) return 'Playbook name is required.';
  const cd = Number(cooldownSecs.value);
  if (!Number.isInteger(cd) || cd < MIN_COOLDOWN_SECS || cd > MAX_COOLDOWN_SECS) {
    return `Cooldown must be an integer between ${MIN_COOLDOWN_SECS} and ${MAX_COOLDOWN_SECS} seconds.`;
  }
  if (triggerKind.value === 'cron') {
    const cronErr = validateCronFiveFields(cronExpr.value);
    if (cronErr) return cronErr;
  }
  if (commandKind.value !== 'run_backup' && !cmdNodeIdVal.value) return 'Target node is required for this command.';
  if (commandKind.value === 'restart_container' && !containerId.value.trim()) return 'Container ID or name is required.';
  if (commandKind.value === 'scale_swarm_service') {
    if (!serviceId.value.trim()) return 'Swarm service ID or name is required.';
    const rep = Number(replicas.value);
    if (!Number.isInteger(rep) || rep < 0 || rep > 500) return 'Swarm service replicas must be 0..=500.';
  }
  if (commandKind.value === 'run_backup' && !policyIdVal.value.trim()) return 'Backup policy ID is required.';
  if (commandKind.value === 'read_journal') {
    if (!journalUnit.value.trim()) return 'Systemd unit name is required.';
    const ln = Number(journalLines.value);
    if (!Number.isInteger(ln) || ln < 1 || ln > 200) return 'Journal lines must be 1..=200.';
  }
  return null;
});

function buildCommand(): PlaybookCommand {
  switch (commandKind.value) {
    case 'restart_container':
      return { kind: 'restart_container', node_id: cmdNodeIdVal.value, container_id: containerId.value.trim() };
    case 'scale_swarm_service':
      return { kind: 'scale_swarm_service', node_id: cmdNodeIdVal.value, service_id: serviceId.value.trim(), replicas: Number(replicas.value) };
    case 'run_backup':
      return { kind: 'run_backup', policy_id: policyIdVal.value.trim() };
    case 'inspect_host':
      return { kind: 'inspect_host', node_id: cmdNodeIdVal.value };
    case 'read_journal':
      return { kind: 'read_journal', node_id: cmdNodeIdVal.value, unit: journalUnit.value.trim(), lines: Number(journalLines.value) };
  }
}

async function submitPlaybook(): Promise<void> {
  if (validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;

  const filter: PlaybookTriggerFilter = { cooldown_secs: Number(cooldownSecs.value) };
  if (triggerKind.value === 'cron') {
    filter.cron_expr = cronExpr.value.trim();
  } else {
    if (triggerKind.value === 'incident' && filterSeverity.value) filter.severity = filterSeverity.value;
    if (filterNodeId.value) filter.node_id = filterNodeId.value;
  }

  const payload = {
    name: name.value.trim(),
    trigger_kind: triggerKind.value,
    trigger_filter: filter,
    compiled_command: buildCommand(),
    pre_approved: preApproved.value,
    enabled: enabled.value,
  };

  try {
    if (props.playbook) {
      await updatePlaybook(props.playbook.id, payload);
    } else {
      await createPlaybook(payload);
    }
    emit('saved');
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save playbook.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="playbook ? 'Edit Typed Playbook' : 'New Typed Playbook'"
    subtitle="Closed AgentCommand allowlist — arbitrary shell scripts are prohibited"
    @close="emit('close')"
  >
    <div v-if="errorMessage" class="alert-banner drawer-alert" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <form id="playbook-editor-form" class="pb-form" @submit.prevent="submitPlaybook">
      <div class="field-group">
        <label :for="nameId" class="field-label">Playbook Name</label>
        <input :id="nameId" v-model="name" type="text" class="input" maxlength="120" placeholder="Restart Nginx on OOM" required />
      </div>

      <div class="form-grid-2">
        <div class="field-group">
          <label :for="trigKindId" class="field-label">Trigger Kind</label>
          <select :id="trigKindId" v-model="triggerKind" class="select">
            <option value="incident">Incident</option>
            <option value="node_offline">Node Offline</option>
            <option value="cron">Cron Schedule</option>
          </select>
        </div>
        <div class="field-group">
          <label :for="cooldownId" class="field-label">Cooldown (60..=86400s)</label>
          <input :id="cooldownId" v-model="cooldownSecs" type="number" min="60" max="86400" class="input font-mono" />
        </div>
      </div>

      <div v-if="triggerKind === 'cron'" class="field-group">
        <label :for="cronId" class="field-label">UTC Cron Expression (5 fields)</label>
        <input :id="cronId" v-model="cronExpr" type="text" class="input font-mono" placeholder="*/15 * * * *" />
      </div>

      <div v-else class="form-grid-2">
        <div v-if="triggerKind === 'incident'" class="field-group">
          <label :for="sevId" class="field-label">Incident Severity Filter</label>
          <select :id="sevId" v-model="filterSeverity" class="select">
            <option value="">Any Severity</option>
            <option value="critical">Critical</option>
            <option value="warning">Warning</option>
            <option value="info">Info</option>
          </select>
        </div>
        <div class="field-group">
          <label :for="fNodeId" class="field-label">Trigger Node Scope (Optional)</label>
          <select :id="fNodeId" v-model="filterNodeId" class="select">
            <option value="">Any Node</option>
            <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }}</option>
          </select>
        </div>
      </div>

      <div class="cmd-box">
        <div class="field-group">
          <label :for="cmdKindId" class="field-label">Compiled AgentCommand Variant (Allowlisted)</label>
          <select
            :id="cmdKindId"
            v-model="commandKind"
            data-testid="playbook-command-select"
            class="select"
          >
            <option v-for="cmd in ALLOWED_PLAYBOOK_COMMANDS" :key="cmd" :value="cmd">{{ playbookCommandLabel(cmd) }}</option>
          </select>
        </div>

        <div v-if="commandKind !== 'run_backup'" class="field-group">
          <label :for="cmdNodeId" class="field-label">Target Node</label>
          <select :id="cmdNodeId" v-model="cmdNodeIdVal" class="select">
            <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }}</option>
          </select>
        </div>

        <div v-if="commandKind === 'restart_container'" class="field-group">
          <label :for="containerIdInput" class="field-label">Container ID / Name</label>
          <input :id="containerIdInput" v-model="containerId" type="text" class="input font-mono" placeholder="nginx-proxy" />
        </div>

        <template v-else-if="commandKind === 'scale_swarm_service'">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="serviceIdInput" class="field-label">Swarm Service ID / Name</label>
              <input :id="serviceIdInput" v-model="serviceId" type="text" class="input font-mono" placeholder="web_api" />
            </div>
            <div class="field-group">
              <label :for="replicasIdInput" class="field-label">Replicas (0..=500)</label>
              <input :id="replicasIdInput" v-model="replicas" type="number" min="0" max="500" class="input font-mono" />
            </div>
          </div>
        </template>

        <div v-else-if="commandKind === 'run_backup'" class="field-group">
          <label :for="policyIdInput" class="field-label">Backup Policy</label>
          <select v-if="policies.length > 0" :id="policyIdInput" v-model="policyIdVal" class="select">
            <option v-for="p in policies" :key="p.id" :value="p.id">{{ p.name }} ({{ p.driver }})</option>
          </select>
          <input v-else :id="policyIdInput" v-model="policyIdVal" type="text" class="input font-mono" placeholder="Policy UUID" />
        </div>

        <template v-else-if="commandKind === 'read_journal'">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="unitIdInput" class="field-label">Systemd Unit</label>
              <input :id="unitIdInput" v-model="journalUnit" type="text" class="input font-mono" placeholder="docker.service" />
            </div>
            <div class="field-group">
              <label :for="linesIdInput" class="field-label">Tail Lines (1..=200)</label>
              <input :id="linesIdInput" v-model="journalLines" type="number" min="1" max="200" class="input font-mono" />
            </div>
          </div>
        </template>
      </div>

      <label class="check-row">
        <input v-model="preApproved" type="checkbox" />
        <span>Pre-Approved (allow unattended execution on matching trigger)</span>
      </label>

      <label class="check-row">
        <input v-model="enabled" type="checkbox" />
        <span>Playbook Enabled</span>
      </label>

      <p v-if="validationError" class="field-err" role="alert">{{ validationError }}</p>
    </form>

    <template #footer>
      <button type="button" class="btn btn-secondary btn-sm" :disabled="submitting" @click="emit('close')">Cancel</button>
      <button type="submit" form="playbook-editor-form" class="btn btn-primary btn-sm" :disabled="submitting || Boolean(validationError)">
        <span v-if="submitting" class="spinner" aria-hidden="true" />
        <span>{{ playbook ? 'Save Playbook' : 'Create Playbook' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.drawer-alert { margin-bottom: 12px; }
.pb-form { display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.cmd-box { display: flex; flex-direction: column; gap: 10px; padding: 12px; border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--bg-surface); }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); cursor: pointer; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
