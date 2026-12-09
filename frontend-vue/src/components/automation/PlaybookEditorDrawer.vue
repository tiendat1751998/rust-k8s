<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import type { AlertSeverity } from '@/api/alerts';
import {
  ALLOWED_PLAYBOOK_COMMANDS,
  DEFAULT_COOLDOWN_SECS,
  MAX_COOLDOWN_SECS,
  MIN_COOLDOWN_SECS,
  PLAYBOOK_COMMAND_KIND,
  createPlaybook,
  updatePlaybook,
  type PlaybookCommand,
  type PlaybookCommandKind,
  type PlaybookDto,
  type PlaybookTriggerFilter,
  type PlaybookTriggerKind,
} from '@/api/automation';
import {
  DEFAULT_SYSTEMD_UNITS,
  PLAYBOOK_SYSTEMD_ACTIONS,
  validatePlaybookSystemdAction,
  validateSystemdUnitName,
  type PlaybookSystemdAction,
} from '@/api/k8sRescue';
import { validateCronFiveFields, type BackupPolicyDto } from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { playbookCommandLabel } from '@/utils/format';
import { FORM_SELECT_UI } from '@/utils/selectUi';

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
const sysUnitIdInput = `pb-sysunit-${useId()}`;
const sysActIdInput = `pb-sysact-${useId()}`;
const validationErrId = `pb-valerr-${useId()}`;

const PLAYBOOK_NAME_REQUIRED_MSG = 'Playbook name is required.';

const name = ref('');
const triggerKind = ref<PlaybookTriggerKind>('incident');
const cooldownSecs = ref(String(DEFAULT_COOLDOWN_SECS));
const filterSeverity = ref<'' | AlertSeverity>('');
const filterNodeId = ref('');
const cronExpr = ref('*/15 * * * *');
const commandKind = ref<PlaybookCommandKind>(PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER);
const cmdNodeIdVal = ref('');
const containerId = ref('');
const serviceId = ref('');
const replicas = ref('1');
const policyIdVal = ref('');
const journalUnit = ref('docker.service');
const journalLines = ref('50');
const systemdUnit = ref<string>(DEFAULT_SYSTEMD_UNITS[0]);
const systemdAction = ref<PlaybookSystemdAction>(PLAYBOOK_SYSTEMD_ACTIONS[0]);
const preApproved = ref(false);
const enabled = ref(true);
const nameTouched = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const SYSTEMD_ACTION_ITEMS = PLAYBOOK_SYSTEMD_ACTIONS.map((a) => ({
  label: a.charAt(0).toUpperCase() + a.slice(1),
  value: a,
}));

const ANY_SENTINEL = '__any__';

const TRIGGER_KIND_ITEMS: { label: string; value: PlaybookTriggerKind }[] = [
  { label: 'Incident', value: 'incident' },
  { label: 'Node Offline', value: 'node_offline' },
  { label: 'Cron Schedule', value: 'cron' },
];

const SEVERITY_FILTER_ITEMS: { label: string; value: string }[] = [
  { label: 'Any Severity', value: ANY_SENTINEL },
  { label: 'Critical', value: 'critical' },
  { label: 'Warning', value: 'warning' },
  { label: 'Info', value: 'info' },
];

const commandItems = ALLOWED_PLAYBOOK_COMMANDS.map((cmd) => ({
  label: playbookCommandLabel(cmd),
  value: cmd,
}));

const filterNodeItems = computed(() => [
  { label: 'Any Node', value: ANY_SENTINEL },
  ...props.hosts.map((h) => ({ label: h.hostname, value: h.id })),
]);

const cmdNodeItems = computed(() =>
  props.hosts.map((h) => ({ label: h.hostname, value: h.id })),
);

const policyItems = computed(() =>
  props.policies.map((p) => ({ label: `${p.name} (${p.driver})`, value: p.id })),
);

const filterSeverityModel = computed({
  get: () => filterSeverity.value || ANY_SENTINEL,
  set: (val: string) => {
    filterSeverity.value = val === ANY_SENTINEL ? '' : (val as AlertSeverity);
  },
});

const filterNodeModel = computed({
  get: () => filterNodeId.value || ANY_SENTINEL,
  set: (val: string) => {
    filterNodeId.value = val === ANY_SENTINEL ? '' : val;
  },
});

watch(
  () => [props.open, props.playbook] as const,
  ([isOpen, pb]) => {
    if (!isOpen) return;
    errorMessage.value = null;
    nameTouched.value = false;
    const defaultHost = props.hosts[0]?.id ?? '';
    const defaultPolicy = props.policies[0]?.id ?? '';
    if (!pb) {
      name.value = '';
      triggerKind.value = 'incident';
      cooldownSecs.value = String(DEFAULT_COOLDOWN_SECS);
      filterSeverity.value = 'critical';
      filterNodeId.value = '';
      cronExpr.value = '*/15 * * * *';
      commandKind.value = PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER;
      cmdNodeIdVal.value = defaultHost;
      containerId.value = '';
      serviceId.value = '';
      replicas.value = '1';
      policyIdVal.value = defaultPolicy;
      journalUnit.value = 'docker.service';
      journalLines.value = '50';
      systemdUnit.value = DEFAULT_SYSTEMD_UNITS[0];
      systemdAction.value = PLAYBOOK_SYSTEMD_ACTIONS[0];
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
    containerId.value = cmd.kind === PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER ? cmd.container_id : '';
    serviceId.value = cmd.kind === PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE ? cmd.service_id : '';
    replicas.value = cmd.kind === PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE ? String(cmd.replicas) : '1';
    policyIdVal.value = cmd.kind === PLAYBOOK_COMMAND_KIND.RUN_BACKUP ? cmd.policy_id : defaultPolicy;
    journalUnit.value = cmd.kind === PLAYBOOK_COMMAND_KIND.READ_JOURNAL ? cmd.unit : 'docker.service';
    journalLines.value = cmd.kind === PLAYBOOK_COMMAND_KIND.READ_JOURNAL ? String(cmd.lines) : '50';
    systemdUnit.value = cmd.kind === PLAYBOOK_COMMAND_KIND.SYSTEMD_OP ? cmd.unit : DEFAULT_SYSTEMD_UNITS[0];
    systemdAction.value = cmd.kind === PLAYBOOK_COMMAND_KIND.SYSTEMD_OP ? cmd.action : PLAYBOOK_SYSTEMD_ACTIONS[0];
  },
  { immediate: true },
);

const validationError = computed(() => {
  if (!name.value.trim()) return PLAYBOOK_NAME_REQUIRED_MSG;
  const cd = Number(cooldownSecs.value);
  if (!Number.isInteger(cd) || cd < MIN_COOLDOWN_SECS || cd > MAX_COOLDOWN_SECS) {
    return `Cooldown must be an integer between ${MIN_COOLDOWN_SECS} and ${MAX_COOLDOWN_SECS} seconds.`;
  }
  if (triggerKind.value === 'cron') {
    const cronErr = validateCronFiveFields(cronExpr.value);
    if (cronErr) return cronErr;
  }
  if (commandKind.value !== PLAYBOOK_COMMAND_KIND.RUN_BACKUP && !cmdNodeIdVal.value) {
    return 'Target node is required for this command.';
  }
  if (commandKind.value === PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER && !containerId.value.trim()) {
    return 'Container ID or name is required.';
  }
  if (commandKind.value === PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE) {
    if (!serviceId.value.trim()) return 'Swarm service ID or name is required.';
    const rep = Number(replicas.value);
    if (!Number.isInteger(rep) || rep < 0 || rep > 500) return 'Swarm service replicas must be between 0 and 500.';
  }
  if (commandKind.value === PLAYBOOK_COMMAND_KIND.RUN_BACKUP && !policyIdVal.value.trim()) {
    return 'Backup policy ID is required.';
  }
  if (commandKind.value === PLAYBOOK_COMMAND_KIND.READ_JOURNAL) {
    const unitErr = validateSystemdUnitName(journalUnit.value);
    if (unitErr) return unitErr;
    const ln = Number(journalLines.value);
    if (!Number.isInteger(ln) || ln < 1 || ln > 200) return 'Journal lines must be between 1 and 200.';
  }
  if (commandKind.value === PLAYBOOK_COMMAND_KIND.SYSTEMD_OP) {
    const unitErr = validateSystemdUnitName(systemdUnit.value);
    if (unitErr) return unitErr;
    const actErr = validatePlaybookSystemdAction(systemdAction.value);
    if (actErr) return actErr;
  }
  return null;
});

const visibleValidationError = computed(() => {
  if (validationError.value === PLAYBOOK_NAME_REQUIRED_MSG && !nameTouched.value) {
    return null;
  }
  return validationError.value;
});

function buildCommand(): PlaybookCommand {
  switch (commandKind.value) {
    case PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER:
      return { kind: PLAYBOOK_COMMAND_KIND.RESTART_CONTAINER, node_id: cmdNodeIdVal.value, container_id: containerId.value.trim() };
    case PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE:
      return { kind: PLAYBOOK_COMMAND_KIND.SCALE_SWARM_SERVICE, node_id: cmdNodeIdVal.value, service_id: serviceId.value.trim(), replicas: Number(replicas.value) };
    case PLAYBOOK_COMMAND_KIND.RUN_BACKUP:
      return { kind: PLAYBOOK_COMMAND_KIND.RUN_BACKUP, policy_id: policyIdVal.value.trim() };
    case PLAYBOOK_COMMAND_KIND.INSPECT_HOST:
      return { kind: PLAYBOOK_COMMAND_KIND.INSPECT_HOST, node_id: cmdNodeIdVal.value };
    case PLAYBOOK_COMMAND_KIND.READ_JOURNAL:
      return { kind: PLAYBOOK_COMMAND_KIND.READ_JOURNAL, node_id: cmdNodeIdVal.value, unit: journalUnit.value.trim(), lines: Number(journalLines.value) };
    case PLAYBOOK_COMMAND_KIND.SYSTEMD_OP:
      return { kind: PLAYBOOK_COMMAND_KIND.SYSTEMD_OP, node_id: cmdNodeIdVal.value, unit: systemdUnit.value.trim(), action: systemdAction.value };
  }
}

async function submitPlaybook(): Promise<void> {
  nameTouched.value = true;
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
    @close="emit('close')"
  >
    <div v-if="errorMessage" class="alert-banner drawer-alert" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <form id="playbook-editor-form" class="pb-form" @submit.prevent="submitPlaybook">
      <fieldset class="pb-fieldset">
        <legend class="pb-section-cap font-mono">Trigger &amp; Schedule</legend>
        <div class="field-group">
          <label :for="nameId" class="field-label">Playbook Name</label>
          <input
            :id="nameId"
            v-model="name"
            data-testid="playbook-name-input"
            type="text"
            class="input"
            maxlength="120"
            placeholder="Restart Nginx on OOM"
            :aria-invalid="nameTouched && !name.trim()"
            :aria-describedby="visibleValidationError === PLAYBOOK_NAME_REQUIRED_MSG ? validationErrId : undefined"
            required
            @input="nameTouched = true"
            @blur="nameTouched = true"
          />
        </div>

        <div class="form-grid-2">
          <div class="field-group">
            <label :for="trigKindId" class="field-label">Trigger Kind</label>
            <USelect
              :id="trigKindId"
              v-model="triggerKind"
              :items="TRIGGER_KIND_ITEMS"
              value-key="value"
              label-key="label"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              aria-label="Trigger Kind"
            />
          </div>
          <div class="field-group">
            <label :for="cooldownId" class="field-label">Cooldown</label>
            <div class="input-unit-group">
              <input :id="cooldownId" v-model="cooldownSecs" type="number" min="60" max="86400" class="input font-mono" />
              <span class="input-unit-addon">s</span>
            </div>
          </div>
        </div>

        <div v-if="triggerKind === 'cron'" class="field-group">
          <label :for="cronId" class="field-label">Cron Schedule (UTC)</label>
          <input :id="cronId" v-model="cronExpr" type="text" class="input font-mono" placeholder="*/15 * * * *" />
        </div>

        <div v-else class="form-grid-2">
          <div v-if="triggerKind === 'incident'" class="field-group">
            <label :for="sevId" class="field-label">Severity Filter</label>
            <USelect
              :id="sevId"
              v-model="filterSeverityModel"
              :items="SEVERITY_FILTER_ITEMS"
              value-key="value"
              label-key="label"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              aria-label="Severity Filter"
            />
          </div>
          <div class="field-group">
            <label :for="fNodeId" class="field-label">Node Scope</label>
            <USelectMenu
              :id="fNodeId"
              v-model="filterNodeModel"
              :items="filterNodeItems"
              value-key="value"
              label-key="label"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              aria-label="Node Scope"
            />
          </div>
        </div>
      </fieldset>

      <fieldset class="pb-fieldset">
        <legend class="pb-section-cap font-mono">Compiled AgentCommand</legend>
        <div class="field-group">
          <label :for="cmdKindId" class="field-label">Action</label>
          <USelect
            :id="cmdKindId"
            v-model="commandKind"
            :items="commandItems"
            value-key="value"
            label-key="label"
            class="w-full"
            :ui="{ ...FORM_SELECT_UI }"
            data-testid="playbook-command-select"
            aria-label="Action"
          />
        </div>

        <div v-if="commandKind !== 'run_backup'" class="field-group">
          <label :for="cmdNodeId" class="field-label">Target Node</label>
          <USelectMenu
            :id="cmdNodeId"
            v-model="cmdNodeIdVal"
            :items="cmdNodeItems"
            value-key="value"
            label-key="label"
            class="w-full"
            :ui="{ ...FORM_SELECT_UI }"
            aria-label="Target Node"
          />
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
              <label :for="replicasIdInput" class="field-label">Replicas</label>
              <input :id="replicasIdInput" v-model="replicas" type="number" min="0" max="500" class="input font-mono" />
            </div>
          </div>
        </template>

        <div v-else-if="commandKind === 'run_backup'" class="field-group">
          <label :for="policyIdInput" class="field-label">Backup Policy</label>
          <USelectMenu
            v-if="policies.length > 0"
            :id="policyIdInput"
            v-model="policyIdVal"
            :items="policyItems"
            value-key="value"
            label-key="label"
            class="w-full"
            :ui="{ ...FORM_SELECT_UI }"
            aria-label="Backup Policy"
          />
          <input v-else :id="policyIdInput" v-model="policyIdVal" type="text" class="input font-mono" placeholder="Policy UUID" />
        </div>

        <template v-else-if="commandKind === PLAYBOOK_COMMAND_KIND.READ_JOURNAL">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="unitIdInput" class="field-label">Systemd Unit</label>
              <input :id="unitIdInput" v-model="journalUnit" type="text" class="input font-mono" placeholder="docker.service" />
            </div>
            <div class="field-group">
              <label :for="linesIdInput" class="field-label">Tail Lines</label>
              <input :id="linesIdInput" v-model="journalLines" type="number" min="1" max="200" class="input font-mono" />
            </div>
          </div>
        </template>

        <template v-else-if="commandKind === PLAYBOOK_COMMAND_KIND.SYSTEMD_OP">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="sysUnitIdInput" class="field-label">Systemd Unit</label>
              <input
                :id="sysUnitIdInput"
                v-model="systemdUnit"
                type="text"
                class="input font-mono"
                data-testid="playbook-systemd-unit-input"
                placeholder="kubelet.service"
              />
            </div>
            <div class="field-group">
              <label :for="sysActIdInput" class="field-label">Systemd Action</label>
              <USelect
                :id="sysActIdInput"
                v-model="systemdAction"
                :items="SYSTEMD_ACTION_ITEMS"
                value-key="value"
                label-key="label"
                class="w-full"
                :ui="{ ...FORM_SELECT_UI }"
                data-testid="playbook-systemd-action-select"
                aria-label="Systemd Action"
              />
            </div>
          </div>
          <div class="preset-chips" role="group" aria-label="Quick systemd unit presets">
            <button
              v-for="preset in DEFAULT_SYSTEMD_UNITS"
              :key="preset"
              type="button"
              class="btn btn-secondary btn-xs preset-chip-btn font-mono"
              :data-testid="`playbook-unit-preset-${preset}`"
              @click="systemdUnit = preset"
            >
              {{ preset }}
            </button>
          </div>
        </template>
      </fieldset>

      <fieldset class="pb-fieldset pb-fieldset-last">
        <legend class="sr-only">Approval &amp; Activation</legend>
        <div class="toggle-stack">
          <label class="switch-card">
            <span class="switch-card-label">Pre-Approved (auto-run)</span>
            <input v-model="preApproved" type="checkbox" class="ui-switch" />
          </label>

          <label class="switch-card">
            <span class="switch-card-label">Enabled</span>
            <input v-model="enabled" type="checkbox" class="ui-switch" />
          </label>
        </div>
      </fieldset>

      <p v-if="visibleValidationError" :id="validationErrId" class="field-err" role="alert">{{ visibleValidationError }}</p>
    </form>

    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">Cancel</button>
      <button type="submit" form="playbook-editor-form" class="btn btn-primary" :disabled="submitting || Boolean(validationError)">
        <span v-if="submitting" class="spinner" aria-hidden="true" />
        <span>{{ playbook ? 'Save Playbook' : 'Create Playbook' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.drawer-alert { margin-bottom: 12px; }
.pb-form { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.pb-fieldset {
  margin: 0;
  padding: 0 0 16px;
  border: 0;
  border-bottom: 1px solid var(--color-border-subtle);
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}
.pb-fieldset-last {
  padding-bottom: 0;
  border-bottom: 0;
}
.pb-section-cap {
  padding: 0;
  margin-bottom: 4px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.preset-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.preset-chip-btn { min-height: 28px; padding: 0 12px; }
.toggle-stack {
  display: flex;
  flex-direction: column;
  gap: 0;
  min-width: 0;
}
.switch-card-label {
  font-size: var(--text-body-sm);
  font-weight: 500;
  color: var(--text-primary);
}
.pb-form .switch-card {
  padding: 10px 0;
  background-color: transparent;
  border: 0;
  border-bottom: 1px solid var(--color-border-row);
  border-radius: 0;
  box-shadow: none;
}
.pb-form .switch-card:last-child {
  border-bottom: 0;
}
.pb-form .switch-card:hover:not(:has(.ui-switch:disabled)) {
  background-color: var(--bg-tonal-subtle);
  border-color: var(--color-border-row);
}
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
  .preset-chip-btn { min-height: 44px; }
}
</style>
