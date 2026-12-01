<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue';
import {
  createBackupPolicy,
  updateBackupPolicy,
  validateCronFiveFields,
  validateDestUri,
  validateSecretRef,
  validateX25519KeyInput,
  type BackupDestKind,
  type BackupDriver,
  type BackupPolicyDto,
} from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  open: boolean;
  policy: BackupPolicyDto | null;
  hosts: HostSummaryDto[];
  defaultPublicKey?: string | null;
}>();

const emit = defineEmits<{
  close: [];
  saved: [];
}>();

const nameId = `bp-name-${useId()}`;
const nodeId = `bp-node-${useId()}`;
const driverId = `bp-driver-${useId()}`;
const targetId = `bp-target-${useId()}`;
const secretRefId = `bp-sref-${useId()}`;
const destKindId = `bp-dk-${useId()}`;
const destUriId = `bp-du-${useId()}`;
const cronId = `bp-cron-${useId()}`;
const retId = `bp-ret-${useId()}`;
const pubId = `bp-pub-${useId()}`;

const name = ref('');
const selectedNodeId = ref('');
const driver = ref<BackupDriver>('postgres');
const targetPathOrDb = ref('');
const secretRef = ref('env:PG_BACKUP_DSN');
const destKind = ref<BackupDestKind>('s3_worm');
const destUri = ref('s3://');
const cronExpr = ref('0 2 * * *');
const retentionCount = ref('14');
const x25519PublicKey = ref('');
const enabled = ref(true);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

watch(
  () => [props.open, props.policy] as const,
  ([isOpen, pol]) => {
    if (!isOpen) return;
    errorMessage.value = null;
    if (pol) {
      name.value = pol.name;
      selectedNodeId.value = pol.node_id;
      driver.value = pol.driver;
      targetPathOrDb.value = pol.target_path_or_db;
      secretRef.value = pol.secret_ref;
      destKind.value = pol.dest_kind;
      destUri.value = pol.dest_uri;
      cronExpr.value = pol.cron_expr;
      retentionCount.value = String(pol.retention_count);
      x25519PublicKey.value = pol.x25519_public_key;
      enabled.value = pol.enabled;
    } else {
      name.value = '';
      selectedNodeId.value = props.hosts[0]?.id ?? '';
      driver.value = 'postgres';
      targetPathOrDb.value = 'app_prod';
      secretRef.value = 'env:PG_BACKUP_DSN';
      destKind.value = 's3_worm';
      destUri.value = 's3://corp-backups/prod';
      cronExpr.value = '0 2 * * *';
      retentionCount.value = '14';
      x25519PublicKey.value = props.defaultPublicKey ?? '';
      enabled.value = true;
    }
  },
  { immediate: true },
);

const validationError = computed(() => {
  if (!name.value.trim()) return 'Policy name is required.';
  if (!selectedNodeId.value) return 'Target edge node is required.';
  if (!targetPathOrDb.value.trim()) return 'Target database or volume path is required.';
  if (driver.value === 'postgres' && targetPathOrDb.value.includes('://')) {
    return 'Postgres target must be a database name; pass connection DSN via env:VAR_NAME.';
  }
  const srefErr = validateSecretRef(secretRef.value);
  if (srefErr) return srefErr;
  const pubErr = validateX25519KeyInput(x25519PublicKey.value, 'X25519 public key');
  if (pubErr) return pubErr;
  const destErr = validateDestUri(destKind.value, destUri.value);
  if (destErr) return destErr;
  const cronErr = validateCronFiveFields(cronExpr.value);
  if (cronErr) return cronErr;
  const ret = Number(retentionCount.value);
  if (!Number.isInteger(ret) || ret < 1 || ret > 10_000) return 'Retention count must be 1..=10000.';
  return null;
});

async function submitPolicy(): Promise<void> {
  if (validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  const payload = {
    node_id: selectedNodeId.value,
    name: name.value.trim(),
    driver: driver.value,
    target_path_or_db: targetPathOrDb.value.trim(),
    secret_ref: secretRef.value.trim(),
    x25519_public_key: x25519PublicKey.value.trim(),
    dest_kind: destKind.value,
    dest_uri: destUri.value.trim(),
    cron_expr: cronExpr.value.trim(),
    retention_count: Number(retentionCount.value),
    enabled: enabled.value,
  };
  try {
    if (props.policy) {
      await updateBackupPolicy(props.policy.id, payload);
    } else {
      await createBackupPolicy(payload);
    }
    emit('saved');
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save backup policy.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="policy ? 'Edit Backup Policy' : 'New Backup Policy'"
    subtitle="Zero-knowledge X25519+AES-256-GCM policy configuration"
    @close="emit('close')"
  >
    <div v-if="errorMessage" class="alert-banner drawer-alert" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <form id="backup-policy-form" class="bp-form" @submit.prevent="submitPolicy">
      <div class="field-group">
        <label :for="nameId" class="field-label">Policy Name</label>
        <input :id="nameId" v-model="name" type="text" class="input" placeholder="pg-nightly" required />
      </div>

      <div class="form-grid-2">
        <div class="field-group">
          <label :for="nodeId" class="field-label">Target Edge Node</label>
          <select :id="nodeId" v-model="selectedNodeId" class="select">
            <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }}</option>
          </select>
        </div>
        <div class="field-group">
          <label :for="driverId" class="field-label">Driver</label>
          <select :id="driverId" v-model="driver" class="select">
            <option value="postgres">PostgreSQL (pg_dump)</option>
            <option value="volume_dir">Volume Directory (.tar.zst)</option>
          </select>
        </div>
      </div>

      <div class="field-group">
        <label :for="targetId" class="field-label">
          {{ driver === 'postgres' ? 'Database Name' : 'Host Volume / Directory Path' }}
        </label>
        <input :id="targetId" v-model="targetPathOrDb" type="text" class="input font-mono" required />
      </div>

      <div class="field-group">
        <label :for="secretRefId" class="field-label">Secret Ref (env:VAR_NAME only)</label>
        <input
          :id="secretRefId"
          v-model="secretRef"
          data-testid="policy-secret-ref-input"
          type="text"
          class="input font-mono"
          placeholder="env:PG_BACKUP_DSN"
          :aria-invalid="Boolean(validateSecretRef(secretRef))"
        />
        <span class="helper-copy">
          Resolved from <code>/etc/k8s-agent/secrets.env</code> (0600) on target node; never paste raw passwords or DSNs here.
        </span>
      </div>

      <div class="form-grid-2">
        <div class="field-group">
          <label :for="destKindId" class="field-label">Destination Kind</label>
          <select :id="destKindId" v-model="destKind" class="select">
            <option value="s3_worm">S3 Object Lock (WORM)</option>
            <option value="local_nfs">Local NFS Storage</option>
          </select>
        </div>
        <div class="field-group">
          <label :for="destUriId" class="field-label">Destination URI / Path</label>
          <input :id="destUriId" v-model="destUri" type="text" class="input font-mono" required />
        </div>
      </div>

      <div class="form-grid-2">
        <div class="field-group">
          <label :for="cronId" class="field-label">Cron Schedule (5-field UTC)</label>
          <input :id="cronId" v-model="cronExpr" type="text" class="input font-mono" placeholder="0 2 * * *" />
        </div>
        <div class="field-group">
          <label :for="retId" class="field-label">Retention Snapshots</label>
          <input :id="retId" v-model="retentionCount" type="number" min="1" max="10000" class="input font-mono" />
        </div>
      </div>

      <div class="field-group">
        <label :for="pubId" class="field-label">X25519 Recipient Public Key (32-byte hex or base64)</label>
        <input :id="pubId" v-model="x25519PublicKey" type="text" class="input font-mono" autocomplete="off" />
      </div>

      <label class="check-row">
        <input v-model="enabled" type="checkbox" />
        <span>Policy Enabled</span>
      </label>

      <p v-if="validationError" class="field-err" role="alert">{{ validationError }}</p>
    </form>

    <template #footer>
      <button type="button" class="btn btn-secondary btn-sm" :disabled="submitting" @click="emit('close')">Cancel</button>
      <button
        type="submit"
        form="backup-policy-form"
        class="btn btn-primary btn-sm"
        data-testid="policy-save-btn"
        :disabled="submitting || Boolean(validationError)"
      >
        <span v-if="submitting" class="spinner" aria-hidden="true" />
        <span>{{ policy ? 'Save Policy' : 'Create Policy' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.drawer-alert { margin-bottom: 12px; }
.bp-form { display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.helper-copy { font-size: 11px; color: var(--text-muted); }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); cursor: pointer; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
