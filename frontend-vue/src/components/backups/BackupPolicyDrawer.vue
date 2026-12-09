<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  DEFAULT_BACKUP_TIMEOUT_SECS,
  createBackupPolicy,
  driverSupportsReplica,
  updateBackupPolicy,
  validateBwlimitKbps,
  validateCronFiveFields,
  validateDestUri,
  validateDriverOptions,
  validateRetentionPolicy,
  validateSecretRef,
  validateTargetPathOrDb,
  validateTimeoutSecs,
  validateX25519KeyInput,
  type BackupDestKind,
  type BackupDriver,
  type BackupDriverOptions,
  type BackupPolicyDto,
  type RetentionPolicySpec,
} from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { formatBytes, isAbortError } from '@/utils/format';
import { FORM_SELECT_UI } from '@/utils/selectUi';

const BACKUP_DRIVER = {
  POSTGRES: 'postgres',
  MYSQL: 'mysql',
  MONGODB: 'mongodb',
  VALKEY: 'valkey',
  VOLUME_DIR: 'volume_dir',
} as const satisfies Record<string, BackupDriver>;

const DRIVER_DEFAULTS: Record<BackupDriver, { target: string; secret: string }> = {
  postgres: { target: 'app_prod', secret: 'env:PG_BACKUP_DSN' },
  mysql: { target: 'app_prod', secret: 'env:MYSQL_BACKUP_DSN' },
  mongodb: { target: 'app_prod', secret: 'env:MONGO_BACKUP_DSN' },
  valkey: { target: '/var/lib/valkey/dump.rdb', secret: 'env:VALKEY_BACKUP_AUTH' },
  volume_dir: { target: '/var/lib/app-data', secret: 'env:VOLUME_BACKUP_KEY' },
};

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

const uid = useId();
const nameId = `bp-name-${uid}`;
const nodeId = `bp-node-${uid}`;
const driverId = `bp-driver-${uid}`;
const targetId = `bp-target-${uid}`;
const targetErrId = `bp-target-err-${uid}`;
const secretRefId = `bp-sref-${uid}`;
const secretRefErrId = `bp-sref-err-${uid}`;
const destKindId = `bp-dk-${uid}`;
const destUriId = `bp-du-${uid}`;
const cronId = `bp-cron-${uid}`;
const retId = `bp-ret-${uid}`;
const pubId = `bp-pub-${uid}`;
const timeoutId = `bp-timeout-${uid}`;
const bwlimitId = `bp-bwlimit-${uid}`;
const autoVerifyId = `bp-autoverify-${uid}`;
const enabledId = `bp-enabled-${uid}`;
const preferReplicaId = `bp-rep-${uid}`;
const maxLagId = `bp-lag-${uid}`;
const mongoOplogId = `bp-oplog-${uid}`;
const mysqlGtidId = `bp-gtid-${uid}`;
const stripDefinerId = `bp-definer-${uid}`;
const gfsDailyId = `bp-gfs-d-${uid}`;
const gfsWeeklyId = `bp-gfs-w-${uid}`;
const gfsMonthlyId = `bp-gfs-m-${uid}`;
const minFreeId = `bp-minfree-${uid}`;
const validationErrId = `bp-valerr-${uid}`;

const POLICY_NAME_REQUIRED_MSG = 'Policy name is required.';

const name = ref('');
const selectedNodeId = ref('');
const driver = ref<BackupDriver>(BACKUP_DRIVER.POSTGRES);
const targetPathOrDb = ref('');
const secretRef = ref('env:PG_BACKUP_DSN');
const destKind = ref<BackupDestKind>('s3_worm');
const destUri = ref('s3://corp-backups/prod');
const cronExpr = ref('0 2 * * *');
const retentionCount = ref('14');
const x25519PublicKey = ref('');
const timeoutSecs = ref(String(DEFAULT_BACKUP_TIMEOUT_SECS));
const bwlimitKbps = ref('');
const autoVerify = ref(true);
const enabled = ref(true);

const preferReplica = ref(false);
const maxReplicaLagSecs = ref('');
const mongoOplog = ref(false);
const mysqlGtidPurgedOff = ref(false);
const stripDefiner = ref(false);
const preservePreRestoreDefault = ref<boolean | null | undefined>(undefined);

const gfsDaily = ref('');
const gfsWeekly = ref('');
const gfsMonthly = ref('');
const minFreeBytes = ref('');

const nameTouched = ref(false);
const targetDirty = ref(false);
const secretDirty = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
let saveController: AbortController | null = null;

const DRIVER_ITEMS: { label: string; value: BackupDriver }[] = [
  { label: 'PostgreSQL', value: BACKUP_DRIVER.POSTGRES },
  { label: 'MySQL / MariaDB', value: BACKUP_DRIVER.MYSQL },
  { label: 'MongoDB', value: BACKUP_DRIVER.MONGODB },
  { label: 'Valkey / Redis', value: BACKUP_DRIVER.VALKEY },
  { label: 'Volume Directory', value: BACKUP_DRIVER.VOLUME_DIR },
];

const DEST_KIND_ITEMS: { label: string; value: BackupDestKind }[] = [
  { label: 'S3 WORM', value: 's3_worm' },
  { label: 'Local NFS', value: 'local_nfs' },
];

const nodeItems = computed<{ label: string; value: string }[]>(() => {
  const items = props.hosts.map((h) => ({ label: h.hostname, value: h.id }));
  if (props.policy && !props.hosts.some((h) => h.id === props.policy?.node_id)) {
    items.unshift({ label: props.policy.node_id.slice(0, 8), value: props.policy.node_id });
  }
  return items;
});

function parseOptionalInt(raw: string): number | undefined {
  const trimmed = String(raw).trim();
  if (!trimmed) return undefined;
  const n = Number(trimmed);
  return Number.isFinite(n) ? n : Number.NaN;
}

watch(
  () => [props.open, props.policy] as const,
  ([isOpen, pol]) => {
    if (!isOpen) {
      saveController?.abort();
      saveController = null;
      return;
    }
    errorMessage.value = null;
    nameTouched.value = false;
    targetDirty.value = Boolean(pol);
    secretDirty.value = Boolean(pol);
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
      timeoutSecs.value = String(pol.timeout_secs ?? DEFAULT_BACKUP_TIMEOUT_SECS);
      bwlimitKbps.value = pol.bwlimit_kbps !== null && pol.bwlimit_kbps !== undefined ? String(pol.bwlimit_kbps) : '';
      autoVerify.value = pol.auto_verify ?? true;
      enabled.value = pol.enabled;

      const opts = pol.driver_options ?? {};
      preferReplica.value = Boolean(opts.prefer_replica);
      maxReplicaLagSecs.value =
        opts.max_replica_lag_secs !== null && opts.max_replica_lag_secs !== undefined
          ? String(opts.max_replica_lag_secs)
          : '';
      mongoOplog.value = Boolean(opts.mongo_oplog);
      mysqlGtidPurgedOff.value = Boolean(opts.mysql_gtid_purged_off);
      stripDefiner.value = Boolean(opts.strip_definer);
      preservePreRestoreDefault.value = opts.create_pre_restore_snapshot;

      const ret = pol.retention_policy ?? {};
      gfsDaily.value = ret.daily !== null && ret.daily !== undefined ? String(ret.daily) : '';
      gfsWeekly.value = ret.weekly !== null && ret.weekly !== undefined ? String(ret.weekly) : '';
      gfsMonthly.value = ret.monthly !== null && ret.monthly !== undefined ? String(ret.monthly) : '';
      minFreeBytes.value =
        ret.min_free_bytes !== null && ret.min_free_bytes !== undefined ? String(ret.min_free_bytes) : '';
    } else {
      name.value = '';
      selectedNodeId.value = props.hosts[0]?.id ?? '';
      driver.value = BACKUP_DRIVER.POSTGRES;
      targetPathOrDb.value = DRIVER_DEFAULTS.postgres.target;
      secretRef.value = DRIVER_DEFAULTS.postgres.secret;
      destKind.value = 's3_worm';
      destUri.value = 's3://corp-backups/prod';
      cronExpr.value = '0 2 * * *';
      retentionCount.value = '14';
      x25519PublicKey.value = props.defaultPublicKey ?? '';
      timeoutSecs.value = String(DEFAULT_BACKUP_TIMEOUT_SECS);
      bwlimitKbps.value = '';
      autoVerify.value = true;
      enabled.value = true;

      preferReplica.value = false;
      maxReplicaLagSecs.value = '';
      mongoOplog.value = false;
      mysqlGtidPurgedOff.value = false;
      stripDefiner.value = false;
      preservePreRestoreDefault.value = undefined;

      gfsDaily.value = '';
      gfsWeekly.value = '';
      gfsMonthly.value = '';
      minFreeBytes.value = '';
    }
  },
  { immediate: true },
);

watch(driver, (nextDriver) => {
  if (!driverSupportsReplica(nextDriver)) {
    preferReplica.value = false;
    maxReplicaLagSecs.value = '';
  }
  if (nextDriver !== BACKUP_DRIVER.MONGODB) {
    mongoOplog.value = false;
  }
  if (nextDriver !== BACKUP_DRIVER.MYSQL) {
    mysqlGtidPurgedOff.value = false;
    stripDefiner.value = false;
  }
  if (!props.policy) {
    if (!targetDirty.value) {
      targetPathOrDb.value = DRIVER_DEFAULTS[nextDriver].target;
    }
    if (!secretDirty.value) {
      secretRef.value = DRIVER_DEFAULTS[nextDriver].secret;
    }
  }
});

const supportsReplica = computed(() => driverSupportsReplica(driver.value));

const targetFieldMeta = computed(() => {
  if (driver.value === BACKUP_DRIVER.VOLUME_DIR) {
    return {
      label: 'Host Path',
      placeholder: '/var/lib/app-data',
    };
  }
  if (driver.value === BACKUP_DRIVER.VALKEY) {
    return {
      label: 'Valkey Target',
      placeholder: '/var/lib/valkey/dump.rdb',
    };
  }
  return {
    label: 'Database / Target',
    placeholder: 'app_prod or docker:db-ctr/app_prod',
  };
});

const minFreePreview = computed(() => {
  const val = parseOptionalInt(minFreeBytes.value);
  return val !== undefined && Number.isInteger(val) && val > 0 ? formatBytes(val) : null;
});

const builtDriverOptions = computed<BackupDriverOptions>(() => {
  const rep = supportsReplica.value;
  const lag = rep ? parseOptionalInt(maxReplicaLagSecs.value) : undefined;
  return {
    prefer_replica: rep ? preferReplica.value : false,
    ...(lag !== undefined ? { max_replica_lag_secs: lag } : {}),
    mongo_oplog: driver.value === BACKUP_DRIVER.MONGODB ? mongoOplog.value : false,
    mysql_gtid_purged_off: driver.value === BACKUP_DRIVER.MYSQL ? mysqlGtidPurgedOff.value : false,
    strip_definer: driver.value === BACKUP_DRIVER.MYSQL ? stripDefiner.value : false,
    ...(preservePreRestoreDefault.value !== undefined && preservePreRestoreDefault.value !== null
      ? { create_pre_restore_snapshot: preservePreRestoreDefault.value }
      : {}),
  };
});

const builtRetentionPolicy = computed<RetentionPolicySpec>(() => {
  const daily = parseOptionalInt(gfsDaily.value);
  const weekly = parseOptionalInt(gfsWeekly.value);
  const monthly = parseOptionalInt(gfsMonthly.value);
  const minFree = parseOptionalInt(minFreeBytes.value);
  return {
    ...(daily !== undefined ? { daily } : {}),
    ...(weekly !== undefined ? { weekly } : {}),
    ...(monthly !== undefined ? { monthly } : {}),
    ...(minFree !== undefined ? { min_free_bytes: minFree } : {}),
  };
});

const targetError = computed(() => validateTargetPathOrDb(driver.value, targetPathOrDb.value));
const secretRefError = computed(() => validateSecretRef(secretRef.value));
const pubKeyError = computed(() => validateX25519KeyInput(x25519PublicKey.value, 'X25519 public key'));
const destUriError = computed(() => validateDestUri(destKind.value, destUri.value));
const cronError = computed(() => validateCronFiveFields(cronExpr.value));
const timeoutError = computed(() => validateTimeoutSecs(timeoutSecs.value));
const bwlimitError = computed(() => validateBwlimitKbps(bwlimitKbps.value));
const baseRetentionError = computed(() => {
  const ret = Number(retentionCount.value);
  return !Number.isInteger(ret) || ret < 1 || ret > 10_000 ? 'Base retention count must be 1–10000.' : null;
});
const driverOptsError = computed(() => validateDriverOptions(driver.value, builtDriverOptions.value));
const gfsError = computed(() => validateRetentionPolicy(builtRetentionPolicy.value));

const validationError = computed(
  () =>
    (!name.value.trim() ? POLICY_NAME_REQUIRED_MSG : null) ??
    (!selectedNodeId.value ? 'Target edge node is required.' : null) ??
    targetError.value ??
    secretRefError.value ??
    pubKeyError.value ??
    destUriError.value ??
    cronError.value ??
    baseRetentionError.value ??
    timeoutError.value ??
    bwlimitError.value ??
    driverOptsError.value ??
    gfsError.value ??
    null,
);

const visibleValidationError = computed(() => {
  if (validationError.value === POLICY_NAME_REQUIRED_MSG && !nameTouched.value) {
    return null;
  }
  return validationError.value;
});

async function submitPolicy(): Promise<void> {
  nameTouched.value = true;
  if (validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  saveController?.abort();
  saveController = new AbortController();

  const bwParsed = parseOptionalInt(bwlimitKbps.value);
  const basePayload = {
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
    timeout_secs: Number(timeoutSecs.value),
    auto_verify: autoVerify.value,
    retention_policy: builtRetentionPolicy.value,
    driver_options: builtDriverOptions.value,
  };

  try {
    if (props.policy) {
      await updateBackupPolicy(
        props.policy.id,
        {
          ...basePayload,
          bwlimit_kbps: bwParsed ?? null,
        },
        saveController.signal,
      );
    } else {
      await createBackupPolicy(
        {
          ...basePayload,
          ...(bwParsed !== undefined ? { bwlimit_kbps: bwParsed } : {}),
        },
        saveController.signal,
      );
    }
    emit('saved');
    emit('close');
  } catch (err) {
    if (isAbortError(err)) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save backup policy.';
  } finally {
    submitting.value = false;
  }
}

onUnmounted(() => {
  saveController?.abort();
  saveController = null;
});
</script>

<template>
  <SlideOverDrawer
    :open="open"
    :title="policy ? 'Edit Backup Policy' : 'New Backup Policy'"
    width="min(580px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="errorMessage" class="alert-banner drawer-alert" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <form id="backup-policy-form" class="bp-form" @submit.prevent="submitPolicy">
      <fieldset class="bp-fieldset">
        <legend class="fieldset-legend">Policy Identity &amp; Source</legend>
        <div class="field-group">
          <label :for="nameId" class="field-label">Policy Name</label>
          <input
            :id="nameId"
            v-model="name"
            data-testid="policy-name-input"
            type="text"
            class="input"
            placeholder="mysql-orders-nightly"
            maxlength="120"
            :aria-invalid="nameTouched && !name.trim()"
            :aria-describedby="visibleValidationError === POLICY_NAME_REQUIRED_MSG ? validationErrId : undefined"
            required
            @input="nameTouched = true"
            @blur="nameTouched = true"
          />
        </div>

        <div class="form-grid-2">
          <div class="field-group">
            <label :for="nodeId" class="field-label">Target Edge Node</label>
            <USelectMenu
              :id="nodeId"
              v-model="selectedNodeId"
              :items="nodeItems"
              value-key="value"
              label-key="label"
              placeholder="No enrolled nodes available"
              :disabled="nodeItems.length === 0"
              size="sm"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              aria-label="Target Edge Node"
            />
          </div>
          <div class="field-group">
            <label :for="driverId" class="field-label">Driver</label>
            <USelect
              :id="driverId"
              v-model="driver"
              :items="DRIVER_ITEMS"
              value-key="value"
              label-key="label"
              data-testid="policy-driver-select"
              size="sm"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              aria-label="Driver"
            />
          </div>
        </div>

        <div class="field-group">
          <label :for="targetId" class="field-label">{{ targetFieldMeta.label }}</label>
          <input
            :id="targetId"
            v-model="targetPathOrDb"
            data-testid="policy-target-input"
            type="text"
            class="input font-mono"
            :placeholder="targetFieldMeta.placeholder"
            :aria-invalid="Boolean(targetError)"
            :aria-describedby="targetError ? targetErrId : undefined"
            required
            @input="targetDirty = true"
          />
          <span v-if="targetError" :id="targetErrId" class="field-err">{{ targetError }}</span>
        </div>

        <div class="field-group">
          <label :for="secretRefId" class="field-label">Secret Ref</label>
          <input
            :id="secretRefId"
            v-model="secretRef"
            data-testid="policy-secret-ref-input"
            type="text"
            class="input font-mono"
            placeholder="env:PG_BACKUP_DSN"
            :aria-invalid="Boolean(secretRefError)"
            :aria-describedby="secretRefError ? secretRefErrId : undefined"
            @input="secretDirty = true"
          />
          <span v-if="secretRefError" :id="secretRefErrId" class="field-err">{{ secretRefError }}</span>
        </div>
      </fieldset>

      <fieldset v-if="supportsReplica || driver === BACKUP_DRIVER.MONGODB || driver === BACKUP_DRIVER.MYSQL" class="bp-fieldset">
        <legend class="fieldset-legend">Driver &amp; Replica Options</legend>

        <template v-if="supportsReplica">
          <label class="switch-card" :for="preferReplicaId">
            <span class="setting-row-label">Prefer Replica / Standby</span>
            <input
              :id="preferReplicaId"
              v-model="preferReplica"
              data-testid="policy-prefer-replica"
              type="checkbox"
              class="ui-switch"
            />
          </label>

          <div class="setting-row-h">
            <label :for="maxLagId" class="setting-row-label">Max Replica Lag</label>
            <div class="setting-row-control">
              <div class="input-unit-group is-compact num-compact">
                <input
                  :id="maxLagId"
                  v-model="maxReplicaLagSecs"
                  data-testid="policy-max-replica-lag"
                  type="number"
                  min="1"
                  max="86400"
                  step="1"
                  placeholder="30"
                  class="input font-mono text-right"
                />
                <span class="input-unit-addon">s</span>
              </div>
            </div>
          </div>
        </template>

        <label v-if="driver === BACKUP_DRIVER.MONGODB" class="switch-card" :for="mongoOplogId">
          <span class="setting-row-label">Capture MongoDB Oplog</span>
          <input
            :id="mongoOplogId"
            v-model="mongoOplog"
            data-testid="policy-mongo-oplog"
            type="checkbox"
            class="ui-switch"
          />
        </label>

        <template v-if="driver === BACKUP_DRIVER.MYSQL">
          <label class="switch-card" :for="mysqlGtidId">
            <span class="setting-row-label">Strip GTID Purged on Restore</span>
            <input
              :id="mysqlGtidId"
              v-model="mysqlGtidPurgedOff"
              data-testid="policy-mysql-gtid-off"
              type="checkbox"
              class="ui-switch"
            />
          </label>

          <label class="switch-card" :for="stripDefinerId">
            <span class="setting-row-label">Strip DEFINER Clauses</span>
            <input
              :id="stripDefinerId"
              v-model="stripDefiner"
              data-testid="policy-strip-definer"
              type="checkbox"
              class="ui-switch"
            />
          </label>
        </template>
      </fieldset>

      <fieldset class="bp-fieldset">
        <legend class="fieldset-legend">Destination, Execution &amp; Throttling</legend>

        <div class="form-grid-2">
          <div class="field-group">
            <label :for="destKindId" class="field-label">Destination Kind</label>
            <USelect
              :id="destKindId"
              v-model="destKind"
              :items="DEST_KIND_ITEMS"
              value-key="value"
              label-key="label"
              size="sm"
              class="w-full"
              :ui="{ ...FORM_SELECT_UI }"
              aria-label="Destination Kind"
            />
          </div>
          <div class="field-group">
            <label :for="destUriId" class="field-label">Destination URI / Path</label>
            <input :id="destUriId" v-model="destUri" type="text" class="input font-mono" :aria-invalid="Boolean(destUriError)" required />
          </div>
        </div>

        <div class="form-grid-3">
          <div class="field-group">
            <label :for="cronId" class="field-label">Cron (UTC)</label>
            <input :id="cronId" v-model="cronExpr" type="text" class="input font-mono" :aria-invalid="Boolean(cronError)" placeholder="0 2 * * *" />
          </div>
          <div class="field-group">
            <label :for="timeoutId" class="field-label">Timeout</label>
            <div class="input-unit-group">
              <input
                :id="timeoutId"
                v-model="timeoutSecs"
                data-testid="policy-timeout-input"
                type="number"
                min="60"
                max="14400"
                step="1"
                :aria-invalid="Boolean(timeoutError)"
                class="input font-mono text-right"
              />
              <span class="input-unit-addon">s</span>
            </div>
          </div>
          <div class="field-group">
            <label :for="bwlimitId" class="field-label">Bandwidth</label>
            <div class="input-unit-group">
              <input
                :id="bwlimitId"
                v-model="bwlimitKbps"
                data-testid="policy-bwlimit-input"
                type="number"
                min="256"
                max="10485760"
                step="1"
                placeholder="Unlimited"
                :aria-invalid="Boolean(bwlimitError)"
                class="input font-mono text-right"
              />
              <span class="input-unit-addon">kbps</span>
            </div>
          </div>
        </div>

        <div class="field-group">
          <label :for="pubId" class="field-label">X25519 Public Key</label>
          <input :id="pubId" v-model="x25519PublicKey" type="text" class="input font-mono" placeholder="32-byte hex or base64" :aria-invalid="Boolean(pubKeyError)" autocomplete="off" />
        </div>

        <div class="switch-grid-2">
          <label class="switch-card" :for="autoVerifyId">
            <span class="setting-row-label">Auto-verify SHA-256</span>
            <input :id="autoVerifyId" v-model="autoVerify" data-testid="policy-auto-verify" type="checkbox" class="ui-switch" />
          </label>
          <label class="switch-card" :for="enabledId">
            <span class="setting-row-label">Policy Enabled</span>
            <input :id="enabledId" v-model="enabled" type="checkbox" class="ui-switch" />
          </label>
        </div>
      </fieldset>

      <fieldset class="bp-fieldset">
        <legend class="fieldset-legend">Retention &amp; GFS Schedule</legend>

        <div class="form-grid-4">
          <div class="field-group">
            <label :for="retId" class="field-label">Base Count</label>
            <input :id="retId" v-model="retentionCount" type="number" min="1" max="10000" class="input font-mono" />
          </div>
          <div class="field-group">
            <label :for="gfsDailyId" class="field-label">Daily (GFS)</label>
            <input :id="gfsDailyId" v-model="gfsDaily" data-testid="policy-gfs-daily" type="number" min="1" max="3650" placeholder="7" class="input font-mono" />
          </div>
          <div class="field-group">
            <label :for="gfsWeeklyId" class="field-label">Weekly (GFS)</label>
            <input :id="gfsWeeklyId" v-model="gfsWeekly" data-testid="policy-gfs-weekly" type="number" min="1" max="3650" placeholder="4" class="input font-mono" />
          </div>
          <div class="field-group">
            <label :for="gfsMonthlyId" class="field-label">Monthly (GFS)</label>
            <input :id="gfsMonthlyId" v-model="gfsMonthly" data-testid="policy-gfs-monthly" type="number" min="1" max="3650" placeholder="12" class="input font-mono" />
          </div>
        </div>

        <div class="setting-row-h">
          <div class="setting-row-info">
            <label :for="minFreeId" class="setting-row-label">Min Free Disk</label>
            <span v-if="minFreePreview" class="range-tag font-mono">{{ minFreePreview }}</span>
          </div>
          <div class="setting-row-control">
            <div class="input-unit-group is-compact num-wide">
              <input
                :id="minFreeId"
                v-model="minFreeBytes"
                data-testid="policy-min-free-bytes"
                type="number"
                min="1"
                max="1125899906842624"
                step="1"
                placeholder="1073741824"
                class="input font-mono text-right"
              />
              <span class="input-unit-addon">B</span>
            </div>
          </div>
        </div>
      </fieldset>

      <p v-if="visibleValidationError" :id="validationErrId" class="field-err" role="alert">{{ visibleValidationError }}</p>
    </form>

    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="submitting" @click="emit('close')">Cancel</button>
      <button
        type="submit"
        form="backup-policy-form"
        class="btn btn-primary"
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
.bp-form { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.bp-fieldset {
  margin: 0;
  padding: 0 0 16px;
  border: 0;
  border-bottom: 1px solid var(--color-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}
.bp-fieldset:last-of-type {
  padding-bottom: 0;
  border-bottom: 0;
}
.fieldset-legend {
  padding: 0;
  margin-bottom: 4px;
  border: 0;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.form-grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
.setting-row-h {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 10px 0;
  background-color: transparent;
  border: 0;
  border-bottom: 1px solid var(--color-border-row);
  border-radius: 0;
}
.bp-form .switch-card {
  padding: 10px 0;
  background-color: transparent;
  border: 0;
  border-bottom: 1px solid var(--color-border-row);
  border-radius: 0;
  box-shadow: none;
}
.bp-form .switch-card:hover:not(:has(.ui-switch:disabled)) {
  background-color: var(--bg-tonal-subtle);
  border-color: var(--color-border-row);
}
.bp-fieldset > .setting-row-h:last-child,
.bp-fieldset > .switch-card:last-child {
  border-bottom: 0;
}
.setting-row-info { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.setting-row-label { font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.setting-row-control { display: flex; justify-content: flex-end; align-items: center; }
.switch-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 16px; }
.switch-grid-2 > .switch-card { border-bottom: 0; }
.range-tag { font-size: 11px; color: var(--text-muted); }
.num-compact { width: 128px; }
.num-wide { width: 172px; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
@media (max-width: 767.98px) {
  .form-grid-2,
  .form-grid-3,
  .form-grid-4,
  .switch-grid-2,
  .setting-row-h { grid-template-columns: 1fr; }
  .switch-grid-2 > .switch-card:first-child { border-bottom: 1px solid var(--color-border-row); }
  .setting-row-control { justify-content: flex-start; }
  .num-compact,
  .num-wide { width: 100%; }
}
</style>
