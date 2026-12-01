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

const name = ref('');
const selectedNodeId = ref('');
const driver = ref<BackupDriver>('postgres');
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

const targetDirty = ref(false);
const secretDirty = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
let saveController: AbortController | null = null;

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
      driver.value = 'postgres';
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
  if (nextDriver !== 'mongodb') {
    mongoOplog.value = false;
  }
  if (nextDriver !== 'mysql') {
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
  if (driver.value === 'volume_dir') {
    return {
      label: 'Host Volume / Directory Path',
      placeholder: '/var/lib/app-data',
      hint: 'Absolute host path only (e.g. /var/lib/app-data). Protected system directories (/etc, /usr, /var/run) and .. traversal are blocked.',
    };
  }
  if (driver.value === 'valkey') {
    return {
      label: 'Valkey RDB Path or Container Target',
      placeholder: '/var/lib/valkey/dump.rdb',
      hint: 'Host RDB (/var/lib/valkey/dump.rdb), systemd:<unit>:</abs/dump.rdb>, or docker:<container>:</abs/dump.rdb>.',
    };
  }
  return {
    label: 'Database Name or Docker Target',
    placeholder: 'app_prod or docker:db-ctr/app_prod',
    hint: 'Host database name (app_prod) or Docker exec target docker:<container>/<db>. Pass credentials via env:VAR_NAME only.',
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
    mongo_oplog: driver.value === 'mongodb' ? mongoOplog.value : false,
    mysql_gtid_purged_off: driver.value === 'mysql' ? mysqlGtidPurgedOff.value : false,
    strip_definer: driver.value === 'mysql' ? stripDefiner.value : false,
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
    (!name.value.trim() ? 'Policy name is required.' : null) ??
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

async function submitPolicy(): Promise<void> {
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
    subtitle="Zero-knowledge X25519+AES-256-GCM policy across 5 drivers"
    width="min(580px, 100vw)"
    @close="emit('close')"
  >
    <div v-if="errorMessage" class="alert-banner drawer-alert" role="alert">
      <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
    </div>

    <form id="backup-policy-form" class="bp-form" @submit.prevent="submitPolicy">
      <div class="field-group">
        <label :for="nameId" class="field-label">Policy Name</label>
        <input
          :id="nameId"
          v-model="name"
          data-testid="policy-name-input"
          type="text"
          class="input input-sm"
          placeholder="mysql-orders-nightly"
          maxlength="120"
          required
        />
      </div>

      <div class="form-grid-2">
        <div class="field-group">
          <label :for="nodeId" class="field-label">Target Edge Node</label>
          <select :id="nodeId" v-model="selectedNodeId" class="select select-sm">
            <option v-if="hosts.length === 0 && !policy" value="" disabled>No enrolled nodes available</option>
            <option v-if="policy && !hosts.some((h) => h.id === policy?.node_id)" :value="policy.node_id">
              {{ policy.node_id.slice(0, 8) }}
            </option>
            <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }}</option>
          </select>
        </div>
        <div class="field-group">
          <label :for="driverId" class="field-label">Driver</label>
          <select :id="driverId" v-model="driver" data-testid="policy-driver-select" class="select select-sm">
            <option value="postgres">PostgreSQL</option>
            <option value="mysql">MySQL / MariaDB</option>
            <option value="mongodb">MongoDB</option>
            <option value="valkey">Valkey / Redis</option>
            <option value="volume_dir">Volume Directory</option>
          </select>
        </div>
      </div>

      <div class="field-group">
        <label :for="targetId" class="field-label">{{ targetFieldMeta.label }}</label>
        <input
          :id="targetId"
          v-model="targetPathOrDb"
          data-testid="policy-target-input"
          type="text"
          class="input input-sm font-mono"
          :placeholder="targetFieldMeta.placeholder"
          :aria-invalid="Boolean(targetError)"
          :aria-describedby="targetError ? targetErrId : undefined"
          required
          @input="targetDirty = true"
        />
        <span class="helper-copy">{{ targetFieldMeta.hint }}</span>
        <span v-if="targetError" :id="targetErrId" class="field-err">{{ targetError }}</span>
      </div>

      <div class="field-group">
        <label :for="secretRefId" class="field-label">Secret Ref (env:VAR_NAME only)</label>
        <input
          :id="secretRefId"
          v-model="secretRef"
          data-testid="policy-secret-ref-input"
          type="text"
          class="input input-sm font-mono"
          placeholder="env:PG_BACKUP_DSN"
          :aria-invalid="Boolean(secretRefError)"
          :aria-describedby="secretRefError ? secretRefErrId : undefined"
          @input="secretDirty = true"
        />
        <span class="helper-copy">
          Resolved from <code>/etc/k8s-agent/secrets.env</code> (0600) on target node; never paste raw passwords or DSNs here.
        </span>
        <span v-if="secretRefError" :id="secretRefErrId" class="field-err">{{ secretRefError }}</span>
      </div>

      <fieldset v-if="supportsReplica || driver === 'mongodb' || driver === 'mysql'" class="bp-fieldset">
        <legend class="fieldset-legend">Driver &amp; Replica Options</legend>

        <template v-if="supportsReplica">
          <div class="setting-row-h">
            <div class="setting-row-info">
              <label :for="preferReplicaId" class="setting-row-label">Prefer Replica / Standby</label>
              <span class="helper-copy">Verify standby recovery/replication before dumping.</span>
            </div>
            <div class="setting-row-control">
              <input :id="preferReplicaId" v-model="preferReplica" data-testid="policy-prefer-replica" type="checkbox" />
            </div>
          </div>

          <div class="setting-row-h">
            <div class="setting-row-info">
              <label :for="maxLagId" class="setting-row-label">Max Replica Lag (secs)</label>
              <span class="helper-copy">Optional ceiling (1–86400s) before aborting stale replica reads.</span>
            </div>
            <div class="setting-row-control">
              <input
                :id="maxLagId"
                v-model="maxReplicaLagSecs"
                data-testid="policy-max-replica-lag"
                type="number"
                min="1"
                max="86400"
                step="1"
                placeholder="30"
                class="input input-sm font-mono text-right num-compact"
              />
            </div>
          </div>
        </template>

        <div v-if="driver === 'mongodb'" class="setting-row-h">
          <div class="setting-row-info">
            <label :for="mongoOplogId" class="setting-row-label">Capture MongoDB Oplog</label>
            <span class="helper-copy">Passes <code>--oplog</code> for point-in-time snapshot consistency.</span>
          </div>
          <div class="setting-row-control">
            <input :id="mongoOplogId" v-model="mongoOplog" data-testid="policy-mongo-oplog" type="checkbox" />
          </div>
        </div>

        <template v-if="driver === 'mysql'">
          <div class="setting-row-h">
            <div class="setting-row-info">
              <label :for="mysqlGtidId" class="setting-row-label">Strip GTID Purged on Restore</label>
              <span class="helper-copy">Applies <code>--set-gtid-purged=OFF</code> for clean cross-node restore.</span>
            </div>
            <div class="setting-row-control">
              <input :id="mysqlGtidId" v-model="mysqlGtidPurgedOff" data-testid="policy-mysql-gtid-off" type="checkbox" />
            </div>
          </div>

          <div class="setting-row-h">
            <div class="setting-row-info">
              <label :for="stripDefinerId" class="setting-row-label">Strip DEFINER Clauses</label>
              <span class="helper-copy">Removes privileged <code>DEFINER=</code> clauses during SQL restore.</span>
            </div>
            <div class="setting-row-control">
              <input :id="stripDefinerId" v-model="stripDefiner" data-testid="policy-strip-definer" type="checkbox" />
            </div>
          </div>
        </template>
      </fieldset>

      <fieldset class="bp-fieldset">
        <legend class="fieldset-legend">Destination, Execution &amp; Throttling</legend>

        <div class="form-grid-2">
          <div class="field-group">
            <label :for="destKindId" class="field-label">Destination Kind</label>
            <select :id="destKindId" v-model="destKind" class="select select-sm">
              <option value="s3_worm">S3 WORM</option>
              <option value="local_nfs">Local NFS</option>
            </select>
          </div>
          <div class="field-group">
            <label :for="destUriId" class="field-label">Destination URI / Path</label>
            <input :id="destUriId" v-model="destUri" type="text" class="input input-sm font-mono" :aria-invalid="Boolean(destUriError)" required />
          </div>
        </div>

        <div class="form-grid-3">
          <div class="field-group">
            <label :for="cronId" class="field-label">Cron (5-field UTC)</label>
            <input :id="cronId" v-model="cronExpr" type="text" class="input input-sm font-mono" :aria-invalid="Boolean(cronError)" placeholder="0 2 * * *" />
          </div>
          <div class="field-group">
            <label :for="timeoutId" class="field-label">Timeout (60–14400s)</label>
            <input
              :id="timeoutId"
              v-model="timeoutSecs"
              data-testid="policy-timeout-input"
              type="number"
              min="60"
              max="14400"
              step="1"
              :aria-invalid="Boolean(timeoutError)"
              class="input input-sm font-mono"
            />
          </div>
          <div class="field-group">
            <label :for="bwlimitId" class="field-label">Bandwidth (kbps)</label>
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
              class="input input-sm font-mono"
            />
          </div>
        </div>

        <div class="field-group">
          <label :for="pubId" class="field-label">X25519 Recipient Public Key (32-byte hex or base64)</label>
          <input :id="pubId" v-model="x25519PublicKey" type="text" class="input input-sm font-mono" :aria-invalid="Boolean(pubKeyError)" autocomplete="off" />
        </div>

        <div class="check-stack">
          <label class="check-row" :for="autoVerifyId">
            <input :id="autoVerifyId" v-model="autoVerify" data-testid="policy-auto-verify" type="checkbox" />
            <span>Auto-verify K8SBK1 header &amp; SHA-256 digest after completion</span>
          </label>
          <label class="check-row" :for="enabledId">
            <input :id="enabledId" v-model="enabled" type="checkbox" />
            <span>Policy Enabled</span>
          </label>
        </div>
      </fieldset>

      <fieldset class="bp-fieldset">
        <legend class="fieldset-legend">Retention &amp; GFS Schedule</legend>

        <div class="form-grid-4">
          <div class="field-group">
            <label :for="retId" class="field-label">Base Count</label>
            <input :id="retId" v-model="retentionCount" type="number" min="1" max="10000" class="input input-sm font-mono" />
          </div>
          <div class="field-group">
            <label :for="gfsDailyId" class="field-label">Daily (GFS)</label>
            <input :id="gfsDailyId" v-model="gfsDaily" data-testid="policy-gfs-daily" type="number" min="1" max="3650" placeholder="7" class="input input-sm font-mono" />
          </div>
          <div class="field-group">
            <label :for="gfsWeeklyId" class="field-label">Weekly (GFS)</label>
            <input :id="gfsWeeklyId" v-model="gfsWeekly" data-testid="policy-gfs-weekly" type="number" min="1" max="3650" placeholder="4" class="input input-sm font-mono" />
          </div>
          <div class="field-group">
            <label :for="gfsMonthlyId" class="field-label">Monthly (GFS)</label>
            <input :id="gfsMonthlyId" v-model="gfsMonthly" data-testid="policy-gfs-monthly" type="number" min="1" max="3650" placeholder="12" class="input input-sm font-mono" />
          </div>
        </div>

        <div class="setting-row-h">
          <div class="setting-row-info">
            <label :for="minFreeId" class="setting-row-label">Minimum Free Disk Bytes</label>
            <span class="helper-copy">
              Optional staging headroom floor (default 1 GiB){{ minFreePreview ? ` · ${minFreePreview}` : '' }}.
            </span>
          </div>
          <div class="setting-row-control">
            <input
              :id="minFreeId"
              v-model="minFreeBytes"
              data-testid="policy-min-free-bytes"
              type="number"
              min="1"
              max="1125899906842624"
              step="1"
              placeholder="1073741824"
              class="input input-sm font-mono text-right num-wide"
            />
          </div>
        </div>
      </fieldset>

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
.bp-form { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.bp-fieldset {
  margin: 0;
  padding: 0;
  border: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.fieldset-legend {
  width: 100%;
  padding: 0 0 6px;
  margin-bottom: 2px;
  border-bottom: 1px solid var(--color-border-strong);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.form-grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
.setting-row-h {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px solid var(--color-border-subtle);
}
.setting-row-h:last-child { border-bottom: 0; }
.setting-row-info { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.setting-row-label { font-size: var(--text-body-sm); font-weight: 500; color: var(--text-primary); }
.setting-row-control { display: flex; justify-content: flex-end; align-items: center; }
.num-compact { width: 110px; }
.num-wide { width: 156px; }
.helper-copy { font-size: 11px; color: var(--text-muted); line-height: 1.4; }
.check-stack { display: flex; flex-direction: column; gap: 6px; }
.check-row { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-body-sm); cursor: pointer; }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
@media (max-width: 767.98px) {
  .form-grid-2,
  .form-grid-3,
  .form-grid-4,
  .setting-row-h { grid-template-columns: 1fr; }
  .setting-row-control { justify-content: flex-start; }
  .num-compact,
  .num-wide { width: 100%; text-align: left; }
}
</style>
