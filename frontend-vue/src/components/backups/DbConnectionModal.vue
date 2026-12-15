<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import {
  ACTION_DB_CONN_MUTATE,
  DB_ACCESS_MODE,
  DB_ENGINE,
  DB_TLS_MODE,
  DEFAULT_DB_HOST,
  DEFAULT_PG_PORT,
  PG_TLS_MODE_OPTIONS,
  REDIS_TLS_MODE_OPTIONS,
  buildDbConnCreateApprovalPayload,
  buildDbConnUpdateApprovalPayload,
  createDbConnection,
  defaultPortForEngine,
  defaultTlsForEngine,
  updateDbConnection,
  type CreateDbConnectionRequest,
  type DbAccessMode,
  type DbConnectionDto,
  type DbEngine,
  type DbTlsMode,
  type UpdateDbConnectionRequest,
} from '@/api/dbOps';
import type { HostSummaryDto } from '@/api/hosts';
import { VAULT_SECRET_KIND, isVaultSecretRef } from '@/api/vault';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SecretVaultSelect from '@/components/common/SecretVaultSelect.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  connection: DbConnectionDto | null;
  hosts: HostSummaryDto[];
}>();

const emit = defineEmits<{
  close: [];
  saved: [conn: DbConnectionDto];
}>();

const auth = useAuthStore();
const appStore = useAppStore();
const uid = useId();
const titleId = `dbconn-title-${uid}`;
const nameId = `dbconn-name-${uid}`;
const hostNodeId = `dbconn-node-${uid}`;
const engineId = `dbconn-engine-${uid}`;
const accessModeId = `dbconn-access-${uid}`;
const containerId = `dbconn-container-${uid}`;
const hostAddrId = `dbconn-host-${uid}`;
const portId = `dbconn-port-${uid}`;
const dbNameId = `dbconn-dbname-${uid}`;
const userId = `dbconn-user-${uid}`;
const pwId = `dbconn-pw-${uid}`;
const vaultId = `dbconn-vault-${uid}`;
const tlsId = `dbconn-tls-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const name = ref('');
const nodeId = ref('');
const dbEngine = ref<DbEngine>(DB_ENGINE.POSTGRES);
const accessMode = ref<DbAccessMode>(DB_ACCESS_MODE.DOCKER_CONTAINER);
const containerName = ref('');
const hostAddr = ref(DEFAULT_DB_HOST);
const port = ref<string | number>(String(DEFAULT_PG_PORT));
const portCustomized = ref(false);
const databaseName = ref('postgres');
const clearDatabaseName = ref(false);
const username = ref('');
const clearUsername = ref(false);
const dbPassword = ref('');
const vaultSecretRef = ref('');
const revealPassword = ref(false);
const clearPassword = ref(false);
const tlsMode = ref<DbTlsMode>(DB_TLS_MODE.PREFER);
const readOnlyOnly = ref(true);
const approvalRequestId = ref('');

const submitting = ref(false);
const errorMessage = ref<string | null>(null);

let submitController: AbortController | null = null;
let submitEpoch = 0;
let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const isEditMode = computed(() => Boolean(props.connection));
const isRedis = computed(() => dbEngine.value === DB_ENGINE.REDIS);
const isDockerAccess = computed(() => accessMode.value === DB_ACCESS_MODE.DOCKER_CONTAINER);
const tlsOptions = computed(() => (isRedis.value ? REDIS_TLS_MODE_OPTIONS : PG_TLS_MODE_OPTIONS));
const vaultSecretKind = computed(() =>
  isRedis.value ? VAULT_SECRET_KIND.REDIS_URL : VAULT_SECRET_KIND.POSTGRES_DSN,
);
const resolvedPasswordDraft = computed(() => {
  const refVal = vaultSecretRef.value.trim();
  if (refVal) {
    return isVaultSecretRef(refVal) ? refVal.toLowerCase() : refVal;
  }
  return dbPassword.value;
});

function parsePortValue(raw: string | number | null | undefined): number | null {
  const t = String(raw ?? '').trim();
  if (!t || !/^\d+$/.test(t)) return null;
  const n = Number.parseInt(t, 10);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

const approvalTargetId = computed(() =>
  isEditMode.value && props.connection ? props.connection.id : name.value.trim(),
);

const approvalPayload = computed<Record<string, unknown> | null>(() => {
  if (!auth.isAdmin || !name.value.trim() || !nodeId.value.trim()) return null;
  const ex = isEditMode.value ? props.connection : null;
  const spec = {
    node_id: nodeId.value.trim(),
    name: name.value.trim(),
    db_engine: dbEngine.value,
    access_mode: accessMode.value,
    container_name: isDockerAccess.value
      ? containerName.value.trim() || ex?.container_name || null
      : null,
    host: hostAddr.value.trim() || ex?.host || DEFAULT_DB_HOST,
    port: parsePortValue(port.value) ?? ex?.port ?? defaultPortForEngine(dbEngine.value),
    database_name: clearDatabaseName.value ? null : String(databaseName.value ?? '').trim() || ex?.database_name || null,
    username: clearUsername.value ? null : username.value.trim() || ex?.username || null,
    tls_mode: tlsMode.value,
    read_only_only: readOnlyOnly.value,
  };
  const pwChanged = Boolean(resolvedPasswordDraft.value.length > 0 || clearPassword.value);
  return ex
    ? buildDbConnUpdateApprovalPayload(ex.id, spec, pwChanged)
    : buildDbConnCreateApprovalPayload(spec, Boolean(resolvedPasswordDraft.value.length > 0));
});

watch(
  [
    nodeId,
    name,
    dbEngine,
    accessMode,
    containerName,
    hostAddr,
    port,
    databaseName,
    clearDatabaseName,
    username,
    clearUsername,
    tlsMode,
    readOnlyOnly,
    dbPassword,
    vaultSecretRef,
    clearPassword,
  ],
  () => {
    if (approvalRequestId.value) {
      approvalRequestId.value = '';
    }
  },
);

const validationError = computed<string | null>(() => {
  if (!auth.isAdmin) return 'Workspace Admin role is required to manage database connections.';
  if (!name.value.trim()) return 'Connection name is required.';
  if (!nodeId.value.trim()) return 'Select a target host node.';
  if (isDockerAccess.value && !containerName.value.trim()) {
    return 'Docker container name is required for Docker Container access mode.';
  }
  if (!isDockerAccess.value && !hostAddr.value.trim()) {
    return 'Host address is required for Host TCP access mode.';
  }
  if (parsePortValue(port.value) === null) return 'Port must be between 1 and 65535.';
  const rawDbName = String(databaseName.value ?? '').trim();
  if (isRedis.value && !clearDatabaseName.value && rawDbName) {
    const idx = /^\d+$/.test(rawDbName) ? Number.parseInt(rawDbName, 10) : -1;
    if (!Number.isInteger(idx) || idx < 0 || idx > 15) {
      return 'Redis DB index must be an integer between 0 and 15.';
    }
  }
  if (!auth.canBypassFourEyes && !APPROVAL_UUID_REGEX.test(approvalRequestId.value.trim())) {
    return 'Approved 4-Eyes ticket UUID is required in Team 4-Eyes mode.';
  }
  return null;
});

function wipeSecrets(): void {
  dbPassword.value = '';
  vaultSecretRef.value = '';
  revealPassword.value = false;
  approvalRequestId.value = '';
}

function abortActiveSubmit(): void {
  submitEpoch += 1;
  submitController?.abort();
  submitController = null;
  submitting.value = false;
  if (awaitingStepUp) {
    awaitingStepUp = false;
    appStore.cancelStepUp();
  }
}

function hydrateFromProps(): void {
  wipeSecrets();
  errorMessage.value = null;
  clearDatabaseName.value = false;
  clearUsername.value = false;
  clearPassword.value = false;
  portCustomized.value = false;
  if (props.connection) {
    name.value = props.connection.name;
    nodeId.value = props.connection.node_id;
    dbEngine.value = props.connection.db_engine;
    accessMode.value = props.connection.access_mode;
    containerName.value = props.connection.container_name ?? '';
    hostAddr.value = props.connection.host || DEFAULT_DB_HOST;
    port.value = String(props.connection.port);
    portCustomized.value = true;
    databaseName.value = props.connection.database_name ?? '';
    username.value = props.connection.username ?? '';
    tlsMode.value = props.connection.tls_mode;
    readOnlyOnly.value = props.connection.read_only_only;
  } else {
    name.value = '';
    nodeId.value = props.hosts[0]?.id ?? '';
    dbEngine.value = DB_ENGINE.POSTGRES;
    accessMode.value = DB_ACCESS_MODE.DOCKER_CONTAINER;
    containerName.value = '';
    hostAddr.value = DEFAULT_DB_HOST;
    port.value = String(DEFAULT_PG_PORT);
    databaseName.value = 'postgres';
    username.value = '';
    tlsMode.value = DB_TLS_MODE.PREFER;
    readOnlyOnly.value = true;
  }
}

function handleEngineChange(): void {
  if (!portCustomized.value) {
    port.value = String(defaultPortForEngine(dbEngine.value));
  }
  tlsMode.value = defaultTlsForEngine(dbEngine.value);
  if (!isEditMode.value) {
    databaseName.value = dbEngine.value === DB_ENGINE.REDIS ? '0' : 'postgres';
  }
}

function handleClose(): void {
  if (submitting.value) return;
  abortActiveSubmit();
  wipeSecrets();
  errorMessage.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !appStore.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  [() => props.open, () => props.connection?.id],
  async ([isOpen]) => {
    if (isOpen) {
      previousFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      hydrateFromProps();
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      abortActiveSubmit();
      wipeSecrets();
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

watch(vaultSecretRef, (next) => {
  if (next.trim()) {
    dbPassword.value = '';
    clearPassword.value = false;
  }
});

watch(dbPassword, (next) => {
  if (next.length > 0) {
    vaultSecretRef.value = '';
    clearPassword.value = false;
  }
});

watch(
  () => auth.workspaceId,
  () => {
    abortActiveSubmit();
    wipeSecrets();
  },
);

onBeforeUnmount(() => {
  abortActiveSubmit();
  wipeSecrets();
});

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortActiveSubmit();
  wipeSecrets();
});

async function handleSubmit(): Promise<void> {
  if (submitting.value || validationError.value) return;
  if (!auth.isAdmin) {
    errorMessage.value = 'Workspace Admin role is required to save database connections.';
    return;
  }

  submitting.value = true;
  errorMessage.value = null;
  submitEpoch += 1;
  const myEpoch = submitEpoch;
  submitController?.abort();
  const ctrl = new AbortController();
  submitController = ctrl;

  const cleanApproval = approvalRequestId.value.trim() || undefined;
  const pwDraft = resolvedPasswordDraft.value;
  const parsedPort = parsePortValue(port.value) ?? defaultPortForEngine(dbEngine.value);
  const cleanDbName = String(databaseName.value ?? '').trim();

  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await appStore.requestStepUp({
        actionSummary: isEditMode.value
          ? `Update DB Connection (${name.value.trim()})`
          : `Create DB Connection (${name.value.trim()})`,
        resourceId: approvalTargetId.value,
        action: ACTION_DB_CONN_MUTATE,
        targetId: approvalTargetId.value,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || myEpoch !== submitEpoch) return;

    let saved: DbConnectionDto;
    if (isEditMode.value && props.connection) {
      const req: UpdateDbConnectionRequest = {
        node_id: nodeId.value.trim(),
        name: name.value.trim(),
        access_mode: accessMode.value,
        container_name: isDockerAccess.value ? containerName.value.trim() : null,
        host: hostAddr.value.trim() || props.connection.host || DEFAULT_DB_HOST,
        port: parsedPort,
        tls_mode: tlsMode.value,
        read_only_only: readOnlyOnly.value,
        ...(clearDatabaseName.value
          ? { clear_database_name: true }
          : cleanDbName
            ? { database_name: cleanDbName }
            : {}),
        ...(clearUsername.value
          ? { clear_username: true }
          : username.value.trim()
            ? { username: username.value.trim() }
            : {}),
        ...(clearPassword.value
          ? { clear_password: true }
          : pwDraft.length > 0
            ? { password: pwDraft }
            : {}),
      };
      const res = await updateDbConnection(props.connection.id, req, stepUpToken, {
        approvalRequestId: cleanApproval,
        signal: ctrl.signal,
      });
      saved = res.data;
    } else {
      const req: CreateDbConnectionRequest = {
        node_id: nodeId.value.trim(),
        name: name.value.trim(),
        db_engine: dbEngine.value,
        access_mode: accessMode.value,
        ...(isDockerAccess.value ? { container_name: containerName.value.trim() } : {}),
        host: hostAddr.value.trim() || DEFAULT_DB_HOST,
        port: parsedPort,
        ...(cleanDbName ? { database_name: cleanDbName } : {}),
        ...(username.value.trim() ? { username: username.value.trim() } : {}),
        ...(pwDraft.length > 0 ? { password: pwDraft } : {}),
        tls_mode: tlsMode.value,
        read_only_only: readOnlyOnly.value,
      };
      const res = await createDbConnection(req, stepUpToken, {
        approvalRequestId: cleanApproval,
        signal: ctrl.signal,
      });
      saved = res.data;
    }

    if (myEpoch !== submitEpoch || ctrl.signal.aborted) return;
    wipeSecrets();
    emit('saved', saved);
  } catch (err) {
    if (isAbortError(err) || myEpoch !== submitEpoch) return;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to save database connection.';
  } finally {
    if (myEpoch === submitEpoch) submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="handleClose">
      <section class="modal-dialog db-modal" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">
              {{ isEditMode ? `Edit DB Connection · ${connection?.name}` : 'Add Database Connection' }}
            </h2>
            <div class="ro-row">
              <span
                v-if="readOnlyOnly"
                class="badge badge-emerald"
                data-testid="db-readonly-badge"
              >
                <BaseIcon name="lock" :size="12" /><span>Strict Read-Only Enforced</span>
              </span>
              <span
                v-else
                class="badge badge-amber"
                data-testid="db-readwrite-badge"
              >
                <BaseIcon name="shield-alert" :size="12" /><span>Read-Write (Governed)</span>
              </span>
              <span class="modal-sub">Encrypted credentials (Vault / EnvelopeCipher v2); Zero-SSH governance.</span>
            </div>
          </div>
          <button ref="closeBtnRef" type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close modal" :disabled="submitting" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <form class="db-form" @submit.prevent="handleSubmit">
          <div class="form-grid-2">
            <div class="field-group">
              <label :for="nameId" class="field-label">Connection Name</label>
              <input :id="nameId" v-model="name" type="text" class="input" placeholder="prod-postgres" maxlength="128" data-testid="db-conn-name-input" :disabled="submitting" />
            </div>
            <div class="field-group">
              <label :for="hostNodeId" class="field-label">Target Host Node</label>
              <select :id="hostNodeId" v-model="nodeId" class="select" data-testid="db-conn-node-select" :disabled="submitting">
                <option value="">Select host...</option>
                <option v-for="h in hosts" :key="h.id" :value="h.id">{{ h.hostname }} ({{ h.status }})</option>
              </select>
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="engineId" class="field-label">Database Engine</label>
              <select :id="engineId" v-model="dbEngine" class="select" data-testid="db-conn-engine-select" :disabled="submitting || isEditMode" @change="handleEngineChange">
                <option :value="DB_ENGINE.POSTGRES">PostgreSQL</option>
                <option :value="DB_ENGINE.REDIS">Redis</option>
              </select>
            </div>
            <div class="field-group">
              <label :for="accessModeId" class="field-label">Access Mode</label>
              <select :id="accessModeId" v-model="accessMode" class="select" data-testid="db-conn-access-select" :disabled="submitting">
                <option :value="DB_ACCESS_MODE.DOCKER_CONTAINER">Docker Container</option>
                <option :value="DB_ACCESS_MODE.HOST_TCP">Host TCP</option>
              </select>
            </div>
          </div>

          <div v-if="isDockerAccess" class="field-group">
            <label :for="containerId" class="field-label">Docker Container Name</label>
            <input :id="containerId" v-model="containerName" type="text" class="input font-mono" :placeholder="isRedis ? 'tiki_redis' : 'postgres_db'" data-testid="db-conn-container-input" :disabled="submitting" />
          </div>

          <div class="form-grid-3">
            <div class="field-group">
              <label :for="hostAddrId" class="field-label">Host</label>
              <input :id="hostAddrId" v-model="hostAddr" type="text" class="input font-mono" :placeholder="DEFAULT_DB_HOST" data-testid="db-conn-host-input" :disabled="submitting" />
            </div>
            <div class="field-group">
              <label :for="portId" class="field-label">Port</label>
              <input :id="portId" v-model="port" type="number" min="1" max="65535" class="input font-mono" data-testid="db-conn-port-input" :disabled="submitting" @input="portCustomized = true" />
            </div>
            <div class="field-group">
              <label :for="dbNameId" class="field-label">{{ isRedis ? 'Redis DB Index (0-15)' : 'Database Name' }}</label>
              <input :id="dbNameId" v-model="databaseName" type="text" class="input font-mono" :placeholder="isRedis ? '0' : 'postgres'" data-testid="db-conn-dbname-input" :disabled="submitting || clearDatabaseName" />
              <label v-if="isEditMode && connection?.database_name" class="mini-check">
                <input v-model="clearDatabaseName" type="checkbox" :disabled="submitting" />
                <span>Clear database</span>
              </label>
            </div>
          </div>

          <div class="field-group">
            <label :for="vaultId" class="field-label">Vault Credential Secret (Recommended)</label>
            <SecretVaultSelect
              :id="vaultId"
              v-model="vaultSecretRef"
              :secret-kind="vaultSecretKind"
              :scoped-node-id="nodeId || null"
              placeholder="Select a Vault secret (or enter direct password below)..."
              :disabled="submitting || clearPassword"
              test-id="db-conn-vault-secret"
            />
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="userId" class="field-label">Username (Optional)</label>
              <input :id="userId" v-model="username" type="text" class="input font-mono" autocomplete="off" :placeholder="isRedis ? 'default' : 'postgres'" data-testid="db-conn-username-input" :disabled="submitting || clearUsername" />
              <label v-if="isEditMode && connection?.username" class="mini-check">
                <input v-model="clearUsername" type="checkbox" :disabled="submitting" />
                <span>Clear username</span>
              </label>
            </div>
            <div class="field-group">
              <label :for="pwId" class="field-label">
                Direct Password {{ isEditMode && connection?.has_password ? '(Saved · Enter to Replace)' : '(Optional if Vault selected)' }}
              </label>
              <div class="input-secret-group">
                <input
                  :id="pwId"
                  v-model="dbPassword"
                  :type="revealPassword ? 'text' : 'password'"
                  class="input font-mono"
                  autocomplete="off"
                  :placeholder="vaultSecretRef ? 'Using selected Vault secret' : 'Database password'"
                  data-testid="db-conn-password-input"
                  :disabled="submitting || clearPassword || Boolean(vaultSecretRef)"
                />
                <button type="button" class="input-secret-btn" :aria-label="revealPassword ? 'Hide password' : 'Show password'" :disabled="submitting || clearPassword || Boolean(vaultSecretRef)" @click="revealPassword = !revealPassword">
                  <BaseIcon :name="revealPassword ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
              <label v-if="isEditMode && connection?.has_password" class="mini-check">
                <input v-model="clearPassword" type="checkbox" :disabled="submitting" />
                <span>Clear saved password</span>
              </label>
            </div>
          </div>

          <div class="form-grid-2">
            <div class="field-group">
              <label :for="tlsId" class="field-label">TLS Mode</label>
              <select :id="tlsId" v-model="tlsMode" class="select" data-testid="db-conn-tls-select" :disabled="submitting">
                <option v-for="opt in tlsOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option>
              </select>
            </div>
            <div class="field-group">
              <span class="field-label">Access Policy</span>
              <div class="segmented-control" role="group" aria-label="Database access policy">
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': readOnlyOnly }"
                  data-testid="db-mode-readonly"
                  :disabled="submitting"
                  @click="readOnlyOnly = true"
                >
                  Read-Only
                </button>
                <button
                  type="button"
                  class="segmented-btn"
                  :class="{ 'is-active': !readOnlyOnly }"
                  data-testid="db-mode-readwrite"
                  :disabled="submitting"
                  @click="readOnlyOnly = false"
                >
                  Read-Write (Governed)
                </button>
              </div>
            </div>
          </div>

          <FourEyesApprovalBar
            v-if="auth.isAdmin"
            v-model="approvalRequestId"
            :action-kind="ACTION_DB_CONN_MUTATE"
            :target-id="approvalTargetId"
            :payload="approvalPayload"
            input-test-id="db-conn-approval-input"
            mandatory
            :disabled="submitting"
          />

          <p v-if="validationError" class="validation-hint" role="status" data-testid="db-conn-validation-hint">
            {{ validationError }}
          </p>

          <footer class="modal-foot">
            <button type="button" class="btn btn-secondary btn-sm" :disabled="submitting" @click="handleClose">Cancel</button>
            <button type="submit" class="btn btn-primary btn-sm" data-testid="db-conn-save-btn" :disabled="submitting || Boolean(validationError)">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ isEditMode ? 'Save Connection' : 'Add Connection' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.db-modal { width: min(640px, 95vw); display: flex; flex-direction: column; gap: 14px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); }
.ro-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 6px; }
.modal-sub { font-size: 11px; color: var(--text-muted); }
.db-form { display: flex; flex-direction: column; gap: 12px; }
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.form-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.mini-check { display: inline-flex; align-items: center; gap: 6px; font-size: 11px; color: var(--text-muted); margin-top: 2px; }
.validation-hint { margin: 0; font-size: var(--text-caption); color: var(--color-status-warning); }
.modal-foot { display: flex; justify-content: flex-end; gap: 8px; padding-top: 8px; border-top: 1px solid var(--color-border-subtle); }
@media (max-width: 767.98px) {
  .form-grid-2, .form-grid-3 { grid-template-columns: 1fr; }
}
</style>
