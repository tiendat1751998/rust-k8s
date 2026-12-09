<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, useId, watch } from 'vue';
import {
  restoreBackupRun,
  rollbackBackupRun,
  validateOptionalUuid,
  validateSecretRef,
  validateTargetPathOrDb,
  validateX25519KeyInput,
  type BackupPolicyDto,
  type BackupRunDto,
  type RestoreRunResponse,
} from '@/api/backups';
import type { HostSummaryDto } from '@/api/hosts';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const props = withDefaults(
  defineProps<{
    open: boolean;
    run: BackupRunDto | null;
    mode?: 'restore' | 'rollback';
    hosts?: HostSummaryDto[];
    policy?: BackupPolicyDto | null;
    requireFourEyes?: boolean;
  }>(),
  {
    mode: 'restore',
    hosts: () => [],
    policy: null,
    requireFourEyes: false,
  },
);

const emit = defineEmits<{
  close: [];
  restored: [result: RestoreRunResponse];
}>();

const app = useAppStore();
const uid = useId();
const titleId = `rst-title-${uid}`;
const nodeSelectId = `rst-node-${uid}`;
const overrideId = `rst-ovr-${uid}`;
const overrideErrId = `rst-ovr-err-${uid}`;
const preSnapId = `rst-presnap-${uid}`;
const srefId = `rst-sref-${uid}`;
const srefErrId = `rst-sref-err-${uid}`;
const privKeyId = `rst-priv-${uid}`;
const privKeyErrId = `rst-priv-err-${uid}`;

const closeBtnRef = ref<HTMLButtonElement | null>(null);
const targetNodeId = ref('');
const targetOverride = ref('');
const createPreRestoreSnapshot = ref(true);
const dryRun = ref(true);
const secretRefOverride = ref('');
const x25519PrivateKey = ref('');
const approvalRequestId = ref('');
const revealKey = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
let awaitingStepUp = false;
let previousFocused: HTMLElement | null = null;

const targetNodeItems = computed<{ label: string; value: string }[]>(() => {
  const sourceId = props.policy?.node_id ?? props.run?.node_id;
  const items = props.hosts.map((h) => ({
    label: `${h.hostname}${h.id === sourceId ? ' (Source)' : ''}`,
    value: h.id,
  }));
  if (props.run && sourceId && !props.hosts.some((h) => h.id === sourceId)) {
    items.unshift({ label: `${sourceId.slice(0, 8)} (Source Node)`, value: sourceId });
  }
  return items;
});

function defaultPreRestoreForPolicy(pol: BackupPolicyDto | null): boolean {
  if (!pol) return true;
  if (typeof pol.driver_options?.create_pre_restore_snapshot === 'boolean') {
    return pol.driver_options.create_pre_restore_snapshot;
  }
  return pol.driver === 'postgres' || pol.driver === 'mysql' || pol.driver === 'mongodb';
}

function wipeTransientKey(): void {
  x25519PrivateKey.value = '';
  revealKey.value = false;
}

function handleClose(): void {
  wipeTransientKey();
  approvalRequestId.value = '';
  errorMessage.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => [props.open, props.run?.id, props.mode] as const,
  async ([isOpen]) => {
    if (isOpen && props.run) {
      previousFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      targetNodeId.value = props.policy?.node_id ?? props.run.node_id;
      targetOverride.value = '';
      createPreRestoreSnapshot.value = defaultPreRestoreForPolicy(props.policy);
      dryRun.value = props.mode === 'restore';
      secretRefOverride.value = '';
      approvalRequestId.value = '';
      wipeTransientKey();
      errorMessage.value = null;
      window.addEventListener('keydown', onKeydown);
      await nextTick();
      closeBtnRef.value?.focus();
    } else {
      wipeTransientKey();
      window.removeEventListener('keydown', onKeydown);
      previousFocused?.focus();
      previousFocused = null;
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  wipeTransientKey();
  window.removeEventListener('keydown', onKeydown);
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
});

const isRollbackMode = computed(() => props.mode === 'rollback');

const isCrossNode = computed(() => {
  if (!props.run || isRollbackMode.value) return false;
  const baseNode = props.policy?.node_id ?? props.run.node_id;
  return Boolean(targetNodeId.value && targetNodeId.value !== baseNode);
});

const isDistinctCloneTarget = computed(() => {
  if (isRollbackMode.value) return false;
  const ovr = targetOverride.value.trim();
  if (!ovr) return false;
  return ovr !== (props.policy?.target_path_or_db ?? '');
});

const showLiveOverwriteWarning = computed(() => {
  if (isRollbackMode.value) return true;
  return !dryRun.value && !isCrossNode.value && !isDistinctCloneTarget.value;
});

const showFourEyesInput = computed(() =>
  Boolean(props.requireFourEyes && (isRollbackMode.value || !dryRun.value)),
);

const restoreApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.run || !showFourEyesInput.value) return null;
  const sref = secretRefOverride.value.trim() || null;
  if (isRollbackMode.value) {
    return {
      action: 'rollback',
      source_run_id: props.run.id,
      pre_restore_run_id: props.run.pre_restore_run_id ?? null,
      secret_ref: sref,
    };
  }
  return {
    dry_run: false,
    secret_ref: sref,
    target_node_id: isCrossNode.value ? targetNodeId.value : null,
    target_path_or_db_override: targetOverride.value.trim() || null,
    create_pre_restore_snapshot: createPreRestoreSnapshot.value,
  };
});

const effectiveRollbackTarget = computed(() => {
  const metaTarget = props.run?.run_metadata?.effective_target_path_or_db;
  if (typeof metaTarget === 'string' && metaTarget.trim()) return metaTarget;
  return props.policy?.target_path_or_db ?? '--';
});

const targetOverrideError = computed(() => {
  if (isRollbackMode.value) return null;
  const ovr = targetOverride.value.trim();
  if (!ovr || !props.policy?.driver) return null;
  return validateTargetPathOrDb(props.policy.driver, ovr);
});

const secretRefError = computed(() => {
  const sref = secretRefOverride.value.trim();
  return sref ? validateSecretRef(sref) : null;
});

const approvalError = computed(() => {
  if (!showFourEyesInput.value) return null;
  return validateOptionalUuid(approvalRequestId.value, '4-Eyes approval request ID');
});

const privKeyError = computed(() =>
  validateX25519KeyInput(x25519PrivateKey.value, 'X25519 private key'),
);

const validationError = computed(
  () =>
    targetOverrideError.value ??
    secretRefError.value ??
    approvalError.value ??
    privKeyError.value ??
    null,
);

const submitLabel = computed(() => {
  if (isRollbackMode.value) return 'Execute 1-Click Rollback';
  return dryRun.value ? 'Run Dry-Run Restore' : 'Execute Live Restore';
});

async function submitModal(): Promise<void> {
  if (!props.run || validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;

  const runId = props.run.id;
  const transientKey = x25519PrivateKey.value.trim();
  const sref = secretRefOverride.value.trim();
  const cleanOverride = targetOverride.value.trim();
  const cleanApproval = showFourEyesInput.value && approvalRequestId.value.trim()
    ? approvalRequestId.value.trim()
    : undefined;

  try {
    let stepUpToken: string | undefined;
    if (isRollbackMode.value || !dryRun.value) {
      awaitingStepUp = true;
      try {
        const token = await app.requestStepUp({
          actionSummary: isRollbackMode.value
            ? 'Execute 1-Click Backup Rollback'
            : 'Execute Live Backup Restore',
          resourceId: runId,
          action: isRollbackMode.value ? 'backup.rollback' : 'backup.restore',
          targetId: runId,
        });
        if (!token) {
          errorMessage.value = 'Step-up TOTP verification was cancelled.';
          return;
        }
        stepUpToken = token;
      } finally {
        awaitingStepUp = false;
      }
    }

    const res = isRollbackMode.value
      ? await rollbackBackupRun(
          runId,
          {
            ...(sref ? { secret_ref: sref } : {}),
            x25519_private_key: transientKey,
          },
          stepUpToken,
          cleanApproval,
        )
      : await restoreBackupRun(
          runId,
          {
            dry_run: dryRun.value,
            ...(sref ? { secret_ref: sref } : {}),
            ...(isCrossNode.value ? { target_node_id: targetNodeId.value } : {}),
            ...(cleanOverride ? { target_path_or_db_override: cleanOverride } : {}),
            ...(!dryRun.value ? { create_pre_restore_snapshot: createPreRestoreSnapshot.value } : {}),
            x25519_private_key: transientKey,
          },
          stepUpToken,
          cleanApproval,
        );

    emit('restored', res.data);
    handleClose();
  } catch (err) {
    errorMessage.value = err instanceof Error
      ? err.message
      : isRollbackMode.value
        ? 'Backup rollback failed.'
        : 'Backup restore failed.';
  } finally {
    wipeTransientKey();
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && run" class="modal-backdrop" @click.self="!submitting && handleClose()">
      <section class="modal-dialog restore-dialog" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <h2 :id="titleId" class="modal-title">
            {{ isRollbackMode ? '1-Click Pre-Restore Rollback' : 'Restore Encrypted Snapshot' }}
          </h2>
          <button
            ref="closeBtnRef"
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Close modal"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="modal-sub font-mono">Run {{ run.id.slice(0, 8) }}</p>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
        </div>

        <form class="rst-form" data-testid="restore-modal-form" @submit.prevent="submitModal">
          <!-- Layer 1: Target & Pre-Restore Safety -->
          <fieldset class="layer-fieldset">
            <legend class="layer-legend">Layer 1 · Target &amp; Safety</legend>

            <div v-if="isRollbackMode" class="rollback-summary">
              <div class="rb-row">
                <span class="sub-copy">Pre-Restore Snapshot</span>
                <code class="font-mono">{{ run.pre_restore_run_id }}</code>
              </div>
              <div class="rb-row">
                <span class="sub-copy">Effective Target</span>
                <code class="font-mono">{{ effectiveRollbackTarget }}</code>
              </div>
              <p class="sub-copy">
                Restores the target directly from the verified pre-restore safety snapshot without spawning a nested snapshot.
              </p>
            </div>

            <template v-else>
              <div class="form-grid-2">
                <div class="field-group">
                  <label :for="nodeSelectId" class="field-label">Target Node</label>
                  <USelect
                    :id="nodeSelectId"
                    v-model="targetNodeId"
                    :items="targetNodeItems"
                    value-key="value"
                    label-key="label"
                    data-testid="restore-target-node"
                    size="sm"
                    class="w-full"
                    :ui="{ ...MODAL_SELECT_UI }"
                    aria-label="Target Node"
                  />
                </div>

                <div class="field-group">
                  <label :for="overrideId" class="field-label">Clone Target Override</label>
                  <input
                    :id="overrideId"
                    v-model="targetOverride"
                    data-testid="restore-target-override"
                    type="text"
                    class="input font-mono"
                    :placeholder="policy?.target_path_or_db ?? 'Leave blank for in-place'"
                    :aria-invalid="Boolean(targetOverrideError)"
                    :aria-describedby="targetOverrideError ? overrideErrId : undefined"
                  />
                </div>
              </div>
              <span v-if="targetOverrideError" :id="overrideErrId" class="field-err">{{ targetOverrideError }}</span>

              <label v-if="!dryRun" class="switch-card" :for="preSnapId">
                <span>Create Pre-Restore Safety Snapshot</span>
                <input
                  :id="preSnapId"
                  v-model="createPreRestoreSnapshot"
                  data-testid="restore-pre-snapshot-checkbox"
                  type="checkbox"
                  class="ui-switch"
                />
              </label>
            </template>
          </fieldset>

          <!-- Layer 2: Mode, Secret Ref, Transient Key & 4-Eyes -->
          <fieldset class="layer-fieldset">
            <legend class="layer-legend">Layer 2 · Execution Mode &amp; Key Material</legend>

            <div v-if="!isRollbackMode" class="mode-group">
              <label class="radio-card">
                <input v-model="dryRun" type="radio" :value="true" />
                <div>
                  <div class="font-semibold">Dry-Run Verification</div>
                  <div class="sub-copy">Decrypt &amp; verify payload stream without overwriting target data.</div>
                </div>
              </label>
              <label class="radio-card">
                <input v-model="dryRun" type="radio" :value="false" data-testid="restore-mode-live" />
                <div>
                  <div class="font-semibold">Live Restore (Step-Up TOTP Required)</div>
                  <div class="sub-copy">Streams archive to target node and applies restored state.</div>
                </div>
              </label>
            </div>

            <div v-if="showLiveOverwriteWarning" class="warn-banner" data-testid="restore-destructive-warning" role="status">
              <BaseIcon name="alert-circle" :size="15" />
              <span>
                {{
                  isRollbackMode
                    ? 'Destructive live overwrite: rolling back will replace the current target state with the pre-restore snapshot.'
                    : 'Destructive in-place overwrite: live restore targets the original node and database/path.'
                }}
              </span>
            </div>
            <div v-else-if="!isRollbackMode && !dryRun" class="isolated-note" data-testid="restore-isolated-target-note">
              <span class="badge badge-neutral">Isolated Target</span>
              <span class="sub-copy">Restoring to a distinct clone target or alternate node; source database/path stays untouched.</span>
            </div>

            <div class="field-group">
              <label :for="srefId" class="field-label">Secret Ref Override</label>
              <input
                :id="srefId"
                v-model="secretRefOverride"
                data-testid="restore-secret-ref"
                type="text"
                class="input font-mono"
                placeholder="env:PG_RESTORE_DSN"
                :aria-invalid="Boolean(secretRefError)"
                :aria-describedby="secretRefError ? srefErrId : undefined"
              />
              <span v-if="secretRefError" :id="srefErrId" class="field-err">{{ secretRefError }}</span>
            </div>

            <div class="field-group">
              <label :for="privKeyId" class="field-label">X25519 Private Key</label>
              <div class="input-secret-group">
                <input
                  :id="privKeyId"
                  v-model="x25519PrivateKey"
                  data-testid="restore-private-key"
                  :type="revealKey ? 'text' : 'password'"
                  class="input font-mono"
                  autocomplete="off"
                  placeholder="64-char hex or base64 (never stored)"
                  :aria-invalid="Boolean(privKeyError)"
                  :aria-describedby="privKeyError ? privKeyErrId : undefined"
                />
                <button
                  type="button"
                  class="input-secret-btn"
                  :aria-label="revealKey ? 'Hide private key' : 'Reveal private key'"
                  :aria-pressed="revealKey"
                  @click="revealKey = !revealKey"
                >
                  <BaseIcon :name="revealKey ? 'eye-off' : 'eye'" :size="14" />
                </button>
              </div>
              <span v-if="privKeyError" :id="privKeyErrId" class="field-err">{{ privKeyError }}</span>
            </div>

            <FourEyesApprovalBar
              v-if="showFourEyesInput"
              v-model="approvalRequestId"
              :action-kind="isRollbackMode ? 'backup.rollback' : 'backup.restore'"
              :target-id="run.id"
              :target-label="`Run ${run.id.slice(0, 8)}`"
              :payload="restoreApprovalPayload"
              :mandatory="true"
              :reason="isRollbackMode ? `Rollback backup run ${run.id.slice(0, 8)}` : `Live restore backup run ${run.id.slice(0, 8)}`"
              input-test-id="restore-approval-request-id"
              queue-btn-test-id="restore-queue-approval-btn"
              toggle-helper-test-id="restore-toggle-helper"
              :disabled="submitting"
            />
          </fieldset>

          <!-- Layer 3: Step-Up Gate Summary -->
          <div class="layer3-note">
            <BaseIcon name="shield" :size="14" />
            <span class="sub-copy">
              Layer 3 · Authorization bound to 30s Step-Up TOTP (<code>{{ isRollbackMode ? 'backup.rollback' : 'backup.restore' }}</code>).
            </span>
          </div>

          <p v-if="validationError" class="field-err">{{ validationError }}</p>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">Cancel</button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="restore-submit-btn"
              :disabled="submitting || Boolean(validationError)"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ submitLabel }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.restore-dialog { width: min(600px, 96vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 4px; font-size: 11px; color: var(--text-muted); word-break: break-all; }
.modal-alert { margin-top: 12px; }
.rst-form { margin-top: 16px; display: flex; flex-direction: column; gap: 16px; }
.layer-fieldset {
  margin: 0;
  padding: 0;
  border: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.layer-legend {
  width: 100%;
  padding: 0 0 8px;
  border-bottom: 1px solid var(--color-border-strong);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
}
.form-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.rollback-summary {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  border: 1px solid var(--color-border-subtle);
}
.rb-row { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; font-size: var(--text-caption); }
.mode-group { display: flex; flex-direction: column; gap: 8px; }
.radio-card {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 12px;
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  background-color: var(--bg-surface);
  cursor: pointer;
}
.warn-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
  color: var(--color-status-warning);
  font-size: var(--text-caption);
}
.isolated-note,
.layer3-note {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.sub-copy { font-size: 11px; color: var(--text-muted); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
@media (max-width: 767.98px) {
  .form-grid-2 { grid-template-columns: 1fr; }
}
</style>
