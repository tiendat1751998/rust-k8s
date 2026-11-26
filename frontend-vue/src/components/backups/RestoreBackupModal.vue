<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  restoreBackupRun,
  validateSecretRef,
  validateX25519KeyInput,
  type BackupRunDto,
  type RestoreRunResponse,
} from '@/api/backups';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

const props = defineProps<{
  open: boolean;
  run: BackupRunDto | null;
}>();

const emit = defineEmits<{
  close: [];
  restored: [result: RestoreRunResponse];
}>();

const app = useAppStore();
const titleId = `rst-title-${useId()}`;
const srefId = `rst-sref-${useId()}`;
const privKeyId = `rst-priv-${useId()}`;

const dryRun = ref(true);
const secretRefOverride = ref('');
const x25519PrivateKey = ref('');
const revealKey = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

function wipeTransientKey(): void {
  x25519PrivateKey.value = '';
  revealKey.value = false;
}

function handleClose(): void {
  wipeTransientKey();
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
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      dryRun.value = true;
      secretRefOverride.value = '';
      wipeTransientKey();
      errorMessage.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      wipeTransientKey();
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  wipeTransientKey();
  window.removeEventListener('keydown', onKeydown);
});

const validationError = computed(() => {
  if (secretRefOverride.value.trim()) {
    const err = validateSecretRef(secretRefOverride.value);
    if (err) return err;
  }
  return validateX25519KeyInput(x25519PrivateKey.value, 'X25519 private key');
});

async function submitRestore(): Promise<void> {
  if (!props.run || validationError.value || submitting.value) return;
  submitting.value = true;
  errorMessage.value = null;
  const transientKey = x25519PrivateKey.value.trim();
  const sref = secretRefOverride.value.trim();

  try {
    let stepUpToken: string | undefined;
    if (!dryRun.value) {
      const token = await app.requestStepUp({
        actionSummary: 'Execute Live Backup Restore',
        resourceId: props.run.id,
        action: 'backup.restore',
        targetId: props.run.id,
      });
      if (!token) {
        errorMessage.value = 'Step-up TOTP verification was cancelled.';
        return;
      }
      stepUpToken = token;
    }

    const res = await restoreBackupRun(
      props.run.id,
      {
        dry_run: dryRun.value,
        ...(sref ? { secret_ref: sref } : {}),
        x25519_private_key: transientKey,
      },
      stepUpToken,
    );
    emit('restored', res.data);
    handleClose();
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Backup restore failed.';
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
          <h2 :id="titleId" class="modal-title">Restore Encrypted Snapshot</h2>
          <button type="button" class="btn btn-ghost btn-xs" aria-label="Close modal" :disabled="submitting" @click="handleClose">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <p class="modal-sub font-mono">Run {{ run.id }} · {{ run.artifact_uri ?? '--' }}</p>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span>{{ errorMessage }}</span>
        </div>

        <form class="rst-form" data-testid="restore-modal-form" @submit.prevent="submitRestore">
          <div class="mode-group">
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
                <div class="sub-copy">Overwrites target database or directory on edge node.</div>
              </div>
            </label>
          </div>

          <div class="field-group">
            <label :for="srefId" class="field-label">Secret Ref Override (Optional env:VAR_NAME)</label>
            <input :id="srefId" v-model="secretRefOverride" type="text" class="input font-mono" placeholder="env:PG_RESTORE_DSN" />
          </div>

          <div class="field-group">
            <label :for="privKeyId" class="field-label">Transient X25519 Private Key (Never Stored)</label>
            <div class="key-wrap">
              <input
                :id="privKeyId"
                v-model="x25519PrivateKey"
                data-testid="restore-private-key"
                :type="revealKey ? 'text' : 'password'"
                class="input font-mono key-input"
                autocomplete="off"
                placeholder="64-char hex or base64 X25519 private key"
              />
              <button
                type="button"
                class="btn btn-ghost btn-xs reveal-btn"
                :aria-label="revealKey ? 'Hide private key' : 'Reveal private key'"
                @click="revealKey = !revealKey"
              >
                <BaseIcon :name="revealKey ? 'eye-off' : 'eye'" :size="15" />
              </button>
            </div>
            <span class="sub-copy">Held strictly in local memory for this request and wiped immediately on completion or close.</span>
          </div>

          <p v-if="validationError" class="field-err">{{ validationError }}</p>

          <div class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="submitting || Boolean(validationError)">
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ dryRun ? 'Run Dry-Run Restore' : 'Execute Live Restore' }}</span>
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.restore-dialog { width: min(540px, 95vw); }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.modal-sub { margin-top: 4px; font-size: 11px; color: var(--text-muted); word-break: break-all; }
.modal-alert { margin-top: 12px; }
.rst-form { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; }
.mode-group { display: flex; flex-direction: column; gap: 8px; }
.radio-card { display: flex; align-items: flex-start; gap: 10px; padding: 10px; border: 1px solid var(--color-border-subtle); border-radius: var(--rounded-md); background-color: var(--bg-surface); cursor: pointer; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.key-wrap { position: relative; }
.key-input { padding-right: 38px; }
.reveal-btn { position: absolute; right: 4px; top: 50%; transform: translateY(-50%); }
.field-err { font-size: var(--text-caption); color: var(--color-status-offline); }
.modal-actions { display: flex; justify-content: flex-end; gap: 8px; }
</style>
