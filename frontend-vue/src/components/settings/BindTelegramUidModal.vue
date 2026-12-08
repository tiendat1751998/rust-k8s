<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  APPROVAL_UUID_REGEX,
  createApproval,
} from '@/api/approvals';
import {
  ACTION_MEMBER_BIND_TELEGRAM,
  bindTelegramMember,
  buildTelegramBindApprovalHelper,
  buildTelegramBindApprovalPayload,
  validateTelegramUserId,
  type TelegramMemberDto,
} from '@/api/m6Gov';
import { useAppStore } from '@/stores/appStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';

const props = defineProps<{
  open: boolean;
  member: TelegramMemberDto | null;
  currentUserId: string;
}>();

const emit = defineEmits<{
  close: [];
  saved: [member: TelegramMemberDto];
}>();

const app = useAppStore();
const titleId = `tg-bind-title-${useId()}`;
const uidInputId = `tg-uid-${useId()}`;
const uidErrId = `tg-uid-err-${useId()}`;
const appInputId = `tg-app-${useId()}`;
const appErrId = `tg-app-err-${useId()}`;

const uidRaw = ref('');
const approvalRequestId = ref('');
const submitting = ref(false);
const queueingApproval = ref(false);
const errorMessage = ref<string | null>(null);
const approvalNotice = ref<string | null>(null);

const isSelfBind = computed(
  () => Boolean(props.member && props.currentUserId && props.member.user_id === props.currentUserId),
);

const parsedUidResult = computed(() => validateTelegramUserId(uidRaw.value));

const approvalError = computed<string | null>(() => {
  if (isSelfBind.value) return null;
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) {
    return 'Approved 4-Eyes X-Approval-Request-Id UUID is required when binding another member.';
  }
  return APPROVAL_UUID_REGEX.test(trimmed)
    ? null
    : 'X-Approval-Request-Id must be a valid UUID.';
});

const approvalHelperBundle = computed(() => {
  if (!props.member || !parsedUidResult.value.ok) return null;
  return buildTelegramBindApprovalHelper(props.member.user_id, parsedUidResult.value.value);
});

const canSubmit = computed(
  () =>
    Boolean(props.member) &&
    parsedUidResult.value.ok &&
    !approvalError.value &&
    !submitting.value,
);

function handleClose(): void {
  if (submitting.value) return;
  errorMessage.value = null;
  approvalNotice.value = null;
  emit('close');
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    handleClose();
  }
}

watch(
  () => [props.open, props.member?.user_id] as const,
  ([isOpen]) => {
    if (isOpen && props.member) {
      uidRaw.value =
        props.member.telegram_user_id !== null && props.member.telegram_user_id !== undefined
          ? String(props.member.telegram_user_id)
          : '';
      approvalRequestId.value = '';
      errorMessage.value = null;
      approvalNotice.value = null;
      window.addEventListener('keydown', onKeydown);
    } else {
      window.removeEventListener('keydown', onKeydown);
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
});

async function handleQueueApproval(): Promise<void> {
  if (!props.member || isSelfBind.value || !parsedUidResult.value.ok || queueingApproval.value) {
    return;
  }
  queueingApproval.value = true;
  errorMessage.value = null;
  try {
    const res = await createApproval({
      action_kind: ACTION_MEMBER_BIND_TELEGRAM,
      target_id: props.member.user_id,
      payload: buildTelegramBindApprovalPayload(props.member.user_id, parsedUidResult.value.value),
      reason: `Bind Telegram UID for ${props.member.email}`,
    });
    approvalRequestId.value = res.data.id;
    approvalNotice.value = `Queued 4-Eyes Change Request ${res.data.id}. Have a peer admin approve it before submitting.`;
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to queue 4-Eyes approval request.';
  } finally {
    queueingApproval.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  if (!props.member || !canSubmit.value) return;
  const target = props.member;
  const tgUid = parsedUidResult.value.value;
  const approval = isSelfBind.value ? undefined : approvalRequestId.value.trim();

  submitting.value = true;
  errorMessage.value = null;
  try {
    const res = await bindTelegramMember(target.user_id, tgUid, approval);
    emit('saved', res.data);
    emit('close');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : 'Failed to update Telegram binding.';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div v-if="open && member" class="modal-backdrop" @click.self="handleClose">
      <section class="modal-dialog tg-modal" role="dialog" aria-modal="true" :aria-labelledby="titleId">
        <header class="modal-head">
          <div>
            <h2 :id="titleId" class="modal-title">Bind Telegram 4-Eyes UID</h2>
            <p class="modal-sub font-mono">{{ member.display_name }} · {{ member.email }}</p>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-xs icon-btn"
            aria-label="Close modal"
            :disabled="submitting"
            @click="handleClose"
          >
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div v-if="errorMessage" class="alert-banner modal-alert" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <div v-if="approvalNotice" class="notice-banner modal-alert" role="status">
          <span>{{ approvalNotice }}</span>
        </div>

        <form class="tg-form" data-testid="tg-bind-form" @submit.prevent="handleSubmit">
          <div class="field-group">
            <label :for="uidInputId" class="field-label">Telegram Numeric User ID (blank to unbind)</label>
            <input
              :id="uidInputId"
              v-model="uidRaw"
              data-testid="tg-bind-uid-input"
              type="text"
              inputmode="numeric"
              class="input font-mono tabular-nums"
              placeholder="Numeric Telegram ID (blank to unbind)"
              :aria-invalid="!parsedUidResult.ok"
              :aria-describedby="!parsedUidResult.ok ? uidErrId : undefined"
            />
            <span v-if="!parsedUidResult.ok" :id="uidErrId" class="field-err" role="alert">
              {{ parsedUidResult.error }}
            </span>
          </div>

          <UAlert
            v-if="isSelfBind"
            color="info"
            variant="subtle"
            title="Self-Service Step-Up"
            description="Binding your own Telegram UID requires TOTP Step-Up verification (member.bind_telegram) with no 4-Eyes approval needed."
          />

          <div v-else class="four-eyes-box">
            <div class="four-eyes-head">
              <span class="field-label">Mandatory 4-Eyes Peer Approval (Cross-Member Bind)</span>
              <button
                type="button"
                class="btn btn-secondary btn-xs"
                :disabled="!parsedUidResult.ok || queueingApproval"
                @click="handleQueueApproval"
              >
                {{ queueingApproval ? 'Queueing...' : 'Queue 4-Eyes Request' }}
              </button>
            </div>

            <div v-if="approvalHelperBundle" class="helper-json-card">
              <div class="helper-json-head">
                <span class="sub-copy font-mono">Canonical Payload ({{ approvalHelperBundle.action_kind }})</span>
                <CopyButton
                  :value="approvalHelperBundle.canonical_json"
                  size="xs"
                  label="Copy JSON"
                  aria-label="Copy canonical Telegram bind JSON"
                />
              </div>
              <code class="helper-json-code font-mono">{{ approvalHelperBundle.canonical_json }}</code>
            </div>

            <div class="field-group">
              <label :for="appInputId" class="field-label">Approved X-Approval-Request-Id</label>
              <input
                :id="appInputId"
                v-model="approvalRequestId"
                data-testid="tg-bind-approval-input"
                type="text"
                class="input font-mono"
                placeholder="Approved 4-Eyes Change Request UUID"
                :aria-invalid="Boolean(approvalError)"
                :aria-describedby="approvalError ? appErrId : undefined"
              />
              <span v-if="approvalError" :id="appErrId" class="field-err" role="alert">
                {{ approvalError }}
              </span>
            </div>
          </div>

          <footer class="modal-foot">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="handleClose">
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary"
              data-testid="tg-bind-submit-btn"
              :disabled="!canSubmit"
            >
              <span v-if="submitting" class="spinner" aria-hidden="true" />
              <span>{{ parsedUidResult.value === null ? 'Unbind Telegram UID' : 'Save Telegram UID' }}</span>
            </button>
          </footer>
        </form>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.tg-modal {
  width: min(520px, 100%);
  max-height: 90vh;
  overflow-y: auto;
}

.modal-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}

.modal-title {
  font-size: var(--text-title-sm);
  font-weight: 600;
}

.modal-sub {
  margin: 4px 0 0;
  font-size: var(--text-caption);
  color: var(--text-muted);
}

.modal-alert {
  margin-top: 12px;
}

.notice-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-online-bg);
  border: 1px solid var(--color-border-subtle);
  font-size: var(--text-caption);
}

.tg-form {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.four-eyes-box {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
}

.four-eyes-head,
.helper-json-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.helper-json-card {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px;
  border-radius: var(--rounded-sm);
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-subtle);
}

.helper-json-code {
  font-size: 11px;
  color: var(--text-primary);
  word-break: break-all;
}

.sub-copy {
  font-size: 11px;
  color: var(--text-muted);
}

.field-err {
  font-size: var(--text-caption);
  color: var(--color-status-offline);
}

.modal-foot {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
}
</style>
