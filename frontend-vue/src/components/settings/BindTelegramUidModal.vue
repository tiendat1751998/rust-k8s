<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX, validateOptionalApprovalUuid } from '@/api/approvals';
import {
  ACTION_MEMBER_BIND_TELEGRAM,
  bindTelegramMember,
  buildTelegramBindApprovalPayload,
  validateTelegramUserId,
  type TelegramMemberDto,
} from '@/api/m6Gov';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';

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
const auth = useAuthStore();
const titleId = `tg-bind-title-${useId()}`;
const uidInputId = `tg-uid-${useId()}`;
const uidErrId = `tg-uid-err-${useId()}`;

const uidRaw = ref('');
const approvalRequestId = ref('');
const submitting = ref(false);
const errorMessage = ref<string | null>(null);

const isSelfBind = computed(
  () => Boolean(props.member && props.currentUserId && props.member.user_id === props.currentUserId),
);

const parsedUidResult = computed(() => validateTelegramUserId(uidRaw.value));

const approvalError = computed<string | null>(() => {
  if (isSelfBind.value) return null;
  if (auth.canBypassFourEyes) {
    return validateOptionalApprovalUuid(approvalRequestId.value);
  }
  const trimmed = approvalRequestId.value.trim();
  if (!trimmed) {
    return 'Approved 4-Eyes X-Approval-Request-Id UUID is required when binding another member.';
  }
  return APPROVAL_UUID_REGEX.test(trimmed)
    ? null
    : 'X-Approval-Request-Id must be a valid UUID.';
});

const tgApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.member || !parsedUidResult.value.ok) return null;
  return buildTelegramBindApprovalPayload(props.member.user_id, parsedUidResult.value.value);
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

async function handleSubmit(): Promise<void> {
  if (!props.member || !canSubmit.value) return;
  const target = props.member;
  const tgUid = parsedUidResult.value.value;
  const approval = isSelfBind.value ? undefined : approvalRequestId.value.trim() || undefined;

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

          <FourEyesApprovalBar
            v-else
            v-model="approvalRequestId"
            :action-kind="ACTION_MEMBER_BIND_TELEGRAM"
            :target-id="member.user_id"
            :target-label="member.email"
            :payload="tgApprovalPayload"
            :mandatory="true"
            :reason="`Bind Telegram UID for ${member.email}`"
            input-test-id="tg-bind-approval-input"
            queue-btn-test-id="tg-bind-queue-approval-btn"
            toggle-helper-test-id="tg-bind-toggle-helper"
            :disabled="submitting || !parsedUidResult.ok"
          />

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

.tg-form {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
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
