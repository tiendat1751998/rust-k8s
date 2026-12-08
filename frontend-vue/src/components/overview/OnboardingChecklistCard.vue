<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';

interface OnboardingStep {
  id: string;
  title: string;
  description: string;
  completed: boolean;
  to: string;
}

const props = withDefaults(
  defineProps<{
    totalNodes: number;
    hasAlertRuleOrChannel: boolean;
    hasBackupPolicy: boolean;
    ready?: boolean;
  }>(),
  {
    ready: true,
  },
);

const auth = useAuthStore();
const dismissed = ref(false);

function storageKey(workspaceId: string): string {
  return `k8sagents_onboarding_dismissed:${workspaceId}`;
}

function readDismissed(workspaceId: string): boolean {
  const ws = workspaceId.trim();
  if (!ws) return false;
  try {
    return localStorage.getItem(storageKey(ws)) === '1';
  } catch {
    return false;
  }
}

function setDismissed(next: boolean): void {
  dismissed.value = next;
  const ws = auth.workspaceId.trim();
  if (!ws) return;
  try {
    if (next) {
      localStorage.setItem(storageKey(ws), '1');
    } else {
      localStorage.removeItem(storageKey(ws));
    }
  } catch {
    // Ignore storage quota/privacy failures.
  }
}

watch(
  () => auth.workspaceId,
  (wsId) => {
    dismissed.value = readDismissed(wsId);
  },
  { immediate: true },
);

const steps = computed<OnboardingStep[]>(() => [
  {
    id: 'totp',
    title: 'Enroll 2FA (TOTP)',
    description: 'Enable authenticator verification for Step-Up governance.',
    completed: Boolean(auth.user?.totp_enabled),
    to: auth.isAdmin ? '/settings?tab=general' : '/settings?tab=security',
  },
  {
    id: 'agent',
    title: 'Enroll First Node Agent',
    description: 'Connect an outbound WSS host or cluster node.',
    completed: props.totalNodes > 0,
    to: '/hosts',
  },
  {
    id: 'alerts',
    title: 'Configure Alert Rule or Channel',
    description: 'Create a metric alert rule or notification webhook/Telegram target.',
    completed: props.hasAlertRuleOrChannel,
    to: '/alerts?tab=rules',
  },
  {
    id: 'backups',
    title: 'Create First Backup Policy',
    description: 'Schedule encrypted Zstd + X25519 snapshot backups.',
    completed: props.hasBackupPolicy,
    to: '/backups?tab=policies',
  },
]);

const totalSteps = computed(() => steps.value.length);
const completedCount = computed(() => steps.value.filter((s) => s.completed).length);
const progressPct = computed(() =>
  totalSteps.value > 0 ? Math.round((completedCount.value / totalSteps.value) * 100) : 0,
);
const showChecklistSection = computed(
  () => props.ready && auth.isOperatorOrHigher && completedCount.value < totalSteps.value,
);
</script>

<template>
  <section
    v-if="showChecklistSection"
    class="card onboarding-card"
    aria-label="Workspace Onboarding Checklist"
  >
    <div v-if="dismissed" class="onboarding-collapsed">
      <div class="collapsed-meta">
        <BaseIcon name="activity" :size="15" class="collapsed-icon" />
        <span class="font-semibold">Workspace Setup Checklist</span>
        <span class="badge badge-neutral font-mono">{{ completedCount }} / {{ totalSteps }} completed</span>
      </div>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        data-testid="onboarding-reopen-btn"
        @click="setDismissed(false)"
      >
        Resume Setup
      </button>
    </div>

    <template v-else>
      <div class="onboarding-row">
        <div class="head-left">
          <span class="onboarding-title">Setup</span>
          <span class="badge badge-neutral font-mono">{{ completedCount }}/{{ totalSteps }}</span>
          <div
            class="progress-track"
            role="progressbar"
            :aria-valuenow="completedCount"
            aria-valuemin="0"
            :aria-valuemax="totalSteps"
            :aria-label="`Onboarding progress: ${completedCount} of ${totalSteps} steps completed`"
          >
            <div class="progress-fill" :style="{ width: `${progressPct}%` }" />
          </div>
        </div>

        <ol class="onboarding-pills">
          <li
            v-for="(step, idx) in steps"
            :key="step.id"
            class="step-pill-item"
            :class="{ 'is-complete': step.completed }"
          >
            <router-link :to="step.to" class="step-pill-link" :title="`${step.title}: ${step.description}`">
              <span class="step-index-pill font-mono" :class="{ 'is-complete': step.completed }">
                <BaseIcon v-if="step.completed" name="check" :size="11" />
                <template v-else>{{ idx + 1 }}</template>
              </span>
              <span class="step-title truncate">{{ step.title }}</span>
              <span class="step-status font-mono" :class="{ 'is-complete': step.completed }">
                {{ step.completed ? 'Completed' : 'Pending' }}
              </span>
            </router-link>
          </li>
        </ol>

        <button
          type="button"
          class="btn btn-ghost btn-xs shrink-0 dismiss-btn"
          data-testid="onboarding-dismiss-btn"
          aria-label="Dismiss onboarding checklist"
          @click="setDismissed(true)"
        >
          <BaseIcon name="x" :size="14" />
          <span>Dismiss</span>
        </button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.onboarding-card {
  padding: 8px 16px;
  border-radius: var(--rounded-xl);
  background-color: var(--surface-1);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.onboarding-collapsed {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 28px;
  flex-wrap: wrap;
}

.collapsed-meta {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-caption);
  color: var(--text-primary);
}

.collapsed-icon {
  color: var(--color-primary-hover);
}

.onboarding-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 28px;
  flex-wrap: wrap;
}

.head-left {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.onboarding-title {
  font-size: var(--text-caption);
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
}

.progress-track {
  width: 64px;
  height: 4px;
  border-radius: 999px;
  background-color: var(--bg-meter-track);
  overflow: hidden;
}

.progress-fill {
  height: 100%;
  border-radius: 999px;
  background-color: var(--color-primary);
  transition: width 0.2s ease;
}

.onboarding-pills {
  list-style: none;
  margin: 0;
  padding: 0;
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.step-pill-item {
  min-width: 0;
  max-width: 100%;
}

.step-pill-link {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 28px;
  padding: 0 12px 0 4px;
  border-radius: 999px;
  background-color: var(--bg-card);
  border: 1px solid var(--color-border-subtle);
  box-shadow: var(--shadow-xs);
  transition: background-color 0.14s ease, border-color 0.14s ease;
  max-width: min(260px, 100%);
}

.step-pill-link:hover {
  background-color: var(--bg-card-hover);
  border-color: var(--border-glow-sky);
}

.step-pill-item.is-complete .step-pill-link {
  border-color: var(--color-badge-agent-border);
  background-color: var(--color-status-online-bg);
}

.step-index-pill {
  width: 20px;
  height: 20px;
  flex-shrink: 0;
  border-radius: 999px;
  background-color: var(--bg-tonal-subtle);
  border: 1px solid var(--color-border-subtle);
  color: var(--text-secondary);
  font-size: 11px;
  font-weight: 600;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.step-index-pill.is-complete {
  background-color: var(--color-status-online);
  border-color: var(--color-status-online);
  color: var(--color-primary-contrast);
}

.step-title {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-primary);
}

.step-status {
  padding: 2px 8px;
  border-radius: 999px;
  background-color: var(--bg-tonal-subtle);
  font-size: 10px;
  color: var(--text-muted);
  white-space: nowrap;
}

.step-status.is-complete {
  background-color: transparent;
  color: var(--color-status-online);
  font-weight: 600;
}

@media (max-width: 1023.98px) {
  .onboarding-row {
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
  }

  .head-left {
    order: 1;
  }

  .dismiss-btn {
    order: 2;
    margin-left: auto;
  }

  .onboarding-pills {
    order: 3;
    flex: 0 0 100%;
    width: 100%;
  }
}

@media (max-width: 767.98px) {
  .onboarding-pills {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    width: 100%;
  }

  .step-pill-item {
    width: 100%;
  }

  .step-pill-link {
    width: 100%;
    max-width: none;
    min-height: 44px;
    height: auto;
    justify-content: space-between;
  }

  .step-title {
    flex: 1;
    min-width: 0;
  }
}
</style>
