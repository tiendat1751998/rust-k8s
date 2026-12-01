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
      <header class="onboarding-head">
        <div class="head-left">
          <h2 class="onboarding-title">Workspace Onboarding</h2>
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

        <button
          type="button"
          class="btn btn-ghost btn-xs"
          data-testid="onboarding-dismiss-btn"
          aria-label="Dismiss onboarding checklist"
          @click="setDismissed(true)"
        >
          <BaseIcon name="x" :size="14" />
          <span>Dismiss</span>
        </button>
      </header>

      <ol class="onboarding-grid">
        <li
          v-for="step in steps"
          :key="step.id"
          class="step-card"
          :class="{ 'is-complete': step.completed }"
        >
          <router-link :to="step.to" class="step-link" :title="step.description">
            <BaseIcon
              :name="step.completed ? 'check-circle' : 'circle'"
              :size="15"
              class="step-ico"
              :class="{ 'is-complete': step.completed }"
            />
            <span class="step-copy">
              <span class="step-title truncate">{{ step.title }}</span>
              <span class="step-status" :class="{ 'is-complete': step.completed }">
                {{ step.completed ? 'Completed' : 'Pending' }}
              </span>
            </span>
            <span class="step-cta font-mono">
              <span>{{ step.completed ? 'Done' : 'Configure' }}</span>
              <BaseIcon v-if="!step.completed" name="arrow-right" :size="12" />
            </span>
          </router-link>
        </li>
      </ol>
    </template>
  </section>
</template>

<style scoped>
.onboarding-card {
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.onboarding-collapsed {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.collapsed-meta {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-body-sm);
  color: var(--text-primary);
}

.collapsed-icon {
  color: var(--focus-ring);
}

.onboarding-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.head-left {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: 1;
  min-width: 0;
  flex-wrap: wrap;
}

.onboarding-title {
  font-size: var(--text-body-sm);
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
}

.progress-track {
  flex: 1 1 120px;
  max-width: 220px;
  min-width: 80px;
  height: 4px;
  border-radius: 999px;
  background-color: var(--color-surface-inset);
  overflow: hidden;
}

.progress-fill {
  height: 100%;
  border-radius: 999px;
  background-color: var(--color-primary);
  transition: width 0.2s ease;
}

.onboarding-grid {
  list-style: none;
  margin: 0;
  padding: 0;
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
}

.step-card {
  min-width: 0;
}

.step-link {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 44px;
  padding: 6px 10px;
  border-radius: var(--rounded-md);
  background-color: var(--surface-1);
  border: 1px solid var(--color-border-subtle);
  transition: background-color 0.14s ease, border-color 0.14s ease;
}

.step-link:hover {
  background-color: var(--bg-card-hover);
  border-color: var(--border-interactive);
}

.step-card.is-complete .step-link {
  border-color: var(--color-border-subtle);
  background-color: var(--bg-card);
}

.step-ico {
  flex-shrink: 0;
  color: var(--text-muted);
}

.step-ico.is-complete {
  color: var(--color-status-online);
}

.step-copy {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.step-title {
  font-size: var(--text-caption);
  font-weight: 500;
  line-height: 1.25;
  color: var(--text-primary);
}

.step-status {
  font-size: 10.5px;
  line-height: 1.2;
  color: var(--text-muted);
}

.step-status.is-complete {
  color: var(--color-status-online);
}

.step-cta {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  gap: 3px;
  font-size: 11px;
  font-weight: 500;
  color: var(--focus-ring);
}

.step-card.is-complete .step-cta {
  color: var(--text-muted);
}

@media (max-width: 1199.98px) {
  .onboarding-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 639.98px) {
  .onboarding-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
