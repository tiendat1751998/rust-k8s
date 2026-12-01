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
        <div class="head-copy">
          <div class="head-title-row">
            <h2 class="onboarding-title">Workspace Onboarding</h2>
            <span class="badge badge-neutral font-mono">
              {{ completedCount }} / {{ totalSteps }} completed
            </span>
          </div>
          <p class="onboarding-sub">
            Complete these four operational baselines to secure and monitor your fleet.
          </p>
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

      <ol class="onboarding-grid">
        <li
          v-for="(step, idx) in steps"
          :key="step.id"
          class="step-card"
          :class="{ 'is-complete': step.completed }"
        >
          <div class="step-top">
            <span class="step-status" :class="{ 'is-complete': step.completed }">
              <BaseIcon :name="step.completed ? 'check-circle' : 'circle'" :size="15" />
              <span>{{ step.completed ? 'Completed' : 'Pending' }}</span>
            </span>
            <span class="step-num font-mono">0{{ idx + 1 }}</span>
          </div>

          <div class="step-body">
            <h3 class="step-title">{{ step.title }}</h3>
            <p class="step-desc">{{ step.description }}</p>
          </div>

          <router-link :to="step.to" class="step-link">
            <span>{{ step.completed ? 'Review' : 'Configure' }}</span>
            <BaseIcon name="arrow-right" :size="14" />
          </router-link>
        </li>
      </ol>
    </template>
  </section>
</template>

<style scoped>
.onboarding-card {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.onboarding-collapsed {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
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
  color: var(--color-primary);
}

.onboarding-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.head-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.head-title-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.onboarding-title {
  font-size: var(--text-body-md);
  font-weight: 600;
  color: var(--text-primary);
}

.onboarding-sub {
  font-size: var(--text-caption);
  color: var(--text-secondary);
}

.progress-track {
  width: 100%;
  height: 6px;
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
  gap: 10px;
}

.step-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 10px;
  padding: 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-surface-inset);
  border: 1px solid var(--color-border-subtle);
}

.step-card.is-complete {
  border-color: var(--border-interactive);
}

.step-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.step-status {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: var(--text-caption);
  font-weight: 500;
  color: var(--text-muted);
}

.step-status.is-complete {
  color: var(--color-status-online);
}

.step-num {
  font-size: 11px;
  color: var(--text-muted);
}

.step-body {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.step-title {
  font-size: var(--text-body-sm);
  font-weight: 600;
  color: var(--text-primary);
}

.step-desc {
  font-size: var(--text-caption);
  color: var(--text-secondary);
  line-height: 1.4;
}

.step-link {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: var(--text-caption);
  font-weight: 500;
  color: var(--color-primary);
}

.step-link:hover {
  text-decoration: underline;
}

@media (max-width: 1023.98px) {
  .onboarding-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 767.98px) {
  .onboarding-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
