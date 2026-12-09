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
          <span class="onboarding-title">Workspace Setup</span>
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
          class="btn btn-ghost btn-xs shrink-0 dismiss-btn"
          data-testid="onboarding-dismiss-btn"
          aria-label="Dismiss onboarding checklist"
          @click="setDismissed(true)"
        >
          <BaseIcon name="x" :size="14" />
          <span>Dismiss</span>
        </button>
      </div>

      <ol class="onboarding-pills">
        <li
          v-for="(step, idx) in steps"
          :key="step.id"
          class="step-pill-item"
          :class="{ 'is-complete': step.completed }"
        >
          <router-link :to="step.to" class="step-pill-link">
            <div class="step-card-top">
              <span class="step-index-pill font-mono" :class="{ 'is-complete': step.completed }">
                <BaseIcon v-if="step.completed" name="check" :size="11" />
                <template v-else>{{ idx + 1 }}</template>
              </span>
              <span class="step-status font-mono" :class="{ 'is-complete': step.completed }">
                {{ step.completed ? 'Completed' : 'Pending' }}
              </span>
              <BaseIcon name="arrow-right" :size="13" class="step-arrow" />
            </div>
            <span class="step-title">{{ step.title }}</span>
            <span class="step-desc">{{ step.description }}</span>
          </router-link>
        </li>
      </ol>
    </template>
  </section>
</template>

<style scoped>
.onboarding-card {
  position: relative;
  padding: 0;
  border-radius: var(--rounded-xl);
  background-color: var(--surface-1);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.onboarding-card::before {
  content: '';
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: var(--fill-meter-sky);
}

.onboarding-collapsed {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 44px;
  padding: 10px 16px;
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
  padding: 10px 16px;
  border-bottom: 1px solid var(--color-border-subtle);
  flex-wrap: wrap;
}

.head-left {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.onboarding-title {
  font-size: var(--text-body-sm);
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
}

.progress-track {
  width: 84px;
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
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 1px;
  background-color: var(--color-border-subtle);
}

.step-pill-item {
  min-width: 0;
  background-color: var(--surface-1);
  display: flex;
}

.step-pill-item.is-complete {
  background-color: var(--surface-2);
}

.step-pill-link {
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
  min-width: 0;
  min-height: 92px;
  padding: 14px 16px;
  background-color: transparent;
  transition: background-color 0.14s ease;
}

.step-pill-link:hover {
  background-color: var(--bg-card-hover);
}

.step-pill-link:focus-visible {
  outline: var(--focus-ring-width) solid var(--focus-ring);
  outline-offset: -2px;
}

.step-card-top {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.step-index-pill {
  width: 20px;
  height: 20px;
  flex-shrink: 0;
  border-radius: 999px;
  background-color: var(--bg-pill-sky);
  border: 1px solid var(--border-pill-sky);
  color: var(--fg-pill-sky);
  font-size: 11px;
  font-weight: 600;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.step-index-pill.is-complete {
  background-color: var(--bg-pill-emerald);
  border-color: var(--border-pill-emerald);
  color: var(--fg-pill-emerald);
}

.step-status {
  font-size: 10.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  white-space: nowrap;
}

.step-status.is-complete {
  color: var(--color-status-online);
}

.step-arrow {
  margin-left: auto;
  flex-shrink: 0;
  color: var(--text-muted);
  transition: transform 0.16s ease, color 0.16s ease;
}

.step-pill-link:hover .step-arrow {
  transform: translateX(2px);
  color: var(--color-primary);
}

.step-title {
  font-size: var(--text-body-sm);
  font-weight: 600;
  line-height: 1.35;
  color: var(--text-primary);
}

.step-desc {
  font-size: var(--text-caption);
  line-height: 1.4;
  color: var(--text-muted);
}

@media (max-width: 1023.98px) {
  .onboarding-pills {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 639.98px) {
  .onboarding-pills {
    grid-template-columns: minmax(0, 1fr);
  }

  .step-pill-link {
    min-height: 44px;
    padding: 12px 14px;
  }
}

@media (prefers-reduced-motion: reduce) {
  .step-arrow {
    transition: none;
  }
  .step-pill-link:hover .step-arrow {
    transform: none;
  }
}
</style>
