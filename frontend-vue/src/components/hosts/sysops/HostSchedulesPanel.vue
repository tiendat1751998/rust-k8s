<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { APPROVAL_UUID_REGEX } from '@/api/approvals';
import { sha256HexBytes } from '@/api/hostFiles';
import type { HostSummaryDto } from '@/api/hosts';
import {
  ACTION_HOST_CRON_MUTATE,
  buildCronDeleteApprovalPayload,
  buildCronUpsertApprovalPayload,
  deleteHostManagedCron,
  listHostSchedules,
  upsertHostManagedCron,
  validateCronCommandClient,
  validateCronScheduleClient,
  validateCronSlugClient,
  validateCronUsernameClient,
  type CronJobDto,
  type HostSchedulesSnapshot,
} from '@/api/sysops';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';

const CRON_PRESETS = [
  { id: 'every-5m', label: 'Every 5m', expr: '*/5 * * * *' },
  { id: 'hourly', label: 'Hourly', expr: '0 * * * *' },
  { id: 'daily-02', label: 'Daily 02:00', expr: '0 2 * * *' },
  { id: 'weekly-sun', label: 'Weekly Sun 03:00', expr: '0 3 * * 0' },
] as const;

const props = defineProps<{
  host: HostSummaryDto | null;
  isAdmin: boolean;
  workspaceId: string;
}>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const slugId = `cron-slug-${uid}`;
const schedId = `cron-sched-${uid}`;
const userId = `cron-user-${uid}`;
const cmdId = `cron-cmd-${uid}`;
const commentId = `cron-cmt-${uid}`;
const enabledId = `cron-en-${uid}`;

const loading = ref(false);
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const actionNotice = ref<string | null>(null);
const snapshot = ref<HostSchedulesSnapshot | null>(null);

const editorOpen = ref(false);
const editingExisting = ref(false);
const draftSlug = ref('');
const draftSchedule = ref('0 2 * * *');
const draftUser = ref('root');
const draftCommand = ref('');
const draftComment = ref('');
const draftEnabled = ref(true);
const draftCommandSha = ref<string | null>(null);
const saveApprovalId = ref('');
const saveError = ref<string | null>(null);

const deleteSlug = ref<string | null>(null);
const deleteApprovalId = ref('');
const deleteError = ref<string | null>(null);

let listController: AbortController | null = null;
let opController: AbortController | null = null;
let shaEpoch = 0;
let awaitingStepUp = false;

const managedJobs = computed<CronJobDto[]>(() =>
  (snapshot.value?.cron_jobs ?? []).filter((j) => j.managed && Boolean(j.slug)),
);
const systemJobs = computed<CronJobDto[]>(() =>
  (snapshot.value?.cron_jobs ?? []).filter((j) => !j.managed),
);
const slugError = computed(() => validateCronSlugClient(draftSlug.value));
const scheduleError = computed(() => validateCronScheduleClient(draftSchedule.value));
const userError = computed(() => validateCronUsernameClient(draftUser.value));
const commandError = computed(() => validateCronCommandClient(draftCommand.value));

const upsertApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.host || slugError.value || scheduleError.value || userError.value || commandError.value || !draftCommandSha.value) {
    return null;
  }
  return buildCronUpsertApprovalPayload(props.host.id, {
    slug: draftSlug.value.trim(),
    schedule: draftSchedule.value.trim(),
    user: draftUser.value.trim(),
    commandSha256: draftCommandSha.value,
    enabled: draftEnabled.value,
    comment: draftComment.value.trim() || null,
  });
});

const canSaveCron = computed(() =>
  Boolean(props.host && !submitting.value && !slugError.value && !scheduleError.value && !userError.value && !commandError.value) &&
  (auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(saveApprovalId.value.trim())),
);

const deleteApprovalPayload = computed<Record<string, unknown> | null>(() =>
  props.host && deleteSlug.value ? buildCronDeleteApprovalPayload(props.host.id, deleteSlug.value) : null,
);

const canDeleteCron = computed(() =>
  Boolean(props.host && deleteSlug.value && !submitting.value) &&
  (auth.canBypassFourEyes || APPROVAL_UUID_REGEX.test(deleteApprovalId.value.trim())),
);

function cancelStepUpIfWaiting(): void {
  if (awaitingStepUp) {
    awaitingStepUp = false;
    app.cancelStepUp();
  }
}

function abortAll(): void {
  listController?.abort();
  listController = null;
  opController?.abort();
  opController = null;
  loading.value = false;
  submitting.value = false;
  cancelStepUpIfWaiting();
}

async function refreshCommandSha(): Promise<void> {
  const myEpoch = ++shaEpoch;
  if (!draftCommand.value) {
    draftCommandSha.value = null;
    return;
  }
  const digest = await sha256HexBytes(draftCommand.value);
  if (myEpoch === shaEpoch) draftCommandSha.value = digest;
}

async function refresh(): Promise<void> {
  listController?.abort();
  listController = null;
  if (!props.host) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = null;
    return;
  }
  if (!props.host.tunnel_connected) {
    snapshot.value = null;
    loading.value = false;
    errorMessage.value = 'Agent tunnel is disconnected — schedule inspection requires an active tunnel.';
    return;
  }
  const hostId = props.host.id;
  const ctrl = new AbortController();
  listController = ctrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await listHostSchedules(hostId, ctrl.signal);
    if (listController !== ctrl || ctrl.signal.aborted || props.host?.id !== hostId) return;
    snapshot.value = res.data;
  } catch (err) {
    if (isAbortError(err) || listController !== ctrl) return;
    snapshot.value = null;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to list host schedules.';
  } finally {
    if (listController === ctrl) {
      listController = null;
      loading.value = false;
    }
  }
}

function openCreateModal(): void {
  if (!props.isAdmin || submitting.value) return;
  editingExisting.value = false;
  draftSlug.value = '';
  draftSchedule.value = '0 2 * * *';
  draftUser.value = 'root';
  draftCommand.value = '';
  draftComment.value = '';
  draftEnabled.value = true;
  saveApprovalId.value = '';
  saveError.value = null;
  editorOpen.value = true;
  void refreshCommandSha();
}

function openEditModal(job: CronJobDto, overrideEnabled?: boolean): void {
  if (!props.isAdmin || !job.slug || submitting.value) return;
  editingExisting.value = true;
  draftSlug.value = job.slug;
  draftSchedule.value = job.schedule;
  draftUser.value = job.user;
  draftCommand.value = job.command;
  draftComment.value = job.comment ?? '';
  draftEnabled.value = overrideEnabled !== undefined ? overrideEnabled : job.enabled;
  saveApprovalId.value = '';
  saveError.value = null;
  editorOpen.value = true;
  void refreshCommandSha();
}

function openDeleteModal(slug: string): void {
  if (!props.isAdmin || submitting.value) return;
  deleteSlug.value = slug;
  deleteApprovalId.value = '';
  deleteError.value = null;
}

function closeModals(): void {
  if (submitting.value) return;
  editorOpen.value = false;
  deleteSlug.value = null;
  saveError.value = null;
  deleteError.value = null;
  cancelStepUpIfWaiting();
}

async function runMutation(
  summary: string,
  exec: (stepUpToken: string, signal: AbortSignal) => Promise<void>,
  onError: (err: unknown) => void,
): Promise<void> {
  if (!props.host) return;
  const hostId = props.host.id;
  opController?.abort();
  const ctrl = new AbortController();
  opController = ctrl;
  submitting.value = true;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: summary,
        resourceId: hostId,
        action: ACTION_HOST_CRON_MUTATE,
        targetId: hostId,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken || ctrl.signal.aborted) return;
    await exec(stepUpToken, ctrl.signal);
  } catch (err) {
    if (!isAbortError(err) && opController === ctrl) onError(err);
  } finally {
    if (opController === ctrl) {
      opController = null;
      submitting.value = false;
    }
  }
}

async function submitSaveCron(): Promise<void> {
  if (!props.host || !canSaveCron.value) return;
  const host = props.host;
  const slug = draftSlug.value.trim();
  saveError.value = null;
  await runMutation(
    `Save managed cron k8sagents-${slug} on ${host.hostname}`,
    async (stepUpToken, signal) => {
      const res = await upsertHostManagedCron(
        host.id,
        slug,
        {
          schedule: draftSchedule.value.trim(),
          user: draftUser.value.trim(),
          command: draftCommand.value,
          enabled: draftEnabled.value,
          comment: draftComment.value.trim() || null,
        },
        { stepUpToken, approvalRequestId: saveApprovalId.value.trim() || undefined, signal },
      );
      if (signal.aborted) return;
      actionNotice.value = `Saved ${res.data.file_path} (${res.data.enabled ? 'enabled' : 'disabled'}).`;
      editorOpen.value = false;
      saveApprovalId.value = '';
      void refresh();
    },
    (err) => {
      saveError.value = err instanceof Error ? err.message : 'Failed to save managed cron job.';
    },
  );
}

async function submitDeleteCron(): Promise<void> {
  if (!props.host || !deleteSlug.value || !canDeleteCron.value) return;
  const host = props.host;
  const slug = deleteSlug.value;
  deleteError.value = null;
  await runMutation(
    `Delete managed cron k8sagents-${slug} on ${host.hostname}`,
    async (stepUpToken, signal) => {
      await deleteHostManagedCron(host.id, slug, {
        stepUpToken,
        approvalRequestId: deleteApprovalId.value.trim() || undefined,
        signal,
      });
      if (signal.aborted) return;
      actionNotice.value = `Deleted /etc/cron.d/k8sagents-${slug}.`;
      deleteSlug.value = null;
      deleteApprovalId.value = '';
      void refresh();
    },
    (err) => {
      deleteError.value = err instanceof Error ? err.message : 'Failed to delete managed cron job.';
    },
  );
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && (editorOpen.value || Boolean(deleteSlug.value)) && !submitting.value && !app.stepUpPrompt) {
    event.preventDefault();
    closeModals();
  }
}

watch(draftCommand, () => { void refreshCommandSha(); });
watch(
  () => [props.host?.id ?? '', props.workspaceId] as const,
  () => {
    abortAll();
    editorOpen.value = false;
    deleteSlug.value = null;
    actionNotice.value = null;
    errorMessage.value = null;
    snapshot.value = null;
    void refresh();
  },
  { immediate: true },
);
watch(
  () => editorOpen.value || Boolean(deleteSlug.value),
  (open) => {
    if (open) window.addEventListener('keydown', onKeydown);
    else window.removeEventListener('keydown', onKeydown);
  },
);
onUnmounted(() => {
  window.removeEventListener('keydown', onKeydown);
  abortAll();
});

defineExpose({ refresh });
</script>

<template>
  <div class="sysops-section" data-testid="host-schedules-panel">
    <div class="card section-head-card">
      <div class="head-badges">
        <span class="badge badge-sky font-mono"><BaseIcon name="lucide:clock" :size="12" /><span>Managed Cron: {{ managedJobs.length }}</span></span>
        <span class="badge badge-neutral font-mono">System Cron: {{ systemJobs.length }}</span>
        <span class="badge badge-teal font-mono">Systemd Timers: {{ snapshot?.timers.length ?? 0 }}</span>
      </div>
      <div class="head-actions">
        <button v-if="isAdmin" type="button" class="btn btn-primary btn-sm" data-testid="cron-new-btn" :disabled="!host || submitting" @click="openCreateModal">
          <BaseIcon name="plus" :size="14" /><span>New Cron Job</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" :disabled="!host || loading" @click="refresh">
          <span v-if="loading" class="spinner" aria-hidden="true" /><BaseIcon v-else name="refresh" :size="13" /><span>Refresh</span>
        </button>
      </div>
    </div>

    <div v-if="actionNotice" class="notice-banner" role="status">
      <span>{{ actionNotice }}</span><button type="button" class="btn btn-ghost btn-xs" @click="actionNotice = null">Dismiss</button>
    </div>
    <div v-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" /><span class="flex-1">{{ errorMessage }}</span>
      <button type="button" class="btn btn-secondary btn-xs" @click="refresh">Retry</button>
    </div>
    <div v-if="loading && !snapshot" class="card skeleton-box" aria-busy="true">
      <USkeleton class="h-10 w-full" /><USkeleton class="h-10 w-full" />
    </div>

    <template v-else-if="snapshot">
      <section class="sub-block">
        <h3 class="section-cap font-mono">MANAGED CRON JOBS (/etc/cron.d/k8sagents-*)</h3>
        <EmptyState v-if="managedJobs.length === 0" compact icon="lucide:clock" title="No managed cron jobs" description="Create a managed /etc/cron.d/k8sagents-* schedule for audited host automation." />
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table" data-testid="managed-cron-table">
            <thead>
              <tr><th scope="col">Slug</th><th scope="col">Status</th><th scope="col">Schedule</th><th scope="col">User</th><th scope="col">Command</th><th v-if="isAdmin" scope="col" class="text-right">Actions</th></tr>
            </thead>
            <tbody>
              <tr v-for="job in managedJobs" :key="job.source_file">
                <td class="font-mono font-semibold">{{ job.slug }}</td>
                <td><span class="badge font-mono" :class="job.enabled ? 'badge-emerald' : 'badge-neutral'">{{ job.enabled ? 'Enabled' : 'Disabled' }}</span></td>
                <td class="font-mono">{{ job.schedule }}</td>
                <td class="font-mono">{{ job.user }}</td>
                <td class="font-mono cmd-td">{{ job.command }}</td>
                <td v-if="isAdmin" class="text-right">
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-xs" :data-testid="`cron-toggle-${job.slug}`" :disabled="submitting" @click="openEditModal(job, !job.enabled)">{{ job.enabled ? 'Disable' : 'Enable' }}</button>
                    <button type="button" class="btn btn-secondary btn-xs" :data-testid="`cron-edit-${job.slug}`" :disabled="submitting" @click="openEditModal(job)">Edit</button>
                    <button type="button" class="btn btn-danger btn-xs" :data-testid="`cron-delete-${job.slug}`" :disabled="submitting" @click="openDeleteModal(job.slug!)">Delete</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="sub-block">
        <h3 class="section-cap font-mono">SYSTEM CRON (/etc/crontab &amp; /etc/cron.d/* — READ-ONLY)</h3>
        <EmptyState v-if="systemJobs.length === 0" compact icon="lucide:clock" title="No system cron entries found" description="No unmanaged entries parsed from /etc/crontab or /etc/cron.d/." />
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table" data-testid="system-cron-table">
            <thead><tr><th scope="col">Source File</th><th scope="col">Schedule</th><th scope="col">User</th><th scope="col">Command</th></tr></thead>
            <tbody>
              <tr v-for="(job, idx) in systemJobs" :key="`${job.source_file}-${idx}`">
                <td class="font-mono">{{ job.source_file }}</td><td class="font-mono">{{ job.schedule }}</td><td class="font-mono">{{ job.user }}</td><td class="font-mono cmd-td">{{ job.command }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="sub-block">
        <h3 class="section-cap font-mono">SYSTEMD TIMERS (READ-ONLY)</h3>
        <EmptyState v-if="snapshot.timers.length === 0" compact icon="lucide:clock" title="No systemd timers reported" description="systemctl list-timers returned zero timer units." />
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table" data-testid="systemd-timers-table">
            <thead><tr><th scope="col">Timer Unit</th><th scope="col">Activates</th><th scope="col">Next Run</th><th scope="col">Last Run</th></tr></thead>
            <tbody>
              <tr v-for="t in snapshot.timers" :key="t.unit">
                <td class="font-mono font-semibold">{{ t.unit }}</td>
                <td class="font-mono">{{ t.activates || '--' }}</td>
                <td class="font-mono">{{ t.next_run ?? '--' }} <span v-if="t.left" class="sub-copy">({{ t.left }})</span></td>
                <td class="font-mono">{{ t.last_run ?? '--' }} <span v-if="t.passed" class="sub-copy">({{ t.passed }})</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <div class="meta-foot font-mono">
        <span>Checked {{ formatUtcTimestamp(snapshot.checked_at) }}</span><span v-if="snapshot.cron_truncated || snapshot.timers_truncated"> · Results truncated at cap</span>
      </div>
    </template>

    <Teleport to="body">
      <div v-if="editorOpen && host" class="modal-backdrop z-100" data-testid="cron-editor-dialog" @click.self="closeModals">
        <section class="modal-dialog cron-modal" role="dialog" aria-modal="true" :aria-label="editingExisting ? 'Edit Managed Cron Job' : 'New Managed Cron Job'">
          <header class="modal-head">
            <h2 class="modal-title">{{ editingExisting ? `Edit Cron: ${draftSlug}` : 'New Managed Cron Job' }} · {{ host.hostname }}</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="closeModals"><BaseIcon name="x" :size="16" /></button>
          </header>
          <div v-if="saveError" class="alert-banner" role="alert" data-testid="cron-save-error"><BaseIcon name="alert-circle" :size="15" /><span>{{ saveError }}</span></div>
          <div class="form-grid">
            <div class="field-group">
              <label :for="slugId" class="field-label">Slug (/etc/cron.d/k8sagents-&lt;slug&gt;)</label>
              <input :id="slugId" v-model="draftSlug" type="text" class="input font-mono" data-testid="cron-slug-input" placeholder="e.g. db-backup" :disabled="submitting || editingExisting" />
              <span v-if="draftSlug && slugError" class="field-err">{{ slugError }}</span>
            </div>
            <div class="field-group">
              <label :for="userId" class="field-label">Run As User</label>
              <input :id="userId" v-model="draftUser" type="text" class="input font-mono" data-testid="cron-user-input" placeholder="root" :disabled="submitting" />
              <span v-if="userError" class="field-err">{{ userError }}</span>
            </div>
          </div>
          <div class="field-group">
            <label :for="schedId" class="field-label">5-Field Schedule (min hour dom month dow)</label>
            <div class="preset-row">
              <button v-for="p in CRON_PRESETS" :key="p.id" type="button" class="btn btn-ghost btn-xs font-mono" :data-testid="`cron-preset-${p.id}`" :disabled="submitting" @click="draftSchedule = p.expr">{{ p.label }}</button>
            </div>
            <input :id="schedId" v-model="draftSchedule" type="text" class="input font-mono" data-testid="cron-schedule-input" placeholder="0 2 * * *" :disabled="submitting" />
            <span v-if="scheduleError" class="field-err">{{ scheduleError }}</span>
          </div>
          <div class="field-group">
            <label :for="cmdId" class="field-label">Command (single line; escape % as \%)</label>
            <input :id="cmdId" v-model="draftCommand" type="text" class="input font-mono" data-testid="cron-command-input" placeholder="/usr/local/bin/backup.sh" :disabled="submitting" />
            <span v-if="draftCommand && commandError" class="field-err">{{ commandError }}</span>
          </div>
          <div class="form-grid">
            <div class="field-group">
              <label :for="commentId" class="field-label">Comment (Optional)</label>
              <input :id="commentId" v-model="draftComment" type="text" class="input" data-testid="cron-comment-input" placeholder="Purpose of schedule" :disabled="submitting" />
            </div>
            <div class="field-group enable-cell">
              <label :for="enabledId" class="enable-toggle">
                <input :id="enabledId" v-model="draftEnabled" type="checkbox" class="ui-switch" data-testid="cron-enabled-toggle" :disabled="submitting" />
                <span>{{ draftEnabled ? 'Job Enabled' : 'Job Disabled (commented out)' }}</span>
              </label>
            </div>
          </div>
          <FourEyesApprovalBar v-model="saveApprovalId" :action-kind="ACTION_HOST_CRON_MUTATE" :target-id="host.id" :target-label="`${host.hostname} cron:${draftSlug || 'new'}`" :payload="upsertApprovalPayload" :mandatory="true" :reason="`Upsert managed cron ${draftSlug} on ${host.hostname}`" input-test-id="cron-save-approval-input" queue-btn-test-id="cron-save-queue-approval-btn" :disabled="submitting" />
          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeModals">Cancel</button>
            <button type="button" class="btn btn-primary" data-testid="cron-save-btn" :disabled="!canSaveCron" @click="submitSaveCron">
              <span v-if="submitting" class="spinner" aria-hidden="true" /><span>{{ submitting ? 'Saving...' : 'Save Cron Job' }}</span>
            </button>
          </footer>
        </section>
      </div>

      <div v-if="deleteSlug && host" class="modal-backdrop z-100" data-testid="cron-delete-dialog" @click.self="closeModals">
        <section class="modal-dialog cron-modal" role="dialog" aria-modal="true" aria-label="Delete Managed Cron Job">
          <header class="modal-head">
            <h2 class="modal-title">Delete Cron: {{ deleteSlug }} · {{ host.hostname }}</h2>
            <button type="button" class="btn btn-ghost icon-btn" aria-label="Close modal" :disabled="submitting" @click="closeModals"><BaseIcon name="x" :size="16" /></button>
          </header>
          <p class="sub-copy font-mono">Removes /etc/cron.d/k8sagents-{{ deleteSlug }} permanently.</p>
          <div v-if="deleteError" class="alert-banner" role="alert" data-testid="cron-delete-error"><BaseIcon name="alert-circle" :size="15" /><span>{{ deleteError }}</span></div>
          <FourEyesApprovalBar v-model="deleteApprovalId" :action-kind="ACTION_HOST_CRON_MUTATE" :target-id="host.id" :target-label="`${host.hostname} cron:${deleteSlug}`" :payload="deleteApprovalPayload" :mandatory="true" :reason="`Delete managed cron ${deleteSlug} on ${host.hostname}`" input-test-id="cron-delete-approval-input" queue-btn-test-id="cron-delete-queue-approval-btn" :disabled="submitting" />
          <footer class="modal-actions">
            <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeModals">Cancel</button>
            <button type="button" class="btn btn-danger" data-testid="cron-delete-confirm-btn" :disabled="!canDeleteCron" @click="submitDeleteCron">
              <span v-if="submitting" class="spinner" aria-hidden="true" /><span>{{ submitting ? 'Deleting...' : 'Delete Cron Job' }}</span>
            </button>
          </footer>
        </section>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.sysops-section { display: flex; flex-direction: column; gap: 12px; }
.section-head-card { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 12px 16px; }
.head-badges, .head-actions, .row-actions, .preset-row, .modal-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.row-actions, .modal-actions { justify-content: flex-end; }
.sub-block { display: flex; flex-direction: column; gap: 8px; }
.section-cap { font-size: 11px; font-weight: 600; letter-spacing: 0.05em; color: var(--text-muted); margin: 0; }
.cmd-td { max-width: 320px; overflow-wrap: anywhere; font-size: 11px; }
.notice-banner { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); background-color: var(--color-status-online-bg); border: 1px solid var(--color-border-subtle); font-size: var(--text-caption); }
.skeleton-box { display: flex; flex-direction: column; gap: 8px; padding: 16px; }
.meta-foot, .sub-copy { font-size: 11px; color: var(--text-muted); }
.cron-modal { width: min(640px, 95vw); max-height: 90vh; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.modal-title { font-size: var(--text-title-sm); font-weight: 600; }
.form-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.enable-cell { justify-content: flex-end; }
.enable-toggle { display: inline-flex; align-items: center; gap: 8px; font-size: var(--text-caption); color: var(--text-primary); cursor: pointer; min-height: 36px; }
.field-err { font-size: 11px; color: var(--color-status-offline); }
@media (max-width: 639.98px) { .form-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
