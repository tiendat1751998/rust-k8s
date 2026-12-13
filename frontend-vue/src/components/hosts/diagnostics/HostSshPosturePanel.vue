<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';
import { ApiError } from '@/api/client';
import { auditHostSshPosture, type HostSshPostureReport } from '@/api/hostDiagnostics';
import type { HostSummaryDto } from '@/api/hosts';
import { CAPABILITY, RESOURCE_KIND } from '@/api/iam';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';
import { useAuthStore } from '@/stores/authStore';
import { formatUtcTimestamp, isAbortError } from '@/utils/format';

const props = defineProps<{
  host: HostSummaryDto;
  workspaceId?: string;
}>();

const auth = useAuthStore();

const PERMIT_ROOT_TONE: Readonly<Record<string, string>> = {
  no: 'badge-emerald',
  'prohibit-password': 'badge-sky',
  'without-password': 'badge-sky',
  'forced-commands-only': 'badge-amber',
  yes: 'badge-rose',
};

const loading = ref(false);
const errorMessage = ref<string | null>(null);
const report = ref<HostSshPostureReport | null>(null);

let activeController: AbortController | null = null;
let fetchEpoch = 0;

const canReadPosture = computed(() =>
  auth.can(CAPABILITY.SYSOPS_READ, {
    resourceKind: RESOURCE_KIND.NODE,
    resourceId: props.host.id,
    clusterId: props.host.cluster_id ?? null,
  }),
);

const permitRootBadgeClass = computed(() => {
  const val = (report.value?.permit_root_login ?? '').trim().toLowerCase();
  return PERMIT_ROOT_TONE[val] ?? 'badge-neutral';
});

const passwordAuthMeta = computed<{ label: string; cls: string }>(() => {
  const val = report.value?.password_authentication;
  if (val === false) return { label: 'Disabled (Hardened)', cls: 'badge-emerald' };
  if (val === true) return { label: 'Enabled (Risk)', cls: 'badge-rose' };
  return { label: 'Default / Unknown', cls: 'badge-neutral' };
});

const pubkeyAuthMeta = computed<{ label: string; cls: string }>(() => {
  const val = report.value?.pubkey_authentication;
  if (val === true) return { label: 'Enabled', cls: 'badge-emerald' };
  if (val === false) return { label: 'Disabled', cls: 'badge-amber' };
  return { label: 'Default', cls: 'badge-neutral' };
});

const uidZeroCount = computed(
  () => (report.value?.login_users ?? []).filter((u) => u.uid === 0).length,
);

async function fetchPosture(): Promise<void> {
  if (!canReadPosture.value) return;

  fetchEpoch += 1;
  const myEpoch = fetchEpoch;
  activeController?.abort();
  const ctrl = new AbortController();
  activeController = ctrl;

  loading.value = true;
  errorMessage.value = null;

  try {
    const res = await auditHostSshPosture(props.host.id, ctrl.signal);
    if (myEpoch !== fetchEpoch || ctrl.signal.aborted) return;
    report.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== fetchEpoch) return;
    errorMessage.value =
      err instanceof ApiError || err instanceof Error
        ? err.message
        : 'Failed to audit host SSH and local account posture.';
  } finally {
    if (myEpoch === fetchEpoch) {
      loading.value = false;
      activeController = null;
    }
  }
}

watch(
  () => [props.host.id, canReadPosture.value] as const,
  ([_id, allowed]) => {
    fetchEpoch += 1;
    activeController?.abort();
    activeController = null;
    report.value = null;
    errorMessage.value = null;
    if (allowed) {
      void fetchPosture();
    }
  },
  { immediate: true },
);

onUnmounted(() => {
  fetchEpoch += 1;
  activeController?.abort();
  activeController = null;
});
function refresh(): void {
  void fetchPosture();
}

defineExpose({ refresh });
</script>

<template>
  <section class="diag-panel" data-testid="host-ssh-posture-panel" aria-label="SSH and login user security posture">
    <div class="panel-head">
      <div>
        <h3 class="panel-title">SSH &amp; Login Account Posture</h3>
        <p class="panel-sub">
          Read-only audit of <span class="font-mono">sshd_config</span>, login shells, SHA-256
          <span class="font-mono">authorized_keys</span> fingerprints, and <span class="font-mono">NOPASSWD</span> sudoers on
          <span class="font-mono text-[var(--text-primary)]">{{ host.hostname }}</span>.
        </p>
      </div>
      <button
        type="button"
        class="btn btn-secondary btn-sm"
        data-testid="ssh-posture-refresh-btn"
        :disabled="loading || !canReadPosture"
        @click="fetchPosture"
      >
        <span v-if="loading" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="refresh" :size="14" />
        <span>Audit</span>
      </button>
    </div>

    <div v-if="!canReadPosture" class="tone-banner-info" role="status">
      <BaseIcon name="lock" :size="15" />
      <span>SSH posture inspection requires <span class="font-mono">sysops:read</span> capability.</span>
    </div>

    <div v-else-if="errorMessage" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="15" />
      <span>{{ errorMessage }}</span>
    </div>

    <div v-else-if="loading && !report" class="empty-hint">Auditing host SSH posture...</div>

    <template v-else-if="report">
      <div class="posture-grid">
        <div class="card posture-card">
          <span class="card-k">SSHD Service</span>
          <div class="card-v">
            <span class="badge" :class="report.sshd_active ? 'badge-sky' : 'badge-emerald'">
              {{ report.sshd_active ? 'Active' : report.sshd_installed ? 'Stopped' : 'Not Installed' }}
            </span>
            <span v-if="report.ssh_port" class="font-mono text-xs text-[var(--text-muted)]">
              Port {{ report.ssh_port }}
            </span>
          </div>
        </div>

        <div class="card posture-card">
          <span class="card-k">PermitRootLogin</span>
          <div class="card-v">
            <span class="badge font-mono" :class="permitRootBadgeClass">
              {{ report.permit_root_login || 'default' }}
            </span>
          </div>
        </div>

        <div class="card posture-card">
          <span class="card-k">PasswordAuthentication</span>
          <div class="card-v">
            <span class="badge" :class="passwordAuthMeta.cls">{{ passwordAuthMeta.label }}</span>
          </div>
        </div>

        <div class="card posture-card">
          <span class="card-k">PubkeyAuthentication</span>
          <div class="card-v">
            <span class="badge" :class="pubkeyAuthMeta.cls">{{ pubkeyAuthMeta.label }}</span>
          </div>
        </div>
      </div>

      <div v-if="report.warnings.length > 0" class="card warn-card" data-testid="ssh-posture-warnings">
        <div class="section-head">
          <BaseIcon name="alert-triangle" :size="14" />
          <span>Hardening Warnings ({{ report.warnings.length }})</span>
        </div>
        <ul class="warn-list">
          <li v-for="(warn, idx) in report.warnings" :key="idx">{{ warn }}</li>
        </ul>
      </div>

      <div class="card table-card">
        <div class="section-head">
          <span>Login Accounts ({{ report.login_users.length }})</span>
          <span v-if="uidZeroCount > 0" class="badge badge-rose font-mono">
            {{ uidZeroCount }} UID 0
          </span>
        </div>
        <div v-if="report.login_users.length === 0" class="empty-hint">No interactive login accounts detected.</div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th>User</th>
                <th>UID / GID</th>
                <th>Shell</th>
                <th>Privileges &amp; Status</th>
                <th>SSH Keys</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="user in report.login_users" :key="`${user.username}-${user.uid}`">
                <td class="font-mono text-xs font-semibold text-[var(--text-primary)]">{{ user.username }}</td>
                <td class="font-mono text-xs">
                  <span v-if="user.uid === 0" class="badge badge-rose font-mono">UID 0</span>
                  <span v-else>{{ user.uid }}:{{ user.gid }}</span>
                </td>
                <td class="font-mono text-xs text-[var(--text-secondary)]">{{ user.shell }}</td>
                <td>
                  <div class="flag-row">
                    <span v-if="user.has_sudo_group" class="badge badge-amber">sudo</span>
                    <span class="badge" :class="user.is_locked ? 'badge-emerald' : 'badge-neutral'">
                      {{ user.is_locked ? 'Locked' : 'Unlocked' }}
                    </span>
                  </div>
                </td>
                <td class="font-mono text-xs tabular-nums">{{ user.authorized_keys_count }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card table-card">
        <div class="section-head">
          <span>Authorized Keys Fingerprints ({{ report.authorized_keys.length }})</span>
          <span class="font-mono text-xs text-[var(--text-muted)]">Metadata only — zero raw keys</span>
        </div>
        <div v-if="report.authorized_keys.length === 0" class="empty-hint">No SSH authorized_keys entries found.</div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Key Type</th>
                <th>SHA-256 Fingerprint</th>
                <th>Comment / Options</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(ak, idx) in report.authorized_keys" :key="`${ak.username}-${ak.fingerprint_sha256}-${idx}`">
                <td class="font-mono text-xs font-semibold text-[var(--text-primary)]">{{ ak.username }}</td>
                <td class="font-mono text-xs">{{ ak.key_type }}</td>
                <td class="font-mono text-xs">
                  <div class="fp-cell">
                    <span class="break-all">{{ ak.fingerprint_sha256 }}</span>
                    <CopyButton :value="ak.fingerprint_sha256" size="xs" aria-label="Copy key fingerprint" />
                  </div>
                </td>
                <td class="text-xs text-[var(--text-secondary)]">
                  <span>{{ ak.comment || '--' }}</span>
                  <span v-if="ak.has_options" class="badge badge-sky ml-2">options</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card table-card">
        <div class="section-head">
          <span>NOPASSWD Sudoers Rules ({{ report.sudo_nopasswd.length }})</span>
        </div>
        <div v-if="report.sudo_nopasswd.length === 0" class="empty-hint">
          No passwordless sudoers rules discovered.
        </div>
        <div v-else class="table-scroll-wrapper">
          <table class="operational-table">
            <thead>
              <tr>
                <th>Principal</th>
                <th>Source File</th>
                <th>Rule Summary</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(rule, idx) in report.sudo_nopasswd" :key="`${rule.source_file}-${idx}`">
                <td class="font-mono text-xs font-semibold text-[var(--text-primary)]">{{ rule.principal }}</td>
                <td class="font-mono text-xs text-[var(--text-secondary)]">{{ rule.source_file }}</td>
                <td class="font-mono text-xs text-[var(--text-primary)] break-all">{{ rule.rule_summary }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="table-foot font-mono">
          <span>Collected {{ formatUtcTimestamp(report.collected_at) }}</span>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.diag-panel { display: flex; flex-direction: column; gap: 12px; }
.panel-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.panel-title { font-size: var(--text-title-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.tone-banner-info { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-radius: var(--rounded-md); background: var(--bg-pill-sky); border: 1px solid var(--border-pill-sky); color: var(--fg-pill-sky); font-size: var(--text-caption); }
.panel-sub { font-size: var(--text-caption); color: var(--text-muted); margin: 2px 0 0; }
.posture-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px; }
.posture-card { padding: 12px 14px; display: flex; flex-direction: column; gap: 6px; }
.card-k { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
.card-v { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.warn-card { padding: 12px 14px; border-color: var(--color-status-warning-border); background: var(--color-status-warning-bg); }
.warn-list { margin: 8px 0 0; padding-left: 18px; font-size: var(--text-caption); color: var(--text-primary); display: flex; flex-direction: column; gap: 4px; }
.table-card { overflow: hidden; }
.section-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 10px 14px; border-bottom: 1px solid var(--color-border-subtle); background: var(--surface-2); font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.table-scroll { overflow-x: auto; }
.flag-row, .fp-cell { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.table-foot { display: flex; justify-content: flex-end; padding: 8px 14px; border-top: 1px solid var(--color-border-subtle); background: var(--surface-2); font-size: 11px; color: var(--text-muted); }
.empty-hint { padding: 18px; color: var(--text-muted); font-size: var(--text-body-sm); text-align: center; }
@media (max-width: 767px) {
  .btn { min-height: 44px; min-width: 44px; }
}
</style>
