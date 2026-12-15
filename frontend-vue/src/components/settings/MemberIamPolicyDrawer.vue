<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { isFourEyesApprovalRequiredError, validateOptionalApprovalUuid } from '@/api/approvals';
import { listDbConnections, type DbConnectionDto } from '@/api/dbOps';
import { listDeployApps, type DeployAppDto } from '@/api/deployApps';
import { listDockerStacks } from '@/api/dockerResources';
import { WORKSPACE_ROLE_KIND } from '@/api/governance';
import { listClusters, listHosts, type ClusterSummaryDto, type HostSummaryDto } from '@/api/hosts';
import {
  ACTION_IAM_MEMBER_POLICY_UPDATE, CAPABILITY, CAPABILITY_GROUPS, GRANT_EFFECT,
  RESOURCE_KIND, RESOURCE_KIND_OPTIONS, buildIamMemberPolicyApprovalPayload,
  getMemberIamPolicy, listIamRoles, normalizeSortedGrants, normalizeSortedIds,
  updateMemberIamPolicy,
  type Capability, type GrantEffect, type IamGrantInput, type IamRoleDto,
  type NormalizedIamGrant, type ResourceKind,
} from '@/api/iam';
import type { WorkspaceMemberDto } from '@/api/settings';
import type { DockerStackDto } from '@/api/workloads';
import { useAppStore } from '@/stores/appStore';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import EntityTargetSelect, {
  ENTITY_TARGET_KIND,
  type EntityTargetItem,
  type EntityTargetKind,
} from '@/components/common/EntityTargetSelect.vue';
import FourEyesApprovalBar from '@/components/common/FourEyesApprovalBar.vue';
import SlideOverDrawer from '@/components/common/SlideOverDrawer.vue';
import { isAbortError } from '@/utils/format';
import { MODAL_SELECT_UI } from '@/utils/selectUi';

const EFFECT_ITEMS: { label: string; value: GrantEffect }[] = [
  { label: 'Allow', value: GRANT_EFFECT.ALLOW },
  { label: 'Deny', value: GRANT_EFFECT.DENY },
];
const CAPABILITY_SELECT_ITEMS: { label: string; value: Capability }[] = CAPABILITY_GROUPS.flatMap((g) =>
  g.items.map((item) => ({ label: `${item.label} (${item.value})`, value: item.value })),
);

const props = withDefaults(
  defineProps<{ open: boolean; member: WorkspaceMemberDto | null; requireFourEyes?: boolean }>(),
  { requireFourEyes: false },
);
const emit = defineEmits<{ close: []; saved: [] }>();

const app = useAppStore();
const auth = useAuthStore();
const uid = useId();
const zeroTrustId = `iam-zt-${uid}`;
const effectId = `iam-eff-${uid}`;
const capId = `iam-cap-${uid}`;
const kindId = `iam-kind-${uid}`;
const targetId = `iam-target-${uid}`;

const loading = ref(false);
const saving = ref(false);
const loadError = ref<string | null>(null);
const saveError = ref<string | null>(null);

const customPolicyOnly = ref(false);
const selectedRoleIds = ref<string[]>([]);
const draftGrants = ref<NormalizedIamGrant[]>([]);
const approvalRequestId = ref('');
const fourEyesRequired = ref(false);
const helperExpanded = ref(false);

const availableRoles = ref<IamRoleDto[]>([]);
const hostsList = ref<HostSummaryDto[]>([]);
const clustersList = ref<ClusterSummaryDto[]>([]);
const deployAppsList = ref<DeployAppDto[]>([]);
const dbConnectionsList = ref<DbConnectionDto[]>([]);
const dockerStacksList = ref<DockerStackDto[]>([]);

const builderEffect = ref<GrantEffect>(GRANT_EFFECT.ALLOW);
const builderCapability = ref<Capability>(CAPABILITY.HOSTS_READ);
const builderKind = ref<ResourceKind>(RESOURCE_KIND.WILDCARD);
const builderTargetSelect = ref<string>('');
const builderTargetText = ref<string>('');

let fetchController: AbortController | null = null;
let saveController: AbortController | null = null;
let awaitingStepUp = false;

const isAdminMember = computed(() => props.member?.role === WORKSPACE_ROLE_KIND.ADMIN);
const selectedRoleSet = computed(() => new Set(selectedRoleIds.value));
const drawerTitle = computed(() => (props.member ? `IAM Policy · ${props.member.display_name}` : 'Member IAM Policy'));
const drawerSubtitle = computed(() => (props.member ? `${props.member.email} · Base role: ${props.member.role}` : undefined));

const isFreeTextTargetKind = computed(
  () => builderKind.value === RESOURCE_KIND.NGINX_VHOST || builderKind.value === RESOURCE_KIND.GIT_PROVIDER,
);
const isSelectTargetKind = computed(
  () =>
    builderKind.value === RESOURCE_KIND.NODE ||
    builderKind.value === RESOURCE_KIND.CLUSTER ||
    builderKind.value === RESOURCE_KIND.DEPLOY_APP ||
    builderKind.value === RESOURCE_KIND.DB_CONNECTION ||
    builderKind.value === RESOURCE_KIND.DOCKER_STACK,
);

const builderEntityKind = computed<EntityTargetKind>(() => {
  if (builderKind.value === RESOURCE_KIND.CLUSTER) return ENTITY_TARGET_KIND.CLUSTER;
  if (builderKind.value === RESOURCE_KIND.DEPLOY_APP) return ENTITY_TARGET_KIND.DEPLOY_APP;
  if (builderKind.value === RESOURCE_KIND.DB_CONNECTION) return ENTITY_TARGET_KIND.DB_CONNECTION;
  return ENTITY_TARGET_KIND.NODE;
});

const resourceTargetEntityItems = computed<readonly EntityTargetItem[]>(() => {
  switch (builderKind.value) {
    case RESOURCE_KIND.NODE:
      return hostsList.value.map((h) => ({ id: h.id, name: h.hostname, meta: h.runtime_kind }));
    case RESOURCE_KIND.CLUSTER:
      return clustersList.value.map((c) => ({ id: c.id, name: c.name, meta: c.kind }));
    case RESOURCE_KIND.DEPLOY_APP:
      return deployAppsList.value.map((a) => ({ id: a.id, name: a.name, meta: a.slug }));
    case RESOURCE_KIND.DB_CONNECTION:
      return dbConnectionsList.value.map((d) => ({ id: d.id, name: d.name, meta: d.db_engine }));
    case RESOURCE_KIND.DOCKER_STACK:
      return dockerStacksList.value.map((s) => ({ id: s.id, name: s.name, meta: 'docker stack' }));
    default:
      return [];
  }
});

const resourceLabelLookup = computed<Map<string, string>>(() => {
  const map = new Map<string, string>();
  for (const h of hostsList.value) map.set(`${RESOURCE_KIND.NODE}:${h.id}`, h.hostname);
  for (const c of clustersList.value) map.set(`${RESOURCE_KIND.CLUSTER}:${c.id}`, c.name);
  for (const a of deployAppsList.value) map.set(`${RESOURCE_KIND.DEPLOY_APP}:${a.id}`, `${a.name} (${a.slug})`);
  for (const d of dbConnectionsList.value) map.set(`${RESOURCE_KIND.DB_CONNECTION}:${d.id}`, `${d.name} (${d.db_engine})`);
  for (const s of dockerStacksList.value) map.set(`${RESOURCE_KIND.DOCKER_STACK}:${s.id}`, s.name);
  return map;
});

function formatGrantTarget(grant: NormalizedIamGrant): string {
  if (grant.resource_kind === RESOURCE_KIND.WILDCARD) return 'All workspace resources (*)';
  if (!grant.resource_id) return `All ${grant.resource_kind} (*)`;
  const resolved = resourceLabelLookup.value.get(`${grant.resource_kind}:${grant.resource_id}`);
  return resolved ? `${resolved} · ${grant.resource_id.slice(0, 8)}` : grant.resource_id;
}

const showFourEyes = computed(
  () => !isAdminMember.value && (props.requireFourEyes || fourEyesRequired.value || helperExpanded.value),
);
const approvalError = computed(() =>
  showFourEyes.value ? validateOptionalApprovalUuid(approvalRequestId.value) : null,
);
const policyApprovalPayload = computed<Record<string, unknown> | null>(() => {
  if (!props.member || isAdminMember.value) return null;
  return buildIamMemberPolicyApprovalPayload({
    user_id: props.member.user_id,
    custom_policy_only: customPolicyOnly.value,
    role_ids: selectedRoleIds.value,
    grants: draftGrants.value,
  });
});

function resetBuilder(): void {
  builderEffect.value = GRANT_EFFECT.ALLOW;
  builderCapability.value = CAPABILITY.HOSTS_READ;
  builderKind.value = RESOURCE_KIND.WILDCARD;
  builderTargetSelect.value = '';
  builderTargetText.value = '';
}

function toggleRole(roleId: string): void {
  if (saving.value) return;
  selectedRoleIds.value = selectedRoleSet.value.has(roleId)
    ? selectedRoleIds.value.filter((id) => id !== roleId)
    : normalizeSortedIds([...selectedRoleIds.value, roleId]);
}

function addDraftGrant(): void {
  let resourceId: string | null = null;
  if (isSelectTargetKind.value) {
    resourceId = builderTargetSelect.value.trim() || null;
  } else if (isFreeTextTargetKind.value) {
    resourceId = builderTargetText.value.trim() || null;
  }
  const nextItem: IamGrantInput = {
    effect: builderEffect.value,
    capability: builderCapability.value,
    resource_kind: builderKind.value,
    resource_id: resourceId,
  };
  draftGrants.value = normalizeSortedGrants([...draftGrants.value, nextItem]);
  builderTargetText.value = '';
  builderTargetSelect.value = '';
}

function removeDraftGrant(index: number): void {
  draftGrants.value = draftGrants.value.filter((_, idx) => idx !== index);
}

async function loadPolicyAndResources(): Promise<void> {
  if (!props.open || !props.member || isAdminMember.value) return;
  fetchController?.abort();
  const ctrl = new AbortController();
  fetchController = ctrl;
  loading.value = true;
  loadError.value = null;
  saveError.value = null;
  try {
    const canReadDb = auth.canAny([
      CAPABILITY.DB_CONNECTIONS_MANAGE,
      CAPABILITY.POSTGRES_READ,
      CAPABILITY.REDIS_READ,
    ]);
    const [policyRes, rolesRes, hostsRes, clustersRes, appsRes, dbsRes, stacksRes] = await Promise.all([
      getMemberIamPolicy(props.member.user_id, ctrl.signal),
      listIamRoles(ctrl.signal).catch(() => null),
      auth.can(CAPABILITY.HOSTS_READ)
        ? listHosts({ limit: 100 }, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
      auth.can(CAPABILITY.K8S_READ)
        ? listClusters(100, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
      auth.can(CAPABILITY.DEPLOY_READ)
        ? listDeployApps({ limit: 100 }, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
      canReadDb
        ? listDbConnections({ limit: 100 }, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
      auth.can(CAPABILITY.DOCKER_READ)
        ? listDockerStacks({ limit: 100 }, ctrl.signal).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (ctrl.signal.aborted) return;
    customPolicyOnly.value = Boolean(policyRes.data.custom_policy_only);
    selectedRoleIds.value = normalizeSortedIds((policyRes.data.roles ?? []).map((r) => r.id));
    draftGrants.value = normalizeSortedGrants(policyRes.data.grants ?? []);
    availableRoles.value = Array.isArray(rolesRes?.data) ? rolesRes.data : [];
    hostsList.value = Array.isArray(hostsRes?.data) ? hostsRes.data : [];
    clustersList.value = Array.isArray(clustersRes?.data) ? clustersRes.data : [];
    deployAppsList.value = Array.isArray(appsRes?.data) ? appsRes.data : [];
    dbConnectionsList.value = Array.isArray(dbsRes?.data) ? dbsRes.data : [];
    dockerStacksList.value = Array.isArray(stacksRes?.data) ? stacksRes.data : [];
  } catch (err) {
    if (isAbortError(err)) return;
    loadError.value = err instanceof Error ? err.message : 'Failed to load member IAM policy.';
  } finally {
    if (fetchController === ctrl) fetchController = null;
    loading.value = false;
  }
}

async function handleSavePolicy(): Promise<void> {
  if (!props.member || isAdminMember.value || saving.value || approvalError.value) return;
  const targetMember = props.member;
  saving.value = true;
  saveError.value = null;
  saveController?.abort();
  const ctrl = new AbortController();
  saveController = ctrl;
  try {
    awaitingStepUp = true;
    let stepUpToken: string | null = null;
    try {
      stepUpToken = await app.requestStepUp({
        actionSummary: `Update IAM Policy (${targetMember.email})`,
        resourceId: targetMember.user_id,
        action: ACTION_IAM_MEMBER_POLICY_UPDATE,
        targetId: targetMember.user_id,
      });
    } finally {
      awaitingStepUp = false;
    }
    if (!stepUpToken) {
      saveError.value = 'Step-up verification was cancelled.';
      return;
    }
    const cleanApproval = showFourEyes.value ? approvalRequestId.value.trim() || undefined : undefined;
    await updateMemberIamPolicy(
      targetMember.user_id,
      { custom_policy_only: customPolicyOnly.value, role_ids: selectedRoleIds.value, grants: draftGrants.value },
      { stepUpToken, approvalRequestId: cleanApproval, signal: ctrl.signal },
    );
    if (ctrl.signal.aborted) return;
    if (auth.user?.id === targetMember.user_id) await auth.fetchPermissions();
    emit('saved');
    emit('close');
  } catch (err) {
    if (isAbortError(err)) return;
    if (isFourEyesApprovalRequiredError(err)) {
      fourEyesRequired.value = true;
      helperExpanded.value = true;
    }
    saveError.value = err instanceof Error ? err.message : 'Failed to save member IAM policy.';
  } finally {
    if (saveController === ctrl) saveController = null;
    saving.value = false;
  }
}

function handleClose(): void {
  if (saving.value) return;
  fetchController?.abort();
  fetchController = null;
  emit('close');
}

watch(builderKind, () => {
  builderTargetSelect.value = '';
  builderTargetText.value = '';
});

watch([() => props.open, () => props.member?.user_id], ([isOpen]) => {
  approvalRequestId.value = '';
  fourEyesRequired.value = false;
  helperExpanded.value = false;
  saveError.value = null;
  resetBuilder();
  if (isOpen && props.member && !isAdminMember.value) {
    void loadPolicyAndResources();
  } else if (!isOpen) {
    fetchController?.abort();
    fetchController = null;
  }
}, { immediate: true });

watch(() => auth.workspaceId, () => {
  fetchController?.abort();
  saveController?.abort();
  if (awaitingStepUp) { awaitingStepUp = false; app.cancelStepUp(); }
});

onUnmounted(() => {
  fetchController?.abort();
  saveController?.abort();
  if (awaitingStepUp) { awaitingStepUp = false; app.cancelStepUp(); }
});
</script>

<template>
  <SlideOverDrawer :open="open && Boolean(member)" :title="drawerTitle" :subtitle="drawerSubtitle" width="min(680px, 100vw)" @close="handleClose">
    <div v-if="member" class="iam-drawer-stack" data-testid="member-iam-policy-drawer">
      <div v-if="isAdminMember" class="card admin-notice" role="status" data-testid="iam-admin-full-access-notice">
        <BaseIcon name="shield" :size="18" />
        <div class="admin-notice-copy">
          <strong>Workspace Admin — Unrestricted Access</strong>
          <p class="sub-copy">Workspace Admins bypass granular Deny-by-Default policies. Demote this member to Operator or Viewer first to scope capabilities and resources.</p>
        </div>
      </div>

      <template v-else>
        <div v-if="loadError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ loadError }}</span>
          <button type="button" class="btn btn-secondary btn-xs" @click="loadPolicyAndResources">Retry</button>
        </div>
        <div v-if="saveError" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" /><span class="err-copy">{{ saveError }}</span>
        </div>
        <div v-if="loading" class="loading-row" role="status">
          <span class="spinner" aria-hidden="true" /><span>Loading member IAM policy and workspace resources...</span>
        </div>

        <template v-else>
          <section class="iam-card card">
            <div class="switch-card zt-switch-card">
              <div class="zt-copy">
                <label :for="zeroTrustId" class="zt-label">Strict Custom Policy (Zero-Trust Deny-by-Default)</label>
                <p class="sub-copy">Bypass legacy base-role defaults. Only assigned custom roles and explicit Allow grants are permitted; explicit Deny grants always win.</p>
              </div>
              <input :id="zeroTrustId" v-model="customPolicyOnly" type="checkbox" class="ui-switch" data-testid="iam-custom-policy-only-toggle" :disabled="saving" />
            </div>
          </section>

          <section class="iam-card card">
            <div class="iam-card-head">
              <h3 class="iam-subhead">Assigned Custom Roles</h3>
              <span class="badge badge-neutral tabular-nums">{{ selectedRoleIds.length }} selected</span>
            </div>
            <p v-if="availableRoles.length === 0" class="sub-copy">No custom IAM roles exist in this workspace yet. Create one in the Custom IAM Roles panel.</p>
            <div v-else class="roles-grid">
              <label v-for="role in availableRoles" :key="role.id" class="role-check-tile" :class="{ 'is-selected': selectedRoleSet.has(role.id) }">
                <input type="checkbox" class="role-check-input" :data-testid="`iam-role-checkbox-${role.slug}`" :checked="selectedRoleSet.has(role.id)" :disabled="saving" @change="toggleRole(role.id)" />
                <span class="role-check-copy">
                  <span class="role-check-title">{{ role.name }}</span>
                  <span class="sub-copy font-mono">{{ role.slug }} · {{ role.capabilities.length }} caps</span>
                </span>
              </label>
            </div>
          </section>

          <section class="iam-card card">
            <div class="iam-card-head">
              <h3 class="iam-subhead">Resource-Scoped Grants</h3>
              <span class="badge badge-neutral tabular-nums">{{ draftGrants.length }} rules</span>
            </div>

            <div class="grant-builder">
              <div class="field-group">
                <label :for="effectId" class="field-label">Effect</label>
                <USelect :id="effectId" v-model="builderEffect" :items="EFFECT_ITEMS" value-key="value" label-key="label" :ui="{ ...MODAL_SELECT_UI }" aria-label="Grant effect" data-testid="iam-grant-effect-select" :disabled="saving" />
              </div>
              <div class="field-group">
                <label :for="capId" class="field-label">Capability</label>
                <USelect :id="capId" v-model="builderCapability" :items="CAPABILITY_SELECT_ITEMS" value-key="value" label-key="label" :ui="{ ...MODAL_SELECT_UI }" aria-label="Grant capability" data-testid="iam-grant-capability-select" :disabled="saving" />
              </div>
              <div class="field-group">
                <label :for="kindId" class="field-label">Resource Kind</label>
                <USelect :id="kindId" v-model="builderKind" :items="[...RESOURCE_KIND_OPTIONS]" value-key="value" label-key="label" :ui="{ ...MODAL_SELECT_UI }" aria-label="Grant resource kind" data-testid="iam-grant-kind-select" :disabled="saving" />
              </div>
              <div class="field-group">
                <label :for="targetId" class="field-label">Resource Target</label>
                <EntityTargetSelect
                  v-if="isSelectTargetKind"
                  :id="targetId"
                  v-model="builderTargetSelect"
                  :entity-kind="builderEntityKind"
                  :items="resourceTargetEntityItems"
                  placeholder="All of kind (*)"
                  allow-empty
                  :disabled="saving"
                  test-id="iam-grant-target-select"
                />
                <input
                  v-else-if="isFreeTextTargetKind"
                  :id="targetId"
                  v-model="builderTargetText"
                  type="text"
                  class="input font-mono"
                  :placeholder="builderKind === RESOURCE_KIND.NGINX_VHOST ? '<node_uuid>:<vhost.conf> (blank = all)' : '<provider_uuid> (blank = all)'"
                  data-testid="iam-grant-target-input"
                  :disabled="saving"
                />
                <input v-else :id="targetId" type="text" class="input font-mono" value="All workspace resources (*)" disabled />
              </div>
            </div>

            <div class="grant-builder-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-testid="iam-add-grant-btn" :disabled="saving" @click="addDraftGrant">
                <BaseIcon name="plus" :size="14" /><span>Add Grant</span>
              </button>
            </div>

            <div v-if="draftGrants.length === 0" class="sub-copy">No explicit resource grants configured. Add Allow or Deny rules above.</div>
            <ul v-else class="grants-list" data-testid="iam-grants-list">
              <li v-for="(grant, idx) in draftGrants" :key="`${grant.effect}-${grant.capability}-${grant.resource_kind}-${grant.resource_id ?? 'all'}`" class="grant-row">
                <div class="grant-row-meta">
                  <span class="badge" :class="grant.effect === GRANT_EFFECT.DENY ? 'badge-rose' : 'badge-emerald'">
                    {{ grant.effect === GRANT_EFFECT.DENY ? 'Deny' : 'Allow' }}
                  </span>
                  <code class="font-mono grant-cap">{{ grant.capability }}</code>
                  <span class="badge badge-neutral font-mono">{{ grant.resource_kind }}</span>
                  <span class="grant-target font-mono">{{ formatGrantTarget(grant) }}</span>
                </div>
                <button type="button" class="btn btn-ghost btn-xs" :data-testid="`iam-remove-grant-${idx}`" :disabled="saving" aria-label="Remove grant" @click="removeDraftGrant(idx)">
                  <BaseIcon name="trash" :size="14" />
                </button>
              </li>
            </ul>
          </section>

          <div v-if="!showFourEyes" class="fe-toggle-row">
            <button type="button" class="btn btn-ghost btn-xs" @click="helperExpanded = true">4-Eyes Approval Options</button>
          </div>

          <FourEyesApprovalBar
            v-if="showFourEyes"
            v-model="approvalRequestId"
            :action-kind="ACTION_IAM_MEMBER_POLICY_UPDATE"
            :target-id="member.user_id"
            :target-label="member.email"
            :payload="policyApprovalPayload"
            :mandatory="requireFourEyes || fourEyesRequired"
            :allow-solo-bypass="!fourEyesRequired"
            :reason="`Update IAM policy for ${member.email}`"
            input-test-id="iam-policy-approval-id-input"
            queue-btn-test-id="iam-policy-request-approval-btn"
            toggle-helper-test-id="iam-policy-toggle-helper"
            :disabled="saving"
          />
        </template>
      </template>
    </div>

    <template #footer>
      <button type="button" class="btn btn-secondary" :disabled="saving" @click="handleClose">Cancel</button>
      <button v-if="!isAdminMember" type="button" class="btn btn-primary" data-testid="iam-save-policy-btn" :disabled="loading || saving || Boolean(approvalError)" @click="handleSavePolicy">
        <span v-if="saving" class="spinner" aria-hidden="true" />
        <span>{{ saving ? 'Saving...' : 'Save Policy' }}</span>
      </button>
    </template>
  </SlideOverDrawer>
</template>

<style scoped>
.iam-drawer-stack { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.admin-notice { display: flex; align-items: flex-start; gap: 12px; padding: 16px; color: var(--fg-pill-sky); background-color: var(--bg-pill-sky); border-color: var(--border-pill-sky); }
.admin-notice-copy, .zt-copy, .role-check-copy { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.zt-copy { flex: 1; }
.role-check-copy { gap: 4px; }
.err-copy { flex: 1; }
.loading-row { display: flex; align-items: center; gap: 8px; padding: 16px; font-size: var(--text-body-sm); color: var(--text-secondary); }
.iam-card { padding: 16px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.iam-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.iam-subhead { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); margin: 0; }
.zt-switch-card { padding: 0; border: 0; background: transparent; box-shadow: none; }
.zt-label { font-size: var(--text-body-sm); font-weight: 600; color: var(--text-primary); cursor: pointer; }
.sub-copy { font-size: 11px; color: var(--text-muted); margin: 0; overflow-wrap: anywhere; }
.roles-grid, .grant-builder { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.role-check-tile { display: flex; align-items: flex-start; gap: 8px; padding: 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background-color: var(--bg-field); cursor: pointer; }
.role-check-tile.is-selected { border-color: var(--border-pill-sky); background-color: var(--bg-tonal-subtle); }
.role-check-input { margin-top: 2px; accent-color: var(--color-primary); flex-shrink: 0; }
.role-check-title { font-size: var(--text-caption); font-weight: 600; color: var(--text-primary); }
.grant-builder-actions { display: flex; justify-content: flex-end; }
.grants-list { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 8px; }
.grant-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 12px; border-radius: var(--rounded-md); border: 1px solid var(--color-border-subtle); background-color: var(--surface-1); }
.grant-row-meta { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; flex: 1; }
.grant-cap { font-size: 12px; color: var(--text-primary); }
.grant-target { font-size: 11px; color: var(--text-secondary); overflow-wrap: anywhere; }
.fe-toggle-row { display: flex; justify-content: flex-start; }
@media (max-width: 767.98px) { .roles-grid, .grant-builder { grid-template-columns: 1fr; } }
</style>
