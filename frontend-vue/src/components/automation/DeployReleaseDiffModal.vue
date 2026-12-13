<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import {
  getDeployReleaseDiff,
  type DeployReleaseDiffDto,
  type DeployReleaseDto,
} from '@/api/deployApps';
import BaseIcon from '@/components/common/BaseIcon.vue';
import { isAbortError } from '@/utils/format';

const props = defineProps<{
  open: boolean;
  appId: string;
  targetRelease: DeployReleaseDto | null;
  releases: DeployReleaseDto[];
}>();

const emit = defineEmits<{
  close: [];
}>();

const uid = useId();
const titleId = `rel-diff-title-${uid}`;
const compareId = `rel-diff-cmp-${uid}`;

const compareToId = ref('');
const diff = ref<DeployReleaseDiffDto | null>(null);
const loading = ref(false);
const errorMessage = ref<string | null>(null);

let ctrl: AbortController | null = null;
let loadEpoch = 0;

const comparableReleases = computed(() =>
  props.releases.filter((r) => r.id !== props.targetRelease?.id),
);

const logDeltaLabel = computed(() => {
  if (!diff.value) return '0 lines';
  const d = diff.value.build_log_line_delta;
  if (d > 0) return `+${d} lines`;
  if (d < 0) return `${d} lines`;
  return '0 lines';
});

async function fetchDiff(): Promise<void> {
  if (!props.open || !props.appId || !props.targetRelease) return;
  loadEpoch += 1;
  const myEpoch = loadEpoch;
  ctrl?.abort();
  const nextCtrl = new AbortController();
  ctrl = nextCtrl;
  loading.value = true;
  errorMessage.value = null;
  try {
    const res = await getDeployReleaseDiff(
      props.appId,
      props.targetRelease.id,
      compareToId.value || undefined,
      nextCtrl.signal,
    );
    if (myEpoch !== loadEpoch || nextCtrl.signal.aborted) return;
    diff.value = res.data;
  } catch (err) {
    if (isAbortError(err) || myEpoch !== loadEpoch) return;
    diff.value = null;
    errorMessage.value = err instanceof Error ? err.message : 'Failed to load release diff.';
  } finally {
    if (myEpoch === loadEpoch) loading.value = false;
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && props.open) {
    event.preventDefault();
    emit('close');
  }
}

watch(
  [() => props.open, () => props.targetRelease?.id],
  ([isOpen]) => {
    compareToId.value = '';
    diff.value = null;
    errorMessage.value = null;
    if (isOpen && props.targetRelease) {
      window.addEventListener('keydown', onKeydown);
      void fetchDiff();
    } else {
      window.removeEventListener('keydown', onKeydown);
      ctrl?.abort();
      ctrl = null;
    }
  },
  { immediate: true },
);

watch(compareToId, () => {
  if (props.open && props.targetRelease) {
    void fetchDiff();
  }
});

onUnmounted(() => {
  loadEpoch += 1;
  window.removeEventListener('keydown', onKeydown);
  ctrl?.abort();
  ctrl = null;
});
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="modal-backdrop" @click.self="emit('close')">
      <section
        class="modal-dialog diff-dialog"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        data-testid="release-diff-modal"
      >
        <header class="modal-head">
          <div class="head-copy">
            <h2 :id="titleId" class="modal-title">
              Release Diff {{ targetRelease ? `· #${targetRelease.release_number}` : '' }}
            </h2>
            <span class="sub-copy font-mono">
              Redacted metadata &amp; env key drift (secret values are never exposed)
            </span>
          </div>
          <button type="button" class="btn btn-ghost btn-xs icon-btn" aria-label="Close release diff" @click="emit('close')">
            <BaseIcon name="x" :size="16" />
          </button>
        </header>

        <div class="compare-row">
          <label :for="compareId" class="field-label">Compare Against</label>
          <select :id="compareId" v-model="compareToId" class="select select-sm font-mono" data-testid="release-diff-compare-select">
            <option value="">Previous Release (Auto)</option>
            <option v-for="rel in comparableReleases" :key="rel.id" :value="rel.id">
              #{{ rel.release_number }} · {{ rel.branch }} ({{ rel.commit_sha ? rel.commit_sha.slice(0, 8) : 'no-sha' }})
            </option>
          </select>
        </div>

        <div v-if="errorMessage" class="alert-banner" role="alert">
          <BaseIcon name="alert-circle" :size="16" />
          <span>{{ errorMessage }}</span>
        </div>

        <div v-else-if="loading" class="loading-box" aria-busy="true">
          <span class="spinner" aria-hidden="true" />
          <span>Computing release diff...</span>
        </div>

        <div v-else-if="diff" class="diff-body">
          <div class="diff-grid">
            <div class="card diff-card">
              <span class="field-label">Base Release</span>
              <strong class="font-mono">
                {{ diff.base_release ? `#${diff.base_release.release_number}` : 'Initial Release' }}
              </strong>
              <span class="sub-copy font-mono">
                {{ diff.base_release?.branch ?? '--' }} · {{ diff.base_release?.commit_sha?.slice(0, 8) ?? '--' }}
              </span>
            </div>
            <div class="card diff-card">
              <span class="field-label">Target Release</span>
              <strong class="font-mono">#{{ diff.target_release.release_number }}</strong>
              <span class="sub-copy font-mono">
                {{ diff.target_release.branch }} · {{ diff.target_release.commit_sha?.slice(0, 8) ?? '--' }}
              </span>
            </div>
          </div>

          <dl class="kv-list">
            <div class="kv-row">
              <dt>Commit SHA</dt>
              <dd class="font-mono">
                <span class="badge" :class="diff.commit_changed ? 'badge-amber' : 'badge-neutral'">
                  {{ diff.commit_changed ? 'Changed' : 'Unchanged' }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>Git Ref / Branch</dt>
              <dd class="font-mono">
                <span class="badge" :class="diff.git_ref_changed ? 'badge-sky' : 'badge-neutral'">
                  {{ diff.git_ref_changed ? `${diff.base_release?.branch ?? '--'} -> ${diff.target_release.branch}` : diff.target_release.branch }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>Image Tag</dt>
              <dd class="font-mono">
                {{ diff.image_tag_diff.from ?? '--' }} -&gt; {{ diff.image_tag_diff.to ?? '--' }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>Active Slot</dt>
              <dd class="font-mono">
                {{ diff.active_slot_diff.from ?? '--' }} -&gt; {{ diff.active_slot_diff.to ?? '--' }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>Build Log Delta</dt>
              <dd class="font-mono">{{ logDeltaLabel }}</dd>
            </div>
            <div class="kv-row">
              <dt>Current Env Keys</dt>
              <dd class="font-mono">{{ diff.current_env_key_count }} configured</dd>
            </div>
          </dl>

          <div class="card env-drift-card" data-testid="release-diff-env-badges">
            <span class="field-label">Environment Key Changes (Redacted)</span>
            <div
              v-if="
                diff.env_keys_added.length === 0 &&
                diff.env_keys_removed.length === 0 &&
                diff.env_keys_value_changed.length === 0
              "
              class="sub-copy"
            >
              No environment key differences recorded between these releases.
            </div>
            <div v-else class="badge-wrap font-mono">
              <span v-for="k in diff.env_keys_added" :key="`add-${k}`" class="badge badge-emerald">
                +{{ k }}
              </span>
              <span v-for="k in diff.env_keys_removed" :key="`rem-${k}`" class="badge badge-rose">
                -{{ k }}
              </span>
              <span v-for="k in diff.env_keys_value_changed" :key="`chg-${k}`" class="badge badge-amber">
                ~{{ k }}
              </span>
            </div>
          </div>
        </div>

        <footer class="modal-foot">
          <button type="button" class="btn btn-secondary btn-sm" @click="emit('close')">Close</button>
        </footer>
      </section>
    </div>
  </Teleport>
</template>

<style scoped>
.diff-dialog { width: min(620px, 95vw); display: flex; flex-direction: column; gap: 12px; }
.modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
.head-copy { display: flex; flex-direction: column; gap: 2px; }
.modal-title { margin: 0; font-size: var(--text-title-sm); font-weight: 600; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.compare-row { display: flex; flex-direction: column; gap: 4px; }
.loading-box { display: flex; align-items: center; gap: 8px; padding: 20px 0; font-size: var(--text-caption); color: var(--text-muted); }
.diff-body { display: flex; flex-direction: column; gap: 12px; }
.diff-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.diff-card, .env-drift-card { padding: 12px; display: flex; flex-direction: column; gap: 4px; }
.kv-list { margin: 0; display: flex; flex-direction: column; gap: 8px; }
.kv-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 6px; border-bottom: 1px solid var(--color-border-row); font-size: var(--text-caption); }
.kv-row:last-child { border-bottom: 0; padding-bottom: 0; }
.kv-row dt { color: var(--text-muted); }
.kv-row dd { margin: 0; color: var(--text-primary); text-align: right; word-break: break-all; }
.badge-wrap { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.modal-foot { display: flex; justify-content: flex-end; gap: 8px; }
@media (max-width: 767.98px) {
  .diff-grid { grid-template-columns: 1fr; }
}
</style>
