<script setup lang="ts">
import { computed } from 'vue';
import type { BackupPolicyDto } from '@/api/backups';
import type { WorkspaceSettingsDto } from '@/api/settings';
import BaseIcon from '@/components/common/BaseIcon.vue';
import StatusDot from '@/components/common/StatusDot.vue';
import { backupDestLabel } from '@/utils/format';

const props = defineProps<{
  policies: BackupPolicyDto[];
  settings: WorkspaceSettingsDto | null;
}>();

const keyFingerprints = computed(() => {
  const list: { label: string; key: string; dest: string }[] = [];
  if (props.settings?.x25519_public_key) {
    list.push({
      label: 'Workspace Default Public Key',
      key: props.settings.x25519_public_key,
      dest: 'Workspace Policy Default',
    });
  }
  for (const p of props.policies) {
    list.push({
      label: `Policy: ${p.name}`,
      key: p.x25519_public_key,
      dest: `${backupDestLabel(p.dest_kind)} (${p.dest_uri})`,
    });
  }
  return list;
});

function formatFingerprint(pubKey: string): string {
  return pubKey.length <= 24 ? pubKey : `${pubKey.slice(0, 16)}...${pubKey.slice(-12)}`;
}
</script>

<template>
  <div class="storage-grid">
    <section class="card storage-card">
      <header class="card-head">
        <h2 class="card-title">Edge-Node Write-Only S3 Posture</h2>
        <StatusDot status="online" label="Write-Only IAM" />
      </header>
      <p class="card-desc">
        Edge agents stream <code>zstd + X25519 + AES-256-GCM</code> <code>K8SBK1</code> chunks directly to S3 WORM using write-only IAM credentials (<code>s3:PutObject</code>, <code>s3:AbortMultipartUpload</code>, <code>s3:ListBucketMultipartUploads</code>) with explicit <code>Deny</code> on <code>GetObject</code>, <code>Delete*</code>, and <code>PutObjectRetention</code>.
      </p>
    </section>

    <section class="card storage-card">
      <header class="card-head">
        <h2 class="card-title">Control-Plane Read-Only S3 Auditor</h2>
        <StatusDot status="online" label="Verify Auditor" />
      </header>
      <p class="card-desc">
        The control plane never stores decryption keys and holds a separate Read-Only S3 Auditor role (<code>s3:HeadObject</code>, range <code>s3:GetObject</code> 0..255 for header checks, streaming SHA-256 digest verification, and short-lived pre-signed GET URLs for recovery).
      </p>
    </section>

    <section class="card storage-card full-span">
      <header class="card-head">
        <h2 class="card-title">Configured X25519 Public Keys</h2>
        <span class="badge badge-neutral">
          <BaseIcon name="key-round" :size="12" />
          <span>Private Keys Stay Offline</span>
        </span>
      </header>
      <p v-if="keyFingerprints.length === 0" class="card-desc">
        No X25519 public keys configured yet. Add a policy or set a workspace default key in Settings.
      </p>
      <div v-else class="key-list">
        <div v-for="(item, idx) in keyFingerprints" :key="`${item.label}-${idx}`" class="key-row">
          <div>
            <div class="font-semibold">{{ item.label }}</div>
            <div class="sub-copy font-mono">{{ item.dest }}</div>
          </div>
          <code class="font-mono key-fp">{{ formatFingerprint(item.key) }}</code>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.storage-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.storage-card { padding: 16px; display: flex; flex-direction: column; gap: 10px; }
.full-span { grid-column: 1 / -1; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.card-title { font-size: var(--text-title-sm); font-weight: 600; }
.card-desc { font-size: var(--text-body-sm); color: var(--text-secondary); }
.key-list { display: flex; flex-direction: column; gap: 8px; }
.key-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 8px 10px; border-radius: var(--rounded-md); background-color: var(--bg-surface); border: 1px solid var(--color-border-subtle); flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.key-fp { font-size: var(--text-caption); color: var(--text-primary); }
@media (max-width: 767.98px) {
  .storage-grid { grid-template-columns: 1fr; }
}
</style>
