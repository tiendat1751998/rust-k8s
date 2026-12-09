<script setup lang="ts">
import { computed } from 'vue';
import { encodeQrCode, QR_QUIET_ZONE } from '@/utils/totpQrCode';

const props = withDefaults(
  defineProps<{
    uri: string;
    size?: number;
    label?: string;
  }>(),
  {
    size: 168,
    label: 'Scan TOTP QR code with authenticator app',
  },
);

const qr = computed(() => encodeQrCode(props.uri));
const pixelSize = computed(() => Math.max(84, Math.round(props.size)));
const ariaLabel = computed(() => props.label.trim() || 'Scan TOTP QR code with authenticator app');
const viewBox = computed(() => {
  if (!qr.value) return '0 0 0 0';
  const total = qr.value.size + QR_QUIET_ZONE * 2;
  return `0 0 ${total} ${total}`;
});
</script>

<template>
  <div v-if="qr" class="qr-pad">
    <svg
      data-testid="totp-qr-svg"
      class="qr-svg"
      role="img"
      :aria-label="ariaLabel"
      :viewBox="viewBox"
      :width="pixelSize"
      :height="pixelSize"
      shape-rendering="crispEdges"
    >
      <rect width="100%" height="100%" fill="var(--qr-surface)" />
      <path :d="qr.svgPath" fill="var(--qr-ink)" />
    </svg>
  </div>
  <div v-else data-testid="totp-qr-fallback" class="qr-fallback" role="status">
    QR preview unavailable for this URI — use the Manual Secret (Base32) entry instead.
  </div>
</template>

<style scoped>
.qr-pad {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 8px;
  border-radius: var(--rounded-md);
  background-color: var(--qr-surface);
  border: 1px solid var(--qr-frame-border);
  box-shadow: var(--shadow-xs);
  max-width: 100%;
}

.qr-svg {
  display: block;
  max-width: 100%;
  height: auto;
}

.qr-fallback {
  padding: 12px;
  border-radius: var(--rounded-md);
  border: 1px dashed var(--color-border-strong);
  background-color: var(--bg-field);
  color: var(--text-secondary);
  font-size: var(--text-caption);
  text-align: center;
  max-width: 220px;
}
</style>
