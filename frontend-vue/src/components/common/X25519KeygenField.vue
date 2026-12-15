<script lang="ts">
const CURVE25519_P = (1n << 255n) - 19n;
const CURVE25519_A24 = 121_665n;
const CURVE25519_BASEPOINT = 9n;
const X25519_KEY_BYTES = 32;
const X25519_HEX_REGEX = /^[0-9a-f]{64}$/;

function modP(a: bigint): bigint {
  const r = a % CURVE25519_P;
  return r >= 0n ? r : r + CURVE25519_P;
}

function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function decodeLittleEndian32(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = X25519_KEY_BYTES - 1; i >= 0; i -= 1) {
    out = (out << 8n) | BigInt(bytes[i] ?? 0);
  }
  return out;
}

function encodeLittleEndian32(val: bigint): Uint8Array {
  const out = new Uint8Array(X25519_KEY_BYTES);
  let v = modP(val);
  for (let i = 0; i < X25519_KEY_BYTES; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Pure-TS RFC 7748 X25519 scalar multiplication against basepoint u = 9.
 * Works identically across all Chromium versions and jsdom without external packages.
 */
export function deriveX25519PublicKeyHex(rawPrivateBytes: Uint8Array): string {
  if (rawPrivateBytes.length !== X25519_KEY_BYTES) {
    throw new Error('X25519 private scalar must be exactly 32 bytes');
  }
  const clamped = new Uint8Array(rawPrivateBytes);
  clamped[0] &= 248;
  clamped[31] &= 127;
  clamped[31] |= 64;
  const k = decodeLittleEndian32(clamped);
  clamped.fill(0);

  const x1 = CURVE25519_BASEPOINT;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t -= 1) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const a = modP(x2 + z2);
    const aa = modP(a * a);
    const b = modP(x2 - z2);
    const bb = modP(b * b);
    const e = modP(aa - bb);
    const c = modP(x3 + z3);
    const d = modP(x3 - z3);
    const da = modP(d * a);
    const cb = modP(c * b);
    const daPlusCb = modP(da + cb);
    const daMinusCb = modP(da - cb);

    x3 = modP(daPlusCb * daPlusCb);
    z3 = modP(x1 * modP(daMinusCb * daMinusCb));
    x2 = modP(aa * bb);
    z2 = modP(e * modP(aa + CURVE25519_A24 * e));
  }

  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const u = modP(x2 * modPow(z2, CURVE25519_P - 2n, CURVE25519_P));
  return bytesToHex(encodeLittleEndian32(u));
}

function base64UrlToBytes(raw: string): Uint8Array {
  const padded = raw.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(raw.length / 4) * 4, '=');
  const bin = globalThis.atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export async function generateX25519KeypairHex(): Promise<{
  publicKeyHex: string;
  privateKeyHex: string;
}> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    try {
      const pair = (await subtle.generateKey(
        { name: 'X25519' },
        true,
        ['deriveBits'],
      )) as CryptoKeyPair;
      const jwk = await subtle.exportKey('jwk', pair.privateKey);
      if (jwk.kty === 'OKP' && jwk.crv === 'X25519' && typeof jwk.x === 'string' && typeof jwk.d === 'string') {
        const pubBytes = base64UrlToBytes(jwk.x);
        const privBytes = base64UrlToBytes(jwk.d);
        if (pubBytes.length === X25519_KEY_BYTES && privBytes.length === X25519_KEY_BYTES) {
          const publicKeyHex = bytesToHex(pubBytes);
          const privateKeyHex = bytesToHex(privBytes);
          privBytes.fill(0);
          if (X25519_HEX_REGEX.test(publicKeyHex) && X25519_HEX_REGEX.test(privateKeyHex)) {
            return { publicKeyHex, privateKeyHex };
          }
        }
      }
    } catch {
      // Fall back deterministically to RFC 7748 Montgomery ladder when WebCrypto X25519 is unsupported.
    }
  }

  const secret = new Uint8Array(X25519_KEY_BYTES);
  globalThis.crypto.getRandomValues(secret);
  const publicKeyHex = deriveX25519PublicKeyHex(secret);
  const privateKeyHex = bytesToHex(secret);
  secret.fill(0);
  return { publicKeyHex, privateKeyHex };
}
</script>

<script setup lang="ts">
import { computed, onUnmounted, ref, useId, watch } from 'vue';
import { useAuthStore } from '@/stores/authStore';
import BaseIcon from '@/components/common/BaseIcon.vue';
import CopyButton from '@/components/common/CopyButton.vue';

const props = withDefaults(
  defineProps<{
    modelValue: string;
    label?: string;
    hint?: string;
    disabled?: boolean;
    testId?: string;
    filenamePrefix?: string;
    placeholder?: string;
  }>(),
  {
    label: 'Backup Encryption Public Key (X25519)',
    hint: '64-char hex public key. Private recovery key is generated locally in your browser and never sent to the server.',
    disabled: false,
    testId: 'x25519-keygen',
    filenamePrefix: 'k8sagents-backup-recovery',
    placeholder: '64-character lowercase hex X25519 public key',
  },
);

const emit = defineEmits<{
  'update:modelValue': [publicKeyHex: string];
}>();

const auth = useAuthStore();
const inputId = `x25519-pub-${useId()}`;

const generating = ref(false);
const genError = ref<string | null>(null);
const generatedPublicKeyHex = ref('');
const generatedPrivateKeyHex = ref('');
const downloaded = ref(false);

const trimmedValue = computed(() => props.modelValue.trim().toLowerCase());
const isValidPubKey = computed(
  () => !trimmedValue.value || X25519_HEX_REGEX.test(trimmedValue.value),
);

const recoveryFileContent = computed(() => {
  if (!generatedPrivateKeyHex.value) return '';
  return [
    '# K8sAgents Offline X25519 Backup Recovery Key',
    '# Store this file in a secure offline password manager or hardware vault.',
    `# Generated: ${new Date().toISOString()}`,
    `PUBLIC_KEY_HEX=${generatedPublicKeyHex.value}`,
    `PRIVATE_KEY_HEX=${generatedPrivateKeyHex.value}`,
    '',
  ].join('\n');
});

function wipePrivateKey(): void {
  generatedPrivateKeyHex.value = '';
  generatedPublicKeyHex.value = '';
  downloaded.value = false;
  genError.value = null;
}

async function handleGenerate(): Promise<void> {
  if (generating.value || props.disabled) return;
  generating.value = true;
  genError.value = null;
  downloaded.value = false;
  try {
    const pair = await generateX25519KeypairHex();
    generatedPublicKeyHex.value = pair.publicKeyHex;
    generatedPrivateKeyHex.value = pair.privateKeyHex;
    emit('update:modelValue', pair.publicKeyHex);
  } catch (err) {
    genError.value = err instanceof Error ? err.message : 'Failed to generate X25519 keypair.';
  } finally {
    generating.value = false;
  }
}

function handleDownloadKeyFile(): void {
  if (!recoveryFileContent.value) return;
  const blob = new Blob([recoveryFileContent.value], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `${props.filenamePrefix}-${generatedPublicKeyHex.value.slice(0, 8)}.key`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
  downloaded.value = true;
}

function onInput(event: Event): void {
  const val = (event.target as HTMLInputElement).value;
  emit('update:modelValue', val);
}

watch(
  () => props.modelValue,
  (nextVal) => {
    if (!generatedPrivateKeyHex.value) return;
    const normalized = nextVal.trim().toLowerCase();
    if (!normalized || normalized !== generatedPublicKeyHex.value) {
      wipePrivateKey();
    }
  },
);

watch(
  () => auth.workspaceId,
  () => {
    wipePrivateKey();
  },
);

onUnmounted(() => {
  wipePrivateKey();
});

defineExpose({ wipePrivateKey });
</script>

<template>
  <div class="field-group is-full-width x25519-field">
    <div class="x25519-head">
      <label :for="inputId" class="field-label">{{ label }}</label>
      <button
        type="button"
        class="btn btn-secondary btn-xs"
        :data-testid="`${testId}-generate-btn`"
        :disabled="disabled || generating"
        @click="handleGenerate"
      >
        <span v-if="generating" class="spinner" aria-hidden="true" />
        <BaseIcon v-else name="key-round" :size="13" />
        <span>{{ generating ? 'Generating...' : 'Generate Keypair' }}</span>
      </button>
    </div>

    <input
      :id="inputId"
      :value="modelValue"
      type="text"
      class="input font-mono x25519-pub-input"
      autocomplete="off"
      spellcheck="false"
      :placeholder="placeholder"
      :disabled="disabled"
      :aria-invalid="!isValidPubKey"
      :data-testid="`${testId}-input`"
      @input="onInput"
    />

    <p v-if="!isValidPubKey" class="x25519-err" role="alert">
      Public key must be a 64-character lowercase hexadecimal X25519 key.
    </p>
    <p v-else-if="hint" class="x25519-hint">{{ hint }}</p>

    <div v-if="genError" class="alert-banner" role="alert">
      <BaseIcon name="alert-circle" :size="14" />
      <span>{{ genError }}</span>
    </div>

    <div
      v-if="generatedPrivateKeyHex"
      class="x25519-recovery"
      role="status"
      :data-testid="`${testId}-recovery-banner`"
    >
      <div class="recovery-head">
        <span class="recovery-title">
          <BaseIcon name="shield" :size="14" />
          <strong>Save Your Offline Recovery Key (Shown Once)</strong>
        </span>
        <button
          type="button"
          class="btn btn-ghost btn-xs"
          :data-testid="`${testId}-wipe-btn`"
          @click="wipePrivateKey"
        >
          Dismiss &amp; Wipe
        </button>
      </div>
      <p class="recovery-copy">
        Download or copy this private key now to decrypt backups offline. It stays strictly in your
        browser memory and is wiped on close or workspace switch.
      </p>
      <div class="recovery-actions">
        <button
          type="button"
          class="btn btn-primary btn-xs"
          :data-testid="`${testId}-download-btn`"
          @click="handleDownloadKeyFile"
        >
          <BaseIcon name="file-text" :size="13" />
          <span>{{ downloaded ? 'Downloaded .key ✓' : 'Download .key File' }}</span>
        </button>
        <CopyButton
          :value="generatedPrivateKeyHex"
          size="xs"
          label="Copy Private Key"
          aria-label="Copy X25519 private recovery key"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.x25519-field {
  gap: 6px;
}

.x25519-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  max-width: 520px;
}

.x25519-pub-input {
  max-width: 520px;
}

.x25519-hint {
  font-size: 11px;
  color: var(--text-muted);
  max-width: 520px;
  line-height: 1.4;
}

.x25519-err {
  font-size: 11px;
  color: var(--color-status-offline);
}

.x25519-recovery {
  max-width: 520px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--rounded-md);
  background-color: var(--color-status-warning-bg);
  border: 1px solid var(--color-status-warning-border);
}

.recovery-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.recovery-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--text-caption);
  color: var(--color-status-warning);
}

.recovery-copy {
  font-size: 11px;
  line-height: 1.45;
  color: var(--text-secondary);
}

.recovery-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
