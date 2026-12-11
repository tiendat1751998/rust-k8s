<script setup lang="ts">
import { onBeforeUnmount, onUnmounted, ref, watch } from 'vue';
import {
  COMPOSE_ENV_MODE,
  parseDotenvLines,
  type ComposeEnvEntryInput,
  type ComposeEnvUpdateMode,
} from '@/api/dockerOps';
import BaseIcon from '@/components/common/BaseIcon.vue';

export interface ComposeEnvEditorRow {
  id: number;
  key: string;
  value: string;
  preserveExisting: boolean;
  revealed: boolean;
}

const ENV_MODE_OPTIONS: ReadonlyArray<{
  mode: ComposeEnvUpdateMode;
  label: string;
  testId: string;
}> = [
  { mode: COMPOSE_ENV_MODE.KEEP, label: 'Keep Existing', testId: 'compose-env-mode-keep' },
  { mode: COMPOSE_ENV_MODE.REPLACE, label: 'Replace / Edit', testId: 'compose-env-mode-replace' },
  { mode: COMPOSE_ENV_MODE.CLEAR, label: 'Clear .env', testId: 'compose-env-mode-clear' },
];

const props = defineProps<{
  envMode: ComposeEnvUpdateMode;
  envRows: ComposeEnvEditorRow[];
  existingEnvKeys: string[];
  hasExistingEnv: boolean;
  disabled: boolean;
  resetToken: number;
}>();

const emit = defineEmits<{
  'select-mode': [mode: ComposeEnvUpdateMode];
  'add-row': [];
  'remove-row': [id: number];
  'update-row-key': [id: number, key: string];
  'update-row-value': [id: number, value: string];
  'toggle-row-reveal': [id: number];
  'import-entries': [entries: ComposeEnvEntryInput[]];
  error: [message: string | null];
}>();

const dotenvPaste = ref('');
const dotenvPasteRevealed = ref(false);

function wipeLocalDrafts(): void {
  dotenvPaste.value = '';
  dotenvPasteRevealed.value = false;
}

function applyDotenvPaste(): void {
  const parsed = parseDotenvLines(dotenvPaste.value);
  if (parsed.error) {
    emit('error', parsed.error);
    return;
  }
  if (parsed.entries.length === 0) return;
  emit('error', null);
  emit('import-entries', parsed.entries);
  dotenvPaste.value = '';
}

function buildEnvEntriesOrError(): { entries: ComposeEnvEntryInput[]; error: string | null } {
  if (props.envMode !== COMPOSE_ENV_MODE.REPLACE) {
    return { entries: [], error: null };
  }
  const entries: ComposeEnvEntryInput[] = [];
  const seen = new Set<string>();
  for (const row of props.envRows) {
    const key = row.key.trim();
    if (!key && !row.value) continue;
    if (!key) return { entries: [], error: '.env variable key cannot be empty.' };
    if (seen.has(key)) return { entries: [], error: `Duplicate .env variable key "${key}".` };
    seen.add(key);
    entries.push({
      key,
      value: row.preserveExisting && !row.value ? null : row.value,
    });
  }
  return { entries, error: null };
}

watch(
  () => props.resetToken,
  () => {
    wipeLocalDrafts();
  },
);

onBeforeUnmount(() => wipeLocalDrafts());
onUnmounted(() => wipeLocalDrafts());

defineExpose({
  buildEnvEntriesOrError,
  wipeLocalDrafts,
});
</script>

<template>
  <section class="vault-card" data-testid="compose-env-vault">
    <div class="vault-head">
      <div class="title-row">
        <BaseIcon name="lock" :size="14" />
        <span class="field-label">Encrypted .env Vault</span>
        <span class="sub-copy">Values are write-only (envelope encrypted at rest; plaintext never returned)</span>
      </div>
      <div class="segmented-control" role="group" aria-label=".env update mode">
        <button
          v-for="opt in ENV_MODE_OPTIONS"
          :key="opt.mode"
          type="button"
          class="segmented-btn"
          :class="{ 'is-active': envMode === opt.mode }"
          :data-testid="opt.testId"
          :disabled="disabled"
          @click="emit('select-mode', opt.mode)"
        >
          {{ opt.label }}
        </button>
      </div>
    </div>

    <div class="env-keys-strip">
      <span class="sub-copy">Stored keys ({{ existingEnvKeys.length }}):</span>
      <span v-if="!hasExistingEnv && existingEnvKeys.length === 0" class="sub-copy">None stored</span>
      <span v-for="k in existingEnvKeys" :key="k" class="badge badge-neutral font-mono">{{ k }}</span>
    </div>

    <div v-if="envMode === COMPOSE_ENV_MODE.REPLACE" class="env-editor-body">
      <div v-for="(row, idx) in envRows" :key="row.id" class="env-edit-row">
        <input
          :value="row.key"
          type="text"
          class="input input-sm font-mono"
          placeholder="VAR_NAME"
          :aria-label="`.env key ${idx + 1}`"
          :data-testid="`compose-env-key-${idx}`"
          :disabled="disabled"
          @input="emit('update-row-key', row.id, ($event.target as HTMLInputElement).value)"
        />
        <div class="secret-wrap">
          <input
            :value="row.value"
            :type="row.revealed ? 'text' : 'password'"
            class="input input-sm font-mono"
            :placeholder="row.preserveExisting ? 'Unchanged (type to overwrite)' : 'Secret value'"
            autocomplete="off"
            :aria-label="`.env value ${idx + 1}`"
            :data-testid="`compose-env-val-${idx}`"
            :disabled="disabled"
            @input="emit('update-row-value', row.id, ($event.target as HTMLInputElement).value)"
          />
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            :aria-label="row.revealed ? 'Hide value' : 'Show value'"
            @click="emit('toggle-row-reveal', row.id)"
          >
            <BaseIcon :name="row.revealed ? 'eye-off' : 'eye'" :size="13" />
          </button>
        </div>
        <button
          type="button"
          class="btn btn-ghost icon-btn"
          aria-label="Remove .env entry"
          :disabled="disabled"
          @click="emit('remove-row', row.id)"
        >
          <BaseIcon name="trash" :size="13" />
        </button>
      </div>

      <div class="env-actions-row">
        <button
          type="button"
          class="btn btn-secondary btn-xs"
          data-testid="compose-env-add-btn"
          :disabled="disabled"
          @click="emit('add-row')"
        >
          <BaseIcon name="plus" :size="12" />
          <span>Add Variable</span>
        </button>
        <div class="paste-inline">
          <input
            v-model="dotenvPaste"
            :type="dotenvPasteRevealed ? 'text' : 'password'"
            autocomplete="off"
            class="input input-sm font-mono"
            placeholder="Quick import KEY=VALUE..."
            aria-label="Quick import dotenv line"
            data-testid="compose-env-paste-input"
            :disabled="disabled"
          />
          <button
            type="button"
            class="btn btn-ghost icon-btn"
            data-testid="compose-env-paste-toggle"
            :aria-label="dotenvPasteRevealed ? 'Hide import line' : 'Show import line'"
            @click="dotenvPasteRevealed = !dotenvPasteRevealed"
          >
            <BaseIcon :name="dotenvPasteRevealed ? 'eye-off' : 'eye'" :size="13" />
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-xs"
            :disabled="disabled || !dotenvPaste.trim()"
            @click="applyDotenvPaste"
          >
            Import
          </button>
        </div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.vault-card { display: flex; flex-direction: column; gap: 10px; padding: 12px; border-radius: var(--rounded-md); background-color: var(--surface-1); border: 1px solid var(--color-border-subtle); }
.vault-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.title-row, .env-keys-strip, .env-actions-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.sub-copy { font-size: 11px; color: var(--text-muted); }
.env-editor-body { display: flex; flex-direction: column; gap: 8px; }
.env-edit-row { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.4fr) auto; gap: 8px; align-items: center; }
.secret-wrap { display: flex; align-items: center; gap: 4px; min-width: 0; }
.paste-inline { display: flex; align-items: center; gap: 6px; flex: 1; min-width: 200px; }
@media (max-width: 767.98px) {
  .env-edit-row { grid-template-columns: minmax(0, 1fr); }
}
</style>
