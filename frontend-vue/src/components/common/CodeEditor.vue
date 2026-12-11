<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import BaseIcon from './BaseIcon.vue'
import {
  CODE_LANGUAGE,
  CODE_TOKEN_KIND,
  detectCodeLanguage,
  findCodeMatches,
  tokenizeCode,
  type CodeLanguage,
  type CodeMatch,
} from '../../utils/codeTokenizer'

const HIGHLIGHT_NAMES = [
  'code-keyword',
  'code-string',
  'code-number',
  'code-comment',
  'code-key',
  'code-operator',
  'code-match',
  'code-match-active',
] as const

type HighlightRegistryName = (typeof HIGHLIGHT_NAMES)[number]

const KIND_TO_HIGHLIGHT: Record<string, HighlightRegistryName> = {
  [CODE_TOKEN_KIND.KEYWORD]: 'code-keyword',
  [CODE_TOKEN_KIND.STRING]: 'code-string',
  [CODE_TOKEN_KIND.NUMBER]: 'code-number',
  [CODE_TOKEN_KIND.COMMENT]: 'code-comment',
  [CODE_TOKEN_KIND.KEY]: 'code-key',
  [CODE_TOKEN_KIND.OPERATOR]: 'code-operator',
}

interface CssHighlightRegistryLike {
  set: (key: string, value: unknown) => void
  delete: (key: string) => void
}

interface HighlightConstructorLike {
  new (...ranges: AbstractRange[]): unknown
}

const editorBuckets = new Map<symbol, Map<HighlightRegistryName, Range[]>>()

function getHighlightApis(): { registry: CssHighlightRegistryLike; HighlightCtor: HighlightConstructorLike } | null {
  const g = globalThis as unknown as {
    CSS?: { highlights?: CssHighlightRegistryLike }
    Highlight?: HighlightConstructorLike
  }
  if (!g.CSS?.highlights || typeof g.Highlight !== 'function') {
    return null
  }
  return {
    registry: g.CSS.highlights,
    HighlightCtor: g.Highlight,
  }
}

function flushGlobalHighlights(): void {
  const apis = getHighlightApis()
  if (!apis) return
  for (const name of HIGHLIGHT_NAMES) {
    const merged: Range[] = []
    for (const bucket of editorBuckets.values()) {
      const list = bucket.get(name)
      if (list && list.length > 0) {
        for (const range of list) {
          merged.push(range)
        }
      }
    }
    if (merged.length > 0) {
      apis.registry.set(name, new apis.HighlightCtor(...merged))
    } else {
      apis.registry.delete(name)
    }
  }
}

const LINE_HEIGHT_PX = 20
const VIEWPORT_BUFFER_LINES = 80
const INDENT_SPACES = '  '
const TAB_WIDTH = 2

const props = withDefaults(
  defineProps<{
    modelValue: string
    language?: CodeLanguage
    filename?: string
    readonly?: boolean
    disabled?: boolean
    ariaLabel?: string
    placeholder?: string
    textareaTestId?: string
    gutterTestId?: string
    minHeight?: string
    maxHeight?: string
    showToolbar?: boolean
  }>(),
  {
    language: undefined,
    filename: '',
    readonly: false,
    disabled: false,
    ariaLabel: 'Code editor',
    placeholder: '',
    textareaTestId: 'code-editor-textarea',
    gutterTestId: 'code-editor-gutter',
    minHeight: '340px',
    maxHeight: '560px',
    showToolbar: true,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: string]
  save: []
}>()

const instanceId = Symbol('code-editor')
const textareaRef = ref<HTMLTextAreaElement | null>(null)
const overlayRef = ref<HTMLPreElement | null>(null)
const gutterRef = ref<HTMLPreElement | null>(null)
const findInputRef = ref<HTMLInputElement | null>(null)

const scrollTopPx = ref(0)
const scrollLeftPx = ref(0)
const activeLine = ref(1)
const activeCol = ref(1)

const findOpen = ref(false)
const findQuery = ref('')
const findCaseSensitive = ref(false)
const findActiveIndex = ref(0)

const supportsCssHighlights = ref(false)
let rafHandle: number | null = null

const effectiveLanguage = computed<CodeLanguage>(() => {
  if (props.language) return props.language
  if (props.filename) return detectCodeLanguage(props.filename)
  return CODE_LANGUAGE.TEXT
})

const languageLabel = computed(() => effectiveLanguage.value.toUpperCase())

const lineOffsets = computed<number[]>(() => {
  const src = props.modelValue
  const offsets: number[] = [0]
  for (let i = 0; i < src.length; i += 1) {
    if (src.charCodeAt(i) === 10) {
      offsets.push(i + 1)
    }
  }
  return offsets
})

const lineCount = computed(() => Math.max(1, lineOffsets.value.length))

const lineNumbersText = computed(() => {
  const count = lineCount.value
  const nums = new Array<string>(count)
  for (let i = 0; i < count; i += 1) {
    nums[i] = String(i + 1)
  }
  return nums.join('\n')
})

const overlayRenderText = computed(() => {
  if (!props.modelValue) return ' '
  return props.modelValue.endsWith('\n') ? `${props.modelValue} ` : props.modelValue
})

const findMatches = computed<CodeMatch[]>(() => {
  if (!findOpen.value || !findQuery.value) return []
  return findCodeMatches(props.modelValue, findQuery.value, findCaseSensitive.value)
})

const findCountLabel = computed(() => {
  const total = findMatches.value.length
  if (!findQuery.value) return '0 / 0'
  if (total === 0) return '0 / 0'
  const clamped = Math.min(findActiveIndex.value, total - 1)
  return `${clamped + 1} / ${total}`
})

const highlightsActive = computed(
  () => supportsCssHighlights.value && (effectiveLanguage.value !== CODE_LANGUAGE.TEXT || findMatches.value.length > 0),
)

const activeLineTopStyle = computed(() => ({
  transform: `translateY(${(activeLine.value - 1) * LINE_HEIGHT_PX - scrollTopPx.value}px)`,
}))

const editorSurfaceStyle = computed(() => ({
  minHeight: props.minHeight,
  maxHeight: props.maxHeight,
}))

function computeCursorLineCol(): void {
  const el = textareaRef.value
  if (!el) return
  const pos = el.selectionStart ?? 0
  const offsets = lineOffsets.value
  let lo = 0
  let hi = offsets.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (offsets[mid] <= pos) {
      lo = mid + 1
    } else {
      hi = mid - 1
    }
  }
  const lineIdx = Math.max(0, hi)
  activeLine.value = lineIdx + 1
  activeCol.value = pos - offsets[lineIdx] + 1
}

function syncScroll(): void {
  const ta = textareaRef.value
  if (!ta) return
  scrollTopPx.value = ta.scrollTop
  scrollLeftPx.value = ta.scrollLeft
  if (gutterRef.value) {
    gutterRef.value.scrollTop = ta.scrollTop
  }
  if (overlayRef.value) {
    overlayRef.value.scrollTop = ta.scrollTop
    overlayRef.value.scrollLeft = ta.scrollLeft
  }
  scheduleHighlightSync()
}

function applyHighlightsNow(): void {
  rafHandle = null
  if (!supportsCssHighlights.value) return
  const overlayEl = overlayRef.value
  const textNode = overlayEl?.firstChild
  if (!overlayEl || !textNode || textNode.nodeType !== Node.TEXT_NODE) {
    editorBuckets.delete(instanceId)
    flushGlobalHighlights()
    return
  }

  const maxLen = (textNode as Text).length
  const ta = textareaRef.value
  const viewportHeight = ta?.clientHeight && ta.clientHeight > 0 ? ta.clientHeight : 480
  const firstVisibleLine = Math.max(0, Math.floor(scrollTopPx.value / LINE_HEIGHT_PX) - VIEWPORT_BUFFER_LINES)
  const visibleLineSpan = Math.ceil(viewportHeight / LINE_HEIGHT_PX) + VIEWPORT_BUFFER_LINES * 2
  const lastVisibleLine = Math.min(lineOffsets.value.length - 1, firstVisibleLine + visibleLineSpan)

  const rangeStart = lineOffsets.value[firstVisibleLine] ?? 0
  const rangeEnd =
    lastVisibleLine + 1 < lineOffsets.value.length
      ? lineOffsets.value[lastVisibleLine + 1]
      : props.modelValue.length

  const bucket = new Map<HighlightRegistryName, Range[]>()
  for (const name of HIGHLIGHT_NAMES) {
    bucket.set(name, [])
  }

  if (effectiveLanguage.value !== CODE_LANGUAGE.TEXT && rangeEnd > rangeStart) {
    const tokens = tokenizeCode(props.modelValue, effectiveLanguage.value, rangeStart, rangeEnd)
    for (const token of tokens) {
      const regName = KIND_TO_HIGHLIGHT[token.kind]
      if (!regName) continue
      const s = Math.max(0, Math.min(token.start, maxLen))
      const e = Math.max(s, Math.min(token.end, maxLen))
      if (e <= s) continue
      const range = document.createRange()
      range.setStart(textNode, s)
      range.setEnd(textNode, e)
      bucket.get(regName)?.push(range)
    }
  }

  if (findMatches.value.length > 0) {
    const activeIdx = Math.min(findActiveIndex.value, findMatches.value.length - 1)
    for (let idx = 0; idx < findMatches.value.length; idx += 1) {
      const match = findMatches.value[idx]
      if (match.end < rangeStart || match.start > rangeEnd) continue
      const s = Math.max(0, Math.min(match.start, maxLen))
      const e = Math.max(s, Math.min(match.end, maxLen))
      if (e <= s) continue
      const range = document.createRange()
      range.setStart(textNode, s)
      range.setEnd(textNode, e)
      const targetKey: HighlightRegistryName = idx === activeIdx ? 'code-match-active' : 'code-match'
      bucket.get(targetKey)?.push(range)
    }
  }

  editorBuckets.set(instanceId, bucket)
  flushGlobalHighlights()
}

function scheduleHighlightSync(): void {
  if (!supportsCssHighlights.value) return
  if (rafHandle !== null) return
  if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
    rafHandle = window.requestAnimationFrame(applyHighlightsNow)
  } else {
    applyHighlightsNow()
  }
}

function handleInput(event: Event): void {
  const target = event.target as HTMLTextAreaElement
  emit('update:modelValue', target.value)
  nextTick(() => {
    computeCursorLineCol()
    scheduleHighlightSync()
  })
}

function focusFindBar(): void {
  const ta = textareaRef.value
  if (ta && ta.selectionEnd > ta.selectionStart) {
    const selected = props.modelValue.slice(ta.selectionStart, ta.selectionEnd)
    if (selected.length > 0 && selected.length <= 120 && !selected.includes('\n')) {
      findQuery.value = selected
    }
  }
  findOpen.value = true
  findActiveIndex.value = 0
  nextTick(() => {
    findInputRef.value?.focus()
    findInputRef.value?.select()
    scheduleHighlightSync()
  })
}

function closeFindBar(): void {
  findOpen.value = false
  nextTick(() => {
    textareaRef.value?.focus()
    scheduleHighlightSync()
  })
}

function jumpToMatch(index: number): void {
  const matches = findMatches.value
  if (matches.length === 0) return
  const normalized = ((index % matches.length) + matches.length) % matches.length
  findActiveIndex.value = normalized
  const target = matches[normalized]
  const ta = textareaRef.value
  if (ta) {
    ta.setSelectionRange(target.start, target.end)
    computeCursorLineCol()
    const desiredScrollTop = Math.max(0, (activeLine.value - 4) * LINE_HEIGHT_PX)
    ta.scrollTop = desiredScrollTop
    syncScroll()
  } else {
    scheduleHighlightSync()
  }
}

function findNext(): void {
  jumpToMatch(findActiveIndex.value + 1)
}

function findPrev(): void {
  jumpToMatch(findActiveIndex.value - 1)
}

function handleFindInputKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape') {
    event.preventDefault()
    closeFindBar()
  } else if (event.key === 'Enter') {
    event.preventDefault()
    if (event.shiftKey) {
      findPrev()
    } else {
      findNext()
    }
  }
}

function handleKeydown(event: KeyboardEvent): void {
  const isMod = event.ctrlKey || event.metaKey
  if (isMod && event.key.toLowerCase() === 'f') {
    event.preventDefault()
    focusFindBar()
    return
  }
  if (isMod && event.key.toLowerCase() === 's') {
    event.preventDefault()
    if (!props.readonly && !props.disabled) {
      emit('save')
    }
    return
  }
  if (event.key === 'Tab' && !props.readonly && !props.disabled) {
    event.preventDefault()
    const ta = textareaRef.value
    if (!ta) return
    const value = props.modelValue
    const start = ta.selectionStart
    const end = ta.selectionEnd

    if (event.shiftKey) {
      const lineStart = value.lastIndexOf('\n', Math.max(0, start - 1)) + 1
      const lineEndIdx = value.indexOf('\n', end)
      const blockEnd = lineEndIdx === -1 ? value.length : lineEndIdx
      const block = value.slice(lineStart, blockEnd)
      let removedBeforeStart = 0
      let totalRemoved = 0
      const updatedBlock = block
        .split('\n')
        .map((line, idx) => {
          if (line.startsWith(INDENT_SPACES)) {
            totalRemoved += TAB_WIDTH
            if (idx === 0) removedBeforeStart = Math.min(TAB_WIDTH, start - lineStart)
            return line.slice(TAB_WIDTH)
          }
          if (line.startsWith('\t') || line.startsWith(' ')) {
            totalRemoved += 1
            if (idx === 0) removedBeforeStart = Math.min(1, start - lineStart)
            return line.slice(1)
          }
          return line
        })
        .join('\n')
      const nextValue = value.slice(0, lineStart) + updatedBlock + value.slice(blockEnd)
      emit('update:modelValue', nextValue)
      nextTick(() => {
        if (!textareaRef.value) return
        const nextStart = Math.max(lineStart, start - removedBeforeStart)
        const nextEnd = Math.max(nextStart, end - totalRemoved)
        textareaRef.value.setSelectionRange(nextStart, nextEnd)
        computeCursorLineCol()
        scheduleHighlightSync()
      })
      return
    }

    if (start === end) {
      const nextValue = value.slice(0, start) + INDENT_SPACES + value.slice(end)
      emit('update:modelValue', nextValue)
      nextTick(() => {
        if (!textareaRef.value) return
        textareaRef.value.setSelectionRange(start + TAB_WIDTH, start + TAB_WIDTH)
        computeCursorLineCol()
        scheduleHighlightSync()
      })
      return
    }

    const lineStart = value.lastIndexOf('\n', Math.max(0, start - 1)) + 1
    const block = value.slice(lineStart, end)
    const lines = block.split('\n')
    const indented = lines.map((line) => `${INDENT_SPACES}${line}`).join('\n')
    const nextValue = value.slice(0, lineStart) + indented + value.slice(end)
    emit('update:modelValue', nextValue)
    nextTick(() => {
      if (!textareaRef.value) return
      textareaRef.value.setSelectionRange(start + TAB_WIDTH, end + lines.length * TAB_WIDTH)
      computeCursorLineCol()
      scheduleHighlightSync()
    })
  }
}

watch(
  () => [props.modelValue, effectiveLanguage.value, findOpen.value, findQuery.value, findCaseSensitive.value],
  () => {
    if (findActiveIndex.value >= findMatches.value.length) {
      findActiveIndex.value = 0
    }
    nextTick(() => {
      scheduleHighlightSync()
    })
  },
)

onMounted(() => {
  supportsCssHighlights.value = getHighlightApis() !== null
  nextTick(() => {
    computeCursorLineCol()
    scheduleHighlightSync()
  })
})

onUnmounted(() => {
  if (rafHandle !== null && typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
    window.cancelAnimationFrame(rafHandle)
    rafHandle = null
  }
  editorBuckets.delete(instanceId)
  flushGlobalHighlights()
})
</script>

<template>
  <div
    class="code-editor-shell"
    :class="{ 'is-readonly': readonly, 'is-disabled': disabled }"
    data-testid="code-editor"
  >
    <div v-if="showToolbar" class="code-editor-toolbar">
      <div class="code-toolbar-left">
        <span class="code-lang-badge" data-testid="code-editor-lang-badge">{{ languageLabel }}</span>
        <span v-if="readonly" class="code-readonly-badge">Read-only</span>
        <span class="code-cursor-meta" data-testid="code-editor-cursor">
          Ln {{ activeLine }}, Col {{ activeCol }} · {{ lineCount }} lines
        </span>
      </div>
      <div class="code-toolbar-right">
        <button
          type="button"
          class="code-tool-btn"
          :class="{ active: findOpen }"
          title="Find (Ctrl+F)"
          data-testid="code-editor-find-toggle"
          @click="findOpen ? closeFindBar() : focusFindBar()"
        >
          <BaseIcon name="search" :size="12" />
          <span>Find</span>
        </button>
      </div>
    </div>

    <div v-if="findOpen" class="code-find-bar" data-testid="code-editor-find-bar">
      <BaseIcon name="search" :size="13" />
      <input
        ref="findInputRef"
        v-model="findQuery"
        type="text"
        class="code-find-input"
        placeholder="Find in editor..."
        aria-label="Find in editor"
        data-testid="code-editor-find-input"
        @keydown="handleFindInputKeydown"
      />
      <span class="code-find-count" data-testid="code-editor-find-count">{{ findCountLabel }}</span>
      <button
        type="button"
        class="code-find-btn"
        :class="{ active: findCaseSensitive }"
        title="Match case"
        data-testid="code-editor-find-case"
        @click="findCaseSensitive = !findCaseSensitive"
      >
        Aa
      </button>
      <button
        type="button"
        class="code-find-btn"
        :disabled="findMatches.length === 0"
        title="Previous match (Shift+Enter)"
        aria-label="Previous match"
        data-testid="code-editor-find-prev"
        @click="findPrev"
      >
        <BaseIcon name="chevron-up" :size="13" />
      </button>
      <button
        type="button"
        class="code-find-btn"
        :disabled="findMatches.length === 0"
        title="Next match (Enter)"
        aria-label="Next match"
        data-testid="code-editor-find-next"
        @click="findNext"
      >
        <BaseIcon name="chevron-down" :size="13" />
      </button>
      <button
        type="button"
        class="code-find-btn"
        title="Close find bar (Esc)"
        aria-label="Close find bar"
        data-testid="code-editor-find-close"
        @click="closeFindBar"
      >
        <BaseIcon name="x" :size="13" />
      </button>
    </div>

    <div class="code-editor-viewport" :style="editorSurfaceStyle">
      <pre
        ref="gutterRef"
        class="code-gutter line-gutter"
        aria-hidden="true"
        :data-testid="gutterTestId"
      >{{ lineNumbersText }}</pre>

      <div class="code-layer-stack">
        <div class="code-active-line-bar" aria-hidden="true" :style="activeLineTopStyle" />
        <pre
          v-show="highlightsActive"
          ref="overlayRef"
          class="code-highlight-layer"
          aria-hidden="true"
        >{{ overlayRenderText }}</pre>
        <textarea
          ref="textareaRef"
          :value="modelValue"
          :readonly="readonly"
          :disabled="disabled"
          :placeholder="placeholder"
          :aria-label="ariaLabel"
          :data-testid="textareaTestId"
          class="code-textarea"
          :class="{ 'has-highlight-layer': highlightsActive }"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          @input="handleInput"
          @scroll="syncScroll"
          @keydown="handleKeydown"
          @click="computeCursorLineCol"
          @keyup="computeCursorLineCol"
          @select="computeCursorLineCol"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.code-editor-shell {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--color-border-subtle);
  border-radius: var(--rounded-md);
  background: var(--code-bg);
  overflow: hidden;
  width: 100%;
}

.code-editor-shell:focus-within {
  border-color: var(--focus-ring);
  box-shadow: var(--focus-halo);
}

.code-editor-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-height: 32px;
  padding: 4px 10px;
  background: var(--code-gutter-bg);
  border-bottom: 1px solid var(--color-border-subtle);
  flex-wrap: wrap;
}

.code-toolbar-left,
.code-toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

.code-lang-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 999px;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.04em;
  background: var(--bg-pill-sky);
  color: var(--fg-pill-sky);
  border: 1px solid var(--border-pill-sky);
}

.code-readonly-badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 10px;
  font-weight: 600;
  background: var(--bg-pill-neutral);
  color: var(--fg-pill-neutral);
  border: 1px solid var(--border-pill-neutral);
}

.code-cursor-meta {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
}

.code-tool-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--rounded-sm);
  border: 1px solid var(--color-border-subtle);
  background: var(--bg-surface);
  color: var(--text-secondary);
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}

.code-tool-btn:hover,
.code-tool-btn.active {
  border-color: var(--border-interactive-hover);
  color: var(--text-primary);
  background: var(--color-surface-active);
}

.code-find-bar {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 10px;
  background: var(--bg-surface);
  border-bottom: 1px solid var(--color-border-subtle);
  color: var(--text-muted);
  flex-wrap: wrap;
}

.code-find-input {
  flex: 1 1 160px;
  min-width: 120px;
  height: 28px;
  padding: 0 8px;
  border-radius: var(--rounded-sm);
  border: 1px solid var(--border-interactive);
  background: var(--bg-field);
  color: var(--text-primary);
  font-family: var(--font-mono);
  font-size: 12px;
}

.code-find-input:focus {
  outline: none;
  border-color: var(--focus-ring);
}

.code-find-count {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-secondary);
  min-width: 48px;
  text-align: right;
}

.code-find-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 28px;
  height: 28px;
  padding: 0 6px;
  border-radius: var(--rounded-sm);
  border: 1px solid var(--color-border-subtle);
  background: var(--bg-card);
  color: var(--text-secondary);
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}

.code-find-btn:hover:not(:disabled),
.code-find-btn.active {
  border-color: var(--border-interactive-hover);
  color: var(--text-primary);
  background: var(--color-surface-active);
}

.code-find-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.code-editor-viewport {
  display: flex;
  align-items: stretch;
  position: relative;
  width: 100%;
  flex: 1 1 auto;
  overflow: hidden;
  background: var(--code-bg);
}

.code-gutter {
  margin: 0;
  padding: 10px 8px 10px 10px;
  min-width: 44px;
  background: var(--code-gutter-bg);
  color: var(--text-muted);
  border-right: 1px solid var(--color-border-subtle);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 20px;
  text-align: right;
  user-select: none;
  overflow: hidden;
  flex-shrink: 0;
  tab-size: 2;
}

.code-layer-stack {
  position: relative;
  flex: 1 1 auto;
  min-width: 0;
  overflow: hidden;
  background: var(--code-bg);
}

.code-active-line-bar {
  position: absolute;
  top: 10px;
  left: 0;
  right: 0;
  height: 20px;
  background: var(--code-active-line);
  pointer-events: none;
  z-index: 0;
}

.code-highlight-layer,
.code-textarea {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  margin: 0;
  padding: 10px 12px;
  border: 0;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 20px;
  white-space: pre;
  overflow: auto;
  tab-size: 2;
  box-sizing: border-box;
  letter-spacing: normal;
  word-spacing: normal;
}

.code-highlight-layer {
  z-index: 1;
  color: var(--text-primary);
  background: transparent;
  pointer-events: none;
  overflow: hidden;
}

.code-textarea {
  z-index: 2;
  resize: none;
  background: transparent;
  color: var(--text-primary);
  caret-color: var(--text-primary);
  outline: none;
}

.code-textarea.has-highlight-layer {
  color: transparent;
  -webkit-text-fill-color: transparent;
  caret-color: var(--text-primary);
}

.code-textarea.has-highlight-layer::selection {
  background: var(--color-surface-active);
  -webkit-text-fill-color: transparent;
}

@media (max-width: 767px) {
  .code-tool-btn,
  .code-find-btn {
    min-height: 44px;
    min-width: 44px;
  }
}
</style>
