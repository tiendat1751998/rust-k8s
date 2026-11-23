# Calm Operational Design System — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Grounded in planned stylesheet kernel (`frontend-vue/src/assets/css/tokens.css`, `primitives.css`, `shell.css`, `base.css`) and [AGENTS.md](../../AGENTS.md) / [product-spec.md](../../.agents/context/product-spec.md).
> **Page Specs**: `/login` + `8` operational sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`) under `./pages/`.

---

## 1. Design Philosophy: Calm Operational UI

`k8sagents-rust` is a Zero-SSH infrastructure control plane built for rapid 3 AM incident diagnosis across `1–200` nodes. Visual calm directs operator attention immediately to faults:
- **Zero visual noise**: No marketing hero banners, no promotional cards, no GPU `backdrop-filter: blur()`, no `transition: all`, and no ambient decorative `pulse`/`bounce` animations (`frontend-vue/src/assets/css/primitives.css`). Spinners appear strictly on active async requests.
- **Dual-Theme Parity**: Dark Mode (`:root`, default) and Light Mode (`[data-theme="light"]`) map identically through semantic tokens in `tokens.css`. Never hardcode hex values or `rgba(...)` inside view components.

---

## 2. Semantic Color & Surface Tokens (`frontend-vue/src/assets/css/tokens.css`)

### 4-Tier Surface Ladder & Borders
| Semantic Token | Dark (`:root`) | Light (`[data-theme="light"]`) | Usage (`tokens.css`) |
| :--- | :--- | :--- | :--- |
| `--bg-app` / `--bg-canvas` / `--bg-terminal` | `#0b0f17` | `#f8fafc` | Root viewport canvas, log terminal surface |
| `--bg-sidebar` / `--bg-surface` | `#111827` | `#f1f5f9` | Left rail, table `th` header, inset inputs |
| `--bg-card` | `#161f30` | `#ffffff` | Top HUD, summary strip, toolbars, table cards |
| `--bg-elevated` / `--bg-card-hover` | `#222f46` | `#f8fafc` | Solid opaque `SlideOverDrawer`, `ModalDialog`, hover |
| `--color-surface-active` | `#2a3952` | `#e2e8f0` | Active row / pressed toggle state |
| `--color-border-subtle` | `rgba(255,255,255,0.08)` | `rgba(15,23,42,0.12)` | Card, table cell, and strip hairlines (`1px solid`) |
| `--color-border-strong` | `#384b6e` | `#cbd5e1` | Modal/drawer outer border, interactive hover border |

### Brand, Typography Text & Status Tokens
| Role | Dark Token Value | Light Token Value | Usage |
| :--- | :--- | :--- | :--- |
| Primary Brand (`--color-primary`) | `#326ce5` | `#1d4ed8` | Primary CTAs, active nav, active tab underline, focus ring |
| Primary Hover (`--color-primary-hover`) | `#3b82f6` | `#2563eb` | Button hover state |
| Body Text (`--text-primary`) | `#f8fafc` | `#0f172a` | Headings, primary table cell values (`>= 7:1` AAA) |
| Secondary Text (`--text-secondary`) | `#cbd5e1` | `#334155` | Subtitles, tab labels, nav labels |
| Muted Text (`--text-muted`) | `#94a3b8` | `#64748b` | Column `th` headers, timestamps, secondary captions |
| Online (`--color-status-online`) | `#3fb950` | `#15803d` | `6px` dot for Ready / Connected / Verified states |
| Warning (`--color-status-warning`) | `#f59e0b` | `#b45309` | Degraded / High saturation / Warning pill (`--color-status-warning-bg`) |
| Offline (`--color-status-offline`) | `#f85149` | `#b91c1c` | Offline / Failed / Critical pill (`--color-status-offline-bg`) |
| Runtime Badges | K8s `#58a6ff`, Agent `#0284c7`, Docker `#60a5fa` | K8s `#1d4ed8`, Agent `#0284c7`, Docker `#0369a1` | Subtle protocol/runtime classification tags |

> **Token Hygiene**: Standardize exclusively on `--color-status-online`, `--color-status-warning`, and `--color-status-offline` from `tokens.css` (do not emit legacy undefined `--color-status-healthy` or `--color-status-error` aliases).

---

## 3. Typography Scale & Tabular Numbers (`tokens.css` & `base.css`)

- **UI Sans (`--font-sans`)**: `'IBM Plex Sans', 'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif` (root `14px`, `line-height: 1.5`, `frontend-vue/src/assets/css/base.css`).
- **Monospace (`--font-mono`)**: `'JetBrains Mono', 'Cascadia Mono', 'Segoe UI Mono', Consolas, Menlo, monospace` — mandatory for `th` uppercase labels, timestamps, UUIDs, IP:port endpoints, SHA-256 digests, log lines, and numeric telemetry (`--font-number`).
- **Tabular Lining**: Apply `font-variant-numeric: tabular-nums` to all `table td`, `th`, `.metric-value`, `.summary-value`, and `.font-mono` metrics so streaming counters never jitter horizontally.
- **Scale Tokens**: `--text-title-fluid: clamp(18px, 4.5vw, 24px)`, `--text-title-md: 20px`, `--text-title-sm: 16px`, `--text-body-md: 14px`, `--text-body-sm: 13px`, `--text-caption: 12px`, `--text-desc-fluid: clamp(11.5px, 2.5vw, 13px)`, `--text-tag-fluid: clamp(9.5px, 2vw, 11px)`.

---

## 4. App Shell & Calm Operational Page Anatomy (`shell.css` & `primitives.css`)

### Deterministic 2-Column App Shell (`frontend-vue/src/assets/css/shell.css`)
1. **Left Sidebar (`--sidebar-width: 240px`, collapsed `--sidebar-collapsed-width: 64px`)**:
   - Contains ONLY the brand header (`k8sagents-rust`), collapse toggle, **2 Navigation Groups** (**Operations**: `/`, `/hosts`, `/workloads`, `/logs`; **Governance & Admin**: `/alerts`, `/backups`, `/automation`, `/settings`), workspace switcher (`X-Workspace-Id`), and user badge + logout button.
2. **Top HUD (`--topbar-height: 56px`, sticky `--z-sticky: 10`)**:
   - Left: Section/Page breadcrumb. Center: Command Palette trigger (`Cmd/Ctrl + K`). Right: `GlobalContextSelector` (Workspace / Cluster / Namespace on `/`, `/hosts`, `/workloads`, `/logs`), Alert Bell badge, Theme toggle (`dark` / `light`).
3. **Standard Page Stack (`.view-container`, `gap: 16px`)**:
   - **`PageHeader` (`.view-header`)**: `h1.view-title` + concise 1-line `.view-desc` + up to 2 `.btn` (`32px` height) actions.
   - **Optional `CompactSummaryStrip` (`40–42px` height, `primitives.css`)**: Inline `6px` dot + label + tabular monospace value separated by `1px x 14px` vertical hairlines.
   - **`UnderlineTabs` (`?tab=...`, `36px` height, `primitives.css`)**: URL-synced query parameter `?tab=` with `role="tablist"` and horizontal scroll on narrow screens.
   - **`FilterToolbar` (`42px` height, `primitives.css`)**: Search input (`32px`), status/type filter pills or selects, optional Table/Cards segmented toggle.
   - **`OperationalTable` (`.table-scroll-wrapper` + `table`, `primitives.css`)**: `11px` uppercase monospace `th`, `12px` cells, `>= 768px` desktop/tablet table switching cleanly to `MobileCards` (`.mobile-only`) below `768px`.

---

## 5. The `6px` Status Dot Rule & Shared Overlays

### Calm Signal Discipline (`frontend-vue/src/assets/css/primitives.css`)
- **Healthy / Online / Ready / Verified / Completed**: Render a **`6px x 6px` circle** (`.status-dot-6px` with `--color-status-online`) alongside neutral `--text-primary` text. Do **NOT** wrap healthy rows in bright green pills.
- **Warning / Degraded / Critical / Offline / Failed**: Reserve `.badge-amber` and `.badge-rose` pill badges **strictly** for non-healthy anomalies so operators immediately spot broken infrastructure.

### Shared Interactive Overlays (`<Teleport to="body">`)
- **`SlideOverDrawer` (`.drawer-panel`, `primitives.css`)**: `width: min(540px, 100vw)`, `height: 100dvh`, solid opaque `--bg-elevated`, `border-left: 1px solid var(--color-border-strong)`, `--z-drawer: 40`. Used for host diagnostics, workload YAML/inspect, incident timelines, backup policies, and audit diffs.
- **`StepUpTotpModal` (`.modal-dialog`, `width: min(440px, 95vw)`, `--bg-elevated`, `--z-modal: 100`)**: Mandatory `30s` fresh TOTP verification modal triggered before **`Restore Backup`**, **`Delete Cluster/Node`**, **`Drain Node`**, and **`Open Host PTY`**. Displays action summary, target resource ID, 6-digit OTP input (`inputmode="numeric"`, `autocomplete="one-time-code"`), error alert, and confirm button issuing `X-Step-Up-Token`.
- **`VirtualWindow` Log Canvas**: Fixed-height virtualized terminal (`60 FPS`, `<= 16.6 ms`/frame) rendering visible lines + overscan across `10,000+` buffered entries.

---

## 6. Responsive Viewports & WCAG 2.2 AA Accessibility

| Breakpoint | Shell & Content Behavior | Overflow & Touch Invariant |
| :--- | :--- | :--- |
| **Desktop (`1440x900`)** | Expanded `240px` sidebar, full HUD search & context pills, `OperationalTable` visible (`.desktop-only`). | `scrollWidth <= clientWidth` |
| **Tablet (`768x1024`)** | Collapses HUD search to `36px` icon button and hides `.namespace-pill` below `1024px` (`shell.css`) to prevent overlap alongside sidebar. | `scrollWidth <= clientWidth` |
| **Mobile (`375x812`)** | Sidebar moves off-canvas drawer; `60px` `.mobile-bottom-bar` docks 5 core routes (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`); `.desktop-only` tables swap to `.mobile-only` card stacks; bottom bar auto-hides whenever `[role="dialog"]` or `.drawer-backdrop` is open (`shell.css`). | Touch targets `>= 32px` (`40px` preferred); zero horizontal page scroll. |

- **Accessibility Checklist**: Contrast `>= 4.5:1` (text) and `>= 3:1` (borders/UI icons) in both themes; `2px solid var(--color-primary)` `:focus-visible` outline (`frontend-vue/src/assets/css/base.css`); `Escape` closes drawers/modals and restores trigger focus; SVG icons only (zero emojis); `prefers-reduced-motion` disables transitions/spinners cleanly.
