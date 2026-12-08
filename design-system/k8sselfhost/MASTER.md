# Obsidian & Porcelain 2026 Design System (UI v4) — `k8sagents-rust`

> **Single Source of Truth (UI v4 / v4.1 / v4.2 Foundation)** — Grounded in `frontend-vue` (`Tailwind CSS v4`, `@nuxt/ui` v4, `@tanstack/vue-table` v8, `@iconify/vue` + offline `@iconify-json/lucide`, `frontend-vue/src/assets/css/{tokens,base,primitives,shell}.css`, `frontend-vue/src/utils/selectUi.ts`) and [AGENTS.md](../../AGENTS.md).
> **Page Specs**: `/login` + `8` operational sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`) under `./pages/`.

---

## 1. Design Philosophy & CSP Architecture

`k8sagents-rust` is a Zero-SSH infrastructure control plane built for rapid 3 AM incident diagnosis across `1–200` nodes with an architectural **Obsidian Dark & Porcelain Light** floating inset workspace (Vercel × Linear × Railway × OrbStack precision):
- **Calm operational signal over chrome**: Frameless canvas sidebar paired with an inset floating workspace frame, tactile tonal buttons (`--bg-btn-tonal`), translucent frosted sticky HUD (`--bg-hud-translucent`), separated Bento metric tiles, honest telemetry fallbacks (`--` + empty segments / muted baseline when unmeasured), and explicit `prefers-reduced-motion: reduce` guards on pulse/ping micro-indicators. Healthy states use calm `6px` status dots instead of glowing green badges.
- **Strictly ZERO AI Purple / Indigo**: Hex codes `#4f46e5`, `#6366f1`, `#818cf8`, `#4338ca`, `#3730a3`, and `indigo-*` / `violet-*` / `purple-*` utilities are forbidden across CSS, Vue components, charts, and build output. Primary brand accents use **Sky + Teal** exclusively.
- **Dual-Theme Parity (`appStore.ts`)**: `applyDocumentTheme(mode)` synchronizes BOTH `.dark`/`.light` classes AND `data-theme="dark"|"light"` on `document.documentElement` (Dark default, persisted in `k8sagents_theme`). All hex values and `rgba(...)` live strictly inside `src/assets/css/tokens.css`.
- **Strict CSP (`style-src 'self'; style-src-attr 'unsafe-inline'; font-src 'self'`)**:
  - `@nuxt/ui` (`colorMode: false`) is paired with `stubNuxtUiRuntimeColorsPlugin` in `vite.config.ts` and `vitest.config.ts` to neutralize runtime `<style>` tag injection from `@nuxt/ui/dist/runtime/plugins/colors.js`. All `--ui-*` and `--ui-color-*` custom properties live statically in `src/assets/css/tokens.css`.
  - Icons bundle offline via `registerOfflineIcons()` (`@iconify/vue` `addCollection(lucideIcons)` from `@iconify-json/lucide/icons.json`) — zero external requests to `api.iconify.design`.
  - Fonts (`@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`) emit as external `.woff2` files via `build.assetsInlineLimit: 0` — zero `data:font/woff2` inline URIs.
  - `xterm` renders via `@xterm/addon-canvas` loaded before `term.open()`.

---

## 2. Semantic Color & Surface Tokens (`frontend-vue/src/assets/css/tokens.css`)

### Surface Ladder, Inset Fields & Borders
| Semantic Token | Obsidian Dark (`:root, .dark`) | Porcelain Light (`[data-theme="light"], .light`) | Usage |
| :--- | :--- | :--- | :--- |
| `--surface-0` / `--bg-canvas` / `--ui-bg` | `#06070a` | `#eef1f5` | Root viewport canvas, frameless sidebar, terminal surface |
| `--surface-workspace` / `--bg-workspace` | `#0c0d11` | `#ffffff` | Floating inset workspace container |
| `--surface-1` / `--ui-bg-muted` | `#0f1117` | `#f8fafc` | Table `th` header, architectural empty panels, login showcase |
| `--surface-2` / `--bg-card` / `--ui-bg-elevated` | `#12141a` | `#ffffff` | Bento summary tiles, cards, operational tables, auth card |
| `--surface-3` / `--bg-elevated` / `--ui-bg-accented` | `#171a22` | `#ffffff` | Solid opaque floating `SlideOverDrawer`, `ModalDialog`, popovers |
| `--bg-field` / `--color-surface-inset` | `#090a0e` | `#f1f4f8` | Recessed inputs, segmented tracks, command palette header |
| `--bg-card-hover` / `--color-surface-active` | `#181b24` / `rgba(255,255,255,0.08)` | `#f4f6fa` / `rgba(12,18,30,0.07)` | Row hover / active interaction fill |
| `--bg-hud-translucent` / `--bg-card-translucent` | `rgba(12,13,17,0.82)` / `rgba(18,20,26,0.78)` | `rgba(255,255,255,0.84)` / `rgba(255,255,255,0.82)` | Frosted sticky TopHud & Login live probe card |
| `--color-border-subtle` / `--color-border-row` | `rgba(255,255,255,0.07)` / `rgba(255,255,255,0.045)` | `rgba(12,18,30,0.08)` / `rgba(12,18,30,0.055)` | Workspace frame, card, and table hairline dividers |
| `--color-border-strong` / `--border-glow-sky` | `rgba(255,255,255,0.13)` / `rgba(56,189,248,0.32)` | `rgba(12,18,30,0.14)` / `rgba(2,132,199,0.28)` | Floating drawer/modal borders & interactive card hover glow |

### Primary, Text, Semantic Status, Ambient & Pill Tokens (WCAG 2.2 AA)
| Role | Dark Token Value | Light Token Value | Contrast / Usage |
| :--- | :--- | :--- | :--- |
| Primary Accent (`--color-primary` / `--color-primary-hover`) | `#0ea5e9` / `#38bdf8` | `#0369a1` / `#075985` | Dark `#04070c` ink; Light `#ffffff` ink (`5.24–5.93:1` AA) |
| Primary Gradient CTA (`--bg-btn-primary`) | `180deg #38bdf8 -> #0ea5e9` | `180deg #0369a1 -> #2563eb` | Specular primary action buttons (`--shadow-btn-primary`) |
| Secondary Accent (`--color-accent-teal`) | `#14b8a6` | `#0f766e` | Showcase radial spotlight & secondary telemetry accents |
| Focus Ring & Halo (`--focus-ring` / `--focus-halo`) | `#38bdf8` | `#0369a1` | `:focus-visible` outline + `3px` input focus halo |
| Body / Secondary / Muted Text | `#f4f6fa` / `#a3abb8` / `#858e9e` | `#0b0f17` / `#3f4756` / `#5a6375` | `>= 4.5:1` WCAG AA legibility across surfaces |
| Online / Warning / Offline | `#34d399` / `#fbbf24` / `#fb7185` | `#047857` / `#92400e` / `#be123c` | `6px` healthy dot & `--bg-pill-*` / `--fg-pill-*` tokens |
| Ambient Dot Grid & Hero Glow | `--bg-dot-grid` + `--bg-hero-glow` | `--bg-dot-grid` + `--bg-hero-glow` | Architectural showcase & `EmptyState` canvas backdrop |

---

## 3. Typography Scale & Tabular Numbers (`tokens.css` & `base.css`)

- **Root `rem` Invariant & UI Sans (`base.css` & `--font-sans`)**: `html { font-size: 16px }` keeps `1rem === 16px` standard across all Tailwind v4 spacing/sizing utilities (`gap-2 = 8px`, `h-8 = 32px`, `h-9 = 36px`, `h-10 = 40px`, `h-11 = 44px`), while `body` sets `font-size: var(--text-body-md)` (`14px`, `line-height: 1.5`) in `'Inter Variable', 'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif`.
- **Monospace (`--font-mono`)**: `'JetBrains Mono Variable', 'JetBrains Mono', 'Cascadia Mono', 'Segoe UI Mono', Consolas, Menlo, monospace` — mandatory for `th` uppercase labels, timestamps, UUIDs, IP:port endpoints, SHA-256 digests, log lines, and numeric telemetry (`--font-number`).
- **Tabular Lining**: Apply `font-variant-numeric: tabular-nums` on `OperationalTable` numeric cells, `.metric-value`, `.summary-value`, `MetricBar`, and `.font-mono` metrics.
- **Radii & Scale**: `--rounded-sm: 6px`, `--rounded-md: 8px`, `--rounded-lg: 12px`, `--rounded-xl: 16px`; `--text-title-fluid: clamp(18px, 4.5vw, 24px)`, `--text-title-md: 20px`, `--text-title-sm: 16px`, `--text-body-md: 14px`, `--text-body-sm: 13px`, `--text-caption: 12px`.

---

## 4. Floating Inset Shell & Shared Primitives (`shell.css`, `primitives.css`, `common/*`, `layout/*`)

### Floating Inset App Shell (`>= 1024px` Desktop vs `< 1024px` Mobile/Tablet)
- **`App.vue`**: Wraps routes in `<UApp :toaster="{ position: 'bottom-right' }">`.
- **Frameless Left Sidebar (`--sidebar-width: 236px`, collapsed `--sidebar-collapsed-width: 60px`)**:
  - Sits directly on `--bg-canvas` without harsh divider walls (`border-right: 0`); brand shield emblem pill + `k8sagents-rust`, collapse toggle, **2 Navigation Groups** (**Operations**: `/`, `/hosts`, `/workloads`, `/logs`; **Governance & Admin**: `/alerts`, `/backups`, `/automation`, `/settings`) with floating sky indicator pills on `.is-active`, and a tonal `rounded-xl` workspace (`<USelectMenu id="sidebar-workspace-select">` `z-[60]`) + user footer card.
- **Floating Workspace Column (`.app-main-column`)**:
  - Desktop `>=1024px`: `margin: 8px 8px 8px 0; border-radius: var(--rounded-xl); background-color: var(--bg-workspace); border: 1px solid var(--color-border-subtle); box-shadow: var(--shadow-workspace); overflow: clip;` (`<1024px` resets to `0px` margin/radius).
- **Top HUD (`--topbar-height: 48px`, sticky `--z-sticky: 10`)**:
  - `8px` top + `32px` controls + `8px` bottom (`52px` on `<768px` mobile to clear `44px` touch targets); frosted translucent sticky bar (`--bg-hud-translucent` + `-webkit-backdrop-filter` before `backdrop-filter: blur(16px) saturate(160%)`), breadcrumb (`hud-breadcrumb-section`, `hud-breadcrumb-current`), `32px` recessed `⌘K` Command Palette pill, `32px` borderless tonal `GlobalContextSelector` (`#hud-cluster-select`, `#hud-namespace-select` `z-[60]`), `32px` `NotificationCenterPopover` (`z-[35]`, unread `.notif-ping-dot` with reduced-motion guard + inline Ack), `32px` Theme toggle (`44×44px` `<768px`).
- **Persistent Terminal Dock (`TerminalBottomDock.vue`, `--z-dock: 30`)**: Sticky multi-tab WebSocket PTY/Exec dock with `CanvasAddon`, soft keys (`Ctrl+C`, `Ctrl+D`, `Esc`, `Tab`), and `MAX_DOCK_TABS = 8`.

### Shared Primitives (`src/components/common/*`)
- **`BaseIcon.vue`**: Renders offline Lucide icons via `@iconify/vue` `<Icon>` (`stroke-width="1.75"`, `:ssr="true"`) incl. `database`, `hard-drive`, `cpu`, `network`, `wrench`, `alert-triangle`.
- **`MetricBar.vue`**: Accessible segmented resource meter (`role="meter"`, `:aria-valuenow`, `aria-valuemin="0"`, `aria-valuemax="100"`). Null/NaN renders `--` + empty recessed segments (`LES-002`).
- **`EmptyState.vue`**: Architectural dot-grid empty panel (`--bg-dot-grid` + `--surface-1`, `44×44px` layered `.empty-icon-badge`, `#actions` slot, zero dashed borders).
- **`CompactSummaryStrip.vue`**: Separated Bento metric tiles (`gap: 12px`, `rounded-xl`, `--shadow-card-specular`, optional `icon`, `subtitle`, `ratio` via `MetricBar`, and pure-SVG `sparkline` rendering muted baseline when `<2` points).
- **`OperationalTable.vue`**: `@tanstack/vue-table` v8 sorting, comfortable `44px` rows with `--color-border-row` hairlines, `<USkeleton>` loading, `[role="alert"]` error retry, `<EmptyState>` empty panel, and multi-column Bento card grid on `>=768px` (`minmax(0, 1fr)` on `<768px`).

### Fluid Widescreen Containers, Strict `4px`/`8px` Pixel Grid & Control Height Ladder (`primitives.css`, `selectUi.ts`)
- **Fluid Layout & Config Containment**: `.view-container` (`width: 100%; max-width: 100%; gap: 16px`) scales fluidly across `1920x1080` Full HD and `2560x1440` 2K QHD widescreens with zero artificial `1600px` outer cap; focused Settings/Channels forms apply `.config-container` (`width: 100%; max-width: 1180px`) to preserve readable control density.
- **Strict 4-Step Control Height Ladder & Touch Targets**:
  - **Standard (`36px`)**: `.btn` (`padding: 0 16px`), `.input`/`.select` (`padding: 0 12px`), `.input-unit-group`, `FORM_SELECT_UI` & `MODAL_SELECT_UI` (`h-9 min-h-9`), modal/drawer footer controls, and `.mode-seg` (`min-height: 36px`, `30px` segment buttons); `.textarea` (`min-height: 88px`).
  - **Compact / Toolbar / HUD (`32px`)**: `.btn-sm` (`padding: 0 12px`), `.input-sm`/`.select-sm`, `.input-unit-group.is-compact`, `.filter-toolbar`, `PAGE_SELECT_UI` (`h-8 min-h-8`), HUD controls, `.segmented-control` (`min-height: 32px`, `26px` segment buttons), and `CopyButton` `size="md"`.
  - **Dense / Icon (`28px`, desktop minimum `>= 24×24px`)**: `.btn-xs` (`padding: 0 8px`), `.icon-btn` (`28×28px`), `.input-secret-btn` (`28×28px`), `CopyButton` `size="sm"` (`28×28px`) and `size="xs"` (`24×24px` WCAG 2.2 AA floor), `.dock-tab-close` (`24×24px`).
  - **Large / Auth (`40px`)**: `.btn-lg` (`padding: 0 20px`) and Step-Up / Login MFA OTP inputs (`h-10`).
  - **Mobile (`< 768px` / `max-md:`)**: All interactive controls (`.btn`, `.btn-sm`, `.btn-xs`, `.icon-btn`, `.input`, `.select`, `.input-sm`, `.select-sm`, `.input-unit-group`, `.input-secret-btn`, `.segmented-control`, `.underline-tab`, `<USelect>`/`<USelectMenu>`, `CopyButton`, HUD/sidebar triggers) expand to **`>= 44×44px`** touch targets (`.dock-softkey` and dock toolbar `.btn-xs` use `36px` inside the compact dock).
- **Button Spacing, Input Groups, Switches, Tabs & Tablet Stacking**:
  - Adjacent buttons across `.view-actions`, `.form-actions`, `.modal-actions`, `.helper-actions`, drawer/modal footers, HUD bars, and `.dock-toolbar-controls`/`.dock-softkeys` maintain **`>= 8px` gap**.
  - `.input-unit-group` + `.input-unit-addon` suppress native number spinners; `input[type="checkbox"].ui-switch` (`36×20px` inside `44px`-tall `.switch-card` with `prefers-reduced-motion: reduce`); `.input-secret-group` (`padding-right: 40px` desktop / `48px` mobile + `.input-secret-btn`).
  - `.underline-tabs` (`min-height: 40px`, `gap: 20px`) hides native horizontal scrollbar chrome (`scrollbar-width: none` + `::-webkit-scrollbar { display: none }`).
  - **Tablet `< 1024px` Row Stacking (`GeneralSecurityTab.vue`)**: Both `.setting-row-h` and `.setting-row-h.is-wide` (matched specificity) plus `.guard-checks` stack to single-column `minmax(0, 1fr)` (`gap: 8px`) at `@media (max-width: 1023.98px)` with left-aligned `.retention-pills`.
- **Centralized Nuxt UI Select Presets (`frontend-vue/src/utils/selectUi.ts`)**: `FORM_SELECT_UI` (`36px`, `z-[120]`), `MODAL_SELECT_UI` (`36px`, `z-[130]`), and `PAGE_SELECT_UI` (`32px`, `z-[60]`) unify `<USelect>`/`<USelectMenu>` triggers (`px-3 pe-3 gap-2`) alongside unlayered `primitives.css` slot geometry (`position: static` leading/trailing slots).

---

## 5. 2026 `/login` Architectural Split & Floating Overlays (`<Teleport to="body">`)

- **`LoginView.vue`**: `52%/48%` desktop split (`lg:grid-cols-[52%_48%]`) pairing a `--bg-dot-grid` + `--bg-hero-glow` (Sky + Teal) showcase panel—bold `-0.035em` heading, translucent **Live Infrastructure Posture Card** (`control-plane`, `postgres`, `tunnel_hub` with `.probe-pulse` on online probes), `2×2` capability pills (`Zero-SSH WSS`, `PG16 FORCE-RLS`, `Pure-Rust Zero-C`, `K8s Node Rescue`), preserved `TLS 1.3 · PG16 RLS · Pure-Rust Zero-C` footer—with an elevated floating Auth Card on the right (icon-prefixed tonal inputs, OIDC SSO, MFA, recovery, and forced TOTP enrollment). Collapses cleanly above the fold on `<1024px`.
- **`SlideOverDrawer.vue`**: Floats cleanly on `>=768px` (`margin: 12px`, `height: calc(100dvh - 24px)`, `rounded-xl`, 4-sided border, `--shadow-drawer`, `--z-drawer: 40`); full-bleed on `<768px`.
- **`StepUpTotpModal.vue`**: Mandatory `30s` fresh TOTP verification modal (`#step-up-totp-code`, `z-[140]` / `--z-stepup: 140` strictly above `--z-modal: 100` and `--z-drawer: 40`).

---

## 6. Responsive Viewports & WCAG 2.2 AA Accessibility

| Breakpoint | Shell & Content Behavior | Overflow & Touch Invariant |
| :--- | :--- | :--- |
| **Desktop FHD (`1920x1080`)** | Active baseline: frameless `236px` sidebar + floating inset workspace (`8px` margin, `16px` radius), `48px` frosted HUD (`8px+32px+8px`), fluid `100%` `.view-container` (`16px` gap), `max-width: 1180px` `.config-container` on focused settings/channels tabs, Bento strip, `44px` table rows, floating drawers (`12px` inset), `>= 8px` button spacing. | `scrollWidth <= clientWidth`; final QA reset target (`isMobile: false`, `deviceScaleFactor: 1`). |
| **Desktop 2K QHD (`2560x1440`)** | Widescreen layout check: `.view-container` (`max-width: 100%`) utilizes full width for tables, traces, and logs without artificial `1600px` outer margins while `.config-container` stays capped at `1180px`. | `scrollWidth <= clientWidth` |
| **Tablet (`768x1024`)** | Inset frame resets to `0px` margin/radius below `1024px`; collapses HUD search to `32px` icon button and hides `.namespace-pill`; stacks `.setting-row-h, .setting-row-h.is-wide`, `.guard-checks`, and `OnboardingChecklistCard` below `1024px` for `~424px` card content beside the `236px` sidebar. | `scrollWidth <= clientWidth` |
| **Mobile (`375x812`)** | Sidebar slides in as solid `--bg-workspace` drawer; `52px` Top HUD + `56px` frosted `.mobile-bottom-bar` docking 5 tabs; `FilterToolbar` stacks vertically; tables swap to `minmax(0, 1fr)` `.mobile-cards`; drawers render full-bleed; bottom bar hides when modals/drawers open. | Touch targets `>= 44×44px` (`36px` compact dock softkeys); zero horizontal page scroll (`scrollWidth <= clientWidth`). |
