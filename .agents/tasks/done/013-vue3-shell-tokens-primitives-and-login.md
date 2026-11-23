# T013: Vue 3 Calm Operational Shell, `tokens.css`, Primitives & `/login`

- **Task ID**: `T013`
- **Status**: `PENDING`
- **Wave**: `Wave 2`
- **Depends On**:
  - [003-control-plane-http-kernel-and-probes.md](./003-control-plane-http-kernel-and-probes.md)
  - [004-auth-argon2id-jwt-totp-stepup-and-rbac.md](./004-auth-argon2id-jwt-totp-stepup-and-rbac.md)
- **Assigned Specialist**: `frontend-coder`
- **Mandatory Review Gates**: `reviewer`
- **Branch**: `feat/T013-vue3-shell-tokens-login`

## 1. (a) Goal & Business Purpose

Bootstrap the Vue 3 + TypeScript + Vite SPA in `frontend-vue/` (`:3000` dev proxy to `:8080`) implementing the Calm Operational Design System (`design-system/k8sselfhost/MASTER.md`), Dark/Light dual-theme `tokens.css`, the shared HTTP/WS client (`silent refresh` mutex, `X-Workspace-Id`, `X-Step-Up-Token`), reusable layout and table primitives, the 9-route router with RBAC guards, and `/login`.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - Design System Master & `/login` spec: [MASTER.md](../../design-system/k8sselfhost/MASTER.md), [login.md](../../design-system/k8sselfhost/pages/login.md)
  - Auth & Envelope API contracts: [api-contracts.md](../context/api-contracts.md)
  - Vue SFC (`<= 450` LOC) & CSS (`< 500` LOC) ceilings: [coding-standards.md](../context/coding-standards.md)
  - From `T003`/`T004`: `/healthz`, `/api/v1/auth/{login,login/mfa,refresh,logout,me,step-up,ws-ticket}`, standard JSON envelope `{ data, meta }` / `{ error }`.
- **Target Files (`<= 450` LOC/SFC, `< 500` LOC/file, `< 350` LOC/CSS layer)**:
  - `frontend-vue/package.json`, `frontend-vue/vite.config.ts` (`/api` & `/ws` proxy to `:8080`), `frontend-vue/index.html`, `frontend-vue/src/main.ts`, `frontend-vue/src/App.vue`, `frontend-vue/src/style.css`
  - `frontend-vue/src/assets/css/{tokens,base,primitives,shell}.css` — Dark (`:root`) & Light (`[data-theme="light"]`) variables, `JetBrains Mono` + `IBM Plex Sans`/`Inter`, `tabular-nums`, `2px` `:focus-visible`.
  - `frontend-vue/src/api/client.ts` — Typed `fetch` wrapper (Bearer JWT, single-flight refresh mutex, `X-Workspace-Id`, `X-Step-Up-Token`, `403 STEP_UP_REQUIRED` modal hook, `ws-ticket` helper).
  - `frontend-vue/src/stores/{authStore,appStore}.ts` & `frontend-vue/src/router/index.ts` — All 9 routes with auth & `admin` guard.
  - `frontend-vue/src/components/layout/{AppShell,AppSidebar,TopHud,GlobalContextSelector,CommandPaletteModal,MobileBottomBar}.vue`
  - `frontend-vue/src/components/common/{PageHeader,CompactSummaryStrip,UnderlineTabs,FilterToolbar,OperationalTable,StatusDot,SlideOverDrawer,StepUpTotpModal,BaseIcon}.vue`
  - `frontend-vue/src/views/LoginView.vue`
  - `frontend-vue/src/components/__tests__/authClient.spec.ts`
- **Produces**:

| Export / Primitive | Contract / Interface | Consumers |
| :--- | :--- | :--- |
| `apiClient` (`api/client.ts`) | Single-flight `refresh` mutex, `X-Workspace-Id`, `X-Step-Up-Token`, `getWsTicket()` | `T014`, `T015` |
| `useAuthStore`, `useAppStore` (`stores/{authStore,appStore}.ts`) | User claims, role (`admin\|operator\|viewer`), workspace UUID, Dark/Light state | `T014`, `T015`, `T016` |
| `AppShell` + `AppSidebar` + `TopHud` + `MobileBottomBar` | 8 sidebar links across 2 groups, `Cmd/Ctrl+K` palette, 5-tab mobile bar (`< 768px`) | `T014`, `T015`, `T016` |
| `PageHeader`, `CompactSummaryStrip`, `UnderlineTabs`, `FilterToolbar` | Standard Calm Operational header, `40–42px` KPI strip, `?tab=` URL sync, `42px` filter bar | `T014`, `T015` |
| `OperationalTable`, `StatusDot`, `SlideOverDrawer`, `StepUpTotpModal` | `>= 768px` table / `< 768px` mobile cards, `6px` dot vs anomaly pills, `<Teleport to="body">` | `T014`, `T015` |

```ts
// Canonical client & route contract produced by T013 (frontend-vue/src/api/client.ts & router)
export interface ApiClient {
  request<T>(path: string, opts?: RequestInit & { stepUpToken?: string }): Promise<ApiEnvelope<T>>;
  getWsTicket(scope: 'logs' | 'exec' | 'pty', stepUpToken?: string): Promise<string>;
}

export const CANONICAL_ROUTES = [
  '/login',
  '/', '/hosts', '/workloads', '/logs',
  '/alerts', '/backups', '/automation', '/settings',
] as const;

export const DEFAULT_WORKSPACE_ID = '00000000-0000-0000-0000-000000000001';
```

### CSS Layer & Viewport Matrix
| Breakpoint | Shell Layout | Table / Overlay Rule |
| :--- | :--- | :--- |
| `1440x900` (Desktop) | `240px` left rail + `56px` HUD + context selector | `.desktop-only` `OperationalTable`, `scrollWidth <= clientWidth` |
| `768x1024` (Tablet) | Collapses HUD search to `36px`; hides `.namespace-pill` `< 1024px` | `OperationalTable` scrolls inside `.table-scroll-wrapper` |
| `375x812` (Mobile) | Off-canvas sidebar drawer + `60px` 5-tab `MobileBottomBar` | `.mobile-only` cards; `MobileBottomBar` hides when dialog/drawer open |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Dual-Theme `tokens.css` & Zero-Blur Hygiene**:
   - Exact Dark `:root` (`#0b0f17` canvas, `#111827` sidebar/inset, `#161f30` card, `#222f46` elevated, `#326ce5` primary, `#3fb950` online, `#f59e0b` warning, `#f85149` offline) and Light `[data-theme="light"]` (`#f8fafc`, `#f1f5f9`, `#ffffff`, `#1d4ed8`, `#15803d`, `#b45309`, `#b91c1c`).
   - Standardize ONLY on `--color-status-online`, `--color-status-warning`, `--color-status-offline` (zero hardcoded neon hex or `rgba(15, 23, 42, ...)` outside `tokens.css`).
   - Zero `backdrop-filter: blur()`, zero `transition: all`, zero continuous ambient `pulse`/`bounce` animations, zero emojis as UI icons (SVG `BaseIcon` only).
2. **2-Column Shell, 8 Sidebar Screens & Responsive Breakpoints**:
   - `AppSidebar`: `240px` expanded / `64px` collapsed; brand wordmark `k8sagents-rust`; **8 sidebar items** in 2 groups (**Operations**: `/`, `/hosts`, `/workloads`, `/logs`; **Governance & Admin**: `/alerts`, `/backups`, `/automation`, `/settings`); workspace switcher + user role badge + logout.
   - `TopHud` (`56px`): Breadcrumb, `Cmd/Ctrl+K` `CommandPaletteModal`, `GlobalContextSelector` (visible on `/`, `/hosts`, `/workloads`, `/logs`; hides `.namespace-pill` below `1024px`), alert bell count, Dark/Light toggle (`localStorage` persisted).
   - `MobileBottomBar` (`< 768px`, `60px`): Pins `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, and auto-hides via `body:has([role="dialog"], .modal-backdrop, .drawer-backdrop)` whenever modals/drawers open.
3. **Calm Operational Primitives & `<Teleport to="body">`**:
   - `StatusDot`: Renders `6px` green circle + neutral text for healthy/online/ready/succeeded states; reserves `.badge-amber` / `.badge-rose` pills strictly for `warning`/`degraded`/`critical`/`offline`/`failed`.
   - `UnderlineTabs`: Syncs `?tab=` query param cleanly (`role="tablist"`, `aria-selected`, horizontal scroll).
   - `OperationalTable`: Desktop `table` `>= 768px` (`.desktop-only`), responsive `MobileCards` `< 768px` (`.mobile-only`), maintaining `scrollWidth <= clientWidth` across `1440x900`, `768x1024`, `375x812`.
   - `SlideOverDrawer` (`min(540px, 100vw)`, solid `--bg-elevated`) and `StepUpTotpModal` (`min(440px, 95vw)`) render inside `<Teleport to="body">` with `Escape` close & focus return.
4. **`api/client.ts` Refresh Mutex & Step-Up Interceptor**:
   - Coalesces concurrent `401` responses into a single-flight `POST /api/v1/auth/refresh` promise; clears session and routes to `/login?redirect=...` on failure.
   - Injects `X-Workspace-Id` (default `00000000-0000-0000-0000-000000000001`).
   - On `403 STEP_UP_REQUIRED`, opens `StepUpTotpModal`, posts 6-digit OTP to `POST /api/v1/auth/step-up`, attaches single-use `30s` `X-Step-Up-Token`, and replays the failed request once.
5. **`/login` Two-Step Auth (`LoginView.vue`)**:
   - Step 1: Email/Username + Password (`Argon2id` active spinner). Step 2: 6-digit TOTP (`inputmode="numeric"`, `autocomplete="one-time-code"`) or single-use recovery code when `401 MFA_REQUIRED`. Handles `429 RATE_LIMITED` countdown & non-enumerating error alert.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Any `backdrop-filter: blur()`, `transition: all`, ambient `pulse`/`bounce` CSS, emojis as UI icons, or `> 350` LOC per CSS layer.
- Any `.vue` SFC `> 450` lines or detached component-specific CSS files.
- Using `fs.readFileSync` source-regex assertions in `authClient.spec.ts` instead of real mounted component & fetch tests.
- Omitting `<Teleport to="body">` on `SlideOverDrawer` / `StepUpTotpModal`, or allowing horizontal overflow (`scrollWidth > clientWidth`) at `375x812` / `768x1024`.
- Hardcoding mock auth states or bypassing `/api/v1/auth/*` endpoints on `/login`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust\frontend-vue`:
```bash
npm ci && npm run type-check && npm run build && npx vitest run src/components/__tests__/authClient.spec.ts
```

- [ ] TypeScript type-check and production Vite build exit `0` with zero warnings.
- [ ] Vitest verifies single-flight `api/client.ts` refresh mutex (2 concurrent `401` calls issue `1` `/auth/refresh`), `X-Workspace-Id` header injection, `403 STEP_UP_REQUIRED` -> `StepUpTotpModal` -> `X-Step-Up-Token` retry, and `/login` Step-1 -> Step-2 TOTP + `429` countdown.
- [ ] Router test confirms unauthenticated paths redirect to `/login?redirect=...` and non-`admin` roles cannot access `/settings` admin tabs.
- [ ] Line check confirms every `.vue` SFC `<= 450` lines and every `.ts`/`.css` file `< 500` lines (`< 350` per CSS layer).
