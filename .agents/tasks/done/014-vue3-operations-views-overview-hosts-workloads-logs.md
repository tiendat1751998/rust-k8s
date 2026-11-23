# T014: Vue 3 Operations Views (`/`, `/hosts`, `/workloads`, `/logs`)

- **Task ID**: `T014`
- **Status**: `PENDING`
- **Wave**: `Wave 5A`
- **Depends On**:
  - [006-telemetry-proc-watch-unnest-and-rollup.md](./006-telemetry-proc-watch-unnest-and-rollup.md)
  - [007-logs-4mib-slab-memchr-and-ws-batching.md](./007-logs-4mib-slab-memchr-and-ws-batching.md)
  - [008-zero-ssh-host-ops-docker-swarm-and-pty.md](./008-zero-ssh-host-ops-docker-swarm-and-pty.md)
  - [009-kubernetes-clusters-and-workloads-ops.md](./009-kubernetes-clusters-and-workloads-ops.md)
  - [013-vue3-shell-tokens-primitives-and-login.md](./013-vue3-shell-tokens-primitives-and-login.md)
- **Assigned Specialist**: `frontend-coder`
- **Mandatory Review Gates**: `reviewer`
- **Branch**: `feat/T014-vue3-operations-views`

## 1. (a) Goal & Business Purpose

Build all 4 **Operations** sidebar screens (`/`, `/hosts`, `/workloads`, `/logs`) conforming strictly to `design-system/k8sselfhost/pages/{overview,hosts,workloads,logs}.md`. Operators inspect honest fleet telemetry (offline nodes render `--`, never synthetic metrics), enroll Zero-SSH outbound agents with Step-Up Host PTY/Drain, orchestrate K8s (`:6443`) + Docker/Swarm workloads, and tail logs in a `60 FPS` virtualized terminal.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - Page Specs: [overview.md](../../design-system/k8sselfhost/pages/overview.md), [hosts.md](../../design-system/k8sselfhost/pages/hosts.md), [workloads.md](../../design-system/k8sselfhost/pages/workloads.md), [logs.md](../../design-system/k8sselfhost/pages/logs.md)
  - API & Streaming Contracts: [api-contracts.md](../context/api-contracts.md)
  - UI Performance Budgets (`60 FPS`, `100 ms` batch, zero 3D shaders): [performance-budgets.md](../context/performance-budgets.md)
  - From `T006`..`T009`: `/api/v1/metrics/*`, `/api/v1/logs/*`, `/api/v1/hosts/*`, `/api/v1/agents/*`, `/api/v1/clusters/*`, `/api/v1/workloads/*`.
  - From `T013`: `api/client.ts`, `authStore`/`appStore`, `AppShell`, `PageHeader`, `CompactSummaryStrip`, `UnderlineTabs`, `FilterToolbar`, `OperationalTable`, `StatusDot`, `SlideOverDrawer`, `StepUpTotpModal`.
- **Target Files (`<= 450` LOC/SFC, `< 500` LOC/TS)**:
  - `frontend-vue/src/api/{telemetry,hosts,workloads,logs}.ts`
  - `frontend-vue/src/composables/useLogStream.ts` (`ws-ticket`, `100 ms` `log_batch` consumer, `dropped > 0` banner, hover-pause, ring-history query)
  - `frontend-vue/src/components/logs/VirtualWindow.vue` (`60 FPS` virtualized row windowing with overscan)
  - `frontend-vue/src/views/OverviewView.vue` + `frontend-vue/src/components/overview/{SaturationTrendsCanvas,NodeDiagnosticsDrawer}.vue`
  - `frontend-vue/src/views/HostsView.vue` + `frontend-vue/src/components/hosts/{EnrollAgentModal,HostDetailDrawer,HostPtyDrawer,ClusterModal}.vue`
  - `frontend-vue/src/views/WorkloadsView.vue` + `frontend-vue/src/components/workloads/{WorkloadInspectorDrawer,ContainerExecDrawer,ScaleModal,ApplyYamlModal}.vue`
  - `frontend-vue/src/views/LogsView.vue` + `frontend-vue/src/components/logs/{LogStreamToolbar,LogVolumeHistogram,LogContextDrawer}.vue`
  - `frontend-vue/src/views/__tests__/operationsViews.spec.ts`
- **Produces**:

| Route | Component & Sub-Tabs (`?tab=`) | Core Capabilities |
| :--- | :--- | :--- |
| `/` | `OverviewView.vue` | `CompactSummaryStrip`, 2D Canvas saturation trends (`CPU %`, `Memory %`, `Disk %`, `Net Rx/Tx`), unhealthy-first table, `NodeDiagnosticsDrawer` |
| `/hosts` | `HostsView.vue` (`?tab=hosts\|clusters`) | Agent enrollment modal, outbound WSS RTT, `HostDetailDrawer`, Step-Up `HostPtyDrawer` / `Drain` / `Delete`, cluster probe & `unknown` status |
| `/workloads` | `WorkloadsView.vue` (`?tab=deployments\|containers\|explorer`) | K8s + Docker/Swarm scale (`0..=500`), restart, rollback, YAML apply, `WorkloadInspectorDrawer`, `ContainerExecDrawer` WS |
| `/logs` | `LogsView.vue` + `VirtualWindow.vue` | `100 ms` WS live tail (`ws-ticket`), ring history query (`limit <= 100`), `journalctl`, `[REDACTED]` chips, `dropped > 0` banner |

```ts
// Typed frontend view-model invariants consumed across T014 Operations screens
export interface OverviewNodeRow {
  id: string;
  hostname: string;
  runtime_kind: 'bare_metal' | 'docker' | 'docker_swarm' | 'kubernetes';
  status: 'online' | 'degraded' | 'offline';
  cpu_pct: number | null;       // null renders "--", NEVER synthetic 0 or 100
  mem_used_bytes: number | null;
  mem_total_bytes: number | null;
  tunnel_rtt_ms: number | null;
  checked_at: string | null;
}

export interface LogBatchFrame {
  type: 'log_batch';
  seq: number;
  dropped: number;              // > 0 renders congestion alert banner in LogsView
  items: { ts: string; node: string; source: string; level: string; line: string }[];
}
```

### Route-Specific Action & Step-Up Gates
| Screen | Tab (`?tab=`) | Gated / Protected Action |
| :--- | :--- | :--- |
| `/hosts` | `hosts` | `Host PTY` disabled if `!host_shell_enabled \|\| role !== 'admin'`; else `StepUpTotpModal`; `Drain`/`Delete` require `StepUpTotpModal` |
| `/hosts` | `clusters` | `clusters.status` renders `healthy \| degraded \| unreachable \| unknown`; `Delete Cluster` triggers `StepUpTotpModal` |
| `/workloads` | `deployments\|containers\|explorer` | Scale bounded `0..=500`; unconfigured K8s shows link to `/hosts?tab=clusters`; Helm v3 UI deferred to Phase 2 |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **`/` Overview (`OverviewView.vue`)**:
   - `CompactSummaryStrip`: `Nodes Online`, `Workloads`, `Avg CPU`, `Avg Memory`, `Firing Alerts` (rose pill only when `> 0`).
   - `SaturationTrendsCanvas`: Lightweight 2D Canvas (`CPU %`, `Memory %`, `Disk %`, `Net Rx/Tx`) + header stats (`Connected Agents`, `Scrape/Tunnel Health`, `Avg Tunnel RTT (ms)`) from `node_metrics_raw` + `/metrics`; **zero 3D shaders** or continuous animations.
   - `OperationalTable`: Sorted unhealthy/offline first. Offline or unmeasured nodes render **`--`** for CPU, Memory, Disk, and Tunnel RTT (never `0ms` or `100%`). Row click opens `NodeDiagnosticsDrawer` (`15m|1h|6h|24h` routing to `raw` vs `1m`).
2. **`/hosts` (`HostsView.vue`, `?tab=hosts|clusters`)**:
   - `?tab=hosts`: Search + `runtime_kind` (`bare_metal|docker|docker_swarm|kubernetes`) + `status` (`online|degraded|offline`) + Table/Rack toggle. `EnrollAgentModal` calls `POST /api/v1/agents/tokens` (`admin`) and masks token on close.
   - `Host PTY`: Disabled with tooltip when `host_shell_enabled === false` or role `!= 'admin'`; otherwise passes `StepUpTotpModal` -> `HostPtyDrawer` (`30m` timer, WS `ws-ticket`, mobile soft keys). `Drain Node` (`operator+`) and `Delete Host` (`admin`) gate via `StepUpTotpModal`.
   - `?tab=clusters`: Renders `clusters.status` (`healthy` `6px` dot, `degraded` amber, `unreachable` rose, `unknown` neutral initial state), `Test Connection`, `Register Cluster`, and Step-Up `Delete Cluster`.
3. **`/workloads` (`WorkloadsView.vue`, `?tab=deployments|containers|explorer`)**:
   - Phase 2 Helm v3 UI is **excluded** from Phase 1 active tabs. Syncs namespace/cluster with `GlobalContextSelector`.
   - When `k8s_configured === false` (`Option<kube::Client> = None`), renders empty unconfigured notice linking to `/hosts?tab=clusters` without synthetic pods.
   - `ScaleModal` validates `0..=500`; `WorkloadInspectorDrawer` masks Secret values and links to Pod SSE logs + `/logs?node=...&app=...`; `ContainerExecDrawer` runs `15m` idle-timed WS Exec.
4. **`/logs` (`LogsView.vue` & `VirtualWindow.vue`)**:
   - Viewport-locked flex container (`calc(100vh - 80px)`), switching `Live Tail` (WS `100 ms` `<= 200` line batches via `POST /api/v1/auth/ws-ticket`) vs `Ring History` (`GET /api/v1/logs/query`, `limit <= 100`) and `journalctl` / container selectors.
   - `VirtualWindow.vue` renders visible rows + overscan (`60 FPS`, `<= 16.6 ms`/frame across `10,000+` buffered entries), displays `[REDACTED]` tags cleanly, shows congestion alert banner when `dropped > 0`, and defaults `Wrap Lines = true` `< 768px`.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Rendering fake `0ms` RTT or `100%` metrics for `offline` or unmeasured nodes instead of `--`.
- Including `3D shaders`, heavy charting packages, or a Helm v3 tab in Phase 1 `/workloads`.
- Rendering `10,000` unvirtualized DOM rows instead of `VirtualWindow.vue`.
- Passing JWTs in WebSocket URL query strings instead of `ws-ticket` or `Sec-WebSocket-Protocol`.
- Any `.vue` SFC `> 450` lines or `scrollWidth > clientWidth` on `375x812` / `768x1024`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust\frontend-vue`:
```bash
npm run type-check && npm run build && npx vitest run src/views/__tests__/operationsViews.spec.ts
```

- [ ] TypeScript type-check and production Vite build exit `0`.
- [ ] Vitest validates `--` rendering on `offline` nodes in `OverviewView` & `HostsView`, `?tab=` query persistence across `HostsView` (`hosts|clusters`) and `WorkloadsView` (`deployments|containers|explorer`), `unknown` cluster badge, and unconfigured K8s state.
- [ ] Vitest validates `StepUpTotpModal` invocation on `Drain Node` / `Delete` / `Host PTY` (and disabled state when `host_shell_enabled === false`), `VirtualWindow` slicing on `10,000` lines, and `dropped > 0` banner rendering in `LogsView`.
- [ ] Every `.vue` SFC is `<= 450` lines and every `.ts` file `< 500` lines.
