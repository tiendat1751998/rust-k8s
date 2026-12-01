# Page Spec: `/workloads` — Kubernetes & Docker Workloads

> **Route**: `/workloads` (Sidebar Group: **Operations**, Role: `viewer+` read, `operator+` scale/restart/apply/exec)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `workloads` (`/api/v1/workloads/*`)

---

## 1. Header, Summary Strip & Tabs

- **Page Header**:
  - Title: `Workloads`
  - Subtitle: `Unified Kubernetes Deployments, Standalone Docker containers, and Docker Swarm services.`
  - Actions: `Deploy YAML` (`.btn-primary.btn-sm`, `operator+` on K8s tabs) + `Refresh` (`.btn-secondary.btn-sm`).
- **`CompactSummaryStrip` (`42px`)**: `Running` (`count`), `Degraded / Failed` (`.dot-danger` when `> 0`), `K8s Deployments`, `Docker & Swarm`.
- **`UnderlineTabs` (`?tab=`)**:
  - `?tab=deployments` (default): `K8s Deployments`
  - `?tab=containers`: `Docker & Swarm`
  - `?tab=explorer`: `Cluster Explorer` (Pods, Services, ConfigMaps, K8s Events)
  - *(Phase 2 Helm v3 UI is explicitly omitted from Phase 1 active tabs per `product-spec.md`.)*

---

## 2. Tables & Filter Toolbars

- **Filter Toolbar (`42px`)**: Search input (name, image, namespace/host), Namespace / Host select (synced with Top HUD `GlobalContextSelector`), Status filter (`All`, `Healthy`, `Degraded`).
- **`?tab=deployments` Columns**:
  | Column | Formatting |
  | :--- | :--- |
  | `Deployment` | Name + `namespace` sub-caption |
  | `Cluster` | Cluster badge (`--color-badge-k8s-*`) |
  | `Ready` | `<ready> / <desired>` (`tabular-nums`) |
  | `Image` | Truncated container image + tag (`--font-mono`) |
  | `Status` | `6px` green dot + `Available` OR `.badge-amber` `Progressing` / `.badge-rose` `Degraded` |
  | `Age` | Relative duration (`--font-mono`) |
  | `Actions` | `Inspect`, `Scale`, `Restart`, `Rollback`, `Logs -> /logs?app=...` |
- **`?tab=containers` Columns**:
  `Container / Service`, `Host Node`, `Runtime` (`Docker` / `Swarm`), `State` (`6px` dot + `Running` or warning/offline pill), `Ports`, `CPU / Mem`, `Actions` (`Exec WS`, `Restart`, `Scale` [Swarm], `Logs -> /logs?node=...&app=...`).
- **`?tab=explorer` Sub-Filters**: Resource kind selector (`Pods`, `Services`, `ConfigMaps`, `Events`) + read-only/exec table with `Exec WS` and `Logs` on Pod rows.

---

## 3. Drawers & Modals (`<Teleport to="body">`)

- **`WorkloadInspectorDrawer` (`SlideOverDrawer`, `540px`)**: Tabs inside drawer (`Overview KV`, `Pods / Tasks`, `Sanitized YAML/JSON`, `Events`). Secrets values masked (`***`). Pod inspect includes direct `Pod SSE Logs` tail link (`GET /api/v1/workloads/k8s/pods/{ns}/{pod}/logs`).
- **`ContainerExecDrawer` (`SlideOverDrawer`, `720px`)**: Interactive WebSocket PTY (`GET /api/v1/workloads/{runtime}/{id}/exec`) bridged over `TunnelFrame` (`sh` / `ash` / `bash` shell picker, `15m` idle timeout banner, clear `Disconnect` control).
- **`ScaleModal` & `K8sApplyYamlModal`**: Numeric replica stepper (`0..500`, validates integer bounds) and monospace YAML editor (`Apply Manifest` triggers `800 ms` K8s API dial fail-fast).

---

## 4. States & Responsive Layout

- **Loading / Empty / Error**: Table skeleton rows; empty state suggests attaching a cluster or Docker host in `/hosts`; upstream timeout (`504 UPSTREAM_TIMEOUT`) shows inline banner with `Retry` without wiping existing list.
- **Mobile (`375x812`)**: Tab bar scrolls horizontally; table switches to `.mobile-only` workload cards showing `name + namespace/host`, `ready` ratio, status dot/pill, and `Actions` menu (`Scale`, `Restart`, `Exec`, `Logs`).
