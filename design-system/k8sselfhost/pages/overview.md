# Page Spec: `/` — Fleet Overview

> **Route**: `/` (Sidebar Group: **Operations**, Role: `viewer+`)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Modules**: `telemetry`, `inventory`, `alerts` (`GET /api/v1/metrics/overview`, `GET /api/v1/hosts`, `GET /api/v1/metrics/nodes/{id}`)

---

## 1. Header & Compact Summary Strip

- **Page Header (`.view-header`)**:
  - Title: `Fleet Overview`
  - Subtitle: `Last sync <HH:MM:SS>` + live stream indicator (`6px` `--color-status-online` dot `Live` or `--color-status-warning` `Polling`)
  - Actions: `Refresh` (`.btn-secondary.btn-sm`, triggers manual sync with active `.spinner` while fetching).
- **`CompactSummaryStrip` (`42px` height)**:
  1. `Nodes Online`: `<healthy> / <total>` (`dot-success` if all online, `dot-warning` if partial, `dot-danger` if 0)
  2. `Workloads`: `<running> / <total>` (`dot-neutral`)
  3. `Avg CPU`: `<pct>%` (`dot-danger` only if `>= 80%`, else `dot-neutral`)
  4. `Avg Memory`: `<pct>%` (`dot-danger` only if `>= 80%`, else `dot-neutral`)
  5. `Firing Alerts`: `<count>` (renders `.badge-rose` pill only when `count > 0`; otherwise `0` with `6px` `dot-success`)

---

## 2. Main Sections & Saturation Trends

1. **5-Minute Saturation Trends Card (`.card`, `>= 768px`)**:
   - Lightweight Canvas time-series charts (`CPU %`, `Memory %`, `Disk %`, `Net Rx/Tx`) fed strictly by `node_metrics_raw` and `/metrics`.
   - Zero 3D shaders or heavy animation loops; renders 2px crisp lines using `--color-primary` and `--color-status-online`/`--color-status-warning`.
   - Header displays aggregate stats aligned with `/metrics` and `node_metrics_raw`: `Connected Agents`, `Scrape/Tunnel Health`, `Avg Tunnel RTT (ms)`.
2. **Fleet Topology / Health Matrix**:
   - **Filter Toolbar (`42px`)**: Runtime pills (`All`, `Linux`, `Docker`, `Swarm`, `K8s`), Status pills (`All`, `Attention Needed`, `Online`), and segmented `Table | Cards` toggle (`Table` default).
   - **Operational Table Columns** (default sorted **unhealthy/degraded first**, then hostname):
     | Column | Formatting |
     | :--- | :--- |
     | `Node` | Hostname (`font-semibold`) + IP/arch sub-caption (`--text-muted`, `--font-mono`) |
     | `Runtime` | Protocol tag (`--color-badge-k8s-*`, `--color-badge-docker-*`, `--color-badge-agent-*`) |
     | `Status` | `6px` green dot + `Online` OR `.badge-amber` `Degraded` / `.badge-rose` `Offline` |
     | `CPU` | Tabular percentage + thin `4px` bar (`--` when `Offline`, never synthetic values) |
     | `Memory` | `<used> / <total>` GiB (`tabular-nums`; `--` when `Offline`) |
     | `Disk` | `<used>%` root mount (`--` when `Offline`) |
     | `Tunnel RTT` | `<ms>` (`--font-mono`; `--` when `Offline`) |
     | `Actions` | `Inspect` (opens drawer), `Logs` (links to `/logs?node=<id>`) |

---

## 3. Drawers & States

- **`NodeDiagnosticsDrawer` (`SlideOverDrawer`, `540px`)**:
  - Opens on row click or `Inspect`. Displays node hardware specs (`KV` rows), active containers/pods summary, top processes snapshot, and selectable metric range (`15m | 1h | 6h | 24h`) routing to `node_metrics_raw` or `node_metrics_1m`.
  - Footer quick links: `Manage Node -> /hosts`, `Tail Logs -> /logs?node=<id>`.
- **States**:
  - **Loading**: 4 skeleton cards (`--bg-card`) + table row shimmer only until first payload resolves.
  - **Empty (`0` nodes)**: Centered calm panel with `Enroll First Host -> /hosts` primary CTA.
  - **Error**: Inline `--color-status-offline` banner with `Retry Sync` button; keeps stale cached data visible if previously loaded.
- **Responsive (`375x812`)**: Summary strip wraps 2x2 cleanly; trends collapse into compact 1-line sparkline cards; table swaps to mobile node cards (`hostname`, status dot/pill, CPU/Mem row, `Inspect` tap).
