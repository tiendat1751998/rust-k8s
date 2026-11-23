# Page Spec: `/hosts` — Nodes & Clusters

> **Route**: `/hosts` (Sidebar Group: **Operations**, Role: `viewer+` read, `operator+` drain/test, `admin` enroll/delete/Host PTY)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `inventory` (`/api/v1/hosts/*`, `/api/v1/agents/*`, `/api/v1/clusters/*`)

---

## 1. Header, Summary Strip & Tabs

- **Page Header**:
  - Title: `Nodes & Clusters`
  - Subtitle: `Zero-SSH outbound tunnel agents, Linux hosts, and registered Kubernetes / Swarm clusters.`
  - Actions: `Enroll Host` (`.btn-primary.btn-sm` on `?tab=hosts`, `admin`) OR `Register Cluster` (`?tab=clusters`, `admin`), plus `Refresh` (`.btn-secondary.btn-sm`).
- **`CompactSummaryStrip` (`42px`)**: `Hosts Online` (`connected / total`), `Avg Tunnel RTT` (`ms` or `--`), `Fleet CPU`, `Fleet Memory`, `Fleet Storage`.
- **`UnderlineTabs` (`?tab=`)**:
  - `?tab=hosts` (default): `Linux & Agent Nodes (<count>)`
  - `?tab=clusters`: `Kubernetes & Swarm Clusters (<count>)`

---

## 2. Sub-View: `?tab=hosts` (Linux Hosts & Outbound WSS Agents)

- **Filter Toolbar (`42px`)**: Search input (hostname, label), Runtime filter (`All`, `bare_metal`, `docker`, `docker_swarm`, `kubernetes`), Status filter (`All`, `online`, `degraded`, `offline`), Table / Blade Rack view toggle.
- **Operational Table Columns** (max 100 rows per cursor page):
  | Column | Formatting & Rules |
  | :--- | :--- |
  | `Host / Agent` | Hostname + `os_arch` / `agent_version` sub-caption (`--font-mono`) |
  | `Tunnel Endpoint` | `Outbound WSS` + loopback `127.0.0.1:9100` badge (never exposes public SSH port) |
  | `Status` | `6px` green dot + `Online` / `.badge-amber` `Degraded` / `.badge-rose` `Offline` |
  | `Runtimes` | `runtime_kind` badge: `bare_metal`, `docker`, `docker_swarm`, `kubernetes` |
  | `CPU / Mem` | Tabular `xx% · xx/xx GiB` (`--` when `offline`) |
  | `RTT / Checked` | `<ms>` + `checked_at` relative timestamp (`tabular-nums`) |
  | `Actions` | `Inspect`, `Host PTY` (`admin` + `host_shell_enabled=true` + **`StepUpTotpModal`**; disabled otherwise), `Drain Node` (`operator+` + **`StepUpTotpModal`**), `Delete Host` (`admin` + **`StepUpTotpModal`**) |

---

## 3. Sub-View: `?tab=clusters` (`kubernetes` & `docker_swarm` Clusters)

- **Operational Table Columns**: `Cluster Name`, `Kind` (`kubernetes` / `docker_swarm`), `API Endpoint` (`--font-mono`), `Status` (`6px` dot `healthy` or `.badge-amber` `degraded` / `.badge-rose` `unreachable` / neutral `unknown` initial state matching `clusters.status` in `database-schema.md`; nodes in `?tab=hosts` use `online|degraded|offline`), `Checked At`, `Actions` (`Test Connection`, `Delete Cluster` -> **`StepUpTotpModal`**).

---

## 4. Drawers, Modals (`<Teleport to="body">`) & Step-Up Gates

- **`EnrollAgentModal`**: Calls `POST /api/v1/agents/tokens` (`admin`) to display a single-use enrollment token + copyable `k8s-agent` install snippet (`TLS 1.3 WSS` outbound URL, zero plaintext secrets). Masked on close.
- **`HostDetailDrawer` (`SlideOverDrawer`, `540px`)**: Hardware KV grid (`os_arch`, `agent_version`, `dropped_logs_total`, `last_heartbeat_at`, `checked_at`), labels, and `Open Host PTY` / `Drain Node` controls.
- **`HostPtyDrawer` (`SlideOverDrawer`, `720px` desktop / full screen mobile)**: Only opens for **`admin`** after valid `30s` **`StepUpTotpModal`** verification AND `host_shell_enabled === true`. Displays `30m` countdown + `Disconnect`.
- **`StepUpTotpModal`**: Mandatory 6-digit TOTP gate (`30s` window) before `Drain Node`, `Delete Host`, `Delete Cluster`, or `Host PTY`.

---

## 5. States & Responsive Layout

- **Empty (`0` hosts)**: Calm panel showing `No hosts enrolled` + `Enroll Host` primary CTA (`admin`).
- **Filtered Empty**: `No hosts match current filters` + `Clear Filters` button.
- **Mobile (`375x812`)**: Toolbar wraps search full-width above filter select pills; table converts to `.mobile-only` host cards with `Inspect` and overflow action sheet; `HostPtyDrawer` expands `100vw x 100dvh` with on-screen `Ctrl`/`Esc`/`Tab` soft keys.
