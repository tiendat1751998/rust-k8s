# Page Spec: `/alerts` — Alerts, Incidents & SLOs

> **Route**: `/alerts` (Sidebar Group: **Governance & Admin**, Role: `viewer+` read, `operator+` triage/rules)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `alerts` (`/api/v1/alerts/*`, `/api/v1/incidents/*`)

---

## 1. Header, Summary Strip & Tabs

- **Page Header**:
  - Title: `Alerts & SLOs`
  - Subtitle: `Threshold alert rules, active operational incidents, and 30-day availability SLOs.`
  - Actions: `Create Rule` (`.btn-primary.btn-sm`, shown on `?tab=rules`, `operator+`) + `Sync` (`.btn-secondary.btn-sm`).
- **`CompactSummaryStrip` (`42px`)**:
  1. `Open Incidents`: `<count>` (`dot-danger` when `> 0`, `dot-success` when `0`)
  2. `Critical Alerts`: `<count>` (`dot-danger` when `> 0`, else `dot-neutral`)
  3. `Active Rules`: `<enabled> / <total>` (`dot-neutral`)
  4. `Notification Channels`: `<count> Configured` (`dot-success` if `> 0`, `dot-warning` if `0`, links to `/settings?tab=channels`)
- **`UnderlineTabs` (`?tab=`)**:
  - `?tab=incidents` (default): `Incidents` (`incidents` table)
  - `?tab=rules`: `Alert Rules (<count>)` (`alert_rules` table)
  - `?tab=slo`: `SLOs & Uptime`

---

## 2. Sub-View Specifications

### `?tab=incidents` (`incidents` table)
- **Filter Toolbar (`42px`)**: Search input + Status pills (`All`, `open`, `acknowledged`, `resolved`) + Severity select (`All`, `critical`, `warning`, `info`).
- **Operational Table Columns** (`limit <= 100` cursor paginated):
  `Severity` (`.badge-rose` `critical`, `.badge-amber` `warning`, neutral `info`) · `Incident Title & Summary` · `Target Node` · `State` (`6px` green dot for `resolved`; amber/rose pill for `open`/`acknowledged`) · `Opened At` (`--font-mono`) · `Actions` (`Acknowledge`, `Resolve`, `Inspect`).

### `?tab=rules` (`alert_rules` table)
- **Filter Toolbar**: Search by rule `name`, `metric_name`, or `severity`.
- **Operational Table Columns**:
  `Rule Name` · `Condition` (`metric_name operator threshold / window_secs`, `--font-mono`) · `Severity` (`critical|warning|info`) · `Silenced` (`silenced_until` countdown or `-`) · `Channels` (`Webhook` / `Telegram`) · `Enabled` (`<button role="switch" aria-checked>`) · `Actions` (`Silence`, `Edit`, `Delete`).

### `?tab=slo` (SLO & Error Budgets)
- **Operational Table Columns**:
  `Service / Cluster` · `Target SLO` (`99.9%`) · `30d Actual` (`tabular-nums`) · `Error Budget Remaining` (progress bar + `%`) · `Status` (`6px` green dot `Healthy` or `.badge-amber` `Burning` / `.badge-rose` `Exhausted`).

---

## 3. Drawers, Modals (`<Teleport to="body">`) & States

- **`IncidentDetailDrawer` (`SlideOverDrawer`, `540px`)**: Displays rule expression, `fingerprint`, `opened_at` / `acknowledged_by` / `resolved_at`, direct deep link `View Target Logs -> /logs?node=...`, and `Acknowledge` / `Resolve` controls.
- **`CreateAlertRuleModal` (`.modal-dialog`, `600px`)**: `name`, `metric_name`, `operator` (`gt|gte|lt|lte|eq`), `threshold`, `window_secs`, `severity` (`info|warning|critical`), `silenced_until` optional mute, and `notify_channels` checkboxes (`Webhook`, `Telegram`).
- **Empty / Mobile (`375x812`)**: Empty incidents displays calm `All systems nominal — 0 active incidents` with `6px` `dot-success`. Mobile collapses all 3 tab tables into `.mobile-only` stacked cards with single-tap `Acknowledge` / `Inspect`.
