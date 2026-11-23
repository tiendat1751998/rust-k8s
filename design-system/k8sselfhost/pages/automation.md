# Page Spec: `/automation` — Compiled Playbooks & Execution History

> **Route**: `/automation` (Sidebar Group: **Governance & Admin**, Role: `viewer+` read, `operator+` trigger, `admin` CRUD)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `automation` (`/api/v1/automation/playbooks/*`)

---

## 1. Header, Summary Strip & Tabs

- **Page Header**:
  - Title: `Automation`
  - Subtitle: `Typed AgentCommand playbooks triggered by incidents, offline nodes, or cron schedules—zero arbitrary shell scripts.`
  - Actions: `New Playbook` (`.btn-primary.btn-sm`, `admin`) + `Refresh` (`.btn-secondary.btn-sm`).
- **`CompactSummaryStrip` (`42px`)**: `Active Playbooks` (`enabled / total`), `Executions (24h)`, `Success Rate` (`%`), `Failed Runs` (`.dot-danger` when `> 0`).
- **`UnderlineTabs` (`?tab=`)**:
  - `?tab=playbooks` (default): `Playbooks (<count>)` (`automation_playbooks`)
  - `?tab=history`: `Execution History` (filtered view from `audit_events` metadata JSONB)

---

## 2. Sub-View Specifications

### `?tab=playbooks` (`automation_playbooks`)
- **Filter Toolbar (`42px`)**: Search input + Trigger filter pills (`All`, `incident`, `node_offline`, `cron`).
- **Operational Table Columns**:
  | Column | Formatting |
  | :--- | :--- |
  | `Playbook Name` | Name + `pre_approved` badge when auto-execution is enabled |
  | `Trigger Kind` | Trigger badge (`incident`, `node_offline`, `cron`) + `trigger_filter` summary |
  | `Compiled AgentCommand` | Typed enum chip from `compiled_command` JSONB (`RestartContainer`, `ScaleSwarmService`, `RunBackup`, `InspectHost`) — `--font-mono` |
  | `Schedule / Next Run` | `next_run_at` or event-driven (`tabular-nums`) |
  | `Enabled` | `<button role="switch" aria-checked>` |
  | `Last Triggered` | `6px` green dot + `Succeeded` or `.badge-rose` `Failed` + `last_triggered_at` |
  | `Actions` | `Trigger Now`, `Edit`, `Delete` |

### `?tab=history` (Execution Log)
- **Operational Table Columns**: `Execution ID`, `Playbook & Command`, `Target Node`, `Trigger Source`, `Duration (ms)`, `Status` (`6px` dot `Succeeded` / `.badge-rose` `Failed`), `Actions` (`Inspect Output`).

---

## 3. Drawers, Typed Command Guardrail & States

- **`PlaybookEditorDrawer` (`SlideOverDrawer`, `540px`, `<Teleport to="body">`)**:
  - **Strict `AgentCommand` Allowlist Control**: Action selector is a closed `<select>` of compiled Rust enum variants (`RestartContainer`, `ScaleSwarmService`, `RunBackup`, `InspectHost`, `ReadJournal`). Selecting a variant dynamically renders ONLY its typed schema fields (e.g., `container_id`, `replicas: 0..500`, `policy_id`). **No arbitrary bash/script textarea exists anywhere in the UI.**
- **`ExecutionOutputDrawer` (`SlideOverDrawer`, `540px`)**: Displays `audit_events` correlation ID, actor/trigger, timestamps, `compiled_command` JSON, and bounded agent response output.
- **Empty / Mobile (`375x812`)**: Empty playbooks card prompts `Create First Typed Playbook`; mobile cards display playbook name, typed `AgentCommand` tag, switch toggle, and single-tap `Trigger` / `Edit`.
