# T015: Vue 3 Governance Views (`/alerts`, `/backups`, `/automation`, `/settings`)

- **Task ID**: `T015`
- **Status**: `PENDING`
- **Wave**: `Wave 5A`
- **Depends On**:
  - [010-alerts-hysteresis-incidents-and-notifiers.md](./010-alerts-hysteresis-incidents-and-notifiers.md)
  - [011-backups-x25519-streaming-verify-and-restore.md](./011-backups-x25519-streaming-verify-and-restore.md)
  - [012-automation-playbooks-settings-and-audit.md](./012-automation-playbooks-settings-and-audit.md)
  - [013-vue3-shell-tokens-primitives-and-login.md](./013-vue3-shell-tokens-primitives-and-login.md)
- **Assigned Specialist**: `frontend-coder`
- **Mandatory Review Gates**: `reviewer`
- **Branch**: `feat/T015-vue3-governance-views`

## 1. (a) Goal & Business Purpose

Build all 4 **Governance & Admin** sidebar views (`/alerts`, `/backups`, `/automation`, `/settings`) conforming strictly to `design-system/k8sselfhost/pages/{alerts,backups,automation,settings}.md`. Operators and admins gain incident triage & silencing, `X25519` zero-knowledge backup management with Step-Up TOTP recovery, strictly typed `AgentCommand` playbook authoring (zero script textareas), and RBAC/channel/audit management.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - Page Specs: [alerts.md](../../design-system/k8sselfhost/pages/alerts.md), [backups.md](../../design-system/k8sselfhost/pages/backups.md), [automation.md](../../design-system/k8sselfhost/pages/automation.md), [settings.md](../../design-system/k8sselfhost/pages/settings.md)
  - Governance API contracts: [api-contracts.md](../context/api-contracts.md)
  - From `T010`..`T012`: `/api/v1/alerts/*`, `/api/v1/incidents/*`, `/api/v1/backups/*`, `/api/v1/automation/*`, `/api/v1/settings*`, `/api/v1/workspaces/members*`, `/api/v1/audit`, `/api/v1/auth/{totp/*,api-keys*}`.
  - From `T013`: `api/client.ts`, `authStore`, `PageHeader`, `CompactSummaryStrip`, `UnderlineTabs`, `FilterToolbar`, `OperationalTable`, `StatusDot`, `SlideOverDrawer`, `StepUpTotpModal`.
- **Target Files (`<= 450` LOC/SFC, `< 500` LOC/TS)**:
  - `frontend-vue/src/api/{alerts,backups,automation,settings}.ts` (cursor pagination `limit <= 100`)
  - `frontend-vue/src/views/AlertsView.vue` + `frontend-vue/src/components/alerts/{IncidentsTab,AlertRulesTab,SloTab,IncidentDetailDrawer,AlertRuleModal}.vue`
  - `frontend-vue/src/views/BackupsView.vue` + `frontend-vue/src/components/backups/{SnapshotsTab,PoliciesTab,StorageTab,BackupPolicyDrawer,RestoreBackupModal}.vue`
  - `frontend-vue/src/views/AutomationView.vue` + `frontend-vue/src/components/automation/{PlaybookEditorDrawer,ExecutionOutputDrawer}.vue`
  - `frontend-vue/src/views/SettingsView.vue` + `frontend-vue/src/components/settings/{GeneralSecurityTab,TotpEnrollModal,RbacAccessTab,ChannelsTab,AuditLedgerTab,AuditDiffDrawer}.vue`
  - `frontend-vue/src/views/__tests__/governanceViews.spec.ts`
- **Produces**:

| Route | View & Sub-Tabs (`?tab=`) | Core Capabilities |
| :--- | :--- | :--- |
| `/alerts` | `AlertsView.vue` (`?tab=incidents\|rules\|slo`) | `open\|acknowledged\|resolved` incident triage, `window_secs` & `silenced_until` rules, honest SLO `--` state |
| `/backups` | `BackupsView.vue` (`?tab=snapshots\|policies\|storage`) | `backup_runs` ledger, `Verify` auditor trigger, `^env:[A-Z0-9_]+$` policies, Step-Up `RestoreBackupModal` |
| `/automation` | `AutomationView.vue` (`?tab=playbooks\|history`) | Closed typed `AgentCommand` `<select>` editor, `pre_approved` switch, `audit_events` metadata history |
| `/settings` | `SettingsView.vue` (`?tab=general\|access\|channels\|audit`) | `X25519` public key & TOTP enroll, RBAC members & API keys, masked Webhook/Telegram channels, read-only audit |

```ts
// Governance UI strict client-side validation & zero-leakage contracts (T015)
export const SECRET_REF_REGEX = /^env:[A-Z0-9_]+$/;
export const ALLOWED_PLAYBOOK_COMMANDS = [
  'restart_container',
  'scale_swarm_service',
  'run_backup',
  'inspect_host',
  'read_journal',
] as const; // NEVER includes open_host_pty, run_restore, drain_node, or shell script text

export interface RestoreSubmission {
  dry_run: boolean;
  secret_ref?: string;
  x25519_private_key: string; // Cleared in finally {}; NEVER stored in Pinia or localStorage
}
```

### Governance Screen Form & Overlay Matrix
| Screen | Tab (`?tab=`) | Key Overlay / Validation Invariant |
| :--- | :--- | :--- |
| `/alerts` | `incidents\|rules\|slo` | `resolved` incidents disable `Acknowledge`/`Resolve`; `AlertRuleModal` enforces `window_secs` (`15..=86400`); empty SLO shows `--` |
| `/backups` | `snapshots\|policies\|storage` | `BackupPolicyDrawer` rejects non-`env:*` refs; live restore chains `RestoreBackupModal` -> `StepUpTotpModal` (`admin`) |
| `/automation` | `playbooks\|history` | Closed `<select>` of `ALLOWED_PLAYBOOK_COMMANDS`; `?tab=history` reads `audit_events` metadata JSONB |
| `/settings` | `general\|access\|channels\|audit` | Masked channel secrets (`****abcd`) preserved on save; `409` `LAST ADMIN` inline alert; read-only `audit_events` |

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **`/alerts` (`AlertsView.vue`, `?tab=incidents|rules|slo`)**:
   - `?tab=incidents`: Status filters (`open|acknowledged|resolved`) & severity (`critical|warning|info`). Rows in `resolved` state disable `Acknowledge`/`Resolve` actions (`resolved` is terminal). `IncidentDetailDrawer` links directly to `/logs?node=...`.
   - `?tab=rules`: `AlertRuleModal` validates `window_secs` in `15..=86400` seconds, `operator`, `threshold`, optional `silenced_until`, and `Webhook` / `Telegram` channels.
   - `?tab=slo`: Renders `--` when `measured_samples === 0` rather than fake `100%`.
2. **`/backups` (`BackupsView.vue`, `?tab=snapshots|policies|storage`)**:
   - `?tab=snapshots`: Lists `backup_runs` (`queued|running|succeeded|failed`), polls running runs every `3s` (cleans interval in `onUnmounted`), copies `sha256_manifest`, triggers `Verify` (`POST .../verify`), and gates `Execute Restore` via `RestoreBackupModal` + **`StepUpTotpModal`** (`admin` only, transient `X25519` private key field cleared in `finally`/close and never saved in Pinia or `localStorage`).
   - `?tab=policies`: `BackupPolicyDrawer` supports `driver` (`postgres|volume_dir`), `dest_kind` (`s3_worm|local_nfs`), and validates `secret_ref` against `^env:[A-Z0-9_]+$` with explicit guidance never to paste raw passwords.
   - `?tab=storage`: Displays edge-node Write-Only S3 vs `control-plane` Read-Only S3 auditor verify posture + `x25519_public_key` fingerprint.
3. **`/automation` (`AutomationView.vue`, `?tab=playbooks|history`)**:
   - `PlaybookEditorDrawer` renders a closed `<select>` of compiled `AgentCommand` variants (`RestartContainer`, `ScaleSwarmService`, `RunBackup`, `InspectHost`, `ReadJournal`) with typed schema inputs — **zero arbitrary shell script textareas**, and excludes `OpenHostPty`/`RunRestore`/`DrainNode`.
   - `?tab=history` queries `audit_events` metadata JSONB and opens `ExecutionOutputDrawer`.
4. **`/settings` (`SettingsView.vue`, `?tab=general|access|channels|audit`)**:
   - Non-`admin` users accessing `/settings` redirect cleanly except personal TOTP enrollment (`TotpEnrollModal`).
   - `?tab=general`: Workspace defaults, `7d/90d/365d` retention display, `X25519` public key rotation (explicitly noting private key remains offline), and TOTP enroll/disable (`password + totp_code`).
   - `?tab=access`: `workspace_members` (`admin|operator|viewer`, handles `409` `LAST ADMIN` cleanly) + API keys (`GET/POST/DELETE /api/v1/auth/api-keys*`, displays created key once).
   - `?tab=channels`: Masked secret inputs (`****abcd` sent unchanged preserves server secret) + `Test Delivery`.
   - `?tab=audit`: Strictly read-only `audit_events` cursor table + `Step-Up Verified` filter + `AuditDiffDrawer` (zero edit/delete buttons).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Rendering free-form script textareas in `PlaybookEditorDrawer` or plaintext DSN/password inputs in `BackupPolicyDrawer`.
- Persisting `X25519` private keys in `localStorage`, `sessionStorage`, or Pinia state.
- Leaving polling timers active after navigating away from `/backups`, or rendering edit/delete controls in `?tab=audit`.
- Using `fs.readFileSync` source-regex assertions in `governanceViews.spec.ts` instead of mounted component tests.
- Any `.vue` SFC `> 450` lines or `scrollWidth > clientWidth` on `375x812` / `768x1024`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust\frontend-vue`:
```bash
npm run type-check && npm run build && npx vitest run src/views/__tests__/governanceViews.spec.ts
```

- [ ] TypeScript type-check and production Vite build exit `0`.
- [ ] Vitest verifies `AlertsView` `?tab=` sync, disabled actions on `resolved` incidents, and `--` empty SLO rendering.
- [ ] Vitest verifies `BackupsView` rejects non-`env:*` secret refs, triggers `Verify`, invokes `StepUpTotpModal` on live restore, and clears transient `X25519` private key memory on close.
- [ ] Vitest verifies `AutomationView` renders typed `AgentCommand` `<select>` without shell textareas, and `SettingsView` preserves masked channel secrets, handles `409` `LAST ADMIN`, and renders read-only `audit_events`.
- [ ] Every `.vue` SFC is `<= 450` lines and every `.ts` file `< 500` lines.
