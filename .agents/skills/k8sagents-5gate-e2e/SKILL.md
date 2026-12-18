---
name: k8sagents-5gate-e2e
description: >-
  Use when verifying UI or full-stack changes in k8sagents-rust via the
  mandatory 5-Gate Zero-Theater live browser E2E sweep against control-plane
  :8080 and PostgreSQL 16.
---

# `k8sagents-rust` 5-Gate Zero-Theater Live E2E

Verify UI and full-stack changes against live `control-plane` on `:8080` +
PostgreSQL 16 via `chrome-devtools-mcp`. Never use scratch mock API servers or
static `fs.readFileSync` source-regex theater.

## 1. Authentication & Security Hygiene

- Sign in interactively at `/login` using runtime credentials (`<ADMIN_EMAIL>`,
  `<ADMIN_PASSWORD>`, `<TOTP_CODE>`).
- Never embed raw passwords, tokens, private keys, or inline DSNs in scripts,
  rules, or artifacts (use `${VAR}` / `<PLACEHOLDER>` only).

## 2. Gate 1 & 2 — 100% Route & Sub-Tab Sweep

Visit all **14 canonical routes** (`/login` + **13 operational screens** across **3 sidebar groups**) and sub-tabs with `0` unexpected HTTP `4xx/5xx`,
`0` uncaught JS console errors, `0` CSP violations (`font-src 'self'`), and
`scrollWidth <= clientWidth`:

- `/login` (public split-screen sign-in)
- **Operations**:
  - `/` (Fleet Overview)
  - `/hosts` (`Nodes`, `Clusters & PG HA` `?tab=clusters`, `Security, Certificates & Drift` `?tab=drift` + 6-tab Split-Pane `NodeCockpitDrawer` & `K8s Node Rescue` drawer)
  - `/workloads` (`K8s Resources`, `Docker & Compose`, `Swarm`, `Registries & Helm`)
  - `/networking` (`Ingress & Domain Traffic`, `Nginx Vhosts & TLS`, `Mesh Connectivity Probe`, `Host Firewalls & Sockets`)
  - `/logs` (`Live & History`, `Cold Archives (S3)` `?tab=archives`, `OTel Traces` `?tab=traces`)
  - `/alerts` (`Incidents` + `Incident RCA` panel, `Alert Rules` `?tab=rules`, `SLOs & Uptime` `?tab=slo`, `Certificate Radar` `?tab=certs`)
- **DevOps & Delivery**:
  - `/cicd` (`Release Pipelines`, `Private Registries` [Zero-SSH `node_local` & workspace Registry v2], `Release Traceability`)
  - `/github` (`Providers`, `Repositories`, `Pull Requests`, `Webhook Deliveries`, `Deploy Traceability`)
  - `/databases` (`Studio Workbench` [PG16 SQL/`EXPLAIN`/`pg_locks`/live `pg_stat_activity` + `db_stats` KPI strip & Redis 8 6-Type Studio], `Saved Connections`, `PG HA Replication`)
  - `/backups` (`Snapshots`, `Policies` `?tab=policies`, `Storage` `?tab=storage`; `/backups?tab=db-ops` redirects cleanly to `/databases` when permitted)
  - `/automation` (`Playbooks`, `Execution History` `?tab=history`, `GitOps Webhooks` `?tab=gitops`, `Script Runner`, `Git Deploy Apps`, `Schedule Matrix`, `Fleet SysOps` `?tab=fleet-sysops`)
- **DevSecOps & Governance**:
  - `/security` (`CIS & Posture`, `Intrusion Radar & IP Banlist`, `FIM & Config Drift`, `K8s PSS & RBAC`)
  - `/settings` (`General & Security`, `Users & RBAC` `?tab=access`, `Notification Channels` `?tab=channels`, `Audit Ledger` `?tab=audit`)

## 3. Gate 3 — Stateful Mutation + `F5` Reload Persistence

1. Exercise relevant write flows (`Create` / `Update` / `Toggle` / `Resolve` / `Delete`).
2. Perform a full browser `F5` hard reload and assert mutated state persists from
   PostgreSQL 16 with session continuity intact.
3. On Step-Up / 4-Eyes operations, verify `<StepUpTotpModal>` (`--z-stepup: 140`)
   renders cleanly above modals (`--z-modal: 100`) and drawers (`--z-drawer: 40`).

## 4. Gate 4 — Desktop + Responsive Dual-Theme Matrix & Final Reset

Capture unblurred screenshots across Desktop FHD, 2K QHD Widescreen, Tablet, and
Mobile and verify
`document.documentElement.scrollWidth <= document.documentElement.clientWidth`:

- `1920x1080` (Desktop Full HD 16:9 Baseline) — Dark Mode (`:root`) & Light Mode (`[data-theme="light"]`)
- `2560x1440` (2K QHD 16:9 Widescreen overflow/layout check) — fluid `.view-container`, `1180px` `.config-container`, & dual-theme parity
- `768x1024` (Tablet) — Dark Mode & Light Mode
- `375x812` (Mobile) — Dark Mode & Light Mode

**Mandatory Final Reset**: Restore emulation to Desktop Full HD `1920x1080` with
`isMobile: false` and `deviceScaleFactor: 1` as the last browser step.

## 5. Gate 5 — PNG Staging, Main-Thread Inspection & Chat Proof

1. Save screenshots strictly under `docs/qa-evidence/<YYYY-MM-DD>/<task>/`
   (never leave loose `.png` files in repo root, `frontend-vue/`, or `.agents/`).
2. Copy proof PNGs into `<artifactDir>` (`<appDataDir>/brain/<conversation-id>/`).
3. Main-thread orchestrator MUST inspect every proof PNG via `read_file` before
   sign-off and embed `![caption](...)` + `[filename](file:///...)` inline in the
   final chat summary.
