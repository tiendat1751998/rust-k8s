# Product Specification — `k8sagents-rust`

> **Single Source of Truth** — Zero-SSH Self-Hosted Infrastructure Control Plane (`1–200` Nodes).
> **Canonical Counts (`main@34c417d`)**: `3` Crates (`2` binaries, zero-C `deny.toml`, `0` `zstd-sys` in `common` & non-dev `control-plane`) · `8` Core Backend Modules + Stage-1 `approvals`/`ha`/`aws`/`crypto`/`observability` · **`33` Logical PostgreSQL 16 Tables (`0001..0014` LIVE, `24` `FORCE`-RLS)** · `9` `/api/v1/*` Route Groups · `9` Frontend Routes (`/login` + `8` Sidebar Screens in **UI v4 *Obsidian & Porcelain 2026***).

---

## 1. Product Vision & Scope

`k8sagents-rust` is a lightweight, security-first self-hosted control plane for managing **`1–200` hybrid nodes** across **Bare-Metal Linux Hosts**, **Standalone Docker**, **Docker Swarm**, and **Kubernetes / AWS EKS** clusters—without opening inbound SSH or agent ports on any managed machine.

### Architectural Pillars
1. **3-Crate Pure-Rust 2024 Core (`2` Binaries, Zero-C `deny.toml`)**:
   - `crates/common`: Shared DTOs, ID newtypes, `TunnelFrame` multiplexed RPC (`tunnel.rs`, `FrameKind::LogArchiveManifest = 9`, `decode_rpc_response_or_rpc_error()`), compiled `AgentCommand`/`AgentResponse` enums, `backup_contracts.rs`, `docker_stacks.rs`, `k8s_relay.rs`, `log_archive.rs`, `devsecops.rs`, `pg_ha.rs`, `k8s_rescue.rs` (incl. `is_permanently_denied_systemd_unit` + `openssh*`), `InStreamRedactor`, `common::{s3,pki,ssrf}`.
   - `crates/control-plane` (`:8080`, optional `:8081` HA mesh / `:8443` mTLS, `--healthcheck`, `--migrate-only`): Axum API/WS server, 33-table PG16 store (`0001..0014`, 24 `FORCE RLS`, `ephemeral_tokens` `k8s_rescue_lease` CAS), native pure-Rust `Option<K8sClient>`, `LOG_ARCHIVE_S3_URI` archive engine, `OtelPgSink` (`otel_spans`), Cert Expiry Radar, Drift & Dual-Hash Rotation, PG HA Failover Workbench (`inventory/pg_ha.rs`), Bounded Async Incident RCA (`alerts/rca.rs`, `mpsc(128)` + `Semaphore(2)`), HMAC GitOps Webhooks + Telegram 4-Eyes (`automation/{gitops,telegram_bot}.rs`), K8s Node Rescue & Journal/Systemd orchestration (`inventory/k8s_rescue.rs`), embedded Vue 3 UI v4 SPA (`rust-embed`, `control-plane.exe` `19,013,120`B embedding `index-DwckqIkk.js` & `index-0Pis1sF5.css`).
   - `crates/k8s-agent` (`127.0.0.1:9100` loopback + `--healthcheck` + Outbound WSS/mTLS): Static `musl` binary (`< 20 MiB` RSS), `AGENT_TOKEN_FILE` `0600` hot rotation, host baseline capture (`baseline.rs`), `4 MiB` log slab + `50 GiB` `O(log N)` seek + `.gz`/`.zst` rotated reader + S3 cold shipper, K8s NAT relay (`k8s_relay.rs`), `bollard` Docker/Swarm/Compose stacks, 5-driver encrypted backups (`zstd` + `X25519` + `AES-256-GCM`), guarded shell-free `psql` PG HA inspect/promote (`pg_ha/{mod,dsn,psql}.rs`), `:6443`-independent K8s node rescue diagnostics (`k8s_rescue/{mod,findings,pki,inspect,remediate}.rs`, TOCTOU `.crt` scan, fail-closed `AGENT_ALLOWED_K8S_REMEDIATIONS=""`), and `openssh*` denylist sync.
2. **Zero-SSH Outbound Tunnel & mTLS PKI**: Outbound Keep-Alive WSS/TLS or ECDSA P-256 mTLS tunnel (`k8se_` enrollment, 50% TTL renewal, PG CRL) or `AGENT_TOKEN_FILE` hot rotation; audited `Container Exec WS`, `:6443`-independent K8s node rescue workbench, or triple-gated `Host PTY WS` (`AGENT_ENABLE_HOST_SHELL=false` default + `nodes.host_shell_approved` + `admin` + Step-Up).
3. **UI v4 *Obsidian & Porcelain 2026* (`7d55db2`..`34c417d`, `DEC-025`, `DEC-027`, `LES-018`, `LES-019`)**: Vercel × Linear Precision + Railway × OrbStack Cloud-Native built on `tailwindcss@^4.3.5` + `@nuxt/ui@^4.13.1` + `@tanstack/vue-table@^8.21.3` + `@iconify/vue@^5.0.5` + offline `@iconify-json/lucide@^1.2.163` (`stubNuxtUiRuntimeColorsPlugin` in `vite.config.ts`/`vitest.config.ts`, `build.assetsInlineLimit: 0`, zero runtime `<style>` for strict `style-src 'self'` CSP, zero AI purple/indigo, `0` raw hex/`rgba` outside `tokens.css`). Features Obsidian Dark (`#06070a`/`#0c0d11`/`#12141a`) + Porcelain Light (`#eef1f5`/`#ffffff`/`#0369a1` WCAG 2.2 AA), frameless `236px` sidebar + floating rounded `16px` `.app-main-column`, Bento `CompactSummaryStrip` (`icon`/`subtitle`/`ratio`/`ratioTone`/`sparkline`), `MetricBar.vue` (`--` on unmeasured), dot-grid `EmptyState.vue`, `52%/48%` `/login` with `Live Subsystem Posture`, floating rounded `.drawer-panel`, frosted `TopHud`/`MobileBottomBar` with `-webkit-backdrop-filter` before `backdrop-filter` for LightningCSS (`cssBackdropFilter.spec.ts`), `OnboardingChecklistCard` (`flex: 0 0 100%; order: 3` `<1024px`), Reka UI `z-[120]`/`z-[130]` portals below `--z-stepup: 140`, `CopyButton.vue`, `@fontsource-variable/{inter,jetbrains-mono}`, `uPlot`, persistent `@xterm/xterm` dock, `NotificationCenterPopover`, and scoped `.mobile-card-grid`.

---

## 2. Target User Personas & RBAC Mapping (`admin | operator | viewer`)

| Persona | Canonical Role | Fleet Size | Primary Goals & Workflows |
| :--- | :--- | :--- | :--- |
| **Solo Self-Hoster / Platform Owner** | `admin` | `1–15` nodes | Deploy single binary + PG16; enroll nodes; manage 5-driver encrypted backups; manage users, PG HA, K8s rescue remediations, and Host PTY. |
| **DevOps / SRE Lead** | `admin` | `15–200` nodes | Isolate PG16 RLS workspaces (`X-Workspace-Id` explicit); enforce TOTP 2FA, Step-Up & 4-Eyes (incl. Telegram callbacks); rotate tokens/API keys; manage PG HA standby promotion, GitOps webhooks, alert rules, playbooks (`systemd_op`), and audit exports. |
| **On-Call Engineer** | `operator` | `1–200` nodes | Triage incidents + trigger Async Incident RCA; inspect `:6443`-independent K8s node health & bounded host journals; inspect PG HA lag; check/accept drift baselines; inspect live `100 ms` logs; scale/restart/rollback K8s & Docker workloads; drain nodes; run Container Exec WS. |
| **Auditor / Read-Only Reviewer** | `viewer` | `1–200` nodes | Inspect overview telemetry, host health, `:6443`-independent K8s node rescue snapshots & journals, PG HA topology, drift status, cert expiry radar, workloads, logs/archives/traces, alerts/RCA reports, and backup ledger without mutation permissions. |

---

## 3. Canonical Zero-SSH Workflow

1. **Control Plane Boot**: Admin runs `--migrate-only` (`0001..0014`) against PG16, starts `control-plane :8080`, and signs in at `/login` (Argon2id + TOTP 2FA or PKCE OIDC SSO).
2. **Agent Enrollment**: `admin` issues a `15m` `k8se_` mTLS token or `k8sa_` token in `/hosts` and rolls out `k8s-agent` via `./deploy-agent.sh` or Helm DaemonSet.
3. **Outbound Connection**: `k8s-agent` binds only `127.0.0.1:9100` (`0` open edge ports), establishes outbound WSS/mTLS, streams telemetry/logs/baselines, handles `pg_ha` `psql` inspect/promote (`env:<KEY>`), and runs `:6443`-independent K8s node rescue diagnostics/remediations.
4. **Daily Operations**: Operators use `/` (`Overview`), `/hosts` (`Hosts`, `Clusters`, `Baseline Drift`, `PG HA`, `K8sNodeRescueDrawer`), `/workloads`, `/logs`, `/alerts` (incl. `IncidentRcaPanel` & Cert Radar), `/backups`, `/automation` (incl. `systemd_op` & GitOps Webhooks), and `/settings` (incl. Telegram 4-Eyes binding).
5. **Step-Up & 4-Eyes Privilege Gate (`LES-012`)**: High-risk mutations—incl. Backup Restore/Rollback, Host Drain/Delete/Enroll/PTY, Drift Accept, Token/API-Key Rotation, Docker Bind-Mount/Prune/Registry, K8s `kube-system` Apply & Helm Rollback/Uninstall, **PG HA Create/Update/Delete/Promote (`ACTION_PG_PROMOTE`)**, **GitOps Create/Sync (`ACTION_GITOPS_SYNC`)**, **Telegram Cross-Member Bind (`ACTION_MEMBER_BIND_TELEGRAM`)**, **Systemd `start`/`restart`/`stop` (`ACTION_HOST_SYSTEMD_STOP`)**, and **K8s Node Rescue Remediations (`ACTION_K8S_RESCUE_REMEDIATE`)**—enforce fresh `30s` TOTP Step-Up (+ 4-Eyes `change_requests`) and HMAC hash-chained auditing.

---

## 4. Canonical 9 Frontend Routes & Acceptance Criteria (UI v4 *Obsidian & Porcelain 2026*)

| # | Route | Group | Core Acceptance Criteria |
| :--- | :--- | :--- | :--- |
| 1 | `/login` | Public | `52%/48%` architectural split (`lg:grid-cols-[52%_48%]`) w/ `--bg-dot-grid` + `--bg-hero-glow` showcase, `Live Subsystem Posture` (`/healthz · /readyz`), `2×2` capability pills, elevated auth card (`Argon2id` + TOTP/Recovery MFA + browser `303` OIDC SSO `?mode=browser\|json`, `#oidc_mfa=`/`#oidc_enroll=`). |
| 2 | `/` | Operations | `OnboardingChecklistCard`, Metric Ledger `CompactSummaryStrip`, single-legend `uPlot` `SaturationTrendsCanvas`, sorted host table (`--` for offline), `NodeDiagnosticsDrawer`. |
| 3 | `/hosts` | Operations | `?tab=hosts\|clusters\|drift\|pg-ha`; enrollment & `RotateHostTokenModal`; `ConfigDriftTab` + `DriftDiffDrawer`; `ClusterModal`; `PgHaTab` + `PgHaClusterModal` + `PromotePgStandbyModal`; `HostDetailDrawer` + `K8sNodeRescueDrawer` (services/ports/swap/disk/pods/PKI/journals & `systemd` inspect) + `K8sRemediateModal` (allowlist hints, Step-Up + 4-Eyes); persistent `TerminalBottomDock` PTY. |
| 4 | `/workloads` | Operations | 4 sections (`Workloads` [`Resources`, `Helm`, `Topology`, `RBAC`], `Compose Stacks`, `Volumes & Networks`, `Images & Registries`) + Exec WS + Pod SSE logs. |
| 5 | `/logs` | Operations | 3 tabs: `Live & History` (`100ms` WS + `50 GiB` seek + `.gz`/`.zst`), `Cold Archives (S3)` (`LogArchivesTab` + `LogArchiveQueryDrawer`), `OTel Traces` (`TraceWaterfallTab` + `TraceWaterfallDrawer`). |
| 6 | `/alerts` | Governance | Flattened 4-tab layout `?tab=incidents\|rules\|slo\|certs`: Master-Detail incidents + **`IncidentRcaPanel`** (trigger/poll async RCA, scrubbed timeline, evidence, remediation steps), threshold rules, SLOs, and **Certificate Radar**. |
| 7 | `/backups` | Governance | `?tab=snapshots\|policies\|storage`: 5 drivers, Host/Docker exec, `202` progress drawer, GFS `'archived'`, 3-layer `RestoreBackupModal` (`pre_restore`/rollback), `StorageTab`. |
| 8 | `/automation` | Governance | `?tab=playbooks\|history\|gitops`: `PlaybookEditorDrawer` (incl. `systemd_op` forbidding `stop` & denylist), `ExecutionOutputDrawer`, and **`GitOpsWebhooksTab`** + `CreateGitOpsWebhookModal` (HMAC secret copy-once & 4-Eyes sync execute). |
| 9 | `/settings` | Governance | Unified 4-tab `?tab=general\|access\|channels\|audit` (`?tab=rbac` redirects to `access`): 12 Tier-3 policy fields, TOTP 2FA, X25519 pubkey, RBAC + `RotateApiKeyModal` + **`BindTelegramUidModal`** (Telegram 4-Eyes binding), channels, `audit_events` ledger. |

---

## 5. Locked 3-Stage Roadmap (`Stage 1–3 M7 + UI v4 Obsidian & Porcelain 2026 COMPLETE` · `5-GATE LIVE E2E PASS (2026-12-07)`)

- **Stage 1 & Stage 2 (`f67f036`, `5de03bd`)**: COMPLETE (`0001..0008`, `24` tables, UI v2, `54/54` Live E2E PASS).
- **Stage 3 `M1–M5` (`0cb7453`..`e3e0328`)**: COMPLETE (`0009..0013`, `30` tables, `21` `FORCE`-RLS, `391/391` PG16 Rust, `81/81` Vitest, `54/54` Live E2E PASS).
- **Stage 3 `M6` (`bcfca99`, `7b81bea`, `1b4bc08`, `d2af902`, `0014`)**: COMPLETE — `33` tables / `24` `FORCE`-RLS (`pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`, `workspace_members.telegram_user_id`), `k8s-agent` `pg_ha` `psql` inspect/promote, bounded async RCA, HMAC GitOps & Telegram 4-Eyes, `0` new Cargo crates.
- **UI v3 (*Hybrid Precision Ops*, `9123791`, `1b4bc08`, `d2af902`)**: COMPLETE — Tailwind v4 + `@nuxt/ui@4.13.1` + `@tanstack/vue-table@8` + offline Lucide + `stubNuxtUiRuntimeColorsPlugin` (CSP `style-src 'self'`) + static `--ui-*` tokens across all 9 routes.
- **Stage 3 `M7` & Wave 5.2 (`37a8644`, `ccffc73`, `456aa68`, `7fd83ce`)**: COMPLETE — Zero-SSH K8s Node & Kubelet Rescue Workbench + `PlaybookCommand::SystemdOp` + `ephemeral_tokens` CAS lease (`k8s_rescue_lease`) + fail-closed `AGENT_ALLOWED_K8S_REMEDIATIONS=""` (`0` migrations, `0` new crates). `73` Rust+PG16 suites `425/425` PASSED, `17/17` Vitest `107/107` PASS, `--release` `18,966,528`B, Wave 5.2 `5-GATE LIVE E2E PASS` (`20/20` PNGs in [`docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/`](../../docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/)).
- **UI v4 (*Obsidian & Porcelain 2026* — Waves A `7d55db2`, B2 `0d8dddd`, B1 `0943587`, C `139e73a`, C2 `dfc7254`, QA `34c417d`)**: **`5-GATE LIVE E2E PASS (2026-12-07)`** — `21/21` Vitest suites (`124/124` PASS, incl. real `vite.build` `cssBackdropFilter.spec.ts`), `0` raw hex/rgba outside `tokens.css`, `0` AI purple/indigo, `0` runtime `<style>`, `--release` `control-plane.exe` (`19,013,120`B embedding `index-DwckqIkk.js` & `index-0Pis1sF5.css`) verified live against `:8080` + PG16 (`10.10.10.133:5432`) + `k8s-agent.exe` across `9/9` routes & all M6/M7 subtabs, `1440x900`/`768x1024`/`375x812` Dark & Light, `F5` reload persistence, standard `backdrop-filter` via `getComputedStyle`, `0` console/4xx/5xx/overflow errors, final reset `1440x900x1`, and `20/20` PNGs in [`docs/qa-evidence/2026-12-07/ui-v4-obsidian-porcelain-2026/`](../../docs/qa-evidence/2026-12-07/ui-v4-obsidian-porcelain-2026/).
