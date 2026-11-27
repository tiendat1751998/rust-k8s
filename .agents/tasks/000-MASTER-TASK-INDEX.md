# Master Task Index — `k8sagents-rust`

> **Single Source of Truth Roadmap**: Decomposes `k8sagents-rust` across **Phase 1 Core (`T001`–`T016`, `16/16 DONE`)**, **Phase 2.1 Enterprise Backup & Safe-Recovery Upgrade (`T017`–`T022`, `Wave 6A`–`6F`)**, and **Phases 2.2–2.5 Upcoming Epics**, preserving **3 Rust 2024 crates (2 binaries)**, **8 backend domain modules**, **14 PostgreSQL 16 core tables**, **9 `/api/v1/*` route groups + 3 probes**, and **9 Vue 3 routes**.

## 1. Topological Execution Waves (`<= 3` Concurrent Coders)

| Wave | Task IDs | Concurrency | Gate / Exit Criteria |
| :--- | :--- | :--- | :--- |
| **Wave 0** (`DONE`) | [T001](./done/001-cargo-workspace-and-common-contracts.md) | 1 (`rust-backend-coder`) | Workspace compiles; `crates/common` DTOs, `TunnelFrame`, `AgentCommand`, `InStreamRedactor` tested. |
| **Wave 1** (`DONE`) | [T002](./done/002-postgres16-migrations-rls-and-partitions.md), [T003](./done/003-control-plane-http-kernel-and-probes.md) | 2 (`database-engineer`, `rust-backend-coder`) | 14 PG16 tables + RLS (`app_user` `NOBYPASSRLS`) + `db::record_audit_event`; `/healthz`, `/readyz` (`10s` loop), `AppError` green. |
| **Wave 2** (`DONE`) | [T004](./done/004-auth-argon2id-jwt-totp-stepup-and-rbac.md), [T013](./done/013-vue3-shell-tokens-primitives-and-login.md) | 2 (`rust-backend-coder`, `frontend-coder`) | Argon2id + JWT/refresh reuse detection + TOTP `30s` Step-Up; Vue 3 shell + `tokens.css` + `/login`. |
| **Wave 3** (`DONE`) | [T005](./done/005-agent-outbound-tunnel-and-node-registry.md) | 1 (`rust-backend-coder`) | Agent WSS tunnel (`127.0.0.1:9100`, `CONTROL_PLANE_URL`/`AGENT_AUTH_TOKEN`) & `nodes` registry ready. |
| **Wave 4A** (`DONE`) | [T006](./done/006-telemetry-proc-watch-unnest-and-rollup.md), [T007](./done/007-logs-4mib-slab-memchr-and-ws-batching.md), [T008](./done/008-zero-ssh-host-ops-docker-swarm-and-pty.md) | 3 (`rust-backend-coder` x3, disjoint files) | `15s` `/proc` + `UNNEST` + `1m` rollup; `4 MiB` `memchr` log ring + `100ms` WS; Docker/Swarm adapter + triple-gated PTY. |
| **Wave 4B** (`DONE`) | [T009](./done/009-kubernetes-clusters-and-workloads-ops.md), [T010](./done/010-alerts-hysteresis-incidents-and-notifiers.md), [T011](./done/011-backups-x25519-streaming-verify-and-restore.md) | 3 (`rust-backend-coder` x3, disjoint files) | LAN `:6443` `kube-rs` + unified `/hosts/{id}/drain`; `alerts` hysteresis + notifiers; `X25519` backups + auditor verify + restore. |
| **Wave 4C** (`DONE`) | [T012](./done/012-automation-playbooks-settings-and-audit.md) | 1 (`rust-backend-coder`) | Typed `automation` playbooks, masked settings, `/api/v1/workspaces/members*`, read-only `/api/v1/audit`. |
| **Wave 5A** (`DONE`) | [T014](./done/014-vue3-operations-views-overview-hosts-workloads-logs.md), [T015](./done/015-vue3-governance-views-alerts-backups-automation-settings.md) | 2 (`frontend-coder` x2) | All 8 operational screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`). |
| **Wave 5B** (`DONE`) | [T016](./done/016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md) | 1 (`devops` + `rust-backend-coder` + `qa-test-engineer`) | `rust-embed` SPA in `:8080`, static `musl` `./deploy-agent.sh`, `systemd`/Docker stack & QA evidence. |

## 2. Dependency DAG

```mermaid
flowchart TD
  T001["T001: Cargo Workspace & Common"] --> T002["T002: PG16 Migrations & RLS"]
  T001 --> T003["T003: HTTP Kernel & Probes"]
  T002 --> T004["T004: Auth, TOTP & RBAC"]
  T003 --> T004
  T003 --> T013["T013: Vue 3 Shell & /login"]
  T004 --> T013
  T004 --> T005["T005: Agent WSS Tunnel & Nodes"]
  T005 --> T006["T006: Telemetry UNNEST & Rollup"]
  T005 --> T007["T007: Logs 4MiB Slab & WS"]
  T005 --> T008["T008: Docker/Swarm & Host PTY"]
  T005 --> T009["T009: K8s Clusters & Unified Drain"]
  T008 --> T009
  T006 --> T010["T010: Alerts & Incidents"]
  T005 --> T011["T011: X25519 Backups & Restore"]
  T005 --> T012["T012: Playbooks, Settings & Audit"]
  T010 --> T012
  T011 --> T012
  T013 --> T014["T014: Ops UI (/,/hosts,/workloads,/logs)"]
  T006 --> T014
  T007 --> T014
  T008 --> T014
  T009 --> T014
  T013 --> T015["T015: Gov UI (/alerts,/backups,/auto,/settings)"]
  T010 --> T015
  T011 --> T015
  T012 --> T015
  T014 --> T016["T016: rust-embed, musl & 5-Gate E2E"]
  T015 --> T016
```

## 3. Complete Target File Tree (1 Cohesive Subject/File; `<= 1,600` prod, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests)

```text
k8sagents-rust/
├── Cargo.toml, Cargo.lock, Dockerfile, docker-compose.yml, deploy-agent.sh, .env.example
├── deploy/
│   ├── postgres/init-roles.sh                     # k8sagents_migrator + app_user NOBYPASSRLS
│   └── systemd/{k8s-control-plane,k8s-agent}.service
├── crates/
│   ├── common/src/{lib,ids,error,tunnel,redactor,s3}.rs
│   ├── control-plane/
│   │   ├── migrations/0001_identity_and_rbac.sql .. 0005_audit_and_rls.sql
│   │   ├── src/{main,lib,db,error,spa}.rs
│   │   ├── src/config/{mod,parsers,sections,tests}.rs
│   │   ├── src/http/{mod,probes,middleware}.rs
│   │   ├── src/auth/{mod,password,jwt,totp,rbac,handlers,profile,refresh,totp_handlers,api_keys}.rs
│   │   ├── src/inventory/{mod,tunnel_hub,tokens,hosts,clusters,pty_proxy}.rs
│   │   ├── src/workloads/{mod,docker,k8s,k8s_streams}.rs
│   │   ├── src/telemetry/{mod,ingest,rollup,handlers}.rs
│   │   ├── src/logs/{mod,query,ws_stream}.rs
│   │   ├── src/alerts/{mod,rules,evaluator,incidents,notifiers,slo,ssrf}.rs
│   │   ├── src/backups/{mod,policies,scheduler,runs,verify,restore,s3_auditor,s3_sigv4}.rs
│   │   └── src/automation/{mod,playbooks,runner,settings,members,audit,channel_test}.rs
│   └── k8s-agent/
│       └── src/{lib,main,health,host_ops,docker_ops,docker_unix,docker_swarm_unix,telemetry_proc,logs_ring,logs_coalesce,pty_session}.rs
│       └── src/{config/{mod,parsers,tests},dispatcher/{mod,backoff,backup_exec,stream_registry},tunnel_client/{mod,io},logs_query/{mod,scanner},logs_watcher/{mod,tail},backup/{mod,codec,crypto_stream,pg_driver,s3_writer,secrets,sigv4,tar_guard,volume_tar}}.rs
└── frontend-vue/src/
    ├── {main.ts,App.vue,style.css,router/index.ts,composables/useLogStream.ts}
    ├── api/{client,telemetry,hosts,workloads,logs,alerts,backups,automation,settings}.ts
    ├── stores/{authStore,appStore}.ts
    ├── assets/css/{tokens,base,primitives,shell}.css
    ├── components/layout/{AppShell,AppSidebar,TopHud,GlobalContextSelector,CommandPaletteModal,MobileBottomBar}.vue
    ├── components/common/{PageHeader,CompactSummaryStrip,UnderlineTabs,FilterToolbar,OperationalTable,StatusDot,SlideOverDrawer,StepUpTotpModal,BaseIcon}.vue
    ├── components/{overview,hosts,workloads,logs,alerts,backups,automation,settings}/*.vue  # incl. logs/VirtualWindow.vue
    └── views/{LoginView,OverviewView,HostsView,WorkloadsView,LogsView,AlertsView,BackupsView,AutomationView,SettingsView}.vue
```

## 4. 100% Architectural Traceability Matrix

### 14 PostgreSQL 16 Core Tables (`T002` DDL + Owning Domain Tasks)

| Table(s) | Scope / Partitioning | DDL & RLS | Runtime Owner |
| :--- | :--- | :--- | :--- |
| `workspaces`, `users`, `workspace_members`, `auth_sessions` | Global identity & RBAC (`users.is_superadmin`, `recovery_codes_hash` JSONB, `totp_last_step`) | `T002` | `T004`, `T012` |
| `clusters`, `nodes` | RLS (`app.workspace_id`) | `T002` | `T005`, `T008`, `T009` |
| `node_metrics_raw` (7d daily), `node_metrics_1m` (90d monthly) | RLS + Declarative Range Partition (`DROP TABLE`) | `T002` | `T006` |
| `alert_rules`, `incidents` | RLS (`window_secs`, `open`/`acknowledged`/`resolved`) | `T002` | `T010` |
| `backup_policies`, `backup_runs` | RLS (`SKIP LOCKED`, `trigger_kind` incl. `verify`) | `T002` | `T011` |
| `automation_playbooks`, `audit_events` (365d monthly append-only) | RLS + `REVOKE UPDATE, DELETE, TRUNCATE` (`app_user`); shared `db::record_audit_event` (`T002`) | `T002` | `T002` helper, `T004..T012` writers, `T012` read API |

### 9 `/api/v1/*` Groups + Probes & 9 Frontend Routes

| Backend Module / Group | Endpoints | Task | UI Route(s) | UI Task |
| :--- | :--- | :--- | :--- | :--- |
| Kernel Probes | `/healthz`, `/readyz`, `/metrics` | `T003` | App Shell + `/login` | `T013` |
| `auth` (Group 1) | `/api/v1/auth/*` (`login`, `mfa`, `refresh`, `totp`, `step-up`, `ws-ticket`, `api-keys`) | `T004` | `/login` | `T013` |
| `inventory` (Groups 2 & 3) | `/api/v1/agents/*`, `/api/v1/hosts/*`, `/api/v1/clusters/*` (unified `POST /api/v1/hosts/{id}/drain` mounted in `T009` delegating Swarm drain to `T008`; `/pty` in `T008`) | `T005`, `T008`, `T009` | `/hosts` | `T014` |
| `workloads` (Group 4) | `/api/v1/workloads/*` (K8s `:6443` in `T009` + Docker/Swarm `bollard` in `T008`) | `T008`, `T009` | `/workloads` | `T014` |
| `telemetry` (Group 5) | `/api/v1/metrics/{overview,nodes/{id}}` | `T006` | `/`, `/hosts` | `T014` |
| `logs` (Group 6) | `/api/v1/logs/{query,histogram,stream}` (`ws-ticket` `WsScope::Logs`) | `T007` | `/logs` | `T014` |
| `alerts` (Group 7) | `/api/v1/alerts/{rules,slos}`, `/api/v1/incidents/*` | `T010` | `/alerts` | `T015` |
| `backups` (Group 8) | `/api/v1/backups/{policies,runs}` (`verify`, `restore`) | `T011` | `/backups` | `T015` |
| `automation` (Group 9) | `/api/v1/automation/playbooks/*`, `/api/v1/settings/*`, `/api/v1/workspaces/members*` (`automation/members.rs`), `/api/v1/audit` | `T012` | `/automation`, `/settings` | `T015` |
| Packaging & E2E | `rust-embed` SPA (`:8080`), static `musl` binary, `./deploy-agent.sh` | `T016` | All 9 routes (`3` viewports, Dark/Light) | `T016` |

## 5. Task Lifecycle & Definition of Done Rules

1. **Lifecycle**: `PENDING` -> `IN_PROGRESS` (on branch `feat/T0XX-...`) -> `COMPLETED` (move task file to [`.agents/tasks/done/`](./done/.gitkeep) and delete merged branch + `git worktree prune`).
2. **Routing**: Rust tasks route exclusively to `rust-backend-coder`; PostgreSQL DDL to `database-engineer`/`rust-backend-coder`; UI to `frontend-coder`; packaging to `devops`; E2E to `qa-test-engineer`.
3. **Mandatory Gate**: Every Rust PR passes `cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features` with zero panics, zero mock theater, and single-subject cohesion (zero multi-struct/`utils` grab-bag files at ANY line count; single cohesive modules up to ~`1,500` prod lines welcome; emergency ceilings `<= 1,600` prod `.rs`/`.ts` excl. inline tests, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests; no `foo_part2` splits). Production `--release` binaries MUST compile without `test-support`.

### Task Catalog (`001`–`016` — All `16/16` Completed & Archived in `done/`)

1. [001-cargo-workspace-and-common-contracts.md](./done/001-cargo-workspace-and-common-contracts.md)
2. [002-postgres16-migrations-rls-and-partitions.md](./done/002-postgres16-migrations-rls-and-partitions.md)
3. [003-control-plane-http-kernel-and-probes.md](./done/003-control-plane-http-kernel-and-probes.md)
4. [004-auth-argon2id-jwt-totp-stepup-and-rbac.md](./done/004-auth-argon2id-jwt-totp-stepup-and-rbac.md)
5. [005-agent-outbound-tunnel-and-node-registry.md](./done/005-agent-outbound-tunnel-and-node-registry.md)
6. [006-telemetry-proc-watch-unnest-and-rollup.md](./done/006-telemetry-proc-watch-unnest-and-rollup.md)
7. [007-logs-4mib-slab-memchr-and-ws-batching.md](./done/007-logs-4mib-slab-memchr-and-ws-batching.md)
8. [008-zero-ssh-host-ops-docker-swarm-and-pty.md](./done/008-zero-ssh-host-ops-docker-swarm-and-pty.md)
9. [009-kubernetes-clusters-and-workloads-ops.md](./done/009-kubernetes-clusters-and-workloads-ops.md)
10. [010-alerts-hysteresis-incidents-and-notifiers.md](./done/010-alerts-hysteresis-incidents-and-notifiers.md)
11. [011-backups-x25519-streaming-verify-and-restore.md](./done/011-backups-x25519-streaming-verify-and-restore.md)
12. [012-automation-playbooks-settings-and-audit.md](./done/012-automation-playbooks-settings-and-audit.md)
13. [013-vue3-shell-tokens-primitives-and-login.md](./done/013-vue3-shell-tokens-primitives-and-login.md)
14. [014-vue3-operations-views-overview-hosts-workloads-logs.md](./done/014-vue3-operations-views-overview-hosts-workloads-logs.md)
15. [015-vue3-governance-views-alerts-backups-automation-settings.md](./done/015-vue3-governance-views-alerts-backups-automation-settings.md)
16. [016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md](./done/016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md)

---

## 6. Phase 2.1 — Enterprise Multi-DB Backups & Safe-Recovery (`Wave 6A`–`6F`: `T017`–`T022`)

| Wave | Task IDs | Concurrency | Gate / Exit Criteria |
| :--- | :--- | :--- | :--- |
| **Wave 6A** (`PENDING`) | [T017](./017-phase2-1-common-contracts-and-migration-0006.md) | 1 (`rust-backend-coder` + `database-engineer`) | Migration `0006` (14 PG16 tables preserved); `BackupDriver` (5 drivers), `FrameKind::BackupProgress = 8`, `BackupDriverOptions`, `RetentionPolicySpec`, and workspace match-arm compatibility tested (`cargo test --workspace --all-targets --all-features`). |
| **Wave 6B** (`PENDING`) | [T018](./018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md) | 1 (`rust-backend-coder`) | `exec_transport` (Host + `#[cfg(unix)]` `bollard` Docker) + `#[cfg(unix)]` `rustix::fs::statvfs` disk guard (`temp_dir` / `dest_uri`) + throttling + `pg_driver`/`volume_tar` atomic swap (`T018`). |
| **Wave 6C** (`PENDING`) | [T019](./019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md) | 1 (`rust-backend-coder`, depends on `T018`) | `mysql`/`mongodb`/`valkey` CRC-64/Jones & AOF stop-swap auto-rollback drivers layered on `T018` (`#[cfg(unix)]` `bollard` upload/exec + `MONGODB_URI` stdin JS for `mongosh`, zero `backup/mod.rs` parallel conflict). |
| **Wave 6D** (`PENDING`) | [T020](./020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md) | 1 (`rust-backend-coder`) | `202 Accepted` async jobs, `BackupProgress` + `scheduler.rs` unified `timeout_secs` lease, Cross-Node/Clone/`pre_restore`/`/rollback`, `s3_sigv4` `clamp(1, 3600)`, `auto_verify`, GFS retention, `/storage/summary`, failure incident alerts (`rule_id: None`) + `NotifierClient::dispatch_pending` + auto-resolve. |
| **Wave 6E** (`PENDING`) | [T021](./021-phase2-1-vue3-enterprise-backups-console.md) | 1 (`frontend-coder`) | `/backups` 5-driver policy drawer + Phase-1 copy update, `2000ms` live progress + `BackupJobLogDrawer`, 3-layer `RestoreBackupModal` (`mode: 'restore' | 'rollback'`) + `rollbackBackupRun()`, `StorageTab` summary (cohesive SFCs `<= 800` LOC). |
| **Wave 6F** (`PENDING`) | [T022](./022-phase2-1-live-pg16-and-5gate-e2e.md) | 1 (`rust-backend-coder` + `qa-test-engineer`) | Live `10.10.10.133:5432/k8sagents` migration `0006`, 5-driver/CRC-64/Valkey-rollback integration suites, and 5-Gate `chrome-devtools-mcp` E2E (`1440x900`, `768x1024`, `375x812` Dark/Light). |

### Phase 2.1 Dependency DAG

```mermaid
flowchart TD
  T011["T011 (DONE): Phase 1 Backups"] --> T017["T017: Common Contracts & Migration 0006"]
  T017 --> T018["T018: Exec Transport, statvfs Guard & PG/Volume"]
  T017 --> T019["T019: MySQL, MongoDB & Valkey CRC-64/AOF"]
  T018 --> T019
  T017 --> T020["T020: Control-Plane 202, Rollback, GFS & Alerts"]
  T018 --> T020
  T019 --> T020
  T020 --> T021["T021: Vue 3 /backups 5-Driver & 3-Layer Restore"]
  T020 --> T022["T022: Live PG16 & 5-Gate E2E"]
  T021 --> T022
```

### Phase 2.1 Task Catalog (`017`–`022`)

17. [017-phase2-1-common-contracts-and-migration-0006.md](./017-phase2-1-common-contracts-and-migration-0006.md)
18. [018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md](./018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md)
19. [019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md](./019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md)
20. [020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md](./020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md)
21. [021-phase2-1-vue3-enterprise-backups-console.md](./021-phase2-1-vue3-enterprise-backups-console.md)
22. [022-phase2-1-live-pg16-and-5gate-e2e.md](./022-phase2-1-live-pg16-and-5gate-e2e.md)

---

## 7. Master Roadmap: Phase 2.2–2.5 Upcoming Epics

| Phase | Epic Title | Scope & Core Engineering Objectives | Prerequisite |
| :--- | :--- | :--- | :--- |
| **Phase 2.2** | **Multi-Path & `50 GB` `O(log N)` Logs + S3 Cold Archive** | Multi-path host/container log tails, indexed `50 GB` rotated `zstd` log segments with `O(log N)` timestamp binary seek (`memchr`), and optional S3 `.zst` cold log archival (`> 200` nodes). | Phase 2.1 (`T022`) |
| **Phase 2.3** | **Live `10.10.10.133` Production Rollout & DB Replication HA** | Canonical `./deploy-agent.sh` static `musl` fleet verification on `10.10.10.133` & edge Linux nodes, plus PostgreSQL streaming replication health/lag telemetry and operator-gated promotion/failover orchestration. | Phase 2.1 (`T022`) |
| **Phase 2.4** | **DevSecOps Cert Expiry, Config Drift & Token Rotation** | Automated TLS/X.509 certificate expiry radar, cluster/host config & manifest drift detection (`clusters` / `nodes`), and zero-downtime `AGENT_AUTH_TOKEN` + scoped API key rotation workflows. | Phase 2.3 |
| **Phase 2.5** | **K8s NAT Relay, Helm v3 & Async Incident RCA** | K8s-over-Tunnel relay for NATted clusters without direct LAN `:6443`, Helm v3 Release UI/API under `/workloads`, and async LLM Incident RCA + interactive Telegram/GitOps approval workflows. | Phase 2.4 |
