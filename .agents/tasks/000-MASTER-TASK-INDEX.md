# Master Task Index — `k8sagents-rust`

> **Single Source of Truth Roadmap**: Tracks **`k8sagents-rust`** across **Phase 1 Core (`T001`–`T016`, `16/16 DONE`)**, **Stage 1 AWS Multi-AZ HA, Zero-Trust & `ADR-010` (`Waves 1.1–1.6`, `0006..0008`, `f67f036`, `COMPLETE`)**, **Stage 2 Enterprise UI/UX v2 Overhaul (`5de03bd`, `DEC-016`, `COMPLETE`)**, **Stage 3 `M1` (`0009`, `0cb7453`, `DONE`)**, **Stage 3 `M2` (`0010`, `e079590`, `DONE`)**, **Stage 3 `M3` (`0011`, `728e888`, `DONE`)**, **Stage 3 `M4` (`0012`, `d87f170`, `DONE`)**, **Stage 3 `M5` (`0013`, `e3e0328`, `DONE`)**, **Stage 3 `M6` (`0014`, `bcfca99`/`7b81bea`/`1b4bc08`/`d2af902`, `DEC-022`, `DONE`)**, **UI v3 (*Hybrid Precision Ops*: `9123791`/`1b4bc08`/`d2af902`, `DEC-025`, `DONE`)**, and **Stage 3 `M7` K8s Node & Kubelet Rescue Workbench (`37a8644`/`ccffc73`/`456aa68`, `DEC-026`, `DONE`)** — preserving **3 Rust 2024 crates (2 binaries)**, **8 core + 5 Stage-1 backend modules**, **`33` logical PostgreSQL 16 tables LIVE (`0001..0014`, `24` `FORCE`-RLS)**, **9 `/api/v1/*` route groups + 3 probes**, and **9 Vue 3 routes**. **Wave 5.2 Consolidated Live 5-Gate E2E QA (`M6 + UI v3 + M7`) is `5-GATE LIVE E2E PASS (2026-12-07)`** (`main@7fd83ce`, `20/20` PNG proofs in [`docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/`](../../docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/)).

## 1. Topological Execution Waves (`<= 3` Concurrent Coders)

| Wave | Task IDs | Concurrency | Gate / Exit Criteria |
| :--- | :--- | :--- | :--- |
| **Wave 0** (`DONE`) | [T001](./done/001-cargo-workspace-and-common-contracts.md) | 1 (`rust-backend-coder`) | Workspace compiles; `crates/common` DTOs, `TunnelFrame`, `AgentCommand`, `InStreamRedactor` tested. |
| **Wave 1** (`DONE`) | [T002](./done/002-postgres16-migrations-rls-and-partitions.md), [T003](./done/003-control-plane-http-kernel-and-probes.md) | 2 (`database-engineer`, `rust-backend-coder`) | 14 Phase-1 PG16 core tables + RLS (`app_user` `NOBYPASSRLS`) + `db::record_audit_event`; `/healthz`, `/readyz`, `AppError` green. |
| **Wave 2** (`DONE`) | [T004](./done/004-auth-argon2id-jwt-totp-stepup-and-rbac.md), [T013](./done/013-vue3-shell-tokens-primitives-and-login.md) | 2 (`rust-backend-coder`, `frontend-coder`) | Argon2id + JWT/refresh reuse detection + TOTP `30s` Step-Up; Vue 3 shell + `tokens.css` + `/login`. |
| **Wave 3** (`DONE`) | [T005](./done/005-agent-outbound-tunnel-and-node-registry.md) | 1 (`rust-backend-coder`) | Agent WSS tunnel (`127.0.0.1:9100`) & `nodes` registry ready. |
| **Wave 4A** (`DONE`) | [T006](./done/006-telemetry-proc-watch-unnest-and-rollup.md), [T007](./done/007-logs-4mib-slab-memchr-and-ws-batching.md), [T008](./done/008-zero-ssh-host-ops-docker-swarm-and-pty.md) | 3 (`rust-backend-coder` x3) | `15s` `/proc` + `UNNEST` + `1m` rollup; `4 MiB` `memchr` log ring + `100ms` WS; Docker/Swarm adapter + triple-gated PTY. |
| **Wave 4B** (`DONE`) | [T009](./done/009-kubernetes-clusters-and-workloads-ops.md), [T010](./done/010-alerts-hysteresis-incidents-and-notifiers.md), [T011](./done/011-backups-x25519-streaming-verify-and-restore.md) | 3 (`rust-backend-coder` x3) | LAN `:6443` native `K8sClient` + unified `/hosts/{id}/drain`; `alerts` hysteresis + notifiers; `X25519` backups + restore. |
| **Wave 4C** (`DONE`) | [T012](./done/012-automation-playbooks-settings-and-audit.md) | 1 (`rust-backend-coder`) | Typed `automation` playbooks, masked settings, `/api/v1/workspaces/members*`, read-only `/api/v1/audit`. |
| **Wave 5A** (`DONE`) | [T014](./done/014-vue3-operations-views-overview-hosts-workloads-logs.md), [T015](./done/015-vue3-governance-views-alerts-backups-automation-settings.md) | 2 (`frontend-coder` x2) | All 8 operational screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`). |
| **Wave 5B** (`DONE`) | [T016](./done/016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md) | 1 (`devops` + `rust-backend-coder` + `qa-test-engineer`) | `rust-embed` SPA in `:8080`, static `musl` `./deploy-agent.sh`, `systemd`/Docker stack & QA evidence. |
| **Stage 1 (`Waves 1.1–1.6` + `ADR-010`)** (`DONE`) | `DEC-011`..`DEC-015` | Multi-agent (`f67f036`) | `0006..0008` (`24` PG16 tables), `:8081` HA mesh + WS/tunnel fencing, OIDC/EdDSA/4-Eyes/mTLS `:8443`, 3-Tier Config, pure-Rust AWS (`deny.toml`), Terraform + Helm, `271/271` PG16 tests + Live 5-Gate E2E. |
| **Stage 2 (`Waves 2.0–2.4B`)** (`DONE`) | `DEC-016`, `LES-011` | Multi-agent (`5de03bd`) | Browser OIDC `303`, `assetsInlineLimit: 0`, self-hosted fonts/icons/uPlot, `@xterm/xterm` dock, neutral 4-tier `tokens.css`, `51/51` Vitest, `276/276` PG16 Rust, `54/54` 5-Gate Live E2E PASS. |
| **Stage 3 `M1` (`T017–T022`)** (`DONE`) | `DEC-017` | Multi-agent (`0cb7453`) | `0009` (`24` tables), 5 backup drivers, `202` async jobs, `BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `pre_restore`/rollback, GFS `'archived'`, `324/324` Rust+PG16, `57/57` Vitest, `66/66` Live E2E PASS. |
| **Stage 3 `M2`** (`DONE`) | `DEC-018` / `LES-012` | Multi-agent (`e079590`) | `0010` (`26` tables, `17` RLS), `yaml_subset` `DockerStackSpec`, `EnvelopeCipher` v2 registries, `LES-012` Step-Up + 4-Eyes tx order, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up Live E2E PASS. |
| **Stage 3 `M3`** (`DONE`) | `DEC-019` | Multi-agent (`728e888`) | `0011`, K8s-over-Tunnel NAT relay, multi-doc YAML diff/SSA, pure-Rust Helm v3, Topology DAG, RBAC SAR, `361/361` Rust+PG16, `72/72` Vitest, `54/54` + Step-Up Live E2E PASS. |
| **Stage 3 `M4`** (`DONE`) | `DEC-020`, `LES-013` | Multi-agent (`d87f170`) | `0012` (`28` tables, `19` RLS), multi-path `50 GiB` `O(log N)` logs + `.gz`/`.zst` rotated reader, S3 cold archive (`FrameKind = 9`), `OtelPgSink` (`otel_spans`), `377/377` Rust+PG16, `76/76` Vitest, `54/54` + Mobile/Waterfall Live E2E PASS. |
| **Stage 3 `M5`** (`DONE`) | `DEC-021`, `LES-014` | Multi-agent (`e3e0328`) | `0013` (`30` tables, `21` RLS), Cert Expiry Radar, Drift Detection, Dual-Hash Grace Rotation (`60..=86400s`), `AGENT_TOKEN_FILE` `0600` hot swap, `391/391` Rust+PG16, `81/81` Vitest, `54/54` + DevSecOps Live E2E PASS. |
| **Security & Harness (`v3.2–v3.5`)** (`DONE`) | `DEC-023`, `DEC-024`, `LES-015`..`LES-017` | Harness (`594265c`..`5d98428`) | `.githooks` + `secret-scan.py` + `hardcode-guard.py`, 3-Tier Memory Loop, `.agentignore`, `.agents/skills/*`, M3–M6 IaC sync (`5d98428`). |
| **Stage 3 `M6` (`M6-A/B/C`)** (`DONE`) | `DEC-022` | Multi-agent (`bcfca99`, `7b81bea`, `1b4bc08`, `d2af902`) | `0014_stage3_m6_db_ha_and_incident_rca.sql` (`30 -> 33` tables / `21 -> 24` `FORCE`-RLS), PG Streaming HA inspect & 4-Eyes standby promotion (`pg_ha/{mod,dsn,psql}.rs`), Bounded Async Incident RCA (`mpsc(128)` + `Semaphore(2)` + `InStreamRedactor::redact_all`), HMAC GitOps Webhooks + Telegram 4-Eyes callbacks (`approver_id != requested_by`), `0` new Cargo crates. |
| **UI v3 (*Hybrid Precision Ops*)** (`DONE`) | `DEC-025`, `LES-018` | Multi-agent (`9123791`, `1b4bc08`, `d2af902`) | `tailwindcss@^4.3.5` + `@nuxt/ui@^4.13.1` + `@tanstack/vue-table@^8.21.3` + offline `@iconify-json/lucide`, `stubNuxtUiRuntimeColorsPlugin` (strict `style-src 'self'` CSP, `0` runtime `<style>` tags), static `--ui-*` tokens in `tokens.css` (zero purple/indigo), Reka UI `z-[120]`/`z-[130]` portals, all 9 routes + M6-C views. |
| **Stage 3 `M7` & Wave 5.1 Integrated** (`DONE`) | `DEC-026` | Multi-agent (`37a8644`, `ccffc73`, `456aa68`) | `common::k8s_rescue`, `ephemeral_tokens` `k8s_rescue_lease` CAS, `/hosts/{id}/{journal,systemd,k8s-rescue/*}`, `PlaybookCommand::SystemdOp`, `K8sNodeRescueDrawer`/`K8sRemediateModal`, `:6443`-independent diagnostics, TOCTOU `.crt` scan, fail-closed `AGENT_ALLOWED_K8S_REMEDIATIONS=""`, `openssh*` denylist sync (`0` migrations, `0` new crates); `425/425` Rust+PG16 (`73` suites), `107/107` Vitest (`17` suites), `--release` `18,966,528`B, `secret-scan=0`, `hardcode-guard=0`, line ceilings `0`. |
| **Wave 5.2 Live 5-Gate E2E (`M6 + UI v3 + M7`)** | `5-GATE LIVE E2E PASS (2026-12-07)` | `qa-test-engineer` | Live `control-plane.exe` (`18,966,528`B, `main@7fd83ce`, `:8080`, `HEALTHZ=200`, `READYZ=200`) + PG16 (`10.10.10.133:5432`, `14` migrations) + `k8s-agent.exe` WSS (`AGENT_ONLINE=True`, `AVG RTT 4 ms`): `9/9` routes & all M6/M7 subtabs, `0` console/4xx/5xx/font/indigo/overflow errors, Step-Up + PG16 `F5` persistence (`systemd_op` playbook & GitOps webhook), portal `z=130`/`140`, reset `1440x900x1`, `20/20` PNGs verified. |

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

## 3. Complete Live File Tree (1 Cohesive Subject/File; `<= 1,600` prod, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests)

```text
k8sagents-rust/
├── Cargo.toml, Cargo.lock, deny.toml, Dockerfile, docker-compose.yml, deploy-agent.sh, .env.example, .agentignore
├── deploy/
│   ├── docker/Dockerfile.agent                    # static-debian12:nonroot (65532:65532)
│   ├── helm/k8sagents-{control-plane,agent}/      # EKS Helm charts (--migrate-only Job + partition CronJob)
│   ├── postgres/{init-roles.sh,docker-entrypoint-tls.sh}
│   ├── systemd/{k8s-control-plane,k8s-agent}.service
│   └── terraform/aws/                             # 6-module AWS VPC, RDS, S3 WORM, KMS/SM, EKS/ALB/WAF, Obs
├── crates/
│   ├── common/src/{lib,ids,error,backup_contracts,devsecops,docker_stacks,k8s_relay,k8s_rescue,log_archive,pg_ha,pki,redactor,s3,ssrf,tunnel}.rs
│   ├── control-plane/
│   │   ├── build.rs
│   │   ├── migrations/0001_identity_and_rbac.sql .. 0014_stage3_m6_db_ha_and_incident_rca.sql
│   │   ├── src/{main,lib,ephemeral,error,spa,terminal_relay,ws_registry}.rs
│   │   ├── src/config/{mod,auth,aws,ha,ops,migrator_cli}.rs
│   │   ├── src/http/{mod,middleware,probes,server,ws_keepalive}.rs
│   │   ├── src/auth/{mod,api_keys,handlers,jwt,lockout,oidc,oidc_http,oidc_identity,oidc_jwks,password,profile,rate_limit,rbac,refresh,session_handlers,step_up_handlers,totp,totp_handlers}.rs
│   │   ├── src/approvals/{mod,dto,handlers,service}.rs
│   │   ├── src/aws/{mod,creds,kms,rds_iam,secrets_manager,sts}.rs
│   │   ├── src/crypto/mod.rs
│   │   ├── src/db/{mod,audit_chain,partitions}.rs
│   │   ├── src/ha/{mod,advisory_leader,drain,event_bus,mesh,mesh_tests}.rs
│   │   ├── src/inventory/{mod,cluster_eks,clusters,drift,hosts,k8s_rescue,mtls_auth,node_state,pg_ha,pki,pty_proxy,pty_recording,shell_approval,token_rotation,tokens,tunnel_fleet,tunnel_hub,tunnel_session,tunnel_stream}.rs
│   │   ├── src/workloads/{mod,compose_spec,docker,docker_exec,docker_resources,k8s,k8s_client,k8s_exec_relay,k8s_helm,k8s_ops,k8s_pod_logs,k8s_pool,k8s_pss,k8s_rbac,k8s_streams,k8s_topology,rbac_scope,registries,stacks,unified,yaml_subset}.rs
│   │   ├── src/telemetry/{mod,handlers,ingest,queries,rollup}.rs
│   │   ├── src/logs/{mod,archive,query,ws_stream}.rs
│   │   ├── src/observability/{mod,metrics,otlp,traces}.rs
│   │   ├── src/alerts/{mod,cert_radar,channels,evaluator,incidents,notifiers,rca,rules,slo}.rs
│   │   ├── src/backups/{mod,backup_alerts,gfs_retention,net_guard,policies,progress,restore,rollback,runs,s3_auditor,scheduler,storage_summary,verify}.rs
│   │   └── src/automation/{mod,audit,audit_siem,dispatch,gitops,invitations,members,playbooks,runner,settings,telegram_bot}.rs
│   └── k8s-agent/
│       └── src/{lib,main,baseline,dispatcher,docker_images,docker_ops,docker_resources,docker_stacks,docker_swarm_unix,docker_unix,health,host_ops,k8s_relay,logs_archive,logs_coalesce,logs_query,logs_ring,logs_rotated,logs_watcher,mtls,pty_session,telemetry_proc,token_rotation,tunnel_client}.rs
│       └── src/{config/{mod,aws,k8s,k8s_rescue,logs,pg_ha,token_file},backup/{mod,aws_creds,codec,crypto_stream,exec_transport,mongo_driver,mysql_driver,path_jail,pg_driver,rdb_verifier,s3_writer,storage_guard,tar_guard,valkey_driver,volume_tar},k8s_rescue/{mod,findings,inspect,pki,remediate},pg_ha/{mod,dsn,psql}}.rs
└── frontend-vue/src/
    ├── {main.ts,App.vue,icons.ts,style.css,test-setup.ts,router/index.ts,utils/format.ts,composables/useLogStream.ts}
    ├── api/{alerts,approvals,automation,backups,client,devsecops,hosts,k8sExtended,k8sRescue,logs,m6Gov,pgHa,registries,settings,telemetry,traces,workloads}.ts
    ├── stores/{appStore,authStore,terminalStore}.ts
    ├── assets/css/{tokens,base,primitives,shell}.css
    ├── components/layout/{AppShell,AppSidebar,TopHud,GlobalContextSelector,NotificationCenterPopover,CommandPaletteModal,TerminalBottomDock,MobileBottomBar}.vue
    ├── components/common/{PageHeader,CompactSummaryStrip,UnderlineTabs,FilterToolbar,OperationalTable,StatusDot,SlideOverDrawer,StepUpTotpModal,BaseIcon,CopyButton}.vue
    ├── components/overview/{NodeDiagnosticsDrawer,OnboardingChecklistCard,SaturationTrendsCanvas}.vue
    ├── components/hosts/{ClusterModal,ConfigDriftTab,DriftDiffDrawer,EnrollAgentModal,HostDetailDrawer,K8sNodeRescueDrawer,K8sRemediateModal,PgHaClusterModal,PgHaTab,PromotePgStandbyModal,RotateHostTokenModal}.vue
    ├── components/alerts/{AddCertEndpointModal,AlertRuleModal,AlertRulesTab,CertExpiryRadarTab,IncidentDetailDrawer,IncidentRcaPanel,IncidentsTab,SloTab}.vue
    ├── components/backups/{BackupJobLogDrawer,BackupPolicyDrawer,PoliciesTab,RestoreBackupModal,SnapshotsTab,StorageTab}.vue
    ├── components/workloads/{HelmReleaseDrawer,HelmReleasesTab,ImagesRegistriesTab,K8sApplyYamlModal,K8sRbacTab,K8sTopologyTab,ScaleModal,StackDeployModal,StackInspectDrawer,StacksTab,VolumesNetworksTab,WorkloadInspectorDrawer}.vue
    ├── components/logs/{LogArchiveQueryDrawer,LogArchivesTab,LogContextDrawer,LogStreamToolbar,LogVolumeHistogram,TraceWaterfallDrawer,TraceWaterfallTab,VirtualWindow}.vue
    ├── components/settings/{AuditDiffDrawer,AuditLedgerTab,BindTelegramUidModal,ChannelsTab,GeneralSecurityTab,RbacAccessTab,RotateApiKeyModal,TotpEnrollModal}.vue
    ├── components/automation/{CreateGitOpsWebhookModal,ExecutionOutputDrawer,GitOpsWebhooksTab,PlaybookEditorDrawer}.vue
    └── views/{LoginView,OverviewView,HostsView,WorkloadsView,LogsView,AlertsView,BackupsView,AutomationView,SettingsView}.vue
```

## 4. 100% Architectural Traceability Matrix

### 33 Logical PostgreSQL 16 Tables (`0001..0014` LIVE: `14` Core + `10` Stage-1 + `2` `M2` + `2` `M4` + `2` `M5` + `3` `M6`; `24` `FORCE`-RLS)

| Table(s) | Scope / Partitioning | DDL & RLS | Runtime Owner |
| :--- | :--- | :--- | :--- |
| `workspaces`, `users`, `workspace_members`, `auth_sessions` | Global identity & RBAC (`users.is_superadmin`, `locked_until`, `recovery_codes_hash`, `totp_last_step`, `0013` `rotated_from_id`, `0014` `workspace_members.telegram_user_id`) | `T002`, `0006`, `0013`, `0014` | `T004`, `T012`, Stage 1, `M5`, `M6` (`DONE`) |
| `clusters`, `nodes` | RLS (`app.workspace_id`, `host_shell_approved`, `eks_sts`, `0011` `connection_mode`, `relay_node_id`, `in_cluster_sa`, `0013` `prev_agent_token_hash`, `prev_token_expires_at`) | `T002`, `0006`, `0011`, `0013` | `T005`, `T008`, `T009`, Stage 1, `M3`, `M5` (`DONE`) |
| `node_metrics_raw` (7d daily), `node_metrics_1m` (90d monthly) | RLS + Declarative Range Partition (`DROP TABLE`) | `T002` | `T006` |
| `alert_rules`, `incidents` | RLS (`window_secs`, `open`/`acknowledged`/`resolved`) | `T002` | `T010` |
| `backup_policies`, `backup_runs` | RLS (`SKIP LOCKED`, `'archived'` `0006`, `ON DELETE RESTRICT` `0008`, 5 drivers + `pre_restore`/progress `0009`) | `T002`, `0006`, `0008`, `0009` | `T011`, Stage 3 `M1` (`T017`–`T022` `DONE`) |
| `automation_playbooks`, `audit_events` (365d monthly append-only) | RLS + `HMAC-SHA256` chain + `REVOKE UPDATE, DELETE, TRUNCATE` (`app_user`) | `T002`, `0006`, `0008` | `T002` helper, `audit_siem.rs`, all mutators |
| `control_plane_replicas`, `user_identities`, `node_tunnel_routes` (`UNLOGGED`), `ephemeral_tokens` (`UNLOGGED`), `auth_rate_limits` (`UNLOGGED`) | Stage-1 Global/HA coordination (`:8081` mesh, OIDC, Step-Up/WS/OIDC TTLs, `M7` `k8s_rescue_lease` CAS, lockout throttling) | `0006` | `ha`, `auth`, `inventory`, `ephemeral.rs` |
| `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state` | Stage-1 RLS (`0007` 4-Eyes check; `0008` `siem_last_seq`) | `0006`–`0008` | `automation`, `approvals`, `inventory`, `db` |
| `docker_stacks`, `container_registries` | Stage 3 `M2` `FORCE RLS` (`locked_until` CAS lease, `EnvelopeCipher` v2 registry creds) | `0010` | `workloads` (`stacks.rs`, `registries.rs`) `M2` (`DONE`) |
| `log_archives`, `otel_spans` (`OTEL_SPAN_RETENTION_DAYS=7` daily) | Stage 3 `M4` `FORCE RLS` (pinned `LOG_ARCHIVE_S3_URI` index & daily range-partitioned `otel_spans`) | `0012` | `logs` (`archive.rs`), `observability` (`traces.rs`), `db/partitions.rs` `M4` (`DONE`) |
| `cert_radar_endpoints`, `config_drift_baselines` | Stage 3 `M5` `FORCE RLS` (SSRF-hardened `https://` endpoints & SHA-256 host/cluster baselines) | `0013` | `alerts` (`cert_radar.rs`), `inventory` (`drift.rs`) `M5` (`DONE`) |
| `pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints` | Stage 3 `M6` `FORCE RLS` (`24` total RLS tables; `env:<KEY>` PG HA clusters, bounded async RCA reports, `EnvelopeCipher` HMAC GitOps webhooks) | `0014` | `inventory` (`pg_ha.rs`), `alerts` (`rca.rs`), `automation` (`gitops.rs`) `M6` (`DONE`) |

### 9 `/api/v1/*` Groups + Probes & 9 Frontend Routes

| Backend Module / Group | Endpoints | Task / Stage | UI Route(s) | UI Task |
| :--- | :--- | :--- | :--- | :--- |
| Kernel Probes | `/healthz`, `/readyz`, `/metrics` (fail-closed `METRICS_SCRAPE_TOKEN`) | `T003`, Stage 1 | App Shell + `/login` | `T013`, `UI v3` |
| `auth` (Group 1) | `/api/v1/auth/*` (`login`, `mfa`, `oidc/*`, `refresh`, `totp`, `step-up`, `ws-ticket`, `api-keys{,/{id}/rotate}`) + `/api/v1/sessions/terminals/{stream_id}` | `T004`, Stage 1 + `ADR-010`, `M5` | `/login`, `/settings` (`RotateApiKeyModal`) | `T013`, `M5`, `UI v3` |
| `inventory` & `approvals` (Groups 2 & 3) | `/api/v1/agents/{tunnel,tokens,enroll,renew}`, `/api/v1/hosts/{...,enroll-tokens,revoke-cert,shell-approval,rotate-token,revoke-prev-token,journal,systemd,k8s-rescue/{inspect,remediate},drift*,pg-ha*,drain,pty}`, `/api/v1/clusters/*`, `/api/v1/approvals/*` | `T005`, `T008`, `T009`, Stage 1, `M3`, `M5`, `M6`, `M7` | `/hosts` (`Hosts`, `Clusters`, `Baseline Drift`, `PG HA`, `K8sNodeRescueDrawer`, `K8sRemediateModal`) | `T014`, `M5`, `M6-C`, `M7-C`, `UI v3` |
| `workloads` (Group 4) | `/api/v1/workloads/*` (K8s direct/STS/NAT relay + `M3` `/k8s/{diff,apply,topology,rbac,rbac/check}` & `/helm/releases*` + Docker/Swarm + `M2` `/docker/{stacks,volumes,networks,images}*` & `/registries*`) | `T008`, `T009`, Stage 1, `M2`, `M3` | `/workloads` (`Workloads` [`Resources`, `Helm`, `Topology`, `RBAC`], `Compose Stacks`, `Volumes & Networks`, `Images & Registries`) | `T014`, `UI v3` |
| `telemetry` (Group 5) | `/api/v1/metrics/{overview,nodes/{id}}` | `T006` | `/`, `/hosts` | `T014`, `UI v3` |
| `logs` & `observability` (Group 6) | `/api/v1/logs/{query,histogram,sources,archives,archives/ship,archives/{id}/query,traces,traces/{trace_id},stream}` + `/api/v1/observability/traces*` | `T007`, `ADR-010`, `M4` | `/logs` (`Live & History`, `Cold Archives (S3)`, `OTel Traces` Waterfall) | `T014`, `M4`, `UI v3` |
| `alerts` (Group 7) | `/api/v1/alerts/{rules,slos,certs,certs/endpoints*,certs/scan,incidents/{id}/rca}`, `/api/v1/incidents/{...,{id}/rca}` | `T010`, `ADR-009`, `M5`, `M6` | `/alerts` (`Incidents` + `IncidentRcaPanel`, `Alert Rules`, `SLOs & Uptime`, `Certificate Radar`) | `T015`, `M5`, `M6-C`, `UI v3` |
| `backups` (Group 8) | `/api/v1/backups/{policies,runs}` (`verify`, `restore`, `rollback`, `storage/summary`) | `T011`, Stage 1 (`0008`), `M1` (`0009`) | `/backups` | `T015`, `T021`, `UI v3` |
| `automation` (Group 9) | `/api/v1/automation/{playbooks/*,gitops/webhooks*,telegram/*}`, `/api/v1/settings/*`, `/api/v1/workspaces/members*`, `/api/v1/members/invite`, `/api/v1/invitations/accept`, `/api/v1/audit/{,verify-chain}` | `T012`, Stage 1, `M6`, `M7` | `/automation` (`Playbooks` incl. `systemd_op`, `Execution History`, `GitOps Webhooks`), `/settings` (incl. `BindTelegramUidModal`) | `T015`, `M6-C`, `M7-C`, `UI v3` |
| Packaging & HA Infra | `rust-embed` SPA (`:8080`), `--migrate-only`, `--healthcheck`, static `musl` `./deploy-agent.sh`, Terraform + Helm, CI/CD (`deny.toml`) | `T016`, Stage 1, `5d98428` | All 9 routes (Wave 5.2 `5-GATE LIVE E2E PASS (2026-12-07)`) | `T016`, Stage 2, `UI v3` |

## 5. Task Lifecycle & Definition of Done Rules

1. **Lifecycle**: `PENDING` -> `IN_PROGRESS` (on branch `feat/T0XX-...`) -> `COMPLETED` (move task file to [`.agents/tasks/done/`](./done/.gitkeep) and delete merged branch + `git worktree prune`).
2. **Routing**: Rust tasks route exclusively to `rust-backend-coder`; PostgreSQL DDL to `database-engineer`/`rust-backend-coder`; UI to `frontend-coder`; packaging to `devops`; E2E to `qa-test-engineer`.
3. **Mandatory Gate**: Every Rust PR passes `cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features` with zero panics, zero mock theater, and single-subject cohesion (emergency ceilings `<= 1,600` prod `.rs`/`.ts` excl. inline tests, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests). Production `--release` binaries MUST compile without `test-support`.

### Task Catalog (`001`–`022` — All `22/22` Archived in `done/`)

1. [001-cargo-workspace-and-common-contracts.md](./done/001-cargo-workspace-and-common-contracts.md) .. 16. [016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md](./done/016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md)
17. [017-stage3-m1-common-contracts-and-migration-0009.md](./done/017-stage3-m1-common-contracts-and-migration-0009.md) .. 22. [022-phase2-1-live-pg16-and-5gate-e2e.md](./done/022-phase2-1-live-pg16-and-5gate-e2e.md)

---

## 6. Master Roadmap: Stage 1–3 `M7` + `UI v3` + Wave 5.2 Live E2E (`5-GATE LIVE E2E PASS (2026-12-07)` on `main@7fd83ce`)

| Stage / Milestone | Epic Title | Scope & Core Engineering Objectives | Status |
| :--- | :--- | :--- | :--- |
| **Stage 1 & Stage 2** | **HA Zero-Trust Core & UI v2** | Multi-AZ HA `:8081`, PKI/EdDSA/OIDC/4-Eyes/KMS/SM/Terraform/Helm (`0001..0008`, `24` tables, `f67f036`) + Enterprise UI v2 (`5de03bd`, `51/51` Vitest, `276/276` PG16 Rust, `54/54` Live E2E PASS). | **DONE** |
| **Stage 3 `M1–M5`** | **Backups, Compose, K8s/Helm/NAT Relay, 50 GiB Logs/OTel, DevSecOps** | Migrations `0009..0013` (`30` tables, `21` `FORCE`-RLS), 5-driver backups (`M1`), Docker stacks/registries (`M2`), K8s SSA/Helm v3/NAT relay (`M3`), 50 GiB logs/S3 cold archive/OTel traces (`M4`), Cert Radar/Drift/Dual-Hash Grace Rotation (`M5`) (`391/391` PG16 Rust, `81/81` Vitest, Live 5-Gate E2E PASS). | **DONE** |
| **Stage 3 `M6`** (`bcfca99`, `7b81bea`, `1b4bc08`, `d2af902`) | **DB Replication HA, Bounded Async RCA & HMAC GitOps / Telegram 4-Eyes (`0014`)** | Migration `0014_stage3_m6_db_ha_and_incident_rca.sql` (`30 -> 33` tables / `21 -> 24` `FORCE`-RLS), PG HA inspect & 4-Eyes standby promotion (`InspectPgReplication`/`PromotePgStandby`, `env:<KEY>`, `ACTION_PG_PROMOTE`, `pg_ha/{mod,dsn,psql}.rs`), Bounded Async Incident RCA (`mpsc(128)` + `Semaphore(2)` + `InStreamRedactor::redact_all` before deterministic heuristics / optional SSRF-pinned `LLM_RCA_ENDPOINT`), `ConstantTimeEq` HMAC GitOps Webhooks + Interactive Telegram 4-Eyes callbacks (`approver_id != requested_by`), `0` new Cargo deps. | **DONE** |
| **UI v3 (*Hybrid Precision Ops*)** (`9123791`, `1b4bc08`, `d2af902`) | **Tailwind v4 + Nuxt UI v4 + TanStack Table + Offline Lucide** | `tailwindcss@^4.3.5`, `@nuxt/ui@^4.13.1`, `@tanstack/vue-table@^8.21.3`, `@iconify/vue@^5.0.5`, offline `@iconify-json/lucide@^1.2.163`, `stubNuxtUiRuntimeColorsPlugin` (CSP `style-src 'self'`, `0` runtime `<style>` tags), static `--ui-*` tokens in `tokens.css` (zero purple/indigo), Reka UI `z-[120]`/`z-[130]` portals, all 9 canonical routes + M6-C workbenches. | **DONE** |
| **Stage 3 `M7` & Wave 5.1** (`37a8644`, `ccffc73`, `456aa68`) | **Zero-SSH K8s Node & Kubelet Rescue Workbench & Playbook `systemd_op`** | `crates/common/src/k8s_rescue.rs`, `ephemeral_tokens` `k8s_rescue_lease` CAS, `/hosts/{id}/{journal,systemd,k8s-rescue/{inspect,remediate}}`, `ACTION_HOST_SYSTEMD_STOP`/`ACTION_K8S_RESCUE_REMEDIATE`, `PlaybookCommand::SystemdOp`, `TunnelFrame::decode_rpc_response_or_rpc_error()`, cancel-safe `tokio::spawn`, `K8sNodeRescueDrawer`/`K8sRemediateModal`, fail-closed `AGENT_ALLOWED_K8S_REMEDIATIONS=""`, `:6443`-independent diagnostics, TOCTOU `.crt` scan, shell-free CLI execution, `openssh*` denylist sync (`0` migrations, `0` new crates); `425/425` Rust+PG16 (`73` suites), `107/107` Vitest (`17` suites), `--release` `18,966,528`B, `0` secret/hardcode/line violations. | **DONE** |
| **Wave 5.2 Live 5-Gate E2E** | **Consolidated `M6 + UI v3 + M7` Live Browser Audit** | Verified `2026-12-07` against `target/release/control-plane.exe` (`18,966,528`B, `main@7fd83ce`, `:8080`, `HEALTHZ=200`, `READYZ=200`) + live PG16 (`10.10.10.133:5432`, `14` migrations) + live `k8s-agent.exe` WSS tunnel (`AGENT_ONLINE=True`, `AVG RTT 4 ms`): `9/9` routes + all M6/M7 subtabs (incl. `/settings?tab=rbac` -> `?tab=access`, live `k8s-rescue/inspect [200]`, live `IncidentRcaPanel` deterministic RCA, `PlaybookEditorDrawer` `systemd_op`), `0` console errors, `0` unexpected 4xx/5xx, `inlineStyles=0`, `0` remote/data fonts, `0` purple/indigo, `0` native `<select>`, `elementFromPoint()` portal `z=130 > 100` & `StepUpTotpModal` `z=140 > 100`, real Step-Up TOTP + PG16 `F5` reload persistence (`systemd_op` playbook & GitOps webhook), `0px` overflow across `1440x900`/`768x1024`/`375x812` Dark & Light, final reset `1440x900x1`, `20/20` PNGs in [`docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/`](../../docs/qa-evidence/2026-12-07/stage3-m6-m7-and-ui-v3/) visually verified on main thread. | **`5-GATE LIVE E2E PASS (2026-12-07)`** |
