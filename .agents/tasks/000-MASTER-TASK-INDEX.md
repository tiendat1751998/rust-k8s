# Master Task Index — `k8sagents-rust`

> **Single Source of Truth Roadmap**: Tracks **`k8sagents-rust`** across **Phase 1 Core (`T001`–`T016`, `16/16 DONE`)**, **Stage 1 AWS Multi-AZ HA, Zero-Trust & `ADR-010` (`Waves 1.1–1.6`, `0006..0008`, `f67f036`, `COMPLETE`)**, **Stage 2 Enterprise UI/UX v2 Overhaul (`Waves 2.0–2.4B`, `5de03bd`, `DEC-016`, `COMPLETE`)**, **Stage 3 `M1` Multi-DB Streaming Backups & DR (`Waves 6A–6F`: `T017`–`T022`, `0009`, `0cb7453`, `DEC-017`, `6/6 DONE`)**, **Stage 3 `M2` Docker Compose/Stacks, Volumes, Networks, Images & Container Registry Manager (`0010`, `e079590`, `DEC-018`, `LES-012`, `COMPLETE`)**, **Stage 3 `M3` K8s/EKS YAML Diff/SSA, Pure-Rust Helm v3, Topology DAG, RBAC SAR & NAT Relay (`0011`, `728e888`, `DEC-019`, `COMPLETE`)**, **Stage 3 `M4` Multi-Path `50 GiB` `O(log N)` Logs, `.gz`/`.zst` Rotated Reader, S3 Cold Archive & OTel Traces Waterfall (`0012`, `d87f170`, `DEC-020`, `LES-013`, `COMPLETE`)**, **Stage 3 `M5` DevSecOps Cert Expiry Radar, Baseline Drift & Zero-Downtime Dual-Hash Grace Rotation (`0013`, `e3e0328`, `DEC-021`, `LES-014`, `COMPLETE`)**, and **Stage 3 `M6` (`DEC-022`, migration `0014` — `NEXT / IN PROGRESS`, superseding `Phase 2.3` + `2.5`)** — preserving **3 Rust 2024 crates (2 binaries)**, **8 core + 5 Stage-1 backend modules**, **`30` logical PostgreSQL 16 tables LIVE (`0001..0013`, `21` `FORCE`-RLS; `0014` M6 expands `30 -> 33`, `24` RLS)**, **9 `/api/v1/*` route groups + 3 probes**, and **9 Vue 3 routes**.

## 1. Topological Execution Waves (`<= 3` Concurrent Coders)

| Wave | Task IDs | Concurrency | Gate / Exit Criteria |
| :--- | :--- | :--- | :--- |
| **Wave 0** (`DONE`) | [T001](./done/001-cargo-workspace-and-common-contracts.md) | 1 (`rust-backend-coder`) | Workspace compiles; `crates/common` DTOs, `TunnelFrame`, `AgentCommand`, `InStreamRedactor` tested. |
| **Wave 1** (`DONE`) | [T002](./done/002-postgres16-migrations-rls-and-partitions.md), [T003](./done/003-control-plane-http-kernel-and-probes.md) | 2 (`database-engineer`, `rust-backend-coder`) | 14 Phase-1 PG16 core tables + RLS (`app_user` `NOBYPASSRLS`) + `db::record_audit_event`; `/healthz`, `/readyz` (`10s` loop), `AppError` green. |
| **Wave 2** (`DONE`) | [T004](./done/004-auth-argon2id-jwt-totp-stepup-and-rbac.md), [T013](./done/013-vue3-shell-tokens-primitives-and-login.md) | 2 (`rust-backend-coder`, `frontend-coder`) | Argon2id + JWT/refresh reuse detection + TOTP `30s` Step-Up; Vue 3 shell + `tokens.css` + `/login`. |
| **Wave 3** (`DONE`) | [T005](./done/005-agent-outbound-tunnel-and-node-registry.md) | 1 (`rust-backend-coder`) | Agent WSS tunnel (`127.0.0.1:9100`, `CONTROL_PLANE_URL`/`AGENT_AUTH_TOKEN`) & `nodes` registry ready. |
| **Wave 4A** (`DONE`) | [T006](./done/006-telemetry-proc-watch-unnest-and-rollup.md), [T007](./done/007-logs-4mib-slab-memchr-and-ws-batching.md), [T008](./done/008-zero-ssh-host-ops-docker-swarm-and-pty.md) | 3 (`rust-backend-coder` x3, disjoint files) | `15s` `/proc` + `UNNEST` + `1m` rollup; `4 MiB` `memchr` log ring + `100ms` WS; Docker/Swarm adapter + triple-gated PTY. |
| **Wave 4B** (`DONE`) | [T009](./done/009-kubernetes-clusters-and-workloads-ops.md), [T010](./done/010-alerts-hysteresis-incidents-and-notifiers.md), [T011](./done/011-backups-x25519-streaming-verify-and-restore.md) | 3 (`rust-backend-coder` x3, disjoint files) | LAN `:6443` native `K8sClient` + unified `/hosts/{id}/drain`; `alerts` hysteresis + notifiers; `X25519` backups + auditor verify + restore. |
| **Wave 4C** (`DONE`) | [T012](./done/012-automation-playbooks-settings-and-audit.md) | 1 (`rust-backend-coder`) | Typed `automation` playbooks, masked settings, `/api/v1/workspaces/members*`, read-only `/api/v1/audit`. |
| **Wave 5A** (`DONE`) | [T014](./done/014-vue3-operations-views-overview-hosts-workloads-logs.md), [T015](./done/015-vue3-governance-views-alerts-backups-automation-settings.md) | 2 (`frontend-coder` x2) | All 8 operational screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`). |
| **Wave 5B** (`DONE`) | [T016](./done/016-packaging-rust-embed-musl-deploy-and-5gate-e2e.md) | 1 (`devops` + `rust-backend-coder` + `qa-test-engineer`) | `rust-embed` SPA in `:8080`, static `musl` `./deploy-agent.sh`, `systemd`/Docker stack & QA evidence. |
| **Stage 1 (`Waves 1.1–1.6` + `ADR-010`)** (`DONE`) | `DEC-011`..`DEC-015` | Multi-agent (`f67f036`) | `0006..0008` (`24` PG16 tables), `:8081` HA mesh + WS/tunnel fencing (`is_active = true`), OIDC/EdDSA/4-Eyes/mTLS `:8443` + atomic edge commit, 3-Tier Config, pure-Rust AWS KMS/SM/STS/RDS IAM (`deny.toml`), Terraform + Helm, Distroless images, `271/271` PG16 tests + Live 5-Gate E2E. |
| **Stage 2 (`Waves 2.0–2.4B`)** (`DONE`) | `DEC-016`, `LES-011` | Multi-agent (`5de03bd`) | Browser OIDC `303` redirect (`?mode=browser\|json`), `vite.config.ts` `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot`, persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock, neutral obsidian/zinc 4-tier `tokens.css`, `NotificationCenterPopover`, dynamic `Ctrl+K`, Metric Ledger, flush `FilterToolbar`, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `/settings`, `51/51` Vitest, `276/276` PG16 Rust, `54/54` 5-Gate Live E2E PASS. |
| **Stage 3 `M1` (`Waves 6A–6F`: `T017–T022`)** (`DONE`) | `DEC-017` | Multi-agent (`0cb7453`) | `0009_stage3_m1_enterprise_backups.sql` (`24` PG16 tables preserved), 5 drivers (`postgres`/`volume_dir`/`mysql`/`mongodb`/`valkey` CRC-64/Jones + AOF rollback), Host + `bollard` Docker exec, `statvfs` guard, `202` async jobs, `BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `pre_restore`/rollback, GFS `s3_worm` `'archived'`, failure alerts, `/backups` console, `324/324` Rust+PG16, `57/57` Vitest, `66/66` 5-Gate Live E2E PASS. |
| **Stage 3 `M2`** (`DONE`) | `DEC-018` / `LES-012` | Multi-agent (`e079590`) | `0010_stage3_m2_docker_stacks_and_registries.sql` (`docker_stacks` + `container_registries`, `24 -> 26` PG16 tables, `17` `FORCE`-RLS), `yaml_subset` `DockerStackSpec` (zero shell `docker compose`, `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS`), `EnvelopeCipher` v2 + ephemeral `DockerCredentials`, Group 4 `/docker/{stacks,volumes,networks,images}*` + `/registries*`, Step-Up + 4-Eyes (`LES-012` canonical tx order), `--z-stepup: 140`, 4-section `/workloads` UI, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up 5-Gate Live E2E PASS. |
| **Stage 3 `M3`** (`DONE`) | `DEC-019` | Multi-agent (`728e888`) | `0011_stage3_m3_k8s_nat_relay_and_helm.sql` (`clusters.{connection_mode,relay_node_id}`, `in_cluster_sa` preserving `26` PG16 tables & `17` `FORCE`-RLS), `PUT /api/v1/clusters/{id}` (`cluster.mutate`), `POST /api/v1/workloads/k8s/{diff,apply}` (`1..=16` multi-doc SSA), `/api/v1/workloads/helm/releases*` (pure-Rust `sh.helm.release.v1` double-base64+gzip `<= 4 MiB`, `mask_k8s_resource_secrets`), `/workloads/k8s/{topology,rbac,rbac/check}` (`SubjectAccessReview`), K8s-over-Tunnel NAT relay (`k8s_relay.rs`, `:8081` HA compatible, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`), Step-Up + 4-Eyes on `helm.{rollback,uninstall}`, `kube-system` apply & `cluster.mutate`, `361/361` Rust+PG16 (`65` suites), `72/72` Vitest (`11` suites), `54/54` + Step-Up 5-Gate Live E2E PASS. |
| **Stage 3 `M4`** (`DONE`) | `DEC-020`, `LES-013` | Multi-agent (`d87f170`) | `0012_stage3_m4_logs_archive_and_otel_spans.sql` (`log_archives` + daily-partitioned `otel_spans`, `OTEL_SPAN_RETENTION_DAYS=7`, `26 -> 28` logical PG16 tables, `19` `FORCE`-RLS), multi-path `50 GiB` `O(log N)` binary-seek logs (`AGENT_LOG_PATHS` `source=path` + 1-level `*`, per-open `AGENT_ALLOWED_LOG_ROOTS` `(dev, ino)` TOCTOU containment), streaming `.gz`/`.zst` rotated reader (`common::log_archive` pure-Rust RFC 8878 `.zst` Raw/RLE + `flate2` `.gz`, `0` `zstd-sys` in `common` & non-dev `control-plane`), S3 Cold Archive (`FrameKind::LogArchiveManifest = 9`, `LOG_ARCHIVE_S3_URI` pinning, `<= 16 MiB` inflate bomb cap, pre-upload & whole-buffer `InStreamRedactor`, `DEFAULT_LOG_ARCHIVE_INTERVAL=60s`), `OtelPgSink` (`mpsc(1024)` + `UNNEST`), `/logs/{sources,archives*,traces*}` + `/observability/traces*`, 3-tab `/logs` Waterfall UI (`LES-013` `minmax(0, 1fr)` mobile card containment), `377/377` Rust+PG16 (`67` suites), `76/76` Vitest (`12` suites), `0` `data:font/` `vite build`, `54/54` + Mobile/Waterfall 5-Gate Live E2E `PASS`. |
| **Stage 3 `M5`** (`DONE`) | `DEC-021`, `LES-014` | Multi-agent (`e3e0328`) | `0013_stage3_m5_cert_radar_drift_and_rotation.sql` (`28 -> 30` logical tables, `19 -> 21` `FORCE`-RLS: `cert_radar_endpoints`, `config_drift_baselines`, `nodes.{prev_agent_token_hash,prev_token_expires_at}`, `auth_sessions.rotated_from_id`), Cert Expiry Radar (`CERT_RADAR_*`, `LOCK_CERT_RADAR`, `x509-parser` + `tokio-rustls` + `common::ssrf`, `<30d`/`<7d` deduplicated incidents), Host & Cluster Baseline Drift (`AgentCommand::CaptureHostBaseline`, `BASELINE_SYSCTL_ALLOWLIST`, SHA-256 diff, `Operator+` + Step-Up + 4-Eyes `accept-baseline`), Zero-Downtime Dual-Hash Grace Rotation (`60..=86400s` + fail-closed `AGENT_TOKEN_FILE` `0600` hot rotation + `LiveAgentToken::is_rotated()`), `LES-014` `<768px` `FilterToolbar` stacking, `391/391` Rust+PG16 (`69` suites), `81/81` Vitest (`13` suites), `0` `data:font/` `vite build`, `54/54` + DevSecOps 5-Gate Live E2E `PASS`. |
| **Stage 3 `M6`** (`NEXT`) | `DEC-022` | Multi-agent | `0014_stage3_m6_db_ha_and_incident_rca.sql` (`pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`, `workspace_members.telegram_user_id`; `30 -> 33` tables / `21 -> 24` `FORCE`-RLS), PG Streaming Replication HA & Guarded Standby Promotion (`AgentCommand::{InspectPgReplication, PromotePgStandby}`, `env:<KEY>` DSN, `Admin` + `30s` Step-Up `"pg.promote"` + mandatory 4-Eyes `ACTION_PG_PROMOTE` + `locked_until` CAS lease), Bounded Async Incident RCA (`mpsc(128)` + `Semaphore(2)` + `InStreamRedactor::redact_all` before heuristics/SSRF-pinned `LLM_RCA_ENDPOINT`), and `ConstantTimeEq` HMAC GitOps Webhooks + Interactive Telegram 4-Eyes (`approver_id != requested_by`), `0` new Cargo deps, preserving 9 routes & 9 API groups. |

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

## 3. Complete Live & Target File Tree (1 Cohesive Subject/File; `<= 1,600` prod, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests)

```text
k8sagents-rust/
├── Cargo.toml, Cargo.lock, deny.toml, Dockerfile, docker-compose.yml, deploy-agent.sh, .env.example
├── deploy/
│   ├── docker/Dockerfile.agent                    # static-debian12:nonroot (65532:65532)
│   ├── helm/k8sagents-{control-plane,agent}/      # EKS Helm charts (--migrate-only Job + partition CronJob)
│   ├── postgres/{init-roles.sh,docker-entrypoint-tls.sh}
│   ├── systemd/{k8s-control-plane,k8s-agent}.service
│   └── terraform/aws/                             # 6-module AWS VPC, RDS, S3 WORM, KMS/SM, EKS/ALB/WAF, Obs
├── crates/
│   ├── common/src/{lib,ids,error,backup_contracts,devsecops,docker_stacks,k8s_relay,log_archive,pki,redactor,s3,ssrf,tunnel}.rs
│   ├── control-plane/
│   │   ├── build.rs
│   │   ├── migrations/0001_identity_and_rbac.sql .. 0013_stage3_m5_cert_radar_drift_and_rotation.sql
│   │   ├── src/{main,lib,ephemeral,error,spa,terminal_relay,ws_registry}.rs
│   │   ├── src/config/{mod,auth,aws,ha,ops,migrator_cli}.rs
│   │   ├── src/http/{mod,middleware,probes,server,ws_keepalive}.rs
│   │   ├── src/auth/{mod,api_keys,handlers,jwt,lockout,oidc,oidc_http,oidc_identity,oidc_jwks,password,profile,rate_limit,rbac,refresh,session_handlers,step_up_handlers,totp,totp_handlers}.rs
│   │   ├── src/approvals/{mod,dto,handlers,service}.rs
│   │   ├── src/aws/{mod,creds,kms,rds_iam,secrets_manager,sts}.rs
│   │   ├── src/crypto/mod.rs
│   │   ├── src/db/{mod,audit_chain,partitions}.rs
│   │   ├── src/ha/{mod,advisory_leader,drain,event_bus,mesh,mesh_tests}.rs
│   │   ├── src/inventory/{mod,cluster_eks,clusters,drift,hosts,mtls_auth,node_state,pki,pty_proxy,pty_recording,shell_approval,token_rotation,tokens,tunnel_fleet,tunnel_hub,tunnel_session,tunnel_stream}.rs
│   │   ├── src/workloads/{mod,compose_spec,docker,docker_exec,docker_resources,k8s,k8s_client,k8s_exec_relay,k8s_helm,k8s_ops,k8s_pod_logs,k8s_pool,k8s_pss,k8s_rbac,k8s_streams,k8s_topology,rbac_scope,registries,stacks,unified,yaml_subset}.rs
│   │   ├── src/telemetry/{mod,handlers,ingest,queries,rollup}.rs
│   │   ├── src/logs/{mod,archive,query,ws_stream}.rs
│   │   ├── src/observability/{mod,metrics,otlp,traces}.rs
│   │   ├── src/alerts/{mod,cert_radar,channels,evaluator,incidents,notifiers,rules,slo}.rs
│   │   ├── src/backups/{mod,backup_alerts,gfs_retention,net_guard,policies,progress,restore,rollback,runs,s3_auditor,scheduler,storage_summary,verify}.rs
│   │   └── src/automation/{mod,audit,audit_siem,dispatch,invitations,members,playbooks,runner,settings}.rs
│   └── k8s-agent/
│       └── src/{lib,main,baseline,dispatcher,docker_images,docker_ops,docker_resources,docker_stacks,docker_swarm_unix,docker_unix,health,host_ops,k8s_relay,logs_archive,logs_coalesce,logs_query,logs_ring,logs_rotated,logs_watcher,mtls,pty_session,telemetry_proc,token_rotation,tunnel_client}.rs
│       └── src/{config/{mod,aws,k8s,logs,token_file},backup/{mod,aws_creds,codec,crypto_stream,exec_transport,mongo_driver,mysql_driver,path_jail,pg_driver,rdb_verifier,s3_writer,storage_guard,tar_guard,valkey_driver,volume_tar}}.rs
└── frontend-vue/src/
    ├── {main.ts,App.vue,style.css,router/index.ts,utils/format.ts,composables/useLogStream.ts}
    ├── api/{alerts,approvals,automation,backups,client,devsecops,hosts,k8sExtended,logs,registries,settings,telemetry,traces,workloads}.ts
    ├── stores/{appStore,authStore,terminalStore}.ts
    ├── assets/css/{tokens,base,primitives,shell}.css
    ├── components/layout/{AppShell,AppSidebar,TopHud,GlobalContextSelector,NotificationCenterPopover,CommandPaletteModal,TerminalBottomDock,MobileBottomBar}.vue
    ├── components/common/{PageHeader,CompactSummaryStrip,UnderlineTabs,FilterToolbar,OperationalTable,StatusDot,SlideOverDrawer,StepUpTotpModal,BaseIcon}.vue
    ├── components/overview/{NodeDiagnosticsDrawer,OnboardingChecklistCard,SaturationTrendsCanvas}.vue
    ├── components/hosts/{ClusterModal,ConfigDriftTab,DriftDiffDrawer,EnrollAgentModal,HostDetailDrawer,RotateHostTokenModal}.vue
    ├── components/alerts/{AddCertEndpointModal,AlertRuleModal,AlertRulesTab,CertExpiryRadarTab,IncidentDetailDrawer,IncidentsTab,SloTab}.vue
    ├── components/backups/{BackupJobLogDrawer,BackupPolicyDrawer,PoliciesTab,RestoreBackupModal,SnapshotsTab,StorageTab}.vue
    ├── components/workloads/{HelmReleaseDrawer,HelmReleasesTab,ImagesRegistriesTab,K8sApplyYamlModal,K8sRbacTab,K8sTopologyTab,ScaleModal,StackDeployModal,StackInspectDrawer,StacksTab,VolumesNetworksTab,WorkloadInspectorDrawer}.vue
    ├── components/logs/{LogArchiveQueryDrawer,LogArchivesTab,LogContextDrawer,LogStreamToolbar,LogVolumeHistogram,TraceWaterfallDrawer,TraceWaterfallTab,VirtualWindow}.vue
    ├── components/settings/{AuditDiffDrawer,AuditLedgerTab,ChannelsTab,GeneralSecurityTab,RbacAccessTab,RotateApiKeyModal,TotpEnrollModal}.vue
    ├── components/automation/{ExecutionOutputDrawer,PlaybookEditorDrawer}.vue
    └── views/{LoginView,OverviewView,HostsView,WorkloadsView,LogsView,AlertsView,BackupsView,AutomationView,SettingsView}.vue
```

## 4. 100% Architectural Traceability Matrix

### 30 Logical PostgreSQL 16 Tables (`0001..0013` LIVE: `14` Core + `10` Stage-1 HA/Zero-Trust + `2` Stage 3 `M2` + `2` Stage 3 `M4` + `2` Stage 3 `M5`; `21` `FORCE`-RLS; `0014` `M6` Expands `30 -> 33`, `24` RLS)

| Table(s) | Scope / Partitioning | DDL & RLS | Runtime Owner |
| :--- | :--- | :--- | :--- |
| `workspaces`, `users`, `workspace_members`, `auth_sessions` | Global identity & RBAC (`users.is_superadmin`, `locked_until`, `recovery_codes_hash`, `totp_last_step`, `token_kind`, `0013` `rotated_from_id`) | `T002`, `0006`, `0013` | `T004`, `T012`, Stage 1, `M5` (`DONE`) |
| `clusters`, `nodes` | RLS (`app.workspace_id`, `host_shell_approved`, `eks_sts`, `0011` `M3` `connection_mode`, `relay_node_id`, `in_cluster_sa`, `0013` `M5` `prev_agent_token_hash`, `prev_token_expires_at`) | `T002`, `0006`, `0011`, `0013` | `T005`, `T008`, `T009`, Stage 1, `M3` (`DONE`), `M5` (`DONE`) |
| `node_metrics_raw` (7d daily), `node_metrics_1m` (90d monthly) | RLS + Declarative Range Partition (`DROP TABLE`) | `T002` | `T006` |
| `alert_rules`, `incidents` | RLS (`window_secs`, `open`/`acknowledged`/`resolved`) | `T002` | `T010` |
| `backup_policies`, `backup_runs` | RLS (`SKIP LOCKED`, `'archived'` `0006`, `ON DELETE RESTRICT` `0008`, 5 drivers + `pre_restore`/progress `0009`) | `T002`, `0006`, `0008`, `0009` | `T011`, Stage 3 `M1` (`T017`–`T022` `DONE`) |
| `automation_playbooks`, `audit_events` (365d monthly append-only) | RLS + `HMAC-SHA256` chain + `REVOKE UPDATE, DELETE, TRUNCATE` (`app_user`) | `T002`, `0006`, `0008` | `T002` helper, `audit_siem.rs`, all mutators |
| `control_plane_replicas`, `user_identities`, `node_tunnel_routes` (`UNLOGGED`), `ephemeral_tokens` (`UNLOGGED`), `auth_rate_limits` (`UNLOGGED`) | Stage-1 Global/HA coordination (`:8081` mesh, OIDC, WS/Step-Up TTLs, lockout throttling) | `0006` | `ha`, `auth`, `inventory`, `ephemeral.rs` |
| `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state` | Stage-1 RLS (`0007` 4-Eyes check; `0008` `siem_last_seq`) | `0006`–`0008` | `automation`, `approvals`, `inventory`, `db` |
| `docker_stacks`, `container_registries` | Stage 3 `M2` `FORCE RLS` (`locked_until` CAS lease, `EnvelopeCipher` v2 registry creds) | `0010` | `workloads` (`stacks.rs`, `registries.rs`) `M2` (`DONE`) |
| `log_archives`, `otel_spans` (`OTEL_SPAN_RETENTION_DAYS=7` daily) | Stage 3 `M4` `FORCE RLS` (pinned `LOG_ARCHIVE_S3_URI` index & daily range-partitioned `otel_spans` via `DROP TABLE`) | `0012` | `logs` (`archive.rs`), `observability` (`traces.rs`), `db/partitions.rs` `M4` (`DONE`) |
| `cert_radar_endpoints`, `config_drift_baselines` | Stage 3 `M5` `FORCE RLS` (`21` total RLS tables; SSRF-hardened `https://` endpoints & SHA-256 host/cluster baselines) | `0013` | `alerts` (`cert_radar.rs`), `inventory` (`drift.rs`) `M5` (`DONE`) |

### 9 `/api/v1/*` Groups + Probes & 9 Frontend Routes

| Backend Module / Group | Endpoints | Task / Stage | UI Route(s) | UI Task |
| :--- | :--- | :--- | :--- | :--- |
| Kernel Probes | `/healthz`, `/readyz`, `/metrics` (fail-closed `METRICS_SCRAPE_TOKEN`) | `T003`, Stage 1 | App Shell + `/login` | `T013` |
| `auth` (Group 1) | `/api/v1/auth/*` (`login`, `mfa`, `oidc/*`, `refresh`, `totp`, `step-up`, `ws-ticket`, `api-keys{,/{id}/rotate}`) + `/api/v1/sessions/terminals/{stream_id}` | `T004`, Stage 1 + `ADR-010`, `M5` | `/login`, `/settings` (`RotateApiKeyModal`) | `T013`, `M5` (`DONE`) |
| `inventory` & `approvals` (Groups 2 & 3) | `/api/v1/agents/{tunnel,tokens,enroll,renew}`, `/api/v1/hosts/{...,enroll-tokens,revoke-cert,shell-approval,rotate-token,revoke-prev-token,drift*,drain,pty}`, `/api/v1/clusters/*` (`PUT /clusters/{id}` NAT relay `M3`), `/api/v1/approvals/*` | `T005`, `T008`, `T009`, Stage 1, `M3`, `M5` | `/hosts` (`Hosts`, `Baseline Drift`, `RotateHostTokenModal`) | `T014`, `M5` (`DONE`) |
| `workloads` (Group 4) | `/api/v1/workloads/*` (native `K8sClient` direct `:6443`/EKS STS & K8s-over-Tunnel NAT relay + `M3` `/k8s/{diff,apply,topology,rbac,rbac/check}` & `/helm/releases*` + Docker/Swarm `bollard` + `M2` `/docker/{stacks,volumes,networks,images}*` & `/registries*`) | `T008`, `T009`, Stage 1, `M2`, `M3` | `/workloads` (`Workloads` [`Resources`, `Helm Releases`, `Topology`, `RBAC`], `Compose Stacks`, `Volumes & Networks`, `Images & Registries`) | `T014` |
| `telemetry` (Group 5) | `/api/v1/metrics/{overview,nodes/{id}}` | `T006` | `/`, `/hosts` | `T014` |
| `logs` & `observability` (Group 6) | `/api/v1/logs/{query,histogram,sources,archives,archives/ship,archives/{id}/query,traces,traces/{trace_id},stream}` + `/api/v1/observability/traces*` (`ws-ticket` `WsScope::Logs`, `15s` DB fencing) | `T007`, `ADR-010`, `M4` (`0012`) | `/logs` (`Live & History`, `Cold Archives (S3)`, `OTel Traces` Waterfall) | `T014`, `M4` (`DONE`) |
| `alerts` (Group 7) | `/api/v1/alerts/{rules,slos,certs,certs/endpoints*,certs/scan}`, `/api/v1/incidents/*` | `T010`, `ADR-009`, `M5` | `/alerts` (`Active Triage & Rules`, `Certificate Radar`) | `T015`, `M5` (`DONE`) |
| `backups` (Group 8) | `/api/v1/backups/{policies,runs}` (`verify`, `restore`, `rollback`, `storage/summary`) | `T011`, Stage 1 (`0008`), `M1` (`0009`, `0cb7453`) | `/backups` | `T015`, `T021` (`DONE`) |
| `automation` (Group 9) | `/api/v1/automation/playbooks/*`, `/api/v1/settings/*` (12 Tier-3 policy fields), `/api/v1/workspaces/members*`, `/api/v1/members/invite`, `/api/v1/invitations/accept`, `/api/v1/audit/{,verify-chain}` | `T012`, Stage 1 + `ADR-010` | `/automation`, `/settings` | `T015` |
| Packaging & HA Infra | `rust-embed` SPA (`:8080`), `--migrate-only`, `--healthcheck`, static `musl` `./deploy-agent.sh`, Terraform + Helm, CI/CD (`deny.toml`) | `T016`, Stage 1 (`Waves 1.1–1.6`) | All 9 routes | `T016`, Stage 2 (`DONE`, `5de03bd`) |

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

## 6. Stage 3 `M1` (`DONE — 6/6`, `0cb7453`, `DEC-017`) — Enterprise Multi-DB Backups & Safe-Recovery (`Wave 6A`–`6F`: `T017`–`T022`, Migration `0009`)

| Wave | Task IDs | Concurrency | Gate / Exit Criteria |
| :--- | :--- | :--- | :--- |
| **Wave 6A** (`DONE`) | [T017](./done/017-stage3-m1-common-contracts-and-migration-0009.md) | 1 (`rust-backend-coder` + `database-engineer`) | Migration `0009_stage3_m1_enterprise_backups.sql` (`24` PG16 tables preserved); `BackupDriver` (5 drivers), `FrameKind::BackupProgress = 8`, `BackupDriverOptions`, `RetentionPolicySpec`, and workspace match-arm compatibility tested. |
| **Wave 6B** (`DONE`) | [T018](./done/018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md) | 1 (`rust-backend-coder`) | `exec_transport` (Host + `#[cfg(unix)]` `bollard` Docker) + `#[cfg(unix)]` `rustix::fs::statvfs` disk guard (`temp_dir` / `dest_uri`) + throttling + `pg_driver`/`volume_tar` atomic swap (`ade167e`). |
| **Wave 6C** (`DONE`) | [T019](./done/019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md) | 1 (`rust-backend-coder`, depends on `T018`) | `mysql`/`mongodb`/`valkey` (`rdb_verifier` CRC-64/Jones + AOF stop-swap `15s` `PING` auto-rollback) layered on `T018` (`#[cfg(unix)]` `bollard` upload/exec + `MONGODB_URI` stdin JS for `mongosh`, `96b6642`). |
| **Wave 6D** (`DONE`) | [T020](./done/020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md) | 1 (`rust-backend-coder`) | `202 Accepted` async jobs, `BackupProgress` + `scheduler.rs` unified `timeout_secs` lease, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000` (`4h` HA peer RPC), Cross-Node/Clone/`pre_restore`/`/rollback` (`Admin` + Step-Up + `require_four_eyes`), `s3_auditor` presign TTL `clamp(1, 3600)`, `auto_verify`, GFS `s3_worm` `'archived'` preservation, `/storage/summary`, `backup_alerts.rs` (`e6d419c`). |
| **Wave 6E** (`DONE`) | [T021](./done/021-phase2-1-vue3-enterprise-backups-console.md) | 1 (`frontend-coder`) | `/backups` 5-driver policy drawer + Phase-1 copy update, `2000ms` live progress + `BackupJobLogDrawer.vue`, 3-layer `RestoreBackupModal.vue` (`mode: 'restore' | 'rollback'`) + `rollbackBackupRun()`, `StorageTab.vue` summary (`0cb7453`). |
| **Wave 6F** (`DONE`) | [T022](./done/022-phase2-1-live-pg16-and-5gate-e2e.md) | 1 (`rust-backend-coder` + `qa-test-engineer`) | Live PG16 migration `0009`, `324/324` Rust+PG16 tests, `57/57` Vitest, and `66/66` 5-Gate Live E2E (`1440x900`, `768x1024`, `375x812` Dark/Light). |

### Stage 3 `M1` Dependency DAG

```mermaid
flowchart TD
  T011["T011 (DONE): Phase 1 Backups"] --> T017["T017 (DONE): Common Contracts & Migration 0009"]
  S1["Stage 1 (DONE): Waves 1.1-1.6 + ADR-010 (0006..0008, 24 Tables)"] --> T017
  S2["Stage 2 (DONE): UI/UX v2 Overhaul (5de03bd / DEC-016)"] --> T021
  T017 --> T018["T018 (DONE): Exec Transport, statvfs Guard & PG/Volume"]
  T017 --> T019["T019 (DONE): MySQL, MongoDB & Valkey CRC-64/AOF"]
  T018 --> T019
  T017 --> T020["T020 (DONE): Control-Plane 202, Rollback, GFS & Alerts"]
  T018 --> T020
  T019 --> T020
  T020 --> T021["T021 (DONE): Vue 3 /backups 5-Driver & 3-Layer Restore"]
  T020 --> T022["T022 (DONE): Live PG16 & 5-Gate E2E"]
  T021 --> T022
```

### Stage 3 `M1` Task Catalog (`017`–`022` — All `6/6` Completed & Archived in `done/`)

17. [017-stage3-m1-common-contracts-and-migration-0009.md](./done/017-stage3-m1-common-contracts-and-migration-0009.md)
18. [018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md](./done/018-phase2-1-agent-exec-transport-disk-guard-and-pg-volume-upgrade.md)
19. [019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md](./done/019-phase2-1-agent-mysql-mongodb-and-valkey-drivers.md)
20. [020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md](./done/020-phase2-1-control-plane-async-jobs-safe-restore-gfs-and-alerts.md)
21. [021-phase2-1-vue3-enterprise-backups-console.md](./done/021-phase2-1-vue3-enterprise-backups-console.md)
22. [022-phase2-1-live-pg16-and-5gate-e2e.md](./done/022-phase2-1-live-pg16-and-5gate-e2e.md)

---

## 7. Master Roadmap: Stage 2 & Stage 3 `M1–M5` (`DONE`) -> Stage 3 `M6` (`NEXT / IN PROGRESS`, `DEC-022`, `0014`)

| Stage / Milestone | Epic Title | Scope & Core Engineering Objectives | Prerequisite |
| :--- | :--- | :--- | :--- |
| **Stage 2** (`DONE`, `5de03bd`) | **Enterprise UI/UX v2 Overhaul** | Browser OIDC `303` redirect (`?mode=browser\|json`), `vite.config.ts` `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot`, persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock, neutral obsidian/zinc 4-tier `tokens.css`, `NotificationCenterPopover`, dynamic `Ctrl+K`, Metric Ledger, flush `FilterToolbar`, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `/settings`, `51/51` Vitest, `276/276` PG16 Rust, `54/54` 5-Gate Live E2E PASS. | Stage 1 (`DONE`) |
| **Stage 3 `M1`** (`DONE`, `0cb7453`) | **Multi-DB Streaming Backups & DR (`T017–T022`)** | `postgres`/`volume_dir`/`mysql`/`mongodb`/`valkey` (`CRC-64/Jones` + AOF rollback), `docker:<container>/...` exec, async `202`, `FrameKind::BackupProgress = 8` lease renewal, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000` (`4h`), `statvfs`, `bwlimit_kbps`, `pre_restore`/rollback (`Admin` + Step-Up + `require_four_eyes`), GFS `s3_worm` `'archived'` preservation, `auto_verify`, Critical failure alerts (`0009`), `324/324` Rust+PG16, `57/57` Vitest, `66/66` 5-Gate Live E2E PASS. | Stage 2 (`DONE`) |
| **Stage 3 `M2`** (`DONE`, `e079590`) | **Docker Compose/Stacks, Volumes, Networks, Images & Container Registry Manager** | Migration `0010_stage3_m2_docker_stacks_and_registries.sql` (`docker_stacks` with `locked_until` CAS lease + `container_registries`, `24 -> 26` PG16 tables, `17` `FORCE`-RLS, `app_user`, `EnvelopeCipher` v2 registry creds); pure-Rust `yaml_subset` `DockerStackSpec` (zero shell `docker compose`, `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS` on bind mounts, blocking `privileged`/`host-pid`/`docker.sock`), ephemeral `DockerCredentials` over TLS tunnel, canonical Step-Up + 4-Eyes `LES-012` tx order, `--z-stepup: 140`, 4-section `/workloads` UI, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up 5-Gate Live E2E PASS. | `M1` (`DONE`, `0cb7453`) |
| **Stage 3 `M3`** (`DONE`, `728e888`) | **K8s/EKS YAML Diff/SSA, Pure-Rust Helm v3, Topology, RBAC & NAT Relay (`0011`)** | Migration `0011_stage3_m3_k8s_nat_relay_and_helm.sql` (`clusters.{connection_mode,relay_node_id}` & `in_cluster_sa` preserving `26` PG16 tables & `17` `FORCE`-RLS), `PUT /api/v1/clusters/{id}` (`cluster.mutate`), `POST /api/v1/workloads/k8s/{diff,apply}` (`1..=16` multi-doc SSA), pure-Rust Helm v3 Release Inspector/Lifecycle (double-base64+gzip `Secret`s bounded `<= 4 MiB`, `mask_k8s_resource_secrets`), Service Topology DAG, RBAC `SubjectAccessReview`, K8s-over-Tunnel NAT relay (`k8s_relay.rs`, `:8081` HA peer compatible, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`), Step-Up + 4-Eyes on `helm.{rollback,uninstall}`, `kube-system` apply & `cluster.mutate`, `361/361` Rust+PG16 (`65` suites), `72/72` Vitest (`11` suites), `54/54` + Step-Up 5-Gate Live E2E PASS. | `M2` (`DONE`, `e079590`) |
| **Stage 3 `M4`** (`DONE`, `d87f170`) | **Multi-Path `50 GiB` `O(log N)` Logs, `.gz`/`.zst` Rotated Reader, S3 Cold Archive & OTel Traces (`0012`)** | Migration `0012_stage3_m4_logs_archive_and_otel_spans.sql` (`log_archives` + daily-partitioned `otel_spans`, `OTEL_SPAN_RETENTION_DAYS=7`, `26 -> 28` logical PG16 tables, `19` `FORCE`-RLS), multi-path `50 GiB` `O(log N)` binary-seek logs (`AGENT_LOG_PATHS` `source=path` + 1-level `*`, per-open `AGENT_ALLOWED_LOG_ROOTS` `(dev, ino)` TOCTOU containment), streaming `.gz`/`.zst` rotated reader (`common::log_archive` pure-Rust RFC 8878 `.zst` Raw/RLE + `flate2` `.gz`, `0` `zstd-sys` in `common` & non-dev `control-plane`), S3 Cold Archive (`FrameKind::LogArchiveManifest = 9`, `LOG_ARCHIVE_S3_URI` pinning, `<= 16 MiB` inflate cap, pre-upload & whole-buffer `InStreamRedactor`, `DEFAULT_LOG_ARCHIVE_INTERVAL=60s`), `OtelPgSink` (`mpsc(1024)` + `UNNEST`), `/logs/{sources,archives*,traces*}` + `/observability/traces*`, 3-tab `/logs` Waterfall UI (`LES-013` `minmax(0, 1fr)`), `377/377` Rust+PG16 (`67` suites), `76/76` Vitest (`12` suites), `0` `data:font/` `vite build`, `54/54` + Mobile/Waterfall 5-Gate Live E2E `PASS` (supersedes `Phase 2.2`). | `M3` (`DONE`, `728e888`) |
| **Stage 3 `M5`** (`DONE`, `e3e0328`) | **DevSecOps Cert Radar, Baseline Drift & Zero-Downtime Token/API-Key Grace Rotation (`0013`)** | Migration `0013_stage3_m5_cert_radar_drift_and_rotation.sql` (`28 -> 30` logical PG16 tables, `19 -> 21` `FORCE`-RLS: `cert_radar_endpoints`, `config_drift_baselines`, `nodes.{prev_agent_token_hash,prev_token_expires_at}`, `auth_sessions.rotated_from_id`), Cert Expiry Radar (`CERT_RADAR_{INTERVAL_SECS=3600,WARN_DAYS=30,CRIT_DAYS=7}`, `LOCK_CERT_RADAR`, `x509-parser` + `tokio-rustls` + `common::ssrf`, `<30d`/`<7d` deduplicated incidents), Host & Cluster Baseline Drift Detection (`AgentCommand::CaptureHostBaseline`, `BASELINE_SYSCTL_ALLOWLIST`, SHA-256 diff, `Operator+` + Step-Up + 4-Eyes `ACTION_DRIFT_ACCEPT = "drift.accept_baseline"`), Zero-Downtime Dual-Hash Grace Rotation (`60..=86400s` on `POST /api/v1/hosts/{id}/rotate-token`, `revoke-prev-token`, and `POST /api/v1/auth/api-keys/{id}/rotate`; `AGENT_TOKEN_FILE` atomic `0600` swap + `LiveAgentToken::is_rotated()`), `LES-014` `<768px` `FilterToolbar` stacking, `391/391` Rust+PG16 (`69` suites), `81/81` Vitest (`13` suites), `0` `data:font/` `vite build`, `54/54` + DevSecOps 5-Gate Live E2E `PASS` (supersedes `Phase 2.4`). | `M4` (`DONE`, `d87f170`) |
| **Stage 3 `M6`** (`NEXT / IN PROGRESS`, `DEC-022`) | **DB Replication HA, Guarded Promotion & Async Incident RCA (`0014`)** | Migration `0014_stage3_m6_db_ha_and_incident_rca.sql` (`pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`, `workspace_members.telegram_user_id`; expanding `30 -> 33` tables / `21 -> 24` `FORCE`-RLS), PG Streaming Replication HA & Guarded Standby Promotion (`AgentCommand::{InspectPgReplication, PromotePgStandby}`, `env:<KEY>` DSN, `Admin` + `30s` Step-Up `"pg.promote"` + mandatory 4-Eyes `ACTION_PG_PROMOTE` + `locked_until` CAS lease), Bounded Async Incident RCA (`mpsc::channel(128)` + `Semaphore(2)`, `InStreamRedactor::redact_all` before heuristic/SSRF-pinned `LLM_RCA_ENDPOINT`), and `ConstantTimeEq` HMAC GitOps Webhooks + Interactive Telegram 4-Eyes Callback (`approver_id != requested_by`), `0` new Cargo deps & preserving 9 routes / 9 API groups (supersedes `Phase 2.3` + `2.5`). | `M5` (`DONE`, `e3e0328`) |
