# Product Specification — `k8sagents-rust`

> **Single Source of Truth** — Zero-SSH Self-Hosted Infrastructure Control Plane (`1–200` Nodes).
> **Canonical Counts**: `3` Crates (`2` binaries, zero-C `deny.toml`) · `8` Core Backend Modules + Stage-1 `approvals`/`ha`/`aws`/`crypto`/`observability` · **`24` PostgreSQL 16 Tables (`0001..0009` LIVE: `14` Phase-1 core + `10` Stage-1 HA/Zero-Trust [`7` logged + `3` `UNLOGGED`]; `M2` `0010` -> `26`)** · `9` Frontend Routes (`/login` + `8` Sidebar Screens).

---

## 1. Product Vision & Scope

`k8sagents-rust` is a lightweight, security-first self-hosted control plane for managing **`1–200` hybrid nodes** across **Bare-Metal Linux Hosts**, **Standalone Docker**, **Docker Swarm**, and **Kubernetes / AWS EKS** clusters—without opening inbound SSH or agent ports on any managed machine.

### Architectural Pillars
1. **3-Crate Pure-Rust 2024 Core (`2` Binaries, Zero-C `deny.toml`)**:
   - `crates/common`: Shared DTOs, ID newtypes, `TunnelFrame` multiplexed RPC (`tunnel.rs`), compiled `AgentCommand`/`AgentResponse` enums, `BackupDriver`/`BackupProgressFrame` (`backup_contracts.rs`), `InStreamRedactor` (`redactor.rs`), `common::{s3,pki,ssrf}`.
   - `crates/control-plane` (`:8080`, optional `:8081` HA mesh / `:8443` mTLS, `--healthcheck`, `--migrate-only`): Axum API/WS server, 8 core + 5 Stage-1 modules, 24-table PG16 store (`0001..0009`) with 15-table `FORCE RLS` & `SKIP LOCKED`, direct LAN `:6443` / EKS STS `Option<kube::Client>`, embedded Vue 3 SPA (`rust-embed`).
   - `crates/k8s-agent` (`127.0.0.1:9100` loopback + `--healthcheck` + Outbound WSS/mTLS): Static `musl` binary (`8–14 MiB` RSS, `< 20 MiB` hard cap), `4 MiB` circular log slab, `8 KB` `memchr` SIMD scanner, fail-closed root jails, local `env:*` backup execution across Host + `bollard` Docker (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` CRC-64/Jones + AOF auto-rollback), `statvfs` guard, `zstd` + `X25519` + `AES-256-GCM`.
2. **Zero-SSH Outbound Tunnel & mTLS PKI**: Managed nodes run only an outbound Keep-Alive WSS/TLS or ECDSA P-256 mTLS tunnel (`k8se_` enrollment, 50% TTL renewal, PG CRL); interactive troubleshooting uses audited `Container Exec WS` or triple-gated (`AGENT_ENABLE_HOST_SHELL=false` default + `nodes.host_shell_approved`), `admin` + `30s` Step-Up TOTP `Host PTY WS` (with optional S3 `.cast.gz.enc` recording).
3. **Calm Enterprise Operational UI (`Stage 2 COMPLETE`, `5de03bd`)**: Neutral obsidian/zinc 4-tier dark/light `tokens.css`, self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next` icons, single-legend `uPlot` canvas charts, persistent multi-tab `@xterm/xterm` bottom dock, `NotificationCenterPopover`, `VirtualWindow` 60 FPS log streaming, and CSP-strict `build.assetsInlineLimit: 0`.

---

## 2. Target User Personas & RBAC Mapping (`admin | operator | viewer`)

| Persona | Canonical Role | Fleet Size | Primary Goals & Workflows |
| :--- | :--- | :--- | :--- |
| **Solo Self-Hoster / Platform Owner** | `admin` | `1–15` nodes | Deploy single binary + PG16 in 5 minutes; enroll VPS/homelab nodes; configure encrypted `postgres` & `volume_dir` backups to S3 WORM or NFS; manage users & Host PTY. |
| **DevOps / SRE Lead** | `admin` | `15–200` nodes | Isolate environments via PostgreSQL RLS workspaces (migration `0001` seeds initial `default` workspace `00000000-0000-0000-0000-000000000001`; all tenant routes require explicit `X-Workspace-Id` with zero silent runtime fallback); enforce TOTP 2FA & 30s Step-Up gates; manage alert rules, playbooks, and audit exports. |
| **On-Call Engineer** | `operator` | `1–200` nodes | Triage active incidents (`ack`/`resolve`); inspect live `100 ms` micro-batched logs; scale/restart/rollback K8s & Docker workloads; drain nodes (with Step-Up); run Container Exec WS. |
| **Auditor / Read-Only Reviewer** | `viewer` | `1–200` nodes | Inspect overview telemetry, host health, workload status, logs, alert history, and backup verification ledger without mutation permissions. |

---

## 3. Canonical Zero-SSH Workflow

1. **Control Plane Boot**: Admin runs `--migrate-only` (or auto-migrates `0001..0009`) against PostgreSQL 16, starts `control-plane :8080` (`< 500 ms` cold start), and signs in at `/login` (Argon2id + TOTP 2FA or PKCE OIDC SSO).
2. **Agent Enrollment**: In `/hosts`, `admin` issues a `15m` `k8se_` mTLS enrollment token (`POST /api/v1/hosts/enroll-tokens`, Step-Up) or legacy `k8sa_` token (`POST /api/v1/agents/tokens`) and installs `k8s-agent` via `./deploy-agent.sh` or Helm DaemonSet.
3. **Outbound Connection**: `k8s-agent` binds only `127.0.0.1:9100` (zero open edge ports) and establishes an outbound WSS/mTLS tunnel to `/api/v1/agents/tunnel`, streaming telemetry (`15s`) and scrubbed `memchr` logs (`4 MiB` slab).
4. **Daily Operations**: Operators monitor `/` (`Overview`), inspect `/workloads` & `/logs`, respond to `/alerts`, schedule encrypted `/backups`, and run `/automation` typed playbooks (`FOR UPDATE SKIP LOCKED`).
5. **Step-Up & 4-Eyes Privilege Gate**: High-risk actions (**Restore Backup**, **Rollback Backup**, **Delete Cluster/Node**, **Drain Node**, **Host PTY**, **Issue Enroll Token**) require fresh `30s` TOTP confirmation (`StepUpTotpModal`) (+ optional 4-Eyes `change_requests`) and append to the tamper-evident `HMAC-SHA256` `audit_events` hash chain.

---

## 4. Canonical 9 Frontend Routes & Acceptance Criteria

| # | Route | Group | Core Acceptance Criteria |
| :--- | :--- | :--- | :--- |
| 1 | `/login` | Public | Split-screen layout, email/password (`Argon2id`) + Step-2 TOTP/Recovery MFA + browser OIDC SSO (`?mode=browser\|json`, `#oidc_mfa=`/`#oidc_enroll=`); redirects unauthenticated routes to `/login?redirect=...`. |
| 2 | `/` | Operations | Compact horizontal `OnboardingChecklistCard`, Metric Ledger `CompactSummaryStrip`, single-legend `uPlot` `SaturationTrendsCanvas`, sorted host/node table (unhealthy first; offline nodes render `--`), `NodeDiagnosticsDrawer`. |
| 3 | `/hosts` | Operations | `?tab=hosts\|clusters`; agent enrollment modal; outbound tunnel status & RTT; `StepUpTotpModal` on `Drain Node`, `Delete`, and `Host PTY` (opened in persistent `TerminalBottomDock`). |
| 4 | `/workloads` | Operations | `?tab=deployments\|containers\|explorer`; K8s Deployments/Pods/Explorer (`:6443`) + Standalone Docker & Swarm (`bollard`); scale/restart/rollback/YAML apply + Exec WS (persistent `TerminalBottomDock`) + Pod SSE logs. |
| 5 | `/logs` | Operations | `100 ms` micro-batch WS stream (`<= 200` lines/batch), `VirtualWindow` 60 FPS scroll, `InStreamRedactor` + `[repeated xN]`, `journalctl` + ring history query, dropped-frame alert banner. |
| 6 | `/alerts` | Governance | `?tab=incidents\|rules\|slo`; Master-Detail `info`/`warning`/`critical` incident triage (`open -> acknowledged -> resolved`), alert threshold rules & silences, 30d SLO error-budget rollup. |
| 7 | `/backups` | Governance | `?tab=snapshots\|policies\|storage`; **LIVE (`0cb7453`, `0009`)**: `postgres`/`volume_dir`/`mysql`/`mongodb`/`valkey` (CRC-64/Jones + AOF rollback), Host + `docker:<container>/...` exec, `statvfs` guard, `bwlimit_kbps`, `zstd`+`X25519`+`AES-256-GCM`, async `202` progress (`FrameKind::BackupProgress = 8`, `BackupJobLogDrawer`), `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `auto_verify`, GFS `s3_worm` `'archived'` preservation (`ON DELETE RESTRICT` `0008`), 3-layer `RestoreBackupModal` (`pre_restore`/rollback & cross-node/clone restore with `Admin` + Step-Up + `require_four_eyes`), `StorageTab`, and Critical failure incident alerts. |
| 8 | `/automation` | Governance | `?tab=playbooks\|history`; `incident`/`node_offline`/`cron` triggers bound strictly to compiled `AgentCommand` enum variants (zero arbitrary shell scripts); execution output drawer. |
| 9 | `/settings` | Governance | `?tab=general\|access\|channels\|audit`; 2-column horizontal `.setting-row-h` workspace prefs (12 Tier-3 policy fields incl. TTLs, `audit_retention_days`, SLO, Step-Up + 4-Eyes security-downgrade gate), TOTP 2FA setup, X25519 public key config, RBAC (`admin|operator|viewer`), invitations, Webhook/Telegram channels, `audit_events` HMAC chain ledger. |

---

## 5. Locked 3-Stage Roadmap (`Stage 1` -> `Stage 2` -> `Stage 3 M1–M6`)

### Stage 1 — Enterprise AWS Multi-AZ HA & Zero-Trust Foundation (`Waves 1.1–1.6` + `ADR-010` Complete on `main`)
- **Core + HA/Zero-Trust**: All 3 crates (2 binaries), 8 core + 5 Stage-1 modules (`approvals`, `ha`, `aws`, `crypto`, `observability`), **`24` PostgreSQL 16 tables across migrations `0001..0008`** (`14` Phase-1 core + `10` Stage-1 HA/Zero-Trust [`7` logged + `3` `UNLOGGED`]) with `15`-table `FORCE RLS`, 9 frontend routes (`rust-embed` Vue 3 SPA).
- **Enterprise Auth, PKI & Governance**: `EdDSA` JWT + `JWT_VERIFYING_KEYS_JSON`, PKCE OIDC SSO (`user_identities`), pre-workspace Tier-2 `>= 5` failure lockout (`AUTH_LOCKOUT_*`), `4-Eyes` `change_requests` (`0007`), ECDSA P-256/SPIFFE mTLS PKI/CRL (`k8se_` + `:8443` + `AGENT_MTLS_PROXY_HEADER_MODE=off` + atomic edge `staging/backup/COMMITTING`), EKS STS (`eks_sts`), pure-Rust KMS/Secrets Manager (`6`-key `ALLOWED_SECRET_OVERLAY_KEYS`)/RDS `verify-full`+IAM, audit HMAC hash chain + per-workspace SIEM S3 Object Lock (`0008`), HA WS/PTY kill switch across active + draining peers (`15s`/`30s` DB fencing), fail-closed `METRICS_SCRAPE_TOKEN` `/metrics`, `LOG_FORMAT=json` + OTLP/HTTP, `--migrate-only` & `--healthcheck` Distroless `nonroot` (`65532:65532`) containers, `deny.toml` zero-C supply chain, 6-module AWS Terraform, and 2 EKS Helm charts.
- **Backups (`LIVE on HEAD`)**: `postgres` + `volume_dir` streaming encrypted backups with fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` and `0008` `ON DELETE RESTRICT` WORM guard.

### Stage 2 (COMPLETE — `5de03bd` / `DEC-016`) — Enterprise UI/UX v2 Overhaul
- Browser OIDC `303` redirect flow (`?mode=browser|json&redirect=/...`, `#oidc_mfa=`/`#oidc_enroll=`, `Cache-Control: no-store`, pre-consume CSRF check), `vite.config.ts` `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot` (`SaturationTrendsCanvas`), persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock (`TerminalBottomDock`, `stores/terminalStore.ts`), `NotificationCenterPopover` (4-Eyes + incidents), dynamic `Ctrl+K`, neutral obsidian/zinc 4-tier `tokens.css`, Metric Ledger `CompactSummaryStrip`, flush `FilterToolbar`, `MobileBottomBar` `More` drawer toggle, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `.setting-row-h` `/settings`, humanized enum/UUID formatters, `51/51` Vitest (`8` suites), `276/276` PG16 Rust (`56` suites), and `54/54` 5-Gate Live E2E PASS.

### Stage 3 (`M1` COMPLETE `0cb7453` / `DEC-017` -> `M2` NEXT / IN PROGRESS `DEC-018` -> `M3–M6` QUEUED)
- **`M1` (`COMPLETE`, `0cb7453` / `DEC-017`)**: Multi-DB Async Backups (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` CRC-64/Jones + AOF rollback, `docker:<container>/...` exec, `202 Accepted`, `FrameKind::BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000` `4h` HA RPC, `statvfs`, `bwlimit_kbps`, `pre_restore`/rollback, GFS `s3_worm` `'archived'` preservation, `auto_verify`, `Admin` + Step-Up + `require_four_eyes` on `/restore` & `/rollback`, Critical failure incident alerting — `T017–T022`, migration `0009_stage3_m1_enterprise_backups.sql`, `324/324` Rust+PG16, `57/57` Vitest, `66/66` 5-Gate Live E2E PASS).
- **`M2` (`NEXT / IN PROGRESS`, `DEC-018`)**: Docker Compose/Stacks, Volumes, Networks & Container Registry Manager (`0010_stage3_m2_docker_stacks_and_registries.sql`, `docker_stacks` + `container_registries`, `24 -> 26` PG16 tables, `FORCE RLS`, `app_user`, `EnvelopeCipher` v2 registry creds, pure-Rust `yaml_subset` `DockerStackSpec`, zero shell `docker compose`, `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS`, blocking `privileged`/`host-pid`/`docker.sock`, ephemeral `DockerCredentials` over TLS tunnel, Step-Up + 4-Eyes on destructive deletes).
- **`M3`**: K8s/EKS YAML Editor, Helm v3 Release UI/API (`/workloads?tab=helm`), Service Topology, RBAC Inspector & K8s-over-Tunnel NAT relay (maps `Phase 2.5`).
- **`M4`**: Multi-Path `50 GB` `O(log N)` Logs, `.gz`/`.zst` rotated reader, optional S3 `.zst` Cold Archive (`> 200` nodes) & OTel Traces UI (maps `Phase 2.2`).
- **`M5`**: DevSecOps Cert Expiry Radar, Host/Cluster Drift Detection & Automated Credential/Token Rotation (maps `Phase 2.4`).
- **`M6`**: DB Replication HA, Lag Monitoring, Failover Console & Async LLM Incident RCA + Telegram/GitOps workflows (maps `Phase 2.3` + `2.5`).
