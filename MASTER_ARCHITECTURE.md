# `k8sagents-rust` — Master Architecture

> Single-Source-of-Truth architectural specification for `k8sagents-rust`: a Zero-SSH, self-hosted Multi-AZ HA infrastructure control plane for Bare-Metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes / AWS EKS clusters (**1–200 nodes**).

## 1. System Envelope & Design Goals

- **Target Fleet Scale**: **1–200 managed nodes** (bare-metal Linux hosts, Docker Standalone/Swarm engines, and Kubernetes/EKS clusters) with zero external caches, message brokers, or external time-series engines.
- **Zero-SSH Control Model**: Managed hosts run a lightweight outbound-only static `musl` agent (`k8s-agent`) with **zero external listening ports**. Host shell PTY access is disabled by default (`AGENT_ENABLE_HOST_SHELL=false`), audited via `asciinema v2` S3 recordings, and gated by TOTP step-up verification plus live HA termination.
- **Single-Database HA Simplicity**: PostgreSQL 16 (with optional AWS RDS IAM + `sslmode=verify-full`) handles relational inventory, `SKIP LOCKED` job scheduling, `LISTEN/NOTIFY` event distribution, advisory leader locks, partitioned time-series metrics, Row-Level Security (`FORCE ROW LEVEL SECURITY` under non-owner `app_user` `NOBYPASSRLS`), and tamper-evident HMAC audit chains.
- **Stage 3 `M3` Verified Counts (`0001..0011`, `728e888`)**: **3 crates** (**2 binaries**, plus `--healthcheck` / `--migrate-only` modes), **8 core + 5 Stage-1 backend modules**, **26 PostgreSQL 16 tables LIVE** (`14` Phase-1 core + `10` Stage-1 [`7` logged + `3` `UNLOGGED`] + `2` Stage 3 `M2` [`docker_stacks`, `container_registries`], extended by `0011` `clusters.{connection_mode,relay_node_id}` & `in_cluster_sa`; `17` `FORCE`-RLS tables; `0012` `M4` expands `26 -> 28` tables / `19` `FORCE`-RLS), **9 canonical `/api/v1/*` route groups** (+ `/healthz`, `/readyz`, `/metrics`), **9 frontend routes** (`/login` + **8 operational sidebar screens**), and a **zero-C Pure-Rust supply chain** (`deny.toml`).

## 2. End-to-End Topology

```mermaid
flowchart LR
  Browser["Operator Browser (Vue 3 SPA)"] -->|"HTTPS / WSS / SSE (:8080)"| CP["control-plane (:8080 Axum + Tower)"]
  DevUI["Vite Dev Server (:3000)"] -.->|"Dev Proxy /api/*"| CP
  CP <-->|"HA HMAC Mesh (:8081) + PG LISTEN/NOTIFY"| Peer["Peer Replicas (:8080 / :8081)"]
  CP -->|"Direct LAN :6443 / EKS STS (K8sClient)"| K8s["Kubernetes / EKS API Server (:6443)"]
  CP -->|"SQLx TLS + RLS + SKIP LOCKED"| PG["PostgreSQL 16 / RDS (26 Tables, 0001..0011)"]
  Agent["k8s-agent (127.0.0.1:9100 health only)"] -->|"Outbound WSS/TLS (:8080) or Direct mTLS (:8443)"| CP
  Agent -->|"AgentCommand::K8sApiProxy (NAT Relay)"| K8s
  Agent -->|"Unix Socket"| Docker["/var/run/docker.sock (Standalone, Swarm & Compose)"]
  Agent -->|"Read /proc + inotify 4 MiB Ring + Atomic PKI"| Host["Bare-Metal Linux Host"]
  CP -->|"KMS / Secrets Manager / S3 SIEM WORM / PTY .cast.gz.enc / OTLP"| AWS["AWS / S3-Compatible Services"]
  Agent -->|"zstd + X25519 + AES-256-GCM Multipart Stream"| Backup["S3 Write-Only/WORM or Local/NFS"]
```

## 3. Cargo Workspace (Rust 2024 — 3 Crates, 2 Binaries)

| Crate | Kind | Bind / Footprint | Responsibility |
| :--- | :--- | :--- | :--- |
| `crates/common` | Library | Pure-Rust domain (`0` DB/HTTP runtime server deps) | Shared DTOs, validated domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums (`tunnel.rs`), Compose/registry wire contracts (`docker_stacks.rs`), K8s NAT relay wire contracts (`k8s_relay.rs`, `700 KiB` bounded response inside `1 MiB` frame), `InStreamRedactor` (`redactor.rs`), pure-Rust ECDSA P-256 / SPIFFE PKI (`pki.rs`), SigV4 + S3 streaming (`s3.rs`), and SSRF net guards (`ssrf.rs`). |
| `crates/control-plane` | Binary | `:8080` (`:8081` mesh, optional `:8443` mTLS, dev Vite `:3000`) | Central REST/WS/SSE server (`axum`, `tower`, `tower-http`), PG16 state + `SKIP LOCKED` + advisory locks (`sqlx` + `rustls` + `sqlx::migrate!`), native pure-Rust `K8sClient` (`Option<K8sClient>` direct `:6443`/EKS STS & K8s-over-Tunnel NAT relay), Outbound Agent Tunnel Hub, embedded Vue 3 SPA (`rust-embed`), `--healthcheck`, and `--migrate-only`. |
| `crates/k8s-agent` | Binary | `127.0.0.1:9100` (health only), **0 external ports** | Static `musl` Linux binary (`#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU), outbound WSS/TLS or mTLS tunnel with crash-safe atomic disk cert commit (`staging/backup/COMMITTING`), `/proc` collector (`tokio::sync::watch`), `bollard` Docker/Swarm/Compose stacks, volumes, networks & images (`docker_{stacks,resources,images}.rs`), outbound K8s NAT relay (`k8s_relay.rs`, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false`), `4 MiB` circular log ring, streaming encrypted backups, opt-in TOTP Host PTY, `--healthcheck`. |

### Locked Pure-Rust Stack & Supply-Chain Gate (`deny.toml`)

- **Async, HTTP & DB**: `tokio`, `axum`, `tower`, `tower-http`, `tokio-tungstenite`, `sqlx` (PG16 + `rustls` + `sqlx::migrate!`), native `K8sClient` (`hyper` + `hyper-util` + `tokio-rustls` + `tokio-tungstenite`, zero `kube-rs`), `bollard`
- **Agent Systems, Crypto & Compression**: `memchr`, `notify`, `zstd`, `flate2` (`rust_backend` pure-Rust gzip), `rustls` + `ring`, `p256`, `rcgen`, `x509-parser`, `ed25519-dalek`, `aes-gcm`, `x25519-dalek`, `argon2`, `totp-rs`, `rustix`, `in-house SigV4`
- **Banned C/Native Crates (`deny.toml`)**: `openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys`

## 4. Backend Domain Modules (8 Core + 5 Stage-1) & API Surface

Organized into cohesive single-subject modules (`<= 1,600` prod `.rs`/`.ts`, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests) and exposed across **9 canonical `/api/v1/*` route groups** (`auth`, `agents/tunnel` + `agents/{enroll,renew}` + `hosts/enroll-tokens` + `hosts/{id}/revoke-cert`, `hosts` & `clusters` + `sessions/terminals/{id}`, `workloads`, `metrics`, `logs`, `alerts` & `incidents`, `backups`, `automation` & `settings`/`audit` + `approvals`) plus `/healthz`, `/readyz`, and fail-closed `/metrics`:

| # | Module | Primary Scope & Protocols |
| :--- | :--- | :--- |
| 1–8 *(Core)* | `auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation` | EdDSA/HS256 JWT + OIDC SSO + account lockout (`AUTH_LOCKOUT_*`) + Step-Up + RBAC; hosts/clusters/tunnel hub + mTLS PKI/CRL + opt-in PTY + `asciinema v2` S3 recording + NAT relay cluster edits (`PUT /clusters/{id}`); K8s (native `K8sClient` direct `:6443`/EKS STS & K8s-over-Tunnel NAT relay, multi-doc YAML diff/SSA, pure-Rust Helm v3 inspector/lifecycle, Topology DAG, RBAC `SubjectAccessReview`) + Docker/Swarm/Compose stacks (`yaml_subset`), volumes, networks, images & private registries (`container_registries`, `docker_stacks`, `/docker/*` + `/registries*`); partitioned telemetry + health probe; `4 MiB` SIMD log ring + WS streaming (`15s` PG16 fencing); threshold alerts/incidents + Webhook/Telegram; 5-driver encrypted S3/NFS backups (`postgres`/`volume_dir`/`mysql`/`mongodb`/`valkey`, async `202`, `BackupProgress = 8`, GFS `s3_worm` `'archived'`, `pre_restore`/rollback, Critical alerts) + read-only `s3_auditor`; playbooks, `EffectiveWorkspacePolicy` settings, hash-chained audit + SIEM S3 WORM exporter. |
| 9–13 *(Stage-1)* | `approvals`, `ha`, `aws`, `crypto`, `observability` | 4-Eyes `change_requests` + `X-Approval-Request-Id`; PG advisory leader + `LISTEN/NOTIFY` event bus + `:8081` HMAC mesh (`MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, draining-peer `/internal/ws/terminate`) + `SIGTERM` drain; pure-Rust IRSA/Pod Identity/IMDSv2 + KMS/Secrets Manager/STS/RDS IAM; Envelope v2 + active keyring; `LOG_FORMAT=json` + pure-Rust OTLP/HTTP JSON trace exporter + Prometheus metrics. |

## 5. Exact 26 PostgreSQL 16 Tables LIVE (`0001..0011`, `17` `FORCE`-RLS; `0012` M4 Expands -> `28`, `19` RLS)

Managed via `sqlx::migrate!` (`--migrate-only` / startup under `k8sagents_migrator`; runtime uses non-owner `app_user` `NOBYPASSRLS` with `FORCE ROW LEVEL SECURITY` on `17` workspace tables):

- **14 Phase-1 Core Tables (`0001..0005`)**: `workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters` *(extended in `0011` with `connection_mode`, `relay_node_id`, `in_cluster_sa`)*, `nodes`, `node_metrics_raw` *(Daily Partitioned)*, `node_metrics_1m` *(Monthly Partitioned)*, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events` *(Monthly Partitioned, HMAC hash-chained)*.
- **10 Stage-1 Tables (`0006` + constraints in `0007..0008`, extended by `0009`)**: **7 Logged** (`control_plane_replicas`, `user_identities`, `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`) + **3 `UNLOGGED`** (`node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`).
- **2 Stage 3 `M2` Tables (`0010`)**: `docker_stacks` (`FORCE RLS`, `locked_until` CAS lease, `UNIQUE (workspace_id, node_id, name)`), `container_registries` (`FORCE RLS`, `EnvelopeCipher` v2 encrypted credentials).

## 6. Frontend Architecture (Exact 9 Routes — Stage 2 `DEC-016` + Stage 3 `M2–M3` Complete)

Embedded inside `crates/control-plane` via `rust-embed` (Vue 3 SPA in `frontend-vue`, Vite dev server `:3000` with `build.assetsInlineLimit: 0` for strict `font-src 'self'` CSP, self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot`, persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock in `stores/terminalStore.ts`, `NotificationCenterPopover`, dynamic `Ctrl+K`, neutral obsidian/zinc 4-tier `tokens.css` Dark/Light, browser OIDC `303` redirect flow, `<Teleport to="body">` modals, `--z-stepup: 140` above `--z-modal: 100` `LES-012`, `/workloads` 4-section + K8s 4-subview workbench, and `/hosts` tunnel cluster config):

- **Auth Route (1)**: `/login` (split-screen + OIDC SSO buttons + TOTP MFA/enroll fragments)
- **Operational Sidebar Screens (8)**: `/`, `/hosts`, `/workloads` (`Workloads` [`Resources`, `Helm Releases`, `Topology`, `RBAC`], `Compose Stacks`, `Volumes & Networks`, `Images & Registries`), `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`

## 7. Security, HA Fencing & Config Invariants (`ADR-010`)

- **3-Tier Config Hierarchy**: Tier 1 (`const` wire/crypto invariants, e.g. `1 MiB` frame cap, `MAX_BACKUP_PRESIGN_SECS=3600`, `15s`/`30s` fencing ticks); Tier 2 (`AppConfig`/`AgentConfig` env vars parsed exclusively in `config/`, incl. pre-workspace `AUTH_LOCKOUT_*` and fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`); Tier 3 (`workspaces.settings` JSONB with **12 policy fields**, Step-Up `settings.security_downgrade` + 4-Eyes gate on security relaxations, and per-workspace `audit_retention_days` in SIEM S3 WORM uploads).
- **Distributed HA WS/PTY Revocation & Fencing**: Active streams bind `ws_session_id()`; revocation fans out `:8081 POST /internal/ws/terminate` across active and draining peers (`503` fail-closed on unreachable peers), reconciles `RecvError::Lagged` against PG16, and runs `15s` WS DB fencing + `30s` agent tunnel node/CRL fencing.
- **Crash-Safe Atomic `k8s-agent` mTLS Commit**: Renewals write `staging/{...,READY}` -> snapshot live certs to `backup/{...,READY}` -> mark `staging/COMMITTING` -> commit live files -> clean staging/backup, with non-symlink directory checks and startup roll-forward/rollback recovery.
- **Zero `test-support` Fallback in Release**: Release builds omit `test-support`, enforcing fail-closed PG16 backing across `EphemeralTokenStore`, auth extractors, and WS relays.

## 8. Locked 3-Stage Enterprise Roadmap (`Stage 1, 2 & Stage 3 M1–M3 COMPLETE -> Stage 3 M4 NEXT / IN PROGRESS -> M5–M6`)

| Stage | Status | Scope & Milestones |
| :--- | :--- | :--- |
| **Stage 1** | **COMPLETE** *(Waves `1.1–1.6` + `ADR-010`, `f67f036`)* | Multi-AZ HA (`:8081` mesh, advisory leader, drain, WS/tunnel fencing), Zero-Trust (`EdDSA`, OIDC, 4-Eyes, mTLS PKI/CRL `:8443` + atomic edge commit, HMAC audit + S3 SIEM, PTY S3 recordings, Envelope v2/KMS/SM, 3-Tier Config), `--migrate-only`/`--healthcheck`, 6-module AWS Terraform, 2 Helm charts, Distroless images, `deny.toml`, CI/CD (`0001..0008`, `24` tables). |
| **Stage 2** | **COMPLETE** *(Waves `2.0–2.4B`, `5de03bd` / `DEC-016`)* | **Enterprise UI/UX v2 Overhaul**: Browser OIDC `303` redirect flow (`?mode=browser\|json`), `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot`, persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock, neutral obsidian/zinc 4-tier `tokens.css`, `NotificationCenterPopover`, dynamic `Ctrl+K`, Metric Ledger, flush `FilterToolbar`, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `/settings`, and `51/51` Vitest + `276/276` PG16 Rust + `54/54` 5-Gate Live E2E PASS. |
| **Stage 3** | **`M1–M3` COMPLETE** *(`0cb7453`, `e079590`, `728e888`)* -> **`M4` NEXT / IN PROGRESS** *(`DEC-020`, `0012`)* -> **`M5–M6` QUEUED** | **`M1` (`DONE`, `0cb7453` / `DEC-017`)**: Enterprise Multi-DB Streaming Backup & DR (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` CRC-64/Jones + AOF rollback, async `202`, `FrameKind::BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `statvfs`, `bwlimit_kbps`, `pre_restore`/rollback, GFS `s3_worm` `'archived'` preservation, Step-Up + 4-Eyes, Critical failure alerts; `0009`, `324/324` Rust+PG16, `57/57` Vitest, `66/66` 5-Gate Live E2E PASS).<br>**`M2` (`DONE`, `e079590` / `DEC-018` / `LES-012`)**: Docker Compose/Stacks (`yaml_subset` `DockerStackSpec`, zero shell `docker compose`, `path_jail`, blocked privileged/host-pid/`docker.sock`), Volumes, Networks, Images & Container Registry Manager (`0010_stage3_m2_docker_stacks_and_registries.sql`, `docker_stacks` + `container_registries`, `24 -> 26` tables, `17` `FORCE`-RLS, `EnvelopeCipher` v2, ephemeral `DockerCredentials`, Step-Up + 4-Eyes `LES-012` canonical tx order, `--z-stepup: 140`, 4-section `/workloads` UI, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up 5-Gate Live E2E PASS).<br>**`M3` (`DONE`, `728e888` / `DEC-019`)**: `0011_stage3_m3_k8s_nat_relay_and_helm.sql` (`clusters.{connection_mode,relay_node_id}`, `in_cluster_sa`, preserving `26` tables & `17` `FORCE`-RLS), `PUT /api/v1/clusters/{id}` (`cluster.mutate`), `POST /api/v1/workloads/k8s/{diff,apply}` (`1..=16` multi-doc SSA), `/api/v1/workloads/helm/releases*` pure-Rust Helm v3 Inspector/Lifecycle (double-base64+gzip `<= 4 MiB`, `mask_k8s_resource_secrets`), `/workloads/k8s/{topology,rbac,rbac/check}` (`SubjectAccessReview`), K8s-over-Tunnel NAT relay (`k8s_relay.rs`, `:8081` HA peer compatible, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`), Step-Up + 4-Eyes on `helm.{rollback,uninstall}`, `kube-system` apply & `cluster.mutate`, `361/361` Rust+PG16 (`65` suites), `72/72` Vitest (`11` suites), `54/54` + Step-Up 5-Gate Live E2E PASS.<br>**`M4` (`NEXT / IN PROGRESS`, `DEC-020`)**: `0012_stage3_m4_logs_archive_and_otel_spans.sql` (`log_archives` + daily-partitioned `otel_spans`, `26 -> 28` PG16 tables, `19` `FORCE`-RLS), multi-path `50 GB` `O(log N)` binary-seek logs, streaming `.gz`/`.zst` rotated reader, S3 Cold Archive (`FrameKind::LogArchiveManifest = 9`, `<= 16 MiB` inflate bomb cap, pre-upload & query `InStreamRedactor`), and `/logs` `Traces` Waterfall UI preserving 9 routes and zero new external Cargo crates.<br>**`M5`**: DevSecOps Cert Radar, Drift Detection & Zero-Downtime Token/Secret Rotation.<br>**`M6`**: DB Replication HA Topology, Failover Console & Async Incident RCA Automation. |
