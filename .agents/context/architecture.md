# System Architecture Context

> Technical deep-dive for `k8sagents-rust` subagents. Covers crate boundaries, runtime flows, tunnel framing, agent memory bounds, and encrypted backup mechanics.

## 1. Cargo Workspace & Dependency Flow (3 Crates, 2 Binaries)

```text
crates/control-plane (:8080, optional :8081 HA mesh / :8443 mTLS) ──┐
                                                                  ├──▶ crates/common (zero runtime deps)
crates/k8s-agent (127.0.0.1:9100 loopback, 0 public ports)       ┘
```

- **`crates/common`**: Pure Rust 2024 crate (`serde`, `thiserror`, `uuid`, `chrono`, pure-Rust crypto). Defines domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), compiled `AgentCommand` / `AgentResponse` / `TunnelFrame` enums (`tunnel.rs`), `InStreamRedactor` (`redactor.rs`), shared `common::{s3,pki,ssrf}` (ECDSA P-256 / SPIFFE, SigV4 + S3 streaming, SSRF guards), and canonical error codes. Zero `axum`, `sqlx`, `kube`, `bollard`, or `tokio` dependencies (`deny.toml` enforces zero-C supply chain).
- **`crates/control-plane` (`:8080`)**: Runs `axum` + `tower` / `tower-http`, PostgreSQL 16 (`sqlx` + `rustls` + `sqlx::migrate!` + `--migrate-only`), native pure-Rust `Option<K8sClient>` (`hyper` + `tokio-rustls` + `tokio-tungstenite`, NOT `kube-rs`) for direct LAN `:6443` / EKS STS K8s API access, Outbound Agent Tunnel Hub, optional `:8081` HMAC cluster mesh (`HA_MODE=cluster`, advisory locks, `LISTEN/NOTIFY`, `SIGTERM` drain), optional `:8443` direct agent mTLS listener (`AGENT_MTLS_BIND_ADDR`), `SKIP LOCKED` scheduler, `--healthcheck`, and `rust-embed` Vue 3 SPA (`frontend-vue`, dev `:3000`).
- **`crates/k8s-agent` (`127.0.0.1:9100` loopback health + `--healthcheck`)**: Static `musl` Linux binary on `#[tokio::main(flavor = "current_thread")]` targeting `< 20 MiB` RSS and `< 0.5%` idle CPU with **zero external listening ports**, mTLS (`k8se_` CSR enrollment, 50% TTL renewal) or `k8sa_` WSS/TLS tunnel, and fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` & `AGENT_ALLOWED_SYSTEMD_UNITS`.

## 2. Outbound Agent Tunnel & Telemetry Runtime Flow

```mermaid
sequenceDiagram
  participant A as k8s-agent (current_thread)
  participant C as control-plane (:8080 / :8443 Tunnel Hub, :8081 HA Mesh)
  participant DB as PostgreSQL 16 (26 Tables, RLS + Partitions)
  participant UI as Vue 3 SPA (Browser)

  A->>C: Outbound Keep-Alive WSS/TLS or mTLS (/api/v1/agents/tunnel)
  C->>DB: Validate node token / mTLS cert CRL + upsert node_tunnel_routes
  loop Every 15s (watch channel)
    A->>C: TunnelFrame::MetricsBatch (/proc + bollard stats)
    C->>DB: Batch INSERT node_metrics_raw (checked_at = now())
  end
  UI->>C: GET /api/v1/logs/stream (WS) or /workloads/pods/logs (SSE)
  C->>A: AgentCommand::StreamLogs (memchr 8 KB reverse scan)
  loop Every 100ms (<= 200 lines/tick)
    A->>C: TunnelFrame::LogBatch (InStreamRedactor + [repeated xN])
    C->>UI: Push micro-batched log lines
  end
```

## 3. Core Domain Modules (8) & Stage-1 Enterprise Modules (`approvals`, `ha`, `aws`, `crypto`, `observability`)

1. **`auth`**: Argon2id password verification, `EdDSA` (`JWT_SIGNING_KEY_PEM` / `JWT_VERIFYING_KEYS_JSON`) & `HS256` JWT + rotating refresh tokens (`auth_sessions`), PKCE OIDC SSO (`user_identities`), `>= 5` failure lockout + `auth_rate_limits` (`UNLOGGED`), TOTP MFA & `30s` step-up (`ephemeral_tokens`), scoped API keys (`max_role`, `allowed_cidrs`), live WS kill switch (`DELETE /api/v1/sessions/terminals/{stream_id}`), and RBAC (`admin`, `operator`, `viewer`).
2. **`inventory`**: Workspaces (`workspaces`, initial row seeded by migration `0001` / bootstrap config; strict explicit `X-Workspace-Id` or API-key workspace binding on all tenant routes with zero silent runtime fallback), `nodes`, Tunnel Hub + mTLS PKI/CRL (`enroll_tokens` `k8se_`, `node_certificates`, 50% TTL renewal, `:8443` or fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off`), typed allowlisted `systemd`/disk/process `AgentCommand` RPCs, triple-gated Host PTY (`AGENT_ENABLE_HOST_SHELL=false` default + `nodes.host_shell_approved` + optional S3 `.cast.gz.enc` recording), K8s (`kubeconfig` / `eks_sts`) & Swarm `clusters`.
3. **`workloads`**:
   - **Kubernetes (native pure-Rust `Option<K8sClient>` direct LAN `:6443` / EKS STS)**: Deployments, StatefulSets, DaemonSets, Pods, Jobs, Services, Ingress, ConfigMaps, PVCs; Scale/Restart/Rollback; Node Cordon/Drain; Pod SSE Logs & WS Exec (scoped by `allowed_namespaces` / `allowed_cluster_ids`). If no LAN/EKS cluster is configured, returns explicit unconfigured state (`None`).
   - **Docker & Swarm (`bollard` over `/var/run/docker.sock` via tunnel, Stage 3 `M2` `0010` LIVE)**: Containers, Swarm Services, Swarm Nodes, declarative Compose Stacks (`yaml_subset` `DockerStackSpec`, `docker_stacks` with `locked_until` CAS lease, `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS`, `com.k8sagents.*` reconciliation in `docker_stacks.rs`), Volumes & Networks (`docker_resources.rs`), Image Pull/Remove/Prune (`docker_images.rs`), and private Container Registries (`container_registries` `EnvelopeCipher` v2, ephemeral `DockerCredentials` over WSS/mTLS tunnel) mapped through typed `AgentCommand` / `AgentResponse` frames, exposed via Group 4 `/api/v1/workloads/{docker/stacks*,docker/volumes*,docker/networks*,docker/images*,registries*}` and the 4-section `/workloads` UI (`Workloads`, `Compose Stacks`, `Volumes & Networks`, `Images & Registries`).
4. **`telemetry`**:
   - Agent samples `/proc` + Docker stats into a `tokio::sync::watch` snapshot; `control-plane` batch-inserts every `15s` into `node_metrics_raw` and rolls up `1m` buckets into `node_metrics_1m`.
   - `10s` background health probe checks cluster/node reachability and stamps explicit `checked_at` timestamps; stale/disconnected nodes render `--` instead of synthetic metrics.
5. **`logs`**:
   - **Agent Ring**: Pre-allocated `Box<[u8; 4 * 1024 * 1024]>` (`4 MiB` `dmesg`-style circular byte slab). Zero per-line heap allocation on ingest.
   - **Sources & Scanner**: `inotify` (`notify`) watches OS-rotated `/var/log/pods`, Docker container logs, and `journald`. History tailing uses SIMD `8 KB` reverse chunk scan via `memchr::memmem`.
   - **Storm & Backpressure Guard**: Identical burst lines coalesce into `[repeated xN]`; bounded `mpsc::channel(512)` uses `try_send` and increments `dropped_logs_total` instead of blocking or OOMing.
   - **Redaction & Stream**: `InStreamRedactor` masks secrets before `100ms` WS micro-batching (`<= 200` lines/tick).
6. **`alerts`**: Threshold evaluation over latest metrics/health probes, rule silences (`silenced_until`), deduplicated `incidents` grouping/triage, workspace SLO error budgets, and async SSRF-pinned Webhook + Telegram delivery.
7. **`backups` (`Stage 3 M1` `0009` LIVE on `HEAD`, `0cb7453`)**:
   - **5 Drivers & Dual Transport**: `postgres`, `volume_dir`, `mysql`, `mongodb`, and `valkey` (pure-Rust CRC-64/Jones + AOF stop-swap `15s` `PING` auto-rollback) over Host CLI or `bollard` Docker Exec (`docker:<container>/...`), enforcing fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS`, `#[cfg(unix)] rustix::fs::statvfs` disk guard, `bwlimit_kbps` throttling, replica-lag checks, and `64 KB` streaming `zstd -> AES-256-GCM (ephemeral DEK) -> X25519 public-key wrap` + `SHA-256` manifest to S3 Write-Only/WORM or Local/NFS (`env:*` Agent-Local Secret Refs).
   - **Async `202 Accepted`, DR Rollback, GFS & Failure Alerts**: `/trigger`, `/restore`, and `/rollback` return `202 Accepted` immediately; `FrameKind::BackupProgress = 8` renews `backup_policies.locked_until` leases (`timeout_secs` `60..=14400`); HA mesh allows `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000` (`4h`); `control-plane` Read-Only S3 Auditor (`s3_auditor`) runs `/verify` + `auto_verify` and signs pre-signed `GET` URLs bounded to `policy.timeout_secs.clamp(300, 3600)`; `/restore` & `/rollback` require `admin` + `30s` Step-Up + 4-Eyes (`require_four_eyes`) + transient `X25519` private key; `FOR UPDATE SKIP LOCKED` scheduler executes WORM-safe GFS `'archived'` retention (`ON DELETE RESTRICT` `0008`); `/storage/summary` exposes metrics; and `backup_alerts.rs` opens/auto-resolves deduplicated `backup_policy_failed:<policy_id>` incidents.
8. **`automation` + Stage-1 `approvals`, `ha`, `aws`, `crypto`, `observability`**:
   - **`automation`**: Event-trigger matcher dispatching compiled typed `AgentCommand` playbooks, `workspace_invitations`, workspace settings, and tamper-evident `HMAC-SHA256` `audit_events` (`audit_chain_state`, `/api/v1/audit/verify-chain`, S3 Object Lock NDJSON SIEM exporter `siem_last_seq`).
   - **Stage-1 Cross-Cutting Modules**: `approvals` (4-Eyes `change_requests` + `0007` constraint), `ha` (`:8081` HMAC replica mesh, PG advisory leader, `LISTEN/NOTIFY`, `SIGTERM` drain), `aws` (pure-Rust SigV4 KMS/Secrets Manager `ALLOWED_SECRET_OVERLAY_KEYS`/STS/RDS IAM), `crypto` (Envelope v2 `CRYPTO_BACKEND=kms|master_key`, `ENCRYPTION_KEYRING_JSON`), and `observability` (`LOG_FORMAT=json`, pure-Rust OTLP/HTTP JSON traces, fail-closed `METRICS_SCRAPE_TOKEN` `/metrics`).

## 4. Consolidated Post-`ADR-010` & Stage 3 Layout (`<= 1,600L` Prod / `<= 1,200L` UI / `<= 2,400L` Tests)

- **`crates/common/src/`**: `backup_contracts.rs`, `docker_stacks.rs`, `error.rs`, `ids.rs`, `lib.rs`, `pki.rs`, `redactor.rs`, `s3.rs`, `ssrf.rs`, `tunnel.rs`
- **`crates/control-plane/src/`**: `build.rs` (crate root), `ephemeral.rs`, `error.rs`, `lib.rs`, `main.rs`, `spa.rs`, `terminal_relay.rs`, `ws_registry.rs`, `config/{mod,auth,aws,ha,ops,migrator_cli}.rs`, `auth/`, `alerts/`, `approvals/`, `automation/`, `aws/`, `backups/{mod,backup_alerts,gfs_retention,net_guard,policies,progress,restore,rollback,runs,s3_auditor,scheduler,storage_summary,verify}.rs`, `crypto/`, `db/`, `ha/{mod,advisory_leader,drain,event_bus,mesh}.rs`, `http/`, `inventory/`, `logs/`, `observability/`, `telemetry/`, `workloads/{mod,compose_spec,docker,docker_resources,k8s,k8s_client,k8s_ops,registries,stacks,yaml_subset}.rs`
- **`crates/k8s-agent/src/`**: `lib.rs`, `main.rs`, `config/{mod,aws}.rs`, `dispatcher.rs`, `docker_images.rs`, `docker_ops.rs`, `docker_resources.rs`, `docker_stacks.rs`, `docker_swarm_unix.rs`, `docker_unix.rs`, `health.rs`, `host_ops.rs`, `logs_{coalesce,query,ring,watcher}.rs`, `mtls.rs`, `pty_session.rs`, `telemetry_proc.rs`, `tunnel_client.rs`, `backup/{mod,aws_creds,codec,crypto_stream,exec_transport,mongo_driver,mysql_driver,path_jail,pg_driver,rdb_verifier,s3_writer,storage_guard,tar_guard,valkey_driver,volume_tar}.rs`

## 5. Database, API & Frontend Parity

- **26 PostgreSQL 16 Tables (`0001..0010` LIVE on `HEAD`; `17` `FORCE`-RLS tables; `0011` M3 preserves `26`)**: `14` Phase-1 core (`workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`) + `10` Stage-1 HA/Zero-Trust (`7` logged: `control_plane_replicas`, `user_identities`, `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`; `3` `UNLOGGED`: `node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`) + `2` Stage 3 `M2` (`0010`: `docker_stacks`, `container_registries`), with `0009` extending `backup_policies`/`backup_runs`.
- **9 Canonical `/api/v1/*` Route Groups**: `/api/v1/auth` (incl. browser OIDC `303` + `/sessions/terminals/{stream_id}`), `/api/v1/agents/*`, `/api/v1/hosts/*` & `/api/v1/clusters*` + `/api/v1/approvals*`, `/api/v1/workloads*` (K8s + Docker/Swarm + Stage 3 `M2` `/docker/stacks*`, `/docker/volumes*`, `/docker/networks*`, `/docker/images*`, `/registries*`), `/api/v1/metrics*`, `/api/v1/logs*`, `/api/v1/alerts*` & `/api/v1/incidents*`, `/api/v1/backups*` (`202 Accepted` `/trigger`, `/restore`, `/rollback`, `/storage/summary`), and `/api/v1/automation*` / `/api/v1/settings*` / `/api/v1/workspaces/members*` / `/api/v1/members/invite` / `/api/v1/invitations/accept` / `/api/v1/audit*` (plus `/healthz`, `/readyz`, and fail-closed `/metrics`).
- **9 Frontend Routes**: `/login` + **8 Operational Sidebar Screens** (`/`, `/hosts`, `/workloads` [4 workbench sections: `Workloads`, `Compose Stacks`, `Volumes & Networks`, `Images & Registries`], `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

## 6. Locked 3-Stage Roadmap (`Stage 1, 2 & Stage 3 M1–M2 COMPLETE -> Stage 3 M3 NEXT / IN PROGRESS -> M4–M6`)

- **Stage 1 (`Waves 1.1–1.6` + `ADR-010`, `f67f036`, COMPLETE)**: All 3 crates (2 binaries), 8 core + 5 Stage-1 modules, 24 PG16 tables (`0001..0008`), 3-Tier Config Hierarchy (`20` Tier-2 env vars + `12` Tier-3 `workspaces.settings` policy fields + SIEM per-workspace retention), Multi-AZ HA `:8081` mesh incl. draining-peer `/internal/ws/terminate` + `RecvError::Lagged` reconciliation + `15s`/`30s` DB fencing, `EdDSA` + OIDC SSO + 4-Eyes + mTLS PKI/CRL (`:8443` + atomic `staging/backup/COMMITTING` edge persistence), pure-Rust AWS KMS/SM/STS/RDS IAM (`deny.toml`), Distroless `--migrate-only`/`--healthcheck`, 6-module AWS Terraform & EKS Helm charts.
- **Stage 2 (`Waves 2.0–2.4B`, `5de03bd` / `DEC-016`, COMPLETE)**: Browser OIDC `303` redirect flow (`?mode=browser|json`), `vite.config.ts` `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot` (`SaturationTrendsCanvas`), persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock (`stores/terminalStore.ts`), `NotificationCenterPopover`, dynamic `Ctrl+K`, neutral obsidian/zinc 4-tier `tokens.css`, Metric Ledger `CompactSummaryStrip`, flush `FilterToolbar`, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `/settings`, `51/51` Vitest, `276/276` PG16 Rust, and `54/54` 5-Gate Live E2E PASS.
- **Stage 3**:
  - **`M1` (`0cb7453` / `DEC-017`, `0009`, COMPLETE)**: Multi-DB Async Backups (`postgres`/`volume_dir`/`mysql`/`mongodb`/`valkey` CRC-64/Jones + AOF rollback, `docker:<container>/...`, `202 Accepted` `/trigger`/`/restore`/`/rollback`, `FrameKind::BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `policy.timeout_secs.clamp(300, 3600)`, `require_four_eyes` on `/restore` & `/rollback`, WORM-safe GFS `'archived'`, `auto_verify`, `BackupJobLogDrawer.vue`, `backup_alerts.rs` — `T017–T022`, `324/324` Rust+PG16, `57/57` Vitest, and `66/66` 5-Gate Live E2E PASS).
  - **`M2` (`e079590` / `DEC-018` / `LES-012`, `0010`, COMPLETE)**: Docker Compose/Stacks (`yaml_subset` `DockerStackSpec`, zero shell `docker compose`, `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS`, blocking privileged/host-pid/docker.sock), Volumes, Networks, Images & Container Registry Manager (`0010_stage3_m2_docker_stacks_and_registries.sql`, `docker_stacks` with `locked_until` lease + `container_registries`, `24 -> 26` PG16 tables, `17` `FORCE`-RLS tables, `EnvelopeCipher` v2 registry creds, ephemeral `DockerCredentials` over TLS tunnel, canonical Step-Up + 4-Eyes `LES-012` tx order, `--z-stepup: 140`, 4-section `/workloads` UI, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up 5-Gate Live E2E PASS).
  - **`M3` (`NEXT / IN PROGRESS`, `DEC-019`, `0011`)**: K8s/EKS Multi-Doc YAML Diff/SSA, Pure-Rust Helm v3 Release Inspector/Lifecycle (double-base64+gzip `Secret`s `<= 4 MiB` + `mask_k8s_resource_secrets`), Service Topology DAG, RBAC Inspector/`SubjectAccessReview`, K8s-over-Tunnel NAT relay (`clusters.{connection_mode,relay_node_id}` preserving `26` tables, `:8081` HA peer compatible, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false`), and Step-Up + 4-Eyes on `helm.{rollback,uninstall}`, `kube-system` apply, and cluster `connection_mode` mutations.
  - **`M4`**: Multi-Path `50 GB` `O(log N)` Logs, `.gz`/`.zst` rotated reader, S3 `.zst` Cold Archive (`> 200` nodes) & OTel Traces UI (maps `Phase 2.2`).
  - **`M5`**: DevSecOps Cert Expiry Radar, Drift Detection & Automated Credential/Token Rotation (maps `Phase 2.4`).
  - **`M6`**: DB Replication HA, Lag Monitoring, Failover Console & Async LLM Incident RCA Automation (maps `Phase 2.3` + `2.5`).
