# Architecture Decision Records (ADRs)

> Binding architectural rationale for `k8sagents-rust`. Every decision targets a single-binary self-hosted deployment managing **1–200 nodes** with minimal operational dependencies.

## Summary Matrix

- **Workspace**: **3 crates** (`crates/common`, `crates/control-plane`, `crates/k8s-agent`), **2 binaries** (`control-plane :8080` + optional `:8081` HA mesh / `:8443` mTLS + `--healthcheck`/`--migrate-only`, `k8s-agent` `127.0.0.1:9100` + `--healthcheck`). Pure-Rust zero-C supply chain (`deny.toml`).
- **Backend & Data**: **8 core domain modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`**, **`ha`**, **`aws`**, **`crypto`**, **`observability`**; **`26` PostgreSQL 16 tables across migrations `0001..0011` LIVE** (`14` Phase-1 core + `10` Stage-1 HA/Zero-Trust [`7` logged + `3` `UNLOGGED`] + `2` Stage 3 `M2` [`docker_stacks`, `container_registries`], extended by `0011` `clusters.{connection_mode,relay_node_id}` & `in_cluster_sa`; `17` `FORCE`-RLS tables; Stage 3 `M4` `0012` expands `26 -> 28` tables / `19` `FORCE`-RLS).
- **Frontend**: **9 routes** (`/login` + **8 operational sidebar screens**: `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

---

## ADR-001: 3-Crate Rust 2024 Monorepo over Polyglot Microservices

- **Decision**: Organize the system into **3 Cargo crates** producing **2 static/self-contained binaries** (`control-plane` and `k8s-agent`) sharing pure DTOs and typed RPC contracts in `crates/common`.
- **Rationale**:
  - Compile-time checking across `AgentCommand`, `AgentResponse`, and `TunnelFrame` eliminates schema drift between server and agent.
  - Rust 2024 eliminates runtime garbage-collection pauses and lets `k8s-agent` hit `< 20 MiB` RSS and `< 0.5%` idle CPU as a static `musl` binary.
- **Rejected Alternative**: Splitting into independent microservices per domain or running separate language runtimes; introduces serialization overhead, operational sprawl, and zero benefit at 1–200 nodes.

## ADR-002: PostgreSQL 16 as Sole Store (Partitions + `SKIP LOCKED` + RLS)

- **Decision**: Use **PostgreSQL 16** (`26` tables across `0001..0011` LIVE via `sqlx::migrate!` + `--migrate-only`: `14` Phase-1 core + `10` Stage-1 HA/Zero-Trust [`7` logged + `3` `UNLOGGED`] + `2` Stage 3 `M2` [`docker_stacks`, `container_registries`], with `0009` extending `backup_policies`/`backup_runs`, `0010` adding `docker_stacks` + `container_registries`, and `0011` extending `clusters.{connection_mode,relay_node_id}` & `in_cluster_sa`; `M4` `0012` adds `log_archives` + daily-partitioned `otel_spans` -> `28` tables, `19` `FORCE`-RLS) for relational inventory, daily/monthly partitioned telemetry, `SKIP LOCKED` job scheduling, HA coordination (`control_plane_replicas`, `node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`), and tamper-evident audit logs—with **zero** external time-series databases, distributed message brokers, external search clusters, or external cache daemons (e.g., Redis).
- **Rationale**:
  - At `1–200` nodes (`15s` batch inserts = `~13` rows/sec peak), native PostgreSQL 16 declarative range partitioning (`node_metrics_raw` 7-day, `node_metrics_1m` 90-day, `audit_events` 365-day; plus `M4` daily-partitioned `otel_spans`) keeps ingestion flat and drops expired partitions instantaneously via `DROP TABLE`.
  - `FOR UPDATE SKIP LOCKED` + PG advisory locks + `LISTEN/NOTIFY` + `UNLOGGED` coordination tables deliver Multi-AZ HA coordination without operating an external broker or Redis cluster.
- **Trade-off**: Scales cleanly to `<= 200` nodes; beyond `200` nodes, Stage 3 (`M4`, `DEC-020`, `0012`) adds S3 Cold Archive (`log_archives` + `FrameKind::LogArchiveManifest = 9`) rather than changing the database topology.

## ADR-003: Outbound-Only Agent Tunnel & Disabled-by-Default Host PTY

- **Decision**: `k8s-agent` exposes **zero external listening ports** (only loopback `127.0.0.1:9100` + `--healthcheck` for local health checks) and dials an outbound Keep-Alive WSS/TLS or ECDSA P-256 mTLS stream (`k8se_` enrollment, 50% TTL renewal, `:8443` direct or fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off`, PG `node_certificates` CRL) to `control-plane /api/v1/agents/tunnel`. Interactive Host PTY is **off by default** (`AGENT_ENABLE_HOST_SHELL=false` + `nodes.host_shell_approved` + optional S3 `.cast.gz.enc` recording).
- **Rationale**:
  - Eliminates SSH keys, bastion hosts, and inbound firewall holes on managed bare-metal or edge nodes.
  - Typed `AgentCommand` enums enforce allowlisted `systemd`/disk/process/Docker/K8s-proxy actions alongside fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` / `AGENT_ALLOWED_SYSTEMD_UNITS` / `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false`; even if a user account is compromised, Host PTY cannot execute unless explicitly opted in on the target host, approved on the node, and authorized via `admin` + TOTP step-up.

## ADR-004: Native Pure-Rust `K8sClient` (`:6443` / EKS STS / NAT Relay) vs Agent-Tunneled `bollard`

- **Decision**: `control-plane` connects directly to LAN Kubernetes `:6443` or AWS EKS (`auth_mode = 'eks_sts'` via pure-Rust STS) or tunnels through an enrolled `k8s-agent` NAT relay (`connection_mode = 'agent_tunnel'`, `auth_mode IN ('kubeconfig','eks_sts','in_cluster_sa')` LIVE via `0011`) via native pure-Rust `Option<K8sClient>` (`hyper` + `tokio-rustls` + `tokio-tungstenite`, NOT `kube-rs`), while Bare-Metal and Docker (Standalone, Swarm & Stage 3 `M2` Compose Stacks/Volumes/Networks/Images) workloads execute through `k8s-agent` (`bollard` over `/var/run/docker.sock`).
- **Rationale**:
  - Direct `K8sClient` avoids third-party K8s client bloat and avoids proxying multi-megabyte Pod exec/log streams in direct/EKS deployments, while seamlessly delegating NATted clusters onto `AgentCommand::K8sApiProxy` (`k8s_relay.rs`) with `:8081` HA peer compatibility.
  - Keeping the client optional (`Option<K8sClient>`) allows bare-metal/Docker-only environments to run cleanly without K8s dependencies.

## ADR-005: Fixed `4 MiB` `dmesg`-Style Ring Buffer & `memchr` SIMD Scanner

- **Decision**: Pre-allocate a single `Box<[u8; 4 * 1024 * 1024]>` circular byte slab in `k8s-agent` (`#[tokio::main(flavor = "current_thread")]`), watch logs via `inotify` (`notify`), scan history backwards in `8 KB` chunks using `memchr::memmem`, coalesce storms (`[repeated xN]`), and bound forwarding with `mpsc::channel(512)` + `try_send` (`dropped_logs_total`).
- **Rationale**:
  - Prevents heap fragmentation and OOM kills during container crash-loops or verbose log bursts while maintaining `< 20 MiB` RSS.
  - `InStreamRedactor` scrubs bearer tokens and secrets inline before micro-batching (`100ms`, `<= 200` lines/tick).

## ADR-006: One-Way `X25519 + AES-256-GCM` Backups & Agent-Local Secret Refs

- **Decision**: Backup policies store only Agent-Local Secret Refs (`env:...`) and an `X25519` public key. `k8s-agent` pipes `pg_dump` or `.tar.zst` through `zstd` + ephemeral `AES-256-GCM` wrapped with `X25519`, uploading artifacts and a `SHA-256` manifest to S3 Write-Only/WORM or Local/NFS.
- **Rationale**:
  - Neither `control-plane` nor PostgreSQL ever stores raw target database passwords or backup decryption keys.
  - Compromising a running host cannot decrypt historical WORM snapshots; restore requires an authorized operator providing the `X25519` private key behind TOTP step-up verification.

## ADR-007: Embedded Vue 3 SPA & Workspace-Scoped RLS from Day 1

- **Decision**: Embed `frontend-vue` inside `control-plane :8080` via `rust-embed` (Vite dev server `:3000`) using the Calm Operational Design System (`tokens.css`), seed initial workspace `00000000-0000-0000-0000-000000000001` in migration `0001` (or `BOOTSTRAP_WORKSPACE_*`), and isolate every tenant query behind PostgreSQL RLS (`SELECT set_config('app.workspace_id', $1, true)`).
- **Rationale**:
  - Single-binary deployment requires zero extra web containers or static CDN setup.
  - Seeding an initial workspace row keeps single-organization bootstrap simple while enforcing strict multi-tenant RLS isolation (extended by `ADR-009` / `DEC-010` to forbid silent runtime fallbacks to `00000000-0000-0000-0000-000000000001`).

## ADR-009: Production Configuration Externalization, Zero-Fallback Tenant Isolation, S3/TOTP Hardening & `test-support` Feature Isolation

> Cross-reference: [`decision_log.jsonl`](../memory/decision_log.jsonl) (`DEC-008` Phase 1 baseline, `DEC-009` Phase 2.1 Multi-DB Backup & DR architecture, **`DEC-010`** implementing `ADR-009`).

- **Decision**:
  1. **Single-Source Configuration & Fail-Fast Validation**: Externalize all runtime knobs (`AppConfig` consolidated by `ADR-010` into `crates/control-plane/src/config/{mod,auth,aws,ha,ops,migrator_cli}.rs`, `AgentConfig` in `crates/k8s-agent/src/config/{mod,aws}.rs`), eliminate orphaned `::default()` production wiring (e.g., `NotifierClient::from_config`), fail fast at startup when `S3_AUDITOR_REGION` or `AWS_REGION` is omitted with S3 keys or when `TELEGRAM_API_BASE_URL` is non-`https://`, and ensure `S3_AUDITOR_ENDPOINT_URL` / `AWS_ENDPOINT_URL` (`S3_ENDPOINT_URL`) reject userinfo/query/fragment and enforce `https://` when constructing `S3AuditorClient` or signing S3 backup operations (unless `test-support` is enabled).
  2. **Zero Silent Tenant Fallbacks**: Delete `WorkspaceId::default_workspace()` / `DEFAULT_WORKSPACE_ID` fallback usage from production runtime paths. Tenant `/api/v1/*` routes and WebSockets require explicit `X-Workspace-Id` (`400 INVALID_INPUT` when missing/blank) or bound API-key scope; `/api/v1/auth/{login,login/mfa,refresh,logout,me}` resolve workspace membership directly from `workspace_members` (`403 FORBIDDEN` if empty), and `/me` narrows `profile.workspaces` when authenticated via scoped API key.
  3. **Auth, Settings/SLO, S3 & Agent Runtime Hardening**: Reject API-key / non-session callers with `403 FORBIDDEN` on `/api/v1/auth/totp/{enroll,verify}`; expose per-workspace `slo_target_pct` (`(0.0, 100.0]`) and `slo_window_days` (`1..=365`) on `GET/PUT /api/v1/settings` and `GET /api/v1/alerts/slos`; consolidate SigV4/URI encoding (`aws_pct_encode`) and traversal/backslash rejection (`validate_s3_key`) in shared `crates/common::s3`; compute `/readyz` staleness dynamically as `max(READINESS_PROBE_INTERVAL_SECS * 3, 30s)`; detect Linux host memory page size dynamically via `/proc/self/auxv` (`AT_PAGESZ = 6`); and derive enrollment tunnel URLs via `PUBLIC_CONTROL_PLANE_URL`.
  4. **Cargo `test-support` Feature Isolation**: Gate all test-only insecure HTTP/SSRF/loopback relaxations and helpers behind `#[cfg(any(test, feature = "test-support"))]` so release binaries (`cargo build --release --bin control-plane`, `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) ship zero test bypasses while full CI runs clippy on both `--lib --bins` and `--all-targets --all-features`.
- **Rationale**: Prevents cross-tenant fallback bugs, fail-open SSRF/TLS configurations, silent default-config drift, and test helper leakage into release artifacts.

## ADR-010: Stage 1 Multi-AZ HA, Zero-C Supply Chain, 3-Tier Config, Cohesion Consolidation, HA WS/PTY Fencing & Atomic Edge mTLS

> Cross-reference: [`decision_log.jsonl`](../memory/decision_log.jsonl) (`DEC-011` Stage 1 Waves `1.1–1.5`, `DEC-012` Principal 5-Axis `[SYSTEM_MODEL]` + `epistemic-guard v3.0`, `DEC-013` Cohesion-First Modularity `1600/1200/2400`, `DEC-014` Enterprise Harness Audit, **`DEC-015`** `ADR-010` Wave 1.6 Hardening).

- **Decision**: Expand and harden the 3-crate pure-Rust PG16 architecture across Stage 1 (`0006..0008`, `24` tables) without C toolchains or external brokers:
  1. **Zero-C Supply Chain (`deny.toml`)**: Ban `openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, and `miniz-sys`; implement PKI (`p256`/`rcgen`/`x509-parser`), `EdDSA` JWT (`ed25519-dalek`), `flate2` (`rust_backend`), and AWS SigV4 (KMS/Secrets Manager/STS/RDS IAM/S3) strictly in pure Rust over `rustls + ring`.
  2. **Multi-AZ HA, Distributed WS/PTY Fencing & Graceful Drain**: Run `:8081` HMAC replica mesh (`HA_MODE=cluster`), PG advisory locks, `LISTEN/NOTIFY`, `UNLOGGED` `node_tunnel_routes` / `ephemeral_tokens` / `auth_rate_limits`, and `SIGTERM` drain (`DRAIN_READY_GRACE_SECS=25`, `DRAIN_TUNNEL_STAGGER_SECS=5`). Bind both interactive JWT sessions and API keys via `AuthUser::ws_session_id()`; fan out `:8081 POST /internal/ws/terminate` across both active and draining peers (`503` fail-closed if unreachable); reconcile `RecvError::Lagged` in `spawn_ws_revocation_listener` against PG16; fence live WS relays every `15s` and agent WSS tunnels every `30s` against PG16 session/membership/shell-approval/CRL state.
  3. **Zero-Trust Auth, 4-Eyes, 3-Tier Config Hierarchy & Audit Integrity**:
     - **Tier 1 (`const`)**: Protocol/wire/crypto invariants (`1 MiB` frame cap, `MAX_BACKUP_PRESIGN_SECS=3600`, `ALLOWED_SECRET_OVERLAY_KEYS` 6-key list, `15s`/`30s` fencing ticks).
     - **Tier 2 (`AppConfig`/`AgentConfig`)**: `20` validated env vars in `config/{auth,ops}.rs` & `k8s-agent/src/config/mod.rs` — keeping pre-workspace `AUTH_LOCKOUT_THRESHOLD=5` & `AUTH_LOCKOUT_DURATION_SECS=900` immune to workspace JSONB overrides, and bounding `TERMINAL_MAX_DURATION_SECS=1800`, `AGENT_{EXEC_IDLE_TIMEOUT_SECS,PTY_MAX_DURATION_SECS,MTLS_RENEW_RATIO_PCT,S3_PART_SIZE_BYTES}`.
     - **Tier 3 (`workspaces.settings` JSONB)**: `EffectiveWorkspacePolicy::resolve` exposes `12` numeric workspace policy fields (+ MFA/4-Eyes/SLO), requires Step-Up `settings.security_downgrade` + 4-Eyes when relaxing any of the `12` security-sensitive settings (`require_four_eyes=false`, `require_mfa=false`, or the `10` security-sensitive Tier-3 numeric fields: increasing any of the `9` security TTLs/timeouts or lowering `audit_retention_days`), and feeds per-workspace `audit_retention_days` into `automation/audit_siem.rs` S3 Object Lock uploads.
  4. **Crash-Safe Atomic Edge mTLS Commit & Cohesion Consolidation**: `k8s-agent/src/mtls.rs` commits mTLS bundles via `staging/READY -> backup/READY -> staging/COMMITTING` with non-symlink checks and startup roll-forward/rollback. All crates follow Single-Subject Cohesion (`<= 1,600` prod / `<= 1,200` UI / `<= 2,400` tests, removing micro-split helper grab-bags), `OperationalHubStubView.vue` is removed, and release binaries strip `test-support` DB fallbacks (`ephemeral.rs`, auth/WS extractors) while PG16 `app_user` + loopback tests prove real boundaries.
- **Rationale**: Preserves single-DB PG16 operational simplicity and static `musl` portability while meeting enterprise Multi-AZ HA, zero-downtime fencing, crash-atomic PKI persistence, tunable non-downgradable governance, and supply-chain gates.

## Stage 1, Stage 2 & Stage 3 `M1–M3` Complete -> Stage 3 `M4` (`DEC-020`, `0012`) Next / In Progress -> `M5–M6` Queued

- **Stage 1 Complete (`Waves 1.1–1.6` + `ADR-010`, `f67f036`, `DEC-015`)**: All 3 crates (2 binaries), 8 core + 5 Stage-1 modules, 24 PG16 tables (`0001..0008`), 9 frontend routes, Multi-AZ HA with `:8081` mesh + WS/tunnel fencing, Zero-Trust mTLS/OIDC/4-Eyes/KMS, 3-Tier Config, Atomic Edge mTLS, and AWS EKS IaC.
- **Stage 2 Complete (`Waves 2.0–2.4B`, `5de03bd`, `DEC-016`, `LES-011`)**: Browser OIDC `303` redirect (`?mode=browser|json`), `vite.config.ts` `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot` (`SaturationTrendsCanvas`), persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock (`stores/terminalStore.ts`), `NotificationCenterPopover`, dynamic `Ctrl+K`, neutral obsidian/zinc 4-tier `tokens.css`, Metric Ledger `CompactSummaryStrip`, flush `FilterToolbar`, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `/settings`, `51/51` Vitest, `276/276` PG16 Rust, and `54/54` 5-Gate Live E2E PASS.
- **Stage 3**:
  1. **`M1` (`COMPLETE`, `0cb7453`, `DEC-017`, `0009`)**: Multi-DB Async Backups (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` CRC-64/Jones + AOF rollback, `docker:<container>/...`, `202 Accepted` `/trigger`/`/restore`/`/rollback`, `FrameKind::BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `policy.timeout_secs.clamp(300, 3600)`, `require_four_eyes` on `/restore` & `/rollback`, WORM-safe GFS `'archived'`, `auto_verify`, `BackupJobLogDrawer.vue`, `backup_alerts.rs` — `T017–T022`, `324/324` Rust+PG16, `57/57` Vitest, `66/66` 5-Gate Live E2E PASS).
  2. **`M2` (`COMPLETE`, `e079590`, `DEC-018`, `LES-012`, `0010`)**: Docker Compose/Stacks (`yaml_subset` `DockerStackSpec`, zero shell `docker compose`, `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS` on bind mounts, blocking privileged/host-pid/`docker.sock`), Volumes, Networks, Images & Container Registry Manager (`0010_stage3_m2_docker_stacks_and_registries.sql` adding `docker_stacks` with `locked_until` lease + `container_registries`, `24 -> 26` PG16 tables, `17` `FORCE`-RLS tables, `app_user`, `EnvelopeCipher` v2 registry creds, ephemeral `DockerCredentials` over TLS tunnel, canonical Step-Up + 4-Eyes `LES-012` tx order, `--z-stepup: 140`, 4-section `/workloads` UI, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up 5-Gate Live E2E PASS).
  3. **`M3` (`COMPLETE`, `728e888`, `DEC-019`, `0011`)**: K8s/EKS Multi-Doc (`1..=16`) YAML Diff/SSA (`/workloads/k8s/{diff,apply}`), Pure-Rust Helm v3 Release Inspector/Lifecycle (`/workloads/helm/releases*`, double-base64+gzip `Secret`s bounded `<= 4 MiB` + `mask_k8s_resource_secrets`), Service Topology DAG (`/workloads/k8s/topology`), RBAC Inspector/`SubjectAccessReview` (`/workloads/k8s/{rbac,rbac/check}`), K8s-over-Tunnel NAT relay (`0011_stage3_m3_k8s_nat_relay_and_helm.sql` `clusters.{connection_mode,relay_node_id}` & `in_cluster_sa` preserving `26` PG16 tables & `17` `FORCE`-RLS, `PUT /api/v1/clusters/{id}`, `k8s_relay.rs`, `:8081` HA peer compatible, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`), Step-Up + 4-Eyes on `helm.{rollback,uninstall}`, `kube-system` apply & `cluster.mutate`, `361/361` Rust+PG16 (`65` suites), `72/72` Vitest (`11` suites), `54/54` + Step-Up 5-Gate Live E2E PASS.
  4. **`M4` (`NEXT / IN PROGRESS`, `DEC-020`, `0012`)**: Multi-Path `50 GB` `O(log N)` Binary-Seek Logs (`memchr`), Streaming `.gz`/`.zst` Rotated Segment Reader (`flate2` `rust_backend` / `zstd`), S3 Cold Archive (`log_archives` + `FrameKind::LogArchiveManifest = 9`, `<= 16 MiB` inflate bomb cap, pre-upload & query `InStreamRedactor`), and Daily-Partitioned PG16 `otel_spans` + `/logs` `Traces` Waterfall UI via `0012_stage3_m4_logs_archive_and_otel_spans.sql` (`26 -> 28` PG16 tables, `17 -> 19` `FORCE`-RLS tables, zero new external Cargo crates, preserving 9 canonical routes).
  4. **`M4` (`QUEUED`)**: Multi-Path `50 GB` `O(log N)` Logs, `.gz`/`.zst` rotated reader, optional S3 `.zst` cold log archive (`> 200` nodes) & OTel Traces UI.
  5. **`M5` (`QUEUED`)**: DevSecOps Cert Expiry Radar, Config Drift Detection & Automated Credential/Token Rotation.
  6. **`M6` (`QUEUED`)**: DB Replication HA, Lag Monitoring, Failover Console & Async LLM Incident RCA + Telegram/GitOps workflows.
