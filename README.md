# `k8sagents-rust` — Zero-SSH Infrastructure Control Plane

Self-hosted infrastructure control plane and ultra-lightweight edge agent for bare-metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes / AWS EKS clusters (designed for 1–200 nodes).

> **Operational Runbooks**:
> - **Bare-Metal / Docker Compose / `systemd`**: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)
> - **AWS EKS / Multi-AZ HA / Terraform + Helm**: [`docs/AWS_EKS_DEPLOYMENT.md`](docs/AWS_EKS_DEPLOYMENT.md)

---

## Architecture (Cargo Workspace, Rust 2024)

```text
crates/
├── common/          # Shared DTOs, ID newtypes (WorkspaceId, NodeId, ClusterId, UserId),
│                    # TunnelFrame / AgentCommand / AgentResponse codecs, InStreamRedactor, DockerStackSpec,
│                    # K8sApiProxyRequest/Response, pure-Rust ECDSA P-256 PKI/SPIFFE, SSRF guard, SigV4 & common::s3
├── control-plane/   # Axum (:8080), :8081 HMAC replica mesh, optional :8443 direct mTLS listener,
│                    # SQLx PG16 (migrations 0001..0011, 26 tables + 17 FORCE-RLS), Outbound WSS Tunnel Hub,
│                    # native pure-Rust K8sClient (:6443 / EKS STS / NAT Relay) + pure-Rust Helm v3, rust-embed Vue 3 SPA,
│                    # `--healthcheck` & `--migrate-only` CLI modes
└── k8s-agent/       # Static musl Linux daemon (< 20 MiB RSS, < 0.5% idle CPU), zero inbound ports,
                     # 127.0.0.1:9100 health + `--healthcheck`, outbound WSS/mTLS tunnel (50% TTL renew),
                     # bollard Compose stacks/volumes/networks/images, fail-closed K8s NAT relay, 4 MiB byte-ring + memchr SIMD scanner, root jails & systemd allowlist
deploy/
├── docker/          # Distroless static musl agent Dockerfile (Dockerfile at root for control-plane)
├── helm/            # Production EKS Helm charts: k8sagents-control-plane & k8sagents-agent
├── postgres/        # TLS docker-entrypoint-tls.sh & least-privilege init-roles.sh
├── systemd/         # Hardened systemd units (k8s-control-plane.service, k8s-agent.service)
└── terraform/aws/   # 6-module AWS IaC stack (vpc, kms_secrets, rds, s3_worm, eks_alb_waf, observability)
frontend-vue/        # Vue 3 + TypeScript operational UI (embedded at compile time via rust-embed)
```

### Pure-Rust Zero-C & Supply-Chain Invariant (`deny.toml`)

- **Zero C Crypto/TLS/Compression Dependencies**: Uses pure-Rust `rustls + ring`, `p256` / `rcgen` / `x509-parser` (mTLS PKI), `ed25519-dalek` (`EdDSA` JWT), `flate2` (`rust_backend` gzip), and in-house SigV4 AWS clients (`kms`, `secretsmanager`, `sts`, `rds-db`, `s3`).
- **`deny.toml` Supply-Chain Ban List**: Explicitly denies `openssl`, `openssl-sys`, `aws-lc-sys`, `aws-lc-rs`, `aws-sdk-s3`, `aws-sdk-kms`, `aws-sdk-sts`, `aws-config`, `libz-sys`, and `miniz-sys` (and ignores `RUSTSEC-2023-0071` on `rsa 0.9`, used strictly for public-key OIDC RS256 JWKS verification).

### Security, Multi-AZ HA & Zero-Fallback Tenant Isolation

- **Zero Public Inbound Agent Ports**: `k8s-agent` binds only `127.0.0.1:9100` (`/healthz`, `/metrics`, `--healthcheck`) and dials outbound WSS/TLS (`ws://` loopback-only) with `k8sa_` tokens or `k8se_` bootstrap tokens -> ECDSA P-256 mTLS (`POST /api/v1/agents/enroll`, 50% TTL `/renew`, PG `node_certificates` CRL + `:8081` revocation fencing).
- **Fail-Closed Defaults**: `AGENT_ENABLE_HOST_SHELL=false`, `AGENT_MTLS_PROXY_HEADER_MODE=off`, `METRICS_PUBLIC_ALLOW=false` (`/metrics` requires `METRICS_SCRAPE_TOKEN` Bearer auth), `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` empty = rejected, `AGENT_K8S_ALLOW_CIDRS` empty = fail-closed & `AGENT_K8S_IN_CLUSTER=false` (`AGENT_K8S_SA_DIR`), and `SECRETS_MANAGER_SECRET_ID` overlays strictly 6 allowlisted keys (`ALLOWED_SECRET_OVERLAY_KEYS`).
- **Multi-AZ HA & Graceful Drain**: `HA_MODE=cluster` enables PG advisory leader locks, HMAC-authenticated `LISTEN/NOTIFY` event bus, headless `:8081` HMAC replica mesh, and `SIGTERM` drain (`DRAIN_READY_GRACE_SECS=25` + `DRAIN_TUNNEL_STAGGER_SECS=5` + `Close(1001)` + `TelemetryIngestBuffer` & OTLP flush).
- **PostgreSQL 16 Least-Privilege & RLS (`0001..0011`, 26 Tables, `17` `FORCE`-RLS)**:
  - **14 Phase-1 core + 10 Stage-1 HA/Zero-Trust tables** (`7` logged + `3` `UNLOGGED`: `node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`), partitioned metrics/audit tables, and append-only `audit_events` HMAC hash-chain + optional S3 Object Lock NDJSON SIEM exporter (`AUDIT_SIEM_S3_URI`).
  - `k8sagents_migrator` (`MIGRATOR_DATABASE_URL` / `--migrate-only`) owns DDL; runtime `app_user` (`DATABASE_URL`, `NOSUPERUSER NOBYPASSRLS`) obeys `FORCE ROW LEVEL SECURITY` and rejects missing/blank `X-Workspace-Id` with `400 INVALID_INPUT` (zero default fallback).
- **Enterprise Auth, 4-Eyes, Crypto v2 & Recordings**: `EdDSA` JWT + `JWT_VERIFYING_KEYS_JSON` rotation, PKCE `S256` OIDC SSO (`OIDC_PROVIDERS_JSON`), `>= 5` failure `15m` account lockout, `4-Eyes` `change_requests` (`APP_REQUIRE_FOUR_EYES_DEFAULT`, `X-Approval-Request-Id`), Envelope Crypto v2 (`CRYPTO_BACKEND=kms|master_key` + `ENCRYPTION_KEYRING_JSON`), and KMS/WORM-encrypted `asciinema v2` `.cast.gz.enc` PTY S3 recordings.

---

## Core Environment & CLI Modes

See [`.env.example`](.env.example) for the complete, annotated catalog of all `AppConfig`, `MigratorCliConfig`, and `AgentConfig` environment variables (zero real secrets).

| Component / Mode | Purpose | Required Inputs |
| :--- | :--- | :--- |
| `control-plane` (`:8080`) | HTTP/WSS/SSE API, embedded UI, Tunnel Hub, workers | `DATABASE_URL`, `JWT_SIGNING_KEY_PEM` (or `JWT_SECRET`), `MASTER_ENCRYPTION_KEY` (or `CRYPTO_BACKEND=kms` + `KMS_KEY_ID` + `AWS_REGION`) |
| `control-plane --migrate-only` | EKS Pre-install/upgrade Job & daily partition CronJob | `MIGRATOR_DATABASE_URL` (plus optional `RDS_CA_BUNDLE_PATH`, `RDS_AUTH_MODE=iam`, `AWS_REGION`, retention vars) |
| `control-plane --healthcheck` | Distroless container probe against `127.0.0.1:<port>/healthz` | Optional `CONTROL_PLANE_ADDR` (defaults `:8080`) |
| `k8s-agent` (`127.0.0.1:9100`) | Static `musl` edge daemon (`0` inbound ports) | `CONTROL_PLANE_URL`, `AGENT_AUTH_TOKEN` (`k8sa_`) or `AGENT_ENROLL_TOKEN` (`k8se_`) or enrolled certs |
| `k8s-agent --healthcheck` | Distroless/K8s `exec` probe against loopback `/healthz` | Optional `AGENT_HEALTH_BIND` (defaults `127.0.0.1:9100`) |

---

## Build, CI/CD & Verification

- **GitHub Actions**: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `cargo fmt`, `clippy` (both `--lib --bins` and `--all-targets --all-features`), live PG16 tests, Cohesion-First Anti-God-File checks (`<= 1,600` prod `.rs`/`.ts`, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests), `cargo-audit`, `cargo-deny` (`deny.toml`), `npm audit`, `vitest`/Vue build, `helm lint`/`template`, `terraform fmt`/`validate`, `shellcheck`, and `hadolint`. [`.github/workflows/release.yml`](.github/workflows/release.yml) builds multi-arch Distroless ECR images (`linux/amd64,arm64`), generates CycloneDX SBOMs, gates on Trivy `CRITICAL,HIGH`, signs with Cosign, and publishes dual-arch static `musl` binaries.
- **Production Release Builds (Zero `test-support`)**:
  ```bash
  npm --prefix frontend-vue ci && npm --prefix frontend-vue run build
  cargo build --locked --release --bin control-plane
  cargo zigbuild --locked --release --target x86_64-unknown-linux-musl --bin k8s-agent
  ```
- **Mandatory Full Workspace Verification Gate**:
  ```bash
  cargo fmt --all -- --check && \
    cargo clippy --workspace --lib --bins -- -D warnings && \
    cargo clippy --workspace --all-targets --all-features -- -D warnings && \
    cargo test --workspace --all-targets --all-features
  ```

---

## Locked 3-Stage Enterprise Roadmap

| Stage | Status | Scope & Milestones |
| :--- | :--- | :--- |
| **Stage 1** | **COMPLETE** *(Waves 1.1–1.6 + ADR-010, `f67f036`)* | AWS Multi-AZ HA (`:8081` mesh incl. draining-peer `/internal/ws/terminate`, advisory leader, drain, `15s`/`30s` DB fencing), Zero-Trust (`EdDSA`, OIDC SSO, 4-Eyes, mTLS PKI/CRL `:8443` + atomic edge `staging/backup/COMMITTING`, HMAC audit chain + S3 SIEM, PTY S3 recordings, Envelope v2/KMS/SM, 3-Tier Config Hierarchy), `--migrate-only`/`--healthcheck`, Distroless containers, 6-module AWS Terraform, 2 Helm charts, `deny.toml`, & CI/CD (`0006..0008`). |
| **Stage 2** | **COMPLETE** *(Waves 2.0–2.4B, `5de03bd` / `DEC-016`)* | **Enterprise UI/UX v2 Overhaul**: Browser OIDC `303` redirect flow (`?mode=browser\|json`), `vite.config.ts` `build.assetsInlineLimit: 0` (CSP `font-src 'self'`), self-hosted `@fontsource-variable/{inter,jetbrains-mono}`, `lucide-vue-next`, single-legend `uPlot`, persistent multi-tab `@xterm/xterm` + `CanvasAddon` dock, neutral obsidian/zinc 4-tier `tokens.css`, `NotificationCenterPopover`, dynamic `Ctrl+K`, Metric Ledger, flush `FilterToolbar`, split-screen `/login`, compact `OnboardingChecklistCard`, Master-Detail `/alerts`, horizontal `/settings`, and `51/51` Vitest + `276/276` PG16 Rust + `54/54` 5-Gate Live E2E PASS. |
| **Stage 3** | **`M1–M3` COMPLETE** *(`0cb7453`, `e079590`, `728e888`)* -> **`M4` NEXT / IN PROGRESS** *(`DEC-020`, `0012`)* -> **`M5–M6` QUEUED** | **`M1` (`DONE`, `0cb7453`)**: Multi-DB Async Backups (`PostgreSQL`/`MySQL`/`MariaDB`/`MongoDB`/`Valkey` CRC-64/Jones + AOF rollback, `202` jobs, `FrameKind::BackupProgress = 8`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`, `statvfs`, `bwlimit_kbps`, `pre_restore`/rollback, GFS `s3_worm` `'archived'` preservation, Step-Up + 4-Eyes, Critical failure alerts — `T017–T022`, `0009`, `324/324` Rust+PG16, `57/57` Vitest, `66/66` 5-Gate Live E2E). **`M2` (`DONE`, `e079590`)**: Docker Compose/Stacks (`yaml_subset` `DockerStackSpec`, zero shell `docker compose`, `path_jail`, blocked privileged/host-pid/`docker.sock`), Volumes, Networks, Images & Container Registry Manager (`docker_stacks` + `container_registries`, `0010` `24 -> 26` tables, `17` `FORCE`-RLS, `EnvelopeCipher` v2, ephemeral `DockerCredentials`, Step-Up + 4-Eyes `LES-012` canonical tx order, `--z-stepup: 140`, 4-section `/workloads` UI, `345/345` Rust+PG16, `66/66` Vitest, `54/54` + Step-Up 5-Gate Live E2E). **`M3` (`DONE`, `728e888` / `DEC-019`)**: `0011_stage3_m3_k8s_nat_relay_and_helm.sql` (`clusters.{connection_mode,relay_node_id}`, `in_cluster_sa`, preserving `26` tables & `17` `FORCE`-RLS), `PUT /api/v1/clusters/{id}` (`cluster.mutate`), `POST /api/v1/workloads/k8s/{diff,apply}` (`1..=16` multi-doc SSA), `/api/v1/workloads/helm/releases*` pure-Rust Helm v3 Inspector/Lifecycle (double-base64+gzip `<= 4 MiB`, `mask_k8s_resource_secrets`), `/workloads/k8s/{topology,rbac,rbac/check}` (`SubjectAccessReview`), K8s-over-Tunnel NAT relay (`k8s_relay.rs`, `:8081` HA peer compatible, fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`), Step-Up + 4-Eyes on `helm.{rollback,uninstall}`, `kube-system` apply & `cluster.mutate`, `361/361` Rust+PG16 (`65` suites), `72/72` Vitest (`11` suites), `54/54` + Step-Up 5-Gate Live E2E. **`M4` (`NEXT / IN PROGRESS`, `DEC-020`)**: `0012_stage3_m4_logs_archive_and_otel_spans.sql` (`log_archives` + daily-partitioned `otel_spans`, `26 -> 28` PG16 tables, `19` `FORCE`-RLS), multi-path `50 GB` `O(log N)` binary-seek logs, streaming `.gz`/`.zst` rotated reader, S3 Cold Archive (`FrameKind::LogArchiveManifest = 9`, `<= 16 MiB` inflate bomb cap, pre-upload & query `InStreamRedactor`), and `/logs` `Traces` Waterfall UI preserving 9 routes and zero new Cargo deps. **`M5`**: DevSecOps Cert Radar, Drift Detection & Auto-Rotation. **`M6`**: DB Replication HA & Incident RCA Automation. |
