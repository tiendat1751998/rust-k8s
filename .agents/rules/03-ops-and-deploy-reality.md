# 03 — Operational & Deployment Reality

> Physical topology, cross-compilation, Distroless/EKS IaC deployment, secret boundaries, and canonical rollout rules.

## 1. Physical Deployment Reality (CRITICAL)
- **NO Auto Host Deploy**: Editing local Rust or Vue code does NOT automatically compile, bundle, or deploy binaries to remote bare-metal hosts.
- **Canonical Bare-Metal Agent Rollout**: ALWAYS use [`./deploy-agent.sh`](../../deploy-agent.sh) for Linux host deployments:
  - Remote Linux nodes: `./deploy-agent.sh <user>@<ip-1> <user>@<ip-2>`
  - Local Linux host: `./deploy-agent.sh`
  - **Rule**: NEVER invent manual multi-line `scp`/`ssh` deployment snippets when `./deploy-agent.sh` is the canonical pipeline.
- **Canonical AWS EKS Production Stack**: Deploy AWS cloud environments exclusively via the 6-module Terraform stack ([`deploy/terraform/aws/`](../../deploy/terraform/aws/)) and Helm charts ([`deploy/helm/k8sagents-control-plane/`](../../deploy/helm/k8sagents-control-plane/), [`deploy/helm/k8sagents-agent/`](../../deploy/helm/k8sagents-agent/)), following [`docs/AWS_EKS_DEPLOYMENT.md`](../../docs/AWS_EKS_DEPLOYMENT.md).

## 2. Static `musl` Build, Distroless Images & Runtime Topology
- **Production Release Builds (Zero `test-support`)**: Compile `control-plane` (`npm --prefix frontend-vue run build && cargo build --locked --release --bin control-plane`) and cross-compile static `k8s-agent` (`cargo zigbuild --locked --release --target x86_64-unknown-linux-musl --bin k8s-agent`) **without** `--all-features` or `test-support`.
- **Distroless Nonroot Containers**: [`Dockerfile`](../../Dockerfile) (`gcr.io/distroless/cc-debian12:nonroot`, `65532:65532`, bakes & SHA-256 verifies `/etc/ssl/rds/global-bundle.pem`, `EXPOSE 8080 8081 8443`) and [`deploy/docker/Dockerfile.agent`](../../deploy/docker/Dockerfile.agent) (`gcr.io/distroless/static-debian12:nonroot`, `65532:65532`) both probe health via `--healthcheck`.
- **Central Control Plane (`crates/control-plane`)**:
  - Listens on `:8080` (`axum` + `sqlx` PG16 `30` logical tables [`0001..0013`, `21` `FORCE`-RLS] + native pure-Rust `K8sClient` `:6443`/EKS STS & K8s-over-Tunnel NAT relay + Tunnel Hub + non-blocking `OtelPgSink` + Cert Expiry Radar `CERT_RADAR_*` + Drift & Grace Token/API-Key Rotation + `rust-embed` UI), optional `:8081` HMAC cluster mesh (`HA_MODE=cluster`), and optional `:8443` direct agent mTLS listener (`AGENT_MTLS_BIND_ADDR`).
  - Supports `--migrate-only` CLI mode (`MigratorCliConfig`, requiring `MIGRATOR_DATABASE_URL` only — used by EKS `pre-install,pre-upgrade` migration Job after `-migrator` `NetworkPolicy` hook weight `-10`, and daily `15 2 * * *` partition CronJob incl. `otel_spans` under `OTEL_SPAN_RETENTION_DAYS=7`).
  - Separates `MIGRATOR_DATABASE_URL` (`k8sagents_migrator`) from runtime `DATABASE_URL` (`app_user`, `NOBYPASSRLS`). Uses `RDS_CA_BUNDLE_PATH=/etc/ssl/rds/global-bundle.pem` (`verify-full`) and optional `RDS_AUTH_MODE=iam` (`900s` SigV4 token refreshed every `10m`).
  - Dev UI (`:3000` -> `:8080`) requires explicit dev-only `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, `APP_CORS_ORIGINS=http://localhost:3000`.
- **Edge Node Agent (`crates/k8s-agent`)**:
  - **Zero public inbound ports**: binds ONLY loopback `127.0.0.1:9100` (`/healthz`, `/metrics`, `--healthcheck`).
  - Maintains outbound WSS/TLS (`k8sa_` dual-hash `60..=86400s` grace rotation & fail-closed `AGENT_TOKEN_FILE` `0600` persistence honoring `config.auth_token` until `LiveAgentToken::is_rotated()`) or ECDSA P-256 mTLS tunnel (`k8se_` bootstrap via `POST /api/v1/hosts/enroll-tokens` -> `POST /api/v1/agents/enroll`, 50% TTL renewal via `/renew`, PG `node_certificates` CRL + `:8081` revocation fencing).
  - Resource budget: `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU; `4 MiB` byte-ring + `inotify` + `memchr` + `50 GiB` `O(log N)` sparse seek + `.gz`/`.zst` rotated reader + `mpsc(512)` `try_send` + S3 cold shipper (`DEFAULT_LOG_ARCHIVE_INTERVAL=60s`).

## 3. Hardened `systemd`, Fail-Closed Policies, Secret Refs & Backups
- **Fail-Closed Defaults**: `AGENT_ENABLE_HOST_SHELL=false`, `AGENT_MTLS_PROXY_HEADER_MODE=off`, `METRICS_PUBLIC_ALLOW=false` (`/metrics` requires `METRICS_SCRAPE_TOKEN`), `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` empty = rejected, `AGENT_ALLOWED_LOG_ROOTS` explicit empty `""` = fail-closed (unset defaults `["/var/log"]`, per-open `(dev, ino)` TOCTOU containment), `AGENT_K8S_ALLOW_CIDRS` empty = fail-closed & `AGENT_K8S_IN_CLUSTER=false` (`AGENT_K8S_SA_DIR`), fail-closed `AGENT_TOKEN_FILE` path/inode validation (`chmod 0600`), and `SECRETS_MANAGER_SECRET_ID` overlays strictly the 6 allowlisted keys (`JWT_SIGNING_KEY_PEM`, `JWT_SECRET`, `DATABASE_URL`, `INTERNAL_MESH_SHARED_SECRET`, `MASTER_ENCRYPTION_KEY`, `METRICS_SCRAPE_TOKEN`).
- **Dual KMS CMKs, S3 WORM & Cold Log Archives**: Terraform provisions separate rotating CMKs (`main` vs `backups`) and 3 Object Lock (`COMPLIANCE`) buckets (`backups`, `audit_siem`, `pty_recordings`). `k8s-agent` uses Write-Only IAM (`PutObject` only; never holds `ca.key`, only `ca.crt` via `agent-ca` `items: [ca.crt]`), and optional cold log archive shipping uses `AGENT_LOG_ARCHIVE_{S3_URI,REGION,ENDPOINT_URL}` paired with `LOG_ARCHIVE_S3_URI` pinning + `S3_AUDITOR_*` read-only queries (`<= 16 MiB` inflate cap).
- **`systemd` & Agent-Local Secret Refs (`LES-004`)**: Run `k8s-agent` with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and `/etc/k8s-agent/secrets.env` (`chmod 0600`) holding `env:PG_BACKUP_DSN` (never sent to control-plane). Keep `X25519` backup recovery private keys strictly offline.

## 4. QA Evidence Hygiene
- Store all E2E browser screenshots and visual audit evidence under `docs/qa-evidence/<YYYY-MM-DD>/<task-name>/`.
- NEVER leave loose `.png` files in the repository root, frontend directory, or `.agents/`.
