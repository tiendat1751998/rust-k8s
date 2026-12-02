# `k8sagents-rust` Deployment & Operations Runbook

> Bare-metal, `systemd`, and Docker Compose production guide for `control-plane` (`:8080`), PostgreSQL 16, static `musl` `k8s-agent`, one-way `X25519 + AES-256-GCM` backups, and S3 WORM storage.
> **AWS EKS / Multi-AZ HA Deployment**: For Terraform (`deploy/terraform/aws/`), EKS Helm charts, KMS/Secrets Manager, RDS IAM, and `:8443` mTLS, see [`docs/AWS_EKS_DEPLOYMENT.md`](AWS_EKS_DEPLOYMENT.md).

## 1. Architecture & Network Topology

`k8sagents-rust` targets **1–200** Bare-Metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes clusters using **zero SSH orchestration** and **zero public inbound ports** on managed edge nodes.

```mermaid
flowchart LR
    UI["Browser / Vue 3 UI (:8080 or dev :3000)"] -->|HTTPS / WSS| CP["control-plane (:8080, Axum + rust-embed)"]
    CP -->|sqlx + TLS + RLS| PG["PostgreSQL 16 (:5432, 30 Tables)"]
    CP -->|Native K8sClient direct LAN or NAT Relay| K8S["Kubernetes API (:6443 / EKS STS)"]
    AG["k8s-agent (static musl, 0 inbound ports)"] -->|"Outbound WSS/TLS / mTLS"| CP
    AG -->|loopback probe| HL["127.0.0.1:9100 (/healthz, --healthcheck)"]
    AG -->|bollard| DK["/var/run/docker.sock (Docker & Swarm)"]
    AG -->|"X25519 + AES-256-GCM & S3 Cold Logs"| S3["S3 Write-Only + Object Lock (WORM)"]
```

- **No Automated Deploy to Hosts**: Editing local Rust or Vue code does **not** deploy to bare-metal hosts. Build and roll out explicitly.
- **Zero `test-support` in Release Binaries**: Production builds (`cargo build --release --bin control-plane` and `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) omit `test-support`, stripping all test hooks and insecure HTTP overrides.
- **Pure-Rust Supply Chain (`deny.toml`)**: Zero OpenSSL/aws-lc/C-zlib dependencies (`rustls + ring`, `p256`/`rcgen`/`x509-parser`, `ed25519-dalek`, `flate2` `rust_backend`, in-house SigV4 AWS clients), with `0` `zstd-sys` in `crates/common` and non-dev `crates/control-plane` (`common::log_archive` pure-Rust RFC 8878 `.zst`, while Linux/`musl` `crates/k8s-agent` keeps `zstd` for backup streaming & type-2 `.zst` rotated fallback).
- **Distroless Containers & `--healthcheck`**: [`Dockerfile`](../Dockerfile) (`cc-debian12:nonroot`, includes `/etc/ssl/rds/global-bundle.pem`, `EXPOSE 8080 8081 8443`) and [`deploy/docker/Dockerfile.agent`](../deploy/docker/Dockerfile.agent) (`static-debian12:nonroot`) run as `65532:65532` and probe health via `--healthcheck`.

---

## 2. Prerequisites

- **Control-Plane Host**: Linux (`x86_64` or `aarch64`), PostgreSQL 16 reachable over TLS/LAN, TLS termination (reverse proxy or direct TLS).
- **Build Workstation**:
  - Rust toolchain (`1.100.0`, `2024` edition) + `x86_64-unknown-linux-musl` target:
    ```bash
    rustup target add x86_64-unknown-linux-musl
    cargo install --locked cargo-zigbuild
    ```
  - Node.js 24+ & `npm` (for building the Vue 3 UI embedded via `rust-embed` into `crates/control-plane`).
  - `openssl` (for `X25519` keypair, Agent CA, and secret generation).
- **Edge Nodes**: Linux with `systemd`, optional Docker daemon (`/var/run/docker.sock`), outbound HTTPS/WSS connectivity to `control-plane :8080` (or direct mTLS `:8443`).

---

## 3. Step 1 — PostgreSQL 16 Least-Privilege Roles & `--migrate-only`

1. Provision a dedicated DDL owner role (`k8sagents_migrator`) separate from the non-bypass-RLS runtime pool role (`app_user`) — automated in Compose by `deploy/postgres/init-roles.sh` + `deploy/postgres/docker-entrypoint-tls.sh` (`ssl=on`):
   ```sql
   CREATE USER k8sagents_migrator WITH PASSWORD '<CHANGE_ME_MIGRATOR_PASSWORD>';
   CREATE DATABASE k8sagents OWNER k8sagents_migrator;
   CREATE USER app_user WITH PASSWORD '<CHANGE_ME_APP_USER_PASSWORD>'
     NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
   ```
2. Run migrations `0001..0013` (**30 logical PG16 tables**: `14` Phase-1 core + `10` Stage-1 HA/Zero-Trust tables [7 logged + 3 `UNLOGGED`] + `2` Stage 3 `M2` [`docker_stacks`, `container_registries`] + `2` Stage 3 `M4` [`log_archives`, daily-partitioned `otel_spans` under `OTEL_SPAN_RETENTION_DAYS=7`] + `2` Stage 3 `M5` [`cert_radar_endpoints`, `config_drift_baselines`, plus `nodes.{prev_agent_token_hash,prev_token_expires_at}` & `auth_sessions.rotated_from_id`], **`21` `FORCE`-RLS tables**, with `0009` extending backups, `0010` adding Compose stacks/registries, `0011` extending `clusters.{connection_mode,relay_node_id}` & `in_cluster_sa`, `0012` adding cold log archives/traces, and `0013_stage3_m5_cert_radar_drift_and_rotation.sql` expanding `28 -> 30` tables) and upcoming partition pre-creation using `--migrate-only` (only requires `MIGRATOR_DATABASE_URL`, never HTTP/JWT secrets):
   ```bash
   export MIGRATOR_DATABASE_URL="postgres://k8sagents_migrator:<CHANGE_ME_MIGRATOR_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require"
   ./target/release/control-plane --migrate-only
   ```
   *(You can also run `sqlx migrate run --database-url "$MIGRATOR_DATABASE_URL" --source crates/control-plane/migrations` directly; `--migrate-only` additionally creates/prunes upcoming daily & monthly partitions.)*
3. Export runtime `DATABASE_URL` using **`app_user`** (never `k8sagents_migrator`) so `FORCE ROW LEVEL SECURITY` and append-only `audit_events` cannot be bypassed:
   ```bash
   export DATABASE_URL="postgres://app_user:<CHANGE_ME_APP_USER_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require"
   ```
   *(If `MIGRATOR_DATABASE_URL` is omitted from runtime `control-plane.env`, `control-plane` skips startup DDL and relies on `--migrate-only`.)*

---

## 4. Step 2 — One-Way `X25519` Backup Keypair & S3 Write-Only WORM

### 4.1 Generate the `X25519` Encryption Keypair

Backups use one-way **`X25519 + AES-256-GCM`** streaming envelope encryption. Configure ONLY the raw 32-byte (`64`-hex or base64) **public key** per workspace in `/settings` (`PUT /api/v1/settings`) and per backup policy (`POST /api/v1/backups/policies`). Keep the private recovery key strictly offline.

```bash
# Run on a trusted offline admin workstation
openssl genpkey -algorithm X25519 -out backup-recovery.private.pem
chmod 0400 backup-recovery.private.pem
# Extract raw 32-byte (64-hex) public key for /settings & backup_policies
openssl pkey -in backup-recovery.private.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'; echo
# Extract raw 32-byte private key ONLY during Step-Up restore (POST /api/v1/backups/runs/{id}/restore)
openssl pkey -in backup-recovery.private.pem -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'; echo
```

> [!CAUTION]
> NEVER copy `backup-recovery.private.pem` (or its raw 32-byte private key) onto `control-plane` or any managed edge node.

### 4.2 S3 Write-Only IAM Policy & Object Lock (WORM)

Create an S3 bucket with Object Lock (`COMPLIANCE`, e.g. 30 days) and split IAM credentials:
- **Edge Writer IAM (`k8s-agent`)**: `Allow` `s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListBucketMultipartUploads`; explicit `Deny` `s3:GetObject`, `s3:DeleteObject*`, `s3:PutObjectRetention`.
- **Control-Plane Read-Only Auditor IAM (`S3_AUDITOR_*`)**: `Allow` `s3:HeadObject`, `s3:GetObject`; explicit `Deny` `s3:Delete*`, `s3:Put*`.

---

## 5. Step 3 — Build & Deploy `control-plane` (`:8080`)

### 5.1 Build Embedded UI + Release Binary (Zero `test-support`)

```bash
cd frontend-vue && npm ci && npm run build && cd ..
cargo build --locked --release --bin control-plane
```

*(Local UI dev only: `npm --prefix frontend-vue run dev` on `:3000` with `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, `APP_CORS_ORIGINS=http://localhost:3000`.)*

### 5.2 Configure Control-Plane Environment & `systemd`

Create `/etc/k8s-control/control-plane.env` (`chmod 0600`) from `.env.example` (minimum required keys: `CONTROL_PLANE_ADDR`, `PUBLIC_CONTROL_PLANE_URL`, `DATABASE_URL`, `JWT_SIGNING_KEY_PEM` or `JWT_SECRET`, `MASTER_ENCRYPTION_KEY` [or `CRYPTO_BACKEND=kms` + `KMS_KEY_ID` + `AWS_REGION`], `APP_COOKIE_SECURE=true`, `APP_HSTS_ENABLED=true`, `AGENT_MTLS_PROXY_HEADER_MODE=off`, and `METRICS_SCRAPE_TOKEN` [required unless `METRICS_PUBLIC_ALLOW=true`]; optional retention, archive & radar settings incl. `OTEL_SPAN_RETENTION_DAYS=7`, `LOG_ARCHIVE_S3_URI`, `CERT_RADAR_{INTERVAL_SECS=3600,WARN_DAYS=30,CRIT_DAYS=7}`, plus Tier-2 bounds & defaults such as `AUTH_LOCKOUT_*`, `AUTH_*_TTL_*`, `ENROLL_TOKEN_TTL_SECS`, `APPROVAL_DEFAULT_TTL_SECS`, `INVITE_DEFAULT_TTL_SECS`, `PLAYBOOK_DEFAULT_COOLDOWN_SECS`, `TERMINAL_{IDLE_TIMEOUT,MAX_DURATION}_SECS` parsed strictly in `crates/control-plane/src/config/{auth,ops}.rs`).

Install `/etc/systemd/system/k8s-control-plane.service` matching [`deploy/systemd/k8s-control-plane.service`](../deploy/systemd/k8s-control-plane.service) (`MemoryMax=512M`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=true`):

```bash
sudo install -m 0755 target/release/control-plane /usr/local/bin/control-plane
sudo install -m 0644 deploy/systemd/k8s-control-plane.service /etc/systemd/system/k8s-control-plane.service
sudo systemctl daemon-reload && sudo systemctl enable --now k8s-control-plane
/usr/local/bin/control-plane --healthcheck
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS -H "Authorization: Bearer $METRICS_SCRAPE_TOKEN" http://127.0.0.1:8080/metrics | head -n 10
```

*(Note: `/metrics` fails closed with `401` unless `Authorization: Bearer $METRICS_SCRAPE_TOKEN` matches or `METRICS_PUBLIC_ALLOW=true` is explicitly set.)*

---

## 6. Step 4 — Cross-Compile Static `musl` `k8s-agent` & Roll Out

ALWAYS deploy bare-metal / VM agents using [`./deploy-agent.sh`](../deploy-agent.sh) (compiles static `x86_64-unknown-linux-musl` without `test-support`, verifies SHA-256 + `0700` staging + `127.0.0.1:9100` listen + `< 20 MiB` RSS):

```bash
./deploy-agent.sh --build-only             # Cross-compile + verify static linkage & SHA-256
./deploy-agent.sh <user>@<node-1-ip> ...   # Roll out to remote Linux hosts
./deploy-agent.sh                          # Install/upgrade locally on current Linux host
```

---

## 7. Step 5 — Agent Auth, mTLS PKI, Root Jails & `systemd`

### 7.1 Authenticate, Mint Token & Provision `/etc/k8s-agent/secrets.env` (`chmod 0600`)

Tenant routes require explicit `X-Workspace-Id` (`400 INVALID_INPUT` when missing). Authenticate as workspace `admin`, capture `$WORKSPACE_ID`, and configure `secrets.env` with any of the auth modes accepted by `deploy-agent.sh` (plus optional `AGENT_TOKEN_FILE` for atomic `0600` zero-downtime `k8sa_` bearer token rotation via `POST /api/v1/hosts/{id}/rotate-token`):
- **Standard token (`k8sa_...`)** via `POST /api/v1/agents/tokens` (optionally hot-rotated with a `60..=86400s` dual-hash grace window via `POST /api/v1/hosts/{id}/rotate-token` and persisted to `AGENT_TOKEN_FILE`),
- **mTLS enrollment token (`k8se_...`, `ENROLL_TOKEN_TTL_SECS=900` default)** via `POST /api/v1/hosts/enroll-tokens` (`admin` + bound Step-Up `host.enroll_token`) for CSR enrollment (`POST /api/v1/agents/enroll`) and automatic `AGENT_MTLS_RENEW_RATIO_PCT=50`% TTL renewal (`POST /api/v1/agents/renew`), committed crash-safely via `staging/READY -> backup/READY -> staging/COMMITTING` in `crates/k8s-agent/src/mtls.rs`, **or**
- **Persisted regular non-symlink `client.crt` + `client.key`** (`root:root` `0:0`, mode `0600`/`0400`) inside a non-symlink `AGENT_MTLS_CERT_DIR` (alongside transient `staging/` and `backup/` recovery directories).

```bash
sudo install -d -m 0750 /etc/k8s-agent /var/lib/k8s-agent/certs
sudo tee /etc/k8s-agent/secrets.env > /dev/null <<'EOF'
CONTROL_PLANE_URL=wss://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tunnel
AGENT_AUTH_TOKEN=k8sa_<WORKSPACE_UUID>_<TOKEN_SECRET>
# Optional atomic 0600 rotated bearer token file (uncomment to persist rotated k8sa_ tokens; empty "" fails closed):
# AGENT_TOKEN_FILE=/var/lib/k8s-agent/agent.token
# Or bootstrap mTLS via single-use enroll token (omit both tokens once client.crt + client.key exist):
# AGENT_ENROLL_TOKEN=k8se_<WORKSPACE_UUID>_<64_HEX_TOKEN>
AGENT_MTLS_CERT_DIR=/var/lib/k8s-agent/certs
# AGENT_CA_CERT_PATH=/etc/k8s-agent/pki/ca.crt
AGENT_HEALTH_BIND=127.0.0.1:9100
AGENT_ENABLE_HOST_SHELL=false
AGENT_SECRETS_ENV_PATH=/etc/k8s-agent/secrets.env
# Agent Tier-2 mTLS renewal trigger & exec/PTY/S3 multipart tunables (config/mod.rs):
AGENT_MTLS_RENEW_RATIO_PCT=50
AGENT_EXEC_IDLE_TIMEOUT_SECS=600
AGENT_PTY_MAX_DURATION_SECS=1800
AGENT_S3_PART_SIZE_BYTES=5242880
# Fail-closed root jails & K8s NAT relay guards (leave empty to reject)
AGENT_ALLOWED_VOLUME_ROOTS=/var/lib/postgresql,/srv/data
AGENT_ALLOWED_LOCAL_NFS_ROOTS=/srv/backups
AGENT_K8S_ALLOW_CIDRS=
AGENT_K8S_IN_CLUSTER=false
AGENT_K8S_SA_DIR=/var/run/secrets/kubernetes.io/serviceaccount
# Optional systemd allowlist (permanent denylist blocks k8s-agent, ssh*, dbus, reboot/halt, systemd-*)
# AGENT_ALLOWED_SYSTEMD_UNITS=postgresql.service,docker.service
# Multi-path log jail (unset = /var/log, "" = fail-closed) & log paths (source=path, 1-level *, <= 64)
# AGENT_ALLOWED_LOG_ROOTS=/var/log
AGENT_LOG_PATHS=/var/log/syslog,/var/log/messages
# Optional S3 cold log archive shipper (`DEFAULT_LOG_ARCHIVE_INTERVAL=60s` Tier-1 const)
# AGENT_LOG_ARCHIVE_S3_URI=s3://<LOG_ARCHIVE_BUCKET>/logs-archive
# AGENT_LOG_ARCHIVE_REGION=<S3_REGION_EG_us-east-1>
# AGENT_LOG_ARCHIVE_ENDPOINT_URL=https://<OPTIONAL_S3_COMPAT_DOMAIN>
PG_BACKUP_DSN=postgres://backup_reader:<CHANGE_ME>@127.0.0.1:5432/prod_db
AWS_ACCESS_KEY_ID=<WRITE_ONLY_S3_ACCESS_KEY>
AWS_SECRET_ACCESS_KEY=<WRITE_ONLY_S3_SECRET_KEY>
AWS_REGION=<S3_REGION_EG_us-east-1>
RUST_LOG=info,k8s_agent=info
EOF
sudo chmod 0600 /etc/k8s-agent/secrets.env
```

Install [`deploy/systemd/k8s-agent.service`](../deploy/systemd/k8s-agent.service) (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryHigh=64M`, `MemoryMax=512M`, `StateDirectory=k8s-agent`, `StateDirectoryMode=0700` for `/var/lib/k8s-agent`; add `sudo systemctl edit k8s-agent` drop-in for `ReadWritePaths` if enabling `local_nfs` or `volume_dir` restores).

---

## 8. Post-Deploy Verification & 3 AM Troubleshooting

1. **Zero Public Inbound Agent Ports & Health**:
   ```bash
   ss -tulpn | grep k8s-agent      # Expect ONLY 127.0.0.1:9100
   /usr/local/bin/k8s-agent --healthcheck
   ps -C k8s-agent -o pid,rss,pcpu,comm
   ```
2. **Common 3 AM Failures**:
   - **`S3_AUDITOR_REGION is required` / `AWS_REGION is required`**: Both `control-plane` and `k8s-agent` fail fast if S3 keys are set without a region.
   - **`AGENT_TOKEN_FILE` startup error or compromised grace-window bearer token**: `AGENT_TOKEN_FILE` fails closed if set to empty `""`, a relative path, a symlink, or a system path (`/etc`, `/proc`, `/sys`, `/dev`, `/bin`, `/sbin`, `/usr`); rotated tokens persist atomically at mode `0600` (`LiveAgentToken::is_rotated()`). To cut off an old token early inside its `60..=86400s` grace window, call `POST /api/v1/hosts/{id}/revoke-prev-token` (`admin` + Step-Up).
   - **`CERT_RADAR_*` startup validation error**: Ensure `CERT_RADAR_INTERVAL_SECS` (`60..=86400`), `CERT_RADAR_WARN_DAYS` (`1..=365`), and `CERT_RADAR_CRIT_DAYS` (`1..=90`) satisfy `CERT_RADAR_CRIT_DAYS <= CERT_RADAR_WARN_DAYS`.
   - **`volume_dir` / `local_nfs` backup returns `403 Forbidden`**: `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` are **fail-closed** when empty; explicitly list non-system host roots and check `systemd` `ReadWritePaths`.
   - **`systemd` unit action rejected**: `k8s-agent`, `ssh*`, `dbus`, `reboot`/`poweroff`/`shutdown`/`halt`, and `systemd-*` are permanently blocked; other units must match `AGENT_ALLOWED_SYSTEMD_UNITS` when set.
   - **`AGENT_MTLS_PROXY_HEADER_MODE` / mTLS `401` / Torn Renewal**: Proxy cert headers default to `off` (fail-closed) and require `TRUSTED_PROXY_CIDRS` + `AGENT_CA_CERT_*`; check whether the host's cert was revoked via `POST /api/v1/hosts/{id}/revoke-cert` (`30s` tunnel CRL fence). On startup after power loss mid-renewal, `mtls.rs` rejects symlinks and rolls forward (`staging/COMMITTING`) or rolls back (`backup/READY`) automatically.
   - **`DELETE /api/v1/sessions/terminals/{stream_id}` returns `503`**: In `HA_MODE=cluster`, terminating a remote WebSocket fails closed with `503` if any active or draining peer replica is unreachable over `:8081 POST /internal/ws/terminate`.
   - **`400 INVALID_INPUT: missing required X-Workspace-Id header`**: Pass `-H "X-Workspace-Id: $WORKSPACE_ID"` on every tenant route.
   - **`/metrics` returns `401 Unauthorized`**: Pass `Authorization: Bearer $METRICS_SCRAPE_TOKEN` (unless `METRICS_PUBLIC_ALLOW=true`).
