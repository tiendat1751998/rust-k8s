# `k8sagents-rust` Deployment & Operations Runbook

> Production deployment guide for `control-plane` (`:8080`), PostgreSQL 16, static `musl` `k8s-agent` edge nodes, one-way `X25519 + AES-256-GCM` backup encryption, and S3 Write-Only WORM storage.

## 1. Architecture & Network Topology

`k8sagents-rust` targets **1–200** Bare-Metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes clusters using **zero SSH orchestration** and **zero public inbound ports** on managed edge nodes.

```mermaid
flowchart LR
    UI["Browser / Vue 3 UI (:8080 or dev :3000)"] -->|HTTPS / WSS| CP["control-plane (:8080, Axum + rust-embed)"]
    CP -->|sqlx + RLS| PG["PostgreSQL 16 (:5432, 14 Tables)"]
    CP -->|kube-rs direct LAN| K8S["Kubernetes API (:6443)"]
    AG["k8s-agent (static musl, 0 inbound ports)"] -->|"Outbound Keep-Alive WSS/TLS (/api/v1/agents/tunnel)"| CP
    AG -->|loopback probe| HL["127.0.0.1:9100 (/healthz, /metrics)"]
    AG -->|bollard| DK["/var/run/docker.sock (Docker & Swarm)"]
    AG -->|"X25519 + AES-256-GCM stream"| S3["S3 Write-Only + Object Lock (WORM)"]
```

- **No Automated CI/CD**: Editing local Rust or Vue code does **not** deploy to hosts. Always compile and roll out explicitly.
- **Zero `test-support` in Release Binaries**: Production builds (`cargo build --release --bin control-plane` and `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) omit the Cargo `test-support` feature, stripping all test routers, in-memory stores, and insecure HTTP overrides (`S3` / `Telegram` / `K8s`).
- **Resource Budgets (`k8s-agent`)**: `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU, `4 MiB` byte-ring + `mpsc::channel(512)` bounded log scanner.

---

## 2. Prerequisites

- **Control-Plane Host**: Linux (`x86_64` or `aarch64`), PostgreSQL 16 reachable over TLS/LAN, TLS termination (reverse proxy or direct TLS certs).
- **Build Workstation**:
  - Rust toolchain (`2024` edition) + `x86_64-unknown-linux-musl` target:
    ```bash
    rustup target add x86_64-unknown-linux-musl
    cargo install --locked cargo-zigbuild
    ```
    *(Alternative: `cargo install --locked cross` with Docker/Podman.)*
  - Node.js 20+ & `npm` (for building the Vue 3 UI embedded via `rust-embed` into `crates/control-plane`).
  - `openssl` (for `X25519` keypair and secret generation).
- **Edge Nodes**: Linux with `systemd`, optional Docker daemon (`/var/run/docker.sock`), outbound HTTPS/WSS connectivity to `control-plane :8080`.

---

## 3. Step 1 — PostgreSQL 16 Least-Privilege Roles & `sqlx::migrate!`

1. Provision a dedicated DDL owner role (`k8sagents_migrator`) separate from the non-bypass-RLS runtime pool role (`app_user`):
   ```sql
   CREATE USER k8sagents_migrator WITH PASSWORD '<CHANGE_ME_MIGRATOR_PASSWORD>';
   CREATE DATABASE k8sagents OWNER k8sagents_migrator;

   CREATE USER app_user WITH PASSWORD '<CHANGE_ME_APP_USER_PASSWORD>'
     NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
   ```
2. Run schema migrations as `k8sagents_migrator` via `MIGRATOR_DATABASE_URL` (creating all **14 PostgreSQL 16 core tables** — 4 global identity + 10 workspace-scoped RLS / partitioned tables — plus `app_user` grants and append-only enforcement `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;`):
   ```bash
   export MIGRATOR_DATABASE_URL="postgres://k8sagents_migrator:<CHANGE_ME_MIGRATOR_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require"
   cargo install --locked sqlx-cli --no-default-features --features postgres
   sqlx migrate run --database-url "$MIGRATOR_DATABASE_URL" --source crates/control-plane/migrations
   ```
3. Export the runtime `DATABASE_URL` using **`app_user`** (never `k8sagents_migrator`) so `control-plane` strictly obeys `FORCE ROW LEVEL SECURITY` and append-only `audit_events`:
   ```bash
   export DATABASE_URL="postgres://app_user:<CHANGE_ME_APP_USER_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require"
   ```
   *(If `MIGRATOR_DATABASE_URL` is also supplied in `control-plane.env`, `control-plane` applies embedded `sqlx::migrate!` and pre-creates upcoming daily/monthly partitions automatically on boot using `MIGRATOR_DATABASE_URL` while keeping the runtime request pool strictly on `app_user` `DATABASE_URL`. Leave `MIGRATOR_DATABASE_URL` unset if migrations are run strictly out-of-band.)*

---

## 4. Step 2 — One-Way `X25519` Backup Keypair & S3 Write-Only WORM

### 4.1 Generate the `X25519` Encryption Keypair

Backups use one-way **`X25519 + AES-256-GCM`** streaming envelope encryption. The **public key** (`32`-byte `64`-char hex or base64 — **never** a `-----BEGIN ...-----` PEM block) is configured per workspace in `/settings` (`PUT /api/v1/settings`) and per backup policy (`POST /api/v1/backups/policies`). There is **no** `BACKUP_X25519_PUBLIC_KEY_PATH` environment variable. Store the private recovery key **strictly offline** (hardware vault / air-gapped storage).

```bash
# Run on a trusted offline admin workstation
openssl genpkey -algorithm X25519 -out backup-recovery.private.pem
chmod 0400 backup-recovery.private.pem

# Extract raw 32-byte (64-hex-char) public key for /settings and backup_policies
openssl pkey -in backup-recovery.private.pem -pubout -outform DER \
  | tail -c 32 | od -An -tx1 | tr -d ' \n'; echo
```

When executing a Step-Up disaster recovery restore (`POST /api/v1/backups/runs/{id}/restore`), supply the transient raw 32-byte hex/base64 private key from the offline workstation:

```bash
# Run ONLY on the trusted offline admin workstation during disaster recovery
openssl pkey -in backup-recovery.private.pem -outform DER \
  | tail -c 32 | od -An -tx1 | tr -d ' \n'; echo
```

> [!CAUTION]
> NEVER copy `backup-recovery.private.pem` (or its raw 32-byte private key) onto `control-plane` or any managed edge node. Compromising a live node must never allow decrypting historical backups.

### 4.2 S3 Write-Only IAM Policy & Object Lock (WORM)

Create an S3 bucket with **Object Lock enabled at creation time** and default retention (`COMPLIANCE` or `GOVERNANCE`):

```bash
aws s3api create-bucket \
  --bucket "<BACKUP_BUCKET_NAME>" \
  --region "<AWS_REGION>" \
  --object-lock-enabled-for-bucket

aws s3api put-object-lock-configuration \
  --bucket "<BACKUP_BUCKET_NAME>" \
  --object-lock-configuration '{
    "ObjectLockEnabled": "Enabled",
    "Rule": { "DefaultRetention": { "Mode": "COMPLIANCE", "Days": 30 } }
  }'
```

Attach a strictly **Write-Only IAM policy** to the **edge-node** backup writer credential (`Allow`: `s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListBucketMultipartUploads`; explicit `Deny`: `s3:GetObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutObjectRetention`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WriteOnlyBackupObjects",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:AbortMultipartUpload"
      ],
      "Resource": "arn:aws:s3:::<BACKUP_BUCKET_NAME>/*"
    },
    {
      "Sid": "ListInFlightMultipartUploads",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucketMultipartUploads"
      ],
      "Resource": "arn:aws:s3:::<BACKUP_BUCKET_NAME>"
    },
    {
      "Sid": "DenyReadDeleteAndRetentionOverride",
      "Effect": "Deny",
      "Action": [
        "s3:GetObject",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutObjectRetention"
      ],
      "Resource": [
        "arn:aws:s3:::<BACKUP_BUCKET_NAME>",
        "arn:aws:s3:::<BACKUP_BUCKET_NAME>/*"
      ]
    }
  ]
}
```

For backup verification (`POST /api/v1/backups/runs/{id}/verify`) and pre-signed restore URLs (`POST /api/v1/backups/runs/{id}/restore`), provision a **separate read-only S3 auditor credential** configured ONLY on `control-plane` (never placed on managed edge nodes) with `s3:HeadObject` / `s3:GetObject` and explicit `Deny` on `s3:Delete*` / `s3:Put*`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOnlyBackupVerify",
      "Effect": "Allow",
      "Action": [
        "s3:HeadObject",
        "s3:GetObject"
      ],
      "Resource": "arn:aws:s3:::<BACKUP_BUCKET_NAME>/*"
    },
    {
      "Sid": "DenyAllMutations",
      "Effect": "Deny",
      "Action": [
        "s3:Delete*",
        "s3:Put*"
      ],
      "Resource": [
        "arn:aws:s3:::<BACKUP_BUCKET_NAME>",
        "arn:aws:s3:::<BACKUP_BUCKET_NAME>/*"
      ]
    }
  ]
}
```

---

## 5. Step 3 — Build & Deploy `control-plane` (`:8080`)

### 5.1 Build Embedded UI + Release Binary (Zero `test-support`)

Build the Vue 3 production bundle first so `rust-embed` embeds fresh assets (`crates/control-plane/build.rs` fails `--release` builds if `frontend-vue/dist/index.html` is missing). Compile **without** `test-support`:

```bash
cd frontend-vue && npm ci && npm run build && cd ..
cargo build --release --bin control-plane
```

*(Local UI development only: run `npm run dev` on `:3000`, which proxies `/api` and `/ws` to `:8080`.)*

### 5.2 Configure Control-Plane Environment & `systemd`

Create `/etc/k8s-control/control-plane.env` (`chmod 0600`):

```bash
sudo install -d -m 0750 /etc/k8s-control
sudo tee /etc/k8s-control/control-plane.env > /dev/null <<'EOF'
CONTROL_PLANE_ADDR=0.0.0.0:8080
PUBLIC_CONTROL_PLANE_URL=https://<CONTROL_PLANE_HOST>:8080

# Runtime pool MUST use least-privilege app_user (NOBYPASSRLS)
DATABASE_URL=postgres://app_user:<CHANGE_ME_APP_USER_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require
# Optional DDL migrator role for automatic startup migrations & upcoming partition pre-creation
MIGRATOR_DATABASE_URL=postgres://k8sagents_migrator:<CHANGE_ME_MIGRATOR_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require

JWT_SECRET=<GENERATE_WITH_openssl_rand_-hex_32>
MASTER_ENCRYPTION_KEY=<GENERATE_64_HEX_CHARS_WITH_openssl_rand_-hex_32>

# Production transport security defaults (omit APP_CORS_ORIGINS for strict same-origin)
APP_COOKIE_SECURE=true
APP_HSTS_ENABLED=true
# APP_CORS_ORIGINS=https://console.example.com

# Optional first-admin bootstrap (executed only when `users` table has 0 rows)
# BOOTSTRAP_ADMIN_EMAIL=admin@example.com
# BOOTSTRAP_ADMIN_PASSWORD=<CHANGE_ME_MIN_12_CHAR_PASSWORD>
# BOOTSTRAP_ADMIN_NAME=Platform Administrator

# Optional read-only S3 auditor credentials (for /verify and pre-signed /restore)
# S3_AUDITOR_REGION IS MANDATORY whenever S3_AUDITOR_ACCESS_KEY_ID & SECRET_ACCESS_KEY are set!
S3_AUDITOR_ACCESS_KEY_ID=<READ_ONLY_S3_AUDITOR_ACCESS_KEY>
S3_AUDITOR_SECRET_ACCESS_KEY=<READ_ONLY_S3_AUDITOR_SECRET_KEY>
S3_AUDITOR_REGION=<S3_REGION_EG_us-east-1>
# Optional S3-compatible HTTPS endpoint (userinfo/query/fragment rejected; https:// enforced in S3AuditorClient unless test-support enabled)
# S3_AUDITOR_ENDPOINT_URL=https://s3.example.com

RUST_LOG=info,control_plane=info
EOF
sudo chmod 0600 /etc/k8s-control/control-plane.env
```

> [!IMPORTANT]
> - **Fail-Fast S3 Auditor Validation**: Setting `S3_AUDITOR_ACCESS_KEY_ID` and `S3_AUDITOR_SECRET_ACCESS_KEY` **without** `S3_AUDITOR_REGION` (or setting only one key) causes `AppConfig::from_env()` to reject startup immediately.
> - **Same-Origin Production Default**: Leaving `APP_CORS_ORIGINS` empty restricts browsers to same-origin requests behind your TLS reverse proxy (`rust-embed` UI served on the same origin as `/api/v1/*`). Never set `APP_CORS_ORIGINS=*`.
> - **Local Plain-HTTP Dev Only**: When developing locally over `http://127.0.0.1:8080` with Vite on `http://localhost:3000`, explicitly override `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, and `APP_CORS_ORIGINS=http://localhost:3000` (never use `false` behind public production traffic).
> - **`MASTER_ENCRYPTION_KEY` & `PUBLIC_CONTROL_PLANE_URL`**: `MASTER_ENCRYPTION_KEY` is a 32-byte (`64`-hex-char) AES-256-GCM key wrapping `users.totp_secret_enc` and `clusters.kubeconfig_enc`. `PUBLIC_CONTROL_PLANE_URL` ensures `POST /api/v1/agents/tokens` generates accurate `wss://.../api/v1/agents/tunnel` enrollment snippets behind reverse proxies.

Install the hardened `systemd` unit `/etc/systemd/system/k8s-control-plane.service` (matching `deploy/systemd/k8s-control-plane.service`):

```ini
[Unit]
Description=k8sagents-rust Control Plane
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/k8s-control/control-plane.env
ExecStart=/usr/local/bin/control-plane
Restart=always
RestartSec=5
# Concurrent 64 MiB Argon2id KDF lanes on >=4-core hosts need > 256 MiB headroom.
MemoryMax=512M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=true
PrivateTmp=yes
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
# If verifying/pruning local_nfs artifacts on this host, add a drop-in via `sudo systemctl edit k8s-control-plane`:
#   ReadWritePaths=/srv/backups

[Install]
WantedBy=multi-user.target
```

Enable and verify:

```bash
sudo install -m 0755 target/release/control-plane /usr/local/bin/control-plane
sudo systemctl daemon-reload && sudo systemctl enable --now k8s-control-plane
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/metrics | head -n 10
```

---

## 6. Step 4 — Cross-Compile Static `musl` `k8s-agent` & Roll Out

### 6.1 Compile Zero-Dependency Static Binary (Zero `test-support`)

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent
# Or via cross:
# cross build --release --target x86_64-unknown-linux-musl --bin k8s-agent

file target/x86_64-unknown-linux-musl/release/k8s-agent
ldd target/x86_64-unknown-linux-musl/release/k8s-agent || true
# Expected: "statically linked" / "not a dynamic executable"
```

### 6.2 Canonical Phase 1 Agent Rollout (`./deploy-agent.sh`)

ALWAYS deploy remote or local agents using the canonical Phase 1 rollout script `./deploy-agent.sh` (never invent manual ad-hoc `scp`/`ssh` loops):

```bash
# Deploy to one or more remote Linux nodes
./deploy-agent.sh <user>@<node-1-ip> <user>@<node-2-ip>

# Or install/upgrade locally on the current Linux host
./deploy-agent.sh
```

---

## 7. Step 5 — Per-Node Enrollment Token, Secret Refs (`chmod 0600`) & `systemd`

### 7.1 Authenticate, Capture `$WORKSPACE_ID`, & Issue Per-Node Enrollment Token

Tenant routes (`POST /api/v1/agents/tokens`, `/api/v1/hosts*`, `/api/v1/backups*`, etc.) enforce strict workspace isolation with **zero silent default fallback** — omitting or sending a blank `X-Workspace-Id` fails fast with `400 INVALID_INPUT`.

First authenticate as a workspace `admin` via `POST /api/v1/auth/login` (and `POST /api/v1/auth/login/mfa` if `MFA_REQUIRED` is returned), or inspect an active session via `GET /api/v1/auth/me`, capture `access_token` and `user.workspace_id` into `$WORKSPACE_ID`, and mint the single-use `k8sa_<workspace_uuid>_<secret>` enrollment token:

```bash
# 1. Authenticate (omit X-Workspace-Id to resolve primary DB membership, or pass explicit workspace UUID)
LOGIN_JSON=$(curl -fsS -X POST "https://<CONTROL_PLANE_HOST>:8080/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"<ADMIN_PASSWORD>"}')

# If MFA_REQUIRED (401), complete Step-2 TOTP via:
# LOGIN_JSON=$(curl -fsS -X POST "https://<CONTROL_PLANE_HOST>:8080/api/v1/auth/login/mfa" \
#   -H "Content-Type: application/json" \
#   -d '{"mfa_challenge_token":"<CHALLENGE_TOKEN>","code":"<6_DIGIT_TOTP>"}')

ACCESS_JWT=$(printf '%s' "$LOGIN_JSON" | jq -r '.data.access_token')
WORKSPACE_ID=$(printf '%s' "$LOGIN_JSON" | jq -r '.data.user.workspace_id')
# Or verify active session workspace_id via:
# WORKSPACE_ID=$(curl -fsS "https://<CONTROL_PLANE_HOST>:8080/api/v1/auth/me" \
#   -H "Authorization: Bearer $ACCESS_JWT" | jq -r '.data.workspace_id')

# 2. Mint single-use enrollment token (returns token `k8sa_<workspace_uuid>_<secret>` + ready enroll_snippet)
ENROLL_JSON=$(curl -fsS -X POST "https://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tokens" \
  -H "Authorization: Bearer $ACCESS_JWT" \
  -H "X-Workspace-Id: $WORKSPACE_ID" \
  -H "Content-Type: application/json" \
  -d '{"hostname":"edge-node-01.lan","runtime_kind":"bare_metal","cluster_id":null}')

printf '%s\n' "$ENROLL_JSON" | jq -r '.data.enroll_snippet'
```

*(Acceptable `runtime_kind` values: `"bare_metal"`, `"docker"`, `"docker_swarm"`, or `"kubernetes"`.)*

### 7.2 Configure `/etc/k8s-agent/secrets.env` (`chmod 0600`)

Sensitive backup DSNs, Write-Only S3 credentials, and the node's `AGENT_AUTH_TOKEN` stay exclusively on the edge host. Control-plane backup policies reference DSNs by name (`env:PG_BACKUP_DSN`) without ever storing target DB credentials in PostgreSQL.

```bash
sudo install -d -m 0750 /etc/k8s-agent
sudo tee /etc/k8s-agent/secrets.env > /dev/null <<'EOF'
# wss:// is mandatory for non-loopback hosts (ws:// is restricted to localhost / 127.0.0.1 / ::1)
CONTROL_PLANE_URL=wss://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tunnel
# Format: k8sa_<workspace_uuid>_<64_hex_secret> (workspace_id parsed strictly from token)
AGENT_AUTH_TOKEN=<PER_NODE_TOKEN_FROM_POST_API_V1_AGENTS_TOKENS>
AGENT_HEALTH_BIND=127.0.0.1:9100
AGENT_ENABLE_HOST_SHELL=false

# Host identification, Docker socket, and bounded log sources (`<path>` or `<source>=<path>` aliases)
AGENT_HOSTNAME=<EDGE_HOSTNAME>
AGENT_DOCKER_SOCK=/var/run/docker.sock
AGENT_LOG_PATHS=syslog=/var/log/syslog,messages=/var/log/messages
AGENT_SECRETS_ENV_PATH=/etc/k8s-agent/secrets.env

# Agent-local backup secret ref (`env:PG_BACKUP_DSN`)
PG_BACKUP_DSN=postgres://backup_reader:<CHANGE_ME>@127.0.0.1:5432/prod_db

# Write-Only S3 IAM credentials; AWS_REGION is MANDATORY whenever AWS_ACCESS_KEY_ID & SECRET_ACCESS_KEY are set!
AWS_ACCESS_KEY_ID=<WRITE_ONLY_S3_ACCESS_KEY>
AWS_SECRET_ACCESS_KEY=<WRITE_ONLY_S3_SECRET_KEY>
AWS_REGION=<S3_REGION_EG_us-east-1>
# Optional S3-compatible HTTPS endpoint (userinfo/query/fragment rejected; https:// enforced when signing S3 requests unless test-support enabled)
# AWS_ENDPOINT_URL=https://s3.example.com

RUST_LOG=info,k8s_agent=info
EOF
sudo chmod 0600 /etc/k8s-agent/secrets.env
```

> [!IMPORTANT]
> - Keep `AGENT_ENABLE_HOST_SHELL=false` unless Host PTY is explicitly authorized for that node (TOTP verification is enforced when enabled).
> - `k8s-agent` refuses backup/restore runs if `/etc/k8s-agent/secrets.env` is a symlink or has group/world permissions (`(mode & 0o077) != 0`).
> - If `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are configured without `AWS_REGION`, `AgentConfig::from_env()` fails fast at startup.
> - Linux OS page size is detected dynamically from `/proc/self/auxv` (`AT_PAGESZ = 6`) for accurate `/proc/<pid>/stat` RSS reporting on `4 KiB`, `16 KiB`, and `64 KiB` kernels (optional override via `AGENT_OS_PAGE_SIZE`).

### 7.3 Hardened `systemd` Service (`/etc/systemd/system/k8s-agent.service`)

Matches `deploy/systemd/k8s-agent.service` (installed automatically by `./deploy-agent.sh`):

```ini
[Unit]
Description=k8sagents-rust Edge Agent
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
Environment=AGENT_ENABLE_HOST_SHELL=false
EnvironmentFile=/etc/k8s-agent/secrets.env
ExecStart=/usr/local/bin/k8s-agent
Restart=always
RestartSec=5
# Idle RSS stays < 20 MiB; allow burst headroom for child pg_dump/pg_restore + zstd + 5 MiB S3 buffer.
MemoryHigh=64M
MemoryMax=512M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=true
PrivateTmp=yes
ProtectKernelModules=true
ProtectKernelLogs=true
LockPersonality=true
ReadOnlyPaths=/proc
ReadWritePaths=-/run/docker.sock -/var/run/docker.sock -/run/systemd/private -/run/dbus/system_bus_socket
# Operators enabling local_nfs, volume_dir restores, or opt-in Host PTY should add a drop-in via:
#   sudo systemctl edit k8s-agent
# setting e.g. ReadWritePaths=/srv/backups ... and/or ProtectHome=read-only (or false).

[Install]
WantedBy=multi-user.target
```

---

## 8. Post-Deploy Verification & 3 AM Troubleshooting

1. **Verify Zero Public Inbound Ports on Edge Host**:
   ```bash
   ss -tulpn | grep k8s-agent
   # Expected: ONLY 127.0.0.1:9100 (LISTEN), zero 0.0.0.0 / [::] sockets
   curl -fsS http://127.0.0.1:9100/healthz
   curl -fsS http://127.0.0.1:9100/metrics | head -n 10
   ```
2. **Verify RSS & Idle CPU Budget (`< 20 MiB` RSS, `< 0.5%` CPU)**:
   ```bash
   ps -C k8s-agent -o pid,rss,pcpu,comm
   ```
3. **Inspect Live Tunnel & Service Logs**:
   ```bash
   sudo systemctl status k8s-agent --no-pager
   sudo journalctl -u k8s-agent -n 100 --no-pager
   sudo journalctl -u k8s-control-plane -n 100 --no-pager
   ```
4. **Common 3 AM Failures**:
   - **Startup fails with `S3_AUDITOR_REGION is required` / `AWS_REGION is required`**: Both `control-plane` (`S3_AUDITOR_*`) and `k8s-agent` (`AWS_*`) fail fast when S3 access/secret keys are set without a non-empty region (or when only one key of the pair is provided). Add the matching `*_REGION` and restart the service.
   - **HTTP `400 INVALID_INPUT: missing required X-Workspace-Id header`**: Tenant API/WS endpoints do not fall back to a default workspace. Obtain `user.workspace_id` from `POST /api/v1/auth/login` or `GET /api/v1/auth/me` and pass `-H "X-Workspace-Id: $WORKSPACE_ID"`.
   - **Agent refuses startup with `CONTROL_PLANE_URL must use wss:// for non-loopback hosts`**: `ws://` is permitted only for `localhost`, `127.0.0.1`, or `[::1]`. Terminate TLS in front of `control-plane` and set `wss://`.
   - **Release build fails (`frontend-vue/dist/index.html is missing`)**: Run `cd frontend-vue && npm ci && npm run build && cd ..` before `cargo build --release --bin control-plane`.
   - **Tunnel `401 Unauthorized`**: `AGENT_AUTH_TOKEN` in `/etc/k8s-agent/secrets.env` does not match the SHA-256 `nodes.agent_token_hash` issued by `POST /api/v1/agents/tokens` (or lacks the `k8sa_<workspace_uuid>_<secret>` format). Mint a fresh per-node token, update `secrets.env`, and run `sudo systemctl restart k8s-agent`.
   - **Backup `env:PG_BACKUP_DSN` missing or `secrets.env` permission error**: Ensure `PG_BACKUP_DSN` exists in `/etc/k8s-agent/secrets.env`, confirm it is a regular file (not a symlink) with `chmod 0600`, restart `k8s-agent`, and never paste raw DSNs into the control-plane UI.
   - **Docker metrics/containers unavailable**: Confirm `AGENT_DOCKER_SOCK` (default `/var/run/docker.sock`) exists and service permissions allow socket access.
