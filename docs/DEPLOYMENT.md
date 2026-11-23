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
2. Run schema migrations as `k8sagents_migrator` (creating all **14 PostgreSQL 16 core tables** — 4 global identity + 10 workspace-scoped RLS / partitioned tables — plus `app_user` grants and append-only enforcement `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;`):
   ```bash
   export MIGRATION_DATABASE_URL="postgres://k8sagents_migrator:<CHANGE_ME_MIGRATOR_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require"
   cargo install --locked sqlx-cli --no-default-features --features postgres
   sqlx migrate run --database-url "$MIGRATION_DATABASE_URL" --source crates/control-plane/migrations
   ```
3. Export the runtime `DATABASE_URL` using **`app_user`** (never `k8sagents_migrator`) so `control-plane` strictly obeys `FORCE ROW LEVEL SECURITY` and append-only `audit_events`:
   ```bash
   export DATABASE_URL="postgres://app_user:<CHANGE_ME_APP_USER_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require"
   ```
   *(When `control-plane` executes embedded `sqlx::migrate!` on startup, verify `app_user` has read-only `_sqlx_migrations` access after migrations or run `sqlx migrate run` with `k8sagents_migrator` prior to starting `control-plane`.)*

---

## 4. Step 2 — One-Way `X25519` Backup Keypair & S3 Write-Only WORM

### 4.1 Generate the `X25519` Encryption Keypair
Backups use one-way **`X25519 + AES-256-GCM`** streaming envelope encryption. Only the **public key** is placed on `control-plane` / `k8s-agent`. Store the private key **strictly offline** (hardware vault / air-gapped storage).

```bash
# Run on a trusted offline admin workstation
openssl genpkey -algorithm X25519 -out backup-recovery.private.pem
chmod 0400 backup-recovery.private.pem

openssl pkey -in backup-recovery.private.pem -pubout -out backup-encryption.public.pem
cat backup-encryption.public.pem
```

> [!CAUTION]
> NEVER copy `backup-recovery.private.pem` onto `control-plane` or any managed edge node. Compromising a live node must never allow decrypting historical backups.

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

For backup verification (`POST /api/v1/backups/runs/{id}/verify`), provision a **separate read-only S3 auditor credential** configured ONLY on `control-plane` (never placed on managed edge nodes) with `s3:HeadObject` / `s3:GetObject` and explicit `Deny` on `s3:Delete*` / `s3:Put*`:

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

### 5.1 Build Embedded UI + Release Binary
1. Build the Vue 3 production bundle first so `rust-embed` embeds fresh assets:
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
DATABASE_URL=postgres://app_user:<CHANGE_ME_APP_USER_PASSWORD>@<PG16_HOST>:5432/k8sagents?sslmode=require
JWT_SECRET=<GENERATE_WITH_openssl_rand_-hex_32>
MASTER_ENCRYPTION_KEY=<GENERATE_64_HEX_CHARS_WITH_openssl_rand_-hex_32>
BACKUP_X25519_PUBLIC_KEY_PATH=/etc/k8s-control/backup-encryption.public.pem
# Optional: separate read-only S3 auditor credentials for POST /api/v1/backups/runs/{id}/verify
S3_AUDITOR_ACCESS_KEY_ID=<READ_ONLY_S3_AUDITOR_ACCESS_KEY>
S3_AUDITOR_SECRET_ACCESS_KEY=<READ_ONLY_S3_AUDITOR_SECRET_KEY>
RUST_LOG=info,control_plane=info
EOF
sudo chmod 0600 /etc/k8s-control/control-plane.env
```

*(Note: `MASTER_ENCRYPTION_KEY` is a 32-byte `64`-hex-char AES-256-GCM key used to wrap `users.totp_secret_enc` and `clusters.kubeconfig_enc`. Agent authentication does not use a static shared secret on `control-plane`; issue per-node enrollment tokens via `POST /api/v1/agents/tokens`, stored as SHA-256 hashes in `nodes.agent_token_hash`.)*

Install the hardened `systemd` unit `/etc/systemd/system/k8s-control-plane.service`:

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
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=true
PrivateTmp=yes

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

### 6.1 Compile Zero-Dependency Static Binary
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

### 7.1 Issue Per-Node Token & Configure `/etc/k8s-agent/secrets.env`
Issue a single-use per-node enrollment token from `control-plane` (`admin` role) before onboarding each edge host; `control-plane` persists only its SHA-256 digest in `nodes.agent_token_hash`:

```bash
curl -fsS -X POST "https://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tokens" \
  -H "Authorization: Bearer <ADMIN_ACCESS_JWT>" \
  -H "X-Workspace-Id: 00000000-0000-0000-0000-000000000001"
```

Sensitive backup DSNs and the node's `AGENT_AUTH_TOKEN` stay exclusively on the edge host. Control-plane backup policies reference DSNs by name (`env:PG_BACKUP_DSN`) without ever storing target DB credentials in PostgreSQL.

```bash
sudo install -d -m 0750 /etc/k8s-agent
sudo tee /etc/k8s-agent/secrets.env > /dev/null <<'EOF'
CONTROL_PLANE_URL=wss://<CONTROL_PLANE_HOST>:8080/api/v1/agents/tunnel
AGENT_AUTH_TOKEN=<PER_NODE_TOKEN_FROM_POST_API_V1_AGENTS_TOKENS>
AGENT_HEALTH_BIND=127.0.0.1:9100
AGENT_ENABLE_HOST_SHELL=false
PG_BACKUP_DSN=postgres://backup_reader:<CHANGE_ME>@127.0.0.1:5432/prod_db
AWS_ACCESS_KEY_ID=<WRITE_ONLY_S3_ACCESS_KEY>
AWS_SECRET_ACCESS_KEY=<WRITE_ONLY_S3_SECRET_KEY>
RUST_LOG=info,k8s_agent=info
EOF
sudo chmod 0600 /etc/k8s-agent/secrets.env
```

> [!IMPORTANT]
> Keep `AGENT_ENABLE_HOST_SHELL=false` unless Host PTY is explicitly authorized for that node (TOTP verification is enforced when enabled).

### 7.2 Hardened `systemd` Service (`/etc/systemd/system/k8s-agent.service`)
```ini
[Unit]
Description=k8sagents-rust Edge Agent
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/k8s-agent/secrets.env
ExecStart=/usr/local/bin/k8s-agent
Restart=always
RestartSec=5
MemoryMax=64M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=true
PrivateTmp=yes
ReadOnlyPaths=/proc
ReadWritePaths=/var/run/docker.sock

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
   - **Tunnel `401 Unauthorized`**: `AGENT_AUTH_TOKEN` in `/etc/k8s-agent/secrets.env` does not match the SHA-256 `nodes.agent_token_hash` issued by `POST /api/v1/agents/tokens`. Mint a fresh per-node token, update `secrets.env`, and run `sudo systemctl restart k8s-agent`.
   - **Backup `env:PG_BACKUP_DSN` missing**: Ensure `PG_BACKUP_DSN` exists in `/etc/k8s-agent/secrets.env` (`chmod 0600`), restart `k8s-agent`, and never paste the raw DSN into the control-plane UI.
   - **Docker metrics/containers unavailable**: Confirm `/var/run/docker.sock` exists and service permissions allow socket access.
