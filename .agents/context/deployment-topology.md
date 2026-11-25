# Deployment Topology & Failure Recovery — `k8sagents-rust`

> Runtime topology, port matrix, credential boundaries, failure modes, and 3 canonical deployment profiles for **1–200 nodes**.

## 1. End-to-End Network Topology

```mermaid
flowchart LR
    OP["Browser / Vue 3 SPA"] -->|"HTTPS / WSS :8080 (dev Vite :3000)"| CP["control-plane (:8080, Axum + rust-embed)"]
    CP -->|"sqlx + TLS + RLS (app_user)"| PG["PostgreSQL 16 (:5432, 14 Tables)"]
    CP -->|"kube-rs direct LAN (800ms dial)"| K8S["Kubernetes API (:6443)"]
    CP -->|"s3:HeadObject / GetObject (Auditor Verify)"| S3["S3 Object Lock (WORM)"]
    AG["k8s-agent (static musl, 0 inbound ports)"] -->|"Outbound Keep-Alive WSS/TLS (/api/v1/agents/tunnel)"| CP
    AG -->|"loopback only"| HL["127.0.0.1:9100 (/healthz, /metrics)"]
    AG -->|"bollard Unix socket"| DK["/var/run/docker.sock (Docker & Swarm)"]
    AG -->|"s3:PutObject Write-Only + X25519 + AES-256-GCM"| S3
```

---

## 2. Process & Port Matrix

| Component | Bind / Target | Protocol | Auth / Access Boundary | Resource Target |
| :--- | :--- | :--- | :--- | :--- |
| **`control-plane`** (`crates/control-plane`) | `0.0.0.0:8080` | HTTPS / WSS / SSE | Argon2id + HS256 JWT (`15m`) + `APP_COOKIE_SECURE` Refresh Cookie + `APP_HSTS_ENABLED` + `PUBLIC_CONTROL_PLANE_URL` + TOTP Step-Up (`30s`) | `40–120 MiB` RSS (`512 MiB` limit) |
| **Vite Dev Server** (`frontend-vue`) | `127.0.0.1:3000` | HTTP / WS proxy | Dev-only proxy `/api` & `/ws` -> `:8080` (prod uses `rust-embed`) | Dev workstation only |
| **`k8s-agent` Health** (`crates/k8s-agent`) | `127.0.0.1:9100` | HTTP (`GET /healthz`, `/metrics`) | **Loopback-only**; **zero public/LAN listening ports** | `< 20 MiB` RSS, `< 0.5%` idle CPU |
| **Agent Outbound Tunnel** | `:8080/api/v1/agents/tunnel` | Outbound Keep-Alive WSS/TLS | Per-node token (`SHA-256` -> `nodes.agent_token_hash`, `ct_eq`) | `15s` Ping/Pong, `45s` offline TTL |
| **PostgreSQL 16** | `:5432` | TCP / TLS (`sqlx` + `rustls`) | `k8sagents_migrator` (DDL) vs `app_user` (`NOBYPASSRLS`) | `min=5`, `max=25`, `3s` acquire |
| **Kubernetes API (LAN)** | `:6443` | HTTPS (`Option<kube::Client>`) | Workspace `clusters.kubeconfig_enc` (`AES-256-GCM`) | `800 ms` dial, `5s` RPC deadline |
| **Docker Engine / Swarm** | `/var/run/docker.sock` | Local Unix Socket (`bollard`) | Edge host service group (`docker`); never exposed on TCP | Tunneled via `AgentCommand` |

---

## 3. TLS, Role & Credential Boundaries

| Asset / Credential | Owner / Location | Explicitly Forbidden On | Hardening Rule |
| :--- | :--- | :--- | :--- |
| **`k8sagents_migrator` DB Role** | `MIGRATOR_DATABASE_URL` (`sqlx migrate run`; optional in runtime env if run out-of-band) | `control-plane` runtime pool | Owns DDL (`14` tables); never used by runtime Axum pool. |
| **`app_user` DB Role** | `control-plane` `DATABASE_URL` | DDL ownership / bypass | `NOBYPASSRLS`; `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;`. |
| **`MASTER_ENCRYPTION_KEY`** | `control-plane` env (`64`-hex AES-256-GCM key) | PostgreSQL / `k8s-agent` / Git | Wraps `users.totp_secret_enc` & `clusters.kubeconfig_enc`. |
| **Agent-Local Secret Refs (`env:*`)** | Edge host `/etc/k8s-agent/secrets.env` (`0600`) | `control-plane` DB or API payloads | Stores `PG_BACKUP_DSN`, `AGENT_AUTH_TOKEN`, `AGENT_HOSTNAME`, `AGENT_DOCKER_SOCK`, `AGENT_LOG_PATHS`; policy stores only `env:PG_BACKUP_DSN`. |
| **`X25519` Private Key** | **Offline admin hardware/vault ONLY** | `control-plane`, `k8s-agent`, S3 | Only raw 32-byte `X25519` public key lives online in `/settings` (`PUT /api/v1/settings`) or backup policy; restore uses transient operator input + Step-Up TOTP. |
| **S3 Edge Writer IAM** | Edge host `k8s-agent` env (`0600`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, mandatory `AWS_REGION`, optional `https://` `AWS_ENDPOINT_URL`) | Read/Delete operations | `Allow`: `s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListBucketMultipartUploads`; `Deny`: `s3:GetObject`, `s3:DeleteObject*`, `s3:PutObjectRetention`. |
| **S3 Read-Only Auditor IAM** | `control-plane` env ONLY (`0600`, `S3_AUDITOR_ACCESS_KEY_ID`, `S3_AUDITOR_SECRET_ACCESS_KEY`, mandatory `S3_AUDITOR_REGION`, optional `https://` `S3_AUDITOR_ENDPOINT_URL`) | Edge hosts (`k8s-agent`) | `Allow`: `s3:HeadObject`, `s3:GetObject` (for `/backups/runs/{id}/verify`); `Deny`: `s3:Delete*`, `s3:Put*`. |
| **Host Shell PTY** | Edge host env (`AGENT_ENABLE_HOST_SHELL=false`) | Enabled by default | Disabled unless host env sets `true` AND `admin` presents `30s` Step-Up TOTP. |

---

## 4. Failure-Mode & Recovery Matrix

| Failure Mode | Immediate Runtime Behavior | Recovery & Operator Action |
| :--- | :--- | :--- |
| **PostgreSQL 16 Restart / Transient Outage** | `control-plane` `10s` background probe marks `/readyz` `503` without blocking `/healthz` (`200`); active `app_user` queries fail fast within `3s` acquire timeout; agents keep buffering up to `4 MiB` local log slab and retry WSS tunnel with backoff. | PG16 restarts -> `sqlx` pool reconnects automatically -> `10s` probe restores `/readyz` `200` -> edge agents re-attach tunnel (`15s` metrics resume; `nodes.status -> online`). |
| **LAN K8s API (`:6443`) Timeout** | `kube-rs` fails fast at **`800 ms` dial / `5s` RPC deadline**; `clusters.status` marks `'unreachable'` with `checked_at` stamped. Existing `nodes.cluster_id` links remain intact and metrics do **not** fake `0`. | Restore `:6443` network/apiserver -> click Test (`POST /api/v1/clusters/{id}/test`) or wait `<= 10s` background probe -> `clusters.status` returns `'healthy'`. |
| **Mid-Backup Tunnel Disconnect** | `k8s-agent` aborts stream cleanly (`s3:AbortMultipartUpload`), zeroizes ephemeral DEK; `control-plane` expires `locked_until` (`FOR UPDATE SKIP LOCKED`) and transitions `backup_runs.status -> 'failed'` (never stuck `'running'`). | Verify edge network & S3 endpoint -> inspect `backup_runs.error_message` -> re-trigger policy (`POST /api/v1/backups/policies/{id}/trigger`). |
| **`100k/s` Log Storm on Container** | `k8s-agent` overwrites only inside pre-allocated `4 MiB` `Box<[u8; 4_194_304]>` ring, coalesces duplicates (`[repeated xN]`), uses non-blocking `mpsc::channel(512)` `try_send()`, increments `dropped_logs_total`, and caps WS push to `<= 200` lines / `100 ms`. | RSS stays `< 20 MiB`, `/proc` telemetry continues uninterrupted, UI shows explicit `dropped` badge; operator fixes noisy container without host OOM. |
| **Host Clock Skew** | JWT `nbf`/`exp` or TOTP `30s` step verification fails safely; `totp_last_step` rejects replayed steps; `node_metrics_raw` partition lookup fails if timestamp falls outside `[-3d, +3d]` pre-created range. | Enable `chrony`/`systemd-timesyncd` NTP sync on `control-plane` and all edge nodes; verify `timedatectl status` (`System clock synchronized: yes`). |

---

## 5. Three Canonical Deployment Profiles

1. **Local Development Profile**:
   - PostgreSQL 16 local (`sqlx migrate run` via `MIGRATOR_DATABASE_URL`), `cargo run -p control-plane` (`:8080`, explicit dev overrides `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, `APP_CORS_ORIGINS=http://localhost:3000`), `cd frontend-vue && npm run dev` (`:3000` proxying `/api` & `/ws` to `:8080`), optional local `k8s-agent` (`127.0.0.1:9100`).
2. **Single-Node Compose Profile**:
   - Reverse TLS proxy (`:443`) -> `control-plane :8080` (compiled **without** `test-support`, with embedded `rust-embed` Vue 3 SPA, `APP_COOKIE_SECURE=true`, `APP_HSTS_ENABLED=true`, `PUBLIC_CONTROL_PLANE_URL`) + PostgreSQL 16 container on private bridge network + local systemd `k8s-agent` (`127.0.0.1:9100`, `AGENT_ENABLE_HOST_SHELL=false`).
3. **Multi-Node Bare-Metal + K8s LAN Profile (`1–200` Nodes)**:
   - Central `control-plane :8080` + PG16 `:5432` with direct LAN routing to Kubernetes API (`:6443`); static `x86_64-unknown-linux-musl` `k8s-agent` cross-compiled **without** `test-support` via `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent` and rolled out via canonical `./deploy-agent.sh` (`docs/DEPLOYMENT.md`) with `systemd` hardening (`NoNewPrivileges=yes`, `/etc/k8s-agent/secrets.env` `0600`) and zero inbound edge firewall ports.
