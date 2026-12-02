# Deployment Topology & Failure Recovery — `k8sagents-rust`

> Runtime topology, port matrix, credential boundaries, failure modes, and 4 canonical deployment profiles (Local, Single-Node TLS Compose, Bare-Metal + K8s LAN, and AWS EKS Multi-AZ HA) for **1–200 nodes**.

## 1. End-to-End Network Topology

```mermaid
flowchart LR
    OP["Browser / Vue 3 SPA"] -->|"HTTPS / WSS :8080 (dev Vite :3000)"| CP["control-plane (:8080, :8081 HA mesh, :8443 mTLS)"]
    CP <-->|"HMAC-SHA256 :8081 (HA_MODE=cluster)"| CP2["Peer Replica (:8081)"]
    CP -->|"sqlx + TLS verify-full/IAM + RLS (app_user)"| PG["PostgreSQL 16 / RDS (:5432, 30 Tables 0001..0013)"]
    CP -->|"Native K8sClient direct LAN (:6443) or EKS STS"| K8S["Kubernetes / AWS EKS API"]
    CP -->|"Pure-Rust SigV4 (KMS, SM, STS, S3 Auditor/Archive/SIEM/PTY)"| AWS["AWS KMS / Secrets Manager / S3 WORM"]
    AG["k8s-agent (static musl, 0 inbound ports)"] -->|"Outbound Keep-Alive WSS/TLS or mTLS (:8080 / :8443)"| CP
    AG -->|"K8sApiProxy (NAT Relay, AGENT_K8S_ALLOW_CIDRS)"| K8S
    AG -->|"loopback only (--healthcheck)"| HL["127.0.0.1:9100 (/healthz, /metrics)"]
    AG -->|"bollard Unix socket"| DK["/var/run/docker.sock (Docker & Swarm)"]
    AG -->|"s3:PutObject Write-Only (Backups & S3 Cold Logs)"| AWS
```

---

## 2. Process & Port Matrix

| Component | Bind / Target | Protocol | Auth / Access Boundary | Resource Target |
| :--- | :--- | :--- | :--- | :--- |
| **`control-plane`** (`crates/control-plane`) | `0.0.0.0:8080` (`--healthcheck`, `--migrate-only`) | HTTPS / WSS / SSE | Argon2id + `EdDSA`/`HS256` JWT (`15m`) + PKCE OIDC + `APP_COOKIE_SECURE` Refresh Cookie + `APP_HSTS_ENABLED` + `PUBLIC_CONTROL_PLANE_URL` + TOTP Step-Up (`30s`) + 4-Eyes + `METRICS_SCRAPE_TOKEN` on `/metrics` | `40–120 MiB` RSS (`512 MiB` limit) |
| **`control-plane` HA Mesh** (`HA_MODE=cluster`) | `0.0.0.0:8081` (`INTERNAL_MESH_BIND_ADDR`) | HTTP / WS (`HMAC-SHA256`) | `INTERNAL_MESH_SHARED_SECRET` (`>= 32B`), `REPLICA_ADVERTISE_URL`, PG advisory locks, `LISTEN/NOTIFY`, `/internal/ws/terminate` across active + draining peers (`503` fail-closed), `SIGTERM` drain (`25s` ready grace + `5s` tunnel stagger) | Multi-AZ replica routing & fencing |
| **`control-plane` Direct mTLS** *(optional)* | `:8443` (`AGENT_MTLS_BIND_ADDR`) | TLS 1.3 mTLS (`rustls`) | ECDSA P-256 leaf certs (`SPIFFE` SAN URI), PG `node_certificates` CRL, fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off` default | Dedicated agent mTLS ingress |
| **Vite Dev Server** (`frontend-vue`) | `127.0.0.1:3000` | HTTP / WS proxy | Dev-only proxy `/api` & `/ws` -> `:8080` (prod uses `rust-embed`) | Dev workstation only |
| **`k8s-agent` Health** (`crates/k8s-agent`) | `127.0.0.1:9100` (`--healthcheck`) | HTTP (`GET /healthz`, `/metrics`) | **Loopback-only**; **zero public/LAN listening ports** | `< 20 MiB` RSS, `< 0.5%` idle CPU |
| **Agent Outbound Tunnel** | `:8080` or `:8443/api/v1/agents/tunnel` | Outbound Keep-Alive WSS/TLS or mTLS | `k8se_` mTLS CSR enroll + 50% TTL `/renew` (or `k8sa_` token `ct_eq`), PG CRL | `15s` Ping/Pong, `45s` offline TTL |
| **PostgreSQL 16 / RDS** | `:5432` | TCP / TLS (`sqlx` + `rustls`, `verify-full`) | `k8sagents_migrator` (DDL via `--migrate-only`) vs `app_user` (`NOBYPASSRLS`), optional `RDS_AUTH_MODE=iam` | `min=5`, `max=25`, `3s` acquire |
| **Kubernetes / EKS API** | `:6443` / `443` / `:8443` / `:10443` | HTTPS (`Option<K8sClient>`, `direct` or `agent_tunnel`) | Workspace `clusters.kubeconfig_enc` (envelope v2), `eks_sts`, or `in_cluster_sa` via `k8s-agent` NAT relay (`0011` LIVE; fail-closed `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` / `AGENT_K8S_SA_DIR`) | `800 ms` dial / `5s` direct (`2s` connect / `8s` relay, max `8` concurrent) |
| **Docker Engine / Swarm / Compose** | `/var/run/docker.sock` | Local Unix Socket (`bollard`) | Edge host service group (`docker`); Compose `path_jail` (`AGENT_ALLOWED_VOLUME_ROOTS`), ephemeral `DockerCredentials`; never exposed on TCP | Tunneled via `AgentCommand` |

---

## 3. TLS, Role & Credential Boundaries

| Asset / Credential | Owner / Location | Explicitly Forbidden On | Hardening Rule |
| :--- | :--- | :--- | :--- |
| **`k8sagents_migrator` DB Role** | `MIGRATOR_DATABASE_URL` (`control-plane --migrate-only` or startup; optional in runtime pod) | `control-plane` runtime pool | Owns DDL (`30` logical tables across `0001..0013` LIVE; `M6` `0014` expands to `33` tables / `24` `FORCE`-RLS); executed out-of-band by EKS migration Job & daily partition CronJob. |
| **`app_user` DB Role** | `control-plane` `DATABASE_URL` | DDL ownership / bypass | `NOBYPASSRLS`; `FORCE RLS` on `21` tables; `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events` & `REVOKE DELETE, TRUNCATE ON audit_chain_state`. |
| **Envelope Crypto v2 (`CRYPTO_BACKEND`)** | `control-plane` env (`master_key` / `ENCRYPTION_KEYRING_JSON` or AWS `kms` CMKs) | PostgreSQL / `k8s-agent` / Git | Wraps `users.totp_secret_enc`, `clusters.kubeconfig_enc`, and `container_registries.credentials_enc` (`0010` LIVE); AWS Secrets Manager overlay (`SECRETS_MANAGER_SECRET_ID`) capped to 6-key `ALLOWED_SECRET_OVERLAY_KEYS`. |
| **Agent CA (`AGENT_CA_CERT_PATH` vs `KEY_PATH`)** | `control-plane` holds CA cert + key; `k8s-agent` holds `ca.crt` + atomic `AGENT_MTLS_CERT_DIR` (`staging/`, `backup/`) | `k8s-agent` pods/hosts (`ca.key` forbidden; symlinks rejected) | Helm mounts `agent-ca` with `items: [ca.crt]` on `k8s-agent`; agent generates `0600` private key locally, renews at `AGENT_MTLS_RENEW_RATIO_PCT=50`%, and commits atomically (`staging/READY -> backup/READY -> staging/COMMITTING`). |
| **Agent-Local Secret Refs (`env:*`), `AGENT_TOKEN_FILE` & Root Jails** | Edge host `/etc/k8s-agent/secrets.env` (`0600`) | `control-plane` DB or API payloads | Stores `PG_BACKUP_DSN`, `MYSQL_BACKUP_DSN`, `MONGO_BACKUP_URI`, `VALKEY_AUTH`, `AGENT_AUTH_TOKEN`/`AGENT_ENROLL_TOKEN`, `AGENT_HOSTNAME`; optional `AGENT_TOKEN_FILE` (`<= 4096B`, non-symlink/system-dir, atomic `0600` swap on zero-downtime `60..=86400s` token rotation via `LiveAgentToken::is_rotated()`, empty `""` fails closed); `AGENT_ALLOWED_VOLUME_ROOTS`, `AGENT_ALLOWED_LOCAL_NFS_ROOTS`, `AGENT_ALLOWED_SYSTEMD_UNITS`, and `AGENT_K8S_ALLOW_CIDRS` default empty (fail-closed), with `AGENT_K8S_IN_CLUSTER=false`, `AGENT_K8S_SA_DIR=/var/run/secrets/kubernetes.io/serviceaccount`, `AGENT_ALLOWED_LOG_ROOTS` (unset `/var/log`, `""` fail-closed, per-open `(dev, ino)` TOCTOU containment), `AGENT_LOG_PATHS` (`source=path` + 1-level `*`, max `64`), and `AGENT_LOG_ARCHIVE_{S3_URI,REGION,ENDPOINT_URL}`. |
| **`X25519` Private Key** | **Offline admin hardware/vault ONLY** | `control-plane`, `k8s-agent`, S3 | Only raw 32-byte `X25519` public key lives online in `/settings` (`PUT /api/v1/settings`) or backup policy; restore uses transient operator input + Step-Up TOTP. |
| **S3 Edge Writer IAM** | Edge host `k8s-agent` env (`0600` or IRSA/Pod Identity) | Read/Delete operations | `Allow`: `s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListBucketMultipartUploads`; `Deny`: `s3:GetObject`, `s3:DeleteObject*`, `s3:PutObjectRetention`. |
| **S3 Auditor / Archive / SIEM / PTY Buckets** | `control-plane` env/IRSA ONLY | Edge hosts (`k8s-agent`) | Auditor (`s3:HeadObject`, `s3:GetObject`, incl. `LOG_ARCHIVE_S3_URI`-pinned `log_archives` queries `<= 16 MiB` inflate cap); separate Object Lock (`COMPLIANCE`) buckets for `AUDIT_SIEM_S3_URI` & `TERMINAL_RECORDINGS_S3_URI`. |
| **Host Shell PTY & `/metrics`** | `AGENT_ENABLE_HOST_SHELL=false`; `METRICS_PUBLIC_ALLOW=false` | Enabled/public by default | PTY requires host env `true` + `nodes.host_shell_approved=true` + `admin` + `30s` Step-Up; `/metrics` requires `METRICS_SCRAPE_TOKEN`. |

---

## 4. Failure-Mode & Recovery Matrix

| Failure Mode | Immediate Runtime Behavior | Recovery & Operator Action |
| :--- | :--- | :--- |
| **PostgreSQL 16 Restart / Transient Outage** | `control-plane` `10s` background probe marks `/readyz` `503` without blocking `/healthz` (`200`); active `app_user` queries fail fast within `3s` acquire timeout; agents keep buffering up to `4 MiB` local log slab and retry WSS tunnel with backoff. | PG16 restarts -> `sqlx` pool reconnects automatically -> `10s` probe restores `/readyz` `200` -> edge agents re-attach tunnel (`15s` metrics resume; `nodes.status -> online`). |
| **LAN / NAT-Relayed K8s API Timeout or SSRF Block** | Direct `K8sClient` fails fast at **`800 ms` dial / `5s` RPC deadline**; `agent_tunnel` relays (`K8sApiProxy`) enforce `2s` connect / `8s` total timeout and reject disallowed CIDRs (`AGENT_K8S_ALLOW_CIDRS` empty = fail-closed) or disabled `in_cluster_sa` (`AGENT_K8S_IN_CLUSTER=false`); `clusters.status` marks `'unreachable'` with `checked_at` stamped while `nodes.cluster_id` links remain intact and metrics do **not** fake `0`. | Restore apiserver connectivity/tunnel or configure explicit `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=true` on the relay `k8s-agent` -> click Test (`POST /api/v1/clusters/{id}/test`) or wait `<= 10s` background probe -> `clusters.status` returns `'healthy'`. |
| **Mid-Backup Tunnel Disconnect / Failure** | `k8s-agent` aborts stream cleanly (`s3:AbortMultipartUpload`), zeroizes ephemeral DEK, and rolls back Valkey AOF/RDB if `PING` fails within `15s`; `FrameKind::BackupProgress = 8` renews `locked_until` (`FOR UPDATE SKIP LOCKED`) up to `timeout_secs` (`<= 4h`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`), `pre_restore` failures abort destructive overwrites, and failed runs open a deduplicated `backup_policy_failed:<policy_id>` incident. | Verify edge network & S3 endpoint -> inspect `backup_runs.error_message` or `BackupJobLogDrawer` -> re-trigger (`202 Accepted` `/trigger`) or run Step-Up + 4-Eyes `/rollback`; next `succeeded` run auto-resolves the incident. |
| **`100k/s` Log Storm / Inflate Bomb / TOCTOU Swap** | `k8s-agent` overwrites only inside pre-allocated `4 MiB` `Box<[u8; 4_194_304]>` ring, coalesces duplicates (`[repeated xN]`), uses non-blocking `mpsc::channel(512)` `try_send()`, increments `dropped_logs_total`, and caps WS push to `<= 200` lines / `100 ms`; rotated `.gz`/`.zst` reader enforces `(dev, ino)` open checks + `32 MiB` cap while S3 cold archive queries pin `LOG_ARCHIVE_S3_URI` + SHA-256 + `<= 16 MiB` inflate cap + whole-buffer `InStreamRedactor`. | RSS stays `< 20 MiB`, `/proc` telemetry continues uninterrupted, UI shows explicit `dropped` badge; corrupt/oversized/unpinned archives fail closed with `400`/`403` without OOM. |
| **Host Clock Skew** | JWT `nbf`/`exp` or TOTP `30s` step verification fails safely; `totp_last_step` rejects replayed steps; `node_metrics_raw` / `otel_spans` partition lookup fails if timestamp falls outside `[-3d, +3d]` pre-created range. | Enable `chrony`/`systemd-timesyncd` NTP sync on `control-plane` and all edge nodes; verify `timedatectl status` (`System clock synchronized: yes`). |
| **Torn Edge mTLS Cert Renewal** | Power loss/SIGKILL during `k8s-agent` cert rotation triggers `recover_cert_dir_on_disk` (`mtls.rs`), pruning `*.tmp.*`, rejecting symlinks, and rolling forward from valid `staging/COMMITTING` or rolling back from `backup/READY`. | Inspect `k8s-agent` startup logs; if both `staging/` and `backup/` were externally corrupted, mint a fresh `k8se_` token and re-enroll. |

### Tier-2 Runtime Bounds & Defaults (`config/{auth,ops}.rs`, `k8s-agent/src/config/{mod,token_file}.rs`)
- **Control-Plane Pre-Workspace Lockout & Protocol Bounds**: `AUTH_LOCKOUT_THRESHOLD=5`, `AUTH_LOCKOUT_DURATION_SECS=900` (immune to `workspaces.settings`), `AUTH_OIDC_STATE_TTL_SECS=600`, `AUTH_OIDC_HTTP_TIMEOUT_SECS=8`, `AUTH_API_KEY_MAX_TTL_DAYS=365`, `TERMINAL_MAX_DURATION_SECS=1800`, `OTEL_SPAN_RETENTION_DAYS=7` (`1..=90`), `LOG_ARCHIVE_S3_URI` optional S3 pinning, `CERT_RADAR_INTERVAL_SECS=3600` (`60..=86400`), `CERT_RADAR_WARN_DAYS=30` (`1..=365`), `CERT_RADAR_CRIT_DAYS=7` (`1..=90`, `<= CERT_RADAR_WARN_DAYS`).
- **Workspace Policy Tier-2 Defaults**: `AUTH_STEP_UP_TTL_SECS=30`, `AUTH_WS_TICKET_TTL_SECS=30`, `AUTH_MFA_CHALLENGE_TTL_SECS=300`, `AUTH_MFA_ENROLL_TTL_SECS=600`, `AUTH_API_KEY_DEFAULT_TTL_DAYS=90`, `ENROLL_TOKEN_TTL_SECS=900`, `APPROVAL_DEFAULT_TTL_SECS=900`, `INVITE_DEFAULT_TTL_SECS=604800`, `PLAYBOOK_DEFAULT_COOLDOWN_SECS=300`, `TERMINAL_IDLE_TIMEOUT_SECS=600`, `AUDIT_RETENTION_DAYS=365` (honored per workspace by `automation/audit_siem.rs`).
- **Edge Agent Tunables & Tier-1 Constants**: `AGENT_TOKEN_FILE` (optional `0600` atomic hot-rotated bearer path, empty `""` fails closed), `AGENT_MTLS_RENEW_RATIO_PCT=50`, `AGENT_EXEC_IDLE_TIMEOUT_SECS=600`, `AGENT_PTY_MAX_DURATION_SECS=1800`, `AGENT_S3_PART_SIZE_BYTES=5242880`, `AGENT_ALLOWED_LOG_ROOTS` (unset `/var/log`, `""` fail-closed), `AGENT_LOG_PATHS` (`source=path`, 1-level `*`, `<= 64`), `AGENT_LOG_ARCHIVE_{S3_URI,REGION,ENDPOINT_URL}` (Tier-1 `DEFAULT_LOG_ARCHIVE_INTERVAL = 60s`).

---

## 5. Four Canonical Deployment Profiles

1. **Local Development Profile**:
   - PostgreSQL 16 local (`control-plane --migrate-only` or `sqlx migrate run` via `MIGRATOR_DATABASE_URL`), `cargo run -p control-plane` (`:8080`, explicit dev overrides `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, `APP_CORS_ORIGINS=http://localhost:3000`, `METRICS_PUBLIC_ALLOW=true` only locally), `cd frontend-vue && npm run dev` (`:3000` proxying `/api` & `/ws` to `:8080`), optional local `k8s-agent` (`127.0.0.1:9100`).
2. **Single-Node Compose Profile**:
   - Reverse TLS proxy (`:443`) -> `control-plane :8080` (Distroless `nonroot` `Dockerfile` compiled **without** `test-support`, with embedded `rust-embed` Vue 3 SPA, `APP_COOKIE_SECURE=true`, `APP_HSTS_ENABLED=true`, `PUBLIC_CONTROL_PLANE_URL`) + TLS PostgreSQL 16 container (`deploy/postgres/docker-entrypoint-tls.sh`) + local systemd `k8s-agent` (`127.0.0.1:9100`, `AGENT_ENABLE_HOST_SHELL=false`).
3. **Multi-Node Bare-Metal + K8s LAN Profile (`1–200` Nodes)**:
   - Central `control-plane :8080` + PG16 `:5432` with direct LAN routing or `agent_tunnel` NAT relay (`AGENT_K8S_ALLOW_CIDRS`) to Kubernetes API (`:6443` / `:443` / `:8443` / `:10443`); static `x86_64-unknown-linux-musl` `k8s-agent` cross-compiled **without** `test-support` via `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent` and rolled out via canonical `./deploy-agent.sh` (`docs/DEPLOYMENT.md`) with `systemd` hardening (`NoNewPrivileges=yes`, `/etc/k8s-agent/secrets.env` `0600`) and zero inbound edge firewall ports.
4. **AWS EKS Multi-AZ HA Profile (`deploy/terraform/aws/` + `deploy/helm/`)**:
   - 6-module Terraform (`vpc`, `rds` Multi-AZ PG16 `verify-full` + optional IAM auth, `s3_worm` 3 Object Lock buckets, `kms_secrets` dual rotating CMKs + Secrets Manager, `eks_alb_waf` + NLB `:8443`, `observability`) + 2 Helm charts (`k8sagents-control-plane` with `HA_MODE=cluster` `:8081` mesh, `pre-install,pre-upgrade` `--migrate-only` Job, daily `15 2 * * *` partition CronJob, Distroless `nonroot` `65532:65532`; `k8sagents-agent` DaemonSet mounting only `ca.crt`). See `docs/AWS_EKS_DEPLOYMENT.md`.
