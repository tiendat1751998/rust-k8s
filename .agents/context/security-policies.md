# Security Policies — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Zero-SSH Defense-in-Depth Security Specification.
> Grounded against [database-schema.md](./database-schema.md) and [coding-standards.md](./coding-standards.md).

---

## 1. Threat Model & Trust Boundaries

`k8sagents-rust` manages `1–200` hybrid nodes (`bare_metal`, `docker`, `docker_swarm`, `kubernetes`) without opening inbound SSH or agent ports on managed hosts (`deny.toml` enforces pure-Rust zero-C supply chain):
- **Control Plane (`crates/control-plane :8080`)**: TLS-terminated HTTP/WS API + `rust-embed` Vue 3 SPA, optional `:8081` HMAC HA replica mesh (`HA_MODE=cluster`), optional `:8443` direct agent mTLS listener (`AGENT_MTLS_BIND_ADDR`), and fail-closed `/metrics` (`METRICS_SCRAPE_TOKEN`).
- **Database (PostgreSQL 16)**: **`28` logical tables across migrations `0001..0012` LIVE** (`14` Phase-1 core: `workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters` [extended in `0011` with `connection_mode`, `relay_node_id`, `in_cluster_sa`], `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events` + `10` Stage-1 HA/Zero-Trust: `7` logged [`control_plane_replicas`, `user_identities`, `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`] + `3` `UNLOGGED` [`node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`] + `2` Stage 3 `M2` [`docker_stacks`, `container_registries` with `EnvelopeCipher` v2 registry creds] + `2` Stage 3 `M4` [`log_archives`, daily-partitioned `otel_spans` under `OTEL_SPAN_RETENTION_DAYS=7`], **`19` `FORCE`-RLS tables**; Stage 3 `M5` `0013` adds `cert_radar_endpoints` + `config_drift_baselines` -> `30` tables, `21` `FORCE`-RLS tables). Never stores target DB backup credentials or `X25519` private keys.
- **Edge Agent (`crates/k8s-agent`)**: Loopback `127.0.0.1:9100` health/metrics + `--healthcheck` only (`0` external ports); dials outbound TLS 1.3 WSS or mTLS (`k8se_` CSR enrollment, 50% TTL renewal) to `:8080` / `:8443`.

---

## 2. Authentication, OIDC SSO, Session Tokens & 4-Eyes Approvals

### Argon2id Password KDF & Account Lockout
- Algorithm: **Argon2id** (`m = 65536 KiB` / 64 MiB, `t = 3`, `p = 1`, 16-byte CSPRNG salt).
- Execution & Pre-Workspace Lockout: Offloaded strictly via `tokio::task::spawn_blocking` under a concurrency semaphore ([coding-standards.md](./coding-standards.md)). `lockout.rs` reserves attempts atomically BEFORE Argon2id using **Tier-2 pre-workspace guardrails** (`AUTH_LOCKOUT_THRESHOLD=5`, `AUTH_LOCKOUT_DURATION_SECS=900` -> `users.locked_until`, strictly non-overridable in `workspaces.settings`), backed by `UNLOGGED` `auth_rate_limits`. Relaxing any security-sensitive workspace policy in `workspaces.settings` (`PUT /api/v1/settings`) requires bound Step-Up (`settings.security_downgrade`) + 4-Eyes when enabled.
- Storage: PHC hash string in `users.password_hash`; plaintext secrets zeroized immediately after verification.

### Short-Lived JWT (`EdDSA`/`HS256`), PKCE OIDC SSO & Rotating Refresh Tokens
- **Access Token (JWT)**: `15 min` default TTL (`JWT_ACCESS_TTL_SECS=900`), asymmetric **`EdDSA` (`Ed25519`)** (`JWT_SIGNING_KEY_PEM`, `JWT_VERIFYING_KEYS_JSON`) or `HS256` fallback (`alg=none` and alternate `crit` headers rejected), verified on `exp`, `nbf`, `iss`.
- **PKCE OIDC SSO (`OIDC_PROVIDERS_JSON`)**: `https://` issuer validation (non-loopback HTTP forbidden outside `test-support`), `PUBLIC_CONTROL_PLANE_URL` required in release builds, state/nonce in `ephemeral_tokens`, federated accounts persisted in `user_identities`.
- **Refresh & API Keys (`auth_sessions`)**: `token_kind IN ('refresh', 'api_key')` with optional `max_role` and `allowed_cidrs` bounds.
  - Database stores ONLY **`SHA-256(token)`** in `auth_sessions.token_hash` — never plaintext.
  - Refresh tokens rotate atomically per `/api/v1/auth/refresh` in `HttpOnly; SameSite=Strict` cookies (`Secure` enforced via `APP_COOKIE_SECURE=true` default in production; `false` permitted strictly for local plain-HTTP dev).
  - **Reuse Detection & Distributed HA WS/PTY Fencing**: Presenting an already-rotated `refresh` hash revokes the user's active session chain and appends a critical `audit_events` row. Both JWT sessions and API keys bind `ws_session_id()` into `ActiveWsRegistry`; active Log/PTY/Exec WS relays fence against PG16 every **`15s`**, agent WSS tunnels fence node/CRL every **`30s`**, `spawn_ws_revocation_listener` reconciles `RecvError::Lagged` against PG16, and `DELETE /api/v1/sessions/terminals/{stream_id}` fans out `:8081 POST /internal/ws/terminate` across active + draining peers (`503` fail-closed if unreachable).

### TOTP 2FA, Mandatory `30s` Step-Up TOTP & 4-Eyes (`change_requests`)
- **Enrollment**: RFC 6238 (`6` digits, `30s` period, `totp-rs`). Secret encrypted at rest (`users.totp_secret_enc`, envelope v2 `totp_key_version`) via `CRYPTO_BACKEND=kms|master_key`; single-use recovery codes stored hashed. Both `POST /api/v1/auth/totp/enroll` and `/api/v1/auth/totp/verify` strictly require an interactive user session JWT (`session_id.is_some()`) — workspace API keys and non-session tokens fail with **`403 FORBIDDEN`**.
- **Step-Up TOTP (`30s` freshness window)**: `/api/v1/auth/step-up` verifies a fresh 6-digit TOTP code, stamps `auth_sessions.totp_verified_at`, and issues a single-use `X-Step-Up-Token` (`ephemeral_tokens`) valid for **`30 seconds`**.
- **4-Eyes Dual Approval (`change_requests`) & Canonical Tx Order (`LES-012`)**: When `APP_REQUIRE_FOUR_EYES_DEFAULT=true` (or workspace 4-Eyes enabled), sensitive operations additionally require `X-Approval-Request-Id` pointing to an approved `change_requests` row (`approved_by <> requested_by`, payload SHA-256 bound, `0007` check `status NOT IN ('approved','consumed') OR approved_by IS NOT NULL`). Every Step-Up + 4-Eyes handler executes `StepUpVerified::peek_for_action_from_headers -> begin_workspace_tx -> DML/CAS + consume_four_eyes_defer_audit_in_tx -> StepUpVerified::consume_for_action_from_headers -> audit -> commit` (`LES-012`) so precondition `403`/`409` rejections never burn single-use Step-Up tokens.
- **Strictly Step-Up Required On**:
  1. **Restore Backup** (`POST /api/v1/backups/runs/{id}/restore` — `admin` + Step-Up + `require_four_eyes`)
  2. **Rollback Backup** (`POST /api/v1/backups/runs/{id}/rollback` — `admin` + Step-Up + `require_four_eyes`, LIVE via `0009`)
  3. **Delete Backup Policy** (`DELETE /api/v1/backups/policies/{id}` — `admin` + Step-Up + optional 4-Eyes)
  4. **Delete Cluster / Node** (`DELETE /api/v1/clusters/{id}`, `DELETE /api/v1/hosts/{id}`)
  5. **Drain Node** (`POST /api/v1/hosts/{id}/drain` — + optional 4-Eyes)
  6. **Revoke Host Cert & Toggle Host Shell Approval** (`POST /api/v1/hosts/{id}/revoke-cert`, `PATCH /api/v1/hosts/{id}/shell-approval` + optional 4-Eyes)
  7. **Host PTY & Container Exec WS Ticket** (`GET /api/v1/hosts/{id}/pty` + optional 4-Eyes, `POST /api/v1/auth/ws-ticket` for `exec`/`pty`)
  8. **Issue Agent Enroll Token** (`POST /api/v1/hosts/enroll-tokens`)
  9. **Security-Downgrade Workspace Settings & Admin Role Grants** (`PUT /api/v1/settings` `settings.security_downgrade` + optional 4-Eyes; adding/promoting/inviting `admin` on `/workspaces/members*` & `/members/invite` + optional 4-Eyes)
  10. **Docker Stacks, Volumes, Networks, Images & Container Registries (`LIVE via 0010` / `Stage 3 M2`)**: Bind-mount Compose stack deploy/reconcile (`POST /api/v1/workloads/docker/stacks{,/{id}/reconcile}`), destructive `remove_volumes` stack delete (`DELETE /api/v1/workloads/docker/stacks/{id}`), volume remove/prune, network prune, image remove/prune, registry create with `!tls_verify` (`registry.create_insecure`), registry update altering address/username/credentials or `!tls_verify` (`registry.rotate`), and registry delete (`registry.delete`) — `admin` (or `operator+` on bind-mount stacks) + Step-Up + 4-Eyes when enabled.
  11. **K8s NAT Relay Clusters, `kube-system`/Cluster-Scope Apply & Helm Lifecycle (`LIVE via 0011` / `Stage 3 M3`, `728e888`)**: Tunnel-relayed cluster creation (`POST /api/v1/clusters` with `connection_mode = 'agent_tunnel'`) and all cluster updates (`PUT /api/v1/clusters/{id}`, `cluster.mutate`), `kube-system` / cluster-scoped RBAC/CRD/Namespace apply (`POST /api/v1/workloads/k8s/apply`, `k8s.kube_system_mutate` / `ACTION_K8S_KUBE_SYSTEM_MUTATE`), Helm release rollback (`POST /api/v1/workloads/helm/releases/{ns}/{name}/rollback`, `helm.rollback`), and Helm release uninstall (`DELETE /api/v1/workloads/helm/releases/{ns}/{name}`, `helm.uninstall`) — `admin` + Step-Up + 4-Eyes when enabled.

---

## 3. Authorization (RBAC) & PostgreSQL Row-Level Security (RLS)

### Canonical Workspace Roles (`workspace_members.role`)
| Role | Capabilities ([database-schema.md](./database-schema.md)) |
| :--- | :--- |
| `admin` | Full workspace governance: manage `clusters` (`direct`/`agent_tunnel`, `in_cluster_sa`), `nodes`, `enroll_tokens`, `node_certificates` revocation, `backup_policies`, `docker_stacks`, `container_registries`, `automation_playbooks`, `workspace_members` & `workspace_invitations`, `change_requests` approval (`approved_by <> requested_by`), `settings`, `audit_events`/`verify-chain`, Step-Up **Restore Backup** & **Rollback Backup**, **Delete Cluster/Node**, **Destructive Docker/Registry/Helm Ops**, **`kube-system`/Cluster-Scope Apply**, and **Host PTY**. |
| `operator` | Operate workloads (scale/restart/rollback/namespaced YAML diff & apply/Helm diff/Exec WS within optional `allowed_namespaces` / `allowed_cluster_ids`; non-privileged Compose stack inspect/volume/network create & `remove_network`), `Drain Node` (with Step-Up), acknowledge/resolve `incidents`, manage `alert_rules`, trigger backups/verify/playbooks, submit `change_requests`. |
| `viewer` | Read-only access across overview, hosts, workloads (incl. K8s Topology, RBAC/`SubjectAccessReview`, Helm releases, Compose Stacks, Volumes & Networks, Images & Registries), logs, alerts, backup ledger, and SLOs. |

### PostgreSQL 16 RLS & Role Separation (`database-schema.md`)
- **DDL Owner vs Runtime Pool Role**: Schema migrations (`0001..0012`) run under DDL owner **`k8sagents_migrator`** (`MIGRATOR_DATABASE_URL` / `--migrate-only`). The `control-plane` runtime SQLx pool connects strictly via `DATABASE_URL` as **`app_user`** (`NOBYPASSRLS`, non-owner) so `FORCE ROW LEVEL SECURITY` and privilege revocations cannot be bypassed at runtime.
- **Zero-Fallback Workspace Resolution**: Client `X-Workspace-Id` is **mandatory on tenant routes** (missing or blank fails fast with `400 INVALID_INPUT` — **zero** silent fallback to `00000000-0000-0000-0000-000000000001`) and is verified against `workspace_members` (or API-key bound workspace) BEFORE opening tenant queries. Auth lifecycle endpoints (`/api/v1/auth/{login,login/mfa,refresh,logout,me}`) resolve workspace membership directly from `workspace_members`, and `/me` narrows `profile.workspaces` when authenticated by a scoped API key.
- Every workspace transaction executes:
  ```sql
  SELECT set_config('app.workspace_id', $1, true);
  ```
- `ENABLE` + `FORCE ROW LEVEL SECURITY` on all **19 workspace-scoped tables**: the **10 Phase-1 tables** (`clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`), **5 Stage-1 tables** (`workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`), **2 Stage 3 `M2` tables** (`docker_stacks`, `container_registries`), and **2 Stage 3 `M4` tables** (`log_archives`, daily-partitioned `otel_spans`):
  ```sql
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  ```
- **SQL Injection Prevention**: Parameterized SQLx queries ONLY (`sqlx::query` / `sqlx::query_as`); zero SQL string concatenation ([coding-standards.md](./coding-standards.md)).

---

## 4. Zero-SSH Edge Node, mTLS PKI/CRL & Agent Execution Controls

### Zero Open Ports, mTLS PKI/CRL & Fail-Closed Proxy Headers
- `crates/k8s-agent` binds ONLY `127.0.0.1:9100` (health/metrics + `--healthcheck`); zero external listening ports.
- **mTLS PKI/CRL & Atomic Edge Commit (`common::pki`, `node_certificates`, `k8s-agent/src/mtls.rs`)**: `POST /api/v1/hosts/enroll-tokens` mints `k8se_` tokens (`ENROLL_TOKEN_TTL_SECS=900` default); `k8s-agent` generates its ECDSA P-256 key locally (`0600`, `ca.crt`-only trust store — never `ca.key`), submits a CSR with SPIFFE SAN URI to `/api/v1/agents/enroll`, and renews at `AGENT_MTLS_RENEW_RATIO_PCT=50`% TTL via `/renew`. `persist_bundle_0600` commits certificates crash-safely via `staging/{client.key,client.crt,ca.crt,READY}` -> `backup/{...,READY}` -> `staging/COMMITTING` -> live bundle -> cleanup, enforcing non-symlink directory/file checks and startup roll-forward/rollback recovery (`recover_cert_dir_on_disk`). `:8443` accepts direct mTLS; `AGENT_MTLS_PROXY_HEADER_MODE` defaults fail-closed to **`off`** (proxy cert headers ignored unless explicitly enabled AND peer IP matches `TRUSTED_PROXY_CIDRS`). `POST /api/v1/hosts/{id}/revoke-cert` revokes certs in PG and evicts tunnels across HA replicas (`30s` tunnel DB fencing + `LISTEN/NOTIFY`). Legacy `k8sa_` bearer tokens verify in constant time via `subtle::ConstantTimeEq`.

### Compiled Rust `AgentCommand` Enum Allowlist & Fail-Closed Agent Jails
- Arbitrary shell execution strings (`sh -c`, `bash -c`, `eval`) are **strictly forbidden** in `TunnelFrame` payloads.
- All remote agent operations compile into closed variants of `crates/common::AgentCommand`:
  - `InspectHost`, `ReadJournal`, `StreamLogs` (`AGENT_ALLOWED_SYSTEMD_UNITS` + permanent denylist), `ListLogSources`, `ShipLogArchives` (`AGENT_ALLOWED_LOG_ROOTS` unset `["/var/log"]` / empty `""` fail-closed with per-open `(dev, ino)` TOCTOU containment & symlink rejection, `AGENT_LOG_PATHS` `source=path` + 1-level `*` up to `64`, `LOG_ARCHIVE_S3_URI` bucket/prefix pinning, `<= 16 MiB` inflate bomb cap, SHA-256 + `InStreamRedactor`)
  - `RestartContainer`, `ScaleSwarmService`, `ExecContainer`, `DrainNode`, `K8sApiProxy` (`AGENT_K8S_ALLOW_CIDRS` empty = fail-closed & rejecting loopback/link-local/IMDS/ULA, `AGENT_K8S_IN_CLUSTER=false`, `AGENT_K8S_SA_DIR`)
  - `RunBackup`, `RunRestore` (`postgres` / `volume_dir` / `mysql` / `mongodb` / `valkey` + Host & `docker:<container>/...` exec targets LIVE via `0009`, enforcing fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` & `AGENT_ALLOWED_LOCAL_NFS_ROOTS`)
  - `OpenHostPty`

### Triple-Gated Host Shell (`AGENT_ENABLE_HOST_SHELL=false`)
- `k8s-agent` defaults to `AGENT_ENABLE_HOST_SHELL=false` AND `nodes.host_shell_approved` defaults to `false` (`PATCH /api/v1/hosts/{id}/shell-approval`).
- `OpenHostPty` returns `403 HOST_SHELL_DISABLED` unless the edge host explicitly sets `AGENT_ENABLE_HOST_SHELL=true`, `nodes.host_shell_approved = true`, AND an **`admin`** supplies a valid `30s` Step-Up TOTP token (plus optional encrypted `asciinema v2` `.cast.gz.enc` S3 recording via `TERMINAL_RECORDINGS_S3_URI`).

---

## 5. Envelope Crypto v2, Backup Secret Isolation & Anti-Ransomware Architecture

### Envelope Encryption v2, KMS & Secrets Manager Boot Overlay
- `CRYPTO_BACKEND=kms|master_key` wraps `users.totp_secret_enc`, `clusters.kubeconfig_enc`, and `container_registries.credentials_enc` (`0010` LIVE) with key-version tracking (`ENCRYPTION_KEYRING_JSON`, `totp_key_version`, `kubeconfig_key_version`, `credentials_key_version`, pure-Rust AWS KMS CMKs). Ephemeral `DockerCredentials` (`Zeroizing`) transmit strictly per-operation over TLS/mTLS tunnel; pure-Rust `yaml_subset` (`compose_spec.rs`) + `docker_stacks.rs` enforce `path_jail` `AGENT_ALLOWED_VOLUME_ROOTS` on bind mounts and reject `privileged`, host PID namespace, `/var/run/docker.sock` / system prefix mounts, and non-SSRF-safe registries (`validate_registry_ssrf`). Stage 3 `M3` (`0011`, `728e888`) adds fail-closed edge `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false` (`AGENT_K8S_SA_DIR`), DNS-pinned NAT relay SSRF guards, and `mask_k8s_resource_secrets` on Helm `<= 4 MiB` `Secret` decoding. Stage 3 `M4` (`0012`, `d87f170`) adds per-open `(dev, ino)` TOCTOU containment & symlink rejection inside `AGENT_ALLOWED_LOG_ROOTS`, `<= 32 MiB` rotated `.gz`/`.zst` bomb guards, `LOG_ARCHIVE_S3_URI` pinning + SHA-256 + `<= 16 MiB` inflate cap + pre-upload & whole-buffer `InStreamRedactor` on S3 Cold Archive `log_archives`, and `OTEL_SPAN_RETENTION_DAYS=7` daily partitioning on `otel_spans`. *(Next in `Stage 3 M5` `0013` / `DEC-021`: Cert Expiry Radar with `common::ssrf`, SHA-256 baseline drift `accept-baseline` Step-Up + 4-Eyes gate, and `60..=86400s` dual-hash grace rotation.)*
- Optional `SECRETS_MANAGER_SECRET_ID` boot overlay strictly filters keys through the 6-entry `ALLOWED_SECRET_OVERLAY_KEYS` allowlist (`JWT_SIGNING_KEY_PEM`, `JWT_SECRET`, `DATABASE_URL`, `INTERNAL_MESH_SHARED_SECRET`, `MASTER_ENCRYPTION_KEY`, `METRICS_SCRAPE_TOKEN`).

### Agent-Local Secret References (`env:*`) & Zero-`cmdline` Isolation
- `backup_policies.secret_ref` enforces `CHECK (secret_ref LIKE 'env:%')` (`LIVE via 0009`: `env:PG_BACKUP_DSN` -> `PGPASSWORD`, `env:MYSQL_BACKUP_DSN` -> `MYSQL_PWD`, `env:MONGO_BACKUP_URI` -> ephemeral `0600` Mongo YAML config + `upload_to_container` cleanup guard or `MONGODB_URI` env + stdin JS for `mongosh --nodb --quiet`, `env:VALKEY_AUTH` -> `REDISCLI_AUTH`). Target DB credentials live strictly on the edge node in `/etc/k8s-agent/secrets.env` (`0600`) and NEVER appear in `argv`, `/proc/<pid>/cmdline`, Docker `create_exec` args, or central PG16 metadata.

### One-Way Public-Key Backup Encryption (`X25519` + `AES-256-GCM`)
- `backup_policies.x25519_public_key` holds ONLY the workspace **`X25519` public key**. The **`X25519` private key stays offline** with the human administrator.
- During `RunBackup`:
  1. `k8s-agent` streams all 5 drivers (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey` LIVE via `0009`) in `64 KB` chunks -> `zstd` compression -> chunked `AES-256-GCM` encryption using an ephemeral 256-bit DEK.
  2. Wraps the DEK via ephemeral `X25519` ECDH + HKDF to the workspace `X25519` public key and computes `sha256_manifest`.
  3. Plaintext DEK and stream buffers are zeroized immediately.
- Compromising `control-plane`, `k8s-agent`, or S3 cannot decrypt existing backups. **`POST /api/v1/backups/runs/{id}/restore`** and **`POST /api/v1/backups/runs/{id}/rollback`** (`202 Accepted`, LIVE via `0009`) require **`admin`** + **`30s` Step-Up TOTP** + **4-Eyes (`require_four_eyes`)** + transient user-provided `X25519` private key.

### Split S3 IAM Roles, Shared `common::s3`, Bounded Pre-Signed TTL & S3 Object Lock (WORM)
- **Canonical S3 URI/Path Hygiene (`crates/common::s3`)**: Both `control-plane` and `k8s-agent` share `common::s3` (`aws_pct_encode`, `validate_s3_key`, `parse_s3_uri_parts`, `build_s3_object_url`), rejecting backslashes, empty segments, and `..` traversal, enforcing `S3_AUDITOR_REGION` / `AWS_REGION` at startup when keys are configured, and rejecting userinfo/query/fragment plus enforcing `https://` when constructing `S3AuditorClient` or signing S3 backup operations unless `test-support` is enabled.
- **Edge-Node (`k8s-agent`) S3 Writer IAM**: Grants ONLY `s3:PutObject`, `s3:AbortMultipartUpload`, and `s3:ListBucketMultipartUploads`, and explicitly **`Deny`**s `s3:GetObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion`, and `s3:PutObjectRetention`. Compromised edge hosts cannot read or delete historical backups.
- **Control-Plane Read-Only S3 Auditor IAM & Pre-Signed Restore URLs**: Dedicated credential / STS IAM role held exclusively on `control-plane` granting `s3:HeadObject` and range `s3:GetObject` (explicit **`Deny`** on `Put*` and `Delete*`) for `POST /api/v1/backups/runs/{id}/verify` & `auto_verify` (LIVE via `0009`), and issuing single-object pre-signed `GET` URLs bounded to **`policy.timeout_secs.clamp(300, 3600)`** (`backups/s3_auditor.rs` caps `MAX_BACKUP_PRESIGN_SECS = 3600`).
- Buckets enforce **S3 Object Lock (WORM)** (`403` Object Lock skips non-fatally; `0008` `ON DELETE RESTRICT` prevents policy deletion from cascading over archived/WORM `backup_runs`; WORM-safe GFS retention transitions `s3_worm` snapshots strictly to `'archived'` with zero WORM deletes — LIVE via `0009`). Stage 3 `M2` (`0010`, `e079590`) is LIVE with `docker_stacks` + `container_registries`, `EnvelopeCipher` v2 registry creds, ephemeral `DockerCredentials` over TLS, `yaml_subset` privileged/host-pid/`docker.sock` blocks, and Step-Up + 4-Eyes deletes; Stage 3 `M3` (`0011`, `728e888`) is LIVE with NAT relay `AGENT_K8S_ALLOW_CIDRS` / `AGENT_K8S_IN_CLUSTER=false`, `mask_k8s_resource_secrets`, and Step-Up + 4-Eyes on `cluster.mutate`, `kube-system` apply & `helm.{rollback,uninstall}`; Stage 3 `M4` (`0012`, `d87f170`) is LIVE with `AGENT_ALLOWED_LOG_ROOTS` `(dev, ino)` TOCTOU containment, `LOG_ARCHIVE_S3_URI` pinning + SHA-256 + `<= 16 MiB` inflate cap + pre-upload & whole-buffer `InStreamRedactor` on `log_archives`, and `OTEL_SPAN_RETENTION_DAYS=7` daily partitioning on `otel_spans`.

---

## 6. Log Scrubbing (`InStreamRedactor`), Tamper-Evident Audit, Supply Chain & Transport Hardening

- **`InStreamRedactor` (`crates/common`)**: Scans every `8 KB` log chunk inline via `memchr` SIMD before entering the `4 MiB` byte-ring slab or WSS tunnel (plus pre-upload & whole-buffer decompression scrubbing on S3 cold archives in `logs_archive.rs` & `logs/archive.rs`), masking Bearer/JWT tokens, DB URI passwords (`postgres://user:pass@` -> `postgres://user:[REDACTED]@`), AWS keys (`AKIA...`), PEM private keys, and `password=`/`secret=`/`token=` assignments.
- **Tamper-Evident Audit Hash Chain & SIEM WORM Export (`0006`, `0008`)**: Every `audit_events` row computes a per-workspace `HMAC-SHA256` link (`chain_seq`, `prev_hash`, `entry_hash` persisted via `audit_chain_state`), verified via `GET /api/v1/audit/verify-chain` and exported asynchronously using `siem_last_seq` to Object Lock S3 (`AUDIT_SIEM_S3_URI`), with `automation/audit_siem.rs` setting S3 Object Lock retention from each workspace's Tier-3 `audit_retention_days` (`retain_days.max(1)`). `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;` and `REVOKE DELETE, TRUNCATE ON audit_chain_state FROM app_user;` are enforced on `app_user`.
- **Memory & Secrets Hygiene**: Zero `unsafe` without explicit `// SAFETY:` proof ([coding-standards.md](./coding-standards.md)); `secrecy::SecretString` for keys/tokens and `#[tracing::instrument(skip(...))]` on auth/crypto paths.
- **Zero-C Supply Chain (`deny.toml`), Distroless & Strict `test-support` Isolation**: `deny.toml` bans `openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, and `miniz-sys`; `0` `zstd-sys` exists in `crates/common` and non-dev `crates/control-plane` (`common::log_archive` pure-Rust RFC 8878 `.zst` Raw/RLE, while Linux/`musl` `k8s-agent` keeps `zstd` for backups/type-2 `.zst`). Production Distroless `nonroot` (`65532:65532`) release binaries omit `test-support` completely: `EphemeralTokenStore`, `AuthUser`/`WorkspaceContext`/`TotpSetupUser`, and WS relays fail closed against PG16 (zero in-memory fallback backdoors), and `OperationalHubStubView.vue` is removed (`0f89132`).
- **HTTP Headers, `/metrics` & Observability**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security` (`APP_HSTS_ENABLED=true` default), restrictive `Content-Security-Policy`, explicit `APP_CORS_ORIGINS` allowlist (`*` rejected at startup), fail-closed `METRICS_SCRAPE_TOKEN` on `/metrics`, and `LOG_FORMAT=json` + pure-Rust OTLP/HTTP trace export (`OTEL_ALLOW_INSECURE_HTTP=false` default) + non-blocking PG16 `OtelPgSink` (`otel_spans`).
