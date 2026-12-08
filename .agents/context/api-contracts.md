# API Contracts — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Control Plane (`crates/control-plane :8080`, `rust-embed` Vue 3 SPA; dev `:3000`), Edge Agent (`crates/k8s-agent 127.0.0.1:9100`), Shared Wire Types (`crates/common`).
> Grounded against [architecture.md](./architecture.md), [database-schema.md](./database-schema.md), and [coding-standards.md](./coding-standards.md).

---

## 1. Transport, Base URLs & Scope

- **Control Plane HTTP/WS**: `http(s)://<control-plane-host>:8080/api/v1/*` (+ optional `:8081` HMAC HA replica mesh `/internal/v1/nodes/{node_id}/{rpc,stream}` when `HA_MODE=cluster`; optional `:8443` direct agent mTLS listener via `AGENT_MTLS_BIND_ADDR`; `--healthcheck` & `--migrate-only` CLI flags).
- **Agent Local Loopback**: `http://127.0.0.1:9100/{healthz,metrics}` (+ `--healthcheck`, strictly `127.0.0.1`; zero public/LAN listening ports on managed nodes).
- **Backend Modules (`crates/control-plane`)**: **8 Core Domain Modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) + Stage-1 **`approvals`** (4-Eyes), **`ha`**, **`aws`**, **`crypto`**, **`observability`**.
- **33 Logical PostgreSQL 16 Tables (`0001..0014` LIVE on `HEAD`; `24` `FORCE`-RLS)**: `14` Phase-1 core (`workspaces`, `users`, `workspace_members` [`0014` adds `telegram_user_id`], `auth_sessions` [`0013` adds `rotated_from_id`], `clusters` [`0011` adds `connection_mode`, `relay_node_id`, `in_cluster_sa`], `nodes` [`0013` adds `prev_agent_token_hash`, `prev_token_expires_at`], `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`) + `10` Stage-1 HA/Zero-Trust (`7` logged: `control_plane_replicas`, `user_identities`, `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`; `3` `UNLOGGED`: `node_tunnel_routes`, `ephemeral_tokens` [incl. `M7` `k8s_rescue_lease` CAS], `auth_rate_limits`) + `2` Stage 3 `M2` (`0010`: `docker_stacks`, `container_registries`) + `2` Stage 3 `M4` (`0012`: `log_archives`, daily-partitioned `otel_spans` with `OTEL_SPAN_RETENTION_DAYS=7`) + `2` Stage 3 `M5` (`0013`: `cert_radar_endpoints`, `config_drift_baselines`) + `3` Stage 3 `M6` (`0014`: `pg_ha_clusters`, `incident_rca_reports`, `gitops_webhook_endpoints`), with `0009` extending backups, `0011` extending K8s NAT relay, and `M7` adding `0` migrations.

---

## 2. Standard Headers, Envelopes & Pagination

### Required & Contextual Headers
| Header | Required | Default / Semantics |
| :--- | :--- | :--- |
| `Authorization` | Yes (`/api/v1/*`, except `/auth/{login,refresh,oidc/*}`, `/agents/{enroll,tunnel}`, `/automation/gitops/webhooks/{ws}/{id}/ingest`, `/automation/telegram/webhook`) | `Bearer <short-lived-jwt>` (`15m` TTL, `EdDSA` `JWT_SIGNING_KEY_PEM` or `HS256`) or `Bearer <api_key>` (`auth_sessions`, optional `max_role` & `allowed_cidrs`) |
| `X-Workspace-Id` | Required on tenant routes | Explicit UUID (zero silent fallback to `00000000-0000-0000-0000-000000000001`; missing or blank header fails fast with `400 INVALID_INPUT`). Scoped API keys validate against their bound `workspace_id`. Verified against `workspace_members`, then applied via `SELECT set_config('app.workspace_id', $1, true)`. |
| `X-Step-Up-Token` | Conditional (`403 STEP_UP_REQUIRED` if missing) | Single-use `30s` TOTP verification token (`ephemeral_tokens` / `auth_sessions.totp_verified_at`) required for `Restore Backup`, `Rollback Backup`, `Delete Backup Policy`, `Delete Cluster/Node`, `Drain Node`, `Revoke Host Cert`, `Approve Host Shell`, `Host PTY` & `ws-ticket` (`exec`/`pty`), `Issue Enroll Token`, `Security-Downgrade Settings`, `Add/Promote/Invite Admin`, Stage 3 `M2` Docker ops (`stack.deploy_bind_mounts`, `stack.remove_volumes`, `volume.{remove,prune}`, `network.prune`, `image.{remove,prune}`, `registry.{create_insecure,rotate,delete}`), Stage 3 `M3` K8s/Helm/Cluster ops (`cluster.mutate`, `k8s.kube_system.mutate`, `helm.{rollback,uninstall}`), Stage 3 `M5` DevSecOps ops (`drift.accept_baseline`, `host.rotate_token`, `host.revoke_prev_token`, `apikey.rotate`), Stage 3 `M6` PG HA & Governance ops (`pg.{create,update,delete}_cluster`, `pg.promote` [`ACTION_PG_PROMOTE`], `gitops.create_webhook`, `member.bind_telegram` [`ACTION_MEMBER_BIND_TELEGRAM`]), and Stage 3 `M7` Rescue/Systemd ops (`host.systemd_op` for `start`/`restart`/`stop` with `ACTION_HOST_SYSTEMD_STOP = "host.systemd_stop"` on `stop`, and `host.k8s_rescue` [`ACTION_K8S_RESCUE_REMEDIATE`]). Enforces `LES-012` canonical peek-before-tx order so precondition `403`/`409` rejections never consume tokens. |
| `X-Approval-Request-Id` | Conditional (when `APP_REQUIRE_FOUR_EYES_DEFAULT=true` or 4-Eyes enabled) | Approved `change_requests.id` UUID (`approved_by <> requested_by`, payload SHA-256 bound, consumed atomically inside `tx`). |
| `X-Request-Id` | Optional | Client UUID echoed back; generated server-side if omitted. |

### Success Response Envelope
```json
{
  "data": { "...": "..." },
  "meta": {
    "request_id": "01935a7b-4f10-7000-8000-000000000042",
    "next_cursor": "eyJpZCI6IjAxOTM1YTdiIn0=",
    "has_more": true,
    "limit": 50
  }
}
```
- **Cursor/Limit Pagination**: Query params `?cursor=<opaque_base64>&limit=<1..100>`.
  - Default `limit = 50`; **hard ceiling `limit <= 100`** (see [coding-standards.md](./coding-standards.md)). Requests with `limit < 1` or `limit > 100` fail fast with `400 INVALID_INPUT`.

### Sanitized Error Envelope
Axum `AppError` implements `IntoResponse`; internal SQLx/filesystem causes are logged via `tracing::error!` and NEVER exposed (see [coding-standards.md](./coding-standards.md)):
```json
{
  "error": {
    "code": "STEP_UP_REQUIRED",
    "message": "Fresh 30s TOTP verification required for this operation.",
    "request_id": "01935a7b-4f10-7000-8000-000000000042",
    "details": { "action": "restore_backup" }
  }
}
```
| HTTP Status | Canonical `error.code` | Retryable |
| :--- | :--- | :--- |
| `400` | `INVALID_INPUT`, `INVALID_CURSOR` | No |
| `401` | `UNAUTHORIZED`, `TOKEN_EXPIRED`, `MFA_REQUIRED` | Re-auth |
| `403` | `FORBIDDEN`, `STEP_UP_REQUIRED`, `HOST_SHELL_DISABLED` | After step-up |
| `404` | `NOT_FOUND` | No |
| `409` | `CONFLICT`, `TUNNEL_ALREADY_ACTIVE` | No |
| `429` | `RATE_LIMITED` | After `Retry-After` |
| `502`/`504` | `AGENT_UNREACHABLE`, `UPSTREAM_TIMEOUT` | Yes (backoff) |
| `500` | `INTERNAL_ERROR` | No |

---

## 3. Unauthenticated Probes (Zero Per-Request Blocking)

| Endpoint | Behavior & Payload | SLA |
| :--- | :--- | :--- |
| `GET /healthz` | Process event-loop liveness only (`200 OK`). Zero DB or network calls. `{"status":"ok","service":"control-plane","version":"0.1.0"}` | `< 1 ms` p50 / `< 5 ms` p99 |
| `GET /readyz` | Reads lock-free watch snapshot updated by a background Tokio probe loop (`READINESS_PROBE_INTERVAL_SECS=10` default; dynamic stale cutoff `max(interval * 3, 30s)`, checking `postgres` + `tunnel_hub` + `draining` flag). Zero per-request DB blocking. Returns `200` or `503` (including during `SIGTERM` drain). | `< 1 ms` p50 / `< 5 ms` p99 |
| `GET /metrics` | Prometheus text exposition (`crates/control-plane` on `:8080`, fail-closed behind `Authorization: Bearer <METRICS_SCRAPE_TOKEN>` when `METRICS_PUBLIC_ALLOW=false` default -> `401` if unset/invalid; `crates/k8s-agent` on `127.0.0.1:9100`). | `< 5 ms` |

Example `/readyz` response:
```json
{
  "status": "ready",
  "checks": { "postgres": "ok", "tunnel_hub": "ok" },
  "checked_at": "2026-11-23T08:30:00Z",
  "stale": false
}
```

---

## 4. Nine Canonical `/api/v1/*` Route Groups

### Group 1 — `auth` (`auth` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Public | Verify email + Argon2id password (`>= 5` failures -> `15m` account lockout + `auth_rate_limits` `UNLOGGED` throttling); resolves active workspace from `workspace_members` in PostgreSQL (`403 FORBIDDEN` if zero memberships); returns JWT (`EdDSA`/`HS256`) + Refresh or `mfa_challenge_token`. |
| `POST` | `/api/v1/auth/login/mfa` | `mfa_challenge` | Verify 6-digit TOTP or recovery code; resolves workspace from `workspace_members` (`403 FORBIDDEN` if none); issues JWT + rotating refresh cookie. |
| `GET` | `/api/v1/auth/oidc/providers` | Public | List configured PKCE OIDC SSO identity providers (`OIDC_PROVIDERS_JSON`). |
| `GET` | `/api/v1/auth/oidc/{provider}/{start,callback}` | Public | PKCE + state/nonce (`ephemeral_tokens`) OIDC SSO login linking `user_identities` (`issuer`, `subject`). |
| `POST` | `/api/v1/auth/refresh` | Refresh Cookie | Constant-time SHA-256 session lookup + atomic token rotation in `auth_sessions` using DB-bound `workspace_id`. |
| `POST` | `/api/v1/auth/logout` | Any auth | Revoke `auth_sessions` row (`revoked_at = now()`) & clear refresh cookie (`APP_COOKIE_SECURE`-aware). |
| `GET` | `/api/v1/auth/me` | Any auth | Current user profile, active workspace resolved from DB (`workspace_members`) or explicit `X-Workspace-Id`, role (`admin|operator|viewer`), TOTP status; scoped API keys narrow `profile.workspaces` strictly to the key's bound workspace. |
| `POST` | `/api/v1/auth/totp/enroll` | Session auth only | Generate encrypted `totp_secret_enc` (`otpauth://`, envelope v2) + hashed recovery codes. Scoped API keys / non-session callers fail with `403 FORBIDDEN`. |
| `POST` | `/api/v1/auth/totp/verify` | Session auth only | Confirm TOTP enrollment or disable (`password + totp_code`). Scoped API keys / non-session callers fail with `403 FORBIDDEN`. |
| `POST` | `/api/v1/auth/step-up` | Any auth | Verify fresh 6-digit TOTP; stamps `totp_verified_at` and issues **`30s`** `X-Step-Up-Token` (`ephemeral_tokens`). |
| `POST` | `/api/v1/auth/ws-ticket` | Any auth (+ **Step-Up 30s** for `exec`/`pty`) | Issue single-use `30s` WebSocket ticket (prevents JWT in URL logs; binds `workload.exec` or `host.pty` Step-Up action). |
| `DELETE` | `/api/v1/sessions/terminals/{stream_id}` | `admin` / owner | Live WebSocket kill switch: closes local Host PTY / Container Exec / Log stream, emits `WsStreamRevoked`, and fans out `:8081 POST /internal/ws/terminate` across active and draining HA peers (`503 SERVICE_UNAVAILABLE` fail-closed if any peer is unreachable when stream was not found locally). |
| `GET` | `/api/v1/auth/api-keys` | `admin` | List workspace-scoped API keys (`auth_sessions` `token_kind = 'api_key'`, masked metadata incl. `max_role` & `allowed_cidrs` & `rotated_from_id`). |
| `POST` | `/api/v1/auth/api-keys` | `admin` | Issue scoped API key (`label`, `expires_at`, optional `max_role` & `allowed_cidrs`); returns secret **once**, stores `SHA-256(token)`. |
| `POST` | `/api/v1/auth/api-keys/{id}/rotate` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Mint a replacement API key linked via `auth_sessions.rotated_from_id` and keep the prior key valid for a bounded `grace_secs` window (`60..=86400`, default `3600s`; `ACTION_APIKEY_ROTATE = "apikey.rotate"`). |
| `DELETE` | `/api/v1/auth/api-keys/{id}` | `admin` | Revoke scoped API key (`revoked_at = now()`). |

### Group 2 — `agents/tunnel` (`inventory` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/agents/tunnel` | Agent Token or mTLS (WSS) | Outbound Keep-Alive WSS/TLS (`agent_token_hash` or non-expired `prev_agent_token_hash` dual-hash grace) or ECDSA P-256 mTLS (`:8443` direct or `AGENT_MTLS_PROXY_HEADER_MODE` behind `TRUSTED_PROXY_CIDRS`, fail-closed `off` default) + PG CRL (`node_certificates`) tunnel carrying multiplexed `TunnelFrame` RPCs across `node_tunnel_routes` (`:8081` HA mesh). |
| `POST` | `/api/v1/hosts/enroll-tokens` | `admin` + **Step-Up 30s** | Mint `15m` single-use `k8se_` mTLS enrollment token (`enroll_tokens`). |
| `POST` | `/api/v1/agents/enroll` | `k8se_` Enroll Token | Verify ECDSA P-256 CSR + SPIFFE URI, sign leaf cert (`node_certificates`), and insert/bind `nodes` row. |
| `POST` | `/api/v1/agents/renew` | Agent mTLS Peer | Renew leaf certificate at 50% TTL via CSR verification and CRL revocation check. |
| `POST` | `/api/v1/agents/tokens` | `admin` | Issue legacy single-use node token (`k8sa_`) for `{"hostname": "...", "runtime_kind": "bare_metal\|docker\|docker_swarm\|kubernetes", "cluster_id": null}`; creates pending `'offline'` row in `nodes` with SHA-256 `agent_token_hash`. |
| `GET` | `/api/v1/agents` | `viewer+` | List active tunnel sessions, runtime kind (`bare_metal|docker|docker_swarm|kubernetes`), RTT, `dropped_logs_total`. |

### Group 3 — `hosts`, `clusters` & `approvals` (`inventory` & `approvals` modules)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/hosts` | `viewer+` | Cursor list of `nodes`; filter by `status` (`online|degraded|offline`), `runtime_kind`, `q`. |
| `GET` | `/api/v1/hosts/{id}` | `viewer+` | Node hardware metadata, `os_arch`, `agent_version`, `host_shell_approved`, `last_heartbeat_at`, `checked_at`. |
| `POST` | `/api/v1/hosts/{id}/drain` | `operator+` + **Step-Up 30s** | Cordon/drain K8s (native `K8sClient`) or Swarm node via typed `AgentCommand` (supports 4-Eyes `X-Approval-Request-Id`). |
| `POST` | `/api/v1/hosts/{id}/revoke-cert` | `admin` + **Step-Up 30s** | Revoke active `node_certificates` rows (PG CRL) and fence/close live tunnel session across replicas. |
| `PATCH` | `/api/v1/hosts/{id}/shell-approval` | `admin` + **Step-Up 30s** (+ optional 4-Eyes) | Toggle `nodes.host_shell_approved`; disabling immediately evicts active Host PTY streams via `LISTEN/NOTIFY`. |
| `POST` | `/api/v1/hosts/{id}/rotate-token` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Rotate host `k8sa_` agent token with dual-hash grace (`60..=86400s`, default `3600s`; `nodes.{prev_agent_token_hash,prev_token_expires_at}`; pushes `AgentCommand::RotateAgentToken` over live tunnel for atomic `0600` `AGENT_TOKEN_FILE` swap; `ACTION_HOST_ROTATE_TOKEN = "host.rotate_token"`). |
| `POST` | `/api/v1/hosts/{id}/revoke-prev-token` | `admin` + **Step-Up 30s** | Immediately terminate any active grace-window `prev_agent_token_hash` on a host (`"host.revoke_prev_token"`). |
| `GET` | `/api/v1/hosts/drift` | `viewer+` | List `config_drift_baselines` & drift status across hosts and clusters (`limit <= 100`). |
| `POST` | `/api/v1/hosts/drift/check` | `operator+` | Probe live host/cluster baseline snapshot via `AgentCommand::CaptureHostBaseline` or cluster state (`15s` timeout) and compute SHA-256 diff (`<= 256` items). |
| `POST` | `/api/v1/hosts/drift/{id}/accept` | `operator+` + **Step-Up 30s** (+ 4-Eyes) | Accept current live snapshot as the new canonical SHA-256 baseline (`ACTION_DRIFT_ACCEPT = "drift.accept_baseline"`, `LES-012` tx order). |
| `DELETE` | `/api/v1/hosts/drift/{id}` | `operator+` | Delete stored configuration drift baseline row. |
| `GET` | `/api/v1/hosts/{id}/journal` | `viewer+` | Fetch scrubbed systemd journal tail (`unit` validated against permanent denylist incl. `openssh*`, `lines` `1..=200` default `50`) via `AgentCommand::ReadJournal` (`M7-A`). |
| `POST` | `/api/v1/hosts/{id}/systemd` | `operator+` (`status`) / `admin` + **Step-Up 30s** (`start\|restart\|stop`) + mandatory 4-Eyes (`stop`) | Execute allowlisted systemd unit operation (`start`/`restart`/`stop`/`status`); mutations acquire `ephemeral_tokens` CAS lease (`k8s_rescue_lease`) and run cancel-safe `tokio::spawn` leased RPC/audit (`ACTION_HOST_SYSTEMD_STOP = "host.systemd_stop"` on `stop`). |
| `POST` | `/api/v1/hosts/{id}/k8s-rescue/inspect` | `viewer+` | `:6443`-independent node health inspection (`journal_lines` `1..=50`, `long_ops_router`, `K8S_RESCUE_INSPECT_TIMEOUT_SECS=25`, `AgentCommand::InspectK8sNodeHealth`): services, loopback ports `6443`/`2379`/`10250`, `/proc/swaps`, `statvfs`, `crictl ps`, TOCTOU `.crt` PKI expiry, bounded journal tails & typed diagnostic findings. |
| `POST` | `/api/v1/hosts/{id}/k8s-rescue/remediate` | `admin` + **Step-Up 30s** + CAS lease (+ mandatory/policy 4-Eyes) | Execute fail-closed allowlisted node remediation (`long_ops_router`, `K8S_RESCUE_REMEDIATE_TIMEOUT_SECS=135`, `K8S_RESCUE_LEASE_TTL_SECS=150`, `ACTION_K8S_RESCUE_REMEDIATE = "host.k8s_rescue"`): mandatory 4-Eyes for `restart_etcd`, `prune_dead_containers`, non-`dry_run` `renew_kubeadm_certs`; workspace-policy 4-Eyes for `restart_kubelet`, `restart_containerd`, `disable_swap`, `dry_run` `renew_kubeadm_certs`. |
| `GET`/`POST` | `/api/v1/hosts/pg-ha` | `viewer+` / `admin` + **Step-Up 30s** | List managed `pg_ha_clusters` or register primary/standbys (`env:<KEY>` DSN, `pg_data_dir`, `max_lag_bytes`; `"pg.create_cluster"`, `M6`). |
| `GET`/`PUT`/`DELETE` | `/api/v1/hosts/pg-ha/{id}` | `viewer+` / `admin` + **Step-Up 30s** | Inspect, update, or delete `pg_ha_clusters` row (`"pg.update_cluster"` / `"pg.delete_cluster"`, rejects `409 CONFLICT` while `locked_until` failover lease is active). |
| `POST` | `/api/v1/hosts/pg-ha/{id}/inspect` | `operator+` | Dispatch `AgentCommand::InspectPgReplication` (`15s` timeout), persist telemetry/lag, and auto-fire/resolve deduplicated `pg-ha:{id}` lag Warning incidents. |
| `POST` | `/api/v1/hosts/pg-ha/{id}/promote` | `admin` + **Step-Up 30s** + mandatory 4-Eyes + CAS lease | Guarded standby promotion (`ACTION_PG_PROMOTE = "pg.promote"`, `wait_secs` `5..=120`, `locked_until` CAS lease, `AgentCommand::PromotePgStandby`, atomic primary/standby swap or Critical incident). |
| `DELETE` | `/api/v1/hosts/{id}` | `admin` + **Step-Up 30s** | Revoke agent tunnel and remove `nodes` row from workspace. |
| `GET` | `/api/v1/hosts/{id}/pty` | `admin` + **Step-Up 30s** (WS) | Interactive host PTY; fails `403 HOST_SHELL_DISABLED` unless `AGENT_ENABLE_HOST_SHELL=true` AND `nodes.host_shell_approved=true`; optional S3 `.cast.gz.enc` recording (`TERMINAL_RECORDINGS_S3_URI`). |
| `GET`/`POST` | `/api/v1/clusters` | `viewer+` / `admin` (+ **Step-Up 30s** & 4-Eyes on `agent_tunnel`) | List or register `kubernetes` (`kubeconfig`, `eks_sts`, or `in_cluster_sa` under `connection_mode IN ('direct','agent_tunnel')` & `relay_node_id`, `0011` LIVE) / `docker_swarm` clusters (`kubeconfig_enc` encrypted envelope v2; `agent_tunnel` gates on `cluster.mutate` / `ACTION_CLUSTER_MUTATE`). |
| `PUT` | `/api/v1/clusters/{id}` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Update cluster name, `auth_mode`, `connection_mode` (`direct`/`agent_tunnel`), `relay_node_id`, endpoints, or encrypted credentials (`cluster.mutate` / `ACTION_CLUSTER_MUTATE`). |
| `POST` | `/api/v1/clusters/{id}/test` | `operator+` | Direct LAN `:6443` / EKS STS / K8s-over-Tunnel NAT relay / Swarm probe (`800 ms` dial timeout, `5s` deadline), stamps `checked_at`. |
| `DELETE` | `/api/v1/clusters/{id}` | `admin` + **Step-Up 30s** | Remove cluster registration and encrypted credentials. |
| `GET`/`POST` | `/api/v1/approvals` | `viewer+` / `operator+` | List or request 4-Eyes `change_requests` (`action_kind`, `target_id`, canonical `payload_sha256`). |
| `POST` | `/api/v1/approvals/{id}/{approve,reject}` | `admin` (`approved_by <> requested_by`) | Approve or reject pending 4-Eyes `change_requests` (`0007` constraint enforces non-null `approved_by` on `approved`/`consumed`). |

### Group 4 — `workloads` (`workloads` module — Stage 3 `M2` `0010` + Stage 3 `M3` `0011` LIVE)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/workloads` | `viewer+` | Unified cursor list across K8s (native pure-Rust `Option<K8sClient>` direct `:6443` / EKS STS / NAT relay) & Docker/Swarm (`bollard` via tunnel). |
| `GET` | `/api/v1/workloads/{runtime}/{id}` | `viewer+` | Inspect workload spec, conditions, endpoints, and sanitized YAML/JSON (`mask_k8s_resource_secrets`). |
| `POST` | `/api/v1/workloads/{runtime}/{id}/scale` | `operator+` | Scale K8s Deployment or Docker Swarm service (`0..500`). |
| `POST` | `/api/v1/workloads/{runtime}/{id}/restart` | `operator+` | Rolling restart (K8s) or Docker container restart via `AgentCommand`. |
| `POST` | `/api/v1/workloads/k8s/{id}/rollback` | `operator+` | Roll back K8s Deployment to target `revision`. |
| `POST` | `/api/v1/workloads/k8s/diff` | `operator+` | Dry-run multi-doc (`1..=16`, `MAX_MANIFEST_BYTES = 262144`, `384 KiB` body cap) YAML live diff & privileged scope detection (`kube-system` / cluster-scoped RBAC/CRD/Namespace). |
| `POST` | `/api/v1/workloads/k8s/apply` | `operator+` (`admin` + **Step-Up 30s** + 4-Eyes on `kube-system`/cluster scope) | Apply `1..=16` multi-doc K8s YAML via Server-Side Apply with fallback (`300s` `long_ops_router`, `384 KiB` body cap; `k8s.kube_system_mutate` / `ACTION_K8S_KUBE_SYSTEM_MUTATE` when `has_privileged_namespace_or_cluster_scope`). |
| `GET` | `/api/v1/workloads/k8s/topology` | `viewer+` | Build Service -> Selector -> Pod -> Node/Ingress topology DAG (`k8s_topology.rs`). |
| `GET` | `/api/v1/workloads/k8s/rbac` | `viewer+` | Inspect cluster Roles, RoleBindings, ClusterRoles, and ClusterRoleBindings (`k8s_rbac.rs`). |
| `POST` | `/api/v1/workloads/k8s/rbac/check` | `viewer+` | Evaluate Kubernetes `SubjectAccessReview` (`authorization.k8s.io/v1/subjectaccessreviews`). |
| `GET` | `/api/v1/workloads/helm/releases` | `viewer+` | List Helm v3 releases decoded natively in Rust from `type: helm.sh/release.v1` Secrets (`outer b64 -> inner b64 -> flate2 gzip <= 4 MiB -> JSON`). |
| `GET` | `/api/v1/workloads/helm/releases/{namespace}/{name}` | `viewer+` | Inspect Helm release revisions, values, and manifests with `mask_k8s_resource_secrets` redaction (`MAX_HELM_RELEASE_B64_BYTES = 8 MiB`, `MAX_HELM_MANIFEST_DOCS = 128`). |
| `POST` | `/api/v1/workloads/helm/releases/{namespace}/{name}/diff` | `operator+` | Compare current vs `target_revision` sanitized Helm manifests & values. |
| `POST` | `/api/v1/workloads/helm/releases/{namespace}/{name}/rollback` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Roll back Helm release to `target_revision` (`300s` `long_ops_router`, `helm.rollback` / `ACTION_HELM_ROLLBACK`). |
| `DELETE` | `/api/v1/workloads/helm/releases/{namespace}/{name}` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Uninstall Helm release manifests & release Secret (`300s` `long_ops_router`, `helm.uninstall` / `ACTION_HELM_UNINSTALL`). |
| `GET` | `/api/v1/workloads/k8s/pods/{ns}/{pod}/logs` | `viewer+` (SSE) | Direct LAN/EKS K8s Pod log SSE stream via native `K8sClient`. |
| `GET` | `/api/v1/workloads/{runtime}/{id}/exec` | `operator+` (WS) | Interactive Pod (`K8sClient`) or Container (`bollard` + `TunnelFrame`) exec WebSocket. |
| `GET`/`POST` | `/api/v1/workloads/docker/stacks` | `viewer+` / `operator+` (+ **Step-Up 30s** + 4-Eyes on bind mounts) | List `docker_stacks` or validate (`yaml_subset` `DockerStackSpec`, `384 KiB` body cap) & deploy stack (`300s` `long_ops_router`, `locked_until = now() + 300s` CAS lease, `stack.deploy_bind_mounts` / `ACTION_DOCKER_STACK_BIND_MOUNT`). |
| `POST` | `/api/v1/workloads/docker/stacks/preview` | `operator+` | Dry-run parse & safety check (`DockerStackSpec`, blocks `privileged`, host PID, `/var/run/docker.sock`, invalid mounts; `384 KiB` body cap). |
| `GET`/`DELETE` | `/api/v1/workloads/docker/stacks/{id}` | `viewer+` / `operator+` (+ `admin` + **Step-Up 30s** + 4-Eyes if `remove_volumes`) | Inspect desired-state stack/services or tear down stack (`locked_until = now() + 60s` CAS; `remove_volumes=true` enforces `admin` + `stack.remove_volumes` / `ACTION_DOCKER_STACK_REMOVE_VOLUMES`). |
| `POST` | `/api/v1/workloads/docker/stacks/{id}/reconcile` | `operator+` (+ **Step-Up 30s** + 4-Eyes on bind mounts) | Reconcile running `com.k8sagents.*` containers against stored or updated Compose YAML (`300s` `long_ops_router`, `384 KiB` body cap). |
| `GET`/`POST`/`DELETE` | `/api/v1/workloads/docker/volumes` (`/{name}`) | `viewer+` / `operator+` / `admin` + **Step-Up 30s** + 4-Eyes (`DELETE`) | List/create Docker local volumes (`driver` strictly `'local'` or `None`) or remove volume (`volume.remove` / `ACTION_DOCKER_VOLUME_REMOVE`). |
| `POST` | `/api/v1/workloads/docker/volumes/prune` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Prune unused Docker volumes (`volume.prune` / `ACTION_DOCKER_VOLUME_PRUNE`). |
| `GET`/`POST`/`DELETE` | `/api/v1/workloads/docker/networks` (`/{id}`) | `viewer+` / `operator+` | List/create Docker networks or remove custom network (`operator+`, rejects `bridge`/`host`/`none`, zero Step-Up). |
| `POST` | `/api/v1/workloads/docker/networks/prune` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Prune unused Docker networks (`network.prune` / `ACTION_DOCKER_NETWORK_PRUNE`). |
| `GET`/`DELETE` | `/api/v1/workloads/docker/images` (`/{image_id}`) | `viewer+` / `admin` + **Step-Up 30s** (+ 4-Eyes) | List cached Docker images or remove image (`image.remove` / `ACTION_DOCKER_IMAGE_REMOVE`). |
| `POST` | `/api/v1/workloads/docker/images/pull` | `operator+` | Pull image via tunnel (`300s` `long_ops_router`), resolving optional `container_registries` row into ephemeral `DockerCredentials` (`Zeroizing`, SSRF-checked). |
| `POST` | `/api/v1/workloads/docker/images/prune` | `admin` + **Step-Up 30s** (+ 4-Eyes) | Prune unused/dangling Docker images (`image.prune` / `ACTION_DOCKER_IMAGE_PRUNE`). |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/workloads/registries` (`/{id}`) | `viewer+` / `admin` (+ **Step-Up 30s** + 4-Eyes on `!tls_verify`, `PUT` cred/endpoint/user changes & `DELETE`) | Manage `container_registries` (`EnvelopeCipher` v2 credentials); `POST` with `!tls_verify` gates on `registry.create_insecure` / `ACTION_REGISTRY_MUTATE`, `PUT` altering address/username/secret or `!tls_verify` gates on `registry.rotate` / `ACTION_REGISTRY_MUTATE`, and `DELETE` gates on `registry.delete` / `ACTION_REGISTRY_DELETE`. |

### Group 5 — `metrics` (`telemetry` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/metrics/overview` | `viewer+` | Workspace fleet summary (online/total nodes, CPU/RAM/disk totals, recent trends, `checked_at`; offline nodes render `--`). |
| `GET` | `/api/v1/metrics/nodes/{id}` | `viewer+` | Time-series query (`range=15m|1h|6h|24h|7d|30d`); routes `<= 6h` to `node_metrics_raw`, `> 6h` to `node_metrics_1m`. |

### Group 6 — `logs` & `observability` (`logs` + `observability` modules — Stage 3 `M4` `0012` LIVE)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/logs/query` | `viewer+` | Multi-path `O(log N)` `50+ GiB` binary-seek (`MAX_BINARY_SEEK_PROBES = 48`) + `memchr` `8 KB` reverse scan across slab & optional `include_rotated=true` `.gz`/`.zst` segments (`limit <= 100`, `(dev, ino)` TOCTOU containment in `AGENT_ALLOWED_LOG_ROOTS`). |
| `GET` | `/api/v1/logs/histogram` | `viewer+` | Time-bucketed log counts (`ERROR`, `WARN`, `INFO`) across ring & optional `include_rotated` segments (`<= 240` buckets). |
| `GET` | `/api/v1/logs/sources` | `viewer+` | List active and rotated segment byte summaries per discovered host log source (`AgentCommand::ListLogSources` / `LogSourceInfoDto`, max `64` sources from `AGENT_LOG_PATHS`). |
| `GET` | `/api/v1/logs/archives` | `viewer+` | Cursor-paginated S3 Cold Archive index (`log_archives`, filtered by `node_id`, `source`, `since`, `until`, `limit <= 100`). |
| `POST` | `/api/v1/logs/archives/ship` | `operator+` | Trigger on-demand S3 Cold Archive shipping on target node (`300s` `long_ops_router`, `AgentCommand::ShipLogArchives`, pins `LOG_ARCHIVE_S3_URI`, records `logs.archive.ship` audit). |
| `GET` | `/api/v1/logs/archives/{id}/query` | `viewer+` | Fetch pinned S3 cold archive via read-only `S3AuditorClient` (`300s` `long_ops_router`), verify SHA-256 constant-time, decompress bounded `<= 16 MiB` (`flate2` `.gz` / pure-Rust RFC 8878 `.zst`), and run whole-buffer `InStreamRedactor` before `q`/`level` filtering (`limit <= 200`). |
| `GET` | `/api/v1/logs/traces`, `/api/v1/observability/traces` | `viewer+` | Cursor-paginated OTel trace summary queries over daily-partitioned `otel_spans` (`status=unset\|ok\|error`, `min_duration_ms`, `route`, `q`, `since`/`until`). |
| `GET` | `/api/v1/logs/traces/{trace_id}`, `/api/v1/observability/traces/{trace_id}` | `viewer+` | Inspect OTel trace waterfall (`<= 500` spans ordered chronologically with `offset_us` & `duration_us`, 32-char hex `trace_id`). |
| `GET` | `/api/v1/logs/stream` | `viewer+` (WS) | Real-time `100 ms` micro-batched tail (`<= 200` lines/batch), scrubbed by `InStreamRedactor` + `[repeated xN]`. |

### Group 7 — `alerts`, `certs` & `incidents` (`alerts` module — Stage 3 `M5` `0013` LIVE)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/alerts/rules` (`/{id}`) | `viewer+` / `operator+` | Manage `alert_rules` (`window_secs` validated `15..=86400` at API boundary, `severity IN ('info','warning','critical')`, `silenced_until`, `notify_channels`). |
| `GET` | `/api/v1/alerts/slos` | `viewer+` | Error-budget & availability rollups (`SloSummary[]`: `{ target_id, target_pct, window_days, actual_pct, error_budget_remaining_pct, measured_samples }`) computed from `incidents` + `node_metrics_1m` using effective workspace `slo_target_pct` and `slo_window_days` (`workspaces.settings` overriding `AppConfig` `SLO_DEFAULT_TARGET_PCT=99.9` / `SLO_WINDOW_DAYS=30`). |
| `GET` | `/api/v1/alerts/certs` | `viewer+` | List tracked TLS certificate inventory across `cert_radar_endpoints`, `node_certificates`, and cluster certs with `days_remaining` and `<30d`/`<7d` status (`MAX_CERT_RADAR_ROWS = 100`). |
| `POST` | `/api/v1/alerts/certs/endpoints` | `operator+` | Register HTTPS/TLS endpoint (`cert_radar_endpoints`) with SSRF validation (`common::ssrf`) for periodic expiry radar (`CERT_RADAR_INTERVAL_SECS=3600`). |
| `DELETE` | `/api/v1/alerts/certs/endpoints/{id}` | `operator+` | Remove custom `cert_radar_endpoints` probe target. |
| `POST` | `/api/v1/alerts/certs/scan` | `operator+` | Trigger on-demand workspace TLS cert radar scan (`long_ops_router`, `5s` probe timeout, `<= 8` concurrent probes; opens/updates `<30d` Warning / `<7d` Critical deduplicated `incidents`). |
| `GET` | `/api/v1/incidents` (`/{id}`) | `viewer+` | Cursor-paginated `incidents` filtered by `status` (`open|acknowledged|resolved`), `severity`. |
| `POST` | `/api/v1/incidents/{id}/{ack,resolve}` | `operator+` | Transition `incidents.status` (`open -> acknowledged -> resolved`) + `audit_events` entry. |
| `GET`/`POST` | `/api/v1/incidents/{id}/rca` *(alias `/api/v1/alerts/incidents/{id}/rca`)* | `viewer+` (`GET`) / `operator+` (`POST`, idempotent `202`) | Inspect or trigger bounded async Incident RCA (`incident_rca_reports`, `mpsc(128)` + `Semaphore(2)`, `InStreamRedactor::redact_all` before deterministic heuristics or optional SSRF-pinned `LLM_RCA_ENDPOINT`, auto-enqueued on `Critical` incidents). |

### Group 8 — `backups` (`backups` module — Stage 3 `M1` `0009` LIVE on `HEAD`)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/backups/policies` (`/{id}`) | `viewer+` / `admin` (+ **Step-Up 30s** & optional 4-Eyes on `DELETE`) | CRUD `backup_policies`: **5 drivers** (`postgres`, `volume_dir`, `mysql`, `mongodb`, `valkey`), `secret_ref LIKE 'env:%'`, `dest_kind IN ('s3_worm','local_nfs')`, `timeout_secs` (`60..=14400`), `bwlimit_kbps`, `auto_verify`, `retention_policy` (GFS), `driver_options`, `docker:<container>/...` / `[systemd:<unit>:]...` targets; `DELETE` enforces `ON DELETE RESTRICT` WORM guard `0008`. |
| `POST` | `/api/v1/backups/policies/{id}/trigger` | `operator+` | Async **`202 Accepted`** `ApiEnvelope<BackupRunDto>` (`status = 'queued'`, `phase = 'queued'`) spawning background job (`FrameKind::BackupProgress = 8` lease renewal up to `timeout_secs`, `MESH_RPC_MAX_TIMEOUT_MS = 14_400_000`). |
| `GET` | `/api/v1/backups/runs` (`/{id}`) | `viewer+` | Cursor ledger of `backup_runs` (`trigger_kind IN ('cron','manual','verify','restore','pre_restore')`, `status IN ('queued','running','succeeded','failed','archived')`, `phase`, `progress_bytes`, `throughput_bps`, `verified_at`, `source_run_id`, `pre_restore_run_id`, `run_metadata`). |
| `POST` | `/api/v1/backups/runs/{id}/verify` | `operator+` | `control-plane` uses dedicated read-only S3 auditor (`S3AuditorClient` & `common::s3`) or `local_nfs` reader to verify object lock, `X25519` header, and `sha256_manifest`, stamping `verified_at` (also invoked via `auto_verify`). |
| `POST` | `/api/v1/backups/runs/{id}/restore` | `admin` + **Step-Up 30s** (+ `require_four_eyes`) | Async **`202 Accepted`** `ApiEnvelope<RestoreRunResponse>` (`target_node_id`, `target_path_or_db_override`, `create_pre_restore_snapshot`, single-object pre-signed S3 `GET` URL TTL `policy.timeout_secs.clamp(300, 3600)`). |
| `POST` | `/api/v1/backups/runs/{id}/rollback` | `admin` + **Step-Up 30s** (+ `require_four_eyes`) | Async **`202 Accepted`** `ApiEnvelope<RestoreRunResponse>`; restores linked `pre_restore_run_id` (`trigger_kind = 'pre_restore'`, `409 CONFLICT` if missing/not succeeded) onto persisted `effective_target_path_or_db` & `effective_secret_ref`. |
| `GET` | `/api/v1/backups/storage/summary` | `viewer+` | Aggregated storage telemetry per `dest_kind` (`s3_worm`, `local_nfs`): compressed bytes, snapshot counts, verified counts, 24h failures, and `last_verified_at`. |

### Group 9 — `automation`, `settings`, `members` & `audit` (`automation` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/automation/playbooks` (`/{id}`) | `viewer+` / `admin` | Manage `automation_playbooks` (`trigger_kind IN ('incident','node_offline','cron')`, typed `compiled_command` incl. `M7` `systemd_op` forbidding `stop` & denylisted units). |
| `POST` | `/api/v1/automation/playbooks/{id}/trigger` | `operator+` | Execute typed `AgentCommand` playbook on target node and record in `audit_events`. |
| `GET`/`POST` | `/api/v1/automation/gitops/webhooks` | `viewer+` / `admin` + **Step-Up 30s** | List or create HMAC-SHA256 GitOps webhook endpoints (`gitops_webhook_endpoints`, `EnvelopeCipher` v2 secret returned once, `"gitops.create_webhook"`). |
| `DELETE` | `/api/v1/automation/gitops/webhooks/{id}` | `admin` | Delete GitOps webhook endpoint. |
| `POST` | `/api/v1/automation/gitops/webhooks/{workspace_id}/{id}/ingest` | Unauthenticated (`HMAC-SHA256` `ConstantTimeEq`) | Verify `X-Hub-Signature-256` / `X-K8sagents-Signature-256` (`<= 64 KiB` body), active admin creator & `pre_approved` target playbook; creates pending `change_requests` (`ACTION_GITOPS_SYNC`) + optional Telegram 4-Eyes prompt when `require_approval=true`. |
| `POST` | `/api/v1/automation/gitops/webhooks/{id}/execute` | `operator+` + mandatory 4-Eyes | Execute approved GitOps sync (`ACTION_GITOPS_SYNC = "gitops.sync"`). |
| `GET` | `/api/v1/automation/telegram/members` | `viewer+` | List workspace members and bound `telegram_user_id`. |
| `PUT` | `/api/v1/automation/telegram/members/{user_id}` | `admin` + **Step-Up 30s** (+ mandatory 4-Eyes cross-member) | Bind or clear `workspace_members.telegram_user_id` (`ACTION_MEMBER_BIND_TELEGRAM = "member.bind_telegram"`). |
| `POST` | `/api/v1/automation/telegram/webhook` | Fail-closed `TELEGRAM_WEBHOOK_SECRET_TOKEN` | Verify `X-Telegram-Bot-Api-Secret-Token` (`ConstantTimeEq`), active bound workspace admin, and `approver_id != requested_by` on `<= 64B` inline callback decisions (`Approve` / `Reject`). |
| `GET`/`PUT` | `/api/v1/settings` | `admin` (+ **Step-Up 30s** & optional 4-Eyes on downgrade) | Manage `workspaces.settings` JSONB via `EffectiveWorkspacePolicy`: **12 Tier-3 numeric policy fields** (`step_up_ttl_secs`, `ws_ticket_ttl_secs`, `mfa_challenge_ttl_secs`, `mfa_enroll_ttl_secs`, `enroll_token_ttl_secs`, `approval_ttl_secs`, `invite_ttl_secs`, `api_key_default_ttl_days` [`<= AUTH_API_KEY_MAX_TTL_DAYS`], `playbook_default_cooldown_secs`, `terminal_idle_timeout_secs`, `terminal_max_duration_secs` [`>= terminal_idle_timeout_secs`], `audit_retention_days` [`1..=3650`, honored by SIEM Object Lock]), `require_mfa`, `require_four_eyes`, `slo_target_pct` `(0.0, 100.0]`, `slo_window_days` `1..=365`, raw 32-byte `X25519` backup public key, and Webhook/Telegram channels. Relaxing any of the **12 security-sensitive settings** (`require_four_eyes=false`, `require_mfa=false`, or the **10** security-sensitive Tier-3 numeric fields: increasing any of the **9** security TTLs/timeouts or lowering `audit_retention_days`) requires `X-Step-Up-Token` (`settings.security_downgrade`) + `X-Approval-Request-Id` when 4-Eyes is active; `approval_ttl_secs` & `playbook_default_cooldown_secs` are operational (`downgradeOn: 'none'`). |
| `POST` | `/api/v1/settings/channels/test` | `admin` | Send synthetic test alert to configured Webhook or Telegram bot channel. |
| `GET`/`POST`/`PATCH`/`DELETE` | `/api/v1/workspaces/members` (`/{user_id}`) | `admin` (+ **Step-Up 30s** & optional 4-Eyes for `admin` role) | Manage `workspace_members` RBAC (`admin`, `operator`, `viewer`, optional `allowed_namespaces` & `allowed_cluster_ids`) & workspace `api_key` tokens. |
| `POST` | `/api/v1/members/invite` | `admin` (+ **Step-Up 30s** & optional 4-Eyes for `admin` invite) | Issue time-bound workspace email invitation (`workspace_invitations`). |
| `POST` | `/api/v1/invitations/accept` | Authenticated user | Consume invitation token and insert/link `workspace_members` row. |
| `GET` | `/api/v1/audit` | `admin` | Cursor-paginated immutable `audit_events` (`actor_user_id`, `action`, `target_type`, `chain_seq`, `entry_hash`, `occurred_at`; exported asynchronously to `AUDIT_SIEM_S3_URI` via `siem_last_seq`). |
| `GET` | `/api/v1/audit/verify-chain` | `admin` | Verify contiguous `HMAC-SHA256` hash chain across workspace `audit_events` (`audit_chain_state`). |

---

## 5. WebSocket & Multiplexed `TunnelFrame` Contracts

- **Log Stream `100 ms` Batch (`/api/v1/logs/stream`)**: Emits `{"type":"log_batch","seq":1042,"dropped":0,"items":[{"ts":"...","node":"edge-01","source":"docker:api","level":"WARN","line":"... [REDACTED]"}]}` every **`100 ms`** or **`200` lines**, whichever comes first.
- **Exec & Step-Up Host PTY WS**: Client sends `{"type":"stdin","data_b64":"..."}` / `{"type":"resize","cols":120,"rows":36}`; server emits `stdout`/`stderr`/`exit`. Idle timeout (`TERMINAL_IDLE_TIMEOUT_SECS=600` default) and max duration (`TERMINAL_MAX_DURATION_SECS=1800` default) honor Tier-3 `workspaces.settings`; active Log/PTY/Exec relays bind `ws_session_id()`, run `15s` PG16 session/membership/shell-approval fencing, and honor live termination via `DELETE /api/v1/sessions/terminals/{stream_id}` (`:8081 POST /internal/ws/terminate` across active + draining peers).
- **`crates/common::TunnelFrame` (`/api/v1/agents/tunnel`)**: Multiplexes `Heartbeat = 1` (`15s` Ping/Pong, `45s` offline timeout), `MetricsBatch = 2`, `LogBatch = 3`, `RpcRequest = 4` (incl. `AgentCommand::K8sApiProxy`, `ListLogSources`, `ShipLogArchives`, `CaptureHostBaseline`, `RotateAgentToken`, `M6` `InspectPgReplication` & `PromotePgStandby`, `M7` `InspectK8sNodeHealth` & `RemediateK8sNode`), `RpcResponse = 5` (incl. `AgentResponse::K8sApiProxied`, `LogSources`, `LogArchivesShipped`, `HostBaseline`, `AgentTokenRotated`, `M6` `PgReplication` & `PgStandbyPromoted`, `M7` `K8sNodeHealth` & `K8sNodeRemediation`; `TunnelFrame::decode_rpc_response_or_rpc_error()` maps post-JSON validation failures into immediate `AgentResponse::Error(InvalidInput)` so callers release leases immediately), `StreamData = 6`, `StreamClose = 7`, `BackupProgress = 8` (`BackupProgressFrame`), and `LogArchiveManifest = 9` (`LogArchiveManifestFrame`) within `<= 1 MiB` frame cap.
