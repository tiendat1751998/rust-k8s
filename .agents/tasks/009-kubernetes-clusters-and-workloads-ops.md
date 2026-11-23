# T009: Kubernetes Clusters & Unified Workloads Operations

- **Task ID**: `T009`
- **Status**: `PENDING`
- **Wave**: `Wave 4B`
- **Depends On**:
  - [005-agent-outbound-tunnel-and-node-registry.md](./005-agent-outbound-tunnel-and-node-registry.md)
  - [008-zero-ssh-host-ops-docker-swarm-and-pty.md](./008-zero-ssh-host-ops-docker-swarm-and-pty.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T009-kubernetes-clusters-workloads`

## 1. (a) Goal & Business Purpose

Implement Kubernetes cluster onboarding (`clusters` table) and the unified `workloads` backend domain module combining direct LAN `:6443` `kube-rs` orchestration with the agent-tunneled `DockerWorkloadsAdapter` from `T008`. Operators gain encrypted `kubeconfig_enc` storage (`AES-256-GCM`), SSRF-safe DNS IP-pinning cluster probing (`800 ms` fail-fast), Deployment/Pod/Service/ConfigMap/Event management, Pod SSE log tailing, Pod WS Exec, `POST /api/v1/hosts/{id}/drain` orchestration, and honest unconfigured handling (`Option<kube::Client> = None`) when no Kubernetes cluster is registered.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - `clusters` & `nodes` schema (`ON DELETE SET NULL` vs timeout behavior): [database-schema.md](../context/database-schema.md)
  - Cluster & Workload API contracts (`/api/v1/clusters*`, `/api/v1/workloads*`): [api-contracts.md](../context/api-contracts.md)
  - `k8s_configured` rule & unconfigured empty state: [business-rules.md](../context/business-rules.md)
  - `800 ms` dial fail-fast & LAN RPC budget: [performance-budgets.md](../context/performance-budgets.md)
  - AES-256-GCM & short transaction rules: [coding-standards.md](../context/coding-standards.md)
  - From `T001`/`T002`/`T003`: `ClusterId`, `NodeId`, `AgentCommand::DrainNode`, `db::begin_workspace_tx`, `db::record_audit_event`, `AppConfig` (`MASTER_ENCRYPTION_KEY`), `AppError`, `CancellationToken`.
  - From `T004`/`T005`/`T008`: `AuthUser`, `WorkspaceContext`, `StepUpVerified`, `consume_ws_ticket`, `TunnelHub`, and `DockerWorkloadsAdapter` (including `drain_swarm_node`) from `crates/control-plane/src/workloads/docker.rs`.
- **Target Files (`< 500` LOC each)**:
  - `crates/control-plane/src/inventory/clusters.rs` — Cluster CRUD, `AES-256-GCM` `kubeconfig_enc` encrypt/decrypt, DNS IP-pinning validator, `800 ms` `/version` test, `10s` background probe loop.
  - `crates/control-plane/src/workloads/k8s.rs` — `Option<kube::Client>` factory with DNS-pinned hyper/tower connector (`800 ms` TCP connect, `5s` request deadline), SSRF CIDR allow/block filter, K8s workload queries (`limit <= 100`), scale (`0..=500`), restart, rollback, YAML apply, Secret masking, and K8s cordon/evict drain.
  - `crates/control-plane/src/workloads/k8s_streams.rs` — Pod SSE logs and Pod WS Exec (`CancellationToken` abort).
  - `crates/control-plane/src/workloads/mod.rs` — Unified `/api/v1/workloads*` router merging `k8s` + `T008` `DockerWorkloadsAdapter` (`crates/control-plane/src/workloads/docker.rs`), and sole owner mounting `POST /api/v1/hosts/{id}/drain` (routing to K8s cordon/evict or `DockerWorkloadsAdapter::drain_swarm_node`).
  - `crates/control-plane/tests/k8s_clusters_workloads.rs` — Real PG16 RLS, mock TLS `:6443` server, and SSRF tests.
- **Produces**:

| Endpoint | Role / Gate | Responsibility |
| :--- | :--- | :--- |
| `GET/POST /api/v1/clusters` | `viewer+` / `admin` | List clusters (masked creds) or encrypt & register `kubernetes`/`docker_swarm` cluster |
| `POST /api/v1/clusters/{id}/test` | `operator+` | DNS IP-pinned `800 ms` `:6443` `/version` probe outside DB TX; updates `checked_at` |
| `DELETE /api/v1/clusters/{id}` | `admin` + `StepUpVerified` | Deletes cluster row (`ON DELETE SET NULL` on `nodes.cluster_id`) + `db::record_audit_event` |
| `POST /api/v1/hosts/{id}/drain` | `operator+` + `StepUpVerified` | Sole mount dispatching K8s cordon/evict or `DockerWorkloadsAdapter::drain_swarm_node` |
| `GET /api/v1/workloads` | `viewer+` | Unified cursor list (`limit <= 100`) merging K8s + Docker/Swarm; returns `k8s_configured: false` if `None` |
| `GET /api/v1/workloads/{runtime}/{id}` | `viewer+` | Inspect workload spec & events; masks K8s `Secret` `.data` and sensitive env values |
| `POST /api/v1/workloads/{runtime}/{id}/{scale,restart}` | `operator+` | Validates `replicas` `0..=500`; patches Deployment or dispatches Swarm scale/container restart |
| `POST /api/v1/workloads/k8s/{id}/rollback` | `operator+` | Rolls back K8s Deployment to requested `ReplicaSet` `revision` |
| `POST /api/v1/workloads/k8s/apply` | `operator+` | Validates & server-side-applies K8s YAML (`Deployment`, `Service`, `ConfigMap`) |
| `GET /api/v1/workloads/k8s/pods/{ns}/{pod}/logs` | `viewer+` (SSE) | Streams Pod logs via `kube-rs` linked to `CancellationToken` on client drop |
| `GET /api/v1/workloads/{runtime}/{id}/exec` | `operator+` (WS) | Interactive Pod (`kube-rs`) or Container (`T008`) exec via `ws-ticket` (`15m` idle timeout) |

```rust
// Canonical Cluster & Workload DTO contracts produced by T009 (crates/control-plane)
pub struct ClusterSummary {
    pub id: ClusterId,
    pub name: String,
    pub kind: ClusterKind,         // Kubernetes | DockerSwarm
    pub api_endpoint: Option<String>,
    pub has_credentials: bool,     // NEVER returns decrypted kubeconfig_enc
    pub status: ClusterStatus,     // Healthy | Degraded | Unreachable | Unknown
    pub checked_at: Option<DateTime<Utc>>,
}

pub struct WorkloadsListResponse {
    pub k8s_configured: bool,      // false when Option<kube::Client> is None
    pub items: Vec<WorkloadSummary>,
}
```

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **`AES-256-GCM` `kubeconfig_enc` Confidentiality (`inventory/clusters.rs`)**:
   - Encrypt uploaded kubeconfig YAML / bearer tokens with `MASTER_ENCRYPTION_KEY` using a fresh 96-bit CSPRNG nonce and AAD binding `workspace_id || cluster_id` (`nonce || ciphertext` stored in `clusters.kubeconfig_enc`).
   - `GET /api/v1/clusters` and `GET /api/v1/clusters/{id}` return public metadata (`has_credentials: bool`) and **NEVER** return decrypted kubeconfig bytes, private keys, or bearer tokens.
   - Decrypt strictly inside transient `Zeroizing<Vec<u8>>` during `k8s.rs` client construction.
2. **DNS IP-Pinning & LAN `:6443` SSRF Defense (`workloads/k8s.rs`)**:
   - Require `https://` `api_endpoint` with valid host and port (`1..=65535`, default `6443`).
   - Resolve hostname via Tokio DNS BEFORE opening sockets: **block** `127.0.0.0/8`, `::1`, `169.254.0.0/16` (cloud metadata), `fe80::/10`, `0.0.0.0/8`, `::`, and multicast ranges; **allow** RFC 1918 LAN CIDRs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and non-reserved unicast IPs on `:6443`.
   - Pin the resolved `SocketAddr` directly onto the hyper/tower connector (`resolve_to_addrs`) to defeat DNS rebinding TOCTOU attacks.
3. **`800 ms` Dial Fail-Fast & Zero DB Transaction Blocking**:
   - Enforce **`800 ms`** TCP connect timeout and **`5s`** RPC deadline across every `kube::Client` request.
   - Execute ALL `kube-rs` network calls **outside** open `sqlx::Transaction` blocks. Open short RLS transactions solely to persist `clusters.status` (`healthy | degraded | unreachable | unknown`), `checked_at = now()`, and sanitized `last_error`.
4. **Honest `Option<kube::Client> = None` & `nodes.cluster_id` Preservation**:
   - Workspaces without registered `kubernetes` clusters evaluate `Option<kube::Client>` as `None`; `GET /api/v1/workloads` returns `200 OK` `{ "k8s_configured": false, "items": [...] }` (with Docker/Swarm items intact, never synthetic K8s pods).
   - When the `10s` background probe hits a `:6443` timeout, transition `clusters.status = 'unreachable'`, stamp `checked_at = now()`, and **preserve `nodes.cluster_id`** links (`ON DELETE SET NULL` runs ONLY on explicit `StepUpVerified` `DELETE /api/v1/clusters/{id}`).
5. **Scale Bounds, Secret Masking & Stream `CancellationToken`**:
   - Clamp `scale` `replicas` to `0..=500` (`400 INVALID_INPUT` outside range).
   - `GET /api/v1/workloads/{runtime}/{id}` masks Kubernetes `Secret` `.data` keys and env vars matching `*SECRET*|*TOKEN*|*PASSWORD*|*KEY*` as `"***"`.
   - Pod SSE log streams and Pod Exec WS link a child `CancellationToken` to socket close and shutdown so `kube-rs` tasks abort within `100 ms`.
   - `POST /api/v1/hosts/{id}/drain` and `DELETE /api/v1/clusters/{id}` record immutable rows via `db::record_audit_event` (`step_up = true`).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Any `.unwrap()`, `.expect()`, `panic!()`, `unimplemented!()`, `let _ = fallible()`, or `std::sync::MutexGuard` held across `.await`.
- Returning decrypted `kubeconfig_enc` in any HTTP response or tracing log.
- Holding a `PgConnection` / `sqlx::Transaction` open while awaiting `kube-rs` network requests.
- Allowing loopback (`127.0.0.1`) or cloud metadata (`169.254.169.254`) endpoints, or blocking legitimate LAN RFC 1918 `:6443` APIs.
- Nullifying `nodes.cluster_id` on transient `:6443` probe timeouts or returning synthetic K8s workloads when `Option<kube::Client> = None`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Integration test proves `kubeconfig_enc` `AES-256-GCM` round-trip and verifies `GET /api/v1/clusters` omits decrypted credentials.
- [ ] Security test verifies DNS IP-pinning blocks `127.0.0.1:6443` and `169.254.169.254:6443`, allows LAN `192.168.x.x:6443`, and fails fast at `800 ms` (`504 UPSTREAM_TIMEOUT`) without holding a DB TX.
- [ ] Resilience test proves `:6443` probe timeout sets `clusters.status = 'unreachable'` + `checked_at` while keeping `nodes.cluster_id` intact, and `Option<kube::Client> = None` returns `{ "k8s_configured": false, "items": [] }`.
- [ ] Workload & drain test asserts `scale` rejects `-1` and `501`, Pod inspect masks Secret `.data`, client disconnect triggers `CancellationToken`, and `DELETE /clusters/{id}` + `POST /hosts/{id}/drain` enforce `StepUpVerified` + `db::record_audit_event`.
