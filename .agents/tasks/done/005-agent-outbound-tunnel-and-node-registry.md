# T005: Agent Outbound WSS Tunnel (`127.0.0.1:9100`) & Node Registry

- **Task ID**: `T005`
- **Status**: `PENDING`
- **Wave**: `Wave 3`
- **Depends On**: [004-auth-argon2id-jwt-totp-stepup-and-rbac.md](./004-auth-argon2id-jwt-totp-stepup-and-rbac.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T005-agent-outbound-tunnel-and-node-registry`

## 1. (a) Goal & Business Purpose

Implement the Zero-SSH outbound agent tunnel hub on `control-plane` (`/api/v1/agents/tunnel`, `/api/v1/agents/tokens`, `/api/v1/agents`, `/api/v1/hosts`) and the ultra-lean `crates/k8s-agent` daemon (`#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU, loopback-only `127.0.0.1:9100` health/metrics). Managed Linux nodes initiate persistent outbound WSS/TLS tunnels with zero open inbound ports.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- `nodes` table & constraints: [database-schema.md](../context/database-schema.md#L82-L103)
- Tunnel, Enrollment & Host APIs: [api-contracts.md](../context/api-contracts.md#L105-L120), [api-contracts.md](../context/api-contracts.md#L182)
- Constant-time token verification & zero open edge ports: [security-policies.md](../context/security-policies.md#L68-L72)
- Agent RSS / CPU / frame limits: [performance-budgets.md](../context/performance-budgets.md#L14-L23)
- From `T001`/`T002`/`T004`: `TunnelFrame`, `FrameKind`, `AgentCommand`, `AgentResponse`, `NodeId`, `begin_workspace_tx`, `AuthUser`, `WorkspaceContext`, `StepUpVerified`

### Target Files (`< 500` LOC each)
- `crates/control-plane/src/inventory/mod.rs` — Mounts `/api/v1/agents/*`, `/api/v1/hosts/*`, and `T009` cluster routes.
- `crates/control-plane/src/inventory/tokens.rs` — `POST /api/v1/agents/tokens` issuing single-use enrollment tokens (`SHA-256` stored).
- `crates/control-plane/src/inventory/tunnel_hub.rs` — `TunnelHub` connection registry, `GET /api/v1/agents/tunnel` WSS handler, multiplexed RPC + stream dispatcher.
- `crates/control-plane/src/inventory/hosts.rs` — `GET /api/v1/agents`, `GET /api/v1/hosts`, `GET /api/v1/hosts/{id}`, `DELETE /api/v1/hosts/{id}` (`admin` + `StepUpVerified`).
- `crates/k8s-agent/src/config.rs` — Runtime env loader (`CONTROL_PLANE_URL`, `AGENT_AUTH_TOKEN`, `AGENT_HEALTH_BIND=127.0.0.1:9100`, `AGENT_ENABLE_HOST_SHELL=false` default; matches `docs/DEPLOYMENT.md`).
- `crates/k8s-agent/src/tunnel_client.rs` — Outbound WSS/TLS Keep-Alive loop, jittered backoff, `15s` Ping/Pong, `1 MiB` frame cap, RPC router.
- `crates/k8s-agent/src/main.rs` — `#[tokio::main(flavor = "current_thread")]`, strictly `127.0.0.1:9100` loopback HTTP server (`/healthz`, `/metrics`), `CancellationToken`.
- `crates/control-plane/tests/tunnel_and_nodes.rs` — Live WSS tunnel + PG16 integration tests.

### Produces
```rust
impl TunnelHub {
    pub async fn dispatch_rpc(
        &self,
        node_id: NodeId,
        cmd: AgentCommand,
        timeout: std::time::Duration,
    ) -> Result<AgentResponse, AppError>;

    pub async fn open_stream(
        &self,
        node_id: NodeId,
        cmd: AgentCommand,
    ) -> Result<AgentStreamHandle, AppError>;
}
```
- `TunnelHub` RPC & multiplexed stream handle consumed by `T006`, `T007`, `T008`, `T009`, `T011`, `T012`.
- Agent `AgentDispatcher` enum router wired by `T006`, `T007`, `T008`, `T011`.

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Node Enrollment (`POST /api/v1/agents/tokens`)**:
   - Gate: `admin` role (`WorkspaceContext`).
   - Request JSON: `{ hostname: String, runtime_kind: 'bare_metal' | 'docker' | 'docker_swarm' | 'kubernetes', cluster_id?: Uuid }`.
   - Validates non-empty `hostname`, validates optional `cluster_id` belongs to the same `app.workspace_id`, generates 32-byte CSPRNG bearer token, computes `SHA-256` hex into `nodes.agent_token_hash`, inserts/rotates `nodes` row (`status = 'offline'`, `host_shell_enabled = false`), and returns the plaintext token **once** alongside an enroll snippet referencing `./deploy-agent.sh` / env config.
2. **Constant-Time Auth & Conflict Guard (`GET /api/v1/agents/tunnel`)**:
   - Reads `Authorization: Bearer <token>`, computes `SHA-256` digest, fetches candidate `nodes` row (indexed lookup by `agent_token_hash`), and verifies full 32-byte digest equality with **`subtle::ConstantTimeEq` (`ct_eq`)**.
   - Checks `TunnelHub` active map: if an active WebSocket session already exists for `node_id`, rejects the incoming handshake immediately with **`409 TUNNEL_ALREADY_ACTIVE`** (`api-contracts.md#L60`).
3. **Node Lifecycle State Machine (`online -> degraded -> offline`)**:

| Event / Condition | New `status` | `last_heartbeat_at` | `checked_at` | Tunnel Hub Action |
| :--- | :--- | :--- | :--- | :--- |
| Initial WSS auth + handshake | `online` | `now()` | `now()` | Register `NodeId` sender |
| `15s` Ping/Pong frame | `online` | `now()` | `now()` | Refresh `rtt_ms` gauge |
| `> 30s` heartbeat silence | `degraded` | **Preserved (unchanged)** | `now()` | Keep session, warn log |
| `> 45s` silence or WSS close | `offline` | **Preserved (unchanged)** | `now()` | Drop `TunnelHub` slot |

   - **CRITICAL INVARIANT**: On `degraded`, `offline`, or socket disconnect, **NEVER overwrite `nodes.last_heartbeat_at`** with `now()`—preserve the exact timestamp of the last verified heartbeat so operators see real outage age!
4. **Loopback Enforcement & Agent Bounds (`crates/k8s-agent`)**:
   - HTTP server binds explicitly to `SocketAddr::from(([127, 0, 0, 1], 9100))`—never `0.0.0.0` or `[::]`—serving `/healthz` (`200 OK`) and `/metrics` (`agent_tunnel_connected`, `agent_tunnel_reconnects_total`, `agent_dropped_logs_total`, `agent_rss_bytes`).
   - Runs under `#[tokio::main(flavor = "current_thread")]` with bounded outbound frame channel (`mpsc::channel(64)`), `1_048_576`-byte (`1 MiB`) frame cap, and jittered exponential backoff (`1s` -> `30s`) on reconnect.
   - Unrecognized `AgentCommand` variants return `ERR_UNSUPPORTED_COMMAND` cleanly.
5. **Host Inventory & Step-Up Removal (`hosts.rs`)**:
   - `GET /api/v1/agents` (`viewer+`): returns connected agent session telemetry (`node_id`, `runtime_kind`, `rtt_ms`, `dropped_logs_total`, `host_shell_enabled`, `connected_at`).
   - `GET /api/v1/hosts` (`viewer+`): cursor-paginated (`limit <= 100`) filtered by `status` (`online|degraded|offline`), `runtime_kind`, and `q` (`hostname` `ILIKE`), scoped by `app.workspace_id`.
   - `GET /api/v1/hosts/{id}` (`viewer+`): returns hardware specs (`os_arch`, `agent_version`, `metadata`), `status`, `last_heartbeat_at`, `checked_at`, and `host_shell_enabled`.
   - `DELETE /api/v1/hosts/{id}` (`admin` + **`30s` `StepUpVerified`**): closes any active tunnel for `id`, deletes the `nodes` row inside RLS TX, and writes an `audit_events` row (`step_up = true`).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Binding `k8s-agent` diagnostics port to `0.0.0.0:9100` or opening any external listening port.
- Using standard `==` instead of `subtle::ConstantTimeEq` for token verification.
- Overwriting `nodes.last_heartbeat_at` with `now()` when marking a node `degraded` or `offline`.
- Allowing a second WSS session for the same `node_id` to hijack or overwrite the active session instead of returning `409 TUNNEL_ALREADY_ACTIVE`.
- Using `mpsc::unbounded_channel` or forgetting `StepUpVerified` on `DELETE /api/v1/hosts/{id}`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Integration test calls `POST /api/v1/agents/tokens` `{ hostname, runtime_kind, cluster_id }` and confirms plaintext token returns once while only `SHA-256` hash persists in `nodes.agent_token_hash`.
- [ ] Live WSS tunnel test connects `tunnel_client` to `/api/v1/agents/tunnel`, verifies `online` status, and confirms a duplicate concurrent connection receives `409 TUNNEL_ALREADY_ACTIVE`.
- [ ] Heartbeat timeout/disconnect test verifies `online -> degraded -> offline` updates `checked_at` while preserving original `last_heartbeat_at` unchanged.
- [ ] Agent test verifies loopback bind strictly on `127.0.0.1:9100` (`GET /healthz` 200) and `DELETE /api/v1/hosts/{id}` enforces `admin` + `30s` `StepUpVerified`.
