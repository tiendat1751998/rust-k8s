# T008: Zero-SSH Host Ops, Docker/Swarm (`bollard`) & Triple-Gated Host PTY

- **Task ID**: `T008`
- **Status**: `PENDING`
- **Wave**: `Wave 4A`
- **Depends On**: [005-agent-outbound-tunnel-and-node-registry.md](./005-agent-outbound-tunnel-and-node-registry.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T008-host-ops-docker-swarm-pty`

## 1. (a) Goal & Business Purpose

Deliver Zero-SSH operational controls across Bare-Metal Linux hosts (`systemd`, disk, process inspection), Standalone Docker containers, and Docker Swarm services/nodes via `bollard` over `/var/run/docker.sock`—executed exclusively through typed `AgentCommand` variants—plus an opt-in, triple-gated Host PTY (`AGENT_ENABLE_HOST_SHELL=false` default) bounded by a hard `30m` timeout and full start/stop audit logging.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- Host drain, Host PTY & Docker/Swarm APIs: [api-contracts.md](../context/api-contracts.md#L117-L135), [api-contracts.md](../context/api-contracts.md#L181)
- `AgentCommand` allowlist & `AGENT_ENABLE_HOST_SHELL=false`: [security-policies.md](../context/security-policies.md#L73-L89)
- Tables `nodes`, `clusters`, `audit_events`: [database-schema.md](../context/database-schema.md#L66-L103), [database-schema.md](../context/database-schema.md#L241-L255)
- From `T001`/`T004`/`T005`: `AgentCommand`, `AgentResponse`, `TunnelFrame`, `AuthUser`, `WorkspaceContext`, `StepUpVerified`, `consume_ws_ticket`, `TunnelHub`

### Target Files (`< 500` LOC each)
- `crates/k8s-agent/src/docker_ops.rs` — `Option<bollard::Docker>` over `/var/run/docker.sock` (container list/inspect/restart/exec, Swarm services/scale/node drain).
- `crates/k8s-agent/src/host_ops.rs` — Allowlisted `systemd`/disk/process handlers + `OpenHostPty` gated by `AGENT_ENABLE_HOST_SHELL` + `30m` timer + `kill_on_drop`.
- `crates/control-plane/src/workloads/docker.rs` — Control-plane Docker/Swarm adapter dispatching `TunnelHub` RPCs & Container Exec WS (`15m` idle timeout) consumed by `T009` unified `/api/v1/workloads*` router.
- `crates/control-plane/src/inventory/pty_proxy.rs` — `GET /api/v1/hosts/{id}/pty` WS handler only (unified `POST /api/v1/hosts/{id}/drain` route is mounted in `T009`, delegating Swarm drain to `DockerWorkloadsAdapter::drain_swarm_node`).
- `crates/control-plane/tests/host_docker_and_pty.rs` — Integration tests for allowlist validation, missing Docker socket grace, and triple-gated PTY.

### Produces
```rust
pub struct ValidatedUnitName(String); // Strictly ASCII [A-Za-z0-9@._-]{1,128}

impl ValidatedUnitName {
    pub fn parse(raw: &str) -> Result<Self, DomainError>;
}

impl DockerWorkloadsAdapter {
    pub async fn drain_swarm_node(&self, node_id: NodeId) -> Result<(), AppError>;
}
```
- Agent command handlers for: `InspectHost`, `ReadJournal`, `SystemdOp`, `ListHostDisks`, `ListHostProcesses`, `RestartContainer`, `ScaleSwarmService`, `DrainNode` (Docker Swarm), `ExecContainer`, `OpenHostPty`.
- Control-plane `DockerWorkloadsAdapter` (including `drain_swarm_node`) consumed by `T009` (`crates/control-plane/src/workloads/mod.rs`) and `T012` (`automation` `RestartContainer` / `ScaleSwarmService` / `InspectHost` / `ReadJournal`).
- Endpoints & WS streams:
  - `GET /api/v1/hosts/{id}/pty` (WS, `admin` + `30s` `WsScope::Pty` ticket + `AGENT_ENABLE_HOST_SHELL=true`)
  - `DockerWorkloadsAdapter::drain_swarm_node(...)` service method called by `T009`'s unified `POST /api/v1/hosts/{id}/drain` route (`operator+` + `30s` Step-Up)
  - Docker/Swarm listing, inspect, restart, scale (`0..=500`), and `ExecContainer` WS (`15m` idle timeout, `WsScope::Exec`) for `/api/v1/workloads/{docker,swarm}/*`

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Allowlisted Host Operations (`host_ops.rs`)**:
   - Executes ONLY typed commands (`InspectHost`, `ReadJournal { unit, lines }`, `SystemdOp { unit, op }`, `ListHostDisks`, `ListHostProcesses`):

| `AgentCommand` Variant | Target Implementation | Validation / Bounds |
| :--- | :--- | :--- |
| `InspectHost` | `/etc/os-release`, kernel `uname`, uptime | Read-only; zero subprocesses |
| `ReadJournal { unit, lines }` | `journalctl -u <unit> -n <lines> --no-pager` | `ValidatedUnitName`; `lines <= 200` |
| `SystemdOp { unit, op }` | `systemctl <start\|stop\|restart\|status> <unit>` | `ValidatedUnitName`; `5s` timeout |
| `ListHostDisks` / `ListHostProcesses` | `statvfs` / `/proc/<pid>` scan | Bounded `<= 200` entries |
| `RestartContainer` | `bollard::Docker::restart_container` | Valid container ID (`Option<Docker>`) |
| `ScaleSwarmService` | `bollard::Docker::update_service` | Replicas clamped `0..=500` |
| `DrainNode` | `bollard::Docker::update_node` (`Availability::Drain`) | `operator+` + `StepUpVerified` |
| `ExecContainer` | `bollard::Docker::create_exec` + WS stream | `operator+`; `15m` idle timeout |

   - Subprocesses (`systemctl`, `journalctl`) spawn via `tokio::process::Command::new(bin).arg(...)` directly (`stdin(Stdio::null())`, bounded stdout read, `5s` timeout)—**never** `sh -c` or shell string concatenation.
2. **Graceful `bollard` Docker & Swarm Adapter (`docker_ops.rs`, `docker.rs`)**:
   - Connects via `Option<bollard::Docker>` to `/var/run/docker.sock`. When `/var/run/docker.sock` is absent (pure bare-metal Linux node), agent stays healthy (`docker: null`) and Docker RPCs return clean `RuntimeUnavailable` (`items: []` on workload listing, never panicking or crashing the agent).
   - Supports Standalone Docker containers (list, inspect, restart, interactive `ExecContainer` WS with `15m` idle timeout) and Swarm services/nodes (`ScaleSwarmService` clamped `0..=500`, `DrainNode` setting Swarm node availability `drain` behind `operator+` + `StepUpVerified`).
3. **Triple-Gated Opt-In Host PTY (`pty_proxy.rs`, `host_ops.rs`)**:
   - Every condition in the matrix below MUST pass before `OpenHostPty` executes:

| `AGENT_ENABLE_HOST_SHELL` | Workspace Role | `StepUpVerified` (`30s`) | Outcome (`GET /api/v1/hosts/{id}/pty`) |
| :--- | :--- | :--- | :--- |
| `false` (default) | Any | Any | `403 HOST_SHELL_DISABLED` |
| `true` | `operator` or `viewer` | Any | `403 FORBIDDEN` |
| `true` | `admin` | Missing / Expired / Reused | `403 STEP_UP_REQUIRED` |
| `true` | `admin` | Fresh (`<= 30s`) | Opens PTY WS (`30m` hard cap + open/close `audit_events`) |

   - **WS Frame Contract**: Browser sends `{"type":"stdin","data_b64":"..."}` or `{"type":"resize","cols":120,"rows":36}` (`cols`/`rows` clamped `1..=500`); server emits `{"type":"stdout","data_b64":"..."}`, `{"type":"stderr","data_b64":"..."}`, `{"type":"exit","code":0}`.
   - **Audit Trail**: Writes immutable `audit_events` rows (`step_up = true`) on **both PTY open and PTY close** (capturing `duration_secs` and `exit_code`).
4. **Docker/Swarm Command Matrix & Process Cleanup**:
   - `docker_ops.rs` detects Docker Standalone vs Swarm via `docker.info()` (`Swarm.LocalNodeState == "active"`) on `/var/run/docker.sock` (`Option<bollard::Docker>`). If the socket is absent or returns `EACCES`/`ENOENT`, the agent continues serving bare-metal `host_ops` and reports explicit `docker_available: false` in handshake metadata.
   - `RestartContainer` -> `docker.restart_container(...)`; `ScaleSwarmService` (`0..=500`, `400 INVALID_INPUT` otherwise) -> `docker.update_service(...)`; `DrainNode` -> sets Swarm node `Availability::Drain` behind `operator+` + `StepUpVerified` (coordinated with `T009` K8s node drain in `POST /api/v1/hosts/{id}/drain`); `ExecContainer` -> `bollard::Docker::create_exec` + multiplexed WS stream (`15m` idle timeout).
   - Child PTY / `ExecContainer` tasks enable `kill_on_drop(true)` and listen to `TunnelFrame::StreamClose` + `CancellationToken` so unexpected browser tab closes or tunnel drops reap child processes immediately with zero orphans.
   - All `AgentResponse` error branches map cleanly to sanitized `AppError` codes (`502 AGENT_UNREACHABLE`, `504 UPSTREAM_TIMEOUT`, `403 HOST_SHELL_DISABLED`) without leaking host stderr stack traces.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Invoking `sh -c`, `bash -c`, or `eval` inside `host_ops.rs` or `docker_ops.rs`.
- Defaulting `AGENT_ENABLE_HOST_SHELL` to `true`, permitting `operator` role on `/pty`, or skipping `30s` Step-Up TOTP verification.
- Omitting the `30m` hard PTY timeout or failing to append `audit_events` on both open and close.
- Crashing `k8s-agent` at boot when `/var/run/docker.sock` does not exist.
- Leaving orphaned PTY/exec child processes after WebSocket disconnect.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Unit tests confirm `ValidatedUnitName` rejects shell metacharacters (`;`, `|`, `$(...)`, `..`), `AGENT_ENABLE_HOST_SHELL` defaults to `false`, and scale replicas reject `> 500`.
- [ ] Integration tests verify `GET /api/v1/hosts/{id}/pty` returns `403 HOST_SHELL_DISABLED` when disabled, `403 FORBIDDEN` for `operator`, `403 STEP_UP_REQUIRED` without Step-Up, and succeeds + writes open/close `audit_events` (`step_up = true`) when all 3 gates pass.
- [ ] Lifecycle test verifies `30m` PTY timeout termination, `15m` Exec idle timeout, and immediate child process cleanup on client WS close.
- [ ] Agent test verifies bare-metal mode succeeds cleanly when `/var/run/docker.sock` is missing (`Option<Docker> = None`) and `SystemdOp` invokes `systemctl` directly with zero `sh -c` wrappers.
- [ ] All modified files remain `< 500` LOC and pass `reviewer` + `security-engineer` gates.
