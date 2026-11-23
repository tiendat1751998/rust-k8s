# T001: Cargo Workspace & Shared `crates/common` Contracts

- **Task ID**: `T001`
- **Status**: `PENDING`
- **Wave**: `Wave 0` (Foundation)
- **Depends On**: None
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T001-cargo-workspace-and-common`

## 1. (a) Goal & Business Purpose

Bootstrap the Rust 2024 3-crate Cargo workspace (`crates/common`, `crates/control-plane`, `crates/k8s-agent`) with strict workspace-wide lint guarantees (`unwrap_used`, `expect_used`, `todo`, `unimplemented`, `panic` set to `"deny"`) and compile-time wire/security contracts shared between the central control plane and edge agents. Having `crates/common` locked in Wave 0 prevents RPC drift, arbitrary shell injection, and log-secret leakage across all subsequent backend tasks.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- Workspace & crate rules: [architecture.md](../context/architecture.md#L5-L15), [coding-standards.md](../context/coding-standards.md#L18-L47)
- API envelopes, pagination (`limit <= 100`), error codes & `TunnelFrame`: [api-contracts.md](../context/api-contracts.md#L27-L64), [api-contracts.md](../context/api-contracts.md#L178-L182)
- `AgentCommand` allowlist & `InStreamRedactor`: [security-policies.md](../context/security-policies.md#L73-L110)

### Target Files (`< 500` LOC each)
- `Cargo.toml` — Workspace manifest (`resolver = "2"`, `edition = "2024"`, `[workspace.dependencies]`, `[workspace.lints.clippy]`).
- `crates/common/Cargo.toml` — Pure dependencies only (`serde`, `serde_json`, `thiserror`, `uuid`, `chrono`, `memchr`, `secrecy`).
- `crates/common/src/lib.rs` — Module exports and `#[deny(...)]` hygiene.
- `crates/common/src/ids.rs` — Validated domain ID newtypes (`WorkspaceId`, `UserId`, `NodeId`, `ClusterId`, `RuleId`, `IncidentId`, `PolicyId`, `BackupRunId`, `PlaybookId`).
- `crates/common/src/error.rs` — `DomainError`, `ErrorCode`, `ApiErrorBody`, `EnvelopeMeta`, `ApiEnvelope<T>`, `PageCursor`, `clamp_limit`.
- `crates/common/src/tunnel.rs` — `TunnelFrame`, `FrameKind`, `AgentCommand`, `AgentResponse`, `NodeMetricsSample`, `LogBatchItem`, `MAX_TUNNEL_FRAME_BYTES`.
- `crates/common/src/redactor.rs` — `InStreamRedactor` with `memchr` fast-path + cross-chunk carry-over tail buffer.
- `crates/control-plane/Cargo.toml` & `crates/control-plane/src/main.rs` — Compiling Wave 0 binary stub.
- `crates/k8s-agent/Cargo.toml` & `crates/k8s-agent/src/main.rs` — Compiling Wave 0 `#[tokio::main(flavor = "current_thread")]` binary stub.

### Produces
- Canonical compile-time contracts consumed by `T002`–`T012`:

```rust
pub const MAX_TUNNEL_FRAME_BYTES: usize = 1_048_576; // 1 MiB hard cap

pub enum FrameKind {
    Heartbeat,
    MetricsBatch,
    LogBatch,
    RpcRequest,
    RpcResponse,
    StreamData,
    StreamClose,
}

pub struct TunnelFrame {
    pub version: u8,
    pub stream_id: u64, // 0 = control; odd = agent-initiated; even = server-initiated
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}
```

- `WorkspaceId::default_workspace()` returning UUID `00000000-0000-0000-0000-000000000001`.
- Closed `AgentCommand` enum (`InspectHost`, `ReadJournal`, `StreamLogs`, `QueryLogs`, `QueryLogHistogram`, `RestartContainer`, `ScaleSwarmService`, `DrainNode`, `ExecContainer`, `RunBackup`, `RunRestore`, `OpenHostPty`, `SystemdOp`, `ListHostDisks`, `ListHostProcesses`) and `AgentResponse` (`BackupManifest`, `HostInspect`, `CommandOk`, `StreamOpened`, `LogQueryResult`, `LogHistogramResult`).

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Zero Runtime Leakage in `crates/common`**:
   - `crates/common` MUST NOT depend on `tokio`, `axum`, `sqlx`, `kube`, or `bollard`. Only pure serialization, domain IDs, typed errors, and zero-copy byte scrubbing live here.
2. **Strict Workspace Clippy Lints**:
   - Root `Cargo.toml` configures `[workspace.lints.clippy]` with `unwrap_used = "deny"`, `expect_used = "deny"`, `todo = "deny"`, `unimplemented = "deny"`, `panic = "deny"` and every workspace member inherits `[lints] workspace = true`.
   - Production modules handle every fallible operation with `?` and typed `DomainError` variants.
3. **Frame Bound & Closed `AgentCommand` Allowlist**:
   - `TunnelFrame::encode` and `TunnelFrame::decode` MUST verify `payload.len() <= MAX_TUNNEL_FRAME_BYTES` (`1_048_576` bytes) **before** allocating decode buffers or deserializing JSON/bytes, returning `DomainError::FrameTooLarge` (`ErrorCode::InvalidInput`) on oversize frames.
   - `AgentCommand` variants enforce typed parameters (`ValidatedUnitName`, `SecretRefName`, `replicas: u16`, `cols: u16`, `rows: u16`, `QueryLogs` filter/limit `<= 100`, `QueryLogHistogram` bucket window); zero arbitrary shell command strings exist.
   - Secret fields inside `AgentCommand::RunRestore` (transient `X25519` private key) use `secrecy::SecretString` / zeroized fixed byte wrapper with `[REDACTED]` `fmt::Debug` output.
4. **Pagination & Error Contracts (`error.rs`)**:
   - `clamp_limit(limit: Option<u16>) -> Result<u16, DomainError>` returns `50` on `None`, accepts `1..=100`, and rejects `0` or `> 100` with `DomainError::InvalidInput`.
   - `ErrorCode` implements exact API codes: `INVALID_INPUT`, `INVALID_CURSOR`, `UNAUTHORIZED`, `TOKEN_EXPIRED`, `MFA_REQUIRED`, `FORBIDDEN`, `STEP_UP_REQUIRED`, `HOST_SHELL_DISABLED`, `NOT_FOUND`, `CONFLICT`, `TUNNEL_ALREADY_ACTIVE`, `RATE_LIMITED`, `AGENT_UNREACHABLE`, `UPSTREAM_TIMEOUT`, `INTERNAL_ERROR`.
5. **`InStreamRedactor` Chunk-Boundary Carry-Over (`redactor.rs`)**:
   - Scrubs:
     - `Authorization: Bearer <token>` and JWT tokens (`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
     - Database URI passwords (`postgres://user:secret@host` -> `postgres://user:[REDACTED]@host`)
     - Cloud access keys (`AKIA[0-9A-Z]{16}`)
     - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` ... `-----END ... PRIVATE KEY-----`)
     - Key-value secret assignments (`password=`, `secret=`, `token=`, `api_key=`)
   - Maintains a bounded `<= 256`-byte carry-over tail + `in_pem_block: bool` state across consecutive `8 KB` read chunks so a secret split across two chunks is still scrubbed completely without splitting UTF-8 multi-byte codepoints.
   - Edge cases: empty input, `0`-length flush, normal traffic without secrets (zero false positives), multi-line PEM block across 3 chunks, split 4-byte UTF-8 emoji at byte `8191`.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Any `.unwrap()`, `.expect()`, `panic!()`, `unimplemented!()`, or `unsafe` block in `crates/common` production paths.
- Adding `tokio`, `axum`, or `sqlx` to `crates/common/Cargo.toml`.
- Defining an unrestricted `AgentCommand::Shell { cmd: String }` variant.
- `InStreamRedactor` calling `.replace()` per line without cross-chunk carry-over state or corrupting multi-byte UTF-8 at chunk splits.
- Allowing `TunnelFrame` payloads `> 1 MiB` or `clamp_limit` values `> 100`.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Workspace compiles cleanly across `crates/common`, `crates/control-plane`, and `crates/k8s-agent` on Rust 2024 edition with zero clippy warnings.
- [ ] Unit tests verify `TunnelFrame` encode/decode round-trip at `1_048_576` bytes and rejection at `1_048_577` bytes.
- [ ] Unit tests verify `clamp_limit` defaults `None -> 50`, accepts `1` and `100`, and rejects `0` and `101`.
- [ ] Unit tests verify `InStreamRedactor` redacts Bearer/JWT, `postgres://user:secret@`, `AKIA...`, PEM blocks, AND a token split across an `8 KB` boundary while preserving UTF-8 codepoints.
- [ ] Unit tests assert `Debug` output on `AgentCommand::RunRestore` prints `[REDACTED]` and never exposes key material.
