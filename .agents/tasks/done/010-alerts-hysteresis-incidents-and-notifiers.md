# T010: Alerts Continuous Hysteresis, Incidents State Machine & SSRF-Safe Notifiers

- **Task ID**: `T010`
- **Status**: `PENDING`
- **Wave**: `Wave 4B`
- **Depends On**:
  - [004-auth-argon2id-jwt-totp-stepup-and-rbac.md](./004-auth-argon2id-jwt-totp-stepup-and-rbac.md)
  - [006-telemetry-proc-watch-unnest-and-rollup.md](./006-telemetry-proc-watch-unnest-and-rollup.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `security-engineer`
- **Branch**: `feat/T010-alerts-incidents-notifiers`

## 1. (a) Goal & Business Purpose

Implement the `alerts` backend domain module covering threshold rule management (`alert_rules`), continuous `window_secs` hysteresis evaluation over telemetry and node-health state, storm-deduplicated `incidents` lifecycle (`open -> acknowledged -> resolved`), honest 30-day SLO reporting, `SystemEvent` publication onto `AppState.event_tx`, and SSRF-hardened Webhook (`HMAC-SHA256`) and one-way Telegram notifications.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - `alert_rules`, `incidents`, `idx_incidents_open_fp`, `node_metrics_raw`, `node_metrics_1m`: [database-schema.md](../context/database-schema.md)
  - Group 7 Alerts & Incidents API (`/api/v1/alerts/*`, `/api/v1/incidents/*`): [api-contracts.md](../context/api-contracts.md)
  - RLS `app.workspace_id` & short DB TX rules: [coding-standards.md](../context/coding-standards.md)
  - From `T001`/`T002`/`T003`: `RuleId`, `IncidentId`, `WorkspaceId`, `db::begin_workspace_tx`, `db::record_audit_event`, `AppState.event_tx` (`SystemEvent`), `AppError`, `CancellationToken`.
  - From `T004`/`T006`: `AuthUser`, `WorkspaceContext`, telemetry query helpers.
- **Target Files (`< 500` LOC each)**:
  - `crates/control-plane/src/alerts/mod.rs` — Axum router mounting `/api/v1/alerts/*` and `/api/v1/incidents/*`, plus background `AlertsEvaluator` task handle.
  - `crates/control-plane/src/alerts/rules.rs` — CRUD handlers for `/api/v1/alerts/rules` (`/{id}`) enforcing `window_secs` (`15..=86400`), `operator`, `severity`, `silenced_until`.
  - `crates/control-plane/src/alerts/evaluator.rs` — Continuous `window_secs` hysteresis evaluator with per-workspace RLS scoping, `idx_incidents_open_fp` deduplication, `silenced_until` filtering, and `AppState.event_tx` emission.
  - `crates/control-plane/src/alerts/incidents.rs` — Cursor-paginated feed (`limit <= 100`), detail view, and `ack`/`resolve` transitions calling `db::record_audit_event`.
  - `crates/control-plane/src/alerts/slo.rs` — Honest 30-day availability and error-budget calculator over `node_metrics_1m` + `incidents`.
  - `crates/control-plane/src/alerts/notifiers.rs` — SSRF-hardened HTTP notifier (`Policy::none()`, DNS IP-pinning, `5s` timeout, `HMAC-SHA256` signature) for Webhook + Telegram, reusable by `T012`.
  - `crates/control-plane/tests/alerts_hysteresis.rs` — Real PG16 + `tokio` test suite proving hysteresis, dedup, terminal `resolved`, silences, and SSRF blocking.
- **Produces**:

| Symbol / Endpoint | Role / Consumer | Behavior |
| :--- | :--- | :--- |
| `GET/POST/PUT/DELETE /api/v1/alerts/rules` | `viewer+` / `operator+` | Manage `alert_rules` (`window_secs` `15..=86400`, `severity`, `silenced_until`) |
| `GET /api/v1/alerts/slos` | `viewer+` | 30d actual uptime & remaining error budget (`null` / `--` if unmeasured) |
| `GET /api/v1/incidents` (`/{id}`) | `viewer+` | Cursor-paginated incidents (`limit <= 100`) filtered by `status`, `severity` |
| `POST /api/v1/incidents/{id}/{ack,resolve}` | `operator+` | `open -> acknowledged -> resolved` state transition (`resolved` terminal -> `409`) |
| `NotifierClient` & `SystemEvent::IncidentFired` | Consumed by `T012`, `T015` | SSRF-hardened channel tester + event broadcast via `AppState.event_tx` |

```rust
// Emitted onto AppState.event_tx (SystemEvent) only when idx_incidents_open_fp inserts a new row
pub struct IncidentFiredPayload {
    pub workspace_id: WorkspaceId,
    pub incident_id: IncidentId,
    pub rule_id: RuleId,
    pub node_id: Option<NodeId>,
    pub severity: AlertSeverity, // Info | Warning | Critical
    pub fingerprint: String,
}

pub struct SloSummary {
    pub target_id: String,
    pub target_pct: f64,
    pub actual_pct: Option<f64>,   // None -> "--" when measured_samples == 0
    pub error_budget_remaining_pct: Option<f64>,
    pub measured_samples: i64,
}
```

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Continuous `window_secs` Hysteresis (`evaluator.rs`)**:
   - Validate `operator IN ('gt','gte','lt','lte','eq')`, `window_secs` in `15..=86400`, `severity IN ('info','warning','critical')`, and finite `threshold` (`!threshold.is_nan()`).
   - For metric rules (`cpu_pct`, `mem_pct`, `disk_pct`, `load_1m`), query `[now - window_secs, now]` from `node_metrics_raw` (or `node_metrics_1m` when `window_secs > 21600`).
   - Rule fires **ONLY** when **at least 2 samples exist** spanning `>= 50%` of `window_secs` AND **every** sample in that interval satisfies `sample <op> threshold`. Single-sample spikes or empty telemetry gaps NEVER trigger incidents.
   - For `metric_name = 'node_offline'`, evaluate `nodes.status = 'offline'` AND `(now() - nodes.last_heartbeat_at) >= make_interval(secs => window_secs)`.
2. **Incident Storm Deduplication (`idx_incidents_open_fp`)**:
   - Compute deterministic `fingerprint = sha256(format!("{}:{}:{}", rule.id, node_id, rule.metric_name))`.
   - Execute `INSERT INTO incidents (...) VALUES (...) ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' DO NOTHING RETURNING id`.
   - Dispatch Webhook/Telegram notifications and broadcast `SystemEvent::IncidentFired` onto `AppState.event_tx` **ONLY** when `RETURNING id` yields a newly inserted row — preventing `15s` alert storms while an incident stays `open` or `acknowledged`.
3. **Incident State Machine (`open -> acknowledged -> resolved`)**:
   - `ack`: allowed ONLY when `status = 'open'` -> sets `status = 'acknowledged'`, `acknowledged_by = user_id` (`409 CONFLICT` otherwise).
   - `resolve`: allowed ONLY when `status IN ('open', 'acknowledged')` -> sets `status = 'resolved'`, `resolved_at = now()`.
   - **`resolved` is immutable terminal**: Any `ack` or `resolve` targeting an already-`resolved` row returns `409 CONFLICT`. A subsequent breach inserts a brand-new `incidents` row. All transitions write via `db::record_audit_event`.
4. **Silence Suppression (`silenced_until`)**:
   - Rules with `silenced_until IS NOT NULL AND silenced_until > now()` suppress evaluation and outbound notifications while leaving historical incidents readable.
5. **SSRF-Hardened Webhook & Telegram Dispatch Outside DB TX (`notifiers.rs`)**:
   - Evaluator collects `Vec<PendingNotification>` inside short `db::begin_workspace_tx` transactions, **commits and closes the PG16 transaction FIRST**, and dispatches HTTP POSTs asynchronously (`tokio::time::timeout(5s)`).
   - `reqwest::Client` enforces **`reqwest::redirect::Policy::none()`** (blocks 302 open-redirect pivots), resolves DNS ahead of connect, **blocks** `127.0.0.0/8`, `::1`, `169.254.0.0/16` (cloud metadata), `fe80::/10`, `0.0.0.0/8`, and RFC 1918 private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` unless explicitly allowlisted via `ALLOW_PRIVATE_WEBHOOK_CIDRS`), and pins the validated `SocketAddr` onto the TLS connector.
   - Webhook requests sign JSON bodies with `X-Signature-256: sha256=<hex(HMAC_SHA256(secret, body))>` and `X-Incident-Id`.
6. **Honest 30-Day SLO Calculation (`slo.rs`)**:
   - Derives actual uptime from `node_metrics_1m` sample coverage minus overlapping `critical` `incidents` duration over 30 days. When zero samples exist, returns `measured_samples: 0` and `actual_pct: null` (`--` in UI) — never fake `100%`.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Triggering alerts on a single raw metric row without verifying continuous `window_secs` hysteresis.
- Re-sending notifications on every `15s` tick for an already-open incident fingerprint.
- Allowing `resolved -> open` or `resolved -> acknowledged` transitions in `incidents`.
- Performing HTTP `reqwest` calls while holding an open `sqlx::Transaction`, or allowing HTTP redirects (`Policy::default()`).
- Running background evaluator queries without setting `app.workspace_id` per workspace transaction.
- Returning hardcoded `99.99%` / `100%` SLO compliance when `node_metrics_1m` is empty.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Hysteresis test inserts `[95%, 40%, 96%]` across `60s` (`window_secs = 60`) -> asserts `0` incidents opened; inserting continuous `[95%, 96%, 94%]` opens `1` incident and broadcasts on `AppState.event_tx`.
- [ ] Dedup test runs evaluator 5 consecutive cycles -> asserts `incidents` count remains `1` via `idx_incidents_open_fp` and Webhook receiver gets `1` delivery.
- [ ] Lifecycle test verifies `open -> acknowledged -> resolved`, asserts `409 CONFLICT` on mutating `resolved`, writes `db::record_audit_event`, and proves `silenced_until > now()` suppresses dispatch.
- [ ] Notifier test verifies `X-Signature-256` `HMAC-SHA256`, rejects `302 -> http://169.254.169.254` redirect (`Policy::none()`), rejects loopback/metadata IPs, and executes outside open DB TX.
- [ ] SLO test verifies empty `node_metrics_1m` returns `actual_pct: None` (`measured_samples: 0`).
