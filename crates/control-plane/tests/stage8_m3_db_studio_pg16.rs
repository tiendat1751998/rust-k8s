#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 8 Milestone 8.3 — Redis 8 6-Structure Deep Studio & PostgreSQL 16 Deep Studio 3-Class PG16 Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals:
//! - Class 1: `validate_pg_explain_target_sql` adversarial corpus, `redis_parse` RESP2/RESP3 `--no-raw`,
//!   `encode_redis_cli_stdin_line` smuggling, `AUTH`/`HELLO` slowlog redaction, `EXPLAIN` depth/size caps,
//!   `pg_locks` CSV graph builder, and 16-verb canonical 4-Eyes payload parity.
//! - Class 2: Live PG16 (`app_user` `NOBYPASSRLS`) 4-Persona IAM matrix (`User C` `tiki_redis`-only vs
//!   `User A`/`User B`/read-only/cross-workspace RLS), 4-Eyes field/score/stream-value tamper rejection,
//!   pre-tunnel `EXPLAIN` DML rejection (`400`), zero raw SQL/secret audit hygiene, and 48-table/39-RLS count lock.
//! - Class 3: Live PG16 `BEGIN READ ONLY ... EXPLAIN ([ANALYZE, ]BUFFERS, FORMAT JSON) ... ROLLBACK`,
//!   live PG16 2-TX lock contention through `build_pg_locks_sql` + `parse_pg_locks_csv`, live `k8s-agent`
//!   `DbOpsService` end-to-end execution across all 6 Redis structures / 16 verbs / `NOPERM` graceful `MEMORY USAGE` /
//!   `INFO`+`SLOWLOG` / `EXPLAIN` / `LOCKS`, and parallel dual-task 4-Eyes single-use race (`hset` + `xadd`).

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{StatusCode, header};
use common::{
    AgentCommand, AgentResponse, DbAccessMode, DbConnectionCredentials, DbEngine, DbExplainRequest,
    DbExplainResult, DbInspectLocksRequest, DbTargetSpec, DbTlsMode, ErrorCode,
    MAX_DB_EXPLAIN_JSON_BYTES, MAX_DB_EXPLAIN_JSON_DEPTH, NodeId, RedisGetKeyRequest,
    RedisInspectDiagnosticsRequest, RedisKeyType, RedisMutateAction, RedisMutateKeyRequest,
    RedisStreamMutationField, UserId, WorkspaceId, sha256_hex, validate_pg_explain_target_sql,
};
use control_plane::approvals::{
    ACTION_IAM_MEMBER_POLICY_UPDATE, ACTION_IAM_ROLE_MUTATE, ACTION_REDIS_MUTATE,
    X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::db_ops::compute_db_target_sha256;
use control_plane::db_ops::redis_browser::{
    build_redis_mutate_approval_payload, compute_redis_mutate_value_sha256,
};
use control_plane::inventory::RuntimeKind;
use control_plane::{AppState, build_router};
use k8s_agent::config::AgentConfig;
use k8s_agent::db_ops::pg_inspector::{
    build_pg_locks_sql, parse_pg_explain_json, parse_pg_locks_csv,
};
use k8s_agent::db_ops::redis_parse::{
    RedisCliVal, encode_redis_cli_stdin_line, extract_scan_reply, format_redacted_slowlog_command,
    parse_redis_cli_noraw, parse_redis_diagnostics_info, parse_redis_slowlog_entries,
    parse_redis_stream_entries,
};
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use stage6_t3b_support::{
    PeerTrace, build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, spawn_workbench_agent_peer,
    wait_node_online,
};
use tokio::sync::{Barrier, mpsc};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// =============================================================================
// Class 1: Pure Validators, RESP2/RESP3 Parser, Smuggling, EXPLAIN/Locks & 4-Eyes Parity
// =============================================================================

#[test]
fn stage8_m3_class1_parsers_validators_and_canonical_parity() {
    // 1a. `validate_pg_explain_target_sql` adversarial corpus
    for valid_sql in [
        "SELECT 1",
        "  SELECT id, name FROM public.orders WHERE total > 10 ; ",
        "WITH active AS (SELECT id FROM public.orders) SELECT * FROM active",
        "TABLE public.orders",
        "VALUES (1, 'ok'), (2, 'ready')",
        "/* lead comment */ SELECT 'hello''world'::text",
    ] {
        assert!(
            validate_pg_explain_target_sql(valid_sql).is_ok(),
            "expected valid EXPLAIN target SQL to pass: {valid_sql:?}"
        );
    }

    for rejected_sql in [
        "",
        "   ",
        "EXPLAIN SELECT 1",
        "EXPLAIN (ANALYZE) SELECT 1",
        "SHOW search_path",
        "INSERT INTO orders VALUES (1)",
        "UPDATE orders SET total = 0",
        "DELETE FROM orders",
        "DROP TABLE orders",
        "TRUNCATE orders",
        "CREATE TABLE x (id int)",
        "CALL dangerous_proc()",
        "DO $$ BEGIN PERFORM 1; END $$",
        "COPY orders TO STDOUT",
        "SET statement_timeout = 0",
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
        "WITH u AS (UPDATE orders SET x = 1 RETURNING *) SELECT * FROM u",
        "WITH i AS (INSERT INTO orders VALUES (1) RETURNING *) SELECT * FROM i",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT * FROM orders FOR SHARE",
        "SELECT * FROM orders FOR NO KEY UPDATE",
        "SELECT pg_terminate_backend(1234)",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT pg_stat_reset()",
        "SELECT pg_stat_statements_reset()",
        "SELECT pg_log_backend_memory_contexts(1)",
        "SELECT pg_log_standby_snapshot()",
        "SELECT pg_export_snapshot()",
        "SELECT pg_sync_replication_slots()",
        "SELECT pg_copy_logical_replication_slot('s1', 's2')",
        "SELECT dblink('host=127.0.0.1', 'SELECT 1')",
        "SELECT lo_export(1234, '/tmp/out')",
        "SELECT 1; SELECT 2",
        "SELECT 1\rFROM orders",
        "SELECT :'var'",
        "SELECT :\"ident\"",
        "SELECT :USER",
        "SELECT 'odd_backslash\\'",
        "SELECT 1 \\! id",
    ] {
        assert!(
            validate_pg_explain_target_sql(rejected_sql).is_err(),
            "adversarial EXPLAIN SQL MUST be rejected: {rejected_sql:?}"
        );
    }

    // 1b. `redis_parse` RESP2/RESP3 `--no-raw` AST + smuggling + slowlog AUTH/HELLO redaction
    let xrange_noraw = concat!(
        "1) 1) \"1700000000001-0\"\n",
        "   2) 1) \"msg\"\n",
        "      2) \"line1\\nline2 \\\"quoted\\\"\"\n",
        "      3) \"empty\"\n",
        "      4) \"\"\n",
        "2) 1) \"1700000000002-0\"\n",
        "   2) 1) \"k\"\n",
        "      2) \"v\"\n",
    );
    let parsed_stream = parse_redis_cli_noraw(xrange_noraw).unwrap();
    let (entries, trunc) =
        parse_redis_stream_entries(parsed_stream, 200, |s| s.to_owned()).unwrap();
    assert!(!trunc);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, "1700000000001-0");
    assert_eq!(entries[0].fields[0].field, "msg");
    assert_eq!(entries[0].fields[0].value, "line1\nline2 \"quoted\"");
    assert_eq!(entries[0].fields[1].field, "empty");
    assert_eq!(entries[0].fields[1].value, "");

    assert_eq!(parse_redis_cli_noraw("(nil)").unwrap(), RedisCliVal::Nil);
    assert_eq!(
        parse_redis_cli_noraw("(empty array)").unwrap(),
        RedisCliVal::Array(Vec::new())
    );
    assert_eq!(
        parse_redis_cli_noraw("(integer) -2").unwrap(),
        RedisCliVal::Int(-2)
    );
    assert_eq!(
        parse_redis_cli_noraw("(double) 3.14159").unwrap(),
        RedisCliVal::Double("3.14159".to_owned())
    );
    assert_eq!(
        parse_redis_cli_noraw("(error) NOPERM no permission").unwrap(),
        RedisCliVal::Error("NOPERM no permission".to_owned())
    );

    // 10+ sibling padding in SCAN output (right-aligned like redis-cli)
    let mut scan_out = String::from("1) \"99\"\n2) ");
    for i in 1..=12usize {
        if i == 1 {
            scan_out.push_str(&format!(" 1) \"k:{i}\"\n"));
        } else {
            let pad = if i < 10 { "    " } else { "   " };
            scan_out.push_str(&format!("{pad}{i}) \"k:{i}\"\n"));
        }
    }
    let (next_cur, scan_keys) =
        extract_scan_reply(parse_redis_cli_noraw(&scan_out).unwrap()).unwrap();
    assert_eq!(next_cur, 99);
    assert_eq!(scan_keys.len(), 12);
    assert_eq!(scan_keys[11], "k:12");

    // `encode_redis_cli_stdin_line` smuggling corpus
    let smuggle_bytes = encode_redis_cli_stdin_line(&[
        b"XADD",
        b"stream:orders",
        b"*",
        b"payload",
        b"line1\r\nFLUSHALL\n\"quoted\"\\tail\t\x01",
    ])
    .unwrap();
    let smuggle_line = std::str::from_utf8(&smuggle_bytes).unwrap();
    assert!(smuggle_line.ends_with('\n'));
    let line_body = smuggle_line.trim_end_matches('\n');
    assert!(!line_body.contains('\r'));
    assert!(!line_body.contains('\n'));
    assert!(line_body.contains("\\x0d\\x0aFLUSHALL\\x0a\\x22quoted\\x22\\x5ctail\\x09\\x01"));
    assert!(encode_redis_cli_stdin_line(&[]).is_err());
    let nul_encoded = encode_redis_cli_stdin_line(&[b"a\0b"]).unwrap();
    let nul_str = std::str::from_utf8(&nul_encoded).unwrap();
    assert!(!nul_str.contains('\0'));
    assert_eq!(nul_str, "\"a\\x00b\"\n");

    // `SLOWLOG` AUTH/HELLO redaction + INFO parsing
    let synth_auth_pw = concat!("sec_", "redis_", "auth_83a");
    let slowlog_noraw = format!(
        "1) 1) (integer) 42\n\
         \x20  2) (integer) 1700000001\n\
         \x20  3) (integer) 9120\n\
         \x20  4) 1) \"AUTH\"\n\
         \x20     2) \"default\"\n\
         \x20     3) \"{synth_auth_pw}\"\n\
         \x20  5) \"127.0.0.1:41000\"\n\
         \x20  6) \"worker\"\n\
         2) 1) (integer) 41\n\
         \x20  2) (integer) 1700000000\n\
         \x20  3) (integer) 5100\n\
         \x20  4) 1) \"HELLO\"\n\
         \x20     2) \"3\"\n\
         \x20     3) \"AUTH\"\n\
         \x20     4) \"default\"\n\
         \x20     5) \"{synth_auth_pw}\"\n\
         \x20  5) \"127.0.0.1:41001\"\n\
         \x20  6) \"\"\n"
    );
    let (slow_entries, _) =
        parse_redis_slowlog_entries(parse_redis_cli_noraw(&slowlog_noraw).unwrap(), 128, |s| {
            s.to_owned()
        })
        .unwrap();
    assert_eq!(slow_entries.len(), 2);
    assert_eq!(
        slow_entries[0].command_preview,
        "AUTH [REDACTED] [REDACTED]"
    );
    assert!(!slow_entries[0].command_preview.contains(synth_auth_pw));
    assert_eq!(
        slow_entries[1].command_preview,
        "HELLO [REDACTED] [REDACTED] [REDACTED] [REDACTED]"
    );
    assert!(!slow_entries[1].command_preview.contains(synth_auth_pw));
    assert_eq!(
        format_redacted_slowlog_command(&["SET".to_owned(), "k".to_owned(), "v".to_owned()], |s| s
            .to_owned()),
        "SET k v"
    );
    assert_eq!(
        format_redacted_slowlog_command(
            &[
                "CONFIG".to_owned(),
                "SET".to_owned(),
                "requirepass".to_owned(),
                synth_auth_pw.to_owned(),
            ],
            |s| s.to_owned()
        ),
        "CONFIG SET requirepass [REDACTED]"
    );
    assert_eq!(
        format_redacted_slowlog_command(
            &[
                "ACL".to_owned(),
                "SETUSER".to_owned(),
                "ops".to_owned(),
                "on".to_owned(),
                format!(">{synth_auth_pw}"),
            ],
            |s| s.to_owned()
        ),
        "ACL SETUSER ops [REDACTED] [REDACTED]"
    );
    assert_eq!(
        format_redacted_slowlog_command(
            &[
                "MIGRATE".to_owned(),
                "10.0.0.1".to_owned(),
                "6379".to_owned(),
                "k".to_owned(),
                "0".to_owned(),
                "5000".to_owned(),
                "AUTH2".to_owned(),
                "u".to_owned(),
                synth_auth_pw.to_owned(),
            ],
            |s| s.to_owned()
        ),
        "MIGRATE 10.0.0.1 6379 k 0 5000 AUTH2 [REDACTED] [REDACTED]"
    );

    let info_sample = "# Server\r\nredis_version:8.0.2\r\nuptime_in_seconds:3600\r\n\
        # Memory\r\nused_memory:1048576\r\nused_memory_peak:2097152\r\nused_memory_rss:3145728\r\n\
        maxmemory:16777216\r\nmem_fragmentation_ratio:1.50\r\n\
        # Clients\r\nconnected_clients:7\r\nblocked_clients:1\r\n\
        # Stats\r\ninstantaneous_ops_per_sec:88\r\nkeyspace_hits:100\r\nkeyspace_misses:25\r\n\
        evicted_keys:3\r\nexpired_keys:19\r\n\
        # Keyspace\r\ndb0:keys=12,expires=4,avg_ttl=5000\r\ndb2:keys=8,expires=0,avg_ttl=0\r\n";
    let parsed_info = parse_redis_diagnostics_info(info_sample);
    assert_eq!(parsed_info.server_version, "8.0.2");
    assert_eq!(parsed_info.total_keys, 20);
    assert_eq!(parsed_info.mem_fragmentation_ratio.as_deref(), Some("1.50"));

    // 1c. `parse_pg_explain_json` depth=64 OK, depth=65 Err, >256 KiB Err
    let make_nested = |depth: usize| {
        let mut s = String::from("[{\"Plan\":{\"Node Type\":\"Result\",\"Total Cost\":2.5");
        let extra = depth.saturating_sub(3);
        for i in 0..extra {
            if i == 0 {
                s.push_str(",\"Sub\":{");
            } else {
                s.push_str("\"Sub\":{");
            }
        }
        for _ in 0..extra {
            s.push('}');
        }
        s.push_str("},\"Planning Time\":0.11,\"Execution Time\":0.22}]");
        s
    };
    let (_, p_ms, e_ms, cost) =
        parse_pg_explain_json(&make_nested(MAX_DB_EXPLAIN_JSON_DEPTH)).unwrap();
    assert_eq!(p_ms, Some(0.11));
    assert_eq!(e_ms, Some(0.22));
    assert_eq!(cost, Some(2.5));
    assert_eq!(
        parse_pg_explain_json(&make_nested(MAX_DB_EXPLAIN_JSON_DEPTH + 1))
            .unwrap_err()
            .0,
        ErrorCode::InvalidInput
    );
    let oversized = format!(
        "[{{\"Plan\":{{\"Node Type\":\"Result\",\"Blob\":\"{}\"}}}}]",
        "x".repeat(MAX_DB_EXPLAIN_JSON_BYTES + 128)
    );
    assert_eq!(
        parse_pg_explain_json(&oversized).unwrap_err().0,
        ErrorCode::InvalidInput
    );

    // 1d. `parse_pg_locks_csv`
    let csv = "pid,u,d,s,wt,we,bp,dur,q,mode,lt,g,rel,cur,blk\n\
               302,app_user,appdb,active,Lock,transactionid,\"301\",2500,\"UPDATE t SET v=1\",ShareLock,transactionid,f,public.t,f,f\n\
               301,app_user,appdb,idle in transaction,,,\"\",4500,\"BEGIN\",RowExclusiveLock,relation,t,public.t,f,t\n";
    let (locks, waiting, roots, truncated) = parse_pg_locks_csv(csv, |s| s.to_owned());
    assert!(!truncated);
    assert_eq!(locks.len(), 2);
    assert_eq!(waiting, 1);
    assert_eq!(roots, vec![301]);
    assert!(locks[1].is_blocker);

    // 1e. 16-verb canonical 4-Eyes payload parity (7-key v10 legacy vs 12-key new verbs)
    let node_id: NodeId = "11111111-1111-4111-8111-111111111101".parse().unwrap();
    let target_sha = "6b276d87aa0052895da0ee5a40bf956aee9e25bc91a75cf37f07a04f98bb2769";
    for legacy_act in [
        RedisMutateAction::Set,
        RedisMutateAction::Delete,
        RedisMutateAction::Expire,
    ] {
        let p = build_redis_mutate_approval_payload(
            node_id,
            Some(0),
            "k:legacy",
            legacy_act,
            None,
            Some(60),
            target_sha,
            None,
            None,
            None,
            None,
            None,
        );
        let keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec![
                "action",
                "key",
                "node_id",
                "redis_db",
                "target_sha256",
                "ttl_secs",
                "value_sha256"
            ],
            "legacy action {legacy_act:?} must preserve exact 7-key v10 shape"
        );
    }

    let expected_12_keys = vec![
        "action",
        "count",
        "field",
        "index",
        "key",
        "node_id",
        "redis_db",
        "score",
        "stream_id",
        "target_sha256",
        "ttl_secs",
        "value_sha256",
    ];
    for new_act in [
        RedisMutateAction::Persist,
        RedisMutateAction::Hset,
        RedisMutateAction::Hdel,
        RedisMutateAction::Lpush,
        RedisMutateAction::Rpush,
        RedisMutateAction::Lset,
        RedisMutateAction::Lrem,
        RedisMutateAction::Sadd,
        RedisMutateAction::Srem,
        RedisMutateAction::Zadd,
        RedisMutateAction::Zrem,
        RedisMutateAction::Xadd,
        RedisMutateAction::Xdel,
    ] {
        let p = build_redis_mutate_approval_payload(
            node_id,
            Some(1),
            "k:studio",
            new_act,
            None,
            None,
            target_sha,
            None,
            None,
            None,
            None,
            None,
        );
        let keys: Vec<&str> = p.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys, expected_12_keys,
            "action {new_act:?} must have exact 12 sorted keys"
        );
        assert!(p["ttl_secs"].is_null());
        if new_act == RedisMutateAction::Lrem {
            assert_eq!(p["count"], 1, "Lrem defaults count to 1");
        }
        if new_act == RedisMutateAction::Xadd {
            assert_eq!(p["stream_id"], "*", "Xadd defaults stream_id to *");
        }
    }

    let xadd_fields = vec![
        RedisStreamMutationField {
            field: "f1".to_owned(),
            value: SecretString::from("v1".to_owned()),
        },
        RedisStreamMutationField {
            field: "f2".to_owned(),
            value: SecretString::from("v2".to_owned()),
        },
    ];
    assert_eq!(
        compute_redis_mutate_value_sha256(RedisMutateAction::Xadd, None, Some(&xadd_fields))
            .unwrap()
            .as_deref(),
        Some(sha256_hex(br#"[["f1","v1"],["f2","v2"]]"#).as_str())
    );
    assert!(
        compute_redis_mutate_value_sha256(
            RedisMutateAction::Persist,
            Some(&SecretString::from("ignored".to_owned())),
            None
        )
        .unwrap()
        .is_none()
    );
}

// =============================================================================
// Helpers for Class 2 & Class 3 PG16 HTTP / IAM / Agent tests
// =============================================================================

async fn send_json_gov(
    client: &Client,
    method: Method,
    url: &str,
    bearer: &str,
    ws: WorkspaceId,
    gov: (Option<&str>, Option<&str>),
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (step_up, approval_id) = gov;
    let mut rb = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    if let Some(su) = step_up {
        rb = rb.header(X_STEP_UP_TOKEN_HEADER, su);
    }
    if let Some(aid) = approval_id {
        rb = rb.header(X_APPROVAL_REQUEST_ID_HEADER, aid);
    }
    if let Some(payload) = body {
        rb = rb.json(&payload);
    }
    let resp = rb.send().await.expect("HTTP request must succeed");
    let st = resp.status();
    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    (st, val)
}

async fn send_json(
    client: &Client,
    method: Method,
    url: &str,
    bearer: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_json_gov(client, method, url, bearer, ws, (None, None), body).await
}

async fn seed_db_connection(
    app: &PgPool,
    ws: WorkspaceId,
    node_id: NodeId,
    name: &str,
    engine: DbEngine,
    container_name: &str,
    database_name: &str,
) -> (Uuid, DbTargetSpec) {
    let id = Uuid::new_v4();
    let (engine_str, port, tls_mode) = match engine {
        DbEngine::Postgres => ("postgres", 5432i32, "disable"),
        DbEngine::Redis => ("redis", 6379i32, "disable"),
    };
    let mut tx = control_plane::db::begin_workspace_tx(app, ws)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO db_connections \
         (id, workspace_id, node_id, name, db_engine, access_mode, container_name, host, port, database_name, tls_mode, read_only_only) \
         VALUES ($1, $2, $3, $4, $5, 'docker_container', $6, '127.0.0.1', $7, $8, $9, true)",
    )
    .bind(id)
    .bind(ws.as_uuid())
    .bind(node_id.as_uuid())
    .bind(name)
    .bind(engine_str)
    .bind(container_name)
    .bind(port)
    .bind(database_name)
    .bind(tls_mode)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (database, redis_db) = match engine {
        DbEngine::Postgres => (Some(database_name.to_owned()), None),
        DbEngine::Redis => (None, Some(database_name.parse::<u8>().unwrap())),
    };
    let spec = DbTargetSpec {
        engine,
        access_mode: DbAccessMode::DockerContainer,
        container_name: Some(container_name.to_owned()),
        host: Some("127.0.0.1".to_owned()),
        port: Some(u16::try_from(port).unwrap()),
        database,
        redis_db,
        tls_mode: DbTlsMode::Disable,
    };
    (id, spec)
}

struct TestAdminCtx<'a> {
    client: &'a Client,
    base: &'a str,
    state: &'a AppState,
    ws: WorkspaceId,
    admin_id: UserId,
    admin_jwt: &'a str,
}

impl TestAdminCtx<'_> {
    async fn create_role(&self, slug: &str, capabilities: &[&str]) -> Uuid {
        let su = mint_bound_step_up_token(
            self.state,
            self.ws,
            self.admin_id,
            ACTION_IAM_ROLE_MUTATE,
            slug,
        )
        .await;
        let (st, body) = send_json_gov(
            self.client,
            Method::POST,
            &format!("{}/api/v1/iam/roles", self.base),
            self.admin_jwt,
            self.ws,
            (Some(&su), None),
            Some(json!({
                "slug": slug,
                "name": slug,
                "description": format!("M8.3 test role {slug}"),
                "capabilities": capabilities,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "create role {slug} failed: {body}");
        Uuid::parse_str(body["data"]["id"].as_str().unwrap()).unwrap()
    }

    async fn put_policy(&self, target_uid: UserId, role_ids: &[Uuid], grants: Value) {
        let target_str = target_uid.to_string();
        let su = mint_bound_step_up_token(
            self.state,
            self.ws,
            self.admin_id,
            ACTION_IAM_MEMBER_POLICY_UPDATE,
            &target_str,
        )
        .await;
        let (st, body) = send_json_gov(
            self.client,
            Method::PUT,
            &format!("{}/api/v1/iam/members/{target_uid}/policy", self.base),
            self.admin_jwt,
            self.ws,
            (Some(&su), None),
            Some(json!({
                "custom_policy_only": true,
                "role_ids": role_ids,
                "grants": grants,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "put policy failed: {body}");
    }
}

// =============================================================================
// Class 2: Live PG16 4-Persona IAM Matrix, 4-Eyes Tamper, RLS & Zero-Leak Audit
// =============================================================================

#[tokio::test]
async fn stage8_m3_class2_iam_4persona_4eyes_rls_and_audit_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;

    // Verify 0 migrations added: exact 48 logical tables (39 FORCE-RLS + 9 global non-RLS).
    let (total_tables, force_rls_tables): (i64, i64) = sqlx::query_as(
        "SELECT count(*)::bigint, \
                count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity)::bigint \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'public' \
           AND c.relkind IN ('r', 'p') \
           AND NOT c.relispartition \
           AND c.relname <> '_sqlx_migrations'",
    )
    .fetch_one(&mig)
    .await
    .unwrap();
    assert_eq!(
        total_tables, 48,
        "Stage 8.3 must add ZERO migrations (expected 48 tables)"
    );
    assert_eq!(
        force_rls_tables, 39,
        "Stage 8.3 must preserve exact 39 FORCE-RLS tables"
    );

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();
    let user_c = UserId::new_v4();
    let user_ro_redis = UserId::new_v4();
    let user_ro_pg = UserId::new_v4();
    let admin_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws_a, admin, &format!("s83a1_{ws_a}@test.local"), "admin")
                .await?;
            for (uid, tag, role) in [
                (admin2, "a2", "admin"),
                (user_a, "ua", "viewer"),
                (user_b, "ub", "viewer"),
                (user_c, "uc", "viewer"),
                (user_ro_redis, "ror", "viewer"),
                (user_ro_pg, "rop", "viewer"),
            ] {
                setup_user_and_member(
                    &mig,
                    ws_a,
                    uid,
                    &format!("s83{tag}_{ws_a}@test.local"),
                    role,
                )
                .await?;
            }
            setup_ws_and_user(
                &mig,
                ws_b,
                admin_b,
                &format!("s83b_{ws_b}@test.local"),
                "admin",
            )
            .await?;

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws_a, admin).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws_a, admin2).await;
            let user_a_jwt = create_test_session_jwt(&mig, &state, ws_a, user_a).await;
            let user_b_jwt = create_test_session_jwt(&mig, &state, ws_a, user_b).await;
            let user_c_jwt = create_test_session_jwt(&mig, &state, ws_a, user_c).await;
            let ro_redis_jwt = create_test_session_jwt(&mig, &state, ws_a, user_ro_redis).await;
            let ro_pg_jwt = create_test_session_jwt(&mig, &state, ws_a, user_ro_pg).await;
            let admin_b_jwt = create_test_session_jwt(&mig, &state, ws_b, admin_b).await;

            let (node_a, tok_a) =
                create_test_node(&app, ws_a, "s83-node-a", RuntimeKind::Docker, true)
                    .await
                    .unwrap();
            let (node_b, _tok_b) =
                create_test_node(&app, ws_a, "s83-node-b", RuntimeKind::Docker, true)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let peer_state = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_a,
                None,
                Arc::clone(&peer_state),
                shutdown.clone(),
            )
            .await;
            let client = Client::new();
            wait_node_online(&client, &base, &admin_jwt, ws_a, node_a).await;

            let (tiki_redis, tiki_spec) = seed_db_connection(
                &app,
                ws_a,
                node_a,
                "tiki-redis",
                DbEngine::Redis,
                "redis-tiki",
                "0",
            )
            .await;
            let (other_redis, _other_spec) = seed_db_connection(
                &app,
                ws_a,
                node_a,
                "other-redis",
                DbEngine::Redis,
                "redis-other",
                "1",
            )
            .await;
            let (pg_prod, _pg_spec) = seed_db_connection(
                &app,
                ws_a,
                node_a,
                "pg-prod",
                DbEngine::Postgres,
                "pg-prod-ct",
                "orders",
            )
            .await;

            // Configure Personas
            let adm = TestAdminCtx {
                client: &client,
                base: &base,
                state: &state,
                ws: ws_a,
                admin_id: admin,
                admin_jwt: &admin_jwt,
            };
            let role_logs = adm.create_role("s83-logs", &["logs:read"]).await;
            let role_deploy = adm
                .create_role("s83-deploy", &["deploy:read", "github:manage"])
                .await;

            adm.put_policy(
                user_a,
                &[role_logs],
                json!([
                    { "capability": "nginx:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" }
                ]),
            )
            .await;
            adm.put_policy(user_b, &[role_deploy], json!([])).await;
            adm.put_policy(
                user_c,
                &[],
                json!([
                    { "capability": "redis:read", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "allow" },
                    { "capability": "redis:write", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "allow" }
                ]),
            )
            .await;
            adm.put_policy(
                user_ro_redis,
                &[],
                json!([
                    { "capability": "redis:read", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "allow" }
                ]),
            )
            .await;
            adm.put_policy(
                user_ro_pg,
                &[],
                json!([
                    { "capability": "postgres:read", "resource_kind": "db_connection", "resource_id": pg_prod.to_string(), "effect": "allow" }
                ]),
            )
            .await;

            // --- User C: 200 on tiki_redis only ---
            let (st, diag_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                &user_c_jwt,
                ws_a,
                Some(json!({ "connection_id": tiki_redis, "slowlog_count": 64 })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "User C diagnostics on tiki_redis failed: {diag_body}");
            assert_eq!(diag_body["data"]["server_version"], "8.0.0");

            // Out-of-range slowlog_count (0 or >128) MUST return 400 InvalidInput (not silently clamp)
            for bad_slowlog in [0u16, 129u16] {
                let (st_bad, b_bad) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                    &user_c_jwt,
                    ws_a,
                    Some(json!({ "connection_id": tiki_redis, "slowlog_count": bad_slowlog })),
                )
                .await;
                assert_eq!(
                    st_bad,
                    StatusCode::BAD_REQUEST,
                    "slowlog_count={bad_slowlog} must be rejected 400: {b_bad}"
                );
            }

            let (st, key_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/key"),
                &user_c_jwt,
                ws_a,
                Some(json!({ "connection_id": tiki_redis, "key": "session:42", "cursor": 0 })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "User C get key on tiki_redis failed: {key_body}");
            assert_eq!(key_body["data"]["pttl_ms"], 600_000);
            assert_eq!(key_body["data"]["memory_bytes"], 128);

            // User C: 403 on other_redis, unknown connection UUID, unknown node UUID, inline target, ALL PG Studio, PUT/DELETE conn
            let unknown_conn = Uuid::new_v4();
            let unknown_node = NodeId::new_v4();
            for (label, method, url, body) in [
                (
                    "other_redis diagnostics",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                    json!({ "connection_id": other_redis }),
                ),
                (
                    "unknown conn diagnostics",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                    json!({ "connection_id": unknown_conn }),
                ),
                (
                    "unknown node diagnostics",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{unknown_node}/db/redis/diagnostics"),
                    json!({ "connection_id": tiki_redis }),
                ),
                (
                    "cross-node probe oracle (real node_b with tiki_redis)",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_b}/db/redis/diagnostics"),
                    json!({ "connection_id": tiki_redis }),
                ),
                (
                    "inline target diagnostics",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                    json!({ "target": { "engine": "redis", "access_mode": "docker_container", "container_name": "redis-tiki", "tls_mode": "disable" } }),
                ),
                (
                    "PG explain",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/db/explain"),
                    json!({ "connection_id": pg_prod, "sql": "SELECT 1" }),
                ),
                (
                    "PG locks",
                    Method::POST,
                    format!("{base}/api/v1/hosts/{node_a}/db/locks"),
                    json!({ "connection_id": pg_prod, "only_blocking": true }),
                ),
                (
                    "PUT tiki_redis conn",
                    Method::PUT,
                    format!("{base}/api/v1/db-ops/connections/{tiki_redis}"),
                    json!({ "name": "renamed" }),
                ),
                (
                    "DELETE tiki_redis conn",
                    Method::DELETE,
                    format!("{base}/api/v1/db-ops/connections/{tiki_redis}"),
                    json!({}),
                ),
            ] {
                let (st, b) = send_json(&client, method, &url, &user_c_jwt, ws_a, Some(body)).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "User C {label} must be 403, got {st}: {b}");
            }

            // --- User A & User B: 403 across ALL Studio endpoints ---
            for (persona, jwt) in [("User A", &user_a_jwt), ("User B", &user_b_jwt)] {
                for (path, body) in [
                    (
                        format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                        json!({ "connection_id": tiki_redis }),
                    ),
                    (
                        format!("{base}/api/v1/hosts/{node_a}/db/redis/key"),
                        json!({ "connection_id": tiki_redis, "key": "session:42" }),
                    ),
                    (
                        format!("{base}/api/v1/hosts/{node_a}/db/explain"),
                        json!({ "connection_id": pg_prod, "sql": "SELECT 1" }),
                    ),
                    (
                        format!("{base}/api/v1/hosts/{node_a}/db/locks"),
                        json!({ "connection_id": pg_prod }),
                    ),
                ] {
                    let (st, b) = send_json(&client, Method::POST, &path, jwt, ws_a, Some(body)).await;
                    assert_eq!(st, StatusCode::FORBIDDEN, "{persona} {path} must be 403, got {st}: {b}");
                }
            }

            // --- Read-only Redis (`redis:read`) 200 read / 403 write ---
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                &ro_redis_jwt,
                ws_a,
                Some(json!({ "connection_id": tiki_redis })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate"),
                &ro_redis_jwt,
                ws_a,
                Some(json!({
                    "connection_id": tiki_redis,
                    "key": "session:ro",
                    "action": "hset",
                    "field": "k",
                    "value": "v",
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // --- Read-only PG (`postgres:read`) 200 explain + locks / 403 signal + redis ---
            let explain_sentinel_sql =
                "SELECT id AS sentinel_no_leak_sql_marker_83 FROM public.orders LIMIT 5";
            let (st, exp_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/explain"),
                &ro_pg_jwt,
                ws_a,
                Some(json!({
                    "connection_id": pg_prod,
                    "sql": explain_sentinel_sql,
                    "analyze": true,
                    "timeout_ms": 4000,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "RO PG explain failed: {exp_body}");
            assert_eq!(exp_body["data"]["analyze"], true);
            assert_eq!(exp_body["data"]["total_cost"], 12.5);

            // Verify `db_ops.explain.executed` audit event contains SHA-256 & NEVER raw SQL!
            let mut tx_aud = control_plane::db::begin_workspace_tx(&app, ws_a)
                .await
                .unwrap();
            let audit_row = sqlx::query(
                "SELECT metadata FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'db_ops.explain.executed' \
                 ORDER BY chain_seq DESC LIMIT 1",
            )
            .bind(ws_a.as_uuid())
            .fetch_one(&mut *tx_aud)
            .await
            .unwrap();
            tx_aud.commit().await.unwrap();
            let meta: Value = audit_row.try_get("metadata").unwrap();
            let meta_str = serde_json::to_string(&meta).unwrap();
            assert!(
                !meta_str.contains("sentinel_no_leak_sql_marker_83"),
                "audit metadata MUST NEVER contain raw SQL: {meta_str}"
            );
            assert_eq!(
                meta["sql_sha256"].as_str(),
                Some(sha256_hex(explain_sentinel_sql.as_bytes()).as_str())
            );
            assert_eq!(meta["sql_bytes"].as_u64(), Some(explain_sentinel_sql.len() as u64));

            let (st, locks_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/locks"),
                &ro_pg_jwt,
                ws_a,
                Some(json!({ "connection_id": pg_prod, "only_blocking": true })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "RO PG locks failed: {locks_body}");
            assert_eq!(locks_body["data"]["waiting_count"], 1);
            assert_eq!(locks_body["data"]["blocking_root_pids"], json!([4001]));

            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/activity/signal"),
                &ro_pg_jwt,
                ws_a,
                Some(json!({ "connection_id": pg_prod, "pid": 4001, "signal": "cancel" })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                &ro_pg_jwt,
                ws_a,
                Some(json!({ "connection_id": tiki_redis })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // --- Cross-workspace RLS isolation (`Admin B` in `ws_b` -> never 200 on `ws_a` targets) ---
            for (path, body) in [
                (
                    format!("{base}/api/v1/hosts/{node_a}/db/redis/diagnostics"),
                    json!({ "connection_id": tiki_redis }),
                ),
                (
                    format!("{base}/api/v1/hosts/{node_a}/db/explain"),
                    json!({ "connection_id": pg_prod, "sql": "SELECT 1" }),
                ),
                (
                    format!("{base}/api/v1/hosts/{node_a}/db/locks"),
                    json!({ "connection_id": pg_prod }),
                ),
            ] {
                let (st, _) = send_json(&client, Method::POST, &path, &admin_b_jwt, ws_b, Some(body)).await;
                assert!(
                    st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
                    "cross-workspace request {path} must fail closed, got {st}"
                );
                // Even if Admin B sends ws_a header, membership middleware rejects 403!
                let (st_hdr, _) = send_json(
                    &client,
                    Method::POST,
                    &path,
                    &admin_b_jwt,
                    ws_a,
                    Some(json!({ "connection_id": tiki_redis })),
                )
                .await;
                assert_eq!(st_hdr, StatusCode::FORBIDDEN);
            }

            // --- Adversarial EXPLAIN DML rejected `400` PRE-TUNNEL ---
            let explain_calls_before = peer_state
                .lock()
                .unwrap()
                .commands
                .iter()
                .filter(|c| c.as_str() == "DbExplain")
                .count();
            for bad_sql in [
                "DELETE FROM orders",
                "WITH w AS (DELETE FROM orders RETURNING *) SELECT * FROM w",
                "SELECT pg_terminate_backend(1)",
                "EXPLAIN SELECT 1",
                "SELECT :'injected'",
            ] {
                let (st, b) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/hosts/{node_a}/db/explain"),
                    &ro_pg_jwt,
                    ws_a,
                    Some(json!({ "connection_id": pg_prod, "sql": bad_sql, "analyze": true })),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "bad EXPLAIN {bad_sql:?} must be 400: {b}");
            }
            let explain_calls_after = peer_state
                .lock()
                .unwrap()
                .commands
                .iter()
                .filter(|c| c.as_str() == "DbExplain")
                .count();
            assert_eq!(
                explain_calls_before, explain_calls_after,
                "rejected EXPLAIN queries must NEVER reach the agent tunnel"
            );

            // --- 4-Eyes `hset` field tamper & `zadd` score tamper -> 403; valid `hset` & `xadd` -> 200 (zero secret audit!) ---
            let target_sha = compute_db_target_sha256(node_a, &tiki_spec);
            let secret_hval = concat!("sec_hset_", "value_83a");
            let hval_sha = sha256_hex(secret_hval.as_bytes());
            let hset_target_binding = format!("{node_a}:profile:1");
            let hset_payload = build_redis_mutate_approval_payload(
                node_a,
                Some(0),
                "profile:1",
                RedisMutateAction::Hset,
                Some(&hval_sha),
                None,
                &target_sha,
                Some("plan_tier"),
                None,
                None,
                None,
                None,
            );
            let hset_aid = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&admin_jwt, &admin2_jwt),
                ACTION_REDIS_MUTATE,
                &hset_target_binding,
                hset_payload,
            )
            .await;

            // Tampered field ("admin_flag" instead of "plan_tier") -> 403!
            let su_tamper = mint_bound_step_up_token(
                &state,
                ws_a,
                user_c,
                ACTION_REDIS_MUTATE,
                &hset_target_binding,
            )
            .await;
            let (st_tamper, b_tamper) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate"),
                &user_c_jwt,
                ws_a,
                (Some(&su_tamper), Some(&hset_aid)),
                Some(json!({
                    "connection_id": tiki_redis,
                    "key": "profile:1",
                    "action": "hset",
                    "field": "admin_flag",
                    "value": secret_hval,
                })),
            )
            .await;
            assert_eq!(st_tamper, StatusCode::FORBIDDEN, "tampered hset field must be 403: {b_tamper}");

            // Valid `hset` executes with User C on tiki_redis -> 200 OK!
            let su_ok = mint_bound_step_up_token(
                &state,
                ws_a,
                user_c,
                ACTION_REDIS_MUTATE,
                &hset_target_binding,
            )
            .await;
            let (st_ok, b_ok) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate"),
                &user_c_jwt,
                ws_a,
                (Some(&su_ok), Some(&hset_aid)),
                Some(json!({
                    "connection_id": tiki_redis,
                    "key": "profile:1",
                    "action": "hset",
                    "field": "plan_tier",
                    "value": secret_hval,
                })),
            )
            .await;
            assert_eq!(st_ok, StatusCode::OK, "valid User C hset failed: {b_ok}");

            // Verify `db.redis.mutated` audit contains `value_sha256` and ZERO plaintext secret!
            let mut tx_raud = control_plane::db::begin_workspace_tx(&app, ws_a)
                .await
                .unwrap();
            let redis_audit_row = sqlx::query(
                "SELECT metadata FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'db.redis.mutated' \
                 ORDER BY chain_seq DESC LIMIT 1",
            )
            .bind(ws_a.as_uuid())
            .fetch_one(&mut *tx_raud)
            .await
            .unwrap();
            tx_raud.commit().await.unwrap();
            let rmeta: Value = redis_audit_row.try_get("metadata").unwrap();
            let rmeta_str = serde_json::to_string(&rmeta).unwrap();
            assert!(
                !rmeta_str.contains(secret_hval),
                "redis audit metadata MUST NEVER contain plaintext value: {rmeta_str}"
            );
            assert_eq!(rmeta["value_sha256"].as_str(), Some(hval_sha.as_str()));

            // Tampered `zadd` score ("99.9" instead of "10.5") -> 403!
            let zadd_target = format!("{node_a}:leaderboard");
            let zval_sha = sha256_hex(b"player:1");
            let zadd_payload = build_redis_mutate_approval_payload(
                node_a,
                Some(0),
                "leaderboard",
                RedisMutateAction::Zadd,
                Some(&zval_sha),
                None,
                &target_sha,
                None,
                None,
                None,
                Some("10.5"),
                None,
            );
            let zadd_aid = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&admin_jwt, &admin2_jwt),
                ACTION_REDIS_MUTATE,
                &zadd_target,
                zadd_payload,
            )
            .await;
            let su_z = mint_bound_step_up_token(&state, ws_a, user_c, ACTION_REDIS_MUTATE, &zadd_target).await;
            let (st_z, b_z) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate"),
                &user_c_jwt,
                ws_a,
                (Some(&su_z), Some(&zadd_aid)),
                Some(json!({
                    "connection_id": tiki_redis,
                    "key": "leaderboard",
                    "action": "zadd",
                    "score": "99.9",
                    "value": "player:1",
                })),
            )
            .await;
            assert_eq!(st_z, StatusCode::FORBIDDEN, "tampered zadd score must be 403: {b_z}");

            // Valid `xadd` returns `stream_entry_id`!
            let xadd_target = format!("{node_a}:stream:audit");
            let xval_sha = sha256_hex(br#"[["evt","ok"],["seq","1"]]"#);
            let xadd_payload = build_redis_mutate_approval_payload(
                node_a,
                Some(0),
                "stream:audit",
                RedisMutateAction::Xadd,
                Some(&xval_sha),
                None,
                &target_sha,
                None,
                None,
                None,
                None,
                Some("*"),
            );
            let xadd_aid = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&admin_jwt, &admin2_jwt),
                ACTION_REDIS_MUTATE,
                &xadd_target,
                xadd_payload,
            )
            .await;
            let su_x = mint_bound_step_up_token(&state, ws_a, user_c, ACTION_REDIS_MUTATE, &xadd_target).await;
            let (st_x, b_x) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate"),
                &user_c_jwt,
                ws_a,
                (Some(&su_x), Some(&xadd_aid)),
                Some(json!({
                    "connection_id": tiki_redis,
                    "key": "stream:audit",
                    "action": "xadd",
                    "stream_fields": [
                        { "field": "evt", "value": "ok" },
                        { "field": "seq", "value": "1" },
                    ],
                })),
            )
            .await;
            assert_eq!(st_x, StatusCode::OK, "valid User C xadd failed: {b_x}");
            assert_eq!(b_x["data"]["stream_entry_id"], "1700000000000-0");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || {
            teardown_lifo(
                mig.clone(),
                vec![ws_a, ws_b],
                vec![
                    admin,
                    admin2,
                    user_a,
                    user_b,
                    user_c,
                    user_ro_redis,
                    user_ro_pg,
                    admin_b,
                ],
            )
        },
    )
    .await;
}

// =============================================================================
// Class 3: Real Live PG16 EXPLAIN + 2-TX Lock Contention + Live Agent DbOpsService + 4-Eyes Race
// =============================================================================

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "k8sa_s83_{prefix}_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let canonical = std::fs::canonicalize(&path).unwrap_or(path);
        #[cfg(windows)]
        let canonical = {
            let s = canonical.to_string_lossy();
            if let Some(stripped) = s.strip_prefix("\\\\?\\") {
                PathBuf::from(stripped)
            } else {
                canonical
            }
        };
        Self(canonical)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> String {
    let rs = dir.join(format!("{name}.rs"));
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let out = dir.join(exe_name);
    std::fs::write(&rs, src).unwrap();
    let status = StdCommand::new("rustc")
        .arg("--edition=2021")
        .arg(&rs)
        .arg("-o")
        .arg(&out)
        .status()
        .expect("rustc must be available to compile test shim");
    assert!(status.success(), "rustc failed compiling {name}");
    out.to_string_lossy().into_owned()
}

fn format_csv_cell(raw: &str) -> String {
    if raw.contains(',') || raw.contains('"') || raw.contains('\n') || raw.contains('\r') {
        format!("\"{}\"", raw.replace('"', "\"\""))
    } else {
        raw.to_owned()
    }
}

#[tokio::test]
async fn stage8_m3_class3_real_pg16_explain_locks_agent_service_and_race() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws_a, admin, &format!("s83c3a1_{ws_a}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig,
                ws_a,
                admin2,
                &format!("s83c3a2_{ws_a}@test.local"),
                "admin",
            )
            .await?;

            // -----------------------------------------------------------------
            // 3A. Real Live PG16 EXPLAIN (analyze=false & analyze=true) + READ ONLY enforcement
            // -----------------------------------------------------------------
            for analyze in [false, true] {
                let mut conn = app.acquire().await.unwrap();
                sqlx::query("BEGIN READ ONLY")
                    .execute(&mut *conn)
                    .await
                    .unwrap();
                sqlx::query("SET LOCAL statement_timeout = '5000ms'")
                    .execute(&mut *conn)
                    .await
                    .unwrap();
                sqlx::query("SET LOCAL lock_timeout = '2000ms'")
                    .execute(&mut *conn)
                    .await
                    .unwrap();
                let sql = if analyze {
                    "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT count(*) FROM workspaces"
                } else {
                    "EXPLAIN (BUFFERS, FORMAT JSON) SELECT count(*) FROM workspaces"
                };
                let plan_val: Value = sqlx::query_scalar(sql)
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap();
                sqlx::query("ROLLBACK").execute(&mut *conn).await.unwrap();

                let raw_json = serde_json::to_string(&plan_val).unwrap();
                let (parsed_plan, planning_ms, exec_ms, total_cost) =
                    parse_pg_explain_json(&raw_json).unwrap();
                assert!(parsed_plan.is_array());
                assert!(total_cost.is_some(), "real PG16 plan must have Total Cost");
                if analyze {
                    assert!(
                        planning_ms.is_some(),
                        "EXPLAIN ANALYZE must report Planning Time"
                    );
                    assert!(
                        exec_ms.is_some(),
                        "EXPLAIN ANALYZE must report Execution Time"
                    );
                }
                let dto = DbExplainResult {
                    analyze,
                    planning_time_ms: planning_ms,
                    execution_time_ms: exec_ms,
                    total_cost,
                    plan_json: parsed_plan,
                    truncated: false,
                    duration_ms: 5,
                };
                assert!(dto.validate().is_ok());
            }

            // Prove real PG16 READ ONLY transaction rejects mutating EXPLAIN ANALYZE!
            {
                let mut conn = app.acquire().await.unwrap();
                sqlx::query("BEGIN READ ONLY")
                    .execute(&mut *conn)
                    .await
                    .unwrap();
                let mut_res = sqlx::query(
                    "EXPLAIN (ANALYZE, FORMAT JSON) DELETE FROM workspaces WHERE id = $1",
                )
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *conn)
                .await;
                assert!(
                    mut_res.is_err(),
                    "PG16 BEGIN READ ONLY must reject mutating EXPLAIN ANALYZE"
                );
                sqlx::query("ROLLBACK").execute(&mut *conn).await.unwrap();
            }

            // -----------------------------------------------------------------
            // 3B. Real Live PG16 2-TX Lock Contention + `build_pg_locks_sql` + `parse_pg_locks_csv`
            // -----------------------------------------------------------------
            let mut holder = app.acquire().await.unwrap();
            sqlx::query("BEGIN").execute(&mut *holder).await.unwrap();
            let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *holder)
                .await
                .unwrap();
            let locked_id: Uuid =
                sqlx::query_scalar("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
                    .bind(ws_a.as_uuid())
                    .fetch_one(&mut *holder)
                    .await
                    .unwrap();
            assert_eq!(locked_id, ws_a.as_uuid());

            // Spawn waiter on a second real PG16 connection that blocks on `holder_pid`!
            let waiter_pool = app.clone();
            let waiter_ws = ws_a.as_uuid();
            let (waiter_pid_tx, waiter_pid_rx) = tokio::sync::oneshot::channel::<i32>();
            let waiter_h = tokio::spawn(async move {
                let mut waiter = waiter_pool.acquire().await.unwrap();
                sqlx::query("BEGIN").execute(&mut *waiter).await.unwrap();
                let wpid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut *waiter)
                    .await
                    .unwrap();
                let _ = waiter_pid_tx.send(wpid);
                // This blocks until holder rolls back!
                let _ = sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
                    .bind(waiter_ws)
                    .fetch_optional(&mut *waiter)
                    .await;
                let _ = sqlx::query("ROLLBACK").execute(&mut *waiter).await;
            });
            let waiter_pid = waiter_pid_rx.await.unwrap();

            // Poll live PG16 using the exact `build_pg_locks_sql(true)` until the lock wait registers.
            let locks_sql = build_pg_locks_sql(true);
            let mut detected = false;
            for _ in 0..40 {
                let rows = sqlx::query(&locks_sql).fetch_all(&app).await.unwrap();
                let mut csv = String::from(
                    "pid,usename,datname,state,wait_event_type,wait_event,blocked_by,duration_ms,query,mode,locktype,granted,rel,cur,blk\n",
                );
                for r in &rows {
                    let pid: i32 = r.try_get(0).unwrap();
                    let usename: String = r.try_get(1).unwrap();
                    let datname: String = r.try_get(2).unwrap();
                    let state: String = r.try_get(3).unwrap();
                    let wt: String = r.try_get(4).unwrap();
                    let we: String = r.try_get(5).unwrap();
                    let bp: String = r.try_get(6).unwrap();
                    let dur: i64 = r.try_get(7).unwrap();
                    let q: String = r.try_get(8).unwrap();
                    let mode: String = r.try_get(9).unwrap();
                    let lt: String = r.try_get(10).unwrap();
                    let granted: bool = r.try_get(11).unwrap();
                    let rel: String = r.try_get(12).unwrap();
                    let cur: bool = r.try_get(13).unwrap();
                    let blk: bool = r.try_get(14).unwrap();
                    let cells = [
                        pid.to_string(),
                        usename,
                        datname,
                        state,
                        wt,
                        we,
                        bp,
                        dur.to_string(),
                        q,
                        mode,
                        lt,
                        if granted {
                            "t".to_owned()
                        } else {
                            "f".to_owned()
                        },
                        rel,
                        if cur { "t".to_owned() } else { "f".to_owned() },
                        if blk { "t".to_owned() } else { "f".to_owned() },
                    ];
                    csv.push_str(
                        &cells
                            .iter()
                            .map(|c| format_csv_cell(c))
                            .collect::<Vec<_>>()
                            .join(","),
                    );
                    csv.push('\n');
                }
                let (locks, waiting_count, roots, _trunc) =
                    parse_pg_locks_csv(&csv, |s| s.to_owned());
                if waiting_count >= 1
                    && roots.contains(&holder_pid)
                    && locks
                        .iter()
                        .any(|l| l.pid == waiter_pid && l.blocking_pids.contains(&holder_pid))
                {
                    assert!(
                        locks.iter().any(|l| l.pid == holder_pid && l.is_blocker),
                        "holder PID must be flagged is_blocker=true"
                    );
                    detected = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Always release holder lock immediately so waiter finishes cleanly!
            sqlx::query("ROLLBACK").execute(&mut *holder).await.unwrap();
            drop(holder);
            let _ = tokio::time::timeout(Duration::from_secs(5), waiter_h).await;
            assert!(
                detected,
                "live PG16 2-TX lock contention MUST be detected by build_pg_locks_sql + parse_pg_locks_csv"
            );

            // -----------------------------------------------------------------
            // 3C. Live `k8s-agent` `AgentDispatcher` -> `DbOpsService` end-to-end
            //     (6 Redis types, graceful NOPERM MEMORY USAGE, 16 verbs, INFO+SLOWLOG, EXPLAIN, LOCKS)
            // -----------------------------------------------------------------
            let tmp = TempDirGuard::new("db_studio");
            let dump_dir = tmp.path().join("dumps");
            std::fs::create_dir_all(&dump_dir).unwrap();
            let synth_secret_val = concat!("synth_xadd_", "payload_83c");
            let synth_slowlog_pw = concat!("synth_slowlog_", "auth_83c");

            let redis_shim_src = format!(
                r##"
use std::io::Read;
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    assert!(args.iter().any(|a| a == "--no-raw"), "must pass --no-raw");
    if args.iter().any(|a| a.eq_ignore_ascii_case("KEYS")) {{
        eprintln!("FORBIDDEN KEYS");
        std::process::exit(9);
    }}
    let joined = args.join(" ");
    // Pipe mode (XADD via sdssplitargs hex-escaped stdin — no command tokens after `-n <db>`)
    if !joined.contains(" -x ") && args.len() >= 3 && args[args.len() - 2] == "-n" {{
        let mut stdin_buf = String::new();
        std::io::stdin().read_to_string(&mut stdin_buf).unwrap();
        assert!(stdin_buf.contains("\"XADD\""), "expected XADD line, got {{stdin_buf}}");
        assert!(!stdin_buf.trim_end().contains('\n'), "stdin line must be single-line hex-escaped");
        println!("\"1700000000777-0\"");
        return;
    }}
    if joined.contains(" -x ") {{
        assert!(!joined.contains("{synth_secret_val}"), "secret value MUST NEVER appear in argv");
        let mut stdin_val = String::new();
        std::io::stdin().read_to_string(&mut stdin_val).unwrap();
        if joined.contains(" LSET ") || joined.contains(" SET ") || joined.contains(" SETEX ") {{
            println!("OK");
        }} else {{
            println!("(integer) 1");
        }}
        return;
    }}
    if joined.ends_with("TYPE k:str") {{ println!("string"); return; }}
    if joined.ends_with("TYPE k:bigstr") {{ println!("string"); return; }}
    if joined.ends_with("TYPE k:hash") {{ println!("hash"); return; }}
    if joined.ends_with("TYPE k:list") {{ println!("list"); return; }}
    if joined.ends_with("TYPE k:set") {{ println!("set"); return; }}
    if joined.ends_with("TYPE k:zset") {{ println!("zset"); return; }}
    if joined.ends_with("TYPE k:stream") {{ println!("stream"); return; }}
    if joined.contains("PTTL ") {{ println!("(integer) 45000"); return; }}
    if joined.contains("TTL ") {{ println!("(integer) 45"); return; }}
    if joined.contains("MEMORY USAGE k:stream") {{
        println!("(error) NOPERM this user has no permissions to run the 'memory|usage' command");
        return;
    }}
    if joined.contains("MEMORY USAGE ") {{ println!("(integer) 256"); return; }}
    if joined.ends_with("GETRANGE k:str 0 65536") {{ println!("\"hello\\nworld\""); return; }}
    if joined.ends_with("GETRANGE k:bigstr 0 65536") {{
        let big = "a".repeat(65_537);
        println!("\"{{big}}\"");
        return;
    }}
    if joined.ends_with("HLEN k:hash") {{ println!("(integer) 1"); return; }}
    if joined.contains("HSCAN k:hash ") {{ println!("1) \"0\"\n2) 1) \"f1\"\n   2) \"v1\""); return; }}
    if joined.ends_with("LLEN k:list") {{ println!("(integer) 2"); return; }}
    if joined.contains("LRANGE k:list ") {{ println!("1) \"item0\"\n2) \"item1\""); return; }}
    if joined.ends_with("SCARD k:set") {{ println!("(integer) 1"); return; }}
    if joined.contains("SSCAN k:set ") {{ println!("1) \"0\"\n2) 1) \"mem1\""); return; }}
    if joined.ends_with("ZCARD k:zset") {{ println!("(integer) 1"); return; }}
    if joined.contains("ZRANGE k:zset ") {{ println!("1) \"zmem\"\n2) \"42.5\""); return; }}
    if joined.ends_with("XLEN k:stream") {{ println!("(integer) 1"); return; }}
    if joined.contains("XRANGE k:stream ") || joined.contains("XREVRANGE k:stream ") {{
        println!("1) 1) \"1700000000001-0\"\n   2) 1) \"evt\"\n      2) \"paid\"");
        return;
    }}
    if joined.ends_with(" INFO") {{
        // Real `redis-cli --no-raw INFO` emits raw unquoted multiline text (`output_raw_strings = 1`)!
        print!(
            "# Server\r\nredis_version:8.0.1\r\nuptime_in_seconds:120\r\n\
             # Memory\r\nused_memory:4096\r\nused_memory_peak:8192\r\nused_memory_rss:12288\r\n\
             maxmemory:65536\r\nmem_fragmentation_ratio:1.50\r\n\
             # Clients\r\nconnected_clients:5\r\nblocked_clients:1\r\n\
             # Stats\r\ninstantaneous_ops_per_sec:42\r\nkeyspace_hits:99\r\nkeyspace_misses:1\r\n\
             evicted_keys:0\r\nexpired_keys:3\r\n\
             # Keyspace\r\ndb0:keys=6,expires=1,avg_ttl=1000\r\n"
        );
        return;
    }}
    if joined.contains("SLOWLOG GET ") {{
        println!(
            "1) 1) (integer) 7\n   2) (integer) 1700000000\n   3) (integer) 3333\n   4) 1) \"AUTH\"\n      2) \"default\"\n      3) \"{synth_slowlog_pw}\"\n   5) \"127.0.0.1:5000\"\n   6) \"cli\"\n\
             2) 1) (integer) 8\n   2) (integer) 1700000001\n   3) (integer) 1200\n   4) 1) \"CONFIG\"\n      2) \"SET\"\n      3) \"requirepass\"\n      4) \"{synth_slowlog_pw}\"\n   5) \"127.0.0.1:5001\"\n   6) \"adm\"\n\
             3) 1) (integer) 9\n   2) (integer) 1700000002\n   3) (integer) 1400\n   4) 1) \"ACL\"\n      2) \"SETUSER\"\n      3) \"ops\"\n      4) \"on\"\n      5) \">{synth_slowlog_pw}\"\n   5) \"127.0.0.1:5002\"\n   6) \"adm\"\n\
             4) 1) (integer) 10\n   2) (integer) 1700000003\n   3) (integer) 1600\n   4) 1) \"MIGRATE\"\n      2) \"10.0.0.5\"\n      3) \"6379\"\n      4) \"k1\"\n      5) \"0\"\n      6) \"5000\"\n      7) \"AUTH2\"\n      8) \"mig\"\n      9) \"{synth_slowlog_pw}\"\n   5) \"127.0.0.1:5003\"\n   6) \"adm\""
        );
        return;
    }}
    if joined.contains(" PERSIST ") || joined.contains(" HDEL ") || joined.contains(" XDEL ") || joined.contains(" DEL ") || joined.contains(" EXPIRE ") {{
        println!("(integer) 1");
        return;
    }}
    eprintln!("unhandled redis shim args: {{joined}}");
    std::process::exit(4);
}}
"##
            );
            let redis_bin = compile_rust_shim(tmp.path(), "redis_s83_shim", &redis_shim_src);

            let psql_shim_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let joined = args.join(" ");
    let pgopts = std::env::var("PGOPTIONS").unwrap_or_default();
    assert!(pgopts.contains("default_transaction_read_only=on"), "PGOPTIONS must enforce read-only");
    if joined.contains("BEGIN READ ONLY") && joined.contains("EXPLAIN (") && joined.contains("ROLLBACK") {
        println!("{}", "[{\"Plan\":{\"Node Type\":\"Result\",\"Total Cost\":0.01},\"Planning Time\":0.05,\"Execution Time\":0.09}]");
        return;
    }
    if joined.contains("pg_locks") && joined.contains("pg_blocking_pids") {
        println!("pid,usename,datname,state,wait_event_type,wait_event,blocked_by,duration_ms,query,mode,locktype,granted,rel,cur,blk");
        println!("902,app_user,appdb,active,Lock,transactionid,\"901\",500,\"UPDATE x SET a=1\",ShareLock,transactionid,f,public.x,f,f");
        println!("901,app_user,appdb,idle in transaction,,,\"\",900,\"BEGIN\",RowExclusiveLock,relation,t,public.x,f,t");
        return;
    }
    eprintln!("unhandled psql shim args: {joined}");
    std::process::exit(5);
}
"#;
            let psql_bin = compile_rust_shim(tmp.path(), "psql_s83_shim", psql_shim_src);

            let env_map: HashMap<String, String> = HashMap::from([
                (
                    "CONTROL_PLANE_URL".to_owned(),
                    "ws://127.0.0.1:8080/ws/agent".to_owned(),
                ),
                ("AGENT_HOSTNAME".to_owned(), "stage8-m3-node".to_owned()),
                (
                    "AGENT_AUTH_TOKEN".to_owned(),
                    format!(
                        "{}_{}_{}",
                        "k8sa",
                        Uuid::new_v4(),
                        concat!("synth_s83", "_fixture")
                    ),
                ),
                ("AGENT_ENABLE_DB_OPS".to_owned(), "true".to_owned()),
                ("AGENT_ALLOW_DB_MUTATIONS".to_owned(), "true".to_owned()),
                (
                    "AGENT_DB_OPS_DUMP_DIR".to_owned(),
                    dump_dir.to_string_lossy().into_owned(),
                ),
            ]);
            let cfg = AgentConfig::from_vars(env_map).unwrap();
            let disp = AgentDispatcher::from_config(&cfg)
                .with_db_ops_overrides(Some(psql_bin), None, Some(redis_bin), None, None)
                .with_db_ops_mutations_for_tests(true, None, None);

            let redis_target = DbTargetSpec {
                engine: DbEngine::Redis,
                access_mode: DbAccessMode::HostTcp,
                container_name: None,
                host: Some("127.0.0.1".to_owned()),
                port: Some(6379),
                database: None,
                redis_db: Some(0),
                tls_mode: DbTlsMode::Disable,
            };
            let pg_target = DbTargetSpec {
                engine: DbEngine::Postgres,
                access_mode: DbAccessMode::HostTcp,
                container_name: None,
                host: Some("127.0.0.1".to_owned()),
                port: Some(5432),
                database: Some("appdb".to_owned()),
                redis_db: None,
                tls_mode: DbTlsMode::Disable,
            };
            let (tx, _rx) = mpsc::channel(16);
            let streams = StreamRegistry::standalone();

            // 6 Redis structures + graceful NOPERM MEMORY USAGE on k:stream
            for (k, expected_type, expected_mem) in [
                ("k:str", RedisKeyType::String, Some(256)),
                ("k:hash", RedisKeyType::Hash, Some(256)),
                ("k:list", RedisKeyType::List, Some(256)),
                ("k:set", RedisKeyType::Set, Some(256)),
                ("k:zset", RedisKeyType::Zset, Some(256)),
                ("k:stream", RedisKeyType::Stream, None),
            ] {
                let resp = disp
                    .handle_command_with_context(
                        1,
                        AgentCommand::RedisGetKey(Box::new(RedisGetKeyRequest {
                            target: redis_target.clone(),
                            credentials: DbConnectionCredentials::default(),
                            key: k.to_owned(),
                            max_items: 50,
                            cursor: 0,
                            list_offset: 0,
                            field_pattern: None,
                            stream_start: None,
                            stream_end: None,
                            stream_reverse: false,
                            zset_use_scan: false,
                        })),
                        tx.clone(),
                        &streams,
                    )
                    .await;
                match resp {
                    AgentResponse::RedisKeyValue(res) => {
                        assert_eq!(res.key_type, expected_type);
                        assert_eq!(res.pttl_ms, Some(45_000));
                        assert_eq!(res.memory_bytes, expected_mem);
                        if expected_type == RedisKeyType::String {
                            assert_eq!(res.string_value.as_deref(), Some("hello\nworld"));
                        }
                        if expected_type == RedisKeyType::Stream {
                            assert_eq!(res.stream_entries.len(), 1);
                            assert_eq!(res.stream_entries[0].id, "1700000000001-0");
                        }
                    }
                    other => panic!("expected RedisKeyValue for {k}, got {other:?}"),
                }
            }

            // Server-bounded GETRANGE truncation check (`65_537` bytes -> truncated=true, 65_536 B returned)
            match disp
                .handle_command_with_context(
                    1,
                    AgentCommand::RedisGetKey(Box::new(RedisGetKeyRequest {
                        target: redis_target.clone(),
                        credentials: DbConnectionCredentials::default(),
                        key: "k:bigstr".to_owned(),
                        max_items: 50,
                        cursor: 0,
                        list_offset: 0,
                        field_pattern: None,
                        stream_start: None,
                        stream_end: None,
                        stream_reverse: false,
                        zset_use_scan: false,
                    })),
                    tx.clone(),
                    &streams,
                )
                .await
            {
                AgentResponse::RedisKeyValue(res) => {
                    assert_eq!(res.key_type, RedisKeyType::String);
                    assert!(res.truncated, "65_537 B GETRANGE reply must set truncated=true");
                    assert_eq!(res.string_value.as_deref().map(str::len), Some(65_536));
                }
                other => panic!("expected truncated RedisKeyValue for k:bigstr, got {other:?}"),
            }

            // All 16 Redis mutation verbs via live `DbOpsService`
            let sec = || Some(SecretString::from(synth_secret_val.to_owned()));
            let mut_cases: Vec<RedisMutateKeyRequest> = vec![
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Set, value: sec(), ttl_secs: Some(60), field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Delete, value: None, ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Expire, value: None, ttl_secs: Some(60), field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Persist, value: None, ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Hset, value: sec(), ttl_secs: None, field: Some("f".into()), index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Hdel, value: None, ttl_secs: None, field: Some("f".into()), index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Lpush, value: sec(), ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Rpush, value: sec(), ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Lset, value: sec(), ttl_secs: None, field: None, index: Some(0), count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Lrem, value: sec(), ttl_secs: None, field: None, index: None, count: Some(1), score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Sadd, value: sec(), ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Srem, value: sec(), ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Zadd, value: sec(), ttl_secs: None, field: None, index: None, count: None, score: Some("12.5".into()), stream_id: None, stream_fields: None },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k".into(), action: RedisMutateAction::Zrem, value: sec(), ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: None, stream_fields: None },
                RedisMutateKeyRequest {
                    target: redis_target.clone(),
                    credentials: DbConnectionCredentials::default(),
                    key: "k:stream".into(),
                    action: RedisMutateAction::Xadd,
                    value: None,
                    ttl_secs: None,
                    field: None,
                    index: None,
                    count: None,
                    score: None,
                    stream_id: Some("*".into()),
                    stream_fields: Some(vec![RedisStreamMutationField {
                        field: "msg".into(),
                        value: SecretString::from(format!("line1\n{synth_secret_val}")),
                    }]),
                },
                RedisMutateKeyRequest { target: redis_target.clone(), credentials: DbConnectionCredentials::default(), key: "k:stream".into(), action: RedisMutateAction::Xdel, value: None, ttl_secs: None, field: None, index: None, count: None, score: None, stream_id: Some("1700000000777-0".into()), stream_fields: None },
            ];
            let mut seen_actions = BTreeSet::new();
            for req in mut_cases {
                let act = req.action;
                let resp = disp
                    .handle_command_with_context(
                        2,
                        AgentCommand::RedisMutateKey(Box::new(req)),
                        tx.clone(),
                        &streams,
                    )
                    .await;
                match resp {
                    AgentResponse::RedisKeyMutated(res) => {
                        assert!(res.applied);
                        if act == RedisMutateAction::Xadd {
                            assert_eq!(res.stream_entry_id.as_deref(), Some("1700000000777-0"));
                        }
                        seen_actions.insert(format!("{act:?}"));
                    }
                    other => panic!("expected RedisKeyMutated for {act:?}, got {other:?}"),
                }
            }
            assert_eq!(seen_actions.len(), 16, "all 16 Redis mutation verbs must succeed");

            // Diagnostics + AUTH slowlog redaction via live `DbOpsService`
            match disp
                .handle_command_with_context(
                    3,
                    AgentCommand::RedisInspectDiagnostics(Box::new(
                        RedisInspectDiagnosticsRequest {
                            target: redis_target,
                            credentials: DbConnectionCredentials::default(),
                            slowlog_count: 32,
                        },
                    )),
                    tx.clone(),
                    &streams,
                )
                .await
            {
                AgentResponse::RedisDiagnostics(diag) => {
                    assert_eq!(diag.server_version, "8.0.1");
                    assert_eq!(diag.uptime_secs, 120);
                    assert_eq!(diag.used_memory_bytes, 4096);
                    assert_eq!(diag.used_memory_peak_bytes, 8192);
                    assert_eq!(diag.used_memory_rss_bytes, 12288);
                    assert_eq!(diag.maxmemory_bytes, 65536);
                    assert_eq!(diag.mem_fragmentation_ratio.as_deref(), Some("1.50"));
                    assert_eq!(diag.connected_clients, 5);
                    assert_eq!(diag.blocked_clients, 1);
                    assert_eq!(diag.instantaneous_ops_per_sec, 42);
                    assert_eq!(diag.keyspace_hits, 99);
                    assert_eq!(diag.keyspace_misses, 1);
                    assert_eq!(diag.expired_keys, 3);
                    assert_eq!(diag.total_keys, 6);
                    assert_eq!(diag.slowlog_entries.len(), 4);
                    for entry in &diag.slowlog_entries {
                        assert!(
                            !entry.command_preview.contains(synth_slowlog_pw),
                            "slowlog leaked credential: {}",
                            entry.command_preview
                        );
                        assert!(entry.command_preview.contains("[REDACTED]"));
                    }
                    assert_eq!(
                        diag.slowlog_entries[1].command_preview,
                        "CONFIG SET requirepass [REDACTED]"
                    );
                    assert_eq!(
                        diag.slowlog_entries[2].command_preview,
                        "ACL SETUSER ops [REDACTED] [REDACTED]"
                    );
                    assert_eq!(
                        diag.slowlog_entries[3].command_preview,
                        "MIGRATE 10.0.0.5 6379 k1 0 5000 AUTH2 [REDACTED] [REDACTED]"
                    );
                }
                other => panic!("expected RedisDiagnostics, got {other:?}"),
            }

            // DbExplain & DbInspectLocks via live `DbOpsService`
            match disp
                .handle_command_with_context(
                    4,
                    AgentCommand::DbExplain(Box::new(DbExplainRequest {
                        target: pg_target.clone(),
                        credentials: DbConnectionCredentials::default(),
                        sql: "SELECT 1".to_owned(),
                        analyze: true,
                        timeout_ms: Some(3000),
                    })),
                    tx.clone(),
                    &streams,
                )
                .await
            {
                AgentResponse::DbExplainResult(res) => {
                    assert!(res.analyze);
                    assert_eq!(res.execution_time_ms, Some(0.09));
                }
                other => panic!("expected DbExplainResult, got {other:?}"),
            }
            match disp
                .handle_command_with_context(
                    5,
                    AgentCommand::DbInspectLocks(Box::new(DbInspectLocksRequest {
                        target: pg_target,
                        credentials: DbConnectionCredentials::default(),
                        only_blocking: true,
                    })),
                    tx,
                    &streams,
                )
                .await
            {
                AgentResponse::DbLocksResult(res) => {
                    assert_eq!(res.waiting_count, 1);
                    assert_eq!(res.blocking_root_pids, vec![901]);
                }
                other => panic!("expected DbLocksResult, got {other:?}"),
            }

            // -----------------------------------------------------------------
            // 3D. Parallel Dual-Task Concurrent 4-Eyes Single-Use Race (`hset`) -> Strictly 1 Winner!
            // -----------------------------------------------------------------
            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws_a, admin).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws_a, admin2).await;
            let (node_a, tok_a) =
                create_test_node(&app, ws_a, "s83-race-node", RuntimeKind::Docker, true)
                    .await
                    .unwrap();
            let (race_redis, race_spec) = seed_db_connection(
                &app,
                ws_a,
                node_a,
                "race-redis",
                DbEngine::Redis,
                "redis-race",
                "0",
            )
            .await;

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let race_peer_state = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_a,
                None,
                race_peer_state,
                shutdown.clone(),
            )
            .await;
            let client = Client::new();
            wait_node_online(&client, &base, &admin_jwt, ws_a, node_a).await;

            let race_target_sha = compute_db_target_sha256(node_a, &race_spec);
            let race_val_sha = sha256_hex(b"race_val");
            let race_target = format!("{node_a}:race:hash");
            let race_payload = build_redis_mutate_approval_payload(
                node_a,
                Some(0),
                "race:hash",
                RedisMutateAction::Hset,
                Some(&race_val_sha),
                None,
                &race_target_sha,
                Some("winner"),
                None,
                None,
                None,
                None,
            );
            let race_aid = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&admin_jwt, &admin2_jwt),
                ACTION_REDIS_MUTATE,
                &race_target,
                race_payload,
            )
            .await;

            // Give each racing task its own single-use Step-Up token so they race purely on the 4-Eyes approval row!
            let su_1 = mint_bound_step_up_token(&state, ws_a, admin, ACTION_REDIS_MUTATE, &race_target).await;
            let su_2 = mint_bound_step_up_token(&state, ws_a, admin, ACTION_REDIS_MUTATE, &race_target).await;
            let barrier = Arc::new(Barrier::new(2));
            let mut tasks = Vec::new();
            for su in [su_1, su_2] {
                let c = client.clone();
                let url = format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate");
                let jwt = admin_jwt.clone();
                let aid = race_aid.clone();
                let bar = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    bar.wait().await;
                    let (st, _body) = send_json_gov(
                        &c,
                        Method::POST,
                        &url,
                        &jwt,
                        ws_a,
                        (Some(&su), Some(&aid)),
                        Some(json!({
                            "connection_id": race_redis,
                            "key": "race:hash",
                            "action": "hset",
                            "field": "winner",
                            "value": "race_val",
                        })),
                    )
                    .await;
                    st
                }));
            }
            let mut statuses = Vec::new();
            for t in tasks {
                statuses.push(t.await.unwrap());
            }
            let ok_count = statuses.iter().filter(|&&s| s == StatusCode::OK).count();
            let err_count = statuses
                .iter()
                .filter(|&&s| s == StatusCode::FORBIDDEN || s == StatusCode::CONFLICT)
                .count();
            assert_eq!(ok_count, 1, "concurrent 4-Eyes race must have strictly 1 winner: {statuses:?}");
            assert_eq!(err_count, 1, "concurrent 4-Eyes loser must fail closed: {statuses:?}");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws_a], vec![admin, admin2]),
    )
    .await;
}
