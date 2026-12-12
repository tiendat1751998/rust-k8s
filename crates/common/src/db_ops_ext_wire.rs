//! Wire-only secret passthrough serializers for interactive DB & Redis Studio RPC commands (encrypted WSS frames only).

#![forbid(unsafe_code)]

use secrecy::ExposeSecret;
use serde::{Serialize, Serializer};
use uuid::Uuid;

use crate::db_ops::{
    DbConnectionCredentials, DbDumpDestination, DbDumpPrepareRequest, DbTargetSpec,
};
use crate::db_ops_ext::{
    DbExplainRequest, DbInspectLocksRequest, DbInspectTableRequest, DbListActivityRequest,
    DbListTablesRequest, DbRestoreBeginRequest, DbSignalSessionRequest, PgSessionSignalKind,
    RedisBrowseKeysRequest, RedisGetKeyRequest, RedisInspectDiagnosticsRequest, RedisMutateAction,
    RedisMutateKeyRequest,
};

#[derive(Serialize)]
struct WireDbCreds<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

impl<'a> From<&'a DbConnectionCredentials> for WireDbCreds<'a> {
    fn from(c: &'a DbConnectionCredentials) -> Self {
        Self {
            username: c.username.as_deref(),
            password: c.password.as_ref().map(ExposeSecret::expose_secret),
        }
    }
}

#[derive(Serialize)]
struct WireRedisStreamMutationField<'a> {
    field: &'a str,
    value: &'a str,
}

pub(crate) fn serialize_wire_db_list_tables<S: Serializer>(
    r: &DbListTablesRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        search: Option<&'a str>,
    }
    Wire {
        kind: "db_list_tables",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        schema: r.schema.as_deref(),
        search: r.search.as_deref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_inspect_table<S: Serializer>(
    r: &DbInspectTableRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        schema: &'a str,
        table: &'a str,
        preview_limit: u16,
        preview_offset: u32,
    }
    Wire {
        kind: "db_inspect_table",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        schema: &r.schema,
        table: &r.table,
        preview_limit: r.preview_limit,
        preview_offset: r.preview_offset,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_list_activity<S: Serializer>(
    r: &DbListActivityRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        include_idle: bool,
    }
    Wire {
        kind: "db_list_activity",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        include_idle: r.include_idle,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_signal_session<S: Serializer>(
    r: &DbSignalSessionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        pid: i32,
        signal: PgSessionSignalKind,
    }
    Wire {
        kind: "db_signal_session",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        pid: r.pid,
        signal: r.signal,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_explain<S: Serializer>(
    r: &DbExplainRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        sql: &'a str,
        analyze: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    }
    Wire {
        kind: "db_explain",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        sql: &r.sql,
        analyze: r.analyze,
        timeout_ms: r.timeout_ms,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_inspect_locks<S: Serializer>(
    r: &DbInspectLocksRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        only_blocking: bool,
    }
    Wire {
        kind: "db_inspect_locks",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        only_blocking: r.only_blocking,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_stream_db_dump<S: Serializer>(
    r: &DbDumpPrepareRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        dump_id: Uuid,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        destination: DbDumpDestination,
        #[serde(skip_serializing_if = "Option::is_none")]
        s3_uri: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
    }
    Wire {
        kind: "stream_db_dump",
        dump_id: r.dump_id,
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        destination: r.destination,
        s3_uri: r.s3_uri.as_deref(),
        timeout_secs: r.timeout_secs,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_restore_begin<S: Serializer>(
    r: &DbRestoreBeginRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        restore_id: Uuid,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        total_compressed_bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<&'a str>,
    }
    Wire {
        kind: "db_restore_begin",
        restore_id: r.restore_id,
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        total_compressed_bytes: r.total_compressed_bytes,
        expected_sha256: r.expected_sha256.as_deref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_browse_keys<S: Serializer>(
    r: &RedisBrowseKeysRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        cursor: u64,
        pattern: &'a str,
        count: u16,
    }
    Wire {
        kind: "redis_browse_keys",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        cursor: r.cursor,
        pattern: &r.pattern,
        count: r.count,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_get_key<S: Serializer>(
    r: &RedisGetKeyRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        key: &'a str,
        max_items: u16,
        cursor: u64,
        list_offset: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        field_pattern: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_start: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_end: Option<&'a str>,
        stream_reverse: bool,
        zset_use_scan: bool,
    }
    Wire {
        kind: "redis_get_key",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        key: &r.key,
        max_items: r.max_items,
        cursor: r.cursor,
        list_offset: r.list_offset,
        field_pattern: r.field_pattern.as_deref(),
        stream_start: r.stream_start.as_deref(),
        stream_end: r.stream_end.as_deref(),
        stream_reverse: r.stream_reverse,
        zset_use_scan: r.zset_use_scan,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_mutate_key<S: Serializer>(
    r: &RedisMutateKeyRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        key: &'a str,
        action: RedisMutateAction,
        #[serde(skip_serializing_if = "Option::is_none")]
        value: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        field: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        index: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        count: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        score: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stream_fields: Option<Vec<WireRedisStreamMutationField<'a>>>,
    }
    let wire_stream_fields = r.stream_fields.as_ref().map(|entries| {
        entries
            .iter()
            .map(|e| WireRedisStreamMutationField {
                field: &e.field,
                value: e.value.expose_secret(),
            })
            .collect()
    });
    Wire {
        kind: "redis_mutate_key",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        key: &r.key,
        action: r.action,
        value: r.value.as_ref().map(ExposeSecret::expose_secret),
        ttl_secs: r.ttl_secs,
        field: r.field.as_deref(),
        index: r.index,
        count: r.count,
        score: r.score.as_deref(),
        stream_id: r.stream_id.as_deref(),
        stream_fields: wire_stream_fields,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_redis_inspect_diagnostics<S: Serializer>(
    r: &RedisInspectDiagnosticsRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        slowlog_count: u16,
    }
    Wire {
        kind: "redis_inspect_diagnostics",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        slowlog_count: r.slowlog_count,
    }
    .serialize(serializer)
}
