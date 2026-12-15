//! Wire-only secret passthrough serializers for Quick DB Ops RPC commands (encrypted WSS frames only).

#![forbid(unsafe_code)]

use secrecy::ExposeSecret;
use serde::{Serialize, Serializer};
use uuid::Uuid;

use super::{
    DbConnectionCredentials, DbDumpDestination, DbDumpPrepareRequest, DbInspectRequest,
    DbQueryRequest, DbTargetSpec, RedisReadOnlyCommand,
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

pub(crate) fn serialize_wire_db_inspect<S: Serializer>(
    r: &DbInspectRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
    }
    Wire {
        kind: "db_inspect",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_query<S: Serializer>(
    r: &DbQueryRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        target: &'a DbTargetSpec,
        credentials: WireDbCreds<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sql: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        redis_command: Option<RedisReadOnlyCommand>,
        redis_args: &'a [String],
    }
    Wire {
        kind: "db_query",
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        sql: r.sql.as_deref(),
        redis_command: r.redis_command,
        redis_args: &r.redis_args,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_db_dump_prepare<S: Serializer>(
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
        kind: "db_dump_prepare",
        dump_id: r.dump_id,
        target: &r.target,
        credentials: WireDbCreds::from(&r.credentials),
        destination: r.destination,
        s3_uri: r.s3_uri.as_deref(),
        timeout_secs: r.timeout_secs,
    }
    .serialize(serializer)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::db_ops::{DbAccessMode, DbEngine, DbTlsMode};
    use crate::tunnel::{AgentCommand, RpcRequest, TunnelFrame};
    use secrecy::SecretString;

    #[test]
    fn wire_cmd_roundtrip_and_redaction_protect_db_password() {
        let pw = format!("{}_{}", concat!("synth_db", "_pass"), "774411");
        let cmd = AgentCommand::DbQuery(Box::new(DbQueryRequest {
            target: DbTargetSpec {
                engine: DbEngine::Postgres,
                access_mode: DbAccessMode::DockerContainer,
                container_name: Some("pg-primary".to_owned()),
                host: None,
                port: Some(5432),
                database: Some("appdb".to_owned()),
                redis_db: None,
                tls_mode: DbTlsMode::Prefer,
            },
            credentials: DbConnectionCredentials {
                username: Some("readonly_user".to_owned()),
                password: Some(SecretString::from(pw.clone())),
            },
            sql: Some("SELECT 1".to_owned()),
            redis_command: None,
            redis_args: Vec::new(),
        }));
        let plain_json = serde_json::to_string(&cmd).unwrap();
        let dbg_str = format!("{cmd:?}");
        assert!(!plain_json.contains(&pw));
        assert!(!dbg_str.contains(&pw));
        assert!(plain_json.contains("[REDACTED]"));

        let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        })
        .unwrap();
        let decoded = frame.decode_rpc_request().unwrap();
        match decoded.cmd {
            AgentCommand::DbQuery(req) => {
                assert_eq!(req.credentials.password.unwrap().expose_secret(), pw);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Roundtrip + redaction for DbInspect
        let target = DbTargetSpec {
            engine: DbEngine::Postgres,
            access_mode: DbAccessMode::DockerContainer,
            container_name: Some("pg-primary".to_owned()),
            host: None,
            port: Some(5432),
            database: Some("appdb".to_owned()),
            redis_db: None,
            tls_mode: DbTlsMode::Prefer,
        };
        let insp_cmd = AgentCommand::DbInspect(Box::new(DbInspectRequest {
            target: target.clone(),
            credentials: DbConnectionCredentials {
                username: Some("readonly_user".to_owned()),
                password: Some(SecretString::from(pw.clone())),
            },
        }));
        assert!(!serde_json::to_string(&insp_cmd).unwrap().contains(&pw));
        assert!(!format!("{insp_cmd:?}").contains(&pw));
        let insp_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd: insp_cmd,
            auth: None,
        })
        .unwrap();
        match insp_frame.decode_rpc_request().unwrap().cmd {
            AgentCommand::DbInspect(req) => {
                assert_eq!(req.credentials.password.unwrap().expose_secret(), pw);
            }
            other => panic!("unexpected inspect command: {other:?}"),
        }

        // Roundtrip + redaction for DbDumpPrepare
        let dump_cmd = AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
            dump_id: Uuid::new_v4(),
            target,
            credentials: DbConnectionCredentials {
                username: Some("readonly_user".to_owned()),
                password: Some(SecretString::from(pw.clone())),
            },
            destination: crate::db_ops::DbDumpDestination::Download,
            s3_uri: None,
            timeout_secs: Some(60),
        }));
        assert!(!serde_json::to_string(&dump_cmd).unwrap().contains(&pw));
        assert!(!format!("{dump_cmd:?}").contains(&pw));
        let dump_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd: dump_cmd,
            auth: None,
        })
        .unwrap();
        match dump_frame.decode_rpc_request().unwrap().cmd {
            AgentCommand::DbDumpPrepare(req) => {
                assert_eq!(req.credentials.password.unwrap().expose_secret(), pw);
            }
            other => panic!("unexpected dump command: {other:?}"),
        }
    }
}
