//! PostgreSQL HA, PostgreSQL 16 workbench, and Redis 8 browser/mutation RPC dispatch.

#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;

use common::AgentCommand;

#[cfg(any(test, feature = "test-support"))]
use crate::backup::s3_writer::S3WriterConfig;

use super::{AgentDispatcher, DispatchOutcome};

impl AgentDispatcher {
    /// Overrides CLI binaries, staged dump TTL, and S3 writer used by [`DbOpsService`](crate::db_ops::DbOpsService) in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_db_ops_overrides(
        mut self,
        psql_bin: Option<String>,
        pg_dump_bin: Option<String>,
        redis_bin: Option<String>,
        staged_ttl: Option<Duration>,
        s3_writer: Option<S3WriterConfig>,
    ) -> Self {
        self.db_ops
            .set_bin_overrides(psql_bin, pg_dump_bin, redis_bin);
        if let Some(ttl) = staged_ttl {
            self.db_ops.set_staged_ttl_for_tests(ttl);
        }
        if s3_writer.is_some() {
            self.db_ops.set_s3_writer_for_tests(s3_writer);
        }
        self
    }

    /// Explicitly evicts expired staged DB dump files (for deterministic TTL cleanup tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_expired_db_dumps(&self) {
        self.db_ops.evict_expired_dumps();
    }

    /// Configures `AGENT_ALLOW_DB_MUTATIONS`, restore TTL, and `env:<KEY>` overrides on [`DbOpsService`](crate::db_ops::DbOpsService) in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_db_ops_mutations_for_tests(
        mut self,
        allow_mutations: bool,
        restore_ttl: Option<Duration>,
        secret_overrides: Option<std::collections::HashMap<String, secrecy::SecretString>>,
    ) -> Self {
        self.db_ops.set_allow_mutations_for_tests(allow_mutations);
        if let Some(ttl) = restore_ttl {
            self.db_ops.set_restore_ttl_for_tests(ttl);
        }
        if let Some(map) = secret_overrides {
            self.db_ops.set_secret_overrides_for_tests(map);
        }
        self
    }

    /// Explicitly evicts expired staged DB restore files (for deterministic TTL cleanup tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_expired_db_restores(&self) {
        self.db_ops.evict_expired_restores();
    }

    pub(super) async fn try_dispatch_db_ops(&self, cmd: AgentCommand) -> DispatchOutcome {
        let resp = match cmd {
            AgentCommand::InspectPgReplication(req) => {
                #[cfg(any(test, feature = "test-support"))]
                if self.psql_override.is_some()
                    || !self.backup_cfg.secret_overrides.is_empty()
                    || self.backup_cfg.secrets_env_path.is_some()
                {
                    return DispatchOutcome::handled(
                        crate::pg_ha::inspect_pg_replication_with_options(
                            req,
                            self.backup_cfg.secrets_env_path.as_deref(),
                            Some(&self.backup_cfg.secret_overrides),
                            self.psql_override.as_deref(),
                            None,
                        )
                        .await,
                    );
                }
                #[cfg(not(any(test, feature = "test-support")))]
                if let Some(secrets_path) = self.backup_cfg.secrets_env_path.as_deref() {
                    return DispatchOutcome::handled(
                        crate::pg_ha::inspect_pg_replication_with_secrets_path(
                            req,
                            Some(secrets_path),
                        )
                        .await,
                    );
                }
                crate::pg_ha::inspect_pg_replication(req).await
            }
            AgentCommand::PromotePgStandby(req) => {
                #[cfg(any(test, feature = "test-support"))]
                if self.psql_override.is_some()
                    || !self.backup_cfg.secret_overrides.is_empty()
                    || self.backup_cfg.secrets_env_path.is_some()
                {
                    return DispatchOutcome::handled(
                        crate::pg_ha::promote_pg_standby_with_options(
                            req,
                            self.backup_cfg.secrets_env_path.as_deref(),
                            Some(&self.backup_cfg.secret_overrides),
                            self.psql_override.as_deref(),
                            None,
                        )
                        .await,
                    );
                }
                #[cfg(not(any(test, feature = "test-support")))]
                if let Some(secrets_path) = self.backup_cfg.secrets_env_path.as_deref() {
                    return DispatchOutcome::handled(
                        crate::pg_ha::promote_pg_standby_with_secrets_path(req, Some(secrets_path))
                            .await,
                    );
                }
                crate::pg_ha::promote_pg_standby(req).await
            }
            AgentCommand::DbInspect(req) => self.db_ops.inspect(*req).await,
            AgentCommand::DbQuery(req) => self.db_ops.query(*req).await,
            AgentCommand::DbDumpPrepare(req) => self.db_ops.dump_prepare(*req).await,
            AgentCommand::DbDumpReadChunk(req) => self.db_ops.dump_read_chunk(req).await,
            AgentCommand::DbDumpAbort { dump_id } => self.db_ops.dump_abort(dump_id),
            AgentCommand::DbListTables(req) => self.db_ops.list_tables(*req).await,
            AgentCommand::DbInspectTable(req) => self.db_ops.inspect_table(*req).await,
            AgentCommand::DbListActivity(req) => self.db_ops.list_activity(*req).await,
            AgentCommand::DbSignalSession(req) => self.db_ops.signal_session(*req).await,
            AgentCommand::DbRestoreBegin(req) => self.db_ops.restore_begin(*req).await,
            AgentCommand::DbRestoreChunk(req) => self.db_ops.restore_chunk(req).await,
            AgentCommand::DbRestoreCommit(req) => self.db_ops.restore_commit(req).await,
            AgentCommand::DbRestoreAbort(req) => self.db_ops.restore_abort(req),
            AgentCommand::RedisBrowseKeys(req) => self.db_ops.browse_redis_keys(*req).await,
            AgentCommand::RedisGetKey(req) => self.db_ops.get_redis_key(*req).await,
            AgentCommand::RedisMutateKey(req) => self.db_ops.mutate_redis_key(*req).await,
            AgentCommand::RedisInspectDiagnostics(req) => {
                self.db_ops.inspect_redis_diagnostics(*req).await
            }
            AgentCommand::DbExplain(req) => self.db_ops.explain_query(*req).await,
            AgentCommand::DbInspectLocks(req) => self.db_ops.inspect_locks(*req).await,
            other => return DispatchOutcome::unhandled(other),
        };
        DispatchOutcome::handled(resp)
    }
}
