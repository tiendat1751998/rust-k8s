//! Stage 5 M5 Pillar B — Quick PostgreSQL & Redis DB Ops service facade and SSRF/CIDR target guard.

pub mod dump_stream;
pub mod pg_inspector;
pub mod pg_parse;
pub mod postgres;
pub mod redis;
pub mod redis_browser;
pub mod restore;
pub mod sql_guard;
pub mod staging;
pub mod transport;

#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    AgentResponse, DbAccessMode, DbConnectionCredentials, DbDumpDestination, DbDumpPrepareRequest,
    DbDumpReadChunkRequest, DbEngine, DbInspectRequest, DbInspectTableRequest,
    DbListActivityRequest, DbListTablesRequest, DbQueryOutput, DbQueryRequest,
    DbRestoreAbortRequest, DbRestoreBeginRequest, DbRestoreChunkRequest, DbRestoreCommitRequest,
    DbSignalSessionRequest, DbTargetSpec, ErrorCode, InStreamRedactor, IpCidr,
    MAX_DB_OPS_RESPONSE_FRAME_BYTES, RedisBrowseKeysRequest, RedisGetKeyRequest,
    RedisMutateKeyRequest, SecretRefName,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::backup::aws_creds::AwsCredentialProvider;
use crate::backup::resolve_agent_secret;
use crate::backup::s3_writer::{S3WriteOnlyClient, S3WriterConfig};
use crate::config::AgentConfig;
use crate::config::db_ops::{
    DB_DUMP_STAGED_TTL, DB_OPS_DNS_TIMEOUT, DEFAULT_PG_PORT, DEFAULT_REDIS_PORT, DbOpsConfig,
};
use crate::docker_ops::{DockerOps, truncate_utf8_bytes};
use crate::process_guard::StreamEmitter;

use restore::StagedRestoreManager;
use staging::StagedDumpManager;

const MIN_SCRUB_LEN: usize = 4;

/// Bounded, fail-closed PostgreSQL & Redis quick inspection, read-only query, workbench, and streaming dump/restore engine.
#[derive(Clone)]
pub struct DbOpsService {
    pub(crate) cfg: DbOpsConfig,
    pub(crate) docker: DockerOps,
    pub(crate) docker_sock_path: PathBuf,
    secrets_env_path: Option<PathBuf>,
    #[cfg(any(test, feature = "test-support"))]
    secret_overrides: Option<Arc<HashMap<String, SecretString>>>,
    s3_writer: Option<S3WriterConfig>,
    aws_creds: Option<Arc<AwsCredentialProvider>>,
    pub(crate) db_ops_sem: Arc<Semaphore>,
    staged: Arc<StagedDumpManager>,
    pub(crate) restores: Arc<StagedRestoreManager>,
}

impl DbOpsService {
    pub fn from_agent_config(
        config: &AgentConfig,
        docker: DockerOps,
        aws_creds: Option<Arc<AwsCredentialProvider>>,
    ) -> Self {
        let max_conc = config.db_ops.max_concurrency.max(1);
        Self {
            cfg: config.db_ops.clone(),
            docker,
            docker_sock_path: config.docker_sock_path.clone(),
            secrets_env_path: config.secrets_env_path.clone(),
            #[cfg(any(test, feature = "test-support"))]
            secret_overrides: None,
            s3_writer: config.s3_writer.clone(),
            aws_creds,
            db_ops_sem: Arc::new(Semaphore::new(max_conc)),
            staged: Arc::new(StagedDumpManager::new(DB_DUMP_STAGED_TTL)),
            restores: Arc::new(StagedRestoreManager::default_ttl()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn mutations_allowed(&self) -> bool {
        self.cfg.enabled && self.cfg.allow_mutations
    }

    pub(crate) fn require_mutations_enabled(&self) -> Result<(), Box<AgentResponse>> {
        if !self.cfg.enabled {
            return Err(Box::new(disabled_error()));
        }
        if !self.cfg.allow_mutations {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: "database mutations are disabled (AGENT_ALLOW_DB_MUTATIONS is false)"
                    .to_owned(),
            }));
        }
        Ok(())
    }

    /// Resolves `env:<KEY>` password references strictly in agent memory (checking `secrets.env` `0600`),
    /// passing direct passwords through untouched.
    pub(crate) fn resolve_credentials(
        &self,
        raw: &DbConnectionCredentials,
    ) -> Result<DbConnectionCredentials, Box<AgentResponse>> {
        let Some(ref pw) = raw.password else {
            return Ok(raw.clone());
        };
        let pw_str = pw.expose_secret();
        if !pw_str.starts_with("env:") {
            return Ok(raw.clone());
        }
        let secret_ref = SecretRefName::parse(pw_str).map_err(|err| {
            Box::new(AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            })
        })?;
        #[cfg(any(test, feature = "test-support"))]
        let overrides = self.secret_overrides.as_deref();
        #[cfg(not(any(test, feature = "test-support")))]
        let overrides = None;

        let resolved =
            resolve_agent_secret(&secret_ref, self.secrets_env_path.as_deref(), overrides)
                .map_err(|err| {
                    Box::new(AgentResponse::Error {
                        code: err.error_code(),
                        message: err.to_string(),
                    })
                })?;
        Ok(DbConnectionCredentials {
            username: raw.username.clone(),
            password: Some(SecretString::from(resolved.as_str().to_owned())),
        })
    }

    /// Unlinks every active staged `.gz` dump & restore file immediately (invoked on tunnel disconnect).
    pub fn abort_all_staged_dumps(&self) {
        self.staged.abort_all();
        self.restores.abort_all();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_bin_overrides(
        &mut self,
        psql: Option<String>,
        pg_dump: Option<String>,
        redis: Option<String>,
    ) {
        self.cfg.psql_bin_override = psql;
        self.cfg.pg_dump_bin_override = pg_dump;
        self.cfg.redis_bin_override = redis;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_allow_mutations_for_tests(&mut self, allow: bool) {
        self.cfg.allow_mutations = allow;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_secret_overrides_for_tests(&mut self, overrides: HashMap<String, SecretString>) {
        self.secret_overrides = Some(Arc::new(overrides));
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_restore_ttl_for_tests(&mut self, ttl: Duration) {
        self.restores = Arc::new(StagedRestoreManager::new(ttl));
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_expired_restores(&self) {
        self.restores.evict_expired();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_staged_ttl_for_tests(&mut self, ttl: Duration) {
        self.staged = Arc::new(StagedDumpManager::new(ttl));
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_s3_writer_for_tests(&mut self, s3: Option<S3WriterConfig>) {
        self.s3_writer = s3;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn evict_expired_dumps(&self) {
        self.staged.evict_expired();
    }

    pub async fn inspect(&self, req: DbInspectRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        match req.target.engine {
            DbEngine::Postgres => postgres::inspect_postgres(&ctx).await,
            DbEngine::Redis => redis::inspect_redis(&ctx).await,
        }
    }

    pub async fn query(&self, req: DbQueryRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        match req.target.engine {
            DbEngine::Postgres => {
                postgres::query_postgres(&ctx, req.sql.as_deref().unwrap_or("")).await
            }
            DbEngine::Redis => {
                let Some(cmd) = req.redis_command else {
                    return AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: "missing redis_command".to_owned(),
                    };
                };
                redis::query_redis(&ctx, cmd, &req.redis_args).await
            }
        }
    }

    pub async fn dump_prepare(&self, req: DbDumpPrepareRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        if req.destination == DbDumpDestination::S3 && self.build_s3_client().is_err() {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "S3 dump requested but agent S3 writer credentials are not configured"
                    .to_owned(),
            };
        }
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let slot = match self.staged.reserve_slot(req.dump_id) {
            Ok(s) => s,
            Err(resp) => return *resp,
        };
        let timeout = match req.timeout_secs {
            Some(s) => Duration::from_secs(u64::from(s)).min(self.cfg.dump_timeout),
            None => self.cfg.dump_timeout,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        match req.target.engine {
            DbEngine::Postgres => postgres::dump_postgres(&ctx, &req, timeout, slot).await,
            DbEngine::Redis => redis::dump_redis(&ctx, &req, timeout, slot).await,
        }
    }

    pub async fn list_tables(&self, req: DbListTablesRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        pg_inspector::list_tables(&ctx, &req).await
    }

    pub async fn inspect_table(&self, req: DbInspectTableRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        pg_inspector::inspect_table(&ctx, &req).await
    }

    pub async fn list_activity(&self, req: DbListActivityRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        pg_inspector::list_activity(&ctx, &req).await
    }

    pub async fn signal_session(&self, req: DbSignalSessionRequest) -> AgentResponse {
        if let Err(resp) = self.require_mutations_enabled() {
            return *resp;
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        pg_inspector::signal_session(&ctx, &req).await
    }

    pub async fn stream_dump(
        self,
        req: DbDumpPrepareRequest,
        emitter: StreamEmitter,
        cancel: CancellationToken,
    ) {
        dump_stream::stream_pg_dump(self, req, emitter, cancel).await;
    }

    pub async fn restore_begin(&self, req: DbRestoreBeginRequest) -> AgentResponse {
        restore::restore_begin(self, req).await
    }

    pub async fn restore_chunk(&self, req: DbRestoreChunkRequest) -> AgentResponse {
        restore::restore_chunk(self, req).await
    }

    pub async fn restore_commit(&self, req: DbRestoreCommitRequest) -> AgentResponse {
        restore::restore_commit(self, req).await
    }

    pub fn restore_abort(&self, req: DbRestoreAbortRequest) -> AgentResponse {
        restore::restore_abort(self, req)
    }

    pub async fn browse_redis_keys(&self, req: RedisBrowseKeysRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        redis_browser::browse_keys(&ctx, &req).await
    }

    pub async fn get_redis_key(&self, req: RedisGetKeyRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        redis_browser::get_key(&ctx, &req).await
    }

    pub async fn mutate_redis_key(&self, req: RedisMutateKeyRequest) -> AgentResponse {
        if let Err(resp) = self.require_mutations_enabled() {
            return *resp;
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let (host, resolved_ip) = match validate_db_target_network(&self.cfg, &req.target).await {
            Ok(pair) => pair,
            Err(resp) => return *resp,
        };
        let resolved_creds = match self.resolve_credentials(&req.credentials) {
            Ok(c) => c,
            Err(resp) => return *resp,
        };
        let Ok(_permit) = Arc::clone(&self.db_ops_sem).acquire_owned().await else {
            return internal_resp("db ops semaphore closed");
        };
        let mut ctx = DbExecCtx::new(self, &req.target, &resolved_creds, host, resolved_ip);
        if let Some(ref val) = req.value {
            ctx.add_extra_scrub(val.expose_secret());
        }
        redis_browser::mutate_key(&ctx, &req).await
    }

    pub async fn dump_read_chunk(&self, req: DbDumpReadChunkRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let staged = Arc::clone(&self.staged);
        match tokio::task::spawn_blocking(move || staged.read_chunk(req)).await {
            Ok(resp) => resp,
            Err(e) => internal_resp(&format!("dump chunk read join failed: {e}")),
        }
    }

    pub fn dump_abort(&self, dump_id: Uuid) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        let existed = self.staged.abort(dump_id);
        AgentResponse::CommandOk {
            message: Some(if existed {
                "staged database dump aborted and unlinked".to_owned()
            } else {
                "staged database dump not found or already cleaned up".to_owned()
            }),
            detail: Some(serde_json::json!({ "dump_id": dump_id, "existed": existed })),
        }
    }

    pub(crate) fn build_s3_client(&self) -> Result<S3WriteOnlyClient, Box<AgentResponse>> {
        if let Some(ref static_cfg) = self.s3_writer {
            return S3WriteOnlyClient::new(static_cfg.clone())
                .map_err(|e| internal_box(format!("initializing S3 client failed: {e}")));
        }
        if let Some(ref provider) = self.aws_creds {
            let aws_cfg = provider.config();
            let Some(region) = aws_cfg
                .region
                .as_deref()
                .map(str::trim)
                .filter(|r| !r.is_empty())
            else {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "AWS_REGION is required for S3 database dumps".to_owned(),
                }));
            };
            let ep = aws_cfg.endpoint_url.clone();
            let part = aws_cfg.s3_part_size_bytes;
            return S3WriteOnlyClient::with_provider(
                ep,
                region.to_owned(),
                part,
                Arc::clone(provider),
            )
            .map_err(|e| internal_box(format!("initializing AWS S3 client failed: {e}")));
        }
        Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "S3 writer is not configured on this agent".to_owned(),
        }))
    }

    pub(crate) fn s3_secret_for_scrub(&self) -> Option<String> {
        if let Some(ref static_cfg) = self.s3_writer {
            let s = static_cfg.secret_access_key.expose_secret();
            if s.len() >= MIN_SCRUB_LEN {
                return Some(s.to_owned());
            }
        }
        if let Some(ref provider) = self.aws_creds
            && let Some(s) = provider.config().expose_secret_key()
            && s.len() >= MIN_SCRUB_LEN
        {
            return Some(s.to_owned());
        }
        None
    }
}

pub(crate) struct DbExecCtx<'a> {
    pub(crate) service: &'a DbOpsService,
    pub(crate) cfg: &'a DbOpsConfig,
    pub(crate) target: &'a DbTargetSpec,
    pub(crate) creds: &'a DbConnectionCredentials,
    pub(crate) effective_host: String,
    pub(crate) resolved_ip: Option<IpAddr>,
    password_scrub: Option<String>,
    extra_scrub: Vec<String>,
}

impl<'a> DbExecCtx<'a> {
    pub(crate) fn new(
        service: &'a DbOpsService,
        target: &'a DbTargetSpec,
        creds: &'a DbConnectionCredentials,
        effective_host: String,
        resolved_ip: Option<IpAddr>,
    ) -> Self {
        let password_scrub = creds
            .password
            .as_ref()
            .map(|s| s.expose_secret().to_owned())
            .filter(|s| s.len() >= MIN_SCRUB_LEN);
        Self {
            service,
            cfg: &service.cfg,
            target,
            creds,
            effective_host,
            resolved_ip,
            password_scrub,
            extra_scrub: Vec::new(),
        }
    }

    pub(crate) fn add_extra_scrub(&mut self, secret: &str) {
        if secret.len() >= MIN_SCRUB_LEN {
            self.extra_scrub.push(secret.to_owned());
        }
    }

    pub(crate) fn scrub(&self, raw: &str) -> String {
        let mut s = InStreamRedactor::redact_str(raw).replace('\0', "");
        if let Some(ref pw) = self.password_scrub
            && s.contains(pw.as_str())
        {
            s = s.replace(pw.as_str(), "[REDACTED]");
        }
        for extra in &self.extra_scrub {
            if s.contains(extra.as_str()) {
                s = s.replace(extra.as_str(), "[REDACTED]");
            }
        }
        s
    }
}

/// Enforces loopback-only for `docker_container` and loopback-or-`AGENT_DB_OPS_ALLOW_CIDRS` (never IMDS) for `host_tcp`.
/// Returns `(host_for_sni, pinned_ip)` so `host_tcp` pins TCP connections to validated IPs without breaking TLS SNI.
pub(crate) async fn validate_db_target_network(
    cfg: &DbOpsConfig,
    target: &DbTargetSpec,
) -> Result<(String, Option<IpAddr>), Box<AgentResponse>> {
    let loopback_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let loopback_str = loopback_ip.to_string();
    match target.access_mode {
        DbAccessMode::DockerContainer => {
            if let Some(ref raw_host) = target.host {
                let h = raw_host
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                let is_lb = h.eq_ignore_ascii_case("localhost")
                    || h.parse::<IpAddr>().is_ok_and(is_loopback_ip);
                if !is_lb {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::Forbidden,
                        message: "docker_container mode restricts target host strictly to loopback"
                            .to_owned(),
                    }));
                }
                return Ok((h.to_owned(), None));
            }
            Ok((loopback_str, None))
        }
        DbAccessMode::HostTcp => {
            let raw = target
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Box::new(AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: "host_tcp requires a target host".to_owned(),
                    })
                })?;
            let clean = raw.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                check_db_tcp_ip(ip, &cfg.allow_cidrs)?;
                return Ok((clean.to_owned(), Some(ip)));
            }
            if clean.eq_ignore_ascii_case("localhost") {
                return Ok((clean.to_owned(), Some(loopback_ip)));
            }
            let default_port = match target.engine {
                DbEngine::Postgres => DEFAULT_PG_PORT,
                DbEngine::Redis => DEFAULT_REDIS_PORT,
            };
            let port = target.port.unwrap_or(default_port);
            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(DB_OPS_DNS_TIMEOUT, tokio::net::lookup_host((clean, port)))
                    .await
                    .map_err(|_| {
                        Box::new(AgentResponse::Error {
                            code: ErrorCode::UpstreamTimeout,
                            message: "database host DNS lookup timed out".to_owned(),
                        })
                    })?
                    .map_err(|err| {
                        Box::new(AgentResponse::Error {
                            code: ErrorCode::InvalidInput,
                            message: format!("database host DNS lookup failed: {err}"),
                        })
                    })?
                    .collect();
            if addrs.is_empty() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "database host DNS returned zero addresses".to_owned(),
                }));
            }
            for addr in &addrs {
                check_db_tcp_ip(addr.ip(), &cfg.allow_cidrs)?;
            }
            Ok((clean.to_owned(), Some(addrs[0].ip())))
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_never_allowed_db_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || v4.is_link_local() || v4.is_multicast() || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if v6.is_loopback() {
                return false;
            }
            if let Some(m) = v6.to_ipv4_mapped() {
                return is_never_allowed_db_ip(IpAddr::V4(m));
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible ::/96 (excluding ::1) and SIIT ::ffff:0:0:0/96.
            let is_compat_v4 = segs[0..6] == [0, 0, 0, 0, 0, 0];
            let is_siit = segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_nat64_wkp = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_6to4 = segs[0] == 0x2002;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            is_compat_v4
                || is_siit
                || is_link_local
                || is_ula
                || is_nat64_wkp
                || is_nat64_local
                || is_teredo
                || is_6to4
                || is_doc
        }
    }
}

pub(crate) fn enforce_query_output_frame_cap(out: &mut DbQueryOutput) {
    for _ in 0..64 {
        let Ok(encoded) = serde_json::to_vec(out) else {
            break;
        };
        if encoded.len() <= MAX_DB_OPS_RESPONSE_FRAME_BYTES {
            break;
        }
        out.truncated = true;
        if let Some(ref mut raw) = out.raw_output
            && raw.len() > 256
        {
            let next_len = raw.len() / 2;
            *raw = truncate_utf8_bytes(raw, next_len);
            continue;
        }
        if !out.rows.is_empty() {
            let keep = out.rows.len() / 2;
            out.rows.truncate(keep);
            out.row_count = out.rows.len();
            continue;
        }
        if out.raw_output.take().is_some() {
            continue;
        }
        break;
    }
}

fn check_db_tcp_ip(ip: IpAddr, allow_cidrs: &[IpCidr]) -> Result<(), Box<AgentResponse>> {
    if is_never_allowed_db_ip(ip) {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!("database target IP {ip} is permanently blocked (IMDS/link-local)"),
        }));
    }
    if is_loopback_ip(ip) || allow_cidrs.iter().any(|c| c.contains(ip)) {
        return Ok(());
    }
    Err(Box::new(AgentResponse::Error {
        code: ErrorCode::Forbidden,
        message: format!(
            "database target IP {ip} is not loopback and not permitted by AGENT_DB_OPS_ALLOW_CIDRS"
        ),
    }))
}

pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn map_exec_err(ctx: &DbExecCtx<'_>, code: ErrorCode, msg: &str) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code,
        message: truncate_utf8_bytes(&ctx.scrub(msg), 512),
    })
}

fn disabled_error() -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::Forbidden,
        message: "db ops is disabled (AGENT_ENABLE_DB_OPS is false)".to_owned(),
    }
}

pub(crate) fn internal_resp(msg: &str) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::InternalError,
        message: InStreamRedactor::redact_str(msg),
    }
}

pub(crate) fn internal_box(msg: String) -> Box<AgentResponse> {
    Box::new(internal_resp(&msg))
}
