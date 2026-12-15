//! Shell-free `mariadb-dump`/`mysqldump` & `mariadb`/`mysql` streaming backup/restore drivers (`Host` + `docker:<container>/<db>`).

use core::fmt;
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufWriter, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use common::{BackupJobPhase, BackupManifestInfo};
use reqwest::Url;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::crypto_stream::decrypt_stream;
use super::exec_transport::{
    AbortOnDrop, ExecLocation, ExecSpec, ExecTarget, run_captured_exec, spawn_streaming_exec,
};
use super::path_jail::verify_manifest_constant_time;
use super::storage_guard::BackupProgressEmitter;
use super::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, BlockingChannelReader,
    BlockingChannelWriter, DriverRestoreStream, ProgressReader, ProgressWriter, RestoreExecRequest,
    execute_backup_sink_pipeline, is_missing_binary_error, remaining_budget,
    resolve_agent_secret_with_unsealed,
};
use crate::docker_ops::DockerOps;

const MYSQL_META_TIMEOUT: Duration = Duration::from_secs(15);
const MYSQL_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const HEADER_TAIL_WINDOW_BYTES: usize = 4 * 1024;
const FILTER_HOLDBACK_LIMIT: usize = 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedMysqlDsn {
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub dsn_db: Option<String>,
}

impl fmt::Debug for ParsedMysqlDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedMysqlDsn")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("dsn_db", &self.dsn_db)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MysqlDryRunStats {
    pub bytes_validated: u64,
    pub statement_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MysqlDumpMetadata {
    pub binlog_file: Option<String>,
    pub binlog_pos: Option<u64>,
    pub gtid_executed: Option<String>,
}

/// Validates a MySQL/MariaDB database identifier (`[A-Za-z0-9_$-]{1,64}`).
pub fn validate_mysql_db_name(target: &str) -> Result<&str, BackupExecError> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'$'))
    {
        return Err(BackupExecError::InvalidInput(
            "invalid mysql database identifier".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Parses a `mysql://` or `mariadb://` DSN strictly rejecting malformed URIs and control characters.
pub fn parse_mysql_dsn(dsn: &str) -> Result<ParsedMysqlDsn, BackupExecError> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(BackupExecError::InvalidInput(
            "mysql DSN secret is empty or contains control characters".to_owned(),
        ));
    }
    if !trimmed.starts_with("mysql://") && !trimmed.starts_with("mariadb://") {
        return Err(BackupExecError::InvalidInput(
            "mysql DSN must start with mysql:// or mariadb://".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| BackupExecError::InvalidInput("malformed mysql DSN URI".to_owned()))?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| BackupExecError::InvalidInput("mysql DSN missing target host".to_owned()))?
        .to_owned();
    let username = (!parsed.username().is_empty()).then(|| parsed.username().to_owned());
    let password = parsed.password().map(|p| Zeroizing::new(p.to_owned()));
    let path_db = parsed.path().trim_start_matches('/');
    let dsn_db = if path_db.is_empty() {
        None
    } else {
        Some(validate_mysql_db_name(path_db)?.to_owned())
    };
    Ok(ParsedMysqlDsn {
        host,
        port: parsed.port(),
        username,
        password,
        dsn_db,
    })
}

fn parse_mysql_target(raw: &str) -> Result<(ExecLocation, String), BackupExecError> {
    match ExecTarget::parse(raw)? {
        ExecTarget::Host { target } => {
            let db = validate_mysql_db_name(&target)?.to_owned();
            Ok((ExecLocation::Host, db))
        }
        ExecTarget::Docker { container, target } => {
            let db = validate_mysql_db_name(&target)?.to_owned();
            Ok((
                ExecLocation::Docker {
                    container,
                    socket_path: None,
                },
                db,
            ))
        }
    }
}

fn push_conn_args(args: &mut Vec<String>, parsed: &ParsedMysqlDsn) {
    args.push("--protocol=TCP".to_owned());
    args.push(format!("--host={}", parsed.host));
    if let Some(port) = parsed.port {
        args.push(format!("--port={port}"));
    }
    if let Some(ref user) = parsed.username {
        args.push(format!("--user={user}"));
    }
}

fn build_mysql_env(parsed: &ParsedMysqlDsn) -> Vec<(String, String)> {
    match parsed.password {
        Some(ref pwd) => vec![("MYSQL_PWD".to_owned(), (**pwd).clone())],
        None => Vec::new(),
    }
}

/// Builds a shell-free `mariadb-dump` / `mysqldump` `ExecSpec` isolating passwords strictly in `MYSQL_PWD`.
pub fn build_mysql_dump_exec_spec(
    target_db: &str,
    dsn: &str,
    binary: &str,
    mysql_gtid_purged_off: bool,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    let (mut location, db_name) = parse_mysql_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let parsed = parse_mysql_dsn(dsn)?;
    let mut args = Vec::with_capacity(14);
    push_conn_args(&mut args, &parsed);
    args.extend([
        "--single-transaction".to_owned(),
        "--quick".to_owned(),
        "--routines".to_owned(),
        "--triggers".to_owned(),
        "--events".to_owned(),
        "--hex-blob".to_owned(),
        "--default-character-set=utf8mb4".to_owned(),
    ]);
    if binary == "mysqldump" && mysql_gtid_purged_off {
        args.push("--set-gtid-purged=OFF".to_owned());
    }
    args.push(db_name);

    Ok(ExecSpec {
        location,
        program: binary.to_owned(),
        args,
        env: build_mysql_env(&parsed),
    })
}

/// Builds a shell-free `mariadb` / `mysql` query `ExecSpec` keeping passwords strictly in `MYSQL_PWD`.
pub fn build_mysql_replica_check_spec(
    target_db: &str,
    dsn: &str,
    binary: &str,
    query: &str,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    let (mut location, _db_name) = parse_mysql_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let parsed = parse_mysql_dsn(dsn)?;
    let mut args = Vec::with_capacity(8);
    push_conn_args(&mut args, &parsed);
    args.extend(["-N".to_owned(), "-e".to_owned(), query.to_owned()]);

    Ok(ExecSpec {
        location,
        program: binary.to_owned(),
        args,
        env: build_mysql_env(&parsed),
    })
}

/// Builds a shell-free `mariadb` / `mysql` live restore `ExecSpec` keeping passwords strictly in `MYSQL_PWD`.
pub fn build_mysql_restore_exec_spec(
    target_db: &str,
    dsn: &str,
    binary: &str,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    let (mut location, db_name) = parse_mysql_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let parsed = parse_mysql_dsn(dsn)?;
    let mut args = Vec::with_capacity(8);
    push_conn_args(&mut args, &parsed);
    args.push("--default-character-set=utf8mb4".to_owned());
    args.push(db_name);

    Ok(ExecSpec {
        location,
        program: binary.to_owned(),
        args,
        env: build_mysql_env(&parsed),
    })
}

/// Parses `SHOW REPLICA STATUS\G` or `SHOW SLAVE STATUS\G` output and enforces `max_replica_lag_secs`.
pub fn parse_mysql_replica_status(
    stdout: &str,
    max_replica_lag_secs: Option<u32>,
) -> Result<i64, BackupExecError> {
    let mut found_lag: Option<&str> = None;
    for line in stdout.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        if key.eq_ignore_ascii_case("Seconds_Behind_Source")
            || key.eq_ignore_ascii_case("Seconds_Behind_Master")
        {
            found_lag = Some(v.trim());
            break;
        }
    }
    let raw_lag = found_lag.ok_or_else(|| {
        BackupExecError::Process(
            "mysql replica preflight returned empty or non-replica status".to_owned(),
        )
    })?;
    if raw_lag.is_empty() || raw_lag.eq_ignore_ascii_case("NULL") {
        return Err(BackupExecError::Process(
            "mysql replica lag unavailable (Seconds_Behind_Source is NULL)".to_owned(),
        ));
    }
    let lag_secs: i64 = raw_lag.parse().map_err(|_| {
        BackupExecError::Process(format!("invalid mysql replica lag value '{raw_lag}'"))
    })?;
    let clamped = lag_secs.max(0);
    if let Some(max_lag) = max_replica_lag_secs
        && clamped > i64::from(max_lag)
    {
        return Err(BackupExecError::Process(format!(
            "mysql replica lag {clamped}s exceeds max_replica_lag_secs {max_lag}s"
        )));
    }
    Ok(clamped)
}

async fn run_mysql_query_with_fallback(
    target_db: &str,
    dsn: &str,
    query: &str,
    docker: Option<&DockerOps>,
    docker_sock_path: Option<PathBuf>,
    deadline: tokio::time::Instant,
) -> Result<super::exec_transport::ExecOutput, BackupExecError> {
    let timeout = MYSQL_META_TIMEOUT.min(remaining_budget(deadline, "mysql metadata query")?);
    let spec_mariadb =
        build_mysql_replica_check_spec(target_db, dsn, "mariadb", query, docker_sock_path.clone())?;
    match run_captured_exec(spec_mariadb, docker, None, timeout).await {
        Ok(out) => Ok(out),
        Err(err) if is_missing_binary_error(&err) => {
            let fb_timeout =
                MYSQL_META_TIMEOUT.min(remaining_budget(deadline, "mysql metadata query")?);
            let spec_mysql =
                build_mysql_replica_check_spec(target_db, dsn, "mysql", query, docker_sock_path)?;
            run_captured_exec(spec_mysql, docker, None, fb_timeout).await
        }
        Err(err) => Err(err),
    }
}

async fn resolve_mysql_client_binary(
    target_db: &str,
    dsn: &str,
    docker: Option<&DockerOps>,
    docker_sock_path: Option<PathBuf>,
    deadline: tokio::time::Instant,
) -> Result<&'static str, BackupExecError> {
    let (mut location, _) = parse_mysql_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let spec_probe = ExecSpec {
        location,
        program: "mariadb".to_owned(),
        args: vec!["--version".to_owned()],
        env: Vec::new(),
    };
    parse_mysql_dsn(dsn)?;
    let timeout = MYSQL_META_TIMEOUT.min(remaining_budget(deadline, "mysql client probe")?);
    match run_captured_exec(spec_probe, docker, None, timeout).await {
        Ok(_) => Ok("mariadb"),
        Err(err) if is_missing_binary_error(&err) => Ok("mysql"),
        Err(err) => Err(err),
    }
}

struct MysqlDumpMetadataScanner {
    line_buf: Vec<u8>,
    meta: MysqlDumpMetadata,
}

impl MysqlDumpMetadataScanner {
    fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(512),
            meta: MysqlDumpMetadata::default(),
        }
    }

    fn feed_chunk(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                self.scan_line();
                self.line_buf.clear();
            } else if self.line_buf.len() < 4096 {
                self.line_buf.push(b);
            }
        }
    }

    fn finish(mut self) -> MysqlDumpMetadata {
        if !self.line_buf.is_empty() {
            self.scan_line();
        }
        self.meta
    }

    fn scan_line(&mut self) {
        let line = String::from_utf8_lossy(&self.line_buf);
        let trimmed = line.trim();
        if (trimmed.contains("MASTER_LOG_FILE=") || trimmed.contains("SOURCE_LOG_FILE="))
            && let Some(file) = extract_single_quoted_after(trimmed, "LOG_FILE=")
        {
            self.meta.binlog_file = Some(file);
        }
        if (trimmed.contains("MASTER_LOG_POS=") || trimmed.contains("SOURCE_LOG_POS="))
            && let Some(pos) = extract_u64_after(trimmed, "LOG_POS=")
        {
            self.meta.binlog_pos = Some(pos);
        }
        if trimmed.to_ascii_uppercase().contains("GTID_PURGED")
            && let Some(gtid) = extract_last_single_quoted(trimmed)
        {
            self.meta.gtid_executed = Some(gtid);
        } else if trimmed.to_ascii_lowercase().contains("gtid_slave_pos")
            && self.meta.gtid_executed.is_none()
            && let Some(gtid) = extract_last_single_quoted(trimmed)
        {
            self.meta.gtid_executed = Some(gtid);
        }
    }
}

fn extract_single_quoted_after(line: &str, needle: &str) -> Option<String> {
    let idx = line.find(needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    let after_q = rest.strip_prefix('\'')?;
    let end = after_q.find('\'')?;
    let val = &after_q[..end];
    (!val.is_empty()).then(|| val.to_owned())
}

fn extract_u64_after(line: &str, needle: &str) -> Option<u64> {
    let idx = line.find(needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn extract_last_single_quoted(line: &str) -> Option<String> {
    let end = line.rfind('\'')?;
    let start = line[..end].rfind('\'')?;
    let val = &line[start + 1..end];
    (!val.is_empty() && val != "+").then(|| val.to_owned())
}

fn parse_binlog_status_kv(stdout: &str) -> (Option<String>, Option<u64>) {
    let mut file = None;
    let mut pos = None;
    for line in stdout.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("File") && !val.is_empty() {
            file = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("Position") {
            pos = val.parse().ok();
        }
    }
    (file, pos)
}

async fn spawn_dump_with_fallback(
    target_db: &str,
    dsn: &str,
    mysql_gtid_purged_off: bool,
    docker: Option<&DockerOps>,
    docker_sock_path: Option<PathBuf>,
    timeout: Duration,
) -> Result<
    (
        Option<Zeroizing<Vec<u8>>>,
        mpsc::Receiver<Zeroizing<Vec<u8>>>,
        AbortOnDrop<Result<(), BackupExecError>>,
    ),
    BackupExecError,
> {
    let primary = build_mysql_dump_exec_spec(
        target_db,
        dsn,
        "mariadb-dump",
        mysql_gtid_purged_off,
        docker_sock_path.clone(),
    )?;
    let mut handle = match spawn_streaming_exec(primary, docker, None, timeout).await {
        Ok(h) => h,
        Err(err) if is_missing_binary_error(&err) => {
            let fallback = build_mysql_dump_exec_spec(
                target_db,
                dsn,
                "mysqldump",
                mysql_gtid_purged_off,
                docker_sock_path,
            )?;
            let mut fh = spawn_streaming_exec(fallback, docker, None, timeout).await?;
            let first = fh.stdout_rx.recv().await;
            return Ok((first, fh.stdout_rx, fh.wait_task));
        }
        Err(err) => return Err(err),
    };

    if let Some(first_chunk) = handle.stdout_rx.recv().await {
        return Ok((Some(first_chunk), handle.stdout_rx, handle.wait_task));
    }
    let wait_res = handle
        .wait_task
        .await
        .map_err(|e| BackupExecError::Process(format!("mariadb-dump wait join failed: {e}")))?;
    match wait_res {
        Err(err) if is_missing_binary_error(&err) => {
            let fallback = build_mysql_dump_exec_spec(
                target_db,
                dsn,
                "mysqldump",
                mysql_gtid_purged_off,
                docker_sock_path,
            )?;
            let mut fh = spawn_streaming_exec(fallback, docker, None, timeout).await?;
            let first = fh.stdout_rx.recv().await;
            Ok((first, fh.stdout_rx, fh.wait_task))
        }
        Err(err) => Err(err),
        Ok(()) => Err(BackupExecError::Process(
            "mariadb-dump produced empty output".to_owned(),
        )),
    }
}

/// Executes a streaming `mariadb-dump` / `mysqldump` backup with optional replica lag guard and binlog/GTID capture.
pub(crate) async fn execute_mysql_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    pub_key: [u8; 32],
    emitter: &BackupProgressEmitter,
    deadline: tokio::time::Instant,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<BackupManifestInfo, BackupExecError> {
    let dsn = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    parse_mysql_dsn(&dsn)?;
    parse_mysql_target(&req.target_path_or_db)?;

    let mut meta_obj = serde_json::Map::new();
    if opts.driver_options.prefer_replica {
        emitter.set_phase(
            BackupJobPhase::Preflight,
            Some("verifying mysql/mariadb replica lag"),
        );
        let out = match run_mysql_query_with_fallback(
            &req.target_path_or_db,
            &dsn,
            "SHOW REPLICA STATUS\\G",
            opts.docker.as_ref(),
            opts.docker_sock_path.clone(),
            deadline,
        )
        .await
        {
            Ok(out) => out,
            Err(primary_err) => {
                tracing::debug!(error = %primary_err, "SHOW REPLICA STATUS failed; falling back to SHOW SLAVE STATUS");
                run_mysql_query_with_fallback(
                    &req.target_path_or_db,
                    &dsn,
                    "SHOW SLAVE STATUS\\G",
                    opts.docker.as_ref(),
                    opts.docker_sock_path.clone(),
                    deadline,
                )
                .await?
            }
        };
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let lag_secs =
            parse_mysql_replica_status(&stdout_str, opts.driver_options.max_replica_lag_secs)?;
        meta_obj.insert("prefer_replica".to_owned(), serde_json::Value::Bool(true));
        meta_obj.insert(
            "replica_lag_secs".to_owned(),
            serde_json::Value::from(lag_secs),
        );
    }

    let timeout = remaining_budget(deadline, "mysqldump")?;
    emitter.set_phase(BackupJobPhase::Dumping, None);

    let (first_chunk, mut stdout_rx, wait_task) = spawn_dump_with_fallback(
        &req.target_path_or_db,
        &dsn,
        opts.driver_options.mysql_gtid_purged_off,
        opts.docker.as_ref(),
        opts.docker_sock_path.clone(),
        timeout,
    )
    .await?;

    let (tx_scan, rx_scan) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let scan_task = AbortOnDrop::new(tokio::spawn(async move {
        let mut scanner = MysqlDumpMetadataScanner::new();
        if let Some(first) = first_chunk {
            scanner.feed_chunk(&first);
            if tx_scan.send(first).await.is_err() {
                return Ok::<MysqlDumpMetadata, BackupExecError>(scanner.finish());
            }
        }
        while let Some(chunk) = stdout_rx.recv().await {
            scanner.feed_chunk(&chunk);
            if tx_scan.send(chunk).await.is_err() {
                break;
            }
        }
        Ok(scanner.finish())
    }));

    let producer_check = async move {
        wait_task
            .await
            .map_err(|e| BackupExecError::Process(format!("mysql dump wait join failed: {e}")))?
    };

    let mut manifest =
        execute_backup_sink_pipeline(cfg, req, opts, pub_key, rx_scan, producer_check, emitter)
            .await?;

    let mut dump_meta = scan_task
        .await
        .map_err(|e| BackupExecError::Process(format!("mysql metadata scan join failed: {e}")))??;

    // Best-effort query for binlog/GTID if not already captured from the dump stream.
    if dump_meta.binlog_file.is_none() || dump_meta.binlog_pos.is_none() {
        let binlog_out = match run_mysql_query_with_fallback(
            &req.target_path_or_db,
            &dsn,
            "SHOW BINARY LOG STATUS\\G",
            opts.docker.as_ref(),
            opts.docker_sock_path.clone(),
            deadline,
        )
        .await
        {
            Ok(out) => Some(out),
            Err(primary_err) => {
                tracing::debug!(error = %primary_err, "SHOW BINARY LOG STATUS skipped; trying SHOW MASTER STATUS");
                match run_mysql_query_with_fallback(
                    &req.target_path_or_db,
                    &dsn,
                    "SHOW MASTER STATUS\\G",
                    opts.docker.as_ref(),
                    opts.docker_sock_path.clone(),
                    deadline,
                )
                .await
                {
                    Ok(out) => Some(out),
                    Err(err) => {
                        tracing::debug!(error = %err, "mysql binlog status query skipped");
                        None
                    }
                }
            }
        };
        if let Some(out) = binlog_out {
            let (file, pos) = parse_binlog_status_kv(&String::from_utf8_lossy(&out.stdout));
            if dump_meta.binlog_file.is_none() {
                dump_meta.binlog_file = file;
            }
            if dump_meta.binlog_pos.is_none() {
                dump_meta.binlog_pos = pos;
            }
        }
    }
    if dump_meta.gtid_executed.is_none() {
        match run_mysql_query_with_fallback(
            &req.target_path_or_db,
            &dsn,
            "SELECT @@GLOBAL.gtid_executed;",
            opts.docker.as_ref(),
            opts.docker_sock_path.clone(),
            deadline,
        )
        .await
        {
            Ok(out) => {
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !raw.is_empty() && !raw.eq_ignore_ascii_case("NULL") {
                    dump_meta.gtid_executed = Some(raw);
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "mysql gtid_executed query skipped");
            }
        }
    }

    if let Some(file) = dump_meta.binlog_file {
        meta_obj.insert("binlog_file".to_owned(), serde_json::Value::String(file));
    }
    if let Some(pos) = dump_meta.binlog_pos {
        meta_obj.insert("binlog_pos".to_owned(), serde_json::Value::from(pos));
    }
    if let Some(gtid) = dump_meta.gtid_executed {
        meta_obj.insert("gtid_executed".to_owned(), serde_json::Value::String(gtid));
    }
    if !meta_obj.is_empty() {
        manifest.run_metadata = serde_json::Value::Object(meta_obj);
    }
    Ok(manifest)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlLexState {
    Normal,
    SingleQuote { escaped: bool },
    DoubleQuote { escaped: bool },
    Backtick,
    LineComment,
    BlockComment { conditional: bool },
}

/// Streaming pure-Rust SQL structural validator for MySQL/MariaDB `dry_run` checks (`O(1)` memory).
pub fn validate_mysql_dump_stream<R: Read>(
    mut reader: R,
) -> Result<MysqlDryRunStats, BackupExecError> {
    let mut head = Vec::with_capacity(HEADER_TAIL_WINDOW_BYTES);
    let mut tail = VecDeque::with_capacity(HEADER_TAIL_WINDOW_BYTES);
    let mut buf = [0u8; MYSQL_STREAM_CHUNK_BYTES];
    let mut total = 0_u64;
    let mut statement_count = 0_u64;
    let mut state = SqlLexState::Normal;
    let mut recent = [0u8; 3];
    let mut recent_len = 0_usize;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        total = total.saturating_add(n as u64);

        if head.len() < HEADER_TAIL_WINDOW_BYTES {
            let take = (HEADER_TAIL_WINDOW_BYTES - head.len()).min(n);
            head.extend_from_slice(&chunk[..take]);
        }
        for &b in chunk {
            if tail.len() >= HEADER_TAIL_WINDOW_BYTES {
                tail.pop_front();
            }
            tail.push_back(b);

            match state {
                SqlLexState::Normal => match b {
                    b'\'' => state = SqlLexState::SingleQuote { escaped: false },
                    b'"' => state = SqlLexState::DoubleQuote { escaped: false },
                    b'`' => state = SqlLexState::Backtick,
                    b'#' => state = SqlLexState::LineComment,
                    b';' => statement_count = statement_count.saturating_add(1),
                    b' ' | b'\t' | b'\r' | b'\n'
                        if recent_len >= 2 && recent[recent_len - 2..] == *b"--" =>
                    {
                        if b == b'\n' {
                            state = SqlLexState::Normal;
                        } else {
                            state = SqlLexState::LineComment;
                        }
                    }
                    b'*' if recent_len >= 1 && recent[recent_len - 1] == b'/' => {
                        state = SqlLexState::BlockComment { conditional: false };
                    }
                    _ => {}
                },
                SqlLexState::SingleQuote { escaped } => {
                    if escaped {
                        state = SqlLexState::SingleQuote { escaped: false };
                    } else if b == b'\\' {
                        state = SqlLexState::SingleQuote { escaped: true };
                    } else if b == b'\'' {
                        state = SqlLexState::Normal;
                    }
                }
                SqlLexState::DoubleQuote { escaped } => {
                    if escaped {
                        state = SqlLexState::DoubleQuote { escaped: false };
                    } else if b == b'\\' {
                        state = SqlLexState::DoubleQuote { escaped: true };
                    } else if b == b'"' {
                        state = SqlLexState::Normal;
                    }
                }
                SqlLexState::Backtick => {
                    if b == b'`' {
                        state = SqlLexState::Normal;
                    }
                }
                SqlLexState::LineComment => {
                    if b == b'\n' {
                        state = SqlLexState::Normal;
                    }
                }
                SqlLexState::BlockComment { conditional } => {
                    if b == b'/' && recent_len >= 1 && recent[recent_len - 1] == b'*' {
                        state = SqlLexState::Normal;
                    } else if conditional && b == b';' {
                        statement_count = statement_count.saturating_add(1);
                    }
                }
            }

            // Promote `/*` into conditional `/*!` on `'!'`
            if let SqlLexState::BlockComment { conditional: false } = state
                && b == b'!'
                && recent_len >= 2
                && recent[recent_len - 2..] == *b"/*"
            {
                state = SqlLexState::BlockComment { conditional: true };
            }

            if recent_len < 3 {
                recent[recent_len] = b;
                recent_len += 1;
            } else {
                recent[0] = recent[1];
                recent[1] = recent[2];
                recent[2] = b;
            }
        }
    }

    if total == 0 {
        return Err(BackupExecError::InvalidInput(
            "mysql dry_run SQL stream is empty".to_owned(),
        ));
    }
    if matches!(
        state,
        SqlLexState::SingleQuote { .. }
            | SqlLexState::DoubleQuote { .. }
            | SqlLexState::Backtick
            | SqlLexState::BlockComment { .. }
    ) {
        return Err(BackupExecError::InvalidInput(
            "mysql dry_run SQL stream contains unclosed string literal or comment".to_owned(),
        ));
    }

    let head_lower = String::from_utf8_lossy(&head).to_ascii_lowercase();
    if !head_lower.contains("-- mysql dump") && !head_lower.contains("-- mariadb dump") {
        return Err(BackupExecError::InvalidInput(
            "mysql dry_run SQL stream missing MySQL/MariaDB dump header".to_owned(),
        ));
    }
    if statement_count == 0 {
        return Err(BackupExecError::InvalidInput(
            "mysql dry_run SQL stream contains no SQL statement delimiters".to_owned(),
        ));
    }
    let tail_slice = tail.make_contiguous();
    let tail_lower = String::from_utf8_lossy(tail_slice).to_ascii_lowercase();
    if !tail_lower.contains("-- dump completed") {
        return Err(BackupExecError::InvalidInput(
            "mysql dry_run SQL stream missing '-- Dump completed' footer".to_owned(),
        ));
    }
    Ok(MysqlDryRunStats {
        bytes_validated: total,
        statement_count,
    })
}

/// Streaming bounded-memory SQL filter stripping `DEFINER=` clauses and/or `SET @@GLOBAL.GTID_PURGED` statements.
pub fn filter_mysql_restore_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    strip_gtid_purged: bool,
    strip_definer: bool,
) -> Result<u64, BackupExecError> {
    let mut filter = MysqlStreamFilter::new(strip_gtid_purged, strip_definer);
    let mut buf = [0u8; MYSQL_STREAM_CHUNK_BYTES];
    let mut total_written = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let emitted = filter.push(&buf[..n]);
        if !emitted.is_empty() {
            writer.write_all(&emitted)?;
            total_written = total_written.saturating_add(emitted.len() as u64);
        }
    }
    let tail = filter.finish();
    if !tail.is_empty() {
        writer.write_all(&tail)?;
        total_written = total_written.saturating_add(tail.len() as u64);
    }
    writer.flush()?;
    Ok(total_written)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    Scan,
    SkipGtidStatement { in_sq: bool, escaped: bool },
}

struct MysqlStreamFilter {
    strip_gtid_purged: bool,
    strip_definer: bool,
    buf: Vec<u8>,
    mode: FilterMode,
    in_sq: bool,
    sq_escaped: bool,
    in_line_comment: bool,
    in_plain_block_comment: bool,
    prev_ident: bool,
}

impl MysqlStreamFilter {
    fn new(strip_gtid_purged: bool, strip_definer: bool) -> Self {
        Self {
            strip_gtid_purged,
            strip_definer,
            buf: Vec::with_capacity(FILTER_HOLDBACK_LIMIT * 2),
            mode: FilterMode::Scan,
            in_sq: false,
            sq_escaped: false,
            in_line_comment: false,
            in_plain_block_comment: false,
            prev_ident: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if !self.strip_gtid_purged && !self.strip_definer {
            return chunk.to_vec();
        }
        self.buf.extend_from_slice(chunk);
        self.process(false)
    }

    fn finish(mut self) -> Vec<u8> {
        if !self.strip_gtid_purged && !self.strip_definer {
            return Vec::new();
        }
        self.process(true)
    }

    fn process(&mut self, eof: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.buf.len());
        let mut i = 0_usize;

        while i < self.buf.len() {
            if let FilterMode::SkipGtidStatement {
                mut in_sq,
                mut escaped,
            } = self.mode
            {
                let b = self.buf[i];
                if in_sq {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'\'' {
                        in_sq = false;
                    }
                    self.mode = FilterMode::SkipGtidStatement { in_sq, escaped };
                    i += 1;
                    continue;
                }
                if b == b'\'' {
                    self.mode = FilterMode::SkipGtidStatement {
                        in_sq: true,
                        escaped: false,
                    };
                    i += 1;
                    continue;
                }
                i += 1;
                if b == b';' {
                    if i < self.buf.len() && self.buf[i] == b'\r' {
                        i += 1;
                    }
                    if i < self.buf.len() && self.buf[i] == b'\n' {
                        i += 1;
                    } else if !eof && i == self.buf.len() {
                        // Wait next chunk for trailing newline if needed; safe to return to Scan
                    }
                    self.mode = FilterMode::Scan;
                }
                continue;
            }

            if self.in_line_comment {
                let b = self.buf[i];
                out.push(b);
                if b == b'\n' {
                    self.in_line_comment = false;
                }
                i += 1;
                continue;
            }

            if self.in_plain_block_comment {
                if self.buf[i..].starts_with(b"*/") {
                    out.extend_from_slice(b"*/");
                    self.in_plain_block_comment = false;
                    i += 2;
                    continue;
                }
                if !eof && self.buf.len() - i < 2 {
                    break;
                }
                out.push(self.buf[i]);
                i += 1;
                continue;
            }

            if self.in_sq {
                let b = self.buf[i];
                out.push(b);
                if self.sq_escaped {
                    self.sq_escaped = false;
                } else if b == b'\\' {
                    self.sq_escaped = true;
                } else if b == b'\'' {
                    self.in_sq = false;
                }
                i += 1;
                continue;
            }

            let b = self.buf[i];
            if b == b'\'' {
                self.in_sq = true;
                self.sq_escaped = false;
                self.prev_ident = false;
                out.push(b);
                i += 1;
                continue;
            }
            if b == b'#' {
                self.in_line_comment = true;
                self.prev_ident = false;
                out.push(b);
                i += 1;
                continue;
            }
            if b == b'-' {
                if !eof && self.buf.len() - i < 3 {
                    break;
                }
                if self.buf[i..].starts_with(b"-- ")
                    || self.buf[i..].starts_with(b"--\t")
                    || self.buf[i..].starts_with(b"--\n")
                    || self.buf[i..].starts_with(b"--\r")
                {
                    self.in_line_comment = !self.buf[i..].starts_with(b"--\n");
                    self.prev_ident = false;
                    out.extend_from_slice(&self.buf[i..i + 3]);
                    i += 3;
                    continue;
                }
            }
            if b == b'/' {
                if !eof && self.buf.len() - i < 64 && self.strip_gtid_purged {
                    if self.buf[i..].starts_with(b"/*!") || b"/*!".starts_with(&self.buf[i..]) {
                        break;
                    }
                } else if !eof && self.buf.len() - i < 3 {
                    break;
                }

                if self.strip_gtid_purged
                    && let Some(skip_to) = try_match_conditional_gtid(&self.buf[i..], eof)
                {
                    match skip_to {
                        MatchResult::NeedMore => break,
                        MatchResult::Matched => {
                            self.mode = FilterMode::SkipGtidStatement {
                                in_sq: false,
                                escaped: false,
                            };
                            self.prev_ident = false;
                            continue;
                        }
                        MatchResult::NoMatch => {}
                    }
                }

                if self.buf[i..].starts_with(b"/*") && !self.buf[i..].starts_with(b"/*!") {
                    self.in_plain_block_comment = true;
                    out.extend_from_slice(b"/*");
                    self.prev_ident = false;
                    i += 2;
                    continue;
                }
            }

            let prev_ok = if i > 0 {
                !(self.buf[i - 1].is_ascii_alphanumeric() || self.buf[i - 1] == b'_')
            } else {
                !self.prev_ident
            };

            if self.strip_gtid_purged && matches!(b, b'S' | b's') && prev_ok {
                match try_match_set_gtid_purged(&self.buf[i..], eof) {
                    MatchResult::NeedMore => break,
                    MatchResult::Matched => {
                        self.mode = FilterMode::SkipGtidStatement {
                            in_sq: false,
                            escaped: false,
                        };
                        self.prev_ident = false;
                        continue;
                    }
                    MatchResult::NoMatch => {}
                }
            }

            if self.strip_definer && matches!(b, b'D' | b'd') && prev_ok {
                match try_consume_definer_clause(&self.buf[i..], eof) {
                    DefinerMatch::NeedMore => break,
                    DefinerMatch::Matched(consumed) => {
                        self.prev_ident = false;
                        i += consumed;
                        continue;
                    }
                    DefinerMatch::NoMatch => {}
                }
            }

            self.prev_ident = b.is_ascii_alphanumeric() || b == b'_';
            out.push(b);
            i += 1;
        }

        self.buf.drain(..i);
        out
    }
}

enum MatchResult {
    NeedMore,
    Matched,
    NoMatch,
}

enum DefinerMatch {
    NeedMore,
    Matched(usize),
    NoMatch,
}

fn try_match_conditional_gtid(slice: &[u8], eof: bool) -> Option<MatchResult> {
    if !slice.starts_with(b"/*!") {
        return None;
    }
    let mut pos = 3;
    while pos < slice.len() && slice[pos].is_ascii_digit() {
        pos += 1;
    }
    while pos < slice.len() && matches!(slice[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= slice.len() {
        return Some(if eof {
            MatchResult::NoMatch
        } else {
            MatchResult::NeedMore
        });
    }
    Some(try_match_set_gtid_purged(&slice[pos..], eof))
}

fn try_match_set_gtid_purged(slice: &[u8], eof: bool) -> MatchResult {
    if slice.len() < 3 {
        return if eof {
            MatchResult::NoMatch
        } else if b"set".eq_ignore_ascii_case(&slice[..slice.len()]) {
            MatchResult::NeedMore
        } else {
            MatchResult::NoMatch
        };
    }
    if !slice[..3].eq_ignore_ascii_case(b"set") {
        return MatchResult::NoMatch;
    }
    let mut pos = 3;
    let mut saw_ws = false;
    while pos < slice.len() && matches!(slice[pos], b' ' | b'\t' | b'\r' | b'\n') {
        saw_ws = true;
        pos += 1;
    }
    if pos == slice.len() {
        return if eof {
            MatchResult::NoMatch
        } else {
            MatchResult::NeedMore
        };
    }
    if !saw_ws {
        return MatchResult::NoMatch;
    }
    const TARGET: &[u8] = b"@@global.gtid_purged";
    let rem = &slice[pos..];
    if rem.len() < TARGET.len() {
        return if !eof && TARGET[..rem.len()].eq_ignore_ascii_case(rem) {
            MatchResult::NeedMore
        } else {
            MatchResult::NoMatch
        };
    }
    if rem[..TARGET.len()].eq_ignore_ascii_case(TARGET) {
        MatchResult::Matched
    } else {
        MatchResult::NoMatch
    }
}

fn try_consume_definer_clause(slice: &[u8], eof: bool) -> DefinerMatch {
    const KW: &[u8] = b"definer";
    if slice.len() < KW.len() {
        return if !eof && KW[..slice.len()].eq_ignore_ascii_case(slice) {
            DefinerMatch::NeedMore
        } else {
            DefinerMatch::NoMatch
        };
    }
    if !slice[..KW.len()].eq_ignore_ascii_case(KW) {
        return DefinerMatch::NoMatch;
    }
    let mut pos = KW.len();
    while pos < slice.len() && matches!(slice[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= slice.len() {
        return if eof {
            DefinerMatch::NoMatch
        } else {
            DefinerMatch::NeedMore
        };
    }
    if slice[pos] != b'=' {
        return DefinerMatch::NoMatch;
    }
    pos += 1;
    while pos < slice.len() && matches!(slice[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= slice.len() {
        return if eof {
            DefinerMatch::NoMatch
        } else {
            DefinerMatch::NeedMore
        };
    }

    // Parse first part: CURRENT_USER[()] or quoted/unquoted user
    if slice[pos..].len() < 12
        && !eof
        && b"current_user"[..slice[pos..].len()].eq_ignore_ascii_case(&slice[pos..])
    {
        return DefinerMatch::NeedMore;
    }
    if slice[pos..].len() >= 12 && slice[pos..pos + 12].eq_ignore_ascii_case(b"current_user") {
        pos += 12;
        if pos + 2 <= slice.len() && &slice[pos..pos + 2] == b"()" {
            pos += 2;
        } else if !eof && slice.len() - pos < 2 {
            return DefinerMatch::NeedMore;
        }
    } else {
        match consume_mysql_ident_or_quoted(&slice[pos..], eof) {
            DefinerMatch::NeedMore => return DefinerMatch::NeedMore,
            DefinerMatch::NoMatch => return DefinerMatch::NoMatch,
            DefinerMatch::Matched(used) => pos += used,
        }
        while pos < slice.len() && matches!(slice[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= slice.len() {
            return if eof {
                DefinerMatch::Matched(pos)
            } else {
                DefinerMatch::NeedMore
            };
        }
        if slice[pos] == b'@' {
            pos += 1;
            while pos < slice.len() && matches!(slice[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos >= slice.len() {
                return if eof {
                    DefinerMatch::NoMatch
                } else {
                    DefinerMatch::NeedMore
                };
            }
            match consume_mysql_ident_or_quoted(&slice[pos..], eof) {
                DefinerMatch::NeedMore => return DefinerMatch::NeedMore,
                DefinerMatch::NoMatch => return DefinerMatch::NoMatch,
                DefinerMatch::Matched(used) => pos += used,
            }
        }
    }

    // Consume trailing horizontal spaces so `CREATE DEFINER=u@h TRIGGER` -> `CREATE TRIGGER`
    while pos < slice.len() && matches!(slice[pos], b' ' | b'\t') {
        pos += 1;
    }
    if !eof && pos >= slice.len() && slice.len() < FILTER_HOLDBACK_LIMIT {
        return DefinerMatch::NeedMore;
    }
    DefinerMatch::Matched(pos)
}

fn consume_mysql_ident_or_quoted(slice: &[u8], eof: bool) -> DefinerMatch {
    let Some(&first) = slice.first() else {
        return if eof {
            DefinerMatch::NoMatch
        } else {
            DefinerMatch::NeedMore
        };
    };
    if matches!(first, b'`' | b'\'' | b'"') {
        let mut i = 1;
        while i < slice.len() {
            let b = slice[i];
            if b == b'\\' && first != b'`' {
                if i + 1 >= slice.len() {
                    return if eof {
                        DefinerMatch::NoMatch
                    } else {
                        DefinerMatch::NeedMore
                    };
                }
                i += 2;
                continue;
            }
            if b == first {
                if i + 1 < slice.len() && slice[i + 1] == first {
                    i += 2;
                    continue;
                }
                if !eof && i + 1 >= slice.len() {
                    return DefinerMatch::NeedMore;
                }
                return DefinerMatch::Matched(i + 1);
            }
            i += 1;
            if i > FILTER_HOLDBACK_LIMIT {
                return DefinerMatch::NoMatch;
            }
        }
        return if eof {
            DefinerMatch::NoMatch
        } else {
            DefinerMatch::NeedMore
        };
    }

    let mut i = 0;
    while i < slice.len()
        && (slice[i].is_ascii_alphanumeric()
            || matches!(slice[i], b'_' | b'-' | b'.' | b'$' | b'%'))
    {
        i += 1;
        if i > FILTER_HOLDBACK_LIMIT {
            return DefinerMatch::NoMatch;
        }
    }
    if i == 0 {
        return DefinerMatch::NoMatch;
    }
    if !eof && i == slice.len() {
        return DefinerMatch::NeedMore;
    }
    DefinerMatch::Matched(i)
}

/// Executes a streaming MySQL/MariaDB `dry_run` validation or live restore.
pub(crate) async fn execute_mysql_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<String, BackupExecError> {
    let DriverRestoreStream {
        rx_in,
        priv_key,
        expected_manifest,
        deadline,
    } = stream;
    let ws_id = cfg.workspace_id;
    let source_run_id = req.source_run_id;

    if req.dry_run {
        let _ = remaining_budget(deadline, "mysql dry_run restore")?;
        emitter.set_phase(BackupJobPhase::Verifying, None);
        let (tx_plain, rx_plain) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
        let val_emitter = emitter.clone();
        let dec_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
            let mut writer = BlockingChannelWriter(tx_plain);
            decrypt_stream(
                BlockingChannelReader::new(rx_in),
                &mut writer,
                ws_id,
                source_run_id,
                &priv_key,
            )
            .map_err(BackupExecError::from)
        }));
        let val_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
            let rdr = ProgressReader {
                inner: BlockingChannelReader::new(rx_plain),
                emitter: val_emitter,
            };
            validate_mysql_dump_stream(rdr)
        }));
        let (dec_join, val_join) =
            tokio::time::timeout_at(deadline, async { tokio::join!(dec_task, val_task) })
                .await
                .map_err(|_| {
                    BackupExecError::Timeout(
                        "mysql dry_run validation exceeded backup timeout deadline".to_owned(),
                    )
                })?;
        let dec_stats = dec_join
            .map_err(|e| BackupExecError::Process(format!("mysql decrypt join failed: {e}")))??;
        let dry_stats = val_join
            .map_err(|e| BackupExecError::Process(format!("mysql dry_run join failed: {e}")))??;
        verify_manifest_constant_time(&dec_stats.sha256_manifest, &expected_manifest)?;
        return Ok(format!(
            "mysql dry_run validated {} SQL statements ({} bytes, footer verified)",
            dry_stats.statement_count, dry_stats.bytes_validated
        ));
    }

    let dsn = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    let binary = resolve_mysql_client_binary(
        &req.target_path_or_db,
        &dsn,
        opts.docker.as_ref(),
        opts.docker_sock_path.clone(),
        deadline,
    )
    .await?;
    let spec = build_mysql_restore_exec_spec(
        &req.target_path_or_db,
        &dsn,
        binary,
        opts.docker_sock_path.clone(),
    )?;
    let remaining = remaining_budget(deadline, "mysql restore")?;

    emitter.set_phase(BackupJobPhase::Restoring, None);
    let (tx_plain, rx_plain) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let (tx_sql, rx_sql) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let strip_gtid = opts.driver_options.mysql_gtid_purged_off;
    let strip_definer = opts.driver_options.strip_definer;
    let rest_emitter = emitter.clone();

    let mut dec_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        let mut writer = BlockingChannelWriter(tx_plain);
        decrypt_stream(
            BlockingChannelReader::new(rx_in),
            &mut writer,
            ws_id,
            source_run_id,
            &priv_key,
        )
        .map_err(BackupExecError::from)
    }));
    let mut filter_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        let w = ProgressWriter {
            inner: BufWriter::with_capacity(
                MYSQL_STREAM_CHUNK_BYTES,
                BlockingChannelWriter(tx_sql),
            ),
            emitter: rest_emitter,
        };
        filter_mysql_restore_stream(
            BlockingChannelReader::new(rx_plain),
            w,
            strip_gtid,
            strip_definer,
        )
    }));

    let exec_res: Result<(), BackupExecError> = match tokio::time::timeout_at(deadline, async {
        let mut handle =
            spawn_streaming_exec(spec, opts.docker.as_ref(), Some(rx_sql), remaining).await?;
        while handle.stdout_rx.recv().await.is_some() {}
        handle
            .wait_task
            .await
            .map_err(|e| BackupExecError::Process(format!("mysql restore join failed: {e}")))?
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(BackupExecError::Timeout(
            "mysql restore execution exceeded backup timeout deadline".to_owned(),
        )),
    };

    if let Err(err) = exec_res {
        filter_task.abort_now();
        dec_task.abort_now();
        return Err(err);
    }

    let (dec_join, filter_join) = tokio::join!(dec_task, filter_task);
    let dec_stats = dec_join
        .map_err(|e| BackupExecError::Process(format!("mysql decrypt join failed: {e}")))??;
    verify_manifest_constant_time(&dec_stats.sha256_manifest, &expected_manifest)?;
    filter_join
        .map_err(|e| BackupExecError::Process(format!("mysql filter join failed: {e}")))??;

    Ok(format!("mysql live restore via {binary} completed"))
}
