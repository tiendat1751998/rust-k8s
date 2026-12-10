//! Unified shell-free Host CLI (`nice`/`ionice`) and `bollard` Docker Exec streaming transport.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
#[cfg(any(unix, test, feature = "test-support"))]
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use common::{InStreamRedactor, ValidatedUnitName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinHandle};
use zeroize::{Zeroize, Zeroizing};

use super::BackupExecError;
use crate::config::DEFAULT_DOCKER_SOCK_PATH;
use crate::docker_ops::DockerOps;

const EXEC_CHUNK_BYTES: usize = 64 * 1024;
const MAX_CAPTURED_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_CAPTURED_STDERR_BYTES: usize = 64 * 1024;
#[cfg(any(unix, test, feature = "test-support"))]
const DOCKER_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Validates a Docker container name/ID (`[A-Za-z0-9_.-]{1,128}`, rejecting `.`, `..`, leading `-`).
pub fn validate_container_name(raw: &str) -> Result<&str, BackupExecError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(BackupExecError::InvalidInput(
            "invalid docker container identifier".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn contains_forbidden_target_chars(s: &str) -> bool {
    s.is_empty()
        || s.contains('\0')
        || s.contains("..")
        || s.chars().any(char::is_whitespace)
        || s.chars().any(char::is_control)
        || s.bytes().any(|b| {
            matches!(
                b,
                b';' | b'&' | b'|' | b'$' | b'`' | b'<' | b'>' | b'(' | b')' | b'\\' | b'\'' | b'"'
            )
        })
}

/// Parsed Host vs `docker:<container>/<target>` endpoint for DB backup/restore drivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecTarget {
    Host { target: String },
    Docker { container: String, target: String },
}

impl ExecTarget {
    /// Parses `Host` `<target>` or `docker:<container>/<target>`, rejecting traversal/metacharacters.
    pub fn parse(raw: &str) -> Result<Self, BackupExecError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
            return Err(BackupExecError::InvalidInput(
                "backup target must not be empty or contain control characters".to_owned(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("docker:") {
            let (raw_container, raw_target) = rest.split_once('/').ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "docker target must match docker:<container>/<target>".to_owned(),
                )
            })?;
            let container = validate_container_name(raw_container)?.to_owned();
            if contains_forbidden_target_chars(raw_target) || raw_target.contains('/') {
                return Err(BackupExecError::InvalidInput(
                    "invalid docker target identifier".to_owned(),
                ));
            }
            return Ok(Self::Docker {
                container,
                target: raw_target.to_owned(),
            });
        }
        if contains_forbidden_target_chars(trimmed) {
            return Err(BackupExecError::InvalidInput(
                "invalid host target identifier".to_owned(),
            ));
        }
        Ok(Self::Host {
            target: trimmed.to_owned(),
        })
    }

    pub fn target_name(&self) -> &str {
        match self {
            Self::Host { target } | Self::Docker { target, .. } => target,
        }
    }

    pub fn container_name(&self) -> Option<&str> {
        match self {
            Self::Host { .. } => None,
            Self::Docker { container, .. } => Some(container),
        }
    }
}

/// Parsed Valkey target (`[systemd:<unit>:]<abs_path>` or `docker:<container>:<container_abs_path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValkeyTarget {
    Host {
        systemd_unit: Option<ValidatedUnitName>,
        rdb_path: PathBuf,
    },
    Docker {
        container: String,
        container_rdb_path: String,
    },
}

impl ValkeyTarget {
    /// Parses `[systemd:<unit>:]<abs_path>` or `docker:<container>:<container_abs_path>` for Valkey RDB ops.
    pub fn parse(raw: &str) -> Result<Self, BackupExecError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
            return Err(BackupExecError::InvalidInput(
                "valkey target must not be empty or contain control characters".to_owned(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("docker:") {
            let (raw_container, raw_path) = rest.split_once(':').ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "docker valkey target must match docker:<container>:</abs/path/dump.rdb>"
                        .to_owned(),
                )
            })?;
            let container = validate_container_name(raw_container)?.to_owned();
            if !raw_path.starts_with('/')
                || raw_path.starts_with("//?/")
                || raw_path.contains('\\')
                || raw_path.split('/').any(|seg| seg == "..")
            {
                return Err(BackupExecError::InvalidInput(
                    "docker valkey RDB path must be an absolute Unix path without '..' or '\\'"
                        .to_owned(),
                ));
            }
            return Ok(Self::Docker {
                container,
                container_rdb_path: raw_path.to_owned(),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("systemd:") {
            let (raw_unit, raw_path) = rest.split_once(':').ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "systemd valkey target must match systemd:<unit>:<abs_path>".to_owned(),
                )
            })?;
            let unit = ValidatedUnitName::parse(raw_unit)
                .map_err(|err| BackupExecError::InvalidInput(err.to_string()))?;
            let rdb_path = validate_host_abs_rdb_path(raw_path)?;
            return Ok(Self::Host {
                systemd_unit: Some(unit),
                rdb_path,
            });
        }
        let rdb_path = validate_host_abs_rdb_path(trimmed)?;
        Ok(Self::Host {
            systemd_unit: None,
            rdb_path,
        })
    }
}

fn validate_host_abs_rdb_path(raw: &str) -> Result<PathBuf, BackupExecError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(BackupExecError::InvalidInput(
            "valkey host RDB path must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with("\\\\?\\") || trimmed.starts_with("//?/") {
        return Err(BackupExecError::InvalidInput(
            "verbatim path prefix is forbidden for valkey RDB path".to_owned(),
        ));
    }
    let path = PathBuf::from(trimmed);
    #[cfg(unix)]
    let is_abs = path.is_absolute();
    #[cfg(not(unix))]
    let is_abs = path.is_absolute() || trimmed.starts_with('/');
    if !is_abs
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(BackupExecError::InvalidInput(
            "valkey host RDB path must be absolute without '..'".to_owned(),
        ));
    }
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecLocation {
    Host,
    Docker {
        container: String,
        socket_path: Option<PathBuf>,
    },
}

/// Shell-free execution specification isolating credentials strictly to `env`.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecSpec {
    pub location: ExecLocation,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl fmt::Debug for ExecSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env: Vec<(&str, &str)> = self
            .env
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("ExecSpec")
            .field("location", &self.location)
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env", &redacted_env)
            .finish()
    }
}

/// Buffered output from a short-lived non-streaming execution (`psql`, `SHOW REPLICA STATUS`, `PING`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: i64,
    pub stdout: Vec<u8>,
    pub stderr_redacted: String,
}

/// `JoinHandle` wrapper that immediately aborts the spawned task if dropped before completion.
pub struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    pub fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    pub fn abort_now(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl<T> Future for AbortOnDrop<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(handle) = self.0.as_mut() else {
            return Poll::Pending;
        };
        match Pin::new(handle).poll(cx) {
            Poll::Ready(res) => {
                self.0 = None;
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Streaming command handle yielding bounded `64 KB` stdout chunks alongside completion status.
pub struct StreamingExec {
    pub stdout_rx: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    pub wait_task: AbortOnDrop<Result<(), BackupExecError>>,
}

/// Wraps host command argv with `nice -n 10` and optional `ionice -c 2 -n 7` without shell invocation.
pub fn resolve_host_command_argv(
    program: &str,
    args: &[String],
    has_nice: bool,
    has_ionice: bool,
) -> (String, Vec<String>) {
    match (has_nice, has_ionice) {
        (true, true) => {
            let mut out = Vec::with_capacity(args.len() + 7);
            out.extend([
                "-n".to_owned(),
                "10".to_owned(),
                "ionice".to_owned(),
                "-c".to_owned(),
                "2".to_owned(),
                "-n".to_owned(),
                "7".to_owned(),
                program.to_owned(),
            ]);
            out.extend(args.iter().cloned());
            ("nice".to_owned(), out)
        }
        (true, false) => {
            let mut out = Vec::with_capacity(args.len() + 3);
            out.extend(["-n".to_owned(), "10".to_owned(), program.to_owned()]);
            out.extend(args.iter().cloned());
            ("nice".to_owned(), out)
        }
        (false, true) => {
            let mut out = Vec::with_capacity(args.len() + 5);
            out.extend([
                "-c".to_owned(),
                "2".to_owned(),
                "-n".to_owned(),
                "7".to_owned(),
                program.to_owned(),
            ]);
            out.extend(args.iter().cloned());
            ("ionice".to_owned(), out)
        }
        (false, false) => (program.to_owned(), args.to_vec()),
    }
}

#[cfg(unix)]
fn find_executable_in_path(bin: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(bin);
        std::fs::metadata(&candidate)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    })
}

/// Spawns a shell-free Host or `bollard` Docker Exec streaming command with bounded `64 KB` pipes.
pub async fn spawn_streaming_exec(
    spec: ExecSpec,
    docker: Option<&DockerOps>,
    stdin_rx: Option<mpsc::Receiver<Zeroizing<Vec<u8>>>>,
    timeout: Duration,
) -> Result<StreamingExec, BackupExecError> {
    if spec.program.trim().is_empty()
        || spec.program.contains('\0')
        || spec.args.iter().any(|a| a.contains('\0'))
    {
        return Err(BackupExecError::InvalidInput(
            "exec program or argument contains forbidden NUL/empty value".to_owned(),
        ));
    }

    match &spec.location {
        ExecLocation::Host => spawn_host_streaming_exec(spec, stdin_rx, timeout),
        ExecLocation::Docker { .. } => {
            spawn_docker_streaming_exec(spec, docker, stdin_rx, timeout).await
        }
    }
}

/// Runs a bounded non-streaming Host or Docker Exec command (`<= 1 MiB` stdout, `<= 64 KiB` redacted stderr).
pub async fn run_captured_exec(
    spec: ExecSpec,
    docker: Option<&DockerOps>,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Result<ExecOutput, BackupExecError> {
    let stdin_rx = if let Some(bytes) = stdin_bytes {
        let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
        let owned = Zeroizing::new(bytes.to_vec());
        let feed_guard = AbortOnDrop::new(tokio::spawn(async move {
            for chunk in owned.chunks(EXEC_CHUNK_BYTES) {
                if tx.send(Zeroizing::new(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
        }));
        Some((rx, feed_guard))
    } else {
        None
    };
    let (stdin_rx, _stdin_feed_guard) = match stdin_rx {
        Some((rx, guard)) => (Some(rx), Some(guard)),
        None => (None, None),
    };

    let mut handle = spawn_streaming_exec(spec, docker, stdin_rx, timeout).await?;
    let mut stdout = Vec::new();
    let mut overflow = false;
    while let Some(chunk) = handle.stdout_rx.recv().await {
        let rem = MAX_CAPTURED_STDOUT_BYTES.saturating_sub(stdout.len());
        if rem == 0 {
            overflow = true;
            continue;
        }
        stdout.extend_from_slice(&chunk[..rem.min(chunk.len())]);
        if stdout.len() >= MAX_CAPTURED_STDOUT_BYTES && chunk.len() > rem {
            overflow = true;
        }
    }
    handle
        .wait_task
        .await
        .map_err(|e| BackupExecError::Process(format!("exec wait join failed: {e}")))??;
    if overflow {
        return Err(BackupExecError::Process(
            "captured command stdout exceeded 1 MiB limit".to_owned(),
        ));
    }
    Ok(ExecOutput {
        exit_code: 0,
        stdout,
        stderr_redacted: String::new(),
    })
}

fn spawn_host_streaming_exec(
    mut spec: ExecSpec,
    stdin_rx: Option<mpsc::Receiver<Zeroizing<Vec<u8>>>>,
    timeout: Duration,
) -> Result<StreamingExec, BackupExecError> {
    #[cfg(unix)]
    let (has_nice, has_ionice) = (
        find_executable_in_path("nice"),
        find_executable_in_path("ionice"),
    );
    #[cfg(not(unix))]
    let (has_nice, has_ionice) = (false, false);

    let (program, args) =
        resolve_host_command_argv(&spec.program, &spec.args, has_nice, has_ionice);
    let mut cmd = Command::new(&program);
    cmd.args(&args).env_clear();
    for (k, v) in crate::config::collect_safe_child_env() {
        cmd.env(k, v);
    }
    cmd.envs(spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(if stdin_rx.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    for (_, val) in &mut spec.env {
        val.zeroize();
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| BackupExecError::Process(format!("spawning {}: {e}", spec.program)))?;
    let stdout_pipe = child.stdout.take().ok_or_else(|| {
        BackupExecError::Process(format!("{} stdout pipe unavailable", spec.program))
    })?;
    let stderr_pipe = child.stderr.take().ok_or_else(|| {
        BackupExecError::Process(format!("{} stderr pipe unavailable", spec.program))
    })?;
    let stdin_pipe = child.stdin.take();

    let (tx_out, rx_out) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let program_name = spec.program;

    let wait_task = AbortOnDrop::new(tokio::spawn(async move {
        // Capture initial PGID BEFORE `child.wait()` so a `stdout_task` timeout after child exit
        // still reaps surviving grandchildren in `-initial_pgid`.
        let initial_pgid = crate::pty_session::child_pgid(&child);
        let mut pgid_guard = crate::pty_session::ChildPgidDropGuard::from_pgid(initial_pgid);
        let stdout_task = AbortOnDrop::new(tokio::spawn(pump_host_stdout(stdout_pipe, tx_out)));
        let stderr_task = AbortOnDrop::new(tokio::spawn(read_bounded_stderr(stderr_pipe)));
        let mut stdin_task = stdin_rx.zip(stdin_pipe).map(|(mut rx, mut pipe)| {
            AbortOnDrop::new(tokio::spawn(async move {
                while let Some(chunk) = rx.recv().await {
                    if pipe.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                if let Err(err) = pipe.flush().await {
                    tracing::debug!(error = %err, "host exec stdin flush failed");
                }
                if let Err(err) = pipe.shutdown().await {
                    tracing::debug!(error = %err, "host exec stdin shutdown failed");
                }
            }))
        });

        let wait_fut = async {
            let status = child
                .wait()
                .await
                .map_err(|e| BackupExecError::Process(format!("waiting on {program_name}: {e}")))?;
            if let Some(st) = stdin_task.take()
                && let Err(err) = st.await
            {
                tracing::debug!(error = %err, "host exec stdin task join failed");
            }
            let out_res = stdout_task.await.map_err(|e| {
                BackupExecError::Process(format!("{program_name} stdout join failed: {e}"))
            })?;
            out_res?;
            let stderr_raw = stderr_task.await.unwrap_or_default();
            Ok::<_, BackupExecError>((status, stderr_raw))
        };

        let (status, stderr_raw) = match tokio::time::timeout(timeout, wait_fut).await {
            Ok(res) => {
                pgid_guard.disarm();
                res?
            }
            Err(_) => {
                if let Some(mut st) = stdin_task.take() {
                    st.abort_now();
                }
                crate::pty_session::reap_child_process_group(&mut child, initial_pgid).await;
                pgid_guard.disarm();
                return Err(BackupExecError::Timeout(format!(
                    "{program_name} timed out after {}s",
                    timeout.as_secs()
                )));
            }
        };

        if !status.success() {
            let scrubbed = InStreamRedactor::redact_str(&stderr_raw);
            return Err(BackupExecError::Process(format!(
                "{program_name} exited with {}: {}",
                status,
                scrubbed.trim()
            )));
        }
        Ok(())
    }));

    Ok(StreamingExec {
        stdout_rx: rx_out,
        wait_task,
    })
}

async fn pump_host_stdout(
    mut stdout: tokio::process::ChildStdout,
    tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> Result<(), BackupExecError> {
    let mut buf = Zeroizing::new(vec![0u8; EXEC_CHUNK_BYTES]);
    loop {
        let n = stdout.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if tx.send(Zeroizing::new(buf[..n].to_vec())).await.is_err() {
            break;
        }
    }
    Ok(())
}

async fn read_bounded_stderr(mut stderr: tokio::process::ChildStderr) -> String {
    let mut collected = Zeroizing::new(Vec::new());
    let mut buf = Zeroizing::new(vec![0u8; 8 * 1024]);
    loop {
        match stderr.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let rem = MAX_CAPTURED_STDERR_BYTES.saturating_sub(collected.len());
                if rem > 0 {
                    collected.extend_from_slice(&buf[..n.min(rem)]);
                }
            }
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn spawn_docker_streaming_exec(
    mut spec: ExecSpec,
    docker: Option<&DockerOps>,
    stdin_rx: Option<mpsc::Receiver<Zeroizing<Vec<u8>>>>,
    timeout: Duration,
) -> Result<StreamingExec, BackupExecError> {
    use bollard::container::LogOutput;
    use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
    use futures_util::StreamExt;

    let ExecLocation::Docker {
        container,
        socket_path,
    } = spec.location
    else {
        return Err(BackupExecError::InvalidInput(
            "expected Docker ExecLocation".to_owned(),
        ));
    };
    validate_container_name(&container)?;

    let client = resolve_bollard_client(docker, socket_path.as_deref())?;
    let mut cmd_vec = Vec::with_capacity(1 + spec.args.len());
    cmd_vec.push(spec.program.clone());
    cmd_vec.extend(spec.args);

    let env_vec: Vec<String> = spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    for (_, val) in &mut spec.env {
        val.zeroize();
    }

    let exec_cfg = CreateExecOptions {
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        tty: Some(false),
        env: Some(env_vec),
        cmd: Some(cmd_vec),
        ..Default::default()
    };

    let created = tokio::time::timeout(
        DOCKER_CONTROL_TIMEOUT,
        client.create_exec(&container, exec_cfg),
    )
    .await
    .map_err(|_| BackupExecError::Timeout("docker create_exec timed out".to_owned()))?
    .map_err(|err| {
        BackupExecError::Process(InStreamRedactor::redact_str(&format!(
            "docker create_exec on '{container}' failed: {err}"
        )))
    })?;

    let started = tokio::time::timeout(
        DOCKER_CONTROL_TIMEOUT,
        client.start_exec(
            &created.id,
            Some(StartExecOptions {
                detach: false,
                tty: false,
                output_capacity: Some(EXEC_CHUNK_BYTES),
            }),
        ),
    )
    .await
    .map_err(|_| BackupExecError::Timeout("docker start_exec timed out".to_owned()))?
    .map_err(|err| {
        BackupExecError::Process(InStreamRedactor::redact_str(&format!(
            "docker start_exec on '{container}' failed: {err}"
        )))
    })?;

    let StartExecResults::Attached {
        mut output,
        mut input,
    } = started
    else {
        return Err(BackupExecError::Process(
            "docker exec unexpectedly started detached".to_owned(),
        ));
    };

    let (tx_out, rx_out) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let exec_id = created.id;
    let program_name = spec.program;

    let wait_task = AbortOnDrop::new(tokio::spawn(async move {
        let mut stdin_task = AbortOnDrop::new(tokio::spawn(async move {
            if let Some(mut rx) = stdin_rx {
                while let Some(chunk) = rx.recv().await {
                    if input.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                if let Err(err) = input.flush().await {
                    tracing::debug!(error = %err, "docker exec stdin flush failed");
                }
            }
            if let Err(err) = input.shutdown().await {
                tracing::debug!(error = %err, "docker exec stdin shutdown failed");
            }
        }));

        let mut stderr_buf = Zeroizing::new(Vec::new());
        let io_fut = async {
            'stream: while let Some(item) = output.next().await {
                match item {
                    Ok(LogOutput::StdOut { message } | LogOutput::Console { message }) => {
                        for chunk in message.chunks(EXEC_CHUNK_BYTES) {
                            if tx_out.send(Zeroizing::new(chunk.to_vec())).await.is_err() {
                                break 'stream;
                            }
                        }
                    }
                    Ok(LogOutput::StdErr { message }) => {
                        let rem = MAX_CAPTURED_STDERR_BYTES.saturating_sub(stderr_buf.len());
                        if rem > 0 {
                            stderr_buf.extend_from_slice(&message[..message.len().min(rem)]);
                        }
                    }
                    Ok(LogOutput::StdIn { .. }) => {}
                    Err(err) => {
                        return Err(BackupExecError::Process(InStreamRedactor::redact_str(
                            &format!("docker exec stream error for {program_name}: {err}"),
                        )));
                    }
                }
            }
            Ok(())
        };

        let io_res = match tokio::time::timeout(timeout, io_fut).await {
            Ok(res) => res,
            Err(_) => {
                stdin_task.abort_now();
                return Err(BackupExecError::Timeout(format!(
                    "docker exec {program_name} timed out after {}s",
                    timeout.as_secs()
                )));
            }
        };
        if let Err(err) = stdin_task.await {
            tracing::debug!(error = %err, "docker exec stdin task join error");
        }
        io_res?;

        let exit_code = inspect_docker_exec_exit_code(&client, &exec_id).await?;
        if exit_code != 0 {
            let stderr_raw = String::from_utf8_lossy(&stderr_buf);
            let scrubbed = InStreamRedactor::redact_str(&stderr_raw);
            return Err(BackupExecError::Process(format!(
                "docker exec {program_name} exited with code {exit_code}: {}",
                scrubbed.trim()
            )));
        }
        Ok(())
    }));

    Ok(StreamingExec {
        stdout_rx: rx_out,
        wait_task,
    })
}

#[cfg(any(unix, test, feature = "test-support"))]
fn resolve_bollard_client(
    docker: Option<&DockerOps>,
    explicit_sock: Option<&Path>,
) -> Result<bollard::Docker, BackupExecError> {
    if let Some(existing) = docker.and_then(DockerOps::client) {
        return Ok(existing.clone());
    }
    #[cfg(unix)]
    {
        let sock_path = explicit_sock
            .or_else(|| {
                docker
                    .map(DockerOps::sock_path)
                    .filter(|p| !p.as_os_str().is_empty())
            })
            .unwrap_or_else(|| Path::new(DEFAULT_DOCKER_SOCK_PATH));
        if !sock_path.exists() {
            return Err(BackupExecError::Process(format!(
                "docker socket '{}' not found",
                sock_path.display()
            )));
        }
        let sock_str = sock_path.to_str().ok_or_else(|| {
            BackupExecError::InvalidInput("docker socket path must be valid UTF-8".to_owned())
        })?;
        bollard::Docker::connect_with_unix(sock_str, 30, bollard::API_DEFAULT_VERSION).map_err(
            |err| {
                BackupExecError::Process(format!(
                    "failed connecting docker socket '{}': {err}",
                    sock_path.display()
                ))
            },
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (explicit_sock, DEFAULT_DOCKER_SOCK_PATH);
        Err(BackupExecError::InvalidInput(
            "docker exec transport requires Unix Docker daemon".to_owned(),
        ))
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn inspect_docker_exec_exit_code(
    client: &bollard::Docker,
    exec_id: &str,
) -> Result<i64, BackupExecError> {
    for _ in 0..10 {
        let info = tokio::time::timeout(DOCKER_CONTROL_TIMEOUT, client.inspect_exec(exec_id))
            .await
            .map_err(|_| BackupExecError::Timeout("docker inspect_exec timed out".to_owned()))?
            .map_err(|err| {
                BackupExecError::Process(InStreamRedactor::redact_str(&format!(
                    "docker inspect_exec failed: {err}"
                )))
            })?;
        if info.running == Some(true) {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        return info.exit_code.ok_or_else(|| {
            BackupExecError::Process("docker inspect_exec missing exit code".to_owned())
        });
    }
    Err(BackupExecError::Process(
        "docker exec remained running after output stream closed".to_owned(),
    ))
}

#[cfg(not(any(unix, test, feature = "test-support")))]
async fn spawn_docker_streaming_exec(
    _spec: ExecSpec,
    _docker: Option<&DockerOps>,
    _stdin_rx: Option<mpsc::Receiver<Zeroizing<Vec<u8>>>>,
    _timeout: Duration,
) -> Result<StreamingExec, BackupExecError> {
    let _ = DEFAULT_DOCKER_SOCK_PATH;
    Err(BackupExecError::InvalidInput(
        "docker exec transport requires Unix Docker daemon".to_owned(),
    ))
}
