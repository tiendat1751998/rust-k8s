//! Bounded, cancel-safe streaming RPC command dispatcher over existing `TunnelFrame` `stream_id` (`StreamData`/`StreamClose`).

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, NodeLeaseCapability,
    STREAM_OUTPUT_CHANNEL_CAP, StreamOutputChunk, TUNNEL_PROTOCOL_VERSION, TunnelFrame,
    ValidatedUnitName,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::config::child_env::{STREAM_FOLLOW_MAX_DURATION, STREAM_JOURNAL_ONESHOT_TIMEOUT};
use crate::db_ops::DbOpsService;
use crate::docker_compose_cli::DockerComposeRunner;
use crate::docker_ops::DockerOps;
use crate::git_deploy::GitDeployService;
use crate::host_ops::validate_systemd_unit_denylist_only;
use crate::process_guard::{
    ChildEnvMode, StreamEmitter, StreamingCommandSpec, run_streaming_command,
};
use crate::rpc_auth::RpcExecutionContext;
use crate::script_runner::ScriptRunner;
use crate::sysops::HostSysOpsService;

#[derive(Clone)]
struct StreamEntry {
    gen_id: u64,
    tx: mpsc::Sender<TunnelFrame>,
    cancel: CancellationToken,
}

/// Active multiplexed stream registry scoped to one tunnel session (`StreamData` / `StreamClose`).
/// Rejects duplicate active `stream_id` registrations (`ErrorCode::Conflict`) and tags each entry
/// with a monotonic generation ID so stale cleanup can never cancel or evict a newer stream.
#[derive(Clone)]
pub struct StreamRegistry {
    streams: Arc<Mutex<HashMap<u64, StreamEntry>>>,
    next_gen: Arc<AtomicU64>,
    session_cancel: CancellationToken,
}

impl StreamRegistry {
    pub fn new(session_cancel: CancellationToken) -> Self {
        Self {
            streams: Arc::new(Mutex::new(HashMap::new())),
            next_gen: Arc::new(AtomicU64::new(1)),
            session_cancel,
        }
    }

    pub fn standalone() -> Self {
        Self::new(CancellationToken::new())
    }

    /// Registers a new active stream, returning `Err(ErrorCode::Conflict)` if `stream_id` is already active.
    pub fn try_register(
        &self,
        stream_id: u64,
        capacity: usize,
    ) -> Result<(mpsc::Receiver<TunnelFrame>, CancellationToken, u64), ErrorCode> {
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(&stream_id) {
            return Err(ErrorCode::Conflict);
        }
        let gen_id = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let cancel = self.session_cancel.child_token();
        let entry = StreamEntry {
            gen_id,
            tx,
            cancel: cancel.clone(),
        };
        guard.insert(stream_id, entry);
        Ok((rx, cancel, gen_id))
    }

    pub fn dispatch_inbound(&self, frame: TunnelFrame) {
        let sid = frame.stream_id;
        let entry = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if frame.kind == FrameKind::StreamClose {
                guard.remove(&sid)
            } else {
                guard.get(&sid).cloned()
            }
        };
        if let Some(entry) = entry {
            if frame.kind == FrameKind::StreamClose {
                entry.cancel.cancel();
            }
            if let Err(err) = entry.tx.try_send(frame) {
                tracing::debug!(stream_id = sid, error = %err, "dropped stream input frame");
            }
        }
    }

    /// Removes and cancels `stream_id` ONLY when its stored generation matches `expected_gen`.
    pub fn remove_generation(&self, stream_id: u64, expected_gen: u64) {
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard
            .get(&stream_id)
            .is_some_and(|e| e.gen_id == expected_gen)
            && let Some(entry) = guard.remove(&stream_id)
        {
            entry.cancel.cancel();
        }
    }

    pub fn remove(&self, stream_id: u64) {
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = guard.remove(&stream_id) {
            entry.cancel.cancel();
        }
    }

    pub fn close_all(&self) {
        self.session_cancel.cancel();
        let mut guard = self
            .streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, entry) in guard.drain() {
            entry.cancel.cancel();
        }
    }

    pub fn session_token(&self) -> &CancellationToken {
        &self.session_cancel
    }
}

/// Shared subsystem handles required to spawn bounded streaming command tasks.
pub(crate) struct StreamDispatchDeps<'a> {
    pub(crate) docker: &'a DockerOps,
    pub(crate) script_runner: &'a ScriptRunner,
    pub(crate) sysops: &'a HostSysOpsService,
    pub(crate) docker_compose: &'a DockerComposeRunner,
    pub(crate) git_deploy: &'a GitDeployService,
    pub(crate) db_ops: &'a DbOpsService,
    pub(crate) exec_ctx: &'a RpcExecutionContext,
    pub(crate) stall_timeout: Duration,
    pub(crate) active_streams_sem: &'a Arc<Semaphore>,
    pub(crate) tail_streams_sem: &'a Arc<Semaphore>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) journalctl_override: Option<&'a str>,
}

/// Validates fail-closed gates and opens a bounded streaming RPC session on `stream_id`.
pub(crate) fn dispatch_streaming_command(
    stream_id: u64,
    cmd: AgentCommand,
    deps: StreamDispatchDeps<'_>,
    outbound: mpsc::Sender<TunnelFrame>,
    streams: &StreamRegistry,
) -> AgentResponse {
    match cmd {
        AgentCommand::StreamGitDeployBuild(req) => {
            if !deps.git_deploy.is_enabled() {
                return AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "git deploy is disabled (AGENT_ENABLE_GIT_DEPLOY is false)".to_owned(),
                };
            }
            let git_deploy = deps.git_deploy.clone();
            let sysops = deps.sysops.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                None,
                move |em, cancel| async move {
                    git_deploy
                        .execute_build_stream(*req, &sysops, &em, &cancel)
                        .await;
                },
            )
        }
        AgentCommand::StreamScriptExecution(req) => {
            let lease_script = deps
                .exec_ctx
                .has_capability(NodeLeaseCapability::ScriptRunner);
            if !deps.script_runner.is_enabled() && !lease_script {
                return AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "script runner requires a signed ScriptRunner lease or AGENT_ENABLE_SCRIPT_RUNNER=true"
                        .to_owned(),
                };
            }
            let runner = deps.script_runner.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                None,
                move |em, cancel| async move {
                    runner
                        .run_script_stream_with_lease(req, &em, &cancel, lease_script)
                        .await;
                },
            )
        }
        AgentCommand::StreamComposeAction(req) => {
            let compose = deps.docker_compose.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                None,
                move |em, cancel| async move {
                    compose.execute_stream(*req, &em, &cancel).await;
                },
            )
        }
        AgentCommand::StreamDockerPull(req) => {
            let docker = deps.docker.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                None,
                move |em, cancel| async move {
                    docker.stream_pull_docker_image(req, &em, &cancel).await;
                },
            )
        }
        AgentCommand::StreamDockerLogs {
            container_id,
            tail,
            timestamps,
            follow,
        } => {
            let docker = deps.docker.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                Some(deps.tail_streams_sem),
                move |em, cancel| async move {
                    docker
                        .stream_container_logs(
                            &container_id,
                            tail,
                            timestamps,
                            follow,
                            &em,
                            &cancel,
                        )
                        .await;
                },
            )
        }
        AgentCommand::StreamHostJournal {
            unit,
            lines,
            follow,
        } => {
            if let Err((code, message)) = validate_systemd_unit_denylist_only(&unit) {
                return AgentResponse::Error { code, message };
            }
            #[cfg(any(test, feature = "test-support"))]
            let program = deps.journalctl_override.unwrap_or("journalctl").to_owned();
            #[cfg(not(any(test, feature = "test-support")))]
            let program = "journalctl".to_owned();

            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                Some(deps.tail_streams_sem),
                move |em, cancel| async move {
                    stream_host_journal(&program, &unit, lines, follow, &em, &cancel).await;
                },
            )
        }
        AgentCommand::StreamAptUpgrade(req) => {
            let apt_lease = deps
                .exec_ctx
                .has_capability(NodeLeaseCapability::SystemdMutate)
                || deps
                    .exec_ctx
                    .has_capability(NodeLeaseCapability::FirewallAndHardening);
            if !deps.sysops.cfg.allow_apt && !apt_lease {
                return AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message:
                        "host sysops `apt packages` is disabled (AGENT_ENABLE_SYSOPS is false)"
                            .to_owned(),
                };
            }
            let sysops = deps.sysops.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                None,
                move |em, cancel| async move {
                    sysops
                        .upgrade_packages_stream_with_lease(req, &em, &cancel, apt_lease)
                        .await;
                },
            )
        }
        AgentCommand::StreamDbDump(req) => {
            let db_ops = deps.db_ops.scoped_for_rpc(
                deps.exec_ctx
                    .has_capability(NodeLeaseCapability::DbMutations),
                &deps.exec_ctx.unsealed_secrets,
            );
            if !db_ops.is_enabled() {
                return AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "db ops is disabled (AGENT_ENABLE_DB_OPS is false)".to_owned(),
                };
            }
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                None,
                move |em, cancel| async move {
                    db_ops.stream_dump(*req, em, cancel).await;
                },
            )
        }
        AgentCommand::StreamSwarmServiceLogs {
            service_id,
            tail_lines,
            follow,
        } => {
            let docker = deps.docker.clone();
            spawn_chunk_stream(
                stream_id,
                deps.stall_timeout,
                outbound,
                streams,
                deps.active_streams_sem,
                Some(deps.tail_streams_sem),
                move |em, cancel| async move {
                    docker
                        .stream_swarm_service_logs(
                            &service_id,
                            tail_lines,
                            true,
                            follow,
                            &em,
                            &cancel,
                        )
                        .await;
                },
            )
        }
        _ => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "non-streaming command routed to streaming dispatcher".to_owned(),
        },
    }
}

/// Bridges a bounded `mpsc::channel(STREAM_OUTPUT_CHANNEL_CAP)` producer into `TunnelFrame` `StreamData`
/// frames on `stream_id`, enforcing active/tail stream permits, `stream_id` uniqueness, `stall_timeout`,
/// cancel-safe teardown on `StreamClose`, and generation-guarded registry cleanup.
pub(crate) fn spawn_chunk_stream<F, Fut>(
    stream_id: u64,
    stall_timeout: Duration,
    outbound: mpsc::Sender<TunnelFrame>,
    streams: &StreamRegistry,
    active_streams_sem: &Arc<Semaphore>,
    tail_streams_sem: Option<&Arc<Semaphore>>,
    producer: F,
) -> AgentResponse
where
    F: FnOnce(StreamEmitter, CancellationToken) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let Ok(active_permit) = Arc::clone(active_streams_sem).try_acquire_owned() else {
        return AgentResponse::Error {
            code: ErrorCode::RateLimited,
            message: "maximum concurrent active streams reached on this agent".to_owned(),
        };
    };
    let tail_permit: Option<OwnedSemaphorePermit> = match tail_streams_sem {
        Some(sem) => match Arc::clone(sem).try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                return AgentResponse::Error {
                    code: ErrorCode::RateLimited,
                    message:
                        "maximum concurrent live log/journal tail streams reached on this agent"
                            .to_owned(),
                };
            }
        },
        None => None,
    };

    let (_inbound_rx, cancel, gen_id) = match streams.try_register(stream_id, 4) {
        Ok(reg) => reg,
        Err(code) => {
            return AgentResponse::Error {
                code,
                message: format!("stream_id {stream_id} is already active"),
            };
        }
    };
    let streams_cleanup = streams.clone();
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<StreamOutputChunk>(STREAM_OUTPUT_CHANNEL_CAP);
    let emitter = StreamEmitter::new(chunk_tx, stall_timeout);
    let prod_cancel = cancel.clone();

    let prod_handle = tokio::spawn(async move {
        producer(emitter, prod_cancel).await;
    });

    tokio::spawn(async move {
        let _active_guard = active_permit;
        let _tail_guard = tail_permit;
        while let Some(chunk) = chunk_rx.recv().await {
            let frame = match TunnelFrame::encode_stream_chunk(stream_id, &chunk) {
                Ok(f) => f,
                Err(err) => {
                    tracing::warn!(stream_id, error = %err, "failed encoding StreamOutputChunk frame");
                    continue;
                }
            };
            match tokio::time::timeout(stall_timeout, outbound.send(frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => {
                    tracing::debug!(
                        stream_id,
                        "stream outbound closed or stalled; cancelling producer"
                    );
                    cancel.cancel();
                    break;
                }
            }
        }

        // Drop chunk_rx first so any blocked emitter wakes immediately, then cancel & await producer reap.
        drop(chunk_rx);
        if !prod_handle.is_finished() {
            cancel.cancel();
        }
        if let Err(err) = prod_handle.await {
            tracing::debug!(stream_id, error = ?err, "stream producer task join error");
        }

        let close_frame = TunnelFrame {
            version: TUNNEL_PROTOCOL_VERSION,
            kind: FrameKind::StreamClose,
            stream_id,
            payload: Vec::new(),
        };
        if tokio::time::timeout(stall_timeout, outbound.send(close_frame))
            .await
            .is_err()
        {
            tracing::debug!(stream_id, "terminal StreamClose send dropped or timed out");
        }
        streams_cleanup.remove_generation(stream_id, gen_id);
    });

    AgentResponse::StreamOpened { stream_id }
}

async fn stream_host_journal(
    program: &str,
    unit: &ValidatedUnitName,
    lines: u32,
    follow: bool,
    emitter: &StreamEmitter,
    cancel: &CancellationToken,
) {
    if let Err((code, message)) = validate_systemd_unit_denylist_only(unit) {
        emitter.finish_error(code, message).await;
        return;
    }

    let clamped_lines = if follow {
        lines.min(1000)
    } else {
        lines.clamp(1, 1000)
    };
    let mut args = vec![
        "-u".to_owned(),
        unit.as_str().to_owned(),
        "-n".to_owned(),
        clamped_lines.to_string(),
        "--no-pager".to_owned(),
        "-o".to_owned(),
        "short-iso".to_owned(),
    ];
    if follow {
        args.push("-f".to_owned());
    }

    let timeout = if follow {
        STREAM_FOLLOW_MAX_DURATION
    } else {
        STREAM_JOURNAL_ONESHOT_TIMEOUT
    };
    let spec = StreamingCommandSpec {
        program: program.to_owned(),
        args,
        cwd: None,
        env_mode: ChildEnvMode::MinimalSystemd,
        extra_env: Vec::new(),
        timeout,
        capture_tail_bytes: 0,
    };

    match run_streaming_command(&spec, emitter, cancel).await {
        Ok(out) => {
            if out.stalled {
                return;
            }
            if out.cancelled {
                emitter.finish_done(-1, None).await;
            } else if out.timed_out {
                emitter
                    .finish_error(
                        ErrorCode::UpstreamTimeout,
                        format!("journalctl timed out after {}s", timeout.as_secs()),
                    )
                    .await;
            } else {
                emitter.finish_done(out.exit_code, None).await;
            }
        }
        Err(err) => {
            let (code, message) = err.into_error_pair();
            emitter.finish_error(code, message).await;
        }
    }
}
