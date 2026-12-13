//! Out-of-TX secret decryption and target-specific deploy execution (edge agent RPC & K8s SSA).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Instant;

use common::{
    AgentCommand, AgentResponse, Capability, DeployReleaseStatus, DeployRuntimeEnvSecret,
    DeploySlot, ErrorCode, GitDeployBuildRequest, GitDeployOutcome, GitDeployRollbackRequest,
    GitFetchManifestRequest, MAX_DEPLOY_BUILD_LOG_BYTES, NodeId, StreamFd, StreamOutputChunk,
    WorkspaceId, sha256_hex,
};
use secrecy::SecretString;
use sqlx::Row;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::auth::WorkspaceRole;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::inventory::stream_bridge::{
    append_bounded_log, decode_and_scrub_stream_chunk, open_bridged_agent_stream,
};
use crate::inventory::{StreamChunk, StreamPoolKind};
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s_ops::{
    apply_k8s_manifests, escalate_if_live_pod_spec_privileged, validate_k8s_multi_manifests,
};
use crate::workloads::registries::decrypt_registries_outside_tx;

use super::env_vars::compute_env_value_fingerprint;
use super::runner::{DeployExecMode, DeployReleaseJob, update_release_phase};
use super::spec::validate_repo_url;
use super::{DeployReleaseState, deploy_token_aad, env_var_aad, scrub_deploy_text};

pub(crate) const MAX_RELEASE_ERROR_BYTES: usize = 4_096;
const MIN_SCRUB_LITERAL_LEN: usize = 4;

pub(crate) struct LoadedDeployMaterials {
    pub deploy_token: Option<SecretString>,
    pub build_args: BTreeMap<String, String>,
    pub env_vars: Vec<DeployRuntimeEnvSecret>,
    pub registries: Vec<common::EphemeralRegistryAuth>,
    pub cluster_relay_node_id: Option<NodeId>,
    pub scrub_literals: Vec<Zeroizing<String>>,
    pub env_fingerprints: BTreeMap<String, String>,
}

pub(crate) struct TerminalDeployOutcome {
    pub succeeded: bool,
    pub release_status: DeployReleaseState,
    pub commit_sha: Option<String>,
    pub image_tag: Option<String>,
    pub active_slot: Option<DeploySlot>,
    pub active_upstream_port: Option<u16>,
    pub nginx_vhost_filename: Option<String>,
    pub build_log: String,
    pub log_truncated: bool,
    pub error_message: Option<String>,
    pub duration_ms: i64,
    pub terminal_chunk: Option<StreamOutputChunk>,
}

async fn decrypt_utf8_outside_tx(
    state: &AppState,
    ws_id: WorkspaceId,
    aad: &str,
    blob: &[u8],
    label: &str,
) -> Result<String, AppError> {
    let raw = state.crypto.decrypt(ws_id, aad, blob).await?;
    let mut bytes = raw.to_vec();
    String::from_utf8(std::mem::take(&mut bytes)).map_err(|_| {
        AppError::new(
            ErrorCode::InternalError,
            format!("decrypted {label} is not UTF-8"),
        )
    })
}

pub(crate) async fn load_and_decrypt_materials(
    job: &DeployReleaseJob,
) -> Result<LoadedDeployMaterials, AppError> {
    let (ws_id, app_id) = (job.app.workspace_id, job.app.id);
    let (token_enc, env_rows, relay_node_id) = {
        let mut tx = begin_workspace_tx(&job.state.pool, ws_id).await?;
        let token_enc: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT deploy_token_enc FROM deploy_apps WHERE id = $1 AND workspace_id = $2",
        )
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        let rows = sqlx::query(
            "SELECT env_key, value_enc, is_secret, is_build_arg \
             FROM deploy_env_vars WHERE app_id = $1 AND workspace_id = $2 ORDER BY env_key ASC",
        )
        .bind(app_id)
        .bind(ws_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
        let relay: Option<Uuid> = match job.app.cluster_id {
            Some(cid) => sqlx::query_scalar(
                "SELECT relay_node_id FROM clusters WHERE id = $1 AND workspace_id = $2",
            )
            .bind(cid.as_uuid())
            .bind(ws_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .flatten(),
            None => None,
        };
        tx.commit().await?;
        let mut parsed = Vec::with_capacity(rows.len());
        for r in rows {
            parsed.push((
                r.try_get::<String, _>("env_key")?,
                r.try_get::<Vec<u8>, _>("value_enc")?,
                r.try_get::<bool, _>("is_secret")?,
                r.try_get::<bool, _>("is_build_arg")?,
            ));
        }
        (token_enc, parsed, relay.map(NodeId::from_uuid))
    };

    let mut scrub_literals: Vec<Zeroizing<String>> = Vec::new();
    let deploy_token = match token_enc {
        Some(blob) => {
            let text = decrypt_utf8_outside_tx(
                &job.state,
                ws_id,
                &deploy_token_aad(app_id),
                &blob,
                "deploy token",
            )
            .await?;
            if text.len() >= MIN_SCRUB_LITERAL_LEN {
                scrub_literals.push(Zeroizing::new(text.clone()));
            }
            Some(SecretString::from(text))
        }
        None => None,
    };

    let mut build_args = BTreeMap::new();
    let mut env_vars = Vec::new();
    let mut env_fingerprints = BTreeMap::new();
    for (key, enc, is_secret, is_build_arg) in env_rows {
        let text = decrypt_utf8_outside_tx(
            &job.state,
            ws_id,
            &env_var_aad(app_id, &key),
            &enc,
            "deploy env variable",
        )
        .await?;
        let fp = compute_env_value_fingerprint(
            job.state.audit_chain_key.as_bytes(),
            ws_id,
            app_id,
            &key,
            text.as_bytes(),
        );
        env_fingerprints.insert(key.clone(), fp);
        if is_secret && text.len() >= MIN_SCRUB_LITERAL_LEN {
            scrub_literals.push(Zeroizing::new(text.clone()));
        }
        if is_build_arg && !is_secret {
            build_args.insert(key, text);
        } else {
            env_vars.push(DeployRuntimeEnvSecret {
                key,
                value: SecretString::from(text),
            });
        }
    }

    let registries = decrypt_registries_outside_tx(&job.state, ws_id, &job.registry_ids).await?;
    for reg in &registries {
        if reg.secret.len() >= MIN_SCRUB_LITERAL_LEN {
            scrub_literals.push(Zeroizing::new(reg.secret.as_str().to_owned()));
        }
    }
    scrub_literals.sort_by_key(|s| std::cmp::Reverse(s.len()));

    Ok(LoadedDeployMaterials {
        deploy_token,
        build_args,
        env_vars,
        registries,
        cluster_relay_node_id: relay_node_id,
        scrub_literals,
        env_fingerprints,
    })
}

pub(crate) async fn execute_k8s_manifest_release(
    job: &DeployReleaseJob,
    materials: &LoadedDeployMaterials,
    pinned_commit_sha: Option<String>,
    started: Instant,
) -> Result<TerminalDeployOutcome, AppError> {
    // Re-validate repo_url at execution time so tightened ALLOW_PRIVATE_GIT_CIDRS blocks pre-existing apps.
    validate_repo_url(&job.state, &job.app.repo_url)?;
    let fetch_node = job
        .app
        .node_id
        .or(materials.cluster_relay_node_id)
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "k8s_manifest app requires node_id or cluster relay_node_id to fetch manifests",
            )
        })?;
    let cluster_id = job.app.cluster_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::InternalError,
            "k8s_manifest app missing cluster_id",
        )
    })?;
    let app_ns = job.app.k8s_namespace.as_deref().ok_or_else(|| {
        AppError::new(
            ErrorCode::InternalError,
            "k8s_manifest app missing k8s_namespace",
        )
    })?;
    let manifest_path = job.app.manifest_path.clone().ok_or_else(|| {
        AppError::new(
            ErrorCode::InternalError,
            "k8s_manifest app missing manifest_path",
        )
    })?;
    let timeout = job.state.config.deploy.build_rpc_timeout;
    let cmd = AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
        slug: job.app.slug.clone(),
        repo_url: job.app.repo_url.clone(),
        branch: job.branch.clone(),
        pinned_commit_sha,
        manifest_path,
        deploy_username: job.app.git_username.clone(),
        deploy_token: materials.deploy_token.clone(),
        timeout_secs: u32::try_from(timeout.as_secs().clamp(30, 540)).ok(),
    }));
    cmd.validate()?;

    let fetched = match job
        .state
        .tunnel_hub
        .dispatch_rpc_in_workspace(job.app.workspace_id, fetch_node, cmd, timeout)
        .await?
    {
        AgentResponse::GitManifestFetched(f) => f,
        AgentResponse::Error { code, message } => return Err(AppError::new(code, message)),
        other => {
            return Err(AppError::new(
                ErrorCode::AgentUnreachable,
                format!("unexpected agent response for GitFetchManifest: {other:?}"),
            ));
        }
    };

    let actual_sha = sha256_hex(fetched.manifest_yaml.as_bytes());
    if !bool::from(
        actual_sha
            .as_bytes()
            .ct_eq(fetched.manifest_sha256.to_ascii_lowercase().as_bytes()),
    ) {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "fetched Kubernetes manifest SHA-256 digest mismatch",
        ));
    }

    update_release_phase(
        &job.state,
        job.app.workspace_id,
        job.app.id,
        job.release_id,
        DeployReleaseState::Deploying,
    )
    .await?;
    job.stream_handle.send_chunk(StreamOutputChunk::Phase {
        seq: 1,
        phase: "deploy".to_owned(),
        message: format!("Applying Kubernetes manifests to namespace `{app_ns}`"),
    });

    let mut docs = validate_k8s_multi_manifests(&fetched.manifest_yaml, app_ns, false)?;
    let app_allows_privileged_k8s = job.app.is_kube_system() && job.app.require_approval;
    for doc in &docs {
        if doc.is_cluster_scoped {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "cluster-scoped manifest '{} {}' is forbidden in Git-to-Deploy manifests",
                    doc.kind, doc.name
                ),
            ));
        }
        if doc.is_privileged_scope && !app_allows_privileged_k8s {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "privileged-scope manifest '{} {}' (RBAC, ServiceAccount, custom SA, Secret mount, or kube-system) is forbidden for non-privileged Git-to-Deploy apps",
                    doc.kind, doc.name
                ),
            ));
        }
        let doc_ns = doc.namespace.as_deref().unwrap_or(app_ns);
        if !doc_ns.eq_ignore_ascii_case(app_ns) {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "manifest '{} {}' namespace '{}' does not match pinned app namespace '{}'",
                    doc.kind, doc.name, doc_ns, app_ns
                ),
            ));
        }
        job.policy.require_deploy_app(
            Capability::DeployTrigger,
            job.app.id,
            job.app.node_id,
            Some(cluster_id),
            Some(doc_ns),
            WorkspaceRole::Operator,
        )?;
    }

    let client =
        resolve_workspace_k8s_client_pg(&job.state, job.app.workspace_id, Some(cluster_id))
            .await?
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::NotFound,
                    "Kubernetes cluster not found for deploy app",
                )
            })?
            .with_mutation_timeout();
    for doc in &mut docs {
        if !app_allows_privileged_k8s {
            escalate_if_live_pod_spec_privileged(&client, doc).await?;
            if doc.is_privileged_scope {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "live workload '{} {}' runs with privileged PodSpec settings and cannot be patched by a non-privileged Git-to-Deploy app",
                        doc.kind, doc.name
                    ),
                ));
            }
            doc.disable_unspecified_automount_sa_token();
        }
    }
    let applied = apply_k8s_manifests(&client, &docs).await?;
    let mut lines = vec![format!(
        "Fetched {} @ {} (sha256={})",
        fetched.manifest_path, fetched.commit_sha, fetched.manifest_sha256
    )];
    for item in &applied {
        let ns = item.namespace.as_deref().unwrap_or("<cluster>");
        lines.push(format!(
            "{} {}/{}: {}",
            item.kind, ns, item.name, item.action
        ));
    }
    let (log, trunc) = scrub_deploy_text(
        &lines.join("\n"),
        &materials.scrub_literals,
        MAX_DEPLOY_BUILD_LOG_BYTES,
    );
    job.stream_handle.send_chunk(StreamOutputChunk::Log {
        seq: 2,
        fd: StreamFd::Stdout,
        data: format!("{log}\n"),
    });
    let terminal_chunk = StreamOutputChunk::Done {
        seq: 3,
        exit_code: 0,
        summary_json: Some(serde_json::json!({
            "release_id": job.release_id,
            "slug": &job.app.slug,
            "status": "succeeded",
            "commit_sha": &fetched.commit_sha,
        })),
    };
    Ok(TerminalDeployOutcome {
        succeeded: true,
        release_status: DeployReleaseState::Succeeded,
        commit_sha: Some(fetched.commit_sha),
        image_tag: None,
        active_slot: None,
        active_upstream_port: None,
        nginx_vhost_filename: None,
        build_log: log,
        log_truncated: trunc,
        error_message: None,
        duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
        terminal_chunk: Some(terminal_chunk),
    })
}

async fn flush_deploy_release_log_incremental(
    state: &AppState,
    ws_id: WorkspaceId,
    release_id: Uuid,
    log: &str,
    truncated: bool,
) {
    match begin_workspace_tx(&state.pool, ws_id).await {
        Ok(mut tx) => {
            let upd = sqlx::query(
                "UPDATE deploy_releases \
                 SET build_log = $3, log_truncated = $4 \
                 WHERE id = $1 AND workspace_id = $2 \
                   AND status IN ('queued', 'building', 'deploying')",
            )
            .bind(release_id)
            .bind(ws_id.as_uuid())
            .bind(log)
            .bind(truncated)
            .execute(&mut *tx)
            .await;
            match upd {
                Ok(_) => {
                    if let Err(err) = tx.commit().await {
                        tracing::warn!(error = ?err, %release_id, "incremental deploy log commit failed");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = ?err, %release_id, "incremental deploy log update failed");
                }
            }
        }
        Err(err) => {
            tracing::warn!(error = ?err, %release_id, "incremental deploy log tx begin failed");
        }
    }
}

fn outcome_from_git_deploy_result(
    job: &DeployReleaseJob,
    materials: &LoadedDeployMaterials,
    res: GitDeployOutcome,
    streamed_log: Option<(String, bool)>,
    started: Instant,
) -> TerminalDeployOutcome {
    let (build_log, log_truncated) = match streamed_log {
        Some((acc, acc_trunc)) if !acc.is_empty() => (acc, acc_trunc || res.truncated),
        _ => {
            let (scrubbed, trunc_more) = scrub_deploy_text(
                &res.build_log,
                &materials.scrub_literals,
                MAX_DEPLOY_BUILD_LOG_BYTES,
            );
            (scrubbed, res.truncated || trunc_more)
        }
    };
    let err_msg = res
        .error_message
        .as_deref()
        .map(|m| scrub_deploy_text(m, &materials.scrub_literals, MAX_RELEASE_ERROR_BYTES).0);
    let is_explicit_rollback = matches!(job.mode, DeployExecMode::DockerfileRollback { .. });
    let succeeded = if is_explicit_rollback {
        matches!(
            res.status,
            DeployReleaseStatus::RolledBack | DeployReleaseStatus::Succeeded
        ) && err_msg.is_none()
    } else {
        res.status == DeployReleaseStatus::Succeeded
    };
    let release_status = if succeeded {
        DeployReleaseState::Succeeded
    } else if res.status == DeployReleaseStatus::RolledBack {
        DeployReleaseState::RolledBack
    } else {
        DeployReleaseState::Failed
    };
    let fallback_sha = match &job.mode {
        DeployExecMode::DockerfileRollback { commit_sha, .. } => commit_sha.clone(),
        DeployExecMode::Build { .. } => None,
    };
    TerminalDeployOutcome {
        succeeded,
        release_status,
        commit_sha: res.commit_sha.or(fallback_sha),
        image_tag: res.image_tag,
        active_slot: res.active_slot,
        active_upstream_port: res.active_upstream_port,
        nginx_vhost_filename: res.nginx_vhost_filename,
        build_log,
        log_truncated,
        error_message: err_msg,
        duration_ms: i64::try_from(res.duration_ms)
            .unwrap_or_else(|_| i64::try_from(started.elapsed().as_millis()).unwrap_or(0)),
        terminal_chunk: None,
    }
}

pub(crate) async fn execute_agent_deploy_release(
    job: &DeployReleaseJob,
    materials: &LoadedDeployMaterials,
    started: Instant,
) -> Result<TerminalDeployOutcome, AppError> {
    let node_id = job.app.node_id.ok_or_else(|| {
        AppError::new(
            ErrorCode::InternalError,
            "deploy app missing target node_id",
        )
    })?;
    let timeout = job.state.config.deploy.build_rpc_timeout;
    match &job.mode {
        DeployExecMode::DockerfileRollback { image_tag, .. } => {
            update_release_phase(
                &job.state,
                job.app.workspace_id,
                job.app.id,
                job.release_id,
                DeployReleaseState::Deploying,
            )
            .await?;
            let cmd = AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: job.release_id,
                slug: job.app.slug.clone(),
                image_tag: image_tag.clone(),
                env_vars: materials.env_vars.clone(),
                replace_env: true,
                target_port: job.app.target_port,
                host_port: job.app.host_port,
                allow_privileged_ports: job.app.has_privileged_host_port(),
                nginx_auto_proxy: job.app.nginx_auto_proxy,
                public_domain: job.app.public_domain.clone(),
                active_slot: job.app.active_slot,
            }));
            cmd.validate()?;
            match job
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(job.app.workspace_id, node_id, cmd, timeout)
                .await?
            {
                AgentResponse::GitDeployResult(res) => {
                    let mut outcome =
                        outcome_from_git_deploy_result(job, materials, res, None, started);
                    if !outcome.build_log.is_empty() {
                        job.stream_handle.send_chunk(StreamOutputChunk::Log {
                            seq: 1,
                            fd: StreamFd::Stdout,
                            data: outcome.build_log.clone(),
                        });
                    }
                    outcome.terminal_chunk = Some(if outcome.succeeded {
                        StreamOutputChunk::Done {
                            seq: 2,
                            exit_code: 0,
                            summary_json: Some(serde_json::json!({
                                "release_id": job.release_id,
                                "status": outcome.release_status.as_str(),
                                "active_slot": outcome.active_slot,
                                "active_upstream_port": outcome.active_upstream_port,
                                "nginx_vhost_filename": &outcome.nginx_vhost_filename,
                            })),
                        }
                    } else {
                        StreamOutputChunk::Error {
                            seq: 2,
                            code: ErrorCode::InternalError,
                            message: outcome
                                .error_message
                                .clone()
                                .unwrap_or_else(|| "rollback failed".to_owned()),
                        }
                    });
                    Ok(outcome)
                }
                AgentResponse::Error { code, message } => Err(AppError::new(code, message)),
                other => Err(AppError::new(
                    ErrorCode::AgentUnreachable,
                    format!("unexpected agent response for rollback command: {other:?}"),
                )),
            }
        }
        DeployExecMode::Build { pinned_commit_sha } => {
            execute_agent_stream_build_release(
                job,
                materials,
                node_id,
                pinned_commit_sha.clone(),
                started,
            )
            .await
        }
    }
}

async fn execute_agent_stream_build_release(
    job: &DeployReleaseJob,
    materials: &LoadedDeployMaterials,
    node_id: NodeId,
    pinned_commit_sha: Option<String>,
    started: Instant,
) -> Result<TerminalDeployOutcome, AppError> {
    // Re-validate repo_url at execution time so tightened ALLOW_PRIVATE_GIT_CIDRS blocks pre-existing apps.
    validate_repo_url(&job.state, &job.app.repo_url)?;
    let cancel_tok = job.stream_handle.cancel_token();
    if cancel_tok.is_cancelled() {
        return Ok(cancelled_deploy_outcome(String::new(), false, 1, started));
    }

    let timeout = job.state.config.deploy.build_rpc_timeout;
    let cmd = AgentCommand::StreamGitDeployBuild(Box::new(GitDeployBuildRequest {
        release_id: job.release_id,
        slug: job.app.slug.clone(),
        repo_url: job.app.repo_url.clone(),
        branch: job.branch.clone(),
        pinned_commit_sha,
        build_kind: job.app.build_kind,
        dockerfile_path: job.app.dockerfile_path.clone(),
        build_context_dir: Some(job.app.build_context_dir.clone()),
        compose_path: job.app.compose_path.clone(),
        build_args: materials.build_args.clone(),
        env_vars: materials.env_vars.clone(),
        target_port: job.app.target_port,
        host_port: job.app.host_port,
        allow_bind_mounts: job.app.allow_bind_mounts,
        allow_privileged_ports: job.app.has_privileged_host_port(),
        allow_existing_volumes: job.app.allow_existing_volumes,
        healthcheck_kind: job.app.healthcheck_kind,
        healthcheck_path: job.app.healthcheck_path.clone(),
        healthcheck_timeout_secs: job.app.healthcheck_timeout_secs,
        nginx_auto_proxy: job.app.nginx_auto_proxy,
        public_domain: job.app.public_domain.clone(),
        active_slot: job.app.active_slot,
        active_upstream_port: job.app.active_upstream_port,
        memory_mb: job.app.memory_mb,
        cpu_millicores: job.app.cpu_millicores,
        docker_network: job.app.docker_network.clone(),
        volume_bindings: job.app.volume_bindings.clone(),
        deploy_username: job.app.git_username.clone(),
        deploy_token: materials.deploy_token.clone(),
        registries: materials.registries.clone(),
        timeout_secs: u32::try_from(timeout.as_secs().clamp(30, 540)).ok(),
    }));
    cmd.validate()?;

    let mut bridged = open_bridged_agent_stream(
        &job.state,
        StreamPoolKind::Mutation,
        job.app.workspace_id,
        None,
        node_id,
        cmd,
    )
    .await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let flush_bytes_threshold = job.state.config.stream_bridge.db_flush_bytes;
    let mut flush_tick = tokio::time::interval(job.state.config.stream_bridge.db_flush_interval);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush_tick.tick().await;

    let mut accumulated_log = String::new();
    let mut log_truncated = false;
    let mut pending_bytes: usize = 0;
    let mut last_seen_seq: u64 = 0;
    let mut entered_deploying = false;

    loop {
        tokio::select! {
            biased;
            () = cancel_tok.cancelled() => {
                bridged.close().await;
                if pending_bytes > 0 {
                    flush_deploy_release_log_incremental(
                        &job.state,
                        job.app.workspace_id,
                        job.release_id,
                        &accumulated_log,
                        log_truncated,
                    )
                    .await;
                    job.stream_handle.mark_flushed_seq(last_seen_seq);
                }
                return Ok(cancelled_deploy_outcome(
                    accumulated_log,
                    log_truncated,
                    last_seen_seq.saturating_add(1),
                    started,
                ));
            }
            () = tokio::time::sleep_until(deadline) => {
                bridged.close().await;
                let msg = format!("deployment timed out after {}s", timeout.as_secs());
                return Ok(TerminalDeployOutcome {
                    succeeded: false,
                    release_status: DeployReleaseState::Failed,
                    commit_sha: None,
                    image_tag: None,
                    active_slot: None,
                    active_upstream_port: None,
                    nginx_vhost_filename: None,
                    build_log: accumulated_log,
                    log_truncated,
                    error_message: Some(msg.clone()),
                    duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                    terminal_chunk: Some(StreamOutputChunk::Error {
                        seq: last_seen_seq.saturating_add(1),
                        code: ErrorCode::UpstreamTimeout,
                        message: msg,
                    }),
                });
            }
            _ = flush_tick.tick() => {
                if pending_bytes > 0 {
                    flush_deploy_release_log_incremental(
                        &job.state,
                        job.app.workspace_id,
                        job.release_id,
                        &accumulated_log,
                        log_truncated,
                    )
                    .await;
                    job.stream_handle.mark_flushed_seq(last_seen_seq);
                    pending_bytes = 0;
                }
            }
            frame = bridged.recv() => {
                match frame {
                    Some(StreamChunk::Data(raw)) => {
                        let chunk = match decode_and_scrub_stream_chunk(&raw, &materials.scrub_literals) {
                            Ok(c) => c,
                            Err(err) => {
                                bridged.close().await;
                                let msg = scrub_deploy_text(
                                    err.message(),
                                    &materials.scrub_literals,
                                    MAX_RELEASE_ERROR_BYTES,
                                ).0;
                                return Ok(TerminalDeployOutcome {
                                    succeeded: false,
                                    release_status: DeployReleaseState::Failed,
                                    commit_sha: None,
                                    image_tag: None,
                                    active_slot: None,
                                    active_upstream_port: None,
                                    nginx_vhost_filename: None,
                                    build_log: accumulated_log,
                                    log_truncated,
                                    error_message: Some(msg.clone()),
                                    duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                                    terminal_chunk: Some(StreamOutputChunk::Error {
                                        seq: last_seen_seq.saturating_add(1),
                                        code: ErrorCode::InvalidInput,
                                        message: msg,
                                    }),
                                });
                            }
                        };
                        last_seen_seq = last_seen_seq.max(chunk.seq());
                        match chunk {
                            StreamOutputChunk::Log { seq, fd, data } => {
                                if append_bounded_log(
                                    &mut accumulated_log,
                                    &data,
                                    MAX_DEPLOY_BUILD_LOG_BYTES,
                                ) {
                                    log_truncated = true;
                                }
                                pending_bytes = pending_bytes.saturating_add(data.len());
                                job.stream_handle.send_chunk(StreamOutputChunk::Log { seq, fd, data });
                                if pending_bytes >= flush_bytes_threshold {
                                    flush_deploy_release_log_incremental(
                                        &job.state,
                                        job.app.workspace_id,
                                        job.release_id,
                                        &accumulated_log,
                                        log_truncated,
                                    )
                                    .await;
                                    job.stream_handle.mark_flushed_seq(last_seen_seq);
                                    pending_bytes = 0;
                                }
                            }
                            StreamOutputChunk::Phase { seq, phase, message } => {
                                if !entered_deploying
                                    && matches!(
                                        phase.as_str(),
                                        "swap" | "deploy" | "healthcheck" | "nginx"
                                    )
                                {
                                    entered_deploying = true;
                                    if let Err(err) = update_release_phase(
                                        &job.state,
                                        job.app.workspace_id,
                                        job.app.id,
                                        job.release_id,
                                        DeployReleaseState::Deploying,
                                    )
                                    .await
                                    {
                                        tracing::warn!(error = ?err, release_id = %job.release_id, "deploy phase transition failed");
                                    }
                                }
                                job.stream_handle.send_chunk(StreamOutputChunk::Phase {
                                    seq,
                                    phase,
                                    message,
                                });
                            }
                            StreamOutputChunk::Progress { .. } | StreamOutputChunk::Binary { .. } => {
                                job.stream_handle.send_chunk(chunk);
                            }
                            StreamOutputChunk::Done {
                                seq,
                                exit_code,
                                summary_json,
                            } => {
                                bridged.close().await;
                                let parsed_res = summary_json
                                    .clone()
                                    .and_then(|v| serde_json::from_value::<GitDeployOutcome>(v).ok());
                                let mut outcome = match parsed_res {
                                    Some(res) => outcome_from_git_deploy_result(
                                        job,
                                        materials,
                                        res,
                                        Some((accumulated_log, log_truncated)),
                                        started,
                                    ),
                                    None => {
                                        let succeeded = exit_code == 0;
                                        TerminalDeployOutcome {
                                            succeeded,
                                            release_status: if succeeded {
                                                DeployReleaseState::Succeeded
                                            } else {
                                                DeployReleaseState::Failed
                                            },
                                            commit_sha: None,
                                            image_tag: None,
                                            active_slot: None,
                                            active_upstream_port: None,
                                            nginx_vhost_filename: None,
                                            build_log: accumulated_log,
                                            log_truncated,
                                            error_message: (!succeeded).then(|| {
                                                format!("deploy exited with code {exit_code}")
                                            }),
                                            duration_ms: i64::try_from(started.elapsed().as_millis())
                                                .unwrap_or(i64::MAX),
                                            terminal_chunk: None,
                                        }
                                    }
                                };
                                outcome.terminal_chunk = Some(StreamOutputChunk::Done {
                                    seq,
                                    exit_code,
                                    summary_json,
                                });
                                return Ok(outcome);
                            }
                            StreamOutputChunk::Error { seq, code, message } => {
                                bridged.close().await;
                                let msg = scrub_deploy_text(
                                    &message,
                                    &materials.scrub_literals,
                                    MAX_RELEASE_ERROR_BYTES,
                                ).0;
                                return Ok(TerminalDeployOutcome {
                                    succeeded: false,
                                    release_status: DeployReleaseState::Failed,
                                    commit_sha: None,
                                    image_tag: None,
                                    active_slot: None,
                                    active_upstream_port: None,
                                    nginx_vhost_filename: None,
                                    build_log: accumulated_log,
                                    log_truncated,
                                    error_message: Some(msg.clone()),
                                    duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                                    terminal_chunk: Some(StreamOutputChunk::Error {
                                        seq,
                                        code,
                                        message: msg,
                                    }),
                                });
                            }
                        }
                    }
                    Some(StreamChunk::Closed) | None => {
                        if cancel_tok.is_cancelled() {
                            return Ok(cancelled_deploy_outcome(
                                accumulated_log,
                                log_truncated,
                                last_seen_seq.saturating_add(1),
                                started,
                            ));
                        }
                        let msg =
                            "agent deploy stream closed unexpectedly before terminal outcome"
                                .to_owned();
                        return Ok(TerminalDeployOutcome {
                            succeeded: false,
                            release_status: DeployReleaseState::Failed,
                            commit_sha: None,
                            image_tag: None,
                            active_slot: None,
                            active_upstream_port: None,
                            nginx_vhost_filename: None,
                            build_log: accumulated_log,
                            log_truncated,
                            error_message: Some(msg.clone()),
                            duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
                            terminal_chunk: Some(StreamOutputChunk::Error {
                                seq: last_seen_seq.saturating_add(1),
                                code: ErrorCode::AgentUnreachable,
                                message: msg,
                            }),
                        });
                    }
                }
            }
        }
    }
}

fn cancelled_deploy_outcome(
    build_log: String,
    log_truncated: bool,
    terminal_seq: u64,
    started: Instant,
) -> TerminalDeployOutcome {
    TerminalDeployOutcome {
        succeeded: false,
        release_status: DeployReleaseState::Cancelled,
        commit_sha: None,
        image_tag: None,
        active_slot: None,
        active_upstream_port: None,
        nginx_vhost_filename: None,
        build_log,
        log_truncated,
        error_message: Some("deployment cancelled".to_owned()),
        duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
        terminal_chunk: Some(StreamOutputChunk::Error {
            seq: terminal_seq,
            code: ErrorCode::Conflict,
            message: "deployment cancelled".to_owned(),
        }),
    }
}
