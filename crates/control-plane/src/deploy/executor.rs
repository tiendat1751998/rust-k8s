//! Out-of-TX secret decryption and target-specific deploy execution (edge agent RPC & K8s SSA).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::Instant;

use common::{
    AgentCommand, AgentResponse, DeployReleaseStatus, DeployRuntimeEnvSecret, ErrorCode,
    GitDeployBuildRequest, GitDeployRollbackRequest, GitFetchManifestRequest,
    MAX_DEPLOY_BUILD_LOG_BYTES, NodeId, WorkspaceId, sha256_hex,
};
use secrecy::SecretString;
use sqlx::Row;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::AppState;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s_ops::{
    apply_k8s_manifests, escalate_if_live_pod_spec_privileged, validate_k8s_multi_manifests,
};
use crate::workloads::registries::decrypt_registries_outside_tx;

use super::runner::{DeployExecMode, DeployReleaseJob, update_release_phase};
use super::spec::validate_repo_url;
use super::{deploy_token_aad, env_var_aad, scrub_deploy_text};

pub(crate) const MAX_RELEASE_ERROR_BYTES: usize = 4_096;
const MIN_SCRUB_LITERAL_LEN: usize = 4;

pub(crate) struct LoadedDeployMaterials {
    pub deploy_token: Option<SecretString>,
    pub build_args: BTreeMap<String, String>,
    pub env_vars: Vec<DeployRuntimeEnvSecret>,
    pub registries: Vec<common::EphemeralRegistryAuth>,
    pub cluster_relay_node_id: Option<NodeId>,
    pub scrub_literals: Vec<Zeroizing<String>>,
}

pub(crate) struct TerminalDeployOutcome {
    pub succeeded: bool,
    pub release_status: DeployReleaseStatus,
    pub commit_sha: Option<String>,
    pub image_tag: Option<String>,
    pub build_log: String,
    pub log_truncated: bool,
    pub error_message: Option<String>,
    pub duration_ms: i64,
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
    for (key, enc, is_secret, is_build_arg) in env_rows {
        let text = decrypt_utf8_outside_tx(
            &job.state,
            ws_id,
            &env_var_aad(app_id, &key),
            &enc,
            "deploy env variable",
        )
        .await?;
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
        DeployReleaseStatus::Deploying,
    )
    .await?;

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
        job.scope.check_namespace(doc_ns)?;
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
    Ok(TerminalDeployOutcome {
        succeeded: true,
        release_status: DeployReleaseStatus::Succeeded,
        commit_sha: Some(fetched.commit_sha),
        image_tag: None,
        build_log: log,
        log_truncated: trunc,
        error_message: None,
        duration_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
    })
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
    let cmd = match &job.mode {
        DeployExecMode::DockerfileRollback { image_tag, .. } => {
            update_release_phase(
                &job.state,
                job.app.workspace_id,
                job.app.id,
                job.release_id,
                DeployReleaseStatus::Deploying,
            )
            .await?;
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: job.release_id,
                slug: job.app.slug.clone(),
                image_tag: image_tag.clone(),
                env_vars: materials.env_vars.clone(),
                replace_env: true,
                target_port: job.app.target_port,
                host_port: job.app.host_port,
                allow_privileged_ports: job.app.has_privileged_host_port(),
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            }))
        }
        DeployExecMode::Build { pinned_commit_sha } => {
            // Re-validate repo_url at execution time so tightened ALLOW_PRIVATE_GIT_CIDRS blocks pre-existing apps.
            validate_repo_url(&job.state, &job.app.repo_url)?;
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: job.release_id,
                slug: job.app.slug.clone(),
                repo_url: job.app.repo_url.clone(),
                branch: job.branch.clone(),
                pinned_commit_sha: pinned_commit_sha.clone(),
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
                allow_existing_volumes: false,
                healthcheck_kind: common::HealthcheckKind::default(),
                healthcheck_path: common::DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
                healthcheck_timeout_secs: common::DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
                active_upstream_port: None,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                deploy_username: job.app.git_username.clone(),
                deploy_token: materials.deploy_token.clone(),
                registries: materials.registries.clone(),
                timeout_secs: u32::try_from(timeout.as_secs().clamp(30, 540)).ok(),
            }))
        }
    };
    cmd.validate()?;

    match job
        .state
        .tunnel_hub
        .dispatch_rpc_in_workspace(job.app.workspace_id, node_id, cmd, timeout)
        .await?
    {
        AgentResponse::GitDeployResult(res) => {
            let (log, trunc_more) = scrub_deploy_text(
                &res.build_log,
                &materials.scrub_literals,
                MAX_DEPLOY_BUILD_LOG_BYTES,
            );
            let err_msg = res.error_message.as_deref().map(|m| {
                scrub_deploy_text(m, &materials.scrub_literals, MAX_RELEASE_ERROR_BYTES).0
            });
            let is_explicit_rollback =
                matches!(job.mode, DeployExecMode::DockerfileRollback { .. });
            let succeeded = if is_explicit_rollback {
                matches!(
                    res.status,
                    DeployReleaseStatus::RolledBack | DeployReleaseStatus::Succeeded
                ) && err_msg.is_none()
            } else {
                res.status == DeployReleaseStatus::Succeeded
            };
            let release_status = if succeeded {
                DeployReleaseStatus::Succeeded
            } else if res.status == DeployReleaseStatus::RolledBack {
                DeployReleaseStatus::RolledBack
            } else {
                DeployReleaseStatus::Failed
            };
            let fallback_sha = match &job.mode {
                DeployExecMode::DockerfileRollback { commit_sha, .. } => commit_sha.clone(),
                DeployExecMode::Build { .. } => None,
            };
            Ok(TerminalDeployOutcome {
                succeeded,
                release_status,
                commit_sha: res.commit_sha.or(fallback_sha),
                image_tag: res.image_tag,
                build_log: log,
                log_truncated: res.truncated || trunc_more,
                error_message: err_msg,
                duration_ms: i64::try_from(res.duration_ms)
                    .unwrap_or_else(|_| i64::try_from(started.elapsed().as_millis()).unwrap_or(0)),
            })
        }
        AgentResponse::Error { code, message } => Err(AppError::new(code, message)),
        other => Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!("unexpected agent response for deploy command: {other:?}"),
        )),
    }
}
