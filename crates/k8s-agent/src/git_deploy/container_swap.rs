//! Zero-downtime `bollard` container swap and automatic backup-rename rollback for `k8sagents-app-<slug>`.

use common::DeployRuntimeEnvSecret;
use uuid::Uuid;

use crate::docker_ops::DockerOps;

use super::process::scrub_deploy_text;

/// Parameters for zero-downtime replacement of `k8sagents-app-<slug>` container.
pub(crate) struct AppSwapParams<'a> {
    pub(crate) slug: &'a str,
    pub(crate) release_id: Uuid,
    pub(crate) image_tag: &'a str,
    pub(crate) env_vars: &'a [DeployRuntimeEnvSecret],
    pub(crate) preserve_existing_env_if_empty: bool,
    pub(crate) preserve_existing_ports_if_none: bool,
    pub(crate) target_port: Option<u16>,
    pub(crate) host_port: Option<u16>,
    pub(crate) allow_privileged_ports: bool,
    pub(crate) secrets: &'a [String],
}

pub(crate) struct AppSwapFailure {
    pub(crate) reason: String,
    pub(crate) rolled_back: bool,
}

/// Performs zero-downtime backup-rename-swap-start-rollback of container `k8sagents-app-<slug>`.
#[cfg(any(unix, test, feature = "test-support"))]
pub(crate) async fn swap_app_container_zero_downtime(
    docker_ops: &DockerOps,
    params: AppSwapParams<'_>,
) -> Result<String, AppSwapFailure> {
    use std::collections::HashMap;

    use bollard::container::{
        Config, CreateContainerOptions, RemoveContainerOptions, RenameContainerOptions,
        StartContainerOptions, StopContainerOptions,
    };
    use bollard::models::{
        ContainerStateStatusEnum, HostConfig, PortBinding, PortMap, RestartPolicy,
        RestartPolicyNameEnum,
    };
    use common::DEPLOY_IMAGE_PREFIX;
    use secrecy::ExposeSecret;

    use crate::config::git_deploy::GIT_DEPLOY_STOP_TIMEOUT_SECS;
    use crate::docker_container_ops::build_recreate_backup_name;
    use crate::docker_ops::unix::DOCKER_TIMEOUT;
    use crate::docker_stacks::verify_host_config_invariants;

    if let Some(hp) = params.host_port
        && hp < 1024
        && !params.allow_privileged_ports
    {
        return Err(AppSwapFailure {
            reason: format!(
                "host_port {hp} (< 1024) requires explicit allow_privileged_ports=true"
            ),
            rolled_back: false,
        });
    }

    let Some(docker) = docker_ops.client() else {
        return Err(AppSwapFailure {
            reason: "RUNTIME_UNAVAILABLE: Docker daemon is not available".to_owned(),
            rolled_back: false,
        });
    };

    // Step 1: Verify local image exists BEFORE touching any running container.
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(params.image_tag)).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(
                    &format!("target image '{}' unavailable: {err}", params.image_tag),
                    params.secrets,
                ),
                rolled_back: false,
            });
        }
        Err(_) => {
            return Err(AppSwapFailure {
                reason: "docker inspect_image timed out".to_owned(),
                rolled_back: false,
            });
        }
    }

    let container_name = format!("{DEPLOY_IMAGE_PREFIX}{}", params.slug);
    let existing = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.inspect_container(&container_name, None),
    )
    .await
    {
        Ok(Ok(info)) => Some(info),
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        })) => None,
        Ok(Err(err)) => {
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(
                    &format!("inspect existing container failed: {err}"),
                    params.secrets,
                ),
                rolled_back: false,
            });
        }
        Err(_) => {
            return Err(AppSwapFailure {
                reason: "inspect existing container timed out".to_owned(),
                rolled_back: false,
            });
        }
    };

    let mut env_vec: Vec<String> = params
        .env_vars
        .iter()
        .map(|e| format!("{}={}", e.key, e.value.expose_secret()))
        .collect();
    if env_vec.is_empty()
        && params.preserve_existing_env_if_empty
        && let Some(ref old) = existing
        && let Some(old_env) = old.config.as_ref().and_then(|c| c.env.clone())
    {
        env_vec = old_env;
    }

    let mut exposed_ports: HashMap<String, HashMap<(), ()>> = HashMap::new();
    let mut port_bindings: PortMap = HashMap::new();
    if let Some(tp) = params.target_port {
        let key = format!("{tp}/tcp");
        exposed_ports.insert(key.clone(), HashMap::new());
        if let Some(hp) = params.host_port {
            port_bindings.insert(
                key,
                Some(vec![PortBinding {
                    host_ip: None,
                    host_port: Some(hp.to_string()),
                }]),
            );
        }
    } else if params.preserve_existing_ports_if_none
        && let Some(ref old) = existing
        && let Some(old_pb) = old
            .host_config
            .as_ref()
            .and_then(|hc| hc.port_bindings.clone())
    {
        for k in old_pb.keys() {
            exposed_ports.insert(k.clone(), HashMap::new());
        }
        port_bindings = old_pb;
    }

    if !params.allow_privileged_ports {
        for bindings in port_bindings.values().flatten() {
            for pb in bindings {
                if let Some(raw_hp) = pb.host_port.as_deref() {
                    let trimmed = raw_hp.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let parsed_hp = trimmed.parse::<u16>().map_err(|_| AppSwapFailure {
                        reason: format!(
                            "host_port '{trimmed}' is invalid and requires explicit port override"
                        ),
                        rolled_back: false,
                    })?;
                    if parsed_hp < 1024 {
                        return Err(AppSwapFailure {
                            reason: format!(
                                "preserved host_port {parsed_hp} (< 1024) requires explicit allow_privileged_ports=true"
                            ),
                            rolled_back: false,
                        });
                    }
                }
            }
        }
    }

    let host_config = HostConfig {
        privileged: Some(false),
        cap_add: None,
        devices: None,
        pid_mode: None,
        ipc_mode: None,
        uts_mode: None,
        userns_mode: None,
        port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
        restart_policy: Some(RestartPolicy {
            name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            maximum_retry_count: None,
        }),
        ..Default::default()
    };
    if let Err(resp) = verify_host_config_invariants(&container_name, &host_config) {
        return Err(AppSwapFailure {
            reason: format!("host config security invariant failed: {resp:?}"),
            rolled_back: false,
        });
    }

    let labels = HashMap::from([
        ("com.k8sagents.managed".to_owned(), "true".to_owned()),
        (
            "com.k8sagents.git_deploy.slug".to_owned(),
            params.slug.to_owned(),
        ),
        (
            "com.k8sagents.git_deploy.release_id".to_owned(),
            params.release_id.to_string(),
        ),
    ]);
    let new_cfg = Config {
        image: Some(params.image_tag.to_owned()),
        env: (!env_vec.is_empty()).then_some(env_vec),
        exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
        labels: Some(labels),
        host_config: Some(host_config),
        ..Default::default()
    };

    // Step 2: Stop & rename existing container to backup name if present.
    let backup_info = if let Some(old) = existing {
        let old_id = old.id.unwrap_or_else(|| container_name.clone());
        let was_running = old.state.as_ref().is_some_and(|st| {
            st.running == Some(true)
                || matches!(
                    st.status,
                    Some(ContainerStateStatusEnum::RUNNING | ContainerStateStatusEnum::RESTARTING)
                )
        });
        if was_running {
            let stop_opts = Some(StopContainerOptions {
                t: GIT_DEPLOY_STOP_TIMEOUT_SECS,
            });
            match tokio::time::timeout(DOCKER_TIMEOUT, docker.stop_container(&old_id, stop_opts))
                .await
            {
                Ok(Ok(()))
                | Ok(Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 304,
                    ..
                })) => {}
                Ok(Err(err)) => {
                    return Err(AppSwapFailure {
                        reason: scrub_deploy_text(
                            &format!("stop existing container failed: {err}"),
                            params.secrets,
                        ),
                        rolled_back: false,
                    });
                }
                Err(_) => {
                    return Err(AppSwapFailure {
                        reason: "stop existing container timed out".to_owned(),
                        rolled_back: false,
                    });
                }
            }
        }
        let bak_name = build_recreate_backup_name(&container_name);
        if let Err(err) = tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.rename_container(
                &old_id,
                RenameContainerOptions {
                    name: bak_name.as_str(),
                },
            ),
        )
        .await
        .map_err(|_| "rename timed out".to_owned())
        .and_then(|r| r.map_err(|e| e.to_string()))
        {
            let rolled_back = if was_running {
                matches!(
                    tokio::time::timeout(
                        DOCKER_TIMEOUT,
                        docker.start_container(&old_id, None::<StartContainerOptions<String>>),
                    )
                    .await,
                    Ok(Ok(()))
                )
            } else {
                true
            };
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(
                    &format!("rename backup container failed: {err}"),
                    params.secrets,
                ),
                rolled_back,
            });
        }
        Some((old_id, was_running))
    } else {
        None
    };

    // Step 3: Create + start replacement + post-start liveness check.
    let create_res = tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.create_container(
            Some(CreateContainerOptions {
                name: container_name.as_str(),
                platform: None,
            }),
            new_cfg,
        ),
    )
    .await;

    let bringup: Result<String, (Option<String>, String)> = match create_res {
        Ok(Ok(created)) => {
            let new_id = created.id;
            match tokio::time::timeout(
                DOCKER_TIMEOUT,
                docker.start_container(&new_id, None::<StartContainerOptions<String>>),
            )
            .await
            {
                Ok(Ok(())) => match tokio::time::timeout(
                    DOCKER_TIMEOUT,
                    docker.inspect_container(&new_id, None),
                )
                .await
                {
                    Ok(Ok(post)) => {
                        let crashed = post.state.as_ref().is_some_and(|st| {
                            (st.running == Some(false) && st.exit_code != Some(0))
                                || st.dead == Some(true)
                                || st.oom_killed == Some(true)
                                || st.restarting == Some(true)
                        });
                        if crashed {
                            Err((
                                Some(new_id),
                                "new container failed liveness probe".to_owned(),
                            ))
                        } else {
                            Ok(new_id)
                        }
                    }
                    Ok(Err(e)) => Err((Some(new_id), format!("liveness inspect failed: {e}"))),
                    Err(_) => Err((Some(new_id), "liveness inspect timed out".to_owned())),
                },
                Ok(Err(e)) => Err((Some(new_id), format!("start container failed: {e}"))),
                Err(_) => Err((Some(new_id), "start container timed out".to_owned())),
            }
        }
        Ok(Err(e)) => Err((None, format!("create container failed: {e}"))),
        Err(_) => Err((None, "create container timed out".to_owned())),
    };

    match bringup {
        Ok(new_id) => {
            if let Some((old_id, _)) = backup_info {
                match tokio::time::timeout(
                    DOCKER_TIMEOUT,
                    docker.remove_container(
                        &old_id,
                        Some(RemoveContainerOptions {
                            force: false,
                            v: false,
                            link: false,
                        }),
                    ),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => tracing::debug!(error = %err, "backup container removal error"),
                    Err(_) => tracing::debug!("backup container removal timed out"),
                }
            }
            Ok(new_id)
        }
        Err((cand_id, reason)) => {
            if let Some(ref cid) = cand_id {
                match tokio::time::timeout(
                    DOCKER_TIMEOUT,
                    docker.remove_container(
                        cid,
                        Some(RemoveContainerOptions {
                            force: true,
                            v: false,
                            link: false,
                        }),
                    ),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => tracing::debug!(error = %err, "failed candidate removal error"),
                    Err(_) => tracing::debug!("failed candidate removal timed out"),
                }
            }
            let mut rolled_back = false;
            if let Some((old_id, was_running)) = backup_info {
                let renamed_ok = matches!(
                    tokio::time::timeout(
                        DOCKER_TIMEOUT,
                        docker.rename_container(
                            &old_id,
                            RenameContainerOptions {
                                name: container_name.as_str(),
                            },
                        ),
                    )
                    .await,
                    Ok(Ok(()))
                );
                let started_ok = if was_running {
                    matches!(
                        tokio::time::timeout(
                            DOCKER_TIMEOUT,
                            docker.start_container(&old_id, None::<StartContainerOptions<String>>),
                        )
                        .await,
                        Ok(Ok(()))
                    )
                } else {
                    true
                };
                rolled_back = renamed_ok && started_ok;
            }
            Err(AppSwapFailure {
                reason: scrub_deploy_text(&reason, params.secrets),
                rolled_back,
            })
        }
    }
}

#[cfg(not(any(unix, test, feature = "test-support")))]
pub(crate) async fn swap_app_container_zero_downtime(
    _docker_ops: &DockerOps,
    params: AppSwapParams<'_>,
) -> Result<String, AppSwapFailure> {
    let AppSwapParams {
        slug,
        release_id,
        image_tag,
        env_vars,
        preserve_existing_env_if_empty,
        preserve_existing_ports_if_none,
        target_port,
        host_port,
        allow_privileged_ports,
        secrets,
    } = params;
    let _ = (
        release_id,
        env_vars.len(),
        preserve_existing_env_if_empty,
        preserve_existing_ports_if_none,
        target_port,
    );
    if let Some(hp) = host_port
        && hp < 1024
        && !allow_privileged_ports
    {
        return Err(AppSwapFailure {
            reason: format!(
                "host_port {hp} (< 1024) requires explicit allow_privileged_ports=true"
            ),
            rolled_back: false,
        });
    }
    Err(AppSwapFailure {
        reason: scrub_deploy_text(
            &format!(
                "RUNTIME_UNAVAILABLE: Docker daemon is not available on this platform to swap '{slug}' ({image_tag})"
            ),
            secrets,
        ),
        rolled_back: false,
    })
}
