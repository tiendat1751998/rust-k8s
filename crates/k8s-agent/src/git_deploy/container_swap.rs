//! True blue-green zero-downtime `bollard` container swap, pre-stop readiness probing, Auto-Nginx cutover, and teardown.

use std::path::PathBuf;
use std::time::Duration;

use common::{DeployRuntimeEnvSecret, DeploySlot, DeployVolumeBinding, HealthcheckKind};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::docker_ops::DockerOps;
use crate::process_guard::StreamEmitter;
use crate::sysops::HostSysOpsService;

use super::process::scrub_deploy_text;

/// Parameters for zero-downtime replacement of `k8sagents-app-<slug>` (Direct static port OR Blue-Green Nginx-fronted).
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
    pub(crate) healthcheck_kind: HealthcheckKind,
    pub(crate) healthcheck_path: &'a str,
    pub(crate) healthcheck_timeout_secs: u16,
    pub(crate) run_pre_stop_probe: bool,
    pub(crate) nginx_auto_proxy: bool,
    pub(crate) public_domain: Option<&'a str>,
    pub(crate) active_slot: Option<DeploySlot>,
    pub(crate) blue_green_drain: Duration,
    pub(crate) memory_mb: Option<u32>,
    pub(crate) cpu_millicores: Option<u32>,
    pub(crate) docker_network: Option<&'a str>,
    pub(crate) volume_bindings: &'a [DeployVolumeBinding],
    pub(crate) allow_bind_mounts: bool,
    pub(crate) allow_existing_volumes: bool,
    pub(crate) allowed_volume_roots: &'a [PathBuf],
    pub(crate) sysops: Option<&'a HostSysOpsService>,
    pub(crate) stream: Option<(&'a StreamEmitter, &'a CancellationToken)>,
    pub(crate) secrets: &'a [String],
}

pub(crate) struct AppSwapSuccess {
    pub(crate) container_id: String,
    pub(crate) active_slot: Option<DeploySlot>,
    pub(crate) active_upstream_port: Option<u16>,
    pub(crate) nginx_vhost_filename: Option<String>,
}

pub(crate) struct AppSwapFailure {
    pub(crate) reason: String,
    pub(crate) rolled_back: bool,
    pub(crate) error_code: Option<common::ErrorCode>,
}

#[cfg(any(unix, test, feature = "test-support"))]
fn stop_rpc_timeout() -> Duration {
    use crate::config::git_deploy::GIT_DEPLOY_STOP_TIMEOUT_SECS;
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    let stop_secs = u64::try_from(GIT_DEPLOY_STOP_TIMEOUT_SECS).unwrap_or(10);
    Duration::from_secs(stop_secs).saturating_add(DOCKER_TIMEOUT)
}

/// Performs true zero-downtime swap:
/// - `nginx_auto_proxy == true`: Blue-Green slot container on `127.0.0.1:0` -> real readiness probe -> Nginx vhost cutover -> drain -> old slot teardown.
/// - `nginx_auto_proxy == false`: Pre-stop temp candidate readiness probe on `127.0.0.1:0` -> backup-rename-swap onto static `host_port` with auto-rollback.
#[cfg(any(unix, test, feature = "test-support"))]
pub(crate) async fn swap_app_container_zero_downtime(
    docker_ops: &DockerOps,
    params: AppSwapParams<'_>,
) -> Result<AppSwapSuccess, AppSwapFailure> {
    use bollard::models::Mount;

    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    if let Some(hp) = params.host_port
        && hp < 1024
        && !params.allow_privileged_ports
    {
        return Err(AppSwapFailure {
            reason: format!(
                "host_port {hp} (< 1024) requires explicit allow_privileged_ports=true"
            ),
            rolled_back: false,
            error_code: None,
        });
    }

    let Some(docker) = docker_ops.client() else {
        return Err(AppSwapFailure {
            reason: "RUNTIME_UNAVAILABLE: Docker daemon is not available".to_owned(),
            rolled_back: false,
            error_code: None,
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
                error_code: None,
            });
        }
        Err(_) => {
            return Err(AppSwapFailure {
                reason: "docker inspect_image timed out".to_owned(),
                rolled_back: false,
                error_code: None,
            });
        }
    }

    // Step 2: Validate & resolve volume bindings fail-closed BEFORE spawning any candidate.
    let resolved_mounts: Vec<Mount> = resolve_and_validate_volume_bindings(docker_ops, &params)
        .await
        .map_err(|reason| AppSwapFailure {
            reason: scrub_deploy_text(&reason, params.secrets),
            rolled_back: false,
            error_code: None,
        })?;

    if params.nginx_auto_proxy {
        swap_blue_green_nginx_fronted(docker, &params, resolved_mounts).await
    } else {
        swap_direct_port_with_probe(docker, &params, resolved_mounts).await
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn swap_blue_green_nginx_fronted(
    docker: &bollard::Docker,
    params: &AppSwapParams<'_>,
    mounts: Vec<bollard::models::Mount>,
) -> Result<AppSwapSuccess, AppSwapFailure> {
    use std::net::Ipv4Addr;

    use bollard::container::{Config, CreateContainerOptions, StartContainerOptions};
    use bollard::models::{PortBinding, PortMap, RestartPolicy, RestartPolicyNameEnum};
    use common::{
        AgentResponse, ApplyHostNginxVhostRequest, DEPLOY_IMAGE_PREFIX, NginxReverseProxySpec,
    };
    use secrecy::ExposeSecret;

    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    use super::healthcheck::{ReadinessProbeSpec, probe_container_readiness};
    use super::nginx_proxy::{
        inspect_managed_vhost_and_domain_conflicts, render_managed_app_vhost,
    };

    let Some(public_domain) = params
        .public_domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(AppSwapFailure {
            reason: "nginx_auto_proxy requires a valid public_domain".to_owned(),
            rolled_back: false,
            error_code: Some(common::ErrorCode::InvalidInput),
        });
    };
    let Some(target_port) = params.target_port else {
        return Err(AppSwapFailure {
            reason: "nginx_auto_proxy requires a non-zero target_port".to_owned(),
            rolled_back: false,
            error_code: Some(common::ErrorCode::InvalidInput),
        });
    };
    let Some(sysops) = params.sysops else {
        return Err(AppSwapFailure {
            reason: "nginx_auto_proxy requires HostSysOpsService".to_owned(),
            rolled_back: false,
            error_code: Some(common::ErrorCode::InternalError),
        });
    };
    if !sysops.cfg.allow_nginx {
        return Err(AppSwapFailure {
            reason: "host sysops `nginx` is disabled (AGENT_ENABLE_SYSOPS/AGENT_SYSOPS_ALLOW_NGINX is false)".to_owned(),
            rolled_back: false,
            error_code: Some(common::ErrorCode::Forbidden),
        });
    }

    let vhost_filename = managed_nginx_vhost_filename(params.slug);
    let nginx_dir = sysops.cfg.nginx_dir.clone();
    let slug_owned = params.slug.to_owned();
    let vhost_owned = vhost_filename.clone();
    let domain_owned = public_domain.to_owned();
    let vhost_inspection = tokio::task::spawn_blocking(move || {
        inspect_managed_vhost_and_domain_conflicts(
            &nginx_dir,
            &slug_owned,
            &vhost_owned,
            &domain_owned,
        )
    })
    .await
    .map_err(|err| AppSwapFailure {
        reason: format!("nginx ownership check join failed: {err}"),
        rolled_back: false,
        error_code: Some(common::ErrorCode::InternalError),
    })?
    .map_err(|(code, reason)| AppSwapFailure {
        reason: scrub_deploy_text(&reason, params.secrets),
        rolled_back: false,
        error_code: Some(code),
    })?;
    let preserved_tls = vhost_inspection.preserved_tls;
    let expected_sha256 = vhost_inspection.existing_sha256;

    let (next_slot, prev_slot) =
        resolve_blue_green_slots(docker, params.slug, params.active_slot).await;
    let candidate_name = slot_container_name(params.slug, next_slot);
    let legacy_name = format!("{DEPLOY_IMAGE_PREFIX}{}", params.slug);

    // Clean any stale container occupying the inactive candidate slot (never touches prev_slot).
    stop_and_remove_if_exists(docker, &candidate_name).await;

    let mut env_vec: Vec<String> = params
        .env_vars
        .iter()
        .map(|e| format!("{}={}", e.key, e.value.expose_secret()))
        .collect();
    if env_vec.is_empty()
        && params.preserve_existing_env_if_empty
        && let Some(prev) = prev_slot
        && let Ok(Ok(old)) = tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.inspect_container(&slot_container_name(params.slug, prev), None),
        )
        .await
        && let Some(old_env) = old.config.as_ref().and_then(|c| c.env.clone())
    {
        env_vec = old_env;
    }
    let key = format!("{target_port}/tcp");
    let exposed_ports =
        std::collections::HashMap::from([(key.clone(), std::collections::HashMap::new())]);
    let port_bindings: PortMap = std::collections::HashMap::from([(
        key,
        Some(vec![PortBinding {
            host_ip: Some(Ipv4Addr::LOCALHOST.to_string()),
            host_port: Some("0".to_owned()),
        }]),
    )]);

    let host_config = build_validated_host_config(
        &candidate_name,
        params,
        Some(port_bindings),
        mounts,
        RestartPolicy {
            name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            maximum_retry_count: None,
        },
    )?;

    let mut labels = base_deploy_labels(params.slug, params.release_id);
    labels.insert(
        "com.k8sagents.git_deploy.slot".to_owned(),
        next_slot.as_str().to_owned(),
    );

    let cfg = Config {
        image: Some(params.image_tag.to_owned()),
        env: (!env_vec.is_empty()).then_some(env_vec),
        exposed_ports: Some(exposed_ports),
        labels: Some(labels),
        host_config: Some(host_config),
        ..Default::default()
    };

    let created = tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.create_container(
            Some(CreateContainerOptions {
                name: candidate_name.as_str(),
                platform: None,
            }),
            cfg,
        ),
    )
    .await
    .map_err(|_| AppSwapFailure {
        reason: "blue-green candidate create_container timed out".to_owned(),
        rolled_back: false,
        error_code: None,
    })?
    .map_err(|err| AppSwapFailure {
        reason: scrub_deploy_text(
            &format!("blue-green candidate create_container failed: {err}"),
            params.secrets,
        ),
        rolled_back: false,
        error_code: None,
    })?;
    let cand_id = created.id;

    if let Err(reason) = tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.start_container(&cand_id, None::<StartContainerOptions<String>>),
    )
    .await
    .map_err(|_| "blue-green candidate start timed out".to_owned())
    .and_then(|r| r.map_err(|e| format!("blue-green candidate start failed: {e}")))
    {
        force_remove_container(docker, &cand_id).await;
        return Err(AppSwapFailure {
            reason: scrub_deploy_text(&reason, params.secrets),
            rolled_back: false,
            error_code: None,
        });
    }

    let ephemeral_port = match inspect_ephemeral_host_port(docker, &cand_id, target_port).await {
        Ok(p) => p,
        Err(reason) => {
            force_remove_container(docker, &cand_id).await;
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(&reason, params.secrets),
                rolled_back: false,
                error_code: None,
            });
        }
    };

    emit_phase_if_streaming(
        params.stream,
        "healthcheck",
        format!(
            "Probing blue-green candidate slot `{next_slot}` on loopback port {ephemeral_port} ({})",
            params.healthcheck_kind
        ),
    )
    .await;

    let fallback_cancel = CancellationToken::new();
    let cancel = params.stream.map_or(&fallback_cancel, |(_, c)| c);
    let probe_spec = ReadinessProbeSpec {
        kind: params.healthcheck_kind,
        host_port: Some(ephemeral_port),
        path: params.healthcheck_path,
        timeout: Duration::from_secs(u64::from(params.healthcheck_timeout_secs)),
    };
    if let Err(err) = probe_container_readiness(docker, &cand_id, probe_spec, cancel).await {
        force_remove_container(docker, &cand_id).await;
        return Err(AppSwapFailure {
            reason: scrub_deploy_text(
                &format!("candidate slot `{next_slot}` failed readiness probe: {err}"),
                params.secrets,
            ),
            rolled_back: false,
            error_code: None,
        });
    }

    emit_phase_if_streaming(
        params.stream,
        "swap",
        format!(
            "Switching Nginx reverse proxy for `{public_domain}` to slot `{next_slot}` (port {ephemeral_port})"
        ),
    )
    .await;

    let proxy_spec = NginxReverseProxySpec {
        vhost_filename: vhost_filename.clone(),
        server_names: vec![public_domain.to_owned()],
        upstream_url: format!("http://{}:{ephemeral_port}", Ipv4Addr::LOCALHOST),
        enable_websocket: true,
        client_max_body_size_mb: 64,
        force_https_redirect: preserved_tls.force_https_redirect,
        enable_tls: preserved_tls.enable_tls,
        ssl_cert_path: preserved_tls.ssl_cert_path,
        ssl_key_path: preserved_tls.ssl_key_path,
        extra_security_headers: true,
        rate_limit_rps: None,
    };
    let vhost_content = match render_managed_app_vhost(params.slug, &proxy_spec) {
        Ok(content) => content,
        Err(err) => {
            force_remove_container(docker, &cand_id).await;
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(
                    &format!("failed rendering auto-proxy nginx vhost: {err}"),
                    params.secrets,
                ),
                rolled_back: false,
                error_code: None,
            });
        }
    };

    let apply_resp = sysops
        .apply_nginx_vhost(ApplyHostNginxVhostRequest {
            name: vhost_filename.clone(),
            layout: None,
            content: vhost_content,
            enabled: true,
            expected_sha256,
        })
        .await;
    match apply_resp {
        AgentResponse::HostNginxVhostApplied(_) => {}
        AgentResponse::NginxConfigTestFailed(failed) => {
            force_remove_container(docker, &cand_id).await;
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(
                    &format!("nginx auto-proxy validation failed: {}", failed.stderr),
                    params.secrets,
                ),
                rolled_back: false,
                error_code: None,
            });
        }
        AgentResponse::Error { message, .. } => {
            force_remove_container(docker, &cand_id).await;
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(
                    &format!("nginx auto-proxy apply failed: {message}"),
                    params.secrets,
                ),
                rolled_back: false,
                error_code: None,
            });
        }
        other => {
            force_remove_container(docker, &cand_id).await;
            return Err(AppSwapFailure {
                reason: format!("unexpected nginx auto-proxy response: {other:?}"),
                rolled_back: false,
                error_code: None,
            });
        }
    }

    let prev_container_name = prev_slot.map(|s| slot_container_name(params.slug, s));
    let has_prev = prev_container_name.is_some() || container_exists(docker, &legacy_name).await;
    if has_prev && !params.blue_green_drain.is_zero() {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            () = tokio::time::sleep(params.blue_green_drain) => {}
        }
    }

    if let Some(prev_name) = prev_container_name {
        stop_and_remove_if_exists(docker, &prev_name).await;
    }
    stop_and_remove_if_exists(docker, &legacy_name).await;

    Ok(AppSwapSuccess {
        container_id: cand_id,
        active_slot: Some(next_slot),
        active_upstream_port: Some(ephemeral_port),
        nginx_vhost_filename: Some(vhost_filename),
    })
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn swap_direct_port_with_probe(
    docker: &bollard::Docker,
    params: &AppSwapParams<'_>,
    mounts: Vec<bollard::models::Mount>,
) -> Result<AppSwapSuccess, AppSwapFailure> {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use bollard::container::{
        Config, CreateContainerOptions, RemoveContainerOptions, RenameContainerOptions,
        StartContainerOptions, StopContainerOptions,
    };
    use bollard::models::{
        ContainerStateStatusEnum, PortBinding, PortMap, RestartPolicy, RestartPolicyNameEnum,
    };
    use common::DEPLOY_IMAGE_PREFIX;
    use secrecy::ExposeSecret;

    use crate::config::git_deploy::GIT_DEPLOY_STOP_TIMEOUT_SECS;
    use crate::docker_container_ops::build_recreate_backup_name;
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    use super::healthcheck::{ReadinessProbeSpec, probe_container_readiness};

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
                error_code: None,
            });
        }
        Err(_) => {
            return Err(AppSwapFailure {
                reason: "inspect existing container timed out".to_owned(),
                rolled_back: false,
                error_code: None,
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
                        error_code: None,
                    })?;
                    if parsed_hp < 1024 {
                        return Err(AppSwapFailure {
                            reason: format!(
                                "preserved host_port {parsed_hp} (< 1024) requires explicit allow_privileged_ports=true"
                            ),
                            rolled_back: false,
                            error_code: None,
                        });
                    }
                }
            }
        }
    }

    // Step 2: Pre-stop temporary probe container on 127.0.0.1:0 BEFORE touching the live container!
    if params.run_pre_stop_probe {
        let effective_kind = if params.target_port.is_none() {
            HealthcheckKind::Container
        } else {
            params.healthcheck_kind
        };
        emit_phase_if_streaming(
            params.stream,
            "healthcheck",
            format!("Running pre-stop readiness probe ({effective_kind}) on ephemeral candidate"),
        )
        .await;

        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let probe_name = format!("{DEPLOY_IMAGE_PREFIX}{}-probe-{short_id}", params.slug);
        let mut probe_exposed: HashMap<String, HashMap<(), ()>> = HashMap::new();
        let mut probe_ports: PortMap = HashMap::new();
        if let Some(tp) = params.target_port {
            let key = format!("{tp}/tcp");
            probe_exposed.insert(key.clone(), HashMap::new());
            probe_ports.insert(
                key,
                Some(vec![PortBinding {
                    host_ip: Some(Ipv4Addr::LOCALHOST.to_string()),
                    host_port: Some("0".to_owned()),
                }]),
            );
        }
        // Mount all user volumes strictly read-only on the pre-stop probe container so it can NEVER
        // corrupt live writable volumes concurrently with the active container!
        let probe_mounts: Vec<bollard::models::Mount> = mounts
            .iter()
            .cloned()
            .map(|mut m| {
                m.read_only = Some(true);
                m
            })
            .collect();
        let probe_hc = build_validated_host_config(
            &probe_name,
            params,
            (!probe_ports.is_empty()).then_some(probe_ports),
            probe_mounts,
            RestartPolicy {
                name: Some(RestartPolicyNameEnum::NO),
                maximum_retry_count: None,
            },
        )?;
        let mut probe_labels = base_deploy_labels(params.slug, params.release_id);
        probe_labels.insert(
            "com.k8sagents.git_deploy.probe".to_owned(),
            "true".to_owned(),
        );
        let probe_cfg = Config {
            image: Some(params.image_tag.to_owned()),
            env: (!env_vec.is_empty()).then_some(env_vec.clone()),
            exposed_ports: (!probe_exposed.is_empty()).then_some(probe_exposed),
            labels: Some(probe_labels),
            host_config: Some(probe_hc),
            ..Default::default()
        };

        let probe_created = tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.create_container(
                Some(CreateContainerOptions {
                    name: probe_name.as_str(),
                    platform: None,
                }),
                probe_cfg,
            ),
        )
        .await
        .map_err(|_| AppSwapFailure {
            reason: "pre-stop probe create_container timed out".to_owned(),
            rolled_back: false,
            error_code: None,
        })?
        .map_err(|err| AppSwapFailure {
            reason: scrub_deploy_text(
                &format!("pre-stop probe create_container failed: {err}"),
                params.secrets,
            ),
            rolled_back: false,
            error_code: None,
        })?;
        let probe_id = probe_created.id;

        let fallback_cancel = CancellationToken::new();
        let cancel = params.stream.map_or(&fallback_cancel, |(_, c)| c);
        let probe_res: Result<(), String> = async {
            tokio::time::timeout(
                DOCKER_TIMEOUT,
                docker.start_container(&probe_id, None::<StartContainerOptions<String>>),
            )
            .await
            .map_err(|_| "pre-stop probe start timed out".to_owned())?
            .map_err(|err| format!("pre-stop probe start failed: {err}"))?;

            let probe_port = if effective_kind == HealthcheckKind::Container {
                None
            } else if let Some(tp) = params.target_port {
                Some(inspect_ephemeral_host_port(docker, &probe_id, tp).await?)
            } else {
                None
            };

            let spec = ReadinessProbeSpec {
                kind: effective_kind,
                host_port: probe_port,
                path: params.healthcheck_path,
                timeout: Duration::from_secs(u64::from(params.healthcheck_timeout_secs)),
            };
            probe_container_readiness(docker, &probe_id, spec, cancel)
                .await
                .map_err(|err| format!("pre-stop readiness probe failed: {err}"))
        }
        .await;

        force_remove_container(docker, &probe_id).await;
        if let Err(reason) = probe_res {
            return Err(AppSwapFailure {
                reason: scrub_deploy_text(&reason, params.secrets),
                rolled_back: false,
                error_code: None,
            });
        }
    }

    emit_phase_if_streaming(
        params.stream,
        "swap",
        format!("Swapping live container `{container_name}`"),
    )
    .await;

    let host_config = build_validated_host_config(
        &container_name,
        params,
        (!port_bindings.is_empty()).then_some(port_bindings),
        mounts,
        RestartPolicy {
            name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            maximum_retry_count: None,
        },
    )?;

    let labels = base_deploy_labels(params.slug, params.release_id);
    let new_cfg = Config {
        image: Some(params.image_tag.to_owned()),
        env: (!env_vec.is_empty()).then_some(env_vec),
        exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
        labels: Some(labels),
        host_config: Some(host_config),
        ..Default::default()
    };

    // Step 3: Stop & rename existing container to backup name if present.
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
            match tokio::time::timeout(
                stop_rpc_timeout(),
                docker.stop_container(&old_id, stop_opts),
            )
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
                        error_code: None,
                    });
                }
                Err(_) => {
                    return Err(AppSwapFailure {
                        reason: "stop existing container timed out".to_owned(),
                        rolled_back: false,
                        error_code: None,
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
                error_code: None,
            });
        }
        Some((old_id, was_running))
    } else {
        None
    };

    // Step 4: Create + start replacement + post-start liveness check.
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
            Ok(AppSwapSuccess {
                container_id: new_id,
                active_slot: None,
                active_upstream_port: params.host_port,
                nginx_vhost_filename: None,
            })
        }
        Err((cand_id, reason)) => {
            if let Some(ref cid) = cand_id {
                force_remove_container(docker, cid).await;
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
                error_code: None,
            })
        }
    }
}

/// Stops and removes all managed containers (`k8sagents-app-<slug>`, `-blue`, `-green`, plus any
/// orphaned `-probe-*` / `-bak-*` containers matching label `com.k8sagents.git_deploy.slug=<slug>`).
#[cfg(any(unix, test, feature = "test-support"))]
pub(crate) async fn teardown_app_containers(
    docker_ops: &DockerOps,
    slug: &str,
) -> (u32, Vec<String>) {
    use std::collections::{HashMap, HashSet};

    use bollard::container::{ListContainersOptions, RemoveContainerOptions, StopContainerOptions};
    use common::DEPLOY_IMAGE_PREFIX;

    use crate::config::git_deploy::GIT_DEPLOY_STOP_TIMEOUT_SECS;
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    let Some(docker) = docker_ops.client() else {
        return (
            0,
            vec!["RUNTIME_UNAVAILABLE: Docker daemon is not available".to_owned()],
        );
    };

    let mut targets: Vec<String> = vec![
        format!("{DEPLOY_IMAGE_PREFIX}{slug}"),
        slot_container_name(slug, DeploySlot::Blue),
        slot_container_name(slug, DeploySlot::Green),
    ];
    let mut seen_ids: HashSet<String> = HashSet::new();
    let label_filter = format!("com.k8sagents.git_deploy.slug={slug}");
    if let Ok(Ok(listed)) = tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_containers(Some(ListContainersOptions::<String> {
            all: true,
            filters: HashMap::from([("label".to_owned(), vec![label_filter])]),
            ..Default::default()
        })),
    )
    .await
    {
        for c in listed {
            if let Some(id) = c.id {
                let already_named = c.names.as_deref().unwrap_or(&[]).iter().any(|n| {
                    let trimmed = n.trim_start_matches('/');
                    targets.iter().any(|t| t == trimmed)
                });
                if !already_named {
                    targets.push(id);
                }
            }
        }
    }

    let mut removed: u32 = 0;
    let mut warnings = Vec::new();
    let stop_timeout = stop_rpc_timeout();

    for target in targets {
        let inspected =
            match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(&target, None))
                .await
            {
                Ok(Ok(info)) => info,
                Ok(Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })) => continue,
                Ok(Err(err)) => {
                    warnings.push(format!("inspect `{target}` failed: {err}"));
                    continue;
                }
                Err(_) => {
                    warnings.push(format!("inspect `{target}` timed out"));
                    continue;
                }
            };
        if let Some(id) = inspected.id
            && !seen_ids.insert(id)
        {
            continue;
        }
        let stop_opts = Some(StopContainerOptions {
            t: GIT_DEPLOY_STOP_TIMEOUT_SECS,
        });
        match tokio::time::timeout(stop_timeout, docker.stop_container(&target, stop_opts)).await {
            Ok(Ok(()))
            | Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304 | 404,
                ..
            })) => {}
            Ok(Err(err)) => warnings.push(format!("stop `{target}` warning: {err}")),
            Err(_) => warnings.push(format!("stop `{target}` timed out")),
        }
        match tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.remove_container(
                &target,
                Some(RemoveContainerOptions {
                    force: true,
                    v: false,
                    link: false,
                }),
            ),
        )
        .await
        {
            Ok(Ok(())) => removed = removed.saturating_add(1),
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            })) => {}
            Ok(Err(err)) => warnings.push(format!("remove `{target}` failed: {err}")),
            Err(_) => warnings.push(format!("remove `{target}` timed out")),
        }
    }

    (removed, warnings)
}

#[cfg(any(unix, test, feature = "test-support"))]
fn managed_nginx_vhost_filename(slug: &str) -> String {
    format!("{}{slug}.conf", common::DEPLOY_IMAGE_PREFIX)
}

#[cfg(any(unix, test, feature = "test-support"))]
fn slot_container_name(slug: &str, slot: DeploySlot) -> String {
    format!("{}{slug}-{}", common::DEPLOY_IMAGE_PREFIX, slot.as_str())
}

#[cfg(any(unix, test, feature = "test-support"))]
fn base_deploy_labels(slug: &str, release_id: Uuid) -> std::collections::HashMap<String, String> {
    std::collections::HashMap::from([
        ("com.k8sagents.managed".to_owned(), "true".to_owned()),
        ("com.k8sagents.git_deploy.slug".to_owned(), slug.to_owned()),
        (
            "com.k8sagents.git_deploy.release_id".to_owned(),
            release_id.to_string(),
        ),
    ])
}

#[cfg(any(unix, test, feature = "test-support"))]
fn build_validated_host_config(
    container_name: &str,
    params: &AppSwapParams<'_>,
    port_bindings: Option<bollard::models::PortMap>,
    mounts: Vec<bollard::models::Mount>,
    restart_policy: bollard::models::RestartPolicy,
) -> Result<bollard::models::HostConfig, AppSwapFailure> {
    use bollard::models::HostConfig;

    use crate::docker_stacks::verify_host_config_invariants;

    let memory = params.memory_mb.map(|mb| i64::from(mb) * 1024 * 1024);
    let nano_cpus = params.cpu_millicores.map(|mc| i64::from(mc) * 1_000_000);
    let host_config = HostConfig {
        privileged: Some(false),
        cap_add: None,
        devices: None,
        pid_mode: None,
        ipc_mode: None,
        uts_mode: None,
        userns_mode: None,
        memory,
        nano_cpus,
        network_mode: params.docker_network.map(ToOwned::to_owned),
        mounts: (!mounts.is_empty()).then_some(mounts),
        port_bindings,
        restart_policy: Some(restart_policy),
        ..Default::default()
    };
    if let Err(resp) = verify_host_config_invariants(container_name, &host_config) {
        return Err(AppSwapFailure {
            reason: format!("host config security invariant failed: {resp:?}"),
            rolled_back: false,
            error_code: None,
        });
    }
    Ok(host_config)
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn resolve_and_validate_volume_bindings(
    docker_ops: &DockerOps,
    params: &AppSwapParams<'_>,
) -> Result<Vec<bollard::models::Mount>, String> {
    use std::path::Path;

    use bollard::models::{Mount, MountTypeEnum};
    use common::{DEPLOY_IMAGE_PREFIX, validate_safe_bind_source};

    use crate::backup::path_jail::validate_contained_path;
    use crate::docker_volume_policy::{
        NamedVolumeVerifyMode, verify_named_volumes_with_docker_ops,
    };

    if params.volume_bindings.is_empty() {
        return Ok(Vec::new());
    }

    let bindings_owned = params.volume_bindings.to_vec();
    let allowed_roots = params.allowed_volume_roots.to_vec();
    let allow_bind_mounts = params.allow_bind_mounts;

    let (mounts, named_vols) = tokio::task::spawn_blocking(move || {
        let mut mounts = Vec::with_capacity(bindings_owned.len());
        let mut named_vols = std::collections::BTreeSet::new();
        for b in &bindings_owned {
            b.validate().map_err(|err| err.to_string())?;
            if b.source.starts_with('/') {
                if !allow_bind_mounts {
                    return Err(format!(
                        "bind mount '{}' requires allow_bind_mounts=true",
                        b.source
                    ));
                }
                validate_safe_bind_source(&b.source)?;
                if allowed_roots.is_empty() {
                    return Err("AGENT_ALLOWED_VOLUME_ROOTS is empty".to_owned());
                }
                let jailed = validate_contained_path(
                    Path::new(&b.source),
                    &allowed_roots,
                    "AGENT_ALLOWED_VOLUME_ROOTS",
                )
                .map_err(|err| err.to_string())?;
                let jailed_str = jailed.to_string_lossy().into_owned();
                #[cfg(unix)]
                validate_safe_bind_source(&jailed_str)?;
                mounts.push(Mount {
                    target: Some(b.target.clone()),
                    source: Some(jailed_str),
                    typ: Some(MountTypeEnum::BIND),
                    read_only: Some(b.read_only),
                    ..Default::default()
                });
            } else {
                named_vols.insert(b.source.clone());
                mounts.push(Mount {
                    target: Some(b.target.clone()),
                    source: Some(b.source.clone()),
                    typ: Some(MountTypeEnum::VOLUME),
                    read_only: Some(b.read_only),
                    ..Default::default()
                });
            }
        }
        Ok::<_, String>((mounts, named_vols))
    })
    .await
    .map_err(|err| format!("volume binding validation join failed: {err}"))??;

    if !named_vols.is_empty() {
        let project_prefix = format!("{DEPLOY_IMAGE_PREFIX}{}", params.slug);
        verify_named_volumes_with_docker_ops(
            Some(docker_ops),
            &named_vols,
            params.allow_existing_volumes,
            Some(&project_prefix),
            NamedVolumeVerifyMode::CreateOrDeploy,
        )
        .await
        .map_err(|(_, msg)| msg)?;
    }

    Ok(mounts)
}

/// Reconciles optional DB `hinted_active` against ACTUAL running Blue/Green containers in Docker
/// so a stale DB slot hint can NEVER stop or remove the live slot before probing the candidate!
#[cfg(any(unix, test, feature = "test-support"))]
async fn resolve_blue_green_slots(
    docker: &bollard::Docker,
    slug: &str,
    hinted_active: Option<DeploySlot>,
) -> (DeploySlot, Option<DeploySlot>) {
    let blue_name = slot_container_name(slug, DeploySlot::Blue);
    let green_name = slot_container_name(slug, DeploySlot::Green);
    let blue_running = container_is_running(docker, &blue_name).await;
    let green_running = container_is_running(docker, &green_name).await;
    match (blue_running, green_running) {
        (true, false) => (DeploySlot::Green, Some(DeploySlot::Blue)),
        (false, true) => (DeploySlot::Blue, Some(DeploySlot::Green)),
        (true, true) => {
            let active = hinted_active.unwrap_or(DeploySlot::Blue);
            (active.opposite(), Some(active))
        }
        (false, false) => (
            hinted_active
                .map(DeploySlot::opposite)
                .unwrap_or(DeploySlot::Blue),
            None,
        ),
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn container_exists(docker: &bollard::Docker, name: &str) -> bool {
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    matches!(
        tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(name, None)).await,
        Ok(Ok(_))
    )
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn container_is_running(docker: &bollard::Docker, name: &str) -> bool {
    use bollard::models::ContainerStateStatusEnum;

    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(name, None)).await {
        Ok(Ok(info)) => info.state.as_ref().is_some_and(|st| {
            st.running == Some(true)
                || matches!(
                    st.status,
                    Some(ContainerStateStatusEnum::RUNNING | ContainerStateStatusEnum::RESTARTING)
                )
        }),
        _ => false,
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn inspect_ephemeral_host_port(
    docker: &bollard::Docker,
    container_id: &str,
    target_port: u16,
) -> Result<u16, String> {
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    let info = tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(container_id, None))
        .await
        .map_err(|_| "inspect candidate ephemeral port timed out".to_owned())?
        .map_err(|err| format!("inspect candidate ephemeral port failed: {err}"))?;

    let key = format!("{target_port}/tcp");
    let port = info
        .network_settings
        .as_ref()
        .and_then(|ns| ns.ports.as_ref())
        .and_then(|ports| ports.get(&key))
        .and_then(|maybe_vec| maybe_vec.as_deref())
        .and_then(|bindings| {
            bindings.iter().find_map(|b| {
                b.host_port
                    .as_deref()
                    .and_then(|raw| raw.trim().parse::<u16>().ok())
                    .filter(|&p| p > 0)
            })
        });

    port.ok_or_else(|| {
        format!("Docker did not expose an ephemeral host port for {key} on candidate container")
    })
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn stop_and_remove_if_exists(docker: &bollard::Docker, name: &str) {
    use bollard::container::{RemoveContainerOptions, StopContainerOptions};

    use crate::config::git_deploy::GIT_DEPLOY_STOP_TIMEOUT_SECS;
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    if !container_exists(docker, name).await {
        return;
    }
    let stop_opts = Some(StopContainerOptions {
        t: GIT_DEPLOY_STOP_TIMEOUT_SECS,
    });
    if let Err(err) =
        tokio::time::timeout(stop_rpc_timeout(), docker.stop_container(name, stop_opts)).await
    {
        tracing::debug!(container = name, error = %err, "stop old container timed out");
    }
    if let Err(err) = tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.remove_container(
            name,
            Some(RemoveContainerOptions {
                force: true,
                v: false,
                link: false,
            }),
        ),
    )
    .await
    {
        tracing::debug!(container = name, error = %err, "remove old container timed out");
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn force_remove_container(docker: &bollard::Docker, container_id: &str) {
    use bollard::container::RemoveContainerOptions;

    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.remove_container(
            container_id,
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

#[cfg(any(unix, test, feature = "test-support"))]
async fn emit_phase_if_streaming(
    stream: Option<(&StreamEmitter, &CancellationToken)>,
    phase: &str,
    message: String,
) {
    if let Some((emitter, _)) = stream
        && let Err(err) = emitter.emit_phase(phase, message).await
    {
        tracing::debug!(?err, phase, "stream phase emission dropped");
    }
}

#[cfg(not(any(unix, test, feature = "test-support")))]
pub(crate) async fn swap_app_container_zero_downtime(
    _docker_ops: &DockerOps,
    params: AppSwapParams<'_>,
) -> Result<AppSwapSuccess, AppSwapFailure> {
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
        healthcheck_kind,
        healthcheck_path,
        healthcheck_timeout_secs,
        run_pre_stop_probe,
        nginx_auto_proxy,
        public_domain,
        active_slot,
        blue_green_drain,
        memory_mb,
        cpu_millicores,
        docker_network,
        volume_bindings,
        allow_bind_mounts,
        allow_existing_volumes,
        allowed_volume_roots,
        sysops,
        stream,
        secrets,
    } = params;
    let _ = (
        release_id,
        env_vars.len(),
        preserve_existing_env_if_empty,
        preserve_existing_ports_if_none,
        target_port,
        healthcheck_kind,
        healthcheck_path,
        healthcheck_timeout_secs,
        run_pre_stop_probe,
        nginx_auto_proxy,
        public_domain,
        active_slot,
        blue_green_drain,
        memory_mb,
        cpu_millicores,
        docker_network,
        volume_bindings.len(),
        allow_bind_mounts,
        allow_existing_volumes,
        allowed_volume_roots.len(),
        sysops.is_some(),
        stream.is_some(),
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
            error_code: None,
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
        error_code: None,
    })
}

#[cfg(not(any(unix, test, feature = "test-support")))]
pub(crate) async fn teardown_app_containers(
    _docker_ops: &DockerOps,
    _slug: &str,
) -> (u32, Vec<String>) {
    (
        0,
        vec!["RUNTIME_UNAVAILABLE: Docker daemon is not available on this platform".to_owned()],
    )
}
