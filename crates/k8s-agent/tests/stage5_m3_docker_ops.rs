#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
mod docker_ops_support;

#[cfg(feature = "test-support")]
use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::path::Path;
#[cfg(feature = "test-support")]
use std::sync::atomic::Ordering;
#[cfg(feature = "test-support")]
use std::time::Duration;

#[cfg(feature = "test-support")]
use common::{
    AgentCommand, AgentResponse, ContainerEnvSecret, ContainerMountSpec, ContainerPortBinding,
    CreateContainerRequest, DOCKER_RECREATE_BACKUP_SUFFIX, DockerMountKind, DockerPortProtocol,
    DockerPullPolicy, DockerRestartPolicy, EphemeralRegistryAuth, ErrorCode, FrameKind,
    RecreateContainerRequest, TerminalStreamFrame,
};
#[cfg(feature = "test-support")]
use docker_ops_support::{
    EngineContainer, TempDirGuard, agent_cfg_for_dir, seed_running_container,
    spawn_loopback_docker, synthetic_custom_dotenv_val, synthetic_reg_secret,
};
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
#[cfg(feature = "test-support")]
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use zeroize::Zeroizing;

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_create_container_pulls_configures_hardened_host_config_and_enforces_bind_jail() {
    let tmp = TempDirGuard::new("m3_create_ctr");
    let stacks_dir = tmp.path().join("stacks");
    let allowed_root = tmp.path().join("allowed_vol");
    let allowed_sub = allowed_root.join("app_data");
    let outside_dir = tmp.path().join("outside_secret");
    fs::create_dir_all(&allowed_sub).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let (addr, state) = spawn_loopback_docker().await;
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(&stacks_dir, std::slice::from_ref(&allowed_root));
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Class 1: valid create with Always pull, volume mount, env secret, ports, limits, extra_networks.
    let env_val = synthetic_custom_dotenv_val();
    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
                name: "web-01".to_owned(),
                image: "ghcr.io/acme/web:2.0".to_owned(),
                pull_policy: DockerPullPolicy::Always,
                restart_policy: DockerRestartPolicy::OnFailure,
                restart_max_retries: Some(5),
                env: vec![ContainerEnvSecret {
                    key: "APP_LICENSE".to_owned(),
                    value: SecretString::from(env_val.clone()),
                }],
                ports: vec![ContainerPortBinding {
                    host_ip: Some("127.0.0.1".to_owned()),
                    host_port: Some(8088),
                    container_port: 80,
                    protocol: DockerPortProtocol::Tcp,
                }],
                mounts: vec![ContainerMountSpec {
                    kind: DockerMountKind::Volume,
                    source: "web_vol".to_owned(),
                    target: "/data".to_owned(),
                    read_only: false,
                }],
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                allow_privileged_ports: false,
                network: Some("frontend".to_owned()),
                extra_networks: vec!["metrics".to_owned()],
                cmd: vec!["nginx".to_owned()],
                entrypoint: vec!["/entrypoint.sh".to_owned()],
                working_dir: Some("/app".to_owned()),
                hostname: Some("web-01-host".to_owned()),
                labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
                memory_limit_bytes: Some(256 * 1024 * 1024),
                nano_cpus: Some(500_000_000),
                start: true,
                registry: Some(EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("bot".to_owned()),
                    secret: Zeroizing::new(synthetic_reg_secret()),
                    tls_verify: true,
                }),
            })),
            tx.clone(),
            &streams,
        )
        .await;

    match resp {
        AgentResponse::ContainerCreated(res) => {
            assert_eq!(res.name, "web-01");
            assert_eq!(res.image, "ghcr.io/acme/web:2.0");
            assert!(res.started);
            assert_eq!(res.state, "running");
        }
        other => panic!("expected ContainerCreated, got {other:?}"),
    }

    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.pull_calls.load(Ordering::SeqCst), 1);
        let ctr = guard
            .containers
            .iter()
            .find(|c| c.name == "web-01")
            .unwrap();
        assert!(ctr.running);
        assert_eq!(ctr.host_config["Privileged"], json!(false));
        assert_eq!(ctr.host_config["NanoCpus"], json!(500_000_000));
        assert_eq!(ctr.host_config["Memory"], json!(268_435_456));
        assert!(ctr.env.contains(&format!("APP_LICENSE={env_val}")));
        assert!(ctr.networks.contains_key("metrics"));
    }

    // Class 2: bind mount outside AGENT_ALLOWED_VOLUME_ROOTS rejected (even with allow_bind_mounts=true).
    #[cfg(unix)]
    let outside_str = outside_dir.to_string_lossy().into_owned();
    #[cfg(not(unix))]
    let outside_str = "/srv/outside_forbidden_root".to_owned();

    let bad_bind = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
                name: "bad-bind".to_owned(),
                image: "nginx:1.27".to_owned(),
                pull_policy: DockerPullPolicy::Never,
                restart_policy: DockerRestartPolicy::No,
                restart_max_retries: None,
                env: Vec::new(),
                ports: Vec::new(),
                mounts: vec![ContainerMountSpec {
                    kind: DockerMountKind::Bind,
                    source: outside_str,
                    target: "/mnt".to_owned(),
                    read_only: true,
                }],
                allow_bind_mounts: true,
                allow_existing_volumes: false,
                allow_privileged_ports: false,
                network: None,
                extra_networks: Vec::new(),
                cmd: Vec::new(),
                entrypoint: Vec::new(),
                working_dir: None,
                hostname: None,
                labels: BTreeMap::new(),
                memory_limit_bytes: None,
                nano_cpus: None,
                start: false,
                registry: None,
            })),
            tx,
            &streams,
        )
        .await;
    assert!(
        matches!(
            bad_bind,
            AgentResponse::Error {
                code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
                ..
            }
        ),
        "expected bind escape rejected, got {bad_bind:?}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_recreate_container_happy_path_preserves_multi_net_strips_self_id_and_removes_backup_without_volumes()
 {
    let tmp = TempDirGuard::new("m3_recreate_ok");
    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(
        &state,
        json!({
            "Privileged": false,
            "NetworkMode": "frontend",
            "RestartPolicy": { "Name": "unless-stopped" },
        }),
    );

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(&tmp.path().join("stacks"), &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                new_image: Some("nginx:1.28".to_owned()),
                pull_image: true,
                stop_timeout_secs: 10,
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                ..Default::default()
            }),
            tx,
            &streams,
        )
        .await;

    let new_id = match resp {
        AgentResponse::ContainerRecreated(res) => {
            assert!(res.recreated, "expected recreated=true: {res:?}");
            assert!(!res.rolled_back);
            assert!(res.was_running);
            assert_eq!(res.name, "prod-web");
            assert_eq!(res.image, "nginx:1.28");
            assert!(res.failure_reason.is_none());
            assert!(res.rollback_error.is_none());
            res.new_container_id.expect("new_container_id must be set")
        }
        other => panic!("expected ContainerRecreated, got {other:?}"),
    };

    let guard = state.lock().unwrap();
    assert_eq!(guard.pull_calls.load(Ordering::SeqCst), 1);
    assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(guard.rename_calls.len(), 1);
    let backup_name = &guard.rename_calls[0].1;
    assert!(backup_name.contains(DOCKER_RECREATE_BACKUP_SUFFIX));
    assert!(backup_name.len() <= 63);

    // Backup removed with force=false, v=false (NEVER v=true!).
    assert!(
        guard
            .remove_calls
            .iter()
            .any(|(id, force, v)| id == "orig-1122334455667788" && !*force && !*v),
        "expected backup removed with force=false, v=false: {:?}",
        guard.remove_calls
    );

    let new_ctr = guard
        .containers
        .iter()
        .find(|c| c.id == new_id)
        .expect("replacement container must exist");
    assert_eq!(new_ctr.name, "prod-web");
    assert!(new_ctr.running);
    assert_ne!(
        new_ctr.hostname, "orig-1122334",
        "old 12-char self-ID hostname must be stripped"
    );
    assert!(new_ctr.networks.contains_key("frontend"));
    assert!(new_ctr.networks.contains_key("backend"));
    let backend_aliases = new_ctr.networks["backend"]["Aliases"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(backend_aliases.contains(&json!("api-backend")));
    assert!(!backend_aliases.contains(&json!("orig-1122334")));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_recreate_container_auto_rolls_back_on_start_500_liveness_crash_and_aborts_before_stop_on_pull_error()
 {
    let tmp = TempDirGuard::new("m3_recreate_rollback");

    // 1) Pull failure -> 0s downtime (original NEVER stopped or renamed!)
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(
            &state,
            json!({ "Privileged": false, "NetworkMode": "frontend" }),
        );
        state
            .lock()
            .unwrap()
            .fail_pull
            .store(true, Ordering::SeqCst);

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks1"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                1,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: Some("nginx:nonexistent".to_owned()),
                    pull_image: true,
                    stop_timeout_secs: 10,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(matches!(resp, AgentResponse::Error { .. }));
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.rename_calls.is_empty());
        assert!(guard.containers[0].running);
    }

    // 2) Candidate start_container returns 500 -> automatic rollback!
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(
            &state,
            json!({ "Privileged": false, "NetworkMode": "frontend" }),
        );
        state
            .lock()
            .unwrap()
            .fail_start_for_new
            .store(true, Ordering::SeqCst);

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks2"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                2,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;

        match resp {
            AgentResponse::ContainerRecreated(res) => {
                assert!(!res.recreated);
                assert!(res.rolled_back, "must auto-rollback: {res:?}");
                assert!(res.new_container_id.is_none());
                assert!(res.failure_reason.is_some());
                assert!(res.rollback_error.is_none());
            }
            other => panic!("expected rolled-back ContainerRecreated, got {other:?}"),
        }

        let guard = state.lock().unwrap();
        // Only original container remains, restored to `prod-web` and running again!
        assert_eq!(guard.containers.len(), 1);
        assert_eq!(guard.containers[0].id, "orig-1122334455667788");
        assert_eq!(guard.containers[0].name, "prod-web");
        assert!(guard.containers[0].running);
        // Broken candidate was force-removed with v=false.
        assert!(
            guard
                .remove_calls
                .iter()
                .any(|(id, force, v)| id != "orig-1122334455667788" && *force && !*v)
        );
    }

    // 3) Candidate starts 204 then liveness probe sees running=false, exit_code=137 -> automatic rollback!
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(
            &state,
            json!({ "Privileged": false, "NetworkMode": "frontend" }),
        );
        state
            .lock()
            .unwrap()
            .crash_after_start_for_new
            .store(true, Ordering::SeqCst);

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks3"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                3,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;

        match resp {
            AgentResponse::ContainerRecreated(res) => {
                assert!(!res.recreated);
                assert!(res.rolled_back);
                assert!(
                    res.failure_reason
                        .as_deref()
                        .is_some_and(|m| m.contains("137"))
                );
            }
            other => panic!("expected liveness rollback, got {other:?}"),
        }
        let guard = state.lock().unwrap();
        assert_eq!(guard.containers.len(), 1);
        assert_eq!(guard.containers[0].name, "prod-web");
        assert!(guard.containers[0].running);
    }

    // 4) Privileged container AND legacy HostConfig.Binds escaping AGENT_ALLOWED_VOLUME_ROOTS rejected BEFORE touching running container!
    for (idx, bad_hc) in [
        json!({ "Privileged": true, "NetworkMode": "frontend" }),
        json!({ "Privileged": false, "NetworkMode": "frontend", "Binds": ["/srv/outside_data:/mnt:ro"] }),
    ]
    .into_iter()
    .enumerate()
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(&state, bad_hc);
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join(format!("stacks_bad_{idx}")), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                4 + idx as u64,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                ..
            }
        ));
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.containers[0].running);
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_exec_container_auto_fallbacks_from_bash_to_sh_on_alpine_containers() {
    let tmp = TempDirGuard::new("m3_exec_fallback");
    let (addr, state) = spawn_loopback_docker().await;
    state
        .lock()
        .unwrap()
        .exec_bash_available
        .store(false, Ordering::SeqCst);

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_millis(250))
            .unwrap();
    let cfg = agent_cfg_for_dir(&tmp.path().join("stacks"), &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let streams = StreamRegistry::standalone();

    let resp = dispatcher
        .handle_command_with_context(
            42,
            AgentCommand::ExecContainer {
                container_id: "alpine-1".to_owned(),
                cmd: vec!["/bin/bash".to_owned(), "-i".to_owned()],
                cols: 100,
                rows: 30,
                fallback_to_sh: true,
                user: None,
            },
            out_tx,
            &streams,
        )
        .await;
    assert_eq!(resp, AgentResponse::StreamOpened { stream_id: 42 });

    // Wait for stream close via idle timeout and confirm stdout arrived cleanly.
    let mut saw_output = false;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = out_rx.recv().await {
            if frame.kind == FrameKind::StreamData
                && matches!(
                    serde_json::from_slice::<TerminalStreamFrame>(&frame.payload),
                    Ok(TerminalStreamFrame::Stdout { .. })
                )
            {
                saw_output = true;
            }
            if frame.kind == FrameKind::StreamClose {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(saw_output);

    let cmds = state.lock().unwrap().exec_cmds_seen.clone();
    assert_eq!(cmds.len(), 2, "expected bash probe + sh fallback: {cmds:?}");
    assert_eq!(cmds[0], vec!["/bin/bash", "-c", "true"]);
    assert_eq!(cmds[1], vec!["/bin/sh", "-i"]);

    // When /bin/bash IS available, probe passes and interactive exec stays on /bin/bash.
    {
        let mut guard = state.lock().unwrap();
        guard.exec_cmds_seen.clear();
        guard.exec_bash_available.store(true, Ordering::SeqCst);
    }
    let (out_tx2, mut out_rx2) = mpsc::channel(32);
    let resp2 = dispatcher
        .handle_command_with_context(
            43,
            AgentCommand::ExecContainer {
                container_id: "debian-1".to_owned(),
                cmd: vec!["/bin/bash".to_owned(), "-i".to_owned()],
                cols: 100,
                rows: 30,
                fallback_to_sh: true,
                user: None,
            },
            out_tx2,
            &streams,
        )
        .await;
    assert_eq!(resp2, AgentResponse::StreamOpened { stream_id: 43 });
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = out_rx2.recv().await {
            if frame.kind == FrameKind::StreamClose {
                break;
            }
        }
    })
    .await
    .unwrap();
    let cmds2 = state.lock().unwrap().exec_cmds_seen.clone();
    assert_eq!(cmds2.len(), 2);
    assert_eq!(cmds2[0], vec!["/bin/bash", "-c", "true"]);
    assert_eq!(cmds2[1], vec!["/bin/bash", "-i"]);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn review_regressions_recreate_default_bridge_multi_net_and_host_escape_blocks() {
    let tmp = TempDirGuard::new("m3_review_recreate_reg");

    // P1 #6c: Container with NetworkMode="default" + networks={"bridge": ..., "app-net": ...}
    // must NOT place "bridge" into secondary_networks!
    {
        let (addr, state) = spawn_loopback_docker().await;
        {
            let mut guard = state.lock().unwrap();
            let old_id = "orig-1122334455667788".to_owned();
            let mut networks = HashMap::new();
            networks.insert("bridge".to_owned(), json!({ "IPAddress": "172.17.0.2" }));
            networks.insert(
                "app-net".to_owned(),
                json!({ "Aliases": ["app-alias", &old_id[..12]] }),
            );
            guard.containers.push(EngineContainer {
                id: old_id.clone(),
                name: "bridge-multi".to_owned(),
                image: "nginx:1.27".to_owned(),
                running: true,
                exit_code: 0,
                hostname: old_id[..12].to_owned(),
                env: Vec::new(),
                labels: HashMap::new(),
                host_config: json!({
                    "Privileged": false,
                    "NetworkMode": "default",
                }),
                networks,
                cmd: Vec::new(),
                entrypoint: Vec::new(),
            });
        }

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks_bridge"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                1,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        match resp {
            AgentResponse::ContainerRecreated(res) => {
                assert!(res.recreated, "expected recreated=true: {res:?}");
            }
            other => panic!("expected ContainerRecreated, got {other:?}"),
        }
        let guard = state.lock().unwrap();
        assert!(
            !guard
                .connect_calls
                .iter()
                .any(|(net, _, _)| net == "bridge"),
            "bridge must NOT be connected as a secondary network: {:?}",
            guard.connect_calls
        );
        assert!(
            guard
                .connect_calls
                .iter()
                .any(|(net, _, _)| net == "app-net"),
            "app-net must be connected as secondary network: {:?}",
            guard.connect_calls
        );
    }

    // P1 #6a & P0 #2: Recreate rejects pid_mode: "container:...", volumes_from, cgroupns_mode: "host",
    // device_cgroup_rules, device_requests, and seccomp=/host/path BEFORE touching running container!
    for (idx, bad_hc) in [
        json!({ "Privileged": false, "PidMode": "container:other" }),
        json!({ "Privileged": false, "IpcMode": "container:other" }),
        json!({ "Privileged": false, "VolumesFrom": ["other:rw"] }),
        json!({ "Privileged": false, "CgroupnsMode": "host" }),
        json!({ "Privileged": false, "DeviceCgroupRules": ["c 1:3 rwm"] }),
        json!({ "Privileged": false, "DeviceRequests": [{ "Driver": "nvidia", "Count": -1 }] }),
        json!({ "Privileged": false, "SecurityOpt": ["seccomp=/etc/seccomp.json"] }),
    ]
    .into_iter()
    .enumerate()
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(&state, bad_hc);
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join(format!("stacks_esc_{idx}")), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                10 + idx as u64,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                    ..
                }
            ),
            "case {idx} must be rejected before stop, got {resp:?}"
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.containers[0].running);
    }

    // P1 #6b: Non-ASCII inspect container ID must be rejected cleanly without UTF-8 slicing panic.
    {
        let (addr, state) = spawn_loopback_docker().await;
        {
            let mut guard = state.lock().unwrap();
            guard.containers.push(EngineContainer {
                id: "ééééééééééééé".to_owned(),
                name: "unicode-id-ctr".to_owned(),
                image: "nginx:1.27".to_owned(),
                running: true,
                exit_code: 0,
                hostname: "unicode-host".to_owned(),
                env: Vec::new(),
                labels: HashMap::new(),
                host_config: json!({ "Privileged": false }),
                networks: HashMap::new(),
                cmd: Vec::new(),
                entrypoint: Vec::new(),
            });
        }
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks_non_ascii_id"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                99,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "unicode-id-ctr".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    ..
                }
            ),
            "expected InvalidInput for non-ASCII inspect id, got {resp:?}"
        );
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_recreate_bind_mount_fails_closed_without_allow_bind_mounts() {
    let tmp = TempDirGuard::new("m3_recreate_bind_gate");
    let allowed_root = tmp.path().join("allowed_data");
    let bind_dir = allowed_root.join("web");
    fs::create_dir_all(&bind_dir).unwrap();
    let bind_src = bind_dir.to_string_lossy().into_owned();

    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(
        &state,
        json!({
            "Privileged": false,
            "NetworkMode": "frontend",
            "Mounts": [{
                "Type": "bind",
                "Source": bind_src,
                "Target": "/data",
                "ReadOnly": true,
            }],
        }),
    );

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(
        &tmp.path().join("stacks"),
        std::slice::from_ref(&allowed_root),
    );
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // P0: Even when bind source IS inside AGENT_ALLOWED_VOLUME_ROOTS, `allow_bind_mounts: false` MUST fail closed with 403 Forbidden BEFORE stopping container!
    let denied = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                new_image: None,
                pull_image: false,
                stop_timeout_secs: 5,
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                ..Default::default()
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            denied,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "bind-mounted container recreate MUST fail closed with Forbidden when allow_bind_mounts=false, got {denied:?}"
    );
    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.containers[0].running);
    }

    // With `allow_bind_mounts: true`, valid jailed bind mount recreates cleanly (on Unix where absolute `/` paths satisfy `validate_safe_bind_source`).
    #[cfg(unix)]
    {
        let allowed = dispatcher
            .handle_command_with_context(
                2,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: true,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(
            matches!(allowed, AgentResponse::ContainerRecreated(ref r) if r.recreated),
            "allow_bind_mounts=true with jailed bind mount must succeed: {allowed:?}"
        );
    }
    #[cfg(not(unix))]
    let _ = tx;
}

#[cfg(feature = "test-support")]
async fn run_recreate_case(
    stacks_dir: &Path,
    hc: Value,
    inspected_mp: Option<Value>,
    vol_entry: Option<(&str, Value)>,
    allow_bind_mounts: bool,
    allow_existing_volumes: bool,
) -> (AgentResponse, usize, bool) {
    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(&state, hc);
    if let Some(mp) = inspected_mp {
        state
            .lock()
            .unwrap()
            .inspected_mounts
            .insert("orig-1122334455667788".to_owned(), vec![mp]);
    }
    if let Some((vname, vobj)) = vol_entry {
        state.lock().unwrap().volumes.insert(vname.to_owned(), vobj);
    }
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(stacks_dir, &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();
    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                new_image: None,
                pull_image: false,
                stop_timeout_secs: 5,
                allow_bind_mounts,
                allow_existing_volumes,
                ..Default::default()
            }),
            tx,
            &streams,
        )
        .await;
    let guard = state.lock().unwrap();
    (
        resp,
        guard.stop_calls.load(Ordering::SeqCst),
        guard.containers[0].running,
    )
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_recreate_mount_and_volume_driver_hardening() {
    let tmp = TempDirGuard::new("m3_recreate_vol_hardening");
    let vol_json = |name: &str, driver: &str, opts: Value| {
        json!({
            "Name": name,
            "Driver": driver,
            "Mountpoint": format!("/var/lib/docker/volumes/{name}/_data"),
            "Labels": {},
            "Scope": "local",
            "Options": opts,
        })
    };
    let evil_vol_hc = json!({
        "Privileged": false,
        "Mounts": [{
            "Type": "volume",
            "Source": "evilvol",
            "Target": "/data",
            "VolumeOptions": {
                "DriverConfig": { "Name": "local", "Options": { "type": "none", "o": "bind", "device": "/etc" } }
            }
        }]
    });

    // 1) Volume with driver_config.options (o=bind, device=/etc) & non-local driver_config.name fail closed for BOTH allow_bind_mounts=false and true.
    // 2) Unsupported / unspecified mount types (NPIPE, None) & inspected MountPoint npipe/non-local driver fail closed.
    // 3a) Pre-existing named Docker volume backed by `o=bind, device=/etc`, non-local `nfs`, or missing `404` -> Forbidden before stop!
    let denied_cases = [
        (
            evil_vol_hc.clone(),
            None,
            None,
            false,
            "driver_config.options",
        ),
        (evil_vol_hc, None, None, true, "driver_config.options"),
        (
            json!({ "Privileged": false, "Mounts": [{ "Type": "volume", "Source": "remvol", "Target": "/data", "VolumeOptions": { "DriverConfig": { "Name": "nfs" } } }] }),
            None,
            None,
            true,
            "driver_config.name",
        ),
        (
            json!({ "Privileged": false, "Mounts": [{ "Type": "npipe", "Source": "\\\\.\\pipe\\docker_engine", "Target": "\\\\.\\pipe\\docker_engine" }] }),
            None,
            None,
            true,
            "unsupported or unspecified mount type",
        ),
        (
            json!({ "Privileged": false, "Mounts": [{ "Source": "/etc", "Target": "/data" }] }),
            None,
            None,
            true,
            "unsupported or unspecified mount type",
        ),
        (
            json!({ "Privileged": false }),
            Some(json!({ "Type": "npipe", "Source": "\\\\.\\pipe\\x", "Destination": "/x" })),
            None,
            true,
            "unsupported inspected mount type",
        ),
        (
            json!({ "Privileged": false }),
            Some(
                json!({ "Type": "volume", "Name": "extvol", "Driver": "nfs", "Destination": "/x" }),
            ),
            None,
            true,
            "non-local driver",
        ),
        (
            json!({ "Privileged": false, "Binds": ["bindvol:/data:rw"] }),
            None,
            Some((
                "bindvol",
                vol_json(
                    "bindvol",
                    "local",
                    json!({ "type": "none", "o": "bind", "device": "/etc" }),
                ),
            )),
            false,
            "custom driver options",
        ),
        (
            json!({ "Privileged": false, "Mounts": [{ "Type": "volume", "Source": "nfsvol", "Target": "/data" }] }),
            None,
            Some(("nfsvol", vol_json("nfsvol", "nfs", json!({})))),
            false,
            "non-local driver",
        ),
        (
            json!({ "Privileged": false, "Binds": ["missingvol:/data"] }),
            None,
            None,
            false,
            "could not be inspected",
        ),
        (
            json!({
                "Privileged": false,
                "Binds": ["safevol:/data"],
                "Mounts": [{ "Type": "volume", "Source": "safevol", "Target": "/data2" }]
            }),
            None,
            Some(("safevol", vol_json("safevol", "local", json!({})))),
            false,
            "allow_existing_volumes",
        ),
    ];
    for (idx, (hc, mp, vol, allow_binds, expected_substr)) in denied_cases.into_iter().enumerate() {
        let (resp, stops, running) = run_recreate_case(
            &tmp.path().join(format!("d_{idx}")),
            hc,
            mp,
            vol,
            allow_binds,
            false,
        )
        .await;
        match resp {
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message,
            } => assert!(
                message.contains(expected_substr),
                "case {idx}: expected '{expected_substr}' in Forbidden message, got '{message}'"
            ),
            other => {
                panic!("denied mount/volume case {idx} must fail closed Forbidden, got {other:?}")
            }
        }
        assert_eq!(stops, 0, "case {idx} must not stop original container");
        assert!(running, "case {idx} must keep original container running");
    }

    // 3b) Clean `local` volume succeeds with `allow_existing_volumes=true`; 64-char hex anonymous volume succeeds with `false`.
    let safe_hc = json!({
        "Privileged": false,
        "Binds": ["safevol:/data"],
        "Mounts": [{ "Type": "volume", "Source": "safevol", "Target": "/data2" }]
    });
    let (ok_resp, _, _) = run_recreate_case(
        &tmp.path().join("safe_vol_allowed"),
        safe_hc,
        None,
        Some(("safevol", vol_json("safevol", "local", json!({})))),
        false,
        true,
    )
    .await;
    assert!(matches!(ok_resp, AgentResponse::ContainerRecreated(ref r) if r.recreated));

    let anon_vol = "a".repeat(64);
    let anon_mp = json!({ "Type": "volume", "Name": &anon_vol, "Source": format!("/var/lib/docker/volumes/{anon_vol}/_data"), "Destination": "/var/lib/postgresql/data", "Driver": "local" });
    let (anon_resp, _, _) = run_recreate_case(
        &tmp.path().join("anon_vol"),
        json!({ "Privileged": false }),
        Some(anon_mp),
        Some((anon_vol.as_str(), vol_json(&anon_vol, "local", json!({})))),
        false,
        false,
    )
    .await;
    assert!(matches!(anon_resp, AgentResponse::ContainerRecreated(ref r) if r.recreated));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn stage7_recreate_container_blocks_preserved_privileged_host_port_unless_allowed() {
    let tmp = TempDirGuard::new("s7_recreate_priv_port");
    let stacks_dir = tmp.path().join("stacks");
    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(
        &state,
        json!({
            "Privileged": false,
            "PortBindings": {
                "80/tcp": [{ "HostIp": "0.0.0.0", "HostPort": "80" }]
            }
        }),
    );

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(&stacks_dir, &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let streams = StreamRegistry::standalone();

    // Preserved host port 80 (< 1024) MUST fail closed Forbidden when allow_privileged_ports=false
    let (tx1, _rx1) = mpsc::channel(8);
    let denied = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                stop_timeout_secs: 5,
                allow_privileged_ports: false,
                ..Default::default()
            }),
            tx1,
            &streams,
        )
        .await;
    match denied {
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message,
        } => assert!(
            message.contains("allow_privileged_ports"),
            "unexpected message: {message}"
        ),
        other => panic!("expected Forbidden for preserved privileged port, got {other:?}"),
    }
    assert_eq!(
        state.lock().unwrap().stop_calls.load(Ordering::SeqCst),
        0,
        "denied recreate must not stop running container"
    );

    // Same container succeeds when allow_privileged_ports=true is explicitly passed
    let (tx2, _rx2) = mpsc::channel(8);
    let allowed = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                stop_timeout_secs: 5,
                allow_privileged_ports: true,
                ..Default::default()
            }),
            tx2,
            &streams,
        )
        .await;
    assert!(
        matches!(allowed, AgentResponse::ContainerRecreated(ref r) if r.recreated),
        "expected recreate to succeed with allow_privileged_ports=true, got {allowed:?}"
    );
}
