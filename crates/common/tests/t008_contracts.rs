#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use common::{
    AgentCommand, AgentResponse, DockerContainerInspect, DockerContainerSummary, SwarmNodeSummary,
    SwarmServiceInspect, SwarmServiceSummary, TerminalStreamFrame, ValidatedUnitName,
};

#[test]
fn validated_unit_name_rejects_dot_and_injection_vectors() {
    for ok in [
        "nginx.service",
        "postgresql@16-main.service",
        "k3s-agent",
        "docker.socket",
        "app_worker-01.service",
    ] {
        assert_eq!(ValidatedUnitName::parse(ok).unwrap().as_str(), ok);
    }

    let long = "a".repeat(129);
    for bad in [
        "",
        ".",
        "..",
        "nginx..service",
        "-nginx.service",
        "etc/passwd",
        "nginx;id",
        "nginx|cat",
        "nginx&whoami",
        "$(id)",
        "nginx`id`",
        "nginx service",
        "nginx\nwhoami",
        long.as_str(),
    ] {
        assert!(
            ValidatedUnitName::parse(bad).is_err(),
            "expected unit name rejection for {bad:?}"
        );
    }
}

#[test]
fn docker_and_swarm_identifiers_reject_traversal_and_shell_metachars() {
    let long = "c".repeat(129);
    for bad_id in [
        "",
        ".",
        "..",
        "a/b",
        "../x",
        "-flag",
        "c;id",
        "c|id",
        "c d",
        long.as_str(),
    ] {
        for raw in [
            format!(r#"{{"kind":"restart_container","container_id":"{bad_id}"}}"#),
            format!(r#"{{"kind":"inspect_container","container_id":"{bad_id}"}}"#),
            format!(r#"{{"kind":"scale_swarm_service","service_id":"{bad_id}","replicas":2}}"#),
            format!(r#"{{"kind":"inspect_swarm_service","service_id":"{bad_id}"}}"#),
            format!(r#"{{"kind":"drain_node","target_node":"{bad_id}"}}"#),
        ] {
            assert!(
                serde_json::from_str::<AgentCommand>(&raw).is_err(),
                "expected invalid docker/swarm identifier rejection for {raw}"
            );
        }
    }

    let ok_cmd: AgentCommand =
        serde_json::from_str(r#"{"kind":"restart_container","container_id":"web_api-1.blue"}"#)
            .unwrap();
    assert!(ok_cmd.validate().is_ok());

    let ok_sha: AgentCommand = serde_json::from_str(
        r#"{"kind":"inspect_container","container_id":"sha256:0123456789abcdef"}"#,
    )
    .unwrap();
    assert!(ok_sha.validate().is_ok());
}

#[test]
fn docker_swarm_and_terminal_stream_contracts_roundtrip() {
    let cmds = [
        AgentCommand::ListContainers { all: true },
        AgentCommand::InspectContainer {
            container_id: "api-1".into(),
        },
        AgentCommand::ListSwarmServices {},
        AgentCommand::InspectSwarmService {
            service_id: "svc-web".into(),
        },
        AgentCommand::ListSwarmNodes {},
    ];
    for cmd in cmds {
        let json = serde_json::to_string(&cmd).unwrap();
        let decoded: AgentCommand = serde_json::from_str(&json).unwrap();
        assert!(decoded.validate().is_ok());
    }

    let resps = [
        AgentResponse::ContainersList {
            docker_available: true,
            swarm_active: false,
            containers: vec![DockerContainerSummary {
                id: "c1".into(),
                names: vec!["/api".into()],
                image: "nginx:1.27".into(),
                state: "running".into(),
                status: "Up 2 hours".into(),
                created_at: None,
                ports: vec!["80/tcp".into()],
                labels: BTreeMap::new(),
            }],
        },
        AgentResponse::ContainerInspect(DockerContainerInspect {
            id: "c1".into(),
            name: "api".into(),
            image: "nginx:1.27".into(),
            state: "running".into(),
            restart_count: 1,
            created_at: None,
            cmd: vec!["nginx".into(), "-g".into(), "daemon off;".into()],
            env: vec!["DB_PASS=[REDACTED]".into()],
            mounts: vec!["/data:/data".into()],
            networks: vec!["bridge".into()],
            labels: BTreeMap::new(),
        }),
        AgentResponse::SwarmServicesList {
            docker_available: true,
            swarm_active: true,
            services: vec![SwarmServiceSummary {
                id: "s1".into(),
                name: "web".into(),
                image: "nginx:1.27".into(),
                mode: "replicated".into(),
                replicas_desired: Some(3),
                replicas_running: Some(3),
                version_index: Some(12),
                labels: BTreeMap::new(),
            }],
        },
        AgentResponse::SwarmServiceInspect(SwarmServiceInspect {
            id: "s1".into(),
            name: "web".into(),
            image: "nginx:1.27".into(),
            mode: "replicated".into(),
            replicas_desired: Some(3),
            version_index: Some(12),
            env: vec!["PORT=8080".into()],
            ports: vec!["8080:80/tcp".into()],
            labels: BTreeMap::new(),
        }),
        AgentResponse::SwarmNodesList {
            docker_available: true,
            swarm_active: true,
            nodes: vec![SwarmNodeSummary {
                id: "n1".into(),
                hostname: "worker-01".into(),
                role: "worker".into(),
                availability: "active".into(),
                state: "ready".into(),
                addr: Some("10.0.0.12".into()),
                engine_version: Some("27.1.1".into()),
                is_leader: false,
            }],
        },
    ];
    for resp in resps {
        let json = serde_json::to_string(&resp).unwrap();
        let decoded: AgentResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, resp);
    }

    let frames = [
        TerminalStreamFrame::Stdin {
            data_b64: "aWQK".into(),
        },
        TerminalStreamFrame::Resize {
            cols: 120,
            rows: 36,
        },
        TerminalStreamFrame::Stdout {
            data_b64: "dWlkPTA=".into(),
        },
        TerminalStreamFrame::Stderr {
            data_b64: "ZXJy".into(),
        },
        TerminalStreamFrame::Exit { code: 0 },
    ];
    for frame in frames {
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: TerminalStreamFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, frame);
    }
    assert_eq!(TerminalStreamFrame::clamped_dims(0, 999), (1, 500));
}
