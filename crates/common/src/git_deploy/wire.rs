//! Wire-only secret passthrough serializers for Git-to-Deploy RPC commands (encrypted WSS frames only).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use secrecy::ExposeSecret;
use serde::{Serialize, Serializer};
use uuid::Uuid;

use crate::docker_stacks::EphemeralRegistryAuth;

use super::{
    DEFAULT_DEPLOY_HEALTHCHECK_PATH, DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS, DeployBuildKind,
    DeployRuntimeEnvSecret, DeploySlot, DeployVolumeBinding, GitDeployBuildRequest,
    GitDeployRollbackRequest, GitFetchManifestRequest, HealthcheckKind,
};

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_default_healthcheck_kind(k: &HealthcheckKind) -> bool {
    *k == HealthcheckKind::default()
}

fn is_default_healthcheck_path(p: &&str) -> bool {
    *p == DEFAULT_DEPLOY_HEALTHCHECK_PATH
}

fn is_default_healthcheck_timeout(t: &u16) -> bool {
    *t == DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS
}

fn is_empty_bindings(v: &&[DeployVolumeBinding]) -> bool {
    v.is_empty()
}

#[derive(Serialize)]
struct WireEnv<'a> {
    key: &'a str,
    value: &'a str,
}

fn wire_envs(vars: &[DeployRuntimeEnvSecret]) -> Vec<WireEnv<'_>> {
    vars.iter()
        .map(|e| WireEnv {
            key: &e.key,
            value: e.value.expose_secret(),
        })
        .collect()
}

pub(crate) fn serialize_wire_git_deploy_build<S: Serializer>(
    r: &GitDeployBuildRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_wire_git_deploy_build_with_kind("git_deploy_build", r, serializer)
}

pub(crate) fn serialize_wire_stream_git_deploy_build<S: Serializer>(
    r: &GitDeployBuildRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_wire_git_deploy_build_with_kind("stream_git_deploy_build", r, serializer)
}

fn serialize_wire_git_deploy_build_with_kind<S: Serializer>(
    kind: &'static str,
    r: &GitDeployBuildRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        release_id: Uuid,
        slug: &'a str,
        repo_url: &'a str,
        branch: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        pinned_commit_sha: Option<&'a str>,
        build_kind: DeployBuildKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        dockerfile_path: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        build_context_dir: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        compose_path: Option<&'a str>,
        build_args: &'a BTreeMap<String, String>,
        env_vars: Vec<WireEnv<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_port: Option<u16>,
        allow_bind_mounts: bool,
        allow_privileged_ports: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        deploy_username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        deploy_token: Option<&'a str>,
        registries: &'a [EphemeralRegistryAuth],
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
        #[serde(skip_serializing_if = "is_default_healthcheck_kind")]
        healthcheck_kind: HealthcheckKind,
        #[serde(skip_serializing_if = "is_default_healthcheck_path")]
        healthcheck_path: &'a str,
        #[serde(skip_serializing_if = "is_default_healthcheck_timeout")]
        healthcheck_timeout_secs: u16,
        #[serde(skip_serializing_if = "is_false")]
        nginx_auto_proxy: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_domain: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        active_slot: Option<DeploySlot>,
        #[serde(skip_serializing_if = "Option::is_none")]
        active_upstream_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_mb: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_millicores: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        docker_network: Option<&'a str>,
        #[serde(skip_serializing_if = "is_empty_bindings")]
        volume_bindings: &'a [DeployVolumeBinding],
        #[serde(skip_serializing_if = "is_false")]
        allow_existing_volumes: bool,
    }
    Wire {
        kind,
        release_id: r.release_id,
        slug: &r.slug,
        repo_url: &r.repo_url,
        branch: &r.branch,
        pinned_commit_sha: r.pinned_commit_sha.as_deref(),
        build_kind: r.build_kind,
        dockerfile_path: r.dockerfile_path.as_deref(),
        build_context_dir: r.build_context_dir.as_deref(),
        compose_path: r.compose_path.as_deref(),
        build_args: &r.build_args,
        env_vars: wire_envs(&r.env_vars),
        target_port: r.target_port,
        host_port: r.host_port,
        allow_bind_mounts: r.allow_bind_mounts,
        allow_privileged_ports: r.allow_privileged_ports,
        deploy_username: r.deploy_username.as_deref(),
        deploy_token: r.deploy_token.as_ref().map(ExposeSecret::expose_secret),
        registries: &r.registries,
        timeout_secs: r.timeout_secs,
        healthcheck_kind: r.healthcheck_kind,
        healthcheck_path: &r.healthcheck_path,
        healthcheck_timeout_secs: r.healthcheck_timeout_secs,
        nginx_auto_proxy: r.nginx_auto_proxy,
        public_domain: r.public_domain.as_deref(),
        active_slot: r.active_slot,
        active_upstream_port: r.active_upstream_port,
        memory_mb: r.memory_mb,
        cpu_millicores: r.cpu_millicores,
        docker_network: r.docker_network.as_deref(),
        volume_bindings: &r.volume_bindings,
        allow_existing_volumes: r.allow_existing_volumes,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_git_deploy_rollback<S: Serializer>(
    r: &GitDeployRollbackRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        release_id: Uuid,
        slug: &'a str,
        image_tag: &'a str,
        env_vars: Vec<WireEnv<'a>>,
        replace_env: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_port: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_port: Option<u16>,
        allow_privileged_ports: bool,
        #[serde(skip_serializing_if = "is_false")]
        nginx_auto_proxy: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_domain: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        active_slot: Option<DeploySlot>,
    }
    Wire {
        kind: "git_deploy_rollback",
        release_id: r.release_id,
        slug: &r.slug,
        image_tag: &r.image_tag,
        env_vars: wire_envs(&r.env_vars),
        replace_env: r.replace_env,
        target_port: r.target_port,
        host_port: r.host_port,
        allow_privileged_ports: r.allow_privileged_ports,
        nginx_auto_proxy: r.nginx_auto_proxy,
        public_domain: r.public_domain.as_deref(),
        active_slot: r.active_slot,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_git_fetch_manifest<S: Serializer>(
    r: &GitFetchManifestRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Wire<'a> {
        kind: &'static str,
        slug: &'a str,
        repo_url: &'a str,
        branch: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        pinned_commit_sha: Option<&'a str>,
        manifest_path: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        deploy_username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        deploy_token: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u32>,
    }
    Wire {
        kind: "git_fetch_manifest",
        slug: &r.slug,
        repo_url: &r.repo_url,
        branch: &r.branch,
        pinned_commit_sha: r.pinned_commit_sha.as_deref(),
        manifest_path: &r.manifest_path,
        deploy_username: r.deploy_username.as_deref(),
        deploy_token: r.deploy_token.as_ref().map(ExposeSecret::expose_secret),
        timeout_secs: r.timeout_secs,
    }
    .serialize(serializer)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tunnel::{AgentCommand, RpcRequest, TunnelFrame};
    use secrecy::SecretString;
    use zeroize::Zeroizing;

    #[test]
    fn wire_cmd_roundtrip_and_redaction_protect_all_git_deploy_secrets() {
        let pat = format!("{}_{}", concat!("synth_pat", "_tok"), "998877");
        let env_val = format!("{}_{}", concat!("synth_env", "_val"), "445566");
        let reg_val = format!("{}_{}", concat!("synth_reg", "_sec"), "112233");
        let cmd = AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
            release_id: Uuid::new_v4(),
            slug: "billing-api".to_owned(),
            repo_url: "https://example.com/org/repo.git".to_owned(),
            branch: "main".to_owned(),
            pinned_commit_sha: None,
            build_kind: DeployBuildKind::Dockerfile,
            dockerfile_path: Some("Dockerfile".to_owned()),
            build_context_dir: Some(".".to_owned()),
            compose_path: None,
            build_args: BTreeMap::from([("NODE_ENV".to_owned(), "production".to_owned())]),
            env_vars: vec![DeployRuntimeEnvSecret {
                key: "APP_SECRET".to_owned(),
                value: SecretString::from(env_val.clone()),
            }],
            target_port: Some(8080),
            host_port: Some(18080),
            allow_bind_mounts: false,
            allow_privileged_ports: false,
            deploy_username: Some("ci-bot".to_owned()),
            deploy_token: Some(SecretString::from(pat.clone())),
            registries: vec![EphemeralRegistryAuth {
                server_address: "ghcr.io".to_owned(),
                username: Some("ci".to_owned()),
                secret: Zeroizing::new(reg_val.clone()),
                tls_verify: true,
            }],
            timeout_secs: Some(120),
            healthcheck_kind: HealthcheckKind::Http,
            healthcheck_path: "/healthz".to_owned(),
            healthcheck_timeout_secs: 15,
            nginx_auto_proxy: false,
            public_domain: None,
            active_slot: None,
            active_upstream_port: None,
            memory_mb: None,
            cpu_millicores: None,
            docker_network: None,
            volume_bindings: Vec::new(),
            allow_existing_volumes: false,
        }));
        let plain_json = serde_json::to_string(&cmd).unwrap();
        let dbg_str = format!("{cmd:?}");
        for s in [&pat, &env_val, &reg_val] {
            assert!(!plain_json.contains(s), "normal Serialize leaked secret");
            assert!(!dbg_str.contains(s), "Debug leaked secret");
        }
        assert!(plain_json.contains("[REDACTED]"));

        let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        })
        .unwrap();
        let decoded = frame.decode_rpc_request().unwrap();
        match decoded.cmd {
            AgentCommand::GitDeployBuild(req) => {
                assert_eq!(req.deploy_token.unwrap().expose_secret(), pat);
                assert_eq!(req.env_vars[0].value.expose_secret(), env_val);
                assert_eq!(req.registries[0].secret.as_str(), reg_val);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Roundtrip + redaction for GitDeployRollback
        let rb_cmd = AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
            release_id: Uuid::new_v4(),
            slug: "billing-api".to_owned(),
            image_tag: "k8sagents-app-billing-api:abc123456789".to_owned(),
            env_vars: vec![DeployRuntimeEnvSecret {
                key: "APP_SECRET".to_owned(),
                value: SecretString::from(env_val.clone()),
            }],
            replace_env: true,
            target_port: Some(8080),
            host_port: Some(18080),
            allow_privileged_ports: true,
            nginx_auto_proxy: false,
            public_domain: None,
            active_slot: None,
        }));
        assert!(!serde_json::to_string(&rb_cmd).unwrap().contains(&env_val));
        assert!(!format!("{rb_cmd:?}").contains(&env_val));
        let rb_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd: rb_cmd,
            auth: None,
        })
        .unwrap();
        match rb_frame.decode_rpc_request().unwrap().cmd {
            AgentCommand::GitDeployRollback(req) => {
                assert_eq!(req.env_vars[0].value.expose_secret(), env_val);
                assert!(req.allow_privileged_ports);
            }
            other => panic!("unexpected rollback command: {other:?}"),
        }

        // Roundtrip + redaction for GitFetchManifest
        let fm_cmd = AgentCommand::GitFetchManifest(Box::new(GitFetchManifestRequest {
            slug: "billing-api".to_owned(),
            repo_url: "https://example.com/org/repo.git".to_owned(),
            branch: "main".to_owned(),
            pinned_commit_sha: None,
            manifest_path: "deploy/app.yaml".to_owned(),
            deploy_username: Some("ci-bot".to_owned()),
            deploy_token: Some(SecretString::from(pat.clone())),
            timeout_secs: Some(60),
        }));
        assert!(!serde_json::to_string(&fm_cmd).unwrap().contains(&pat));
        assert!(!format!("{fm_cmd:?}").contains(&pat));
        let fm_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd: fm_cmd,
            auth: None,
        })
        .unwrap();
        match fm_frame.decode_rpc_request().unwrap().cmd {
            AgentCommand::GitFetchManifest(req) => {
                assert_eq!(req.deploy_token.unwrap().expose_secret(), pat);
            }
            other => panic!("unexpected fetch manifest command: {other:?}"),
        }
    }
}
