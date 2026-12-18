#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 7/8/9/10/11/12 Permanent Contract Gate — 23 Canonical 4-Eyes/Step-Up Wire Golden Vectors + PG16 Round-Trip.
//!
//! Locks 1:1 FE<->BE JSON canonicalization and SHA-256 parity across all 23 high-risk mutations,
//! verified strictly against real Rust `canonical_payload_sha256` and live PG16 `change_requests`
//! (create -> peer approve -> single-use atomic consume + cross-workspace + 1-byte tamper + dual-task
//! concurrent consume race proving strictly 1 winner).

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use common::{
    BackupDestKind, BackupDriver, ClusterId, ContainerPortBinding, DbAccessMode, DbEngine,
    DbTargetSpec, DbTlsMode, DockerPortProtocol, DockerRestartPolicy, FirewallDirection,
    FirewallProtocol, FirewallRuleAction, HostSecurityHardeningRequest, IpBanAction, NodeId,
    NodeLeaseCapability, NodeLeaseMode, PgSessionSignalKind, RedisMutateAction,
    RedisStreamMutationField, SwarmNodeAvailability, SysctlKeyValue, UserId, WorkspaceId,
    sha256_hex,
};
use control_plane::approvals::{
    ACTION_BACKUP_ETCD_POLICY_MUTATE, ACTION_DB_SESSION_SIGNAL, ACTION_DOCKER_CONTAINER_BIND_MOUNT,
    ACTION_DOCKER_CONTAINER_REMOVE, ACTION_HELM_INSTALL, ACTION_HOST_CAPABILITY_LEASE_GRANT,
    ACTION_HOST_FILE_MUTATE, ACTION_HOST_FIREWALL_MUTATE, ACTION_HOST_IP_BANLIST_MUTATE,
    ACTION_HOST_K8S_ETCD_RECOVER, ACTION_HOST_NGINX_MUTATE, ACTION_HOST_SECURITY_HARDENING,
    ACTION_HOST_SYSCTL_WRITE, ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_K8S_SECRET_MUTATE,
    ACTION_PG_PROMOTE, ACTION_REDIS_MUTATE, ACTION_SCRIPT_SCHEDULE_MUTATE,
    ACTION_SWARM_NODE_AVAILABILITY, X_APPROVAL_REQUEST_ID_HEADER,
    build_backup_policy_etcd_upsert_approval_payload, build_host_ip_banlist_approval_payload,
    build_host_security_hardening_approval_payload, build_host_sysctl_apply_approval_payload,
    build_k8s_etcd_recover_approval_payload, build_k8s_secret_create_approval_payload,
    build_node_capability_lease_grant_approval_payload,
    build_script_schedule_mutate_approval_payload, build_swarm_node_availability_approval_payload,
    canonical_payload_sha256, consume_mandatory_four_eyes_defer_audit_in_tx,
};
use control_plane::auth::rbac::X_WORKSPACE_ID_HEADER;
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::db_ops::compute_db_target_sha256;
use control_plane::db_ops::redis_browser::{
    build_redis_mutate_approval_payload, compute_redis_mutate_value_sha256,
};
use control_plane::workloads::k8s_explorer::K8sExplorerKind;
use control_plane::workloads::k8s_secrets::{SecretUpdateMode, compute_entries_sha256};
use pg_test_helpers::{
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    teardown_lifo,
};
use reqwest::Client;
use secrecy::SecretString;
use serde_json::{Value, json};
use stage6_t3b_support::{
    build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt, setup_ws_and_user,
    spawn_http_server,
};
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

// Deterministic non-prod RFC 4122 UUIDs (never 00000000-0000-0000-0000-000000000001).
const NODE_ID_1: &str = "11111111-1111-4111-8111-111111111101";
const NODE_ID_2: &str = "11111111-1111-4111-8111-111111111102";
const CLUSTER_ID_1: &str = "22222222-2222-4222-8222-222222222201";
const PG_CLUSTER_ID: &str = "33333333-3333-4333-8333-333333333301";
const REGISTRY_ID_1: &str = "44444444-4444-4444-8444-444444444401";
const TEMPLATE_ID_1: &str = "55555555-5555-4555-8555-555555555501";

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("stage7_wire_golden_vectors.json")
}

#[allow(clippy::too_many_arguments)]
fn build_vector(
    id: &str,
    stage: &str,
    action_kind: &str,
    target_id: &str,
    rust_handler_ref: &str,
    ts_builder_fn: &str,
    builder_inputs: Value,
    expected_payload: Value,
) -> Value {
    let expected_canonical_json = serde_json::to_string(&expected_payload).unwrap();
    let expected_sha256_hex = hex::encode(canonical_payload_sha256(&expected_payload));
    json!({
        "id": id,
        "stage": stage,
        "action_kind": action_kind,
        "target_id": target_id,
        "rust_handler_ref": rust_handler_ref,
        "ts_builder_fn": ts_builder_fn,
        "builder_inputs": builder_inputs,
        "expected_payload": expected_payload,
        "expected_canonical_json": expected_canonical_json,
        "expected_sha256_hex": expected_sha256_hex,
    })
}

fn build_canonical_golden_fixture() -> Value {
    let node_1: NodeId = NODE_ID_1.parse().unwrap();
    let node_2: NodeId = NODE_ID_2.parse().unwrap();
    let cluster_1: ClusterId = CLUSTER_ID_1.parse().unwrap();
    let pg_cluster_id: Uuid = PG_CLUSTER_ID.parse().unwrap();
    let registry_id: Uuid = REGISTRY_ID_1.parse().unwrap();
    let template_id: Uuid = TEMPLATE_ID_1.parse().unwrap();

    // v01: PG HA Promote with explicit null pg_data_dir
    let v01 = build_vector(
        "v01_pg_promote_nullable_dir",
        "stage3",
        ACTION_PG_PROMOTE,
        &pg_cluster_id.to_string(),
        "crates/control-plane/src/inventory/pg_ha.rs::promote_pg_ha_cluster",
        "buildPgPromoteApprovalPayload",
        json!({
            "cluster_id": pg_cluster_id,
            "dsn_secret_ref": "env:PG_HA_PRIMARY_DSN",
            "pg_data_dir": null,
            "standby_node_id": node_2,
        }),
        json!({
            "cluster_id": pg_cluster_id,
            "standby_node_id": node_2,
            "dsn_secret_ref": "env:PG_HA_PRIMARY_DSN",
            "pg_data_dir": null,
        }),
    );

    // v02: Docker Container Remove
    let v02 = build_vector(
        "v02_docker_container_remove",
        "stage3",
        ACTION_DOCKER_CONTAINER_REMOVE,
        &format!("{node_1}:web-app-01"),
        "crates/control-plane/src/workloads/docker_containers.rs::remove_docker_container",
        "buildDockerContainerRemovePayload",
        json!({
            "nodeId": node_1,
            "containerId": "web-app-01",
            "force": true,
        }),
        json!({
            "node_id": node_1,
            "container_id": "web-app-01",
            "force": true,
        }),
    );

    // v03: Docker Recreate with bind mounts, privileged port 80, nested port_bindings & env_overrides_sha256
    let env_sha = sha256_hex(b"APP_ENV=production\nLOG_LEVEL=info\n");
    let port_bindings = vec![ContainerPortBinding {
        host_ip: Some("127.0.0.1".to_owned()),
        host_port: Some(80),
        container_port: 8080,
        protocol: DockerPortProtocol::Tcp,
    }];
    let v03 = build_vector(
        "v03_docker_recreate_bind_nested",
        "stage5",
        ACTION_DOCKER_CONTAINER_BIND_MOUNT,
        &format!("{node_1}:edge-proxy-01"),
        "crates/control-plane/src/workloads/docker_container_ops.rs::recreate_docker_container",
        "buildRecreateContainerBindApprovalPayload",
        json!({
            "nodeId": node_1,
            "containerId": "edge-proxy-01",
            "newImage": "nginx:1.27-alpine",
            "pullImage": true,
            "stopTimeoutSecs": 15,
            "registryId": registry_id,
            "allowBindMounts": true,
            "allowExistingVolumes": true,
            "allowPrivilegedPorts": true,
            "envOverrideKeys": ["APP_ENV", "LOG_LEVEL"],
            "envOverridesSha256": &env_sha,
            "portBindings": &port_bindings,
            "restartPolicy": DockerRestartPolicy::UnlessStopped,
            "memoryMb": 512,
            "cpuMillicores": 1000,
        }),
        json!({
            "node_id": node_1,
            "container_id": "edge-proxy-01",
            "new_image": "nginx:1.27-alpine",
            "pull_image": true,
            "stop_timeout_secs": 15,
            "registry_id": registry_id,
            "allow_bind_mounts": true,
            "allow_existing_volumes": true,
            "allow_privileged_ports": true,
            "env_override_keys": ["APP_ENV", "LOG_LEVEL"],
            "env_overrides_sha256": &env_sha,
            "port_bindings": &port_bindings,
            "restart_policy": DockerRestartPolicy::UnlessStopped,
            "memory_mb": 512,
            "cpu_millicores": 1000,
        }),
    );

    // v04: Host File Compress
    let v04 = build_vector(
        "v04_host_file_compress",
        "stage6",
        ACTION_HOST_FILE_MUTATE,
        &node_1.to_string(),
        "crates/control-plane/src/inventory/host_files_ext.rs::compress_host_paths",
        "buildHostFileCompressApprovalPayload",
        json!({
            "node_id": node_1,
            "source_paths": ["/var/log/app/access.log", "/var/log/app/error.log"],
            "archive_path": "/var/log/app/bundle.tar.gz",
            "overwrite": false,
        }),
        json!({
            "op": "compress",
            "node_id": node_1,
            "source_paths": ["/var/log/app/access.log", "/var/log/app/error.log"],
            "archive_path": "/var/log/app/bundle.tar.gz",
            "overwrite": false,
        }),
    );

    // v05: Host Firewall Add Rule (explicit null comment)
    let v05 = build_vector(
        "v05_host_firewall_add",
        "stage5",
        ACTION_HOST_FIREWALL_MUTATE,
        &node_1.to_string(),
        "crates/control-plane/src/inventory/sysops/firewall.rs::add_firewall_rule",
        "buildFirewallAddApprovalPayload",
        json!({
            "node_id": node_1,
            "action": FirewallRuleAction::Allow,
            "direction": FirewallDirection::In,
            "protocol": FirewallProtocol::Tcp,
            "port_spec": "443",
            "from_cidr": "10.20.0.0/16",
            "comment": null,
        }),
        json!({
            "op": "add",
            "node_id": node_1,
            "action": FirewallRuleAction::Allow,
            "direction": FirewallDirection::In,
            "protocol": FirewallProtocol::Tcp,
            "port_spec": "443",
            "from_cidr": "10.20.0.0/16",
            "comment": null,
        }),
    );

    // v06: Host Nginx Wizard Apply (rendered via real common::NginxReverseProxySpec)
    let wizard_spec = common::NginxReverseProxySpec {
        vhost_filename: "api.example.com.conf".to_owned(),
        server_names: vec![
            "api.example.com".to_owned(),
            "www.api.example.com".to_owned(),
        ],
        upstream_url: "http://127.0.0.1:3000".to_owned(),
        enable_websocket: true,
        client_max_body_size_mb: 10,
        force_https_redirect: true,
        enable_tls: true,
        ssl_cert_path: None,
        ssl_key_path: None,
        extra_security_headers: true,
        rate_limit_rps: None,
    };
    let wizard_vhost = wizard_spec.render_nginx_vhost().unwrap();
    let wizard_sha = sha256_hex(wizard_vhost.as_bytes());
    let v06 = build_vector(
        "v06_host_nginx_wizard_apply",
        "stage5",
        ACTION_HOST_NGINX_MUTATE,
        &node_1.to_string(),
        "crates/control-plane/src/inventory/sysops/certbot.rs::apply_nginx_wizard",
        "buildNginxWizardApplyApprovalPayload",
        json!({
            "node_id": node_1,
            "vhost_filename": &wizard_spec.vhost_filename,
            "server_names": &wizard_spec.server_names,
            "upstream_url": &wizard_spec.upstream_url,
            "enable_websocket": wizard_spec.enable_websocket,
            "client_max_body_size_mb": wizard_spec.client_max_body_size_mb,
            "force_https_redirect": wizard_spec.force_https_redirect,
            "enable_tls": wizard_spec.enable_tls,
            "extra_security_headers": wizard_spec.extra_security_headers,
            "rendered_content": &wizard_vhost,
            "content_sha256": &wizard_sha,
        }),
        json!({
            "op": "wizard_apply",
            "node_id": node_1,
            "name": &wizard_spec.vhost_filename,
            "server_names": &wizard_spec.server_names,
            "upstream_url": &wizard_spec.upstream_url,
            "enable_tls": wizard_spec.enable_tls,
            "content_sha256": &wizard_sha,
        }),
    );

    // v07: K8s YAML Apply in kube-system (exact K8sExplorerKind::ConfigMap.as_str() = "config_map")
    let k8s_yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: coredns\n  namespace: kube-system\ndata:\n  Corefile: \".:53 { forward . 1.1.1.1 }\"\n";
    let k8s_yaml_sha = sha256_hex(k8s_yaml.as_bytes());
    let cm_kind = K8sExplorerKind::ConfigMap.as_str();
    let v07 = build_vector(
        "v07_k8s_yaml_apply_kube_system",
        "stage5",
        ACTION_K8S_KUBE_SYSTEM_MUTATE,
        &format!("{cluster_1}:{cm_kind}:kube-system:coredns"),
        "crates/control-plane/src/workloads/k8s_yaml_editor.rs::apply_k8s_resource_yaml",
        "buildK8sYamlApplyApprovalPayload",
        json!({
            "clusterId": cluster_1,
            "kind": cm_kind,
            "namespace": "kube-system",
            "name": "coredns",
            "expectedResourceVersion": "41209",
            "yaml": k8s_yaml,
        }),
        json!({
            "action": "apply_yaml",
            "cluster_id": cluster_1,
            "kind": cm_kind,
            "namespace": "kube-system",
            "name": "coredns",
            "expected_resource_version": "41209",
            "yaml_sha256": &k8s_yaml_sha,
        }),
    );

    // v08: K8s Secret Mutate (merge mode with real Rust compute_entries_sha256)
    let mut secret_entries = BTreeMap::new();
    secret_entries.insert("APP_ENV".to_owned(), Zeroizing::new(b"production".to_vec()));
    secret_entries.insert("LOG_LEVEL".to_owned(), Zeroizing::new(b"info".to_vec()));
    let remove_keys = BTreeSet::from(["LEGACY_FLAG".to_owned()]);
    let entries_sha =
        compute_entries_sha256(SecretUpdateMode::Merge, &secret_entries, &remove_keys);
    let v08 = build_vector(
        "v08_k8s_secret_mutate_merge",
        "stage5",
        ACTION_K8S_SECRET_MUTATE,
        &format!("{cluster_1}:app-prod:api-config"),
        "crates/control-plane/src/workloads/k8s_secrets.rs::update_k8s_secret",
        "buildK8sSecretUpdateApprovalPayload",
        json!({
            "clusterId": cluster_1,
            "namespace": "app-prod",
            "name": "api-config",
            "secretType": "Opaque",
            "mode": SecretUpdateMode::Merge,
            "expectedResourceVersion": "8841",
            "entries": [
                { "key": "APP_ENV", "encoding": "utf8", "value": "production" },
                { "key": "LOG_LEVEL", "encoding": "utf8", "value": "info" },
            ],
            "finalKeyNames": ["APP_ENV", "LOG_LEVEL"],
            "removeKeys": ["LEGACY_FLAG"],
        }),
        json!({
            "cluster_id": cluster_1,
            "namespace": "app-prod",
            "name": "api-config",
            "secret_type": "Opaque",
            "mode": SecretUpdateMode::Merge,
            "expected_resource_version": "8841",
            "entries_sha256": &entries_sha,
            "key_names": ["APP_ENV", "LOG_LEVEL"],
            "remove_keys": ["LEGACY_FLAG"],
        }),
    );

    // v09: Helm Install Rendered
    let rendered_manifest =
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo-web\n  namespace: apps\n";
    let values_yaml = "replicaCount: 2\nimage:\n  tag: \"1.2.3\"\n";
    let manifest_sha = sha256_hex(rendered_manifest.as_bytes());
    let values_sha = sha256_hex(values_yaml.as_bytes());
    let v09 = build_vector(
        "v09_helm_install_rendered",
        "stage5",
        ACTION_HELM_INSTALL,
        &format!("{cluster_1}:apps:demo-web"),
        "crates/control-plane/src/workloads/k8s_helm_install.rs::execute_helm_release_deploy",
        "buildHelmDeployApprovalPayload",
        json!({
            "clusterId": cluster_1,
            "namespace": "apps",
            "name": "demo-web",
            "op": "install",
            "chart": "demo-web",
            "version": "1.2.3",
            "rawManifest": rendered_manifest,
            "valuesYaml": values_yaml,
        }),
        json!({
            "cluster_id": cluster_1,
            "namespace": "apps",
            "name": "demo-web",
            "op": "install",
            "chart": "demo-web",
            "version": "1.2.3",
            "manifest_sha256": &manifest_sha,
            "values_sha256": &values_sha,
        }),
    );

    // v10: DB Redis Mutate (SET) — includes Stage 7 P1 target_sha256 from compute_db_target_sha256!
    let redis_target = DbTargetSpec {
        engine: DbEngine::Redis,
        access_mode: DbAccessMode::DockerContainer,
        container_name: Some("redis-cache-01".to_owned()),
        host: None,
        port: None,
        database: None,
        redis_db: Some(2),
        tls_mode: DbTlsMode::Disable,
    };
    let redis_target_sha = compute_db_target_sha256(node_1, &redis_target);
    let redis_value = "{\"darkMode\":true}";
    let redis_val_sha = sha256_hex(redis_value.as_bytes());
    let v10 = build_vector(
        "v10_db_redis_mutate_set",
        "stage6",
        ACTION_REDIS_MUTATE,
        &format!("{node_1}:cache:feature-flags"),
        "crates/control-plane/src/db_ops/redis_browser.rs::mutate_redis_key",
        "buildHostRedisMutateApprovalPayload",
        json!({
            "node_id": node_1,
            "target": &redis_target,
            "redis_db": 2,
            "key": "cache:feature-flags",
            "action": RedisMutateAction::Set,
            "value_sha256": &redis_val_sha,
            "ttl_secs": 300,
            "target_sha256": &redis_target_sha,
        }),
        json!({
            "node_id": node_1,
            "redis_db": 2,
            "key": "cache:feature-flags",
            "action": RedisMutateAction::Set,
            "value_sha256": &redis_val_sha,
            "ttl_secs": 300,
            "target_sha256": &redis_target_sha,
        }),
    );

    // v11: DB Redis Mutate (HSET) — Stage 8.3 12-key canonical payload locking field & value_sha256
    let hset_val = SecretString::from("enterprise".to_owned());
    let hset_val_sha =
        compute_redis_mutate_value_sha256(RedisMutateAction::Hset, Some(&hset_val), None)
            .unwrap()
            .unwrap();
    let v11_payload = build_redis_mutate_approval_payload(
        node_1,
        Some(2),
        "session:profile:42",
        RedisMutateAction::Hset,
        Some(&hset_val_sha),
        None,
        &redis_target_sha,
        Some("plan_tier"),
        None,
        None,
        None,
        None,
    );
    let v11 = build_vector(
        "v11_db_redis_mutate_hset",
        "stage8",
        ACTION_REDIS_MUTATE,
        &format!("{node_1}:session:profile:42"),
        "crates/control-plane/src/db_ops/redis_browser.rs::mutate_redis_key",
        "buildHostRedisStudioMutateApprovalPayload",
        json!({
            "node_id": node_1,
            "target": &redis_target,
            "redis_db": 2,
            "key": "session:profile:42",
            "action": RedisMutateAction::Hset,
            "field": "plan_tier",
            "value": "enterprise",
            "value_sha256": &hset_val_sha,
            "ttl_secs": null,
            "index": null,
            "count": null,
            "score": null,
            "stream_id": null,
            "target_sha256": &redis_target_sha,
        }),
        v11_payload,
    );

    // v12: DB Redis Mutate (XADD) — Stage 8.3 12-key canonical payload locking stream_id & compact JSON pairs sha256
    let xadd_fields = vec![
        RedisStreamMutationField {
            field: "event".to_owned(),
            value: SecretString::from("order_created".to_owned()),
        },
        RedisStreamMutationField {
            field: "amount".to_owned(),
            value: SecretString::from("4999".to_owned()),
        },
    ];
    let xadd_val_sha =
        compute_redis_mutate_value_sha256(RedisMutateAction::Xadd, None, Some(&xadd_fields))
            .unwrap()
            .unwrap();
    let v12_payload = build_redis_mutate_approval_payload(
        node_1,
        Some(2),
        "stream:orders",
        RedisMutateAction::Xadd,
        Some(&xadd_val_sha),
        None,
        &redis_target_sha,
        None,
        None,
        None,
        None,
        Some("*"),
    );
    let v12 = build_vector(
        "v12_db_redis_mutate_xadd",
        "stage8",
        ACTION_REDIS_MUTATE,
        &format!("{node_1}:stream:orders"),
        "crates/control-plane/src/db_ops/redis_browser.rs::mutate_redis_key",
        "buildHostRedisStudioMutateApprovalPayload",
        json!({
            "node_id": node_1,
            "target": &redis_target,
            "redis_db": 2,
            "key": "stream:orders",
            "action": RedisMutateAction::Xadd,
            "field": null,
            "index": null,
            "count": null,
            "score": null,
            "stream_id": "*",
            "stream_fields": [
                { "field": "event", "value": "order_created" },
                { "field": "amount", "value": "4999" },
            ],
            "value_sha256": &xadd_val_sha,
            "ttl_secs": null,
            "target_sha256": &redis_target_sha,
        }),
        v12_payload,
    );

    // v13: Host Sysctl Drop-In Apply (entries canonically sorted ascending by key)
    let sysctl_inputs = vec![
        SysctlKeyValue {
            key: "vm.swappiness".to_owned(),
            value: "10".to_owned(),
        },
        SysctlKeyValue {
            key: "net.core.somaxconn".to_owned(),
            value: "4096".to_owned(),
        },
    ];
    let v13_payload = build_host_sysctl_apply_approval_payload(node_1, &sysctl_inputs, true);
    let v13 = build_vector(
        "v13_host_sysctl_apply",
        "stage9",
        ACTION_HOST_SYSCTL_WRITE,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage9_payloads.rs::build_host_sysctl_apply_approval_payload",
        "buildHostSysctlApplyApprovalPayload",
        json!({
            "node_id": node_1,
            "entries": &sysctl_inputs,
            "persist": true,
        }),
        v13_payload,
    );

    // v14: Swarm Node Availability Drain
    let v14_payload = build_swarm_node_availability_approval_payload(
        node_1,
        "swarm-worker-02",
        SwarmNodeAvailability::Drain,
    );
    let v14 = build_vector(
        "v14_swarm_node_availability_drain",
        "stage9",
        ACTION_SWARM_NODE_AVAILABILITY,
        &format!("{node_1}:swarm-worker-02"),
        "crates/control-plane/src/approvals/stage9_payloads.rs::build_swarm_node_availability_approval_payload",
        "buildSwarmNodeAvailabilityApprovalPayload",
        json!({
            "node_id": node_1,
            "target_node": "swarm-worker-02",
            "availability": SwarmNodeAvailability::Drain,
        }),
        v14_payload,
    );

    // v15: Scheduled Script Enable (target_node_ids sorted ascending + script_sha256 hex)
    let script_body = "#!/bin/sh\nset -e\ndf -h /var/lib/docker\n";
    let script_sha = sha256_hex(script_body.as_bytes());
    let v15_payload = build_script_schedule_mutate_approval_payload(
        template_id,
        true,
        Some("15 3 * * *"),
        &[node_2, node_1],
        &script_sha,
    );
    let v15 = build_vector(
        "v15_script_schedule_enable",
        "stage9",
        ACTION_SCRIPT_SCHEDULE_MUTATE,
        &template_id.to_string(),
        "crates/control-plane/src/approvals/stage9_payloads.rs::build_script_schedule_mutate_approval_payload",
        "buildScriptScheduleMutateApprovalPayload",
        json!({
            "template_id": template_id,
            "cron_enabled": true,
            "cron_expr": "15 3 * * *",
            "target_node_ids": [node_2, node_1],
            "script_sha256": &script_sha,
        }),
        v15_payload,
    );

    // v16: K8s Secret Create TLS (`mode: "create"`, synthetic non-secret fixtures only)
    let mut tls_entries = BTreeMap::new();
    tls_entries.insert(
        "tls.crt".to_owned(),
        Zeroizing::new(b"synthetic-tls-cert-placeholder-v1".to_vec()),
    );
    tls_entries.insert(
        "tls.key".to_owned(),
        Zeroizing::new(b"synthetic-tls-key-placeholder-v1".to_vec()),
    );
    let v16_payload = build_k8s_secret_create_approval_payload(
        cluster_1,
        "app-prod",
        "edge-tls",
        "kubernetes.io/tls",
        &tls_entries,
    );
    let v16 = build_vector(
        "v16_k8s_secret_create_tls",
        "stage9",
        ACTION_K8S_SECRET_MUTATE,
        &format!("{cluster_1}:app-prod:edge-tls"),
        "crates/control-plane/src/approvals/stage9_payloads.rs::build_k8s_secret_create_approval_payload",
        "buildK8sSecretCreateApprovalPayload",
        json!({
            "clusterId": cluster_1,
            "namespace": "app-prod",
            "name": "edge-tls",
            "secretType": "kubernetes.io/tls",
            "mode": "create",
            "entries": [
                { "key": "tls.crt", "encoding": "utf8", "value": "synthetic-tls-cert-placeholder-v1" },
                { "key": "tls.key", "encoding": "utf8", "value": "synthetic-tls-key-placeholder-v1" },
            ],
        }),
        v16_payload,
    );

    // v17: Backup Policy Etcd Upsert (driver=etcd, dest_kind=s3_standard, x25519_public_key bound, explicit null policy_id)
    let etcd_x25519_pub = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let v17_payload = build_backup_policy_etcd_upsert_approval_payload(
        node_1,
        None,
        "etcd-daily",
        "https://127.0.0.1:2379",
        "env:ETCD_SNAPSHOT_ENV",
        etcd_x25519_pub,
        BackupDestKind::S3Standard,
        "s3://ops-backups/etcd-prod",
        "0 2 * * *",
    );
    let v17 = build_vector(
        "v17_backup_policy_etcd_upsert",
        "stage9",
        ACTION_BACKUP_ETCD_POLICY_MUTATE,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage9_payloads.rs::build_backup_policy_etcd_upsert_approval_payload",
        "buildBackupPolicyEtcdUpsertApprovalPayload",
        json!({
            "node_id": node_1,
            "policy_id": null,
            "name": "etcd-daily",
            "driver": BackupDriver::Etcd,
            "target_path_or_db": "https://127.0.0.1:2379",
            "secret_ref": "env:ETCD_SNAPSHOT_ENV",
            "x25519_public_key": etcd_x25519_pub,
            "dest_kind": BackupDestKind::S3Standard,
            "dest_uri": "s3://ops-backups/etcd-prod",
            "cron_expr": "0 2 * * *",
        }),
        v17_payload,
    );

    // v18: Node Capability Lease Grant (capabilities deduplicated & sorted ascending UTF-8)
    let lease_caps = vec![
        NodeLeaseCapability::FirewallAndHardening,
        NodeLeaseCapability::K8sControlPlaneRescue,
        NodeLeaseCapability::FirewallAndHardening,
    ];
    let v18_payload = build_node_capability_lease_grant_approval_payload(
        node_1,
        &lease_caps,
        NodeLeaseMode::Jit,
        900,
        "Zero-SSH rescue & hardening window",
    );
    let v18 = build_vector(
        "v18_node_capability_lease_grant",
        "stage10",
        ACTION_HOST_CAPABILITY_LEASE_GRANT,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage10_payloads.rs::build_node_capability_lease_grant_approval_payload",
        "buildNodeCapabilityLeaseGrantApprovalPayload",
        json!({
            "node_id": node_1,
            "capabilities": &lease_caps,
            "lease_mode": NodeLeaseMode::Jit,
            "ttl_secs": 900,
            "reason": "Zero-SSH rescue & hardening window",
        }),
        v18_payload,
    );

    // v19: K8s Etcd Corrupt Data Dir Recovery
    let v19_payload = build_k8s_etcd_recover_approval_payload(node_1, true);
    let v19 = build_vector(
        "v19_k8s_etcd_corrupt_recovery",
        "stage10",
        ACTION_HOST_K8S_ETCD_RECOVER,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage10_payloads.rs::build_k8s_etcd_recover_approval_payload",
        "buildK8sEtcdRecoverApprovalPayload",
        json!({
            "node_id": node_1,
            "allow_clean_rebootstrap_on_unrecoverable": true,
        }),
        v19_payload,
    );

    // v20: Host Security Hardening Apply (Stage 10 backwards-compatible 5-key digest preserved byte-identical)
    let hardening_req = HostSecurityHardeningRequest {
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        ..Default::default()
    };
    let v20_payload = build_host_security_hardening_approval_payload(node_1, &hardening_req);
    let v20 = build_vector(
        "v20_host_security_hardening_apply",
        "stage10",
        ACTION_HOST_SECURITY_HARDENING,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage10_payloads.rs::build_host_security_hardening_approval_payload",
        "buildHostSecurityHardeningApprovalPayload",
        json!({
            "node_id": node_1,
            "dry_run": hardening_req.dry_run,
            "close_docker_tcp_2375": hardening_req.close_docker_tcp_2375,
            "restrict_redis_6379_to_local_and_lan": hardening_req.restrict_redis_6379_to_local_and_lan,
            "ensure_lan_safe_host_firewall": hardening_req.ensure_lan_safe_host_firewall,
        }),
        v20_payload,
    );

    // v21: Host Security Hardening v2 Apply (Stage 11 all 6 defense-in-depth flags enabled)
    let hardening_v2_req = HostSecurityHardeningRequest {
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        lock_down_exposed_internal_services: true,
        restrict_k8s_control_ports_to_lan: true,
        throttle_ssh_port_22_bruteforce: true,
    };
    let v21_payload = build_host_security_hardening_approval_payload(node_1, &hardening_v2_req);
    let v21 = build_vector(
        "v21_host_security_hardening_v2_apply",
        "stage11",
        ACTION_HOST_SECURITY_HARDENING,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage10_payloads.rs::build_host_security_hardening_approval_payload",
        "buildHostSecurityHardeningApprovalPayload",
        json!({
            "node_id": node_1,
            "dry_run": hardening_v2_req.dry_run,
            "close_docker_tcp_2375": hardening_v2_req.close_docker_tcp_2375,
            "restrict_redis_6379_to_local_and_lan": hardening_v2_req.restrict_redis_6379_to_local_and_lan,
            "ensure_lan_safe_host_firewall": hardening_v2_req.ensure_lan_safe_host_firewall,
            "lock_down_exposed_internal_services": hardening_v2_req.lock_down_exposed_internal_services,
            "restrict_k8s_control_ports_to_lan": hardening_v2_req.restrict_k8s_control_ports_to_lan,
            "throttle_ssh_port_22_bruteforce": hardening_v2_req.throttle_ssh_port_22_bruteforce,
        }),
        v21_payload,
    );

    // v22: Host SecOps IP Banlist Mutate (Stage 12 reboot-persistent netfilter IP quarantine)
    let ban_ip: std::net::IpAddr = "198.51.100.77".parse().unwrap();
    let v22_payload = build_host_ip_banlist_approval_payload(
        node_1,
        IpBanAction::Ban,
        ban_ip,
        Some(86_400),
        Some("SSH brute-force threshold exceeded"),
    );
    let v22 = build_vector(
        "v22_host_secops_ip_banlist_mutate",
        "stage12",
        ACTION_HOST_IP_BANLIST_MUTATE,
        &node_1.to_string(),
        "crates/control-plane/src/approvals/stage12_payloads.rs::build_host_ip_banlist_approval_payload",
        "buildHostIpBanlistApprovalPayload",
        json!({
            "node_id": node_1,
            "action": IpBanAction::Ban,
            "ip": "198.51.100.77",
            "ttl_secs": 86_400,
            "reason": "SSH brute-force threshold exceeded",
        }),
        v22_payload,
    );

    // v23: DB Session Signal Terminate (Stage 12 locking live pg_inspector.rs + dbOps.ts parity)
    let pg_target = DbTargetSpec {
        engine: DbEngine::Postgres,
        access_mode: DbAccessMode::DockerContainer,
        container_name: Some("postgres-prod-01".to_owned()),
        host: None,
        port: None,
        database: Some("app_prod".to_owned()),
        redis_db: None,
        tls_mode: DbTlsMode::Prefer,
    };
    let pg_target_sha = compute_db_target_sha256(node_1, &pg_target);
    let v23 = build_vector(
        "v23_db_session_signal_terminate",
        "stage12",
        ACTION_DB_SESSION_SIGNAL,
        &format!("{node_1}:42819"),
        "crates/control-plane/src/db_ops/pg_inspector.rs::signal_pg_session",
        "buildHostDbSessionSignalApprovalPayload",
        json!({
            "node_id": node_1,
            "target": &pg_target,
            "database": "app_prod",
            "pid": 42819,
            "signal": PgSessionSignalKind::Terminate,
            "target_sha256": &pg_target_sha,
        }),
        json!({
            "node_id": node_1,
            "database": "app_prod",
            "pid": 42819,
            "signal": PgSessionSignalKind::Terminate,
            "target_sha256": &pg_target_sha,
        }),
    );

    json!({
        "schema_version": 1,
        "canonicalization_rules": {
            "object_key_order": "utf8_lexicographical_recursive",
            "whitespace": "compact_none",
            "null_handling": "preserve_explicit_null_drop_undefined",
            "digest": "sha256_lowercase_hex_64",
        },
        "vectors": [
            v01, v02, v03, v04, v05, v06, v07, v08, v09, v10, v11, v12,
            v13, v14, v15, v16, v17, v18, v19, v20, v21, v22, v23
        ],
    })
}

#[test]
fn stage7_wire_golden_fixture_matches_canonical_rust_digests() {
    let path = fixture_path();
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("missing golden fixture {}: {e}", path.display());
    });
    let on_disk: Value = serde_json::from_str(&raw).expect("valid golden fixture JSON");
    let expected = build_canonical_golden_fixture();

    assert_eq!(on_disk["schema_version"], 1);
    assert_eq!(
        on_disk["canonicalization_rules"],
        expected["canonicalization_rules"]
    );
    let vectors = on_disk["vectors"]
        .as_array()
        .expect("vectors must be an array");
    assert_eq!(vectors.len(), 23, "expected exactly 23 golden vectors");

    for vec_entry in vectors {
        let id = vec_entry["id"].as_str().unwrap();
        let payload = &vec_entry["expected_payload"];
        let canon_json = vec_entry["expected_canonical_json"].as_str().unwrap();
        let sha_hex = vec_entry["expected_sha256_hex"].as_str().unwrap();

        assert_eq!(
            serde_json::to_string(payload).unwrap(),
            canon_json,
            "vector {id}: expected_canonical_json drifted from compact sorted Rust JSON"
        );
        assert_eq!(
            hex::encode(canonical_payload_sha256(payload)),
            sha_hex,
            "vector {id}: expected_sha256_hex drifted from real Rust canonical_payload_sha256"
        );
    }

    assert_eq!(
        on_disk, expected,
        "tests/fixtures/stage7_wire_golden_vectors.json drifted from canonical Rust golden builder"
    );
}

#[tokio::test]
async fn stage7_wire_golden_pg16_create_approve_consume_tamper_rls_and_concurrency() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;

    let path = fixture_path();
    let fixture: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("golden fixture must exist"))
            .expect("valid golden fixture JSON");
    let vectors = fixture["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 23);

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let admin_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws_a, admin1, &format!("s7g1_{ws_a}@test.local"), "admin")
                .await?;
            setup_user_and_member(
                &mig,
                ws_a,
                admin2,
                &format!("s7g2_{ws_a}@test.local"),
                "admin",
            )
            .await?;
            setup_ws_and_user(
                &mig,
                ws_b,
                admin_b,
                &format!("s7gb_{ws_b}@test.local"),
                "admin",
            )
            .await?;

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let a1_jwt = create_test_session_jwt(&mig, &state, ws_a, admin1).await;
            let a2_jwt = create_test_session_jwt(&mig, &state, ws_a, admin2).await;

            // Class 1: All 17 vectors round-trip through real HTTP create -> approve -> PG16 atomic consume
            for vec_entry in vectors {
                let id = vec_entry["id"].as_str().unwrap();
                let action_kind = vec_entry["action_kind"].as_str().unwrap();
                let target_id = vec_entry["target_id"].as_str().unwrap();
                let expected_payload = vec_entry["expected_payload"].clone();
                let expected_sha = canonical_payload_sha256(&expected_payload);

                let approval_id = create_and_approve_four_eyes(
                    &client,
                    &base,
                    ws_a,
                    (&a1_jwt, &a2_jwt),
                    action_kind,
                    target_id,
                    expected_payload,
                )
                .await;

                // Verify API stored the exact expected_sha256_hex
                let list_resp = client
                    .get(format!("{base}/api/v1/approvals"))
                    .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(list_resp.status(), StatusCode::OK);
                let list_body: Value = list_resp.json().await.unwrap();
                let item = list_body["data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["id"].as_str() == Some(approval_id.as_str()))
                    .unwrap_or_else(|| panic!("vector {id}: approval {approval_id} not listed"));
                assert_eq!(
                    item["payload_sha256"].as_str().unwrap(),
                    vec_entry["expected_sha256_hex"].as_str().unwrap(),
                    "vector {id}: PG16 stored payload_sha256 mismatch"
                );

                let mut hdrs = HeaderMap::new();
                hdrs.insert(
                    X_APPROVAL_REQUEST_ID_HEADER.clone(),
                    HeaderValue::from_str(&approval_id).unwrap(),
                );

                // Class 2a: Cross-workspace consume attempt (ws_b) MUST fail closed!
                let mut tx_cross = begin_workspace_tx(&app, ws_b).await.unwrap();
                let cross_res = consume_mandatory_four_eyes_defer_audit_in_tx(
                    &mut tx_cross,
                    ws_b,
                    admin_b,
                    Some(Uuid::new_v4()),
                    None,
                    &hdrs,
                    action_kind,
                    target_id,
                    &expected_sha,
                    true,
                )
                .await;
                let _ = tx_cross.rollback().await;
                assert!(
                    cross_res.is_err(),
                    "vector {id}: cross-workspace consume MUST fail closed"
                );

                // Class 2b: 1-byte payload digest tamper MUST fail closed!
                let mut tampered_sha = expected_sha;
                tampered_sha[0] ^= 0x01;
                let mut tx_tamper = begin_workspace_tx(&app, ws_a).await.unwrap();
                let tamper_res = consume_mandatory_four_eyes_defer_audit_in_tx(
                    &mut tx_tamper,
                    ws_a,
                    admin1,
                    Some(Uuid::new_v4()),
                    None,
                    &hdrs,
                    action_kind,
                    target_id,
                    &tampered_sha,
                    true,
                )
                .await;
                let _ = tx_tamper.rollback().await;
                assert!(
                    tamper_res.is_err(),
                    "vector {id}: 1-byte tampered digest MUST fail closed"
                );

                // Class 1: Valid consume succeeds once; replay immediately fails closed
                let mut tx_ok = begin_workspace_tx(&app, ws_a).await.unwrap();
                let ok_audit = consume_mandatory_four_eyes_defer_audit_in_tx(
                    &mut tx_ok,
                    ws_a,
                    admin1,
                    Some(Uuid::new_v4()),
                    None,
                    &hdrs,
                    action_kind,
                    target_id,
                    &expected_sha,
                    true,
                )
                .await
                .unwrap_or_else(|e| panic!("vector {id}: valid consume failed: {e:?}"));
                ok_audit
                    .record(&mut tx_ok, state.audit_chain_key.as_bytes())
                    .await
                    .unwrap();
                tx_ok.commit().await.unwrap();

                let mut tx_replay = begin_workspace_tx(&app, ws_a).await.unwrap();
                let replay_res = consume_mandatory_four_eyes_defer_audit_in_tx(
                    &mut tx_replay,
                    ws_a,
                    admin1,
                    Some(Uuid::new_v4()),
                    None,
                    &hdrs,
                    action_kind,
                    target_id,
                    &expected_sha,
                    true,
                )
                .await;
                let _ = tx_replay.rollback().await;
                assert!(
                    replay_res.is_err(),
                    "vector {id}: single-use approval replay MUST fail closed"
                );
            }

            // Class 3: Parallel dual-task concurrent consume race on v10 MUST yield strictly 1 winner!
            let v10 = &vectors[9];
            let v10_action = v10["action_kind"].as_str().unwrap().to_owned();
            let v10_target = v10["target_id"].as_str().unwrap().to_owned();
            let v10_payload = v10["expected_payload"].clone();
            let v10_sha = canonical_payload_sha256(&v10_payload);
            let race_approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&a1_jwt, &a2_jwt),
                &v10_action,
                &v10_target,
                v10_payload,
            )
            .await;

            let barrier = std::sync::Arc::new(Barrier::new(2));
            let mut handles = Vec::new();
            for _ in 0..2 {
                let pool_c = app.clone();
                let key_c = state.audit_chain_key.clone();
                let bar_c = std::sync::Arc::clone(&barrier);
                let act_c = v10_action.clone();
                let tgt_c = v10_target.clone();
                let ap_c = race_approval_id.clone();
                handles.push(tokio::spawn(async move {
                    let mut hdrs = HeaderMap::new();
                    hdrs.insert(
                        X_APPROVAL_REQUEST_ID_HEADER.clone(),
                        HeaderValue::from_str(&ap_c).unwrap(),
                    );
                    bar_c.wait().await;
                    let mut tx = begin_workspace_tx(&pool_c, ws_a).await.unwrap();
                    let res = consume_mandatory_four_eyes_defer_audit_in_tx(
                        &mut tx,
                        ws_a,
                        admin1,
                        Some(Uuid::new_v4()),
                        None,
                        &hdrs,
                        &act_c,
                        &tgt_c,
                        &v10_sha,
                        true,
                    )
                    .await;
                    match res {
                        Ok(audit) => {
                            audit.record(&mut tx, key_c.as_bytes()).await.unwrap();
                            tx.commit().await.unwrap();
                            true
                        }
                        Err(_) => {
                            let _ = tx.rollback().await;
                            false
                        }
                    }
                }));
            }

            let mut winners = 0usize;
            for h in handles {
                if h.await.unwrap() {
                    winners += 1;
                }
            }
            assert_eq!(
                winners, 1,
                "parallel dual-task consume race on single-use change_request MUST yield strictly 1 winner"
            );

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws_a, ws_b], vec![admin1, admin2, admin_b]),
    )
    .await;
}
