import { describe, expect, it } from 'vitest';
import {
  ACTION_BACKUP_ETCD_POLICY_MUTATE,
  ACTION_HOST_CAPABILITY_LEASE_GRANT,
  ACTION_HOST_IP_BANLIST_MUTATE,
  ACTION_HOST_K8S_ETCD_RECOVER,
  ACTION_HOST_SECURITY_HARDENING,
  ACTION_HOST_SYSCTL_WRITE,
  ACTION_SCRIPT_SCHEDULE_MUTATE,
  ACTION_SWARM_NODE_AVAILABILITY,
  buildBackupPolicyEtcdUpsertApprovalPayload,
  buildHostIpBanlistApprovalPayload,
  buildHostSecurityHardeningApprovalPayload,
  buildHostSysctlApplyApprovalPayload,
  buildK8sEtcdRecoverApprovalPayload,
  buildK8sSecretCreateApprovalPayload,
  buildNodeCapabilityLeaseGrantApprovalPayload,
  buildScriptScheduleMutateApprovalPayload,
  buildSwarmNodeAvailabilityApprovalPayload,
  canonicalJsonStringify,
  computeCanonicalSha256Hex,
  computeK8sSecretCreateEntriesSha256,
  formatApprovalActionLabel,
  K8S_ETCD_REPAIR_ACTION_KIND,
  K8S_SECRET_CREATE_ENCODING,
  K8S_SECRET_CREATE_MODE,
  MAX_K8S_SECRET_CREATE_DATA_BYTES,
  MAX_SCRIPT_SCHEDULE_TARGET_NODES,
  MAX_SYSCTL_MUTATION_ENTRIES,
  NODE_LEASE_CAPABILITY,
  NODE_LEASE_MODE,
  STAGE9_BACKUP_DEST_KIND,
  STAGE9_BACKUP_DRIVER,
  SWARM_NODE_AVAILABILITY,
} from '@/api/approvals';
import {
  ACTION_DB_SESSION_SIGNAL,
  buildHostDbSessionSignalApprovalPayload,
  computeDbTargetSha256,
  DB_ACCESS_MODE,
  PG_SESSION_SIGNAL,
  REDIS_MUTATE_ACTION,
} from '@/api/dbOps';
import { IP_BAN_ACTION } from '@/api/secops';
import {
  computeEnvOverridesSha256,
  DOCKER_PORT_PROTOCOL,
  DOCKER_RESTART_POLICY,
} from '@/api/dockerOps';
import {
  computeSecretEntriesSha256,
  HELM_DEPLOY_OP,
  K8S_OPS_EXPLORER_KIND,
  SECRET_UPDATE_MODE,
  SECRET_WRITE_ENCODING,
  sha256HexUtf8,
} from '@/api/k8sOps';
import {
  FIREWALL_ACTION,
  FIREWALL_DIRECTION,
  FIREWALL_PROTOCOL,
} from '@/api/sysops';
import rawGoldenFixture from '../../../tests/fixtures/stage7_wire_golden_vectors.json';
import {
  evaluateGoldenVector,
  STAGE7_GOLDEN_VECTOR_IDS,
  type GoldenVector,
  type GoldenVectorsFile,
} from './helpers/stage7GoldenRunner';

const NODE_ID = '11111111-1111-4111-8111-111111111101';
const STANDBY_ID = '11111111-1111-4111-8111-111111111102';
const CLUSTER_ID = '22222222-2222-4222-8222-222222222201';
const PG_HA_ID = '33333333-3333-4333-8333-333333333301';
const TEMPLATE_ID = '55555555-5555-4555-8555-555555555501';
const POLICY_ID = '66666666-6666-4666-8666-666666666601';

const SYNTHETIC_X25519_PUB_HEX = [
  'a1b2c3d4e5f60718',
  '293a4b5c6d7e8f90',
  'a1b2c3d4e5f60718',
  '293a4b5c6d7e8f90',
].join('');

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

async function buildSelfContainedGoldenVectors(): Promise<GoldenVectorsFile> {
  const envOverrides = [
    { key: 'Z_FLAG', value: 'enabled' },
    { key: 'A_MODE', value: 'strict' },
  ];
  const envOverridesSha = await computeEnvOverridesSha256(envOverrides);
  if (!envOverridesSha) {
    throw new Error('Failed to compute envOverridesSha in test fixture');
  }

  const nginxRendered = 'server {\n  listen 80;\n  server_name api.example.com www.api.example.com;\n}\n';
  const nginxContentSha = await sha256HexUtf8(nginxRendered);

  const corednsYaml = 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: coredns\n  namespace: kube-system\ndata:\n  Corefile: ".:53 { forward . 1.1.1.1 }"\n';
  const corednsYamlSha = await sha256HexUtf8(corednsYaml);

  const secretVal = ['stage7_', 'golden_', 'sample'].join('');
  const secretEntries = [
    { key: 'APP_ENV', encoding: SECRET_WRITE_ENCODING.UTF8, value: 'prod' },
    { key: 'SIGNING_SEED', encoding: SECRET_WRITE_ENCODING.UTF8, value: secretVal },
  ];
  const secretEntriesSha = await computeSecretEntriesSha256(
    SECRET_UPDATE_MODE.MERGE,
    secretEntries,
    ['LEGACY_KEY'],
  );

  const helmManifest = 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: payments-api-cfg\n  namespace: prod\n';
  const helmValues = 'replicaCount: 3\nimage:\n  tag: "1.4.2"\n';
  const helmManifestSha = await sha256HexUtf8(helmManifest);
  const helmValuesSha = await sha256HexUtf8(helmValues);

  const redisTarget = {
    node_id: NODE_ID,
    access_mode: DB_ACCESS_MODE.HOST_TCP,
    container_name: null,
    database: null,
    host: '127.0.0.1',
    port: 6379,
    redis_db: 0,
  };
  const redisTargetSha = await computeDbTargetSha256(redisTarget);
  const redisValue = '{"enabled":true}';
  const redisValueSha = await sha256HexUtf8(redisValue);

  const redisStudioTarget = {
    node_id: NODE_ID,
    access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
    container_name: 'redis-cache-01',
    database: null,
    host: null,
    port: null,
    redis_db: 2,
  };
  const redisStudioTargetSha = await computeDbTargetSha256(redisStudioTarget);
  const hsetValue = 'enterprise';
  const hsetValueSha = await sha256HexUtf8(hsetValue);
  const xaddStreamFields = [
    { field: 'event', value: 'order_created' },
    { field: 'amount', value: '4999' },
  ];
  const xaddValueSha = await sha256HexUtf8(
    JSON.stringify(xaddStreamFields.map((pair) => [pair.field, pair.value])),
  );

  const stage9ScriptBody = '#!/bin/sh\nset -e\ndf -h /var/lib/docker\n';
  const stage9ScriptSha = await sha256HexUtf8(stage9ScriptBody);

  const stage9TlsEntries = [
    {
      key: 'tls.crt',
      encoding: K8S_SECRET_CREATE_ENCODING.UTF8,
      value: ['synthetic-tls-', 'cert-placeholder-v1'].join(''),
    },
    {
      key: 'tls.key',
      encoding: K8S_SECRET_CREATE_ENCODING.UTF8,
      value: ['synthetic-tls-', 'key-placeholder-v1'].join(''),
    },
  ];
  const stage9TlsEntriesSha = await computeK8sSecretCreateEntriesSha256(stage9TlsEntries);

  const makeVector = async (
    spec: Omit<GoldenVector, 'expected_canonical_json' | 'expected_sha256_hex'>,
  ): Promise<GoldenVector> => {
    const expected_canonical_json = canonicalJsonStringify(spec.expected_payload);
    const expected_sha256_hex = await computeCanonicalSha256Hex(spec.expected_payload);
    if (!expected_sha256_hex) {
      throw new Error(`Failed to compute digest for ${spec.id}`);
    }
    return { ...spec, expected_canonical_json, expected_sha256_hex };
  };

  const vectors: GoldenVector[] = [
    await makeVector({
      id: 'v01_pg_promote_nullable_dir',
      stage: 'stage3',
      action_kind: 'pg.promote',
      target_id: PG_HA_ID,
      rust_handler_ref: 'crates/control-plane/src/pg_ha/mod.rs',
      ts_builder_fn: 'api/pgHa.ts#buildPgPromoteApprovalPayload',
      builder_inputs: {
        cluster_id: PG_HA_ID,
        dsn_secret_ref: 'env:PG_HA_DSN',
        pg_data_dir: null,
        standby_node_id: STANDBY_ID,
      },
      expected_payload: {
        cluster_id: PG_HA_ID,
        dsn_secret_ref: 'env:PG_HA_DSN',
        pg_data_dir: null,
        standby_node_id: STANDBY_ID,
      },
    }),
    await makeVector({
      id: 'v02_docker_container_remove',
      stage: 'stage3',
      action_kind: 'docker.container.remove',
      target_id: `${NODE_ID}:0123456789abcdef`,
      rust_handler_ref: 'crates/control-plane/src/workloads/docker.rs',
      ts_builder_fn: 'api/dockerResources.ts#buildDockerContainerRemovePayload',
      builder_inputs: {
        node_id: NODE_ID,
        container_id: '0123456789abcdef',
        force: true,
      },
      expected_payload: {
        container_id: '0123456789abcdef',
        force: true,
        node_id: NODE_ID,
      },
    }),
    await makeVector({
      id: 'v03_docker_recreate_bind_nested',
      stage: 'stage5',
      action_kind: 'docker.container.bind_mount',
      target_id: `${NODE_ID}:fedcba9876543210`,
      rust_handler_ref: 'crates/control-plane/src/workloads/docker_container_ops.rs',
      ts_builder_fn: 'api/dockerOps.ts#buildRecreateContainerBindApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        container_id: 'fedcba9876543210',
        new_image: 'nginx:1.27-alpine',
        pull_image: true,
        stop_timeout_secs: 15,
        registry_id: null,
        allow_bind_mounts: true,
        allow_existing_volumes: true,
        allow_privileged_ports: true,
        env_override_keys: ['Z_FLAG', 'A_MODE'],
        env_overrides: envOverrides,
        port_bindings: [
          {
            host_ip: '127.0.0.1',
            host_port: 443,
            container_port: 8443,
            protocol: DOCKER_PORT_PROTOCOL.TCP,
          },
          {
            container_port: 9090,
            protocol: DOCKER_PORT_PROTOCOL.TCP,
          },
        ],
        restart_policy: DOCKER_RESTART_POLICY.UNLESS_STOPPED,
        memory_mb: 512,
        cpu_millicores: 1500,
      },
      expected_payload: {
        allow_bind_mounts: true,
        allow_existing_volumes: true,
        allow_privileged_ports: true,
        container_id: 'fedcba9876543210',
        cpu_millicores: 1500,
        env_override_keys: ['Z_FLAG', 'A_MODE'],
        env_overrides_sha256: envOverridesSha,
        memory_mb: 512,
        new_image: 'nginx:1.27-alpine',
        node_id: NODE_ID,
        port_bindings: [
          {
            container_port: 8443,
            host_ip: '127.0.0.1',
            host_port: 443,
            protocol: 'tcp',
          },
          {
            container_port: 9090,
            protocol: 'tcp',
          },
        ],
        pull_image: true,
        registry_id: null,
        restart_policy: 'unless_stopped',
        stop_timeout_secs: 15,
      },
    }),
    await makeVector({
      id: 'v04_host_file_compress',
      stage: 'stage5',
      action_kind: 'host.file_mutate',
      target_id: NODE_ID,
      rust_handler_ref: 'crates/control-plane/src/inventory/host_files.rs',
      ts_builder_fn: 'api/hostFiles.ts#buildHostFileCompressApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        source_paths: ['/var/log/app/access.log', '/var/log/app/error.log'],
        archive_path: '/var/backups/app-logs.tar.gz',
        overwrite: false,
      },
      expected_payload: {
        archive_path: '/var/backups/app-logs.tar.gz',
        node_id: NODE_ID,
        op: 'compress',
        overwrite: false,
        source_paths: ['/var/log/app/access.log', '/var/log/app/error.log'],
      },
    }),
    await makeVector({
      id: 'v05_host_firewall_add',
      stage: 'stage5',
      action_kind: 'host.firewall_mutate',
      target_id: NODE_ID,
      rust_handler_ref: 'crates/control-plane/src/inventory/host_firewall.rs',
      ts_builder_fn: 'api/sysops.ts#buildFirewallAddApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        action: FIREWALL_ACTION.ALLOW,
        direction: FIREWALL_DIRECTION.IN,
        protocol: FIREWALL_PROTOCOL.TCP,
        port_spec: '443',
        from_cidr: '10.20.0.0/16',
        comment: null,
      },
      expected_payload: {
        action: 'allow',
        comment: null,
        direction: 'in',
        from_cidr: '10.20.0.0/16',
        node_id: NODE_ID,
        op: 'add',
        port_spec: '443',
        protocol: 'tcp',
      },
    }),
    await makeVector({
      id: 'v06_host_nginx_wizard_apply',
      stage: 'stage5',
      action_kind: 'host.nginx_mutate',
      target_id: NODE_ID,
      rust_handler_ref: 'crates/control-plane/src/inventory/host_nginx.rs',
      ts_builder_fn: 'api/sysopsNginx.ts#buildNginxWizardApplyApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        vhost_filename: 'api.example.com.conf',
        server_names: ['api.example.com', 'www.api.example.com'],
        upstream_url: 'http://127.0.0.1:3001',
        enable_tls: false,
        rendered_content: nginxRendered,
      },
      expected_payload: {
        content_sha256: nginxContentSha,
        enable_tls: false,
        name: 'api.example.com.conf',
        node_id: NODE_ID,
        op: 'wizard_apply',
        server_names: ['api.example.com', 'www.api.example.com'],
        upstream_url: 'http://127.0.0.1:3001',
      },
    }),
    await makeVector({
      id: 'v07_k8s_yaml_apply_kube_system',
      stage: 'stage5',
      action_kind: 'k8s.kube_system.mutate',
      target_id: `${CLUSTER_ID}:config_map:kube-system:coredns`,
      rust_handler_ref: 'crates/control-plane/src/workloads/k8s_yaml_editor.rs',
      ts_builder_fn: 'api/k8sOps.ts#buildK8sYamlApplyApprovalPayload',
      builder_inputs: {
        cluster_id: CLUSTER_ID,
        kind: K8S_OPS_EXPLORER_KIND.CONFIGMAP,
        namespace: 'kube-system',
        name: 'coredns',
        expected_resource_version: '48219',
        yaml: corednsYaml,
      },
      expected_payload: {
        action: 'apply_yaml',
        cluster_id: CLUSTER_ID,
        expected_resource_version: '48219',
        kind: 'config_map',
        name: 'coredns',
        namespace: 'kube-system',
        yaml_sha256: corednsYamlSha,
      },
    }),
    await makeVector({
      id: 'v08_k8s_secret_mutate_merge',
      stage: 'stage5',
      action_kind: 'k8s.secret.mutate',
      target_id: `${CLUSTER_ID}:payments:app-config`,
      rust_handler_ref: 'crates/control-plane/src/workloads/k8s_secrets.rs',
      ts_builder_fn: 'api/k8sOps.ts#buildK8sSecretUpdateApprovalPayload',
      builder_inputs: {
        cluster_id: CLUSTER_ID,
        namespace: 'payments',
        name: 'app-config',
        secret_type: 'Opaque',
        mode: SECRET_UPDATE_MODE.MERGE,
        expected_resource_version: '9104',
        entries: secretEntries,
        final_key_names: ['SIGNING_SEED', 'APP_ENV'],
        remove_keys: ['LEGACY_KEY'],
      },
      expected_payload: {
        cluster_id: CLUSTER_ID,
        entries_sha256: secretEntriesSha,
        expected_resource_version: '9104',
        key_names: ['APP_ENV', 'SIGNING_SEED'],
        mode: 'merge',
        name: 'app-config',
        namespace: 'payments',
        remove_keys: ['LEGACY_KEY'],
        secret_type: 'Opaque',
      },
    }),
    await makeVector({
      id: 'v09_helm_install_rendered',
      stage: 'stage5',
      action_kind: 'helm.install',
      target_id: `${CLUSTER_ID}:prod:payments-api`,
      rust_handler_ref: 'crates/control-plane/src/workloads/k8s_helm_install.rs',
      ts_builder_fn: 'api/k8sOps.ts#buildHelmDeployApprovalPayload',
      builder_inputs: {
        cluster_id: CLUSTER_ID,
        namespace: 'prod',
        name: 'payments-api',
        op: HELM_DEPLOY_OP.INSTALL,
        chart: 'payments-api',
        version: '1.4.2',
        raw_manifest: helmManifest,
        values_yaml: helmValues,
      },
      expected_payload: {
        chart: 'payments-api',
        cluster_id: CLUSTER_ID,
        manifest_sha256: helmManifestSha,
        name: 'payments-api',
        namespace: 'prod',
        op: 'install',
        values_sha256: helmValuesSha,
        version: '1.4.2',
      },
    }),
    await makeVector({
      id: 'v10_db_redis_mutate_set',
      stage: 'stage6',
      action_kind: 'db_ops.redis.mutate',
      target_id: `${NODE_ID}:cache:feature:checkout`,
      rust_handler_ref: 'crates/control-plane/src/db_ops/redis_browser.rs',
      ts_builder_fn: 'api/dbOps.ts#buildHostRedisMutateApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        redis_db: 0,
        key: 'cache:feature:checkout',
        action: REDIS_MUTATE_ACTION.SET,
        value: redisValue,
        ttl_secs: 300,
        target: redisTarget,
      },
      expected_payload: {
        action: 'set',
        key: 'cache:feature:checkout',
        node_id: NODE_ID,
        redis_db: 0,
        target_sha256: redisTargetSha,
        ttl_secs: 300,
        value_sha256: redisValueSha,
      },
    }),
    await makeVector({
      id: 'v11_db_redis_mutate_hset',
      stage: 'stage8',
      action_kind: 'db_ops.redis.mutate',
      target_id: `${NODE_ID}:session:profile:42`,
      rust_handler_ref: 'crates/control-plane/src/db_ops/redis_browser.rs::mutate_redis_key',
      ts_builder_fn: 'api/dbStudio.ts#buildHostRedisStudioMutateApprovalPayload',
      builder_inputs: {
        action: REDIS_MUTATE_ACTION.HSET,
        count: null,
        field: 'plan_tier',
        index: null,
        key: 'session:profile:42',
        node_id: NODE_ID,
        redis_db: 2,
        score: null,
        stream_id: null,
        target: redisStudioTarget,
        target_sha256: redisStudioTargetSha,
        ttl_secs: null,
        value: hsetValue,
        value_sha256: hsetValueSha,
      },
      expected_payload: {
        action: 'hset',
        count: null,
        field: 'plan_tier',
        index: null,
        key: 'session:profile:42',
        node_id: NODE_ID,
        redis_db: 2,
        score: null,
        stream_id: null,
        target_sha256: redisStudioTargetSha,
        ttl_secs: null,
        value_sha256: hsetValueSha,
      },
    }),
    await makeVector({
      id: 'v12_db_redis_mutate_xadd',
      stage: 'stage8',
      action_kind: 'db_ops.redis.mutate',
      target_id: `${NODE_ID}:stream:orders`,
      rust_handler_ref: 'crates/control-plane/src/db_ops/redis_browser.rs::mutate_redis_key',
      ts_builder_fn: 'api/dbStudio.ts#buildHostRedisStudioMutateApprovalPayload',
      builder_inputs: {
        action: REDIS_MUTATE_ACTION.XADD,
        count: null,
        field: null,
        index: null,
        key: 'stream:orders',
        node_id: NODE_ID,
        redis_db: 2,
        score: null,
        stream_fields: xaddStreamFields,
        stream_id: '*',
        target: redisStudioTarget,
        target_sha256: redisStudioTargetSha,
        ttl_secs: null,
        value_sha256: xaddValueSha,
      },
      expected_payload: {
        action: 'xadd',
        count: null,
        field: null,
        index: null,
        key: 'stream:orders',
        node_id: NODE_ID,
        redis_db: 2,
        score: null,
        stream_id: '*',
        target_sha256: redisStudioTargetSha,
        ttl_secs: null,
        value_sha256: xaddValueSha,
      },
    }),
    await makeVector({
      id: 'v13_host_sysctl_apply',
      stage: 'stage9',
      action_kind: ACTION_HOST_SYSCTL_WRITE,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage9_payloads.rs::build_host_sysctl_apply_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildHostSysctlApplyApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        entries: [
          { key: 'vm.swappiness', value: '10' },
          { key: 'net.core.somaxconn', value: '4096' },
        ],
        persist: true,
      },
      expected_payload: {
        entries: [
          { key: 'net.core.somaxconn', value: '4096' },
          { key: 'vm.swappiness', value: '10' },
        ],
        node_id: NODE_ID,
        persist: true,
      },
    }),
    await makeVector({
      id: 'v14_swarm_node_availability_drain',
      stage: 'stage9',
      action_kind: ACTION_SWARM_NODE_AVAILABILITY,
      target_id: `${NODE_ID}:swarm-worker-02`,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage9_payloads.rs::build_swarm_node_availability_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildSwarmNodeAvailabilityApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        target_node: 'swarm-worker-02',
        availability: SWARM_NODE_AVAILABILITY.DRAIN,
      },
      expected_payload: {
        availability: SWARM_NODE_AVAILABILITY.DRAIN,
        node_id: NODE_ID,
        target_node: 'swarm-worker-02',
      },
    }),
    await makeVector({
      id: 'v15_script_schedule_enable',
      stage: 'stage9',
      action_kind: ACTION_SCRIPT_SCHEDULE_MUTATE,
      target_id: TEMPLATE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage9_payloads.rs::build_script_schedule_mutate_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildScriptScheduleMutateApprovalPayload',
      builder_inputs: {
        template_id: TEMPLATE_ID,
        cron_enabled: true,
        cron_expr: '15 3 * * *',
        target_node_ids: [STANDBY_ID, NODE_ID],
        script_sha256: stage9ScriptSha,
      },
      expected_payload: {
        cron_enabled: true,
        cron_expr: '15 3 * * *',
        script_sha256: stage9ScriptSha,
        target_node_ids: [NODE_ID, STANDBY_ID],
        template_id: TEMPLATE_ID,
      },
    }),
    await makeVector({
      id: 'v16_k8s_secret_create_tls',
      stage: 'stage9',
      action_kind: 'k8s.secret.mutate',
      target_id: `${CLUSTER_ID}:app-prod:edge-tls`,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage9_payloads.rs::build_k8s_secret_create_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildK8sSecretCreateApprovalPayload',
      builder_inputs: {
        clusterId: CLUSTER_ID,
        namespace: 'app-prod',
        name: 'edge-tls',
        secretType: 'kubernetes.io/tls',
        mode: K8S_SECRET_CREATE_MODE,
        entries: stage9TlsEntries,
      },
      expected_payload: {
        cluster_id: CLUSTER_ID,
        entries_sha256: stage9TlsEntriesSha,
        key_names: ['tls.crt', 'tls.key'],
        mode: K8S_SECRET_CREATE_MODE,
        name: 'edge-tls',
        namespace: 'app-prod',
        secret_type: 'kubernetes.io/tls',
      },
    }),
    await makeVector({
      id: 'v17_backup_policy_etcd_upsert',
      stage: 'stage9',
      action_kind: ACTION_BACKUP_ETCD_POLICY_MUTATE,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage9_payloads.rs::build_backup_policy_etcd_upsert_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildBackupPolicyEtcdUpsertApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        policy_id: null,
        name: 'etcd-daily',
        driver: STAGE9_BACKUP_DRIVER.ETCD,
        target_path_or_db: 'https://127.0.0.1:2379',
        secret_ref: 'env:ETCD_SNAPSHOT_ENV',
        x25519_public_key: SYNTHETIC_X25519_PUB_HEX,
        dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
        dest_uri: 's3://ops-backups/etcd-prod',
        cron_expr: '0 2 * * *',
      },
      expected_payload: {
        cron_expr: '0 2 * * *',
        dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
        dest_uri: 's3://ops-backups/etcd-prod',
        driver: STAGE9_BACKUP_DRIVER.ETCD,
        name: 'etcd-daily',
        node_id: NODE_ID,
        policy_id: null,
        secret_ref: 'env:ETCD_SNAPSHOT_ENV',
        target_path_or_db: 'https://127.0.0.1:2379',
        x25519_public_key: SYNTHETIC_X25519_PUB_HEX,
      },
    }),
    await makeVector({
      id: 'v18_node_capability_lease_grant',
      stage: 'stage10',
      action_kind: ACTION_HOST_CAPABILITY_LEASE_GRANT,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage10_payloads.rs::build_node_capability_lease_grant_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildNodeCapabilityLeaseGrantApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        capabilities: [
          NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
          NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE,
          NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
        ],
        lease_mode: NODE_LEASE_MODE.JIT,
        ttl_secs: 900,
        reason: 'Zero-SSH rescue & hardening window',
      },
      expected_payload: {
        capabilities: [
          NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
          NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE,
        ],
        lease_mode: NODE_LEASE_MODE.JIT,
        node_id: NODE_ID,
        reason: 'Zero-SSH rescue & hardening window',
        ttl_secs: 900,
      },
    }),
    await makeVector({
      id: 'v19_k8s_etcd_corrupt_recovery',
      stage: 'stage10',
      action_kind: ACTION_HOST_K8S_ETCD_RECOVER,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage10_payloads.rs::build_k8s_etcd_recover_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildK8sEtcdRecoverApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        allow_clean_rebootstrap_on_unrecoverable: true,
      },
      expected_payload: {
        action: {
          allow_clean_rebootstrap_on_unrecoverable: true,
          kind: K8S_ETCD_REPAIR_ACTION_KIND,
        },
        node_id: NODE_ID,
      },
    }),
    await makeVector({
      id: 'v20_host_security_hardening_apply',
      stage: 'stage10',
      action_kind: ACTION_HOST_SECURITY_HARDENING,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage10_payloads.rs::build_host_security_hardening_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildHostSecurityHardeningApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
      },
      expected_payload: {
        close_docker_tcp_2375: true,
        dry_run: false,
        ensure_lan_safe_host_firewall: true,
        node_id: NODE_ID,
        restrict_redis_6379_to_local_and_lan: true,
      },
    }),
    await makeVector({
      id: 'v21_host_security_hardening_v2_apply',
      stage: 'stage11',
      action_kind: ACTION_HOST_SECURITY_HARDENING,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage10_payloads.rs::build_host_security_hardening_approval_payload',
      ts_builder_fn: 'api/approvals.ts#buildHostSecurityHardeningApprovalPayload',
      builder_inputs: {
        node_id: NODE_ID,
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: true,
        ensure_lan_safe_host_firewall: true,
        lock_down_exposed_internal_services: true,
        restrict_k8s_control_ports_to_lan: true,
        throttle_ssh_port_22_bruteforce: true,
      },
      expected_payload: {
        close_docker_tcp_2375: true,
        dry_run: false,
        ensure_lan_safe_host_firewall: true,
        lock_down_exposed_internal_services: true,
        node_id: NODE_ID,
        restrict_k8s_control_ports_to_lan: true,
        restrict_redis_6379_to_local_and_lan: true,
        throttle_ssh_port_22_bruteforce: true,
      },
    }),
    await makeVector({
      id: 'v22_host_secops_ip_banlist_mutate',
      stage: 'stage12',
      action_kind: ACTION_HOST_IP_BANLIST_MUTATE,
      target_id: NODE_ID,
      rust_handler_ref:
        'crates/control-plane/src/approvals/stage12_payloads.rs::build_host_ip_banlist_approval_payload',
      ts_builder_fn: 'api/secops.ts#buildHostIpBanlistApprovalPayload',
      builder_inputs: {
        action: IP_BAN_ACTION.BAN,
        ip: '198.51.100.77',
        node_id: NODE_ID,
        reason: 'SSH brute-force threshold exceeded',
        ttl_secs: 86400,
      },
      expected_payload: {
        action: IP_BAN_ACTION.BAN,
        ip: '198.51.100.77',
        node_id: NODE_ID,
        reason: 'SSH brute-force threshold exceeded',
        ttl_secs: 86400,
      },
    }),
    await makeVector({
      id: 'v23_db_session_signal_terminate',
      stage: 'stage12',
      action_kind: ACTION_DB_SESSION_SIGNAL,
      target_id: `${NODE_ID}:42819`,
      rust_handler_ref: 'crates/control-plane/src/db_ops/pg_inspector.rs::signal_pg_session',
      ts_builder_fn: 'api/dbOps.ts#buildHostDbSessionSignalApprovalPayload',
      builder_inputs: {
        database: 'app_prod',
        node_id: NODE_ID,
        pid: 42819,
        signal: PG_SESSION_SIGNAL.TERMINATE,
        target: {
          access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
          container_name: 'postgres-prod-01',
          database: 'app_prod',
          engine: 'postgres',
          tls_mode: 'prefer',
        },
        target_sha256: await computeDbTargetSha256({
          node_id: NODE_ID,
          access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
          container_name: 'postgres-prod-01',
          database: 'app_prod',
          host: null,
          port: null,
          redis_db: null,
        }),
      },
      expected_payload: {
        database: 'app_prod',
        node_id: NODE_ID,
        pid: 42819,
        signal: PG_SESSION_SIGNAL.TERMINATE,
        target_sha256: await computeDbTargetSha256({
          node_id: NODE_ID,
          access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
          container_name: 'postgres-prod-01',
          database: 'app_prod',
          host: null,
          port: null,
          redis_db: null,
        }),
      },
    }),
  ];

  return {
    schema_version: 1,
    canonicalization_rules: {
      object_key_order: 'utf8_lexicographical_recursive',
      whitespace: 'compact_none',
      null_handling: 'preserve_explicit_null_drop_undefined',
      digest: 'sha256_lowercase_hex_64',
    },
    vectors,
  };
}

describe('Stage 7/8/9/10/11/12 — Canonical 4-Eyes / Step-Up Wire Golden Vector Runner (v01..v23)', () => {
  it('Class 1: Evaluates all 23 canonical builders (v01..v23) with exact payload, compact UTF-8 canonical JSON, and 64-hex SHA-256 parity', async () => {
    const file = await buildSelfContainedGoldenVectors();
    expect(file.schema_version).toBe(1);
    expect(file.vectors).toHaveLength(23);
    expect(file.vectors.map((v) => v.id)).toEqual([...STAGE7_GOLDEN_VECTOR_IDS]);

    for (const vector of file.vectors) {
      const evaluated = await evaluateGoldenVector(vector);
      expect(evaluated.payload, `payload mismatch for ${vector.id}`).toEqual(
        vector.expected_payload,
      );
      expect(evaluated.canonical_json, `canonical JSON mismatch for ${vector.id}`).toBe(
        vector.expected_canonical_json,
      );
      expect(evaluated.sha256_hex, `SHA-256 format mismatch for ${vector.id}`).toMatch(
        SHA256_HEX_RE,
      );
      expect(evaluated.sha256_hex, `SHA-256 mismatch for ${vector.id}`).toBe(
        vector.expected_sha256_hex,
      );
      // Verify no pretty-printing whitespace between keys/values
      expect(evaluated.canonical_json).not.toMatch(/":\s/);
    }

    // Lock exact Wave 8.3A & Wave 9.0 Rust-generated digests for v11..v17
    const byId = new Map(file.vectors.map((v) => [v.id, v]));
    expect(byId.get('v11_db_redis_mutate_hset')?.expected_sha256_hex).toBe(
      '54a35c2e468b15e9c1d2a1dc27211b252b30daaf87ca027a27579b4db98a73bf',
    );
    expect(byId.get('v12_db_redis_mutate_xadd')?.expected_sha256_hex).toBe(
      '78a35ed60de70a37b1f4af646296cf9d8b551e25cfbc91120bb4a5a34f3155eb',
    );
    expect(byId.get('v13_host_sysctl_apply')?.expected_sha256_hex).toBe(
      '1937803bd1a51d11a512a1b4614150714ed7c268634f927c33c6801f29494eb1',
    );
    expect(byId.get('v14_swarm_node_availability_drain')?.expected_sha256_hex).toBe(
      '0339a8fba39967344af4f61464eb03ca465021c707f98a8aa855a552da313262',
    );
    expect(byId.get('v15_script_schedule_enable')?.expected_sha256_hex).toBe(
      '352c7f9e3d1675148f2f48785d2d5e7c0fad72404268b6ddb856fc038f80490a',
    );
    expect(byId.get('v16_k8s_secret_create_tls')?.expected_sha256_hex).toBe(
      '7457e00eaf3ae7f1ae0045ff5b9663d33cc685278ce2dabdc1d98de45a7d6d1d',
    );
    expect(byId.get('v17_backup_policy_etcd_upsert')?.expected_sha256_hex).toBe(
      'f9e3bac59470497e67187fe08258185db4edc67500bcc3d65c82580f94c5ec64',
    );
    expect(byId.get('v18_node_capability_lease_grant')?.expected_sha256_hex).toBe(
      'f37c6effb3c1dbcaca3105255261b5d53bcee696383b371f2d47e095faa326b5',
    );
    expect(byId.get('v19_k8s_etcd_corrupt_recovery')?.expected_sha256_hex).toBe(
      'c68ca7d84a422a7055d013676dd7e803528894c9509b7c4488373b4bc5070a36',
    );
    expect(byId.get('v20_host_security_hardening_apply')?.expected_sha256_hex).toBe(
      'd70a197a1fbd4113a148384b691bf282f8b5ed8d4556531b36f2a06317766d89',
    );
    expect(byId.get('v21_host_security_hardening_v2_apply')?.expected_sha256_hex).toBe(
      '975704127d0a3aa3fb420a20f10702a592ce4b86253afd4e13197c07da03c9a3',
    );
    expect(byId.get('v22_host_secops_ip_banlist_mutate')?.expected_sha256_hex).toBe(
      '8103fa6dab3acf06ba9c9cd92c6f99d1e550245c903c738b79c29d50a6162a1c',
    );
    expect(byId.get('v23_db_session_signal_terminate')?.expected_sha256_hex).toBe(
      '7ecd345a1ea5a83ee66c35d4ceaf80e1280808cf2ee2795ac9a11198f94ae000',
    );
  });

  it('Class 1 & 2: canonicalJsonStringify preserves explicit null, omits undefined, and recursively sorts nested object keys in UTF-8 order', () => {
    const out = canonicalJsonStringify({
      z: 1,
      a: undefined,
      b: null,
      nested: [
        { protocol: 'tcp', container_port: 8443, host_port: 443, host_ip: '127.0.0.1' },
        { protocol: 'tcp', container_port: 9090, host_port: undefined },
      ],
    });
    expect(out).toBe(
      '{"b":null,"nested":[{"container_port":8443,"host_ip":"127.0.0.1","host_port":443,"protocol":"tcp"},{"container_port":9090,"protocol":"tcp"}],"z":1}',
    );
  });

  it('Class 2: computeSecretEntriesSha256 u64-BE length-prefixing resists boundary concatenation collisions and matches UTF-8 vs Base64 encodings', async () => {
    const shaA = await computeSecretEntriesSha256(
      SECRET_UPDATE_MODE.MERGE,
      [{ key: 'a', encoding: SECRET_WRITE_ENCODING.UTF8, value: 'bc' }],
      [],
    );
    const shaB = await computeSecretEntriesSha256(
      SECRET_UPDATE_MODE.MERGE,
      [{ key: 'ab', encoding: SECRET_WRITE_ENCODING.UTF8, value: 'c' }],
      [],
    );
    expect(shaA).toMatch(SHA256_HEX_RE);
    expect(shaB).toMatch(SHA256_HEX_RE);
    expect(shaA).not.toBe(shaB);

    // UTF-8 "hello" === Base64 "aGVsbG8="
    const shaUtf8 = await computeSecretEntriesSha256(
      SECRET_UPDATE_MODE.REPLACE,
      [{ key: 'K', encoding: SECRET_WRITE_ENCODING.UTF8, value: 'hello' }],
      [],
    );
    const shaBase64 = await computeSecretEntriesSha256(
      SECRET_UPDATE_MODE.REPLACE,
      [{ key: 'K', encoding: SECRET_WRITE_ENCODING.BASE64, value: 'aGVsbG8=' }],
      [],
    );
    expect(shaUtf8).toBe(shaBase64);
  });

  it('Class 2 & 3: computeEnvOverridesSha256 is invariant under input reordering and sensitive to single-byte value mutation', async () => {
    const order1 = await computeEnvOverridesSha256([
      { key: 'Z_FLAG', value: 'enabled' },
      { key: 'A_MODE', value: 'strict' },
    ]);
    const order2 = await computeEnvOverridesSha256([
      { key: 'A_MODE', value: 'strict' },
      { key: 'Z_FLAG', value: 'enabled' },
    ]);
    const mutated = await computeEnvOverridesSha256([
      { key: 'A_MODE', value: 'relaxed' },
      { key: 'Z_FLAG', value: 'enabled' },
    ]);
    expect(order1).toMatch(SHA256_HEX_RE);
    expect(order1).toBe(order2);
    expect(order1).not.toBe(mutated);
  });

  it('Class 2: computeDbTargetSha256 rejects inline target substitution across every target field and distinguishes empty string from null', async () => {
    const base = {
      node_id: NODE_ID,
      access_mode: DB_ACCESS_MODE.HOST_TCP,
      container_name: null as string | null,
      database: 'app_prod' as string | null,
      host: '127.0.0.1' as string | null,
      port: 5432 as number | null,
      redis_db: null as number | null,
    };
    const baseSha = await computeDbTargetSha256(base);
    expect(baseSha).toMatch(SHA256_HEX_RE);

    // Trimming equivalence matches Rust Option<String>.as_deref().map(str::trim)
    const trimmedSha = await computeDbTargetSha256({
      ...base,
      database: '  app_prod  ',
      host: ' 127.0.0.1 ',
    });
    expect(trimmedSha).toBe(baseSha);

    // Explicit "" vs null MUST NOT collide (Rust Some("") != None)
    const emptyContainerSha = await computeDbTargetSha256({ ...base, container_name: '' });
    expect(emptyContainerSha).not.toBe(baseSha);

    // Every single target attribute mutation changes target_sha256
    const mutations = [
      { ...base, node_id: STANDBY_ID },
      { ...base, access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER },
      { ...base, container_name: 'pg-prod' },
      { ...base, database: 'app_staging' },
      { ...base, host: '10.0.0.9' },
      { ...base, port: 5433 },
      { ...base, redis_db: 1 },
    ];
    for (const m of mutations) {
      const sha = await computeDbTargetSha256(m);
      expect(sha).not.toBe(baseSha);
    }
  });

  it('Class 2: evaluateGoldenVector fails closed on unknown vector IDs (zero silent skips)', async () => {
    const unknown: GoldenVector = {
      id: 'v99_unregistered_vector',
      stage: 'stage6',
      action_kind: 'unknown.op',
      target_id: NODE_ID,
      rust_handler_ref: 'n/a',
      ts_builder_fn: 'n/a',
      builder_inputs: {},
      expected_payload: {},
      expected_canonical_json: '{}',
      expected_sha256_hex: '0'.repeat(64),
    };
    await expect(evaluateGoldenVector(unknown)).rejects.toThrow(
      /Unsupported Stage 7 golden vector id/,
    );
  });

  it('Class 2 & 3 (v13): buildHostSysctlApplyApprovalPayload sorts entries without mutating caller input, rejects invalid/duplicate/oversized inputs, and detects 1-byte value tamper', async () => {
    const entriesA = [
      { key: '  vm.swappiness ', value: ' 10 ' },
      { key: 'net.core.somaxconn', value: '4096' },
    ];
    const snapshot = entriesA.map((e) => ({ ...e }));
    const payloadA = buildHostSysctlApplyApprovalPayload({
      node_id: NODE_ID.toUpperCase(),
      entries: entriesA,
      persist: true,
    });
    const payloadB = buildHostSysctlApplyApprovalPayload({
      node_id: NODE_ID,
      entries: [
        { key: 'net.core.somaxconn', value: '4096' },
        { key: 'vm.swappiness', value: '10' },
      ],
      persist: true,
    });
    const tampered = buildHostSysctlApplyApprovalPayload({
      node_id: NODE_ID,
      entries: [
        { key: 'net.core.somaxconn', value: '4097' },
        { key: 'vm.swappiness', value: '10' },
      ],
      persist: true,
    });

    expect(entriesA).toEqual(snapshot);
    expect(await computeCanonicalSha256Hex(payloadA)).toBe(
      '1937803bd1a51d11a512a1b4614150714ed7c268634f927c33c6801f29494eb1',
    );
    expect(await computeCanonicalSha256Hex(payloadA)).toBe(
      await computeCanonicalSha256Hex(payloadB),
    );
    expect(await computeCanonicalSha256Hex(tampered)).not.toBe(
      await computeCanonicalSha256Hex(payloadA),
    );

    expect(() =>
      buildHostSysctlApplyApprovalPayload({ node_id: NODE_ID, entries: [], persist: true }),
    ).toThrow(/1\.\.=32/);
    expect(() =>
      buildHostSysctlApplyApprovalPayload({
        node_id: NODE_ID,
        entries: [
          { key: 'vm.swappiness', value: '10' },
          { key: ' vm.swappiness ', value: '20' },
        ],
        persist: true,
      }),
    ).toThrow(/Duplicate sysctl key/);
    expect(() =>
      buildHostSysctlApplyApprovalPayload({
        node_id: NODE_ID,
        entries: Array.from({ length: MAX_SYSCTL_MUTATION_ENTRIES + 1 }, (_, idx) => ({
          key: `vm.param_${idx}`,
          value: '1',
        })),
        persist: true,
      }),
    ).toThrow(/1\.\.=32/);
    expect(() =>
      buildHostSysctlApplyApprovalPayload({
        node_id: 'not-a-uuid',
        entries: [{ key: 'vm.swappiness', value: '10' }],
        persist: false,
      }),
    ).toThrow(/UUID/);
  });

  it('Class 2 (v14): buildSwarmNodeAvailabilityApprovalPayload binds availability state and fails closed on invalid target_node or availability', async () => {
    const drain = buildSwarmNodeAvailabilityApprovalPayload({
      node_id: ` ${NODE_ID.toUpperCase()} `,
      target_node: '  swarm-worker-02  ',
      availability: SWARM_NODE_AVAILABILITY.DRAIN,
    });
    const pause = buildSwarmNodeAvailabilityApprovalPayload({
      node_id: NODE_ID,
      target_node: 'swarm-worker-02',
      availability: SWARM_NODE_AVAILABILITY.PAUSE,
    });
    expect(await computeCanonicalSha256Hex(drain)).toBe(
      '0339a8fba39967344af4f61464eb03ca465021c707f98a8aa855a552da313262',
    );
    expect(await computeCanonicalSha256Hex(pause)).not.toBe(
      await computeCanonicalSha256Hex(drain),
    );

    expect(() =>
      buildSwarmNodeAvailabilityApprovalPayload({
        node_id: NODE_ID,
        target_node: '../escape',
        availability: SWARM_NODE_AVAILABILITY.DRAIN,
      }),
    ).toThrow(/Invalid Swarm target_node/);
    expect(() =>
      buildSwarmNodeAvailabilityApprovalPayload({
        node_id: NODE_ID,
        target_node: '-leading-dash',
        availability: SWARM_NODE_AVAILABILITY.DRAIN,
      }),
    ).toThrow(/Invalid Swarm target_node/);
    expect(() =>
      buildSwarmNodeAvailabilityApprovalPayload({
        node_id: NODE_ID,
        target_node: 'swarm-worker-02',
        availability: 'evict' as unknown as (typeof SWARM_NODE_AVAILABILITY)['DRAIN'],
      }),
    ).toThrow(/Invalid Swarm node availability/);
  });

  it('Class 2 & 3 (v15): buildScriptScheduleMutateApprovalPayload sorts/dedups target_node_ids, normalizes script_sha256, preserves explicit null cron_expr, and rejects malformed digests', async () => {
    const scriptSha = '577ffedeb970abf72895943a10b834dc06a8c20a19777f41d7ba19152984e6c4';
    const rawTargets = [STANDBY_ID.toUpperCase(), NODE_ID, STANDBY_ID];
    const p1 = buildScriptScheduleMutateApprovalPayload({
      template_id: TEMPLATE_ID.toUpperCase(),
      cron_enabled: true,
      cron_expr: '  15 3 * * *  ',
      target_node_ids: rawTargets,
      script_sha256: ` ${scriptSha.toUpperCase()} `,
    });
    expect(rawTargets).toEqual([STANDBY_ID.toUpperCase(), NODE_ID, STANDBY_ID]);
    expect(await computeCanonicalSha256Hex(p1)).toBe(
      '352c7f9e3d1675148f2f48785d2d5e7c0fad72404268b6ddb856fc038f80490a',
    );

    const disabledNull = buildScriptScheduleMutateApprovalPayload({
      template_id: TEMPLATE_ID,
      cron_enabled: false,
      cron_expr: null,
      target_node_ids: [],
      script_sha256: scriptSha,
    });
    expect(canonicalJsonStringify(disabledNull)).toContain('"cron_expr":null');
    expect(disabledNull.target_node_ids).toEqual([]);

    expect(() =>
      buildScriptScheduleMutateApprovalPayload({
        template_id: TEMPLATE_ID,
        cron_enabled: true,
        cron_expr: '0 * * * *',
        target_node_ids: [NODE_ID],
        script_sha256: 'deadbeef',
      }),
    ).toThrow(/64-character hexadecimal/);
    expect(() =>
      buildScriptScheduleMutateApprovalPayload({
        template_id: TEMPLATE_ID,
        cron_enabled: true,
        cron_expr: '0 * * * *',
        target_node_ids: Array.from(
          { length: MAX_SCRIPT_SCHEDULE_TARGET_NODES + 1 },
          () => NODE_ID,
        ),
        script_sha256: scriptSha,
      }),
    ).toThrow(/at most 200/);
  });

  it('Class 2 & 3 (v16): computeK8sSecretCreateEntriesSha256 & buildK8sSecretCreateApprovalPayload enforce u64-BE collision resistance, Base64/UTF-8 parity, order invariance, zero plaintext leak, and fail-closed checks', async () => {
    const shaA = await computeK8sSecretCreateEntriesSha256([
      { key: 'a', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: 'bc' },
    ]);
    const shaB = await computeK8sSecretCreateEntriesSha256([
      { key: 'ab', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: 'c' },
    ]);
    expect(shaA).toMatch(SHA256_HEX_RE);
    expect(shaB).toMatch(SHA256_HEX_RE);
    expect(shaA).not.toBe(shaB);

    const shaUtf8 = await computeK8sSecretCreateEntriesSha256([
      { key: 'K', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: 'hello' },
    ]);
    const shaBase64 = await computeK8sSecretCreateEntriesSha256([
      { key: 'K', encoding: K8S_SECRET_CREATE_ENCODING.BASE64, value: 'aGVsbG8=' },
    ]);
    expect(shaUtf8).toBe(shaBase64);

    const certVal = ['synthetic-tls-', 'cert-placeholder-v1'].join('');
    const keyVal = ['synthetic-tls-', 'key-placeholder-v1'].join('');
    const reversedPayload = await buildK8sSecretCreateApprovalPayload({
      clusterId: CLUSTER_ID.toUpperCase(),
      namespace: ' app-prod ',
      name: ' edge-tls ',
      secretType: ' kubernetes.io/tls ',
      entries: [
        { key: 'tls.key', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: keyVal },
        { key: 'tls.crt', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: certVal },
      ],
    });
    const canonical = canonicalJsonStringify(reversedPayload);
    expect(canonical).not.toContain(certVal);
    expect(canonical).not.toContain(keyVal);
    expect(await computeCanonicalSha256Hex(reversedPayload)).toBe(
      '7457e00eaf3ae7f1ae0045ff5b9663d33cc685278ce2dabdc1d98de45a7d6d1d',
    );

    await expect(
      buildK8sSecretCreateApprovalPayload({
        clusterId: CLUSTER_ID,
        namespace: 'app-prod',
        name: 'edge-tls',
        secretType: 'kubernetes.io/tls',
        entries: [
          { key: 'tls.crt', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: 'a' },
          { key: 'tls.crt', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: 'b' },
        ],
      }),
    ).rejects.toThrow(/Duplicate Kubernetes Secret key/);

    await expect(
      computeK8sSecretCreateEntriesSha256([
        { key: 'bad/key', encoding: K8S_SECRET_CREATE_ENCODING.UTF8, value: 'v' },
      ]),
    ).rejects.toThrow(/Invalid Kubernetes Secret key/);

    await expect(
      computeK8sSecretCreateEntriesSha256([
        { key: 'tls.crt', encoding: K8S_SECRET_CREATE_ENCODING.BASE64, value: 'not valid base64!' },
      ]),
    ).rejects.toThrow(/Invalid base64 value/);

    await expect(
      computeK8sSecretCreateEntriesSha256([
        {
          key: 'huge.bin',
          encoding: K8S_SECRET_CREATE_ENCODING.UTF8,
          value: 'x'.repeat(MAX_K8S_SECRET_CREATE_DATA_BYTES + 1),
        },
      ]),
    ).rejects.toThrow(/exceeds maximum/);
  });

  it('Class 2 & 3 (v17): buildBackupPolicyEtcdUpsertApprovalPayload normalizes x25519_public_key, prevents key substitution, handles policy_id null vs UUID, and fails closed on invalid fields', async () => {
    const upperPadded = buildBackupPolicyEtcdUpsertApprovalPayload({
      node_id: ` ${NODE_ID.toUpperCase()} `,
      policy_id: null,
      name: ' etcd-daily ',
      driver: STAGE9_BACKUP_DRIVER.ETCD,
      target_path_or_db: ' https://127.0.0.1:2379 ',
      secret_ref: ' env:ETCD_SNAPSHOT_ENV ',
      x25519_public_key: `  ${SYNTHETIC_X25519_PUB_HEX.toUpperCase()}  `,
      dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
      dest_uri: ' s3://ops-backups/etcd-prod ',
      cron_expr: ' 0 2 * * * ',
    });
    expect(await computeCanonicalSha256Hex(upperPadded)).toBe(
      'f9e3bac59470497e67187fe08258185db4edc67500bcc3d65c82580f94c5ec64',
    );
    expect(canonicalJsonStringify(upperPadded)).toContain('"policy_id":null');

    const substitutedKey = `${SYNTHETIC_X25519_PUB_HEX.slice(0, 63)}1`;
    const tampered = buildBackupPolicyEtcdUpsertApprovalPayload({
      node_id: NODE_ID,
      policy_id: null,
      name: 'etcd-daily',
      target_path_or_db: 'https://127.0.0.1:2379',
      secret_ref: 'env:ETCD_SNAPSHOT_ENV',
      x25519_public_key: substitutedKey,
      dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
      dest_uri: 's3://ops-backups/etcd-prod',
      cron_expr: '0 2 * * *',
    });
    expect(await computeCanonicalSha256Hex(tampered)).not.toBe(
      'f9e3bac59470497e67187fe08258185db4edc67500bcc3d65c82580f94c5ec64',
    );

    const updateWithPolicyId = buildBackupPolicyEtcdUpsertApprovalPayload({
      node_id: NODE_ID,
      policy_id: POLICY_ID.toUpperCase(),
      name: 'etcd-daily',
      target_path_or_db: 'https://127.0.0.1:2379',
      secret_ref: 'env:ETCD_SNAPSHOT_ENV',
      x25519_public_key: SYNTHETIC_X25519_PUB_HEX,
      dest_kind: STAGE9_BACKUP_DEST_KIND.S3_WORM,
      dest_uri: 's3://ops-backups/etcd-prod',
      cron_expr: '0 2 * * *',
    });
    expect(updateWithPolicyId.policy_id).toBe(POLICY_ID);

    expect(() =>
      buildBackupPolicyEtcdUpsertApprovalPayload({
        node_id: NODE_ID,
        name: 'etcd-daily',
        target_path_or_db: 'https://127.0.0.1:2379',
        secret_ref: 'env:ETCD_SNAPSHOT_ENV',
        x25519_public_key: 'short-hex',
        dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
        dest_uri: 's3://ops-backups/etcd-prod',
        cron_expr: '0 2 * * *',
      }),
    ).toThrow(/64-character hexadecimal/);

    expect(() =>
      buildBackupPolicyEtcdUpsertApprovalPayload({
        node_id: NODE_ID,
        name: 'etcd-daily',
        driver: 'postgres' as unknown as (typeof STAGE9_BACKUP_DRIVER)['ETCD'],
        target_path_or_db: 'https://127.0.0.1:2379',
        secret_ref: 'env:ETCD_SNAPSHOT_ENV',
        x25519_public_key: SYNTHETIC_X25519_PUB_HEX,
        dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
        dest_uri: 's3://ops-backups/etcd-prod',
        cron_expr: '0 2 * * *',
      }),
    ).toThrow(/Invalid etcd backup policy driver/);

    expect(() =>
      buildBackupPolicyEtcdUpsertApprovalPayload({
        node_id: NODE_ID,
        name: 'etcd-daily',
        target_path_or_db: 'https://127.0.0.1:2379',
        secret_ref: 'raw:INVALID',
        x25519_public_key: SYNTHETIC_X25519_PUB_HEX,
        dest_kind: STAGE9_BACKUP_DEST_KIND.S3_STANDARD,
        dest_uri: 's3://ops-backups/etcd-prod',
        cron_expr: '0 2 * * *',
      }),
    ).toThrow(/secret_ref/);

    expect(formatApprovalActionLabel(ACTION_HOST_SYSCTL_WRITE)).toBe('Host Sysctl Mutation');
    expect(formatApprovalActionLabel(ACTION_SWARM_NODE_AVAILABILITY)).toBe(
      'Swarm Node Availability',
    );
    expect(formatApprovalActionLabel(ACTION_SCRIPT_SCHEDULE_MUTATE)).toBe(
      'Mutate Script Schedule',
    );
    expect(formatApprovalActionLabel(ACTION_BACKUP_ETCD_POLICY_MUTATE)).toBe(
      'Mutate Etcd Backup Policy',
    );
  });

  it('Class 2 & 3 (v18..v20): Stage 10 builders enforce canonical sorting, tamper sensitivity, fail-closed bounds, and action labels', async () => {
    const rawCaps = [
      NODE_LEASE_CAPABILITY.K8S_CONTROL_PLANE_RESCUE,
      NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
      NODE_LEASE_CAPABILITY.FIREWALL_AND_HARDENING,
    ];
    const leasePayload = buildNodeCapabilityLeaseGrantApprovalPayload({
      node_id: ` ${NODE_ID.toUpperCase()} `,
      capabilities: rawCaps,
      lease_mode: NODE_LEASE_MODE.JIT,
      ttl_secs: 900,
      reason: '  Zero-SSH rescue & hardening window  ',
    });
    expect(rawCaps).toHaveLength(3);
    expect(await computeCanonicalSha256Hex(leasePayload)).toBe(
      'f37c6effb3c1dbcaca3105255261b5d53bcee696383b371f2d47e095faa326b5',
    );
    expect(() =>
      buildNodeCapabilityLeaseGrantApprovalPayload({
        node_id: NODE_ID,
        capabilities: [],
        lease_mode: NODE_LEASE_MODE.JIT,
        ttl_secs: 900,
      }),
    ).toThrow(/1\.\.=16/);
    expect(() =>
      buildNodeCapabilityLeaseGrantApprovalPayload({
        node_id: NODE_ID,
        capabilities: ['invalid_cap' as unknown as (typeof NODE_LEASE_CAPABILITY)['HOST_PTY']],
        lease_mode: NODE_LEASE_MODE.JIT,
        ttl_secs: 900,
      }),
    ).toThrow(/Invalid node lease capability/);

    const etcdPayload = buildK8sEtcdRecoverApprovalPayload({
      node_id: NODE_ID,
      allow_clean_rebootstrap_on_unrecoverable: true,
    });
    const etcdSafe = buildK8sEtcdRecoverApprovalPayload({
      node_id: NODE_ID,
      allow_clean_rebootstrap_on_unrecoverable: false,
    });
    expect(await computeCanonicalSha256Hex(etcdPayload)).toBe(
      'c68ca7d84a422a7055d013676dd7e803528894c9509b7c4488373b4bc5070a36',
    );
    expect(await computeCanonicalSha256Hex(etcdSafe)).not.toBe(
      'c68ca7d84a422a7055d013676dd7e803528894c9509b7c4488373b4bc5070a36',
    );

    const hardPayload = buildHostSecurityHardeningApprovalPayload({
      node_id: NODE_ID,
      dry_run: false,
      close_docker_tcp_2375: true,
      restrict_redis_6379_to_local_and_lan: true,
      ensure_lan_safe_host_firewall: true,
    });
    expect(await computeCanonicalSha256Hex(hardPayload)).toBe(
      'd70a197a1fbd4113a148384b691bf282f8b5ed8d4556531b36f2a06317766d89',
    );
    expect(() =>
      buildHostSecurityHardeningApprovalPayload({
        node_id: NODE_ID,
        dry_run: true,
        close_docker_tcp_2375: false,
        restrict_redis_6379_to_local_and_lan: false,
        ensure_lan_safe_host_firewall: false,
      }),
    ).toThrow(/At least one host security hardening action/);

    expect(formatApprovalActionLabel(ACTION_HOST_CAPABILITY_LEASE_GRANT)).toBe(
      'Grant Node Capability Lease',
    );
    expect(formatApprovalActionLabel(ACTION_HOST_K8S_ETCD_RECOVER)).toBe(
      'Recover Corrupt Etcd Data Dir',
    );
    expect(formatApprovalActionLabel(ACTION_HOST_SECURITY_HARDENING)).toBe(
      'Apply Host Security Hardening',
    );
  });

  it('Class 1 & 2 (v20 & v21): Stage 11 hardening builder preserves v20 byte-parity when Stage 11 flags are false/omitted and emits exact sorted v21 canonical JSON + SHA-256 when enabled', async () => {
    const v20Omitted = buildHostSecurityHardeningApprovalPayload({
      node_id: NODE_ID,
      dry_run: false,
      close_docker_tcp_2375: true,
      restrict_redis_6379_to_local_and_lan: true,
      ensure_lan_safe_host_firewall: true,
    });
    const v20ExplicitFalse = buildHostSecurityHardeningApprovalPayload({
      node_id: NODE_ID,
      dry_run: false,
      close_docker_tcp_2375: true,
      restrict_redis_6379_to_local_and_lan: true,
      ensure_lan_safe_host_firewall: true,
      lock_down_exposed_internal_services: false,
      restrict_k8s_control_ports_to_lan: false,
      throttle_ssh_port_22_bruteforce: false,
    });
    const expectedV20Json =
      '{"close_docker_tcp_2375":true,"dry_run":false,"ensure_lan_safe_host_firewall":true,"node_id":"11111111-1111-4111-8111-111111111101","restrict_redis_6379_to_local_and_lan":true}';
    expect(canonicalJsonStringify(v20Omitted)).toBe(expectedV20Json);
    expect(canonicalJsonStringify(v20ExplicitFalse)).toBe(expectedV20Json);
    expect(await computeCanonicalSha256Hex(v20ExplicitFalse)).toBe(
      'd70a197a1fbd4113a148384b691bf282f8b5ed8d4556531b36f2a06317766d89',
    );

    const v21AllSix = buildHostSecurityHardeningApprovalPayload({
      node_id: NODE_ID,
      dry_run: false,
      close_docker_tcp_2375: true,
      restrict_redis_6379_to_local_and_lan: true,
      ensure_lan_safe_host_firewall: true,
      lock_down_exposed_internal_services: true,
      restrict_k8s_control_ports_to_lan: true,
      throttle_ssh_port_22_bruteforce: true,
    });
    const expectedV21Json =
      '{"close_docker_tcp_2375":true,"dry_run":false,"ensure_lan_safe_host_firewall":true,"lock_down_exposed_internal_services":true,"node_id":"11111111-1111-4111-8111-111111111101","restrict_k8s_control_ports_to_lan":true,"restrict_redis_6379_to_local_and_lan":true,"throttle_ssh_port_22_bruteforce":true}';
    expect(canonicalJsonStringify(v21AllSix)).toBe(expectedV21Json);
    const v21Sha = await computeCanonicalSha256Hex(v21AllSix);
    expect(v21Sha).toMatch(SHA256_HEX_RE);
    expect(v21Sha).not.toBe('d70a197a1fbd4113a148384b691bf282f8b5ed8d4556531b36f2a06317766d89');
    // Independent WebCrypto digest check over the exact UTF-8 expected JSON
    const independentDigest = await sha256HexUtf8(expectedV21Json);
    expect(v21Sha).toBe(independentDigest);

    // Enabling ONLY a Stage 11 toggle must succeed without requiring Stage 10 toggles
    const onlySshThrottle = buildHostSecurityHardeningApprovalPayload({
      node_id: NODE_ID,
      dry_run: true,
      close_docker_tcp_2375: false,
      restrict_redis_6379_to_local_and_lan: false,
      ensure_lan_safe_host_firewall: false,
      throttle_ssh_port_22_bruteforce: true,
    });
    expect(canonicalJsonStringify(onlySshThrottle)).toBe(
      '{"close_docker_tcp_2375":false,"dry_run":true,"ensure_lan_safe_host_firewall":false,"node_id":"11111111-1111-4111-8111-111111111101","restrict_redis_6379_to_local_and_lan":false,"throttle_ssh_port_22_bruteforce":true}',
    );
  });

  it('Class 2 & 3 (v22 & v23): Stage 12 builders normalize IPv4-mapped IPv6, fail closed on invalid IP/TTL, bind PG target_sha256, and register human action labels', async () => {
    const mappedV6 = buildHostIpBanlistApprovalPayload({
      node_id: ` ${NODE_ID.toUpperCase()} `,
      action: IP_BAN_ACTION.BAN,
      ip: '::ffff:198.51.100.77',
      ttl_secs: 86400,
      reason: '  SSH brute-force threshold exceeded  ',
    });
    expect(await computeCanonicalSha256Hex(mappedV6)).toBe(
      '8103fa6dab3acf06ba9c9cd92c6f99d1e550245c903c738b79c29d50a6162a1c',
    );
    expect(() =>
      buildHostIpBanlistApprovalPayload({
        node_id: NODE_ID,
        action: IP_BAN_ACTION.BAN,
        ip: '999.999.0.1',
        ttl_secs: 3600,
      }),
    ).toThrow(/Invalid IP/);
    expect(() =>
      buildHostIpBanlistApprovalPayload({
        node_id: NODE_ID,
        action: IP_BAN_ACTION.BAN,
        ip: '198.51.100.77',
        ttl_secs: 10,
      }),
    ).toThrow(/ttl_secs/);

    const pgTargetSha = await computeDbTargetSha256({
      node_id: NODE_ID,
      access_mode: DB_ACCESS_MODE.DOCKER_CONTAINER,
      container_name: 'postgres-prod-01',
      database: 'app_prod',
      host: null,
      port: null,
      redis_db: null,
    });
    const pgTerm = buildHostDbSessionSignalApprovalPayload(
      { node_id: NODE_ID, database_name: 'app_prod' },
      42819,
      PG_SESSION_SIGNAL.TERMINATE,
      pgTargetSha,
    );
    const pgCancel = buildHostDbSessionSignalApprovalPayload(
      { node_id: NODE_ID, database_name: 'app_prod' },
      42819,
      PG_SESSION_SIGNAL.CANCEL,
      pgTargetSha,
    );
    expect(await computeCanonicalSha256Hex(pgTerm)).toBe(
      '7ecd345a1ea5a83ee66c35d4ceaf80e1280808cf2ee2795ac9a11198f94ae000',
    );
    expect(await computeCanonicalSha256Hex(pgCancel)).not.toBe(
      await computeCanonicalSha256Hex(pgTerm),
    );
    expect(formatApprovalActionLabel(ACTION_HOST_IP_BANLIST_MUTATE)).toBe('Mutate Host IP Banlist');
    expect(formatApprovalActionLabel(ACTION_DB_SESSION_SIGNAL)).toBe('Signal PostgreSQL Session');
  });
});

const sharedGoldenFixture = rawGoldenFixture as unknown as GoldenVectorsFile;

describe('Stage 7/8/9/10/11/12 — Shared Rust-Generated Golden Fixture Parity (v01..v23)', () => {
  it('Class 1: Shared fixture has schema_version === 1 and all 23 canonical vector IDs (v01..v23) with zero silent skips', async () => {
    const selfContained = await buildSelfContainedGoldenVectors();
    const selfContainedById = new Map(selfContained.vectors.map((v) => [v.id, v]));

    expect(sharedGoldenFixture.schema_version).toBe(1);
    expect(sharedGoldenFixture.canonicalization_rules).toEqual({
      object_key_order: 'utf8_lexicographical_recursive',
      whitespace: 'compact_none',
      null_handling: 'preserve_explicit_null_drop_undefined',
      digest: 'sha256_lowercase_hex_64',
    });
    expect(sharedGoldenFixture.vectors).toHaveLength(STAGE7_GOLDEN_VECTOR_IDS.length);
    expect(sharedGoldenFixture.vectors.map((v) => v.id)).toEqual([...STAGE7_GOLDEN_VECTOR_IDS]);

    for (const v of sharedGoldenFixture.vectors) {
      const registered = selfContainedById.get(v.id);
      expect(registered, `missing self-contained golden registration for ${v.id}`).toBeDefined();
      if (
        v.stage === 'stage8' ||
        v.stage === 'stage9' ||
        v.stage === 'stage10' ||
        v.stage === 'stage11' ||
        v.stage === 'stage12'
      ) {
        expect(v.expected_canonical_json).toBe(registered!.expected_canonical_json);
        expect(v.expected_sha256_hex).toBe(registered!.expected_sha256_hex);
      }
    }
  });

  it('Class 3: Concurrent parallel evaluation across all shared golden vectors is 100% deterministic and free of shared-state races', async () => {
    const [run1, run2] = await Promise.all([
      Promise.all(sharedGoldenFixture.vectors.map((v) => evaluateGoldenVector(v))),
      Promise.all(sharedGoldenFixture.vectors.map((v) => evaluateGoldenVector(v))),
    ]);
    expect(run1).toHaveLength(sharedGoldenFixture.vectors.length);
    expect(run2).toHaveLength(sharedGoldenFixture.vectors.length);
    for (let i = 0; i < sharedGoldenFixture.vectors.length; i += 1) {
      const expected = sharedGoldenFixture.vectors[i];
      expect(run1[i].sha256_hex).toBe(expected.expected_sha256_hex);
      expect(run2[i].sha256_hex).toBe(expected.expected_sha256_hex);
      expect(run1[i].canonical_json).toBe(expected.expected_canonical_json);
      expect(run2[i].canonical_json).toBe(expected.expected_canonical_json);
    }
  });

  it.each(sharedGoldenFixture.vectors)(
    'Class 1: Rust↔TS wire parity for $id ($action_kind)',
    async (vector) => {
      const result = await evaluateGoldenVector(vector);
      expect(result.payload, `payload mismatch for ${vector.id}`).toEqual(vector.expected_payload);
      expect(result.canonical_json, `canonical JSON mismatch for ${vector.id}`).toBe(
        vector.expected_canonical_json,
      );
      expect(result.sha256_hex, `SHA-256 format mismatch for ${vector.id}`).toMatch(SHA256_HEX_RE);
      expect(result.sha256_hex, `SHA-256 mismatch for ${vector.id}`).toBe(
        vector.expected_sha256_hex,
      );
      expect(result.canonical_json).not.toMatch(/":\s/);
    },
  );
});
