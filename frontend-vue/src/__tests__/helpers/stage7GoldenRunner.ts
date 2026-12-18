import {
  buildBackupPolicyEtcdUpsertApprovalPayload,
  buildHostSecurityHardeningApprovalPayload,
  buildHostSysctlApplyApprovalPayload,
  buildK8sEtcdRecoverApprovalPayload,
  buildK8sSecretCreateApprovalPayload,
  buildNodeCapabilityLeaseGrantApprovalPayload,
  buildScriptScheduleMutateApprovalPayload,
  buildSwarmNodeAvailabilityApprovalPayload,
  canonicalJsonStringify,
  computeCanonicalSha256Hex,
  K8S_SECRET_CREATE_MODE,
  type K8sSecretCreateEntryInput,
  type NodeLeaseCapability,
  type NodeLeaseMode,
  type Stage9BackupDestKind,
  type Stage9BackupDriver,
  type SwarmNodeAvailability,
  type SysctlKeyValueInput,
} from '@/api/approvals';
import {
  buildHostDbSessionSignalApprovalPayload,
  buildHostRedisMutateApprovalPayload,
  computeDbTargetSha256,
  type DbAccessMode,
  type DbTargetSha256Input,
  type PgSessionSignalKind,
  type RedisMutateAction,
  type RedisStreamFieldDto,
} from '@/api/dbOps';
import { buildHostRedisStudioMutateApprovalPayload } from '@/api/dbStudio';
import {
  buildRecreateContainerBindApprovalPayload,
  computeEnvOverridesSha256,
  type ContainerEnvSecretInput,
  type ContainerPortBinding,
  type DockerRestartPolicy,
} from '@/api/dockerOps';
import { buildDockerContainerRemovePayload } from '@/api/dockerResources';
import { buildHostFileCompressApprovalPayload } from '@/api/hostFiles';
import {
  buildHelmDeployApprovalPayload,
  buildK8sSecretUpdateApprovalPayload,
  buildK8sYamlApplyApprovalPayload,
  sha256HexUtf8,
  type HelmDeployOp,
  type SecretEntryInput,
  type SecretUpdateMode,
} from '@/api/k8sOps';
import { buildPgPromoteApprovalPayload } from '@/api/pgHa';
import { buildHostIpBanlistApprovalPayload, type IpBanAction } from '@/api/secops';
import {
  buildFirewallAddApprovalPayload,
  type FirewallDirection,
  type FirewallProtocol,
  type FirewallRuleAction,
} from '@/api/sysops';
import {
  buildNginxWizardApplyApprovalPayload,
  type NginxReverseProxySpec,
} from '@/api/sysopsNginx';

export interface GoldenVectorsFile {
  schema_version: 1;
  canonicalization_rules: {
    object_key_order: 'utf8_lexicographical_recursive';
    whitespace: 'compact_none';
    null_handling: 'preserve_explicit_null_drop_undefined';
    digest: 'sha256_lowercase_hex_64';
  };
  vectors: GoldenVector[];
}

export interface GoldenVector {
  id: string;
  stage: 'stage3' | 'stage5' | 'stage6' | 'stage8' | 'stage9' | 'stage10' | 'stage11' | 'stage12';
  action_kind: string;
  target_id: string;
  rust_handler_ref: string;
  ts_builder_fn: string;
  builder_inputs: Record<string, unknown>;
  expected_payload: Record<string, unknown>;
  expected_canonical_json: string;
  expected_sha256_hex: string;
}

export interface GoldenEvaluationResult {
  payload: Record<string, unknown>;
  canonical_json: string;
  sha256_hex: string;
}

export const STAGE7_GOLDEN_VECTOR_IDS = [
  'v01_pg_promote_nullable_dir',
  'v02_docker_container_remove',
  'v03_docker_recreate_bind_nested',
  'v04_host_file_compress',
  'v05_host_firewall_add',
  'v06_host_nginx_wizard_apply',
  'v07_k8s_yaml_apply_kube_system',
  'v08_k8s_secret_mutate_merge',
  'v09_helm_install_rendered',
  'v10_db_redis_mutate_set',
  'v11_db_redis_mutate_hset',
  'v12_db_redis_mutate_xadd',
  'v13_host_sysctl_apply',
  'v14_swarm_node_availability_drain',
  'v15_script_schedule_enable',
  'v16_k8s_secret_create_tls',
  'v17_backup_policy_etcd_upsert',
  'v18_node_capability_lease_grant',
  'v19_k8s_etcd_corrupt_recovery',
  'v20_host_security_hardening_apply',
  'v21_host_security_hardening_v2_apply',
  'v22_host_secops_ip_banlist_mutate',
  'v23_db_session_signal_terminate',
] as const;

export type Stage7GoldenVectorId = (typeof STAGE7_GOLDEN_VECTOR_IDS)[number];

function pick(obj: Record<string, unknown>, ...keys: string[]): unknown {
  for (const k of keys) {
    if (k in obj && obj[k] !== undefined) {
      return obj[k];
    }
  }
  return undefined;
}

function reqStr(obj: Record<string, unknown>, ...keys: string[]): string {
  const val = pick(obj, ...keys);
  if (typeof val !== 'string') {
    throw new Error(`Golden vector missing string input: ${keys.join(' | ')}`);
  }
  return val;
}

function optStr(obj: Record<string, unknown>, ...keys: string[]): string | null {
  const val = pick(obj, ...keys);
  if (val === undefined || val === null) return null;
  if (typeof val !== 'string') {
    throw new Error(`Golden vector expected string|null input: ${keys.join(' | ')}`);
  }
  return val;
}

function reqBool(obj: Record<string, unknown>, ...keys: string[]): boolean {
  const val = pick(obj, ...keys);
  if (typeof val !== 'boolean') {
    throw new Error(`Golden vector missing boolean input: ${keys.join(' | ')}`);
  }
  return val;
}

function optBool(obj: Record<string, unknown>, ...keys: string[]): boolean | undefined {
  const val = pick(obj, ...keys);
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'boolean') {
    throw new Error(`Golden vector expected boolean input: ${keys.join(' | ')}`);
  }
  return val;
}

function reqNum(obj: Record<string, unknown>, ...keys: string[]): number {
  const val = pick(obj, ...keys);
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new Error(`Golden vector missing numeric input: ${keys.join(' | ')}`);
  }
  return val;
}

function optNum(obj: Record<string, unknown>, ...keys: string[]): number | null {
  const val = pick(obj, ...keys);
  if (val === undefined || val === null) return null;
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new Error(`Golden vector expected number|null input: ${keys.join(' | ')}`);
  }
  return val;
}

function reqStrArray(obj: Record<string, unknown>, ...keys: string[]): string[] {
  const val = pick(obj, ...keys);
  if (!Array.isArray(val) || !val.every((item) => typeof item === 'string')) {
    throw new Error(`Golden vector missing string[] input: ${keys.join(' | ')}`);
  }
  return val;
}

function optRecord(obj: Record<string, unknown>, ...keys: string[]): Record<string, unknown> | null {
  const val = pick(obj, ...keys);
  if (val === undefined || val === null) return null;
  if (typeof val !== 'object' || Array.isArray(val)) {
    throw new Error(`Golden vector expected object input: ${keys.join(' | ')}`);
  }
  return val as Record<string, unknown>;
}

async function buildPayloadForVector(v: GoldenVector): Promise<Record<string, unknown>> {
  const inp = v.builder_inputs;

  switch (v.id) {
    case 'v01_pg_promote_nullable_dir': {
      return buildPgPromoteApprovalPayload(
        {
          id: reqStr(inp, 'cluster_id', 'clusterId'),
          dsn_secret_ref: reqStr(inp, 'dsn_secret_ref', 'dsnSecretRef'),
          pg_data_dir: optStr(inp, 'pg_data_dir', 'pgDataDir'),
        },
        reqStr(inp, 'standby_node_id', 'standbyNodeId'),
      );
    }

    case 'v02_docker_container_remove': {
      return buildDockerContainerRemovePayload(
        reqStr(inp, 'node_id', 'nodeId'),
        reqStr(inp, 'container_id', 'containerId'),
        reqBool(inp, 'force'),
      );
    }

    case 'v03_docker_recreate_bind_nested': {
      const rawOverrides = pick(inp, 'env_overrides', 'envOverrides');
      const envOverrides = Array.isArray(rawOverrides)
        ? (rawOverrides as ContainerEnvSecretInput[])
        : null;
      const explicitKeys = pick(inp, 'env_override_keys', 'envOverrideKeys');
      const envOverrideKeys = Array.isArray(explicitKeys)
        ? (explicitKeys as string[])
        : envOverrides
          ? envOverrides.map((e) => e.key)
          : undefined;
      const explicitSha = optStr(inp, 'env_overrides_sha256', 'envOverridesSha256');
      const envOverridesSha256 =
        explicitSha ?? (envOverrides ? await computeEnvOverridesSha256(envOverrides) : null);
      const rawPorts = pick(inp, 'port_bindings', 'portBindings');
      const portBindings = Array.isArray(rawPorts)
        ? (rawPorts as ContainerPortBinding[])
        : null;

      return buildRecreateContainerBindApprovalPayload({
        nodeId: reqStr(inp, 'node_id', 'nodeId'),
        containerId: reqStr(inp, 'container_id', 'containerId'),
        newImage: optStr(inp, 'new_image', 'newImage'),
        pullImage: reqBool(inp, 'pull_image', 'pullImage'),
        stopTimeoutSecs: reqNum(inp, 'stop_timeout_secs', 'stopTimeoutSecs'),
        registryId: optStr(inp, 'registry_id', 'registryId'),
        allowBindMounts: reqBool(inp, 'allow_bind_mounts', 'allowBindMounts'),
        allowExistingVolumes: optBool(inp, 'allow_existing_volumes', 'allowExistingVolumes'),
        allowPrivilegedPorts: optBool(inp, 'allow_privileged_ports', 'allowPrivilegedPorts'),
        envOverrideKeys,
        envOverridesSha256,
        portBindings,
        restartPolicy: optStr(inp, 'restart_policy', 'restartPolicy') as DockerRestartPolicy | null,
        memoryMb: optNum(inp, 'memory_mb', 'memoryMb'),
        cpuMillicores: optNum(inp, 'cpu_millicores', 'cpuMillicores'),
      });
    }

    case 'v04_host_file_compress': {
      return buildHostFileCompressApprovalPayload(reqStr(inp, 'node_id', 'nodeId'), {
        source_paths: reqStrArray(inp, 'source_paths', 'sourcePaths'),
        archive_path: reqStr(inp, 'archive_path', 'archivePath'),
        overwrite: reqBool(inp, 'overwrite'),
      });
    }

    case 'v05_host_firewall_add': {
      return buildFirewallAddApprovalPayload(reqStr(inp, 'node_id', 'nodeId'), {
        action: reqStr(inp, 'action') as FirewallRuleAction,
        direction: reqStr(inp, 'direction') as FirewallDirection,
        protocol: reqStr(inp, 'protocol') as FirewallProtocol,
        port_spec: reqStr(inp, 'port_spec', 'portSpec'),
        from_cidr: optStr(inp, 'from_cidr', 'fromCidr'),
        comment: optStr(inp, 'comment'),
      });
    }

    case 'v06_host_nginx_wizard_apply': {
      const rendered = optStr(inp, 'rendered_content', 'content', 'renderedContent');
      const contentSha =
        rendered !== null
          ? await sha256HexUtf8(rendered)
          : optStr(inp, 'content_sha256', 'contentSha256');
      if (!contentSha) {
        throw new Error('v06_host_nginx_wizard_apply requires content_sha256 or rendered_content');
      }
      const spec: NginxReverseProxySpec = {
        vhost_filename: reqStr(inp, 'vhost_filename', 'name', 'vhostFilename'),
        server_names: reqStrArray(inp, 'server_names', 'serverNames'),
        upstream_url: reqStr(inp, 'upstream_url', 'upstreamUrl'),
        enable_websocket: optBool(inp, 'enable_websocket', 'enableWebsocket') ?? false,
        client_max_body_size_mb: optNum(inp, 'client_max_body_size_mb') ?? 10,
        force_https_redirect: optBool(inp, 'force_https_redirect') ?? false,
        enable_tls: reqBool(inp, 'enable_tls', 'enableTls'),
        extra_security_headers: optBool(inp, 'extra_security_headers') ?? false,
      };
      return buildNginxWizardApplyApprovalPayload(reqStr(inp, 'node_id', 'nodeId'), spec, contentSha);
    }

    case 'v07_k8s_yaml_apply_kube_system': {
      const yaml = optStr(inp, 'yaml');
      if (yaml !== null) {
        return buildK8sYamlApplyApprovalPayload({
          clusterId: optStr(inp, 'cluster_id', 'clusterId'),
          kind: reqStr(inp, 'kind'),
          namespace: optStr(inp, 'namespace'),
          name: reqStr(inp, 'name'),
          expectedResourceVersion: reqStr(
            inp,
            'expected_resource_version',
            'expectedResourceVersion',
          ),
          yaml,
        });
      }
      const built = await buildK8sYamlApplyApprovalPayload({
        clusterId: optStr(inp, 'cluster_id', 'clusterId'),
        kind: reqStr(inp, 'kind'),
        namespace: optStr(inp, 'namespace'),
        name: reqStr(inp, 'name'),
        expectedResourceVersion: reqStr(
          inp,
          'expected_resource_version',
          'expectedResourceVersion',
        ),
        yaml: '',
      });
      built.yaml_sha256 = reqStr(inp, 'yaml_sha256', 'yamlSha256');
      return built;
    }

    case 'v08_k8s_secret_mutate_merge': {
      const rawEntries = pick(inp, 'entries');
      if (!Array.isArray(rawEntries)) {
        throw new Error('v08_k8s_secret_mutate_merge requires entries[]');
      }
      const entries = rawEntries as SecretEntryInput[];
      const keyNamesRaw = pick(inp, 'final_key_names', 'finalKeyNames', 'key_names', 'keyNames');
      const finalKeyNames = Array.isArray(keyNamesRaw)
        ? (keyNamesRaw as string[])
        : entries.map((e) => e.key);
      const removeKeysRaw = pick(inp, 'remove_keys', 'removeKeys');
      const removeKeys = Array.isArray(removeKeysRaw) ? (removeKeysRaw as string[]) : [];

      return buildK8sSecretUpdateApprovalPayload({
        clusterId: optStr(inp, 'cluster_id', 'clusterId'),
        namespace: reqStr(inp, 'namespace'),
        name: reqStr(inp, 'name'),
        secretType: optStr(inp, 'secret_type', 'secretType') ?? 'Opaque',
        mode: reqStr(inp, 'mode') as SecretUpdateMode,
        expectedResourceVersion: reqStr(
          inp,
          'expected_resource_version',
          'expectedResourceVersion',
        ),
        entries,
        finalKeyNames,
        removeKeys,
      });
    }

    case 'v09_helm_install_rendered': {
      return buildHelmDeployApprovalPayload({
        clusterId: optStr(inp, 'cluster_id', 'clusterId'),
        namespace: reqStr(inp, 'namespace'),
        name: reqStr(inp, 'name'),
        op: reqStr(inp, 'op') as HelmDeployOp,
        chart: reqStr(inp, 'chart'),
        version: reqStr(inp, 'version'),
        rawManifest: optStr(inp, 'raw_manifest', 'rendered_manifest', 'rawManifest') ?? undefined,
        manifestSha256: optStr(inp, 'manifest_sha256', 'manifestSha256') ?? undefined,
        valuesYaml: optStr(inp, 'values_yaml', 'valuesYaml'),
      });
    }

    case 'v10_db_redis_mutate_set': {
      const nodeId = reqStr(inp, 'node_id', 'nodeId');
      const redisDb = optNum(inp, 'redis_db', 'redisDb');
      const targetRec = optRecord(inp, 'target');
      const explicitTargetSha = optStr(inp, 'target_sha256', 'targetSha256');
      let targetSha256: string;
      if (targetRec) {
        const targetInput: DbTargetSha256Input = {
          node_id: optStr(targetRec, 'node_id', 'nodeId') ?? nodeId,
          access_mode: reqStr(targetRec, 'access_mode', 'accessMode') as DbAccessMode,
          container_name: optStr(targetRec, 'container_name', 'containerName'),
          database: optStr(targetRec, 'database'),
          host: optStr(targetRec, 'host'),
          port: optNum(targetRec, 'port'),
          redis_db: optNum(targetRec, 'redis_db', 'redisDb'),
        };
        targetSha256 = await computeDbTargetSha256(targetInput);
      } else if (explicitTargetSha) {
        targetSha256 = explicitTargetSha;
      } else {
        throw new Error('v10_db_redis_mutate_set requires target or target_sha256');
      }

      const rawValue = optStr(inp, 'value');
      const valueSha256 =
        optStr(inp, 'value_sha256', 'valueSha256') ??
        (rawValue !== null ? await sha256HexUtf8(rawValue) : null);

      return buildHostRedisMutateApprovalPayload({
        node_id: nodeId,
        redis_db: redisDb,
        key: reqStr(inp, 'key'),
        action: reqStr(inp, 'action') as RedisMutateAction,
        value_sha256: valueSha256,
        ttl_secs: optNum(inp, 'ttl_secs', 'ttlSecs'),
        target_sha256: targetSha256,
      });
    }

    case 'v11_db_redis_mutate_hset':
    case 'v12_db_redis_mutate_xadd': {
      const nodeId = reqStr(inp, 'node_id', 'nodeId');
      const redisDb = optNum(inp, 'redis_db', 'redisDb');
      const targetRec = optRecord(inp, 'target');
      const explicitTargetSha = optStr(inp, 'target_sha256', 'targetSha256');
      let targetSha256: string;
      if (targetRec) {
        const targetInput: DbTargetSha256Input = {
          node_id: optStr(targetRec, 'node_id', 'nodeId') ?? nodeId,
          access_mode: reqStr(targetRec, 'access_mode', 'accessMode') as DbAccessMode,
          container_name: optStr(targetRec, 'container_name', 'containerName'),
          database: optStr(targetRec, 'database'),
          host: optStr(targetRec, 'host'),
          port: optNum(targetRec, 'port'),
          redis_db: optNum(targetRec, 'redis_db', 'redisDb'),
        };
        targetSha256 = await computeDbTargetSha256(targetInput);
      } else if (explicitTargetSha) {
        targetSha256 = explicitTargetSha;
      } else {
        throw new Error(`${v.id} requires target or target_sha256`);
      }

      const rawStreamFields = pick(inp, 'stream_fields', 'streamFields');
      const streamFields = Array.isArray(rawStreamFields)
        ? (rawStreamFields as RedisStreamFieldDto[])
        : null;

      return buildHostRedisStudioMutateApprovalPayload({
        node_id: nodeId,
        redis_db: redisDb,
        key: reqStr(inp, 'key'),
        action: reqStr(inp, 'action') as RedisMutateAction,
        value: optStr(inp, 'value'),
        ttl_secs: optNum(inp, 'ttl_secs', 'ttlSecs'),
        field: optStr(inp, 'field'),
        index: optNum(inp, 'index'),
        count: optNum(inp, 'count'),
        score: optStr(inp, 'score'),
        stream_id: optStr(inp, 'stream_id', 'streamId'),
        stream_fields: streamFields,
        target_sha256: targetSha256,
      });
    }

    case 'v13_host_sysctl_apply': {
      const rawEntries = pick(inp, 'entries');
      if (!Array.isArray(rawEntries)) {
        throw new Error('v13_host_sysctl_apply requires entries[]');
      }
      const entries = rawEntries as SysctlKeyValueInput[];
      return buildHostSysctlApplyApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        entries,
        persist: reqBool(inp, 'persist'),
      });
    }

    case 'v14_swarm_node_availability_drain': {
      return buildSwarmNodeAvailabilityApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        target_node: reqStr(inp, 'target_node', 'targetNode'),
        availability: reqStr(inp, 'availability') as SwarmNodeAvailability,
      });
    }

    case 'v15_script_schedule_enable': {
      const rawBody = optStr(inp, 'script_body', 'scriptBody');
      const scriptSha256 =
        optStr(inp, 'script_sha256', 'scriptSha256') ??
        (rawBody !== null ? await sha256HexUtf8(rawBody) : null);
      if (!scriptSha256) {
        throw new Error('v15_script_schedule_enable requires script_sha256 or script_body');
      }
      return buildScriptScheduleMutateApprovalPayload({
        template_id: reqStr(inp, 'template_id', 'templateId'),
        cron_enabled: reqBool(inp, 'cron_enabled', 'cronEnabled'),
        cron_expr: optStr(inp, 'cron_expr', 'cronExpr'),
        target_node_ids: reqStrArray(inp, 'target_node_ids', 'targetNodeIds'),
        script_sha256: scriptSha256,
      });
    }

    case 'v16_k8s_secret_create_tls': {
      const mode = optStr(inp, 'mode');
      if (mode !== null && mode !== K8S_SECRET_CREATE_MODE) {
        throw new Error(`v16_k8s_secret_create_tls expected mode "${K8S_SECRET_CREATE_MODE}", got "${mode}"`);
      }
      const rawEntries = pick(inp, 'entries');
      if (!Array.isArray(rawEntries)) {
        throw new Error('v16_k8s_secret_create_tls requires entries[]');
      }
      return buildK8sSecretCreateApprovalPayload({
        clusterId: reqStr(inp, 'clusterId', 'cluster_id'),
        namespace: reqStr(inp, 'namespace'),
        name: reqStr(inp, 'name'),
        secretType: reqStr(inp, 'secretType', 'secret_type'),
        entries: rawEntries as K8sSecretCreateEntryInput[],
      });
    }

    case 'v17_backup_policy_etcd_upsert': {
      const driver = optStr(inp, 'driver');
      return buildBackupPolicyEtcdUpsertApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        policy_id: optStr(inp, 'policy_id', 'policyId'),
        name: reqStr(inp, 'name'),
        driver: driver !== null ? (driver as Stage9BackupDriver) : undefined,
        target_path_or_db: reqStr(inp, 'target_path_or_db', 'targetPathOrDb'),
        secret_ref: reqStr(inp, 'secret_ref', 'secretRef'),
        x25519_public_key: reqStr(inp, 'x25519_public_key', 'x25519PublicKey'),
        dest_kind: reqStr(inp, 'dest_kind', 'destKind') as Stage9BackupDestKind,
        dest_uri: reqStr(inp, 'dest_uri', 'destUri'),
        cron_expr: reqStr(inp, 'cron_expr', 'cronExpr'),
      });
    }

    case 'v18_node_capability_lease_grant': {
      return buildNodeCapabilityLeaseGrantApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        capabilities: reqStrArray(inp, 'capabilities') as NodeLeaseCapability[],
        lease_mode: reqStr(inp, 'lease_mode', 'leaseMode') as NodeLeaseMode,
        ttl_secs: reqNum(inp, 'ttl_secs', 'ttlSecs'),
        reason: optStr(inp, 'reason'),
      });
    }

    case 'v19_k8s_etcd_corrupt_recovery': {
      return buildK8sEtcdRecoverApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        allow_clean_rebootstrap_on_unrecoverable: reqBool(
          inp,
          'allow_clean_rebootstrap_on_unrecoverable',
          'allowCleanRebootstrapOnUnrecoverable',
        ),
      });
    }

    case 'v20_host_security_hardening_apply':
    case 'v21_host_security_hardening_v2_apply': {
      return buildHostSecurityHardeningApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        dry_run: reqBool(inp, 'dry_run', 'dryRun'),
        close_docker_tcp_2375: reqBool(inp, 'close_docker_tcp_2375', 'closeDockerTcp2375'),
        restrict_redis_6379_to_local_and_lan: reqBool(
          inp,
          'restrict_redis_6379_to_local_and_lan',
          'restrictRedis6379ToLocalAndLan',
        ),
        ensure_lan_safe_host_firewall: reqBool(
          inp,
          'ensure_lan_safe_host_firewall',
          'ensureLanSafeHostFirewall',
        ),
        lock_down_exposed_internal_services: optBool(
          inp,
          'lock_down_exposed_internal_services',
          'lockDownExposedInternalServices',
        ),
        restrict_k8s_control_ports_to_lan: optBool(
          inp,
          'restrict_k8s_control_ports_to_lan',
          'restrictK8sControlPortsToLan',
        ),
        throttle_ssh_port_22_bruteforce: optBool(
          inp,
          'throttle_ssh_port_22_bruteforce',
          'throttleSshPort22Bruteforce',
        ),
      });
    }

    case 'v22_host_secops_ip_banlist_mutate': {
      return buildHostIpBanlistApprovalPayload({
        node_id: reqStr(inp, 'node_id', 'nodeId'),
        action: reqStr(inp, 'action') as IpBanAction,
        ip: reqStr(inp, 'ip'),
        ttl_secs: optNum(inp, 'ttl_secs', 'ttlSecs'),
        reason: optStr(inp, 'reason'),
      });
    }

    case 'v23_db_session_signal_terminate': {
      const nodeId = reqStr(inp, 'node_id', 'nodeId');
      const database = optStr(inp, 'database');
      const targetRec = optRecord(inp, 'target');
      const explicitTargetSha = optStr(inp, 'target_sha256', 'targetSha256');
      let targetSha256: string;
      if (targetRec) {
        const targetInput: DbTargetSha256Input = {
          node_id: optStr(targetRec, 'node_id', 'nodeId') ?? nodeId,
          access_mode: reqStr(targetRec, 'access_mode', 'accessMode') as DbAccessMode,
          container_name: optStr(targetRec, 'container_name', 'containerName'),
          database: optStr(targetRec, 'database'),
          host: optStr(targetRec, 'host'),
          port: optNum(targetRec, 'port'),
          redis_db: optNum(targetRec, 'redis_db', 'redisDb'),
        };
        targetSha256 = await computeDbTargetSha256(targetInput);
      } else if (explicitTargetSha) {
        targetSha256 = explicitTargetSha;
      } else {
        throw new Error('v23_db_session_signal_terminate requires target or target_sha256');
      }
      return buildHostDbSessionSignalApprovalPayload(
        { node_id: nodeId, database_name: database },
        reqNum(inp, 'pid'),
        reqStr(inp, 'signal') as PgSessionSignalKind,
        targetSha256,
      );
    }

    default:
      throw new Error(`Unsupported Stage 7 golden vector id: "${v.id}"`);
  }
}

export async function evaluateGoldenVector(v: GoldenVector): Promise<GoldenEvaluationResult> {
  const payload = await buildPayloadForVector(v);
  const canonical_json = canonicalJsonStringify(payload);
  const sha256_hex = await computeCanonicalSha256Hex(payload);
  if (!sha256_hex) {
    throw new Error(`WebCrypto SHA-256 failed while evaluating golden vector "${v.id}"`);
  }
  return { payload, canonical_json, sha256_hex };
}
