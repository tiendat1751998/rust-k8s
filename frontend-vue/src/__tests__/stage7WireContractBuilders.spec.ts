import { describe, expect, it } from 'vitest';
import { canonicalJsonStringify, computeCanonicalSha256Hex } from '@/api/approvals';
import {
  computeDbTargetSha256,
  DB_ACCESS_MODE,
  REDIS_MUTATE_ACTION,
} from '@/api/dbOps';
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

describe('Stage 7/8 — Canonical 4-Eyes / Step-Up Wire Golden Vector Runner (v01..v12)', () => {
  it('Class 1: Evaluates all 12 canonical builders (v01..v12) with exact payload, compact UTF-8 canonical JSON, and 64-hex SHA-256 parity', async () => {
    const file = await buildSelfContainedGoldenVectors();
    expect(file.schema_version).toBe(1);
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

    // Lock exact Wave 8.3A Rust-generated digests for v11_db_redis_mutate_hset & v12_db_redis_mutate_xadd
    const byId = new Map(file.vectors.map((v) => [v.id, v]));
    expect(byId.get('v11_db_redis_mutate_hset')?.expected_sha256_hex).toBe(
      '54a35c2e468b15e9c1d2a1dc27211b252b30daaf87ca027a27579b4db98a73bf',
    );
    expect(byId.get('v12_db_redis_mutate_xadd')?.expected_sha256_hex).toBe(
      '78a35ed60de70a37b1f4af646296cf9d8b551e25cfbc91120bb4a5a34f3155eb',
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
});

const sharedGoldenFixture = rawGoldenFixture as unknown as GoldenVectorsFile;

describe('Stage 7/8 — Shared Rust-Generated Golden Fixture Parity (v01..v12)', () => {
  it('Class 1: Shared fixture has schema_version === 1 and canonical vector IDs (10 pre-merge / 12 post-merge) with zero silent skips', async () => {
    const selfContained = await buildSelfContainedGoldenVectors();
    const selfContainedById = new Map(selfContained.vectors.map((v) => [v.id, v]));

    expect(sharedGoldenFixture.schema_version).toBe(1);
    expect(sharedGoldenFixture.canonicalization_rules).toEqual({
      object_key_order: 'utf8_lexicographical_recursive',
      whitespace: 'compact_none',
      null_handling: 'preserve_explicit_null_drop_undefined',
      digest: 'sha256_lowercase_hex_64',
    });
    expect(sharedGoldenFixture.vectors.length).toBeGreaterThanOrEqual(10);
    expect(sharedGoldenFixture.vectors.length).toBeLessThanOrEqual(STAGE7_GOLDEN_VECTOR_IDS.length);
    const expectedIds = STAGE7_GOLDEN_VECTOR_IDS.slice(0, sharedGoldenFixture.vectors.length);
    expect(sharedGoldenFixture.vectors.map((v) => v.id)).toEqual([...expectedIds]);

    for (const v of sharedGoldenFixture.vectors) {
      const registered = selfContainedById.get(v.id);
      expect(registered, `missing self-contained golden registration for ${v.id}`).toBeDefined();
      if (v.stage === 'stage8') {
        expect(v.expected_canonical_json).toBe(registered!.expected_canonical_json);
        expect(v.expected_sha256_hex).toBe(registered!.expected_sha256_hex);
      }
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
