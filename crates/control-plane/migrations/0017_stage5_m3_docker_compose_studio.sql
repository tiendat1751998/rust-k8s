-- 0017: Stage 5 M3 Docker Compose YAML Studio extensions on `docker_stacks` (preserves 37 tables / 28 FORCE-RLS)
SET LOCAL lock_timeout = '5s';

ALTER TABLE docker_stacks
  ADD COLUMN stack_kind         TEXT NOT NULL DEFAULT 'structured'
    CHECK (stack_kind IN ('structured', 'compose_yaml')),
  ADD COLUMN env_enc            BYTEA,
  ADD COLUMN env_key_version    SMALLINT NOT NULL DEFAULT 1,
  ADD COLUMN env_keys           TEXT[] NOT NULL DEFAULT '{}',
  ADD COLUMN last_deploy_log    TEXT
    CHECK (last_deploy_log IS NULL OR octet_length(last_deploy_log) <= 262144),
  ADD COLUMN last_deploy_status TEXT
    CHECK (last_deploy_status IS NULL OR last_deploy_status IN ('running', 'succeeded', 'failed')),
  ADD COLUMN last_deployed_at   TIMESTAMPTZ,
  ADD CONSTRAINT docker_stacks_env_consistency_chk
    CHECK ((env_enc IS NULL AND cardinality(env_keys) = 0) OR env_enc IS NOT NULL),
  DROP CONSTRAINT IF EXISTS docker_stacks_services_count_check,
  ADD CONSTRAINT docker_stacks_services_count_check CHECK (services_count BETWEEN 0 AND 64);
