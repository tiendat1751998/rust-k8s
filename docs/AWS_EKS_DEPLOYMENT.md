# AWS EKS Production Deployment Runbook (`k8sagents-rust`)

> Step-by-step AWS EKS, Multi-AZ RDS PostgreSQL 16, S3 WORM, KMS, WAFv2, IRSA, and mTLS deployment guide matching [`deploy/terraform/aws/`](../deploy/terraform/aws/), [`deploy/helm/k8sagents-control-plane/`](../deploy/helm/k8sagents-control-plane/), and [`deploy/helm/k8sagents-agent/`](../deploy/helm/k8sagents-agent/). For bare-metal or Docker Compose installs, see [`docs/DEPLOYMENT.md`](DEPLOYMENT.md).

## 1. EKS Multi-AZ Production Architecture

```mermaid
flowchart LR
    UI["Operator Browser"] -->|HTTPS :443| WAF["WAFv2 + UI ALB (mtls=false, idle=300s)"]
    WAF --> CP["control-plane Pods (:8080, nonroot 65532)"]
    AG["k8s-agent (Edge / DaemonSet)"] -->|"mTLS WSS :8443"| NLB["NLB Passthrough (:8443)"]
    NLB --> CP
    CP <-->|":8081 HMAC Mesh"| CP
    CP -->|"PG16 :5432 (verify-full + IAM)"| RDS["Multi-AZ RDS PG16"]
    CP -->|"KMS / SM / S3 WORM"| AWS["Dual CMKs + S3 Object Lock"]
```

- **Zero C Dependencies**: Release binaries use pure-Rust `rustls + ring`, `p256`/`rcgen`/`x509-parser`, `ed25519-dalek`, `flate2` (`rust_backend`), and in-house SigV4 clients (`deny.toml`), with `0` `zstd-sys` in `crates/common` and non-dev `crates/control-plane` (`common::log_archive` pure-Rust RFC 8878 `.zst`, while Linux/`musl` `crates/k8s-agent` keeps `zstd` for backup streaming & type-2 `.zst` rotated fallback).
- **Distroless Nonroot Containers**: Both [`Dockerfile`](../Dockerfile) (`cc-debian12:nonroot`, includes `/etc/ssl/rds/global-bundle.pem`) and [`deploy/docker/Dockerfile.agent`](../deploy/docker/Dockerfile.agent) (`static-debian12:nonroot`) run as `65532:65532` with `--healthcheck` CLI probes and `automountServiceAccountToken: false`.

---

## 2. Provision AWS Infrastructure (`deploy/terraform/aws/`)

The root Terraform stack composes **6 modules**:
- `vpc`: 3-AZ VPC (`public`, `private_app`, `isolated_db`), NAT Gateways, KMS-encrypted Flow Logs, S3 Gateway Endpoint, and PrivateLink Interface Endpoints (`kms`, `secretsmanager`, `sts`, `ecr.api`, `ecr.dkr`, `logs`).
- `kms_secrets`: Two auto-rotating CMKs (`main` for Secrets Manager/RDS/Logs/SIEM/PTY/envelope; `backups` for the S3 backups bucket) plus shell Secrets Manager objects (`k8sagents/runtime`, `k8sagents/migrator` — zero secrets in Terraform state).
- `rds`: Multi-AZ PostgreSQL 16 (`rds.force_ssl = 1`, `iam_database_authentication_enabled = true`, `deletion_protection = true`, 14-day backups, zero-egress SG allowing TCP `5432` strictly from `eks_allowed_security_group_ids`, optional TLS-required RDS Proxy).
- `s3_worm`: Three private S3 Object Lock (`COMPLIANCE`) buckets (`backups`, `audit_siem`, `pty_recordings`) enforcing KMS SSE and `aws:SecureTransport = true`.
- `eks_alb_waf`: Three least-privilege IRSA roles (`control-plane`, `migrator`, `agent`), Regional WAFv2 WebACL (`Common`, `KnownBadInputs`, `SQLi`, IP rate limit), optional ACM cert, and optional ALB mTLS Trust Store.
- `observability`: KMS-encrypted CloudWatch Log Group (`/aws/eks/<prefix>/control-plane`) plus metric filters/alarms for `ERROR` spikes and `RATE_LIMITED` / `account_locked`.

```bash
cd deploy/terraform/aws
cp terraform.tfvars.example terraform.tfvars
# Populate eks_oidc_provider_arn, eks_oidc_issuer_url, eks_allowed_security_group_ids, acm_domain_name
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

Create private ECR repositories (immutable tags + scan-on-push) and build/push images (or trigger `.github/workflows/release.yml` on tag `v*` for multi-arch ECR push, CycloneDX SBOM, Trivy gate, and Cosign signing):

```bash
aws ecr create-repository --repository-name k8sagents-control-plane --image-tag-mutability IMMUTABLE --image-scanning-configuration scanOnPush=true
aws ecr create-repository --repository-name k8sagents-agent --image-tag-mutability IMMUTABLE --image-scanning-configuration scanOnPush=true
```

---

## 3. RDS `global-bundle.pem`, IAM DB Roles & Secrets Manager Overlay

1. **TLS CA Bundle**: `Dockerfile` downloads and SHA-256 verifies `/etc/ssl/rds/global-bundle.pem`. Setting `RDS_CA_BUNDLE_PATH=/etc/ssl/rds/global-bundle.pem` enforces `PgSslMode::VerifyFull`.
2. **PostgreSQL 16 Roles**: Connect once to `rds_endpoint` as master user (`manage_master_user_password = true`) and create least-privilege roles (`app_user` `NOBYPASSRLS`, `k8sagents_migrator` DDL owner) plus IAM mapping:
   ```sql
   CREATE ROLE k8sagents_migrator WITH LOGIN PASSWORD '<MIGRATOR_BOOTSTRAP_PW>' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
   CREATE DATABASE k8sagents OWNER k8sagents_migrator;
   CREATE ROLE app_user WITH LOGIN PASSWORD '<APP_USER_BOOTSTRAP_PW>' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
   GRANT CONNECT ON DATABASE k8sagents TO app_user;
   GRANT USAGE ON SCHEMA public TO app_user;
   GRANT rds_iam TO app_user, k8sagents_migrator;
   ```
3. **Out-of-Band Secrets Manager Overlay**: On boot, `SECRETS_MANAGER_SECRET_ID` fetches JSON and overlays ONLY the **6-key** `ALLOWED_SECRET_OVERLAY_KEYS` allowlist (`crates/control-plane/src/aws/secrets_manager.rs:33-40`):
   - `JWT_SIGNING_KEY_PEM` (Ed25519 PKCS#8 PEM), `JWT_SECRET`, `DATABASE_URL`, `INTERNAL_MESH_SHARED_SECRET`, `MASTER_ENCRYPTION_KEY`, `METRICS_SCRAPE_TOKEN`.
   ```bash
   aws secretsmanager put-secret-value --secret-id k8sagents/runtime --secret-string '{
     "DATABASE_URL": "postgres://app_user@<RDS_ENDPOINT>:5432/k8sagents?sslmode=verify-full",
     "JWT_SIGNING_KEY_PEM": "<ED25519_PKCS8_PEM>",
     "INTERNAL_MESH_SHARED_SECRET": "<64_HEX_SECRET>",
     "METRICS_SCRAPE_TOKEN": "<64_HEX_TOKEN>"
   }'
   aws secretsmanager put-secret-value --secret-id k8sagents/migrator --secret-string '{
     "MIGRATOR_DATABASE_URL": "postgres://k8sagents_migrator@<RDS_ENDPOINT>:5432/k8sagents?sslmode=verify-full"
   }'
   ```
   When `RDS_AUTH_MODE=iam`, `control-plane` signs `900s` `rds-db:connect` tokens every `10m` via IRSA (`--migrate-only` jobs do the same using `migrator` IRSA). Note that `--migrate-only` (`MigratorCliConfig` `:18-27` and `parse_migrator_cli` `:59-78` in `crates/control-plane/src/config/migrator_cli.rs`) reads `MIGRATOR_DATABASE_URL` strictly from pod environment / the `k8sagents-control-plane-migrator` K8s Secret (populated externally or via External Secrets Operator from `k8sagents/migrator`) — NOT via `SECRETS_MANAGER_SECRET_ID` overlay. Also populate `k8sagents-control-plane-runtime` (placeholder/fallback or `METRICS_SCRAPE_TOKEN` if not in SM) via K8s Secret or ESO.

---

## 4. Deploy `k8sagents-control-plane` & `k8sagents-agent` via Helm

### 4.1 Generate Agent CA & Direct `:8443` Server Cert Secrets

```bash
kubectl create namespace k8sagents
# Generate offline ECDSA P-256 Agent CA (ca.crt + ca.key)
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 1825 -subj "/CN=k8sagents-agent-ca" -out ca.crt
# Control-plane receives ca.crt + ca.key; edge DaemonSet receives ONLY ca.crt
kubectl -n k8sagents create secret generic k8sagents-agent-ca --from-file=ca.crt --from-file=ca.key
kubectl -n k8sagents create secret generic k8sagents-agent-ca-public --from-file=ca.crt
# Dedicated :8443 NLB direct mTLS server cert signed by your public/internal server PKI
kubectl -n k8sagents create secret tls k8sagents-agent-mtls-server --cert=server.crt --key=server.key
```

### 4.2 Install / Upgrade Control-Plane (`deploy/helm/k8sagents-control-plane/`)

Review `values-prod.yaml` (set ECR repo/tag/digest, `serviceAccount.roleArn`, `migratorServiceAccount.roleArn`, `config.kmsKeyId`, `config.publicControlPlaneUrl`, `ingress.certificateArn`, `ingress.wafv2AclArn`, `networkPolicy.ingressFromCidrs`, `networkPolicy.postgresCidrs`, `config.trustedProxyCidrs`, `config.terminalRecordingsS3Uri`, and `config.auditSiemS3Uri`):
- **Pre-Install / Pre-Upgrade Hook Sequence**: `ServiceAccount` + `-migrator` `NetworkPolicy` run at `hook-weight: "-10"` before `migration-job` (`--migrate-only`, `hook-weight: "-5"`), applying `0001..0013` (`30` logical PG16 tables, `21` `FORCE`-RLS tables) and upcoming partitions (incl. `otel_spans` under `OTEL_SPAN_RETENTION_DAYS=7`) cleanly before pods start.
- **Partition CronJob**: Runs `control-plane --migrate-only` daily at `15 2 * * *` to pre-create future partitions and `DROP TABLE` expired ones.
- **Cluster Mesh, WS Fencing & Drain**: `HA_MODE=cluster` enables headless Service `:8081`, `REPLICA_ADVERTISE_URL=http://$(POD_IP):8081`, `NetworkPolicy` pod-to-pod `:8081`, `POST /internal/ws/terminate` fan-out across active and draining peers (`503` fail-closed if unreachable), `15s` WS DB fencing + `30s` agent tunnel CRL fencing, `DRAIN_READY_GRACE_SECS=25`, and `DRAIN_TUNNEL_STAGGER_SECS=5` alongside ALB `idle_timeout.timeout_seconds=300` and `deregistration_delay=30s`.
- **UI ALB vs Agent mTLS**: Keep `ingress.mtls.enabled=false` on the UI ALB (`AGENT_MTLS_PROXY_HEADER_MODE=off` fail-closed default) so browsers are unaffected; agents terminate mTLS directly on `:8443` NLB (`agentMtls.directListener.enabled=true`). (If terminating mTLS at a dedicated agent-only ALB, set `agentMtls.proxyHeaderMode=amzn_leaf` + `trustedProxyCidrs`.)

```bash
helm upgrade --install k8sagents-control-plane ./deploy/helm/k8sagents-control-plane \
  --namespace k8sagents -f ./deploy/helm/k8sagents-control-plane/values-prod.yaml
```

### 4.3 Install Agent DaemonSet (`deploy/helm/k8sagents-agent/`)

1. Mint a `15m` single-use enrollment token (`k8se_<workspace_uuid>_<64_hex>`) as workspace `admin` with bound Step-Up `host.enroll_token`:
   ```bash
   ENROLL_RES=$(curl -fsS -X POST "https://console.k8sagents.example.com/api/v1/hosts/enroll-tokens" \
     -H "Authorization: Bearer $ACCESS_JWT" -H "X-Workspace-Id: $WORKSPACE_ID" \
     -H "X-Step-Up-Token: $STEP_UP_TOKEN" -H "Content-Type: application/json" -d '{}')
   ENROLL_TOK=$(printf '%s' "$ENROLL_RES" | jq -r '.data.token')
   kubectl -n k8sagents create secret generic k8sagents-agent-credentials \
     --from-literal=AGENT_ENROLL_TOKEN="$ENROLL_TOK"
   ```
2. Install the Restricted PSS DaemonSet (`65532:65532`, `exec` `k8s-agent --healthcheck` probes, `agent-ca-public` mounting only `items: [ca.crt]`, `networkPolicy.controlPlaneCidrs` fail-closed). Because `:8443` (`WebPkiClientVerifier`) always requires a client certificate at the TLS handshake, initial `k8se_` enrollment (`POST /api/v1/agents/enroll`) MUST bootstrap over `:443` (`CONTROL_PLANE_URL=wss://console.k8sagents.example.com/api/v1/agents/tunnel`, with non-symlink `persistence.type=hostPath` on pre-chowned `65532:65532` `0700` `/var/lib/k8s-agent/certs` so atomic `staging/` and `backup/` commit directories persist safely) before switching `CONTROL_PLANE_URL` to `:8443` (`agent-mtls.k8sagents.example.com:8443`):
   ```bash
   # Step A: Initial k8se_ bootstrap via :443 ALB to write client.crt + client.key
   helm upgrade --install k8sagents-agent ./deploy/helm/k8sagents-agent \
     --namespace k8sagents \
     --set image.repository="<AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/k8sagents-agent" \
     --set serviceAccount.roleArn="arn:aws:iam::<AWS_ACCOUNT_ID>:role/k8sagents-prod-agent" \
     --set secrets.agentCaSecretName="k8sagents-agent-ca-public" \
     --set persistence.type="hostPath" \
     --set config.controlPlaneUrl="wss://console.k8sagents.example.com/api/v1/agents/tunnel"
   # Step B: Once client.crt/client.key are persisted, switch to direct :8443 NLB mTLS
   helm upgrade k8sagents-agent ./deploy/helm/k8sagents-agent --reuse-values \
     --namespace k8sagents \
     --set config.controlPlaneUrl="wss://agent-mtls.k8sagents.example.com:8443/api/v1/agents/tunnel"
   ```
   Enrolled agents commit bundles atomically (`staging/READY -> backup/READY -> staging/COMMITTING`), renew leaf certs at `AGENT_MTLS_RENEW_RATIO_PCT=50`% TTL (`POST /api/v1/agents/renew`), and respect `AGENT_{EXEC_IDLE_TIMEOUT_SECS,PTY_MAX_DURATION_SECS,S3_PART_SIZE_BYTES}`; revoked nodes (`POST /api/v1/hosts/{id}/revoke-cert` with Step-Up `host.revoke_cert`) are rejected via PG `node_certificates` CRL and fenced over `:8081` + `30s` DB fencing.

---

## 5. OIDC SSO, 4-Eyes, PTY S3 Recording, SIEM & Observability

- **OIDC SSO & Pre-Workspace Lockout**: Set `PUBLIC_CONTROL_PLANE_URL` and `OIDC_PROVIDERS_JSON` (`slug`, `display_name`, `issuer_url`, `client_id`, `client_secret`, optional `auto_provision_workspace_id`, `allow_email_linking: false`). Register redirect URI `<PUBLIC_CONTROL_PLANE_URL>/api/v1/auth/oidc/<slug>/callback`. Tier-2 `AUTH_LOCKOUT_THRESHOLD=5` / `AUTH_LOCKOUT_DURATION_SECS=900` (`config/auth.rs`) and `AUTH_OIDC_*` / `TERMINAL_MAX_DURATION_SECS=1800` (`config/ops.rs`) govern cluster-wide bounds while 12 Tier-3 settings in `workspaces.settings` require Step-Up (`settings.security_downgrade`) + 4-Eyes on security downgrades.
- **4-Eyes Governance**: Set `APP_REQUIRE_FOUR_EYES_DEFAULT=true` (`values-prod.yaml`). Operators submit requests (`POST /api/v1/approvals`), a distinct reviewer approves (`POST /api/v1/approvals/{id}/approve`), and execution passes `X-Approval-Request-Id`.
- **PTY S3 Recordings & Audit SIEM**: Set `config.terminalRecordingsS3Uri=s3://<PTY_BUCKET>/recordings` (`asciinema v2` `.cast.gz.enc`) and `config.auditSiemS3Uri=s3://<SIEM_BUCKET>/siem` (`AUDIT_CHAIN_HMAC_KEY` optional; `audit_chain_state.siem_last_seq` persists watermarks; `automation/audit_siem.rs` enforces S3 Object Lock `COMPLIANCE` retention using each workspace's resolved Tier-3 `audit_retention_days`). Both enforce KMS + S3 Object Lock `COMPLIANCE`.
- **Telemetry, Logs, Cert Radar & OTel Traces**: `LOG_FORMAT=json` feeds CloudWatch Log Metric Alarms; `serviceMonitor.enabled=true` scrapes `/metrics` using `METRICS_SCRAPE_TOKEN` Bearer auth; `OTEL_EXPORTER_OTLP_ENDPOINT` exports OTLP/HTTP JSON traces (`ALLOW_PRIVATE_OTEL_CIDRS` for in-cluster collectors) alongside local PG16 `otel_spans` (`OTEL_SPAN_RETENTION_DAYS=7`); `LOG_ARCHIVE_S3_URI` pins `log_archives` S3 Cold Archive queries (`<= 16 MiB` inflate cap, `S3_AUDITOR_*` read-only role); and Cert Expiry Radar (`CERT_RADAR_INTERVAL_SECS=3600`, `CERT_RADAR_WARN_DAYS=30`, `CERT_RADAR_CRIT_DAYS=7`) probes `cert_radar_endpoints`, `node_certificates`, and encrypted cluster PEMs under `LOCK_CERT_RADAR`.

---

## 6. Rollback & Disaster Recovery

- **Application Rollback**: `helm rollback k8sagents-control-plane <REV> -n k8sagents` (schema migrations are forward-compatible; verify release notes before reverting across DDL shifts).
- **Zero-Downtime Key & Token Rotation**: Add new keys to `JWT_VERIFYING_KEYS_JSON` (`JWT_SIGNING_KID`) and `ENCRYPTION_KEYRING_JSON` (`ENCRYPTION_ACTIVE_KEY_VERSION`) before retiring old keys. For zero-downtime `k8sa_` agent bearer rotation and workspace API-key rotation, use `POST /api/v1/hosts/{id}/rotate-token` (`AGENT_TOKEN_FILE` `0600` atomic swap on the edge node) and `POST /api/v1/auth/api-keys/{id}/rotate` (`60..=86400s` dual-hash grace window).
- **RDS & Offline X25519 Recovery**: Restore Multi-AZ RDS via automated snapshot/PITR; decrypt S3 WORM backups only from an offline admin workstation using the air-gapped `X25519` private key (`POST /api/v1/backups/runs/{id}/restore` + Step-Up TOTP).
- **Compromised Agent**: Run `POST /api/v1/hosts/{id}/revoke-cert` (immediate tunnel cut + PG CRL entry) or `POST /api/v1/hosts/{id}/revoke-prev-token` (terminates any active `k8sa_` grace-window previous token immediately) and wipe/re-enroll with a fresh `k8se_` token.
