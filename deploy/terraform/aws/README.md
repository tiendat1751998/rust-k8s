# `k8sagents-rust` AWS Production Terraform Stack

Modular AWS infrastructure for running `k8sagents-rust` on Amazon EKS with RDS PostgreSQL 16 (Multi-AZ + IAM auth + forced TLS), KMS envelope encryption, Secrets Manager overlays, S3 Object Lock (COMPLIANCE WORM), Regional WAFv2, IRSA, and CloudWatch Log Metric Alarms.

## Modules

- `modules/vpc`: 3-AZ VPC (`public`, `private_app`, `isolated_db`), NAT Gateways, KMS-encrypted VPC Flow Logs, S3 Gateway Endpoint, and PrivateLink Interface Endpoints (`kms`, `secretsmanager`, `sts`, `ecr.api`, `ecr.dkr`, `logs`).
- `modules/kms_secrets`: Two auto-rotating KMS CMKs — `control-plane` CMK (Secrets Manager, RDS, CloudWatch Logs, SIEM/PTY S3, envelope encryption) and dedicated `backups` CMK (S3 backups bucket only) — plus Secrets Manager shells (`k8sagents/runtime`, `k8sagents/migrator`; zero secret values in state).
- `modules/rds`: Multi-AZ RDS PostgreSQL 16 (`rds.force_ssl = 1`, `iam_database_authentication_enabled = true`, `deletion_protection = true`, 14-day backups, `manage_master_user_password = true`, TCP `5432` restricted strictly to EKS SGs, zero egress) + optional TLS-required RDS Proxy.
- `modules/s3_worm`: Private S3 Object Lock (`COMPLIANCE`) buckets for `backups`, `audit_siem`, and `pty_recordings` with KMS SSE, TLS-only bucket policies, public access block, and lifecycle rules.
- `modules/eks_alb_waf`: Least-privilege IRSA roles (`control-plane`, `migrator`, `k8s-agent`), Regional WAFv2 WebACL (`Common`, `KnownBadInputs`, `SQLi`, IP rate limit), optional ACM certificate, and optional ALB mTLS Trust Store.
- `modules/observability`: KMS-encrypted CloudWatch Log Group + JSON metric filters/alarms for `ERROR` spikes and `RATE_LIMITED` / `account_locked` events.

## Post-Apply Prerequisites

1. **PostgreSQL 16 IAM Database Roles**: Connect once to RDS as the master user and run:
   ```sql
   -- After creating k8sagents_migrator & app_user per docs/DEPLOYMENT.md Step 1:
   GRANT rds_iam TO app_user, k8sagents_migrator;
   ```
2. **Amazon ECR Repositories (Out-of-Band)**: Create private ECR repositories with immutable image tags and scan-on-push before triggering `.github/workflows/release.yml`:
   ```bash
   aws ecr create-repository --repository-name k8sagents-control-plane --image-tag-mutability IMMUTABLE --image-scanning-configuration scanOnPush=true
   aws ecr create-repository --repository-name k8sagents-agent --image-tag-mutability IMMUTABLE --image-scanning-configuration scanOnPush=true
   ```
3. **Out-of-Band Secrets Manager Overlay**: Populate `k8sagents/runtime` (`DATABASE_URL`, `JWT_SECRET` or `JWT_SIGNING_KEY_PEM`, `INTERNAL_MESH_SHARED_SECRET`, `METRICS_SCRAPE_TOKEN`) and `k8sagents/migrator` (`MIGRATOR_DATABASE_URL`) outside Terraform so sensitive credentials never enter Terraform state.
