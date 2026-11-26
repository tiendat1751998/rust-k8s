# `k8sagents-rust` AWS Production Terraform Stack

Modular AWS infrastructure for running `k8sagents-rust` on Amazon EKS with RDS PostgreSQL 16 (Multi-AZ + IAM auth + forced TLS), KMS envelope encryption, Secrets Manager overlays, S3 Object Lock (COMPLIANCE WORM), Regional WAFv2, IRSA, and CloudWatch Log Metric Alarms.

## Modules

- `modules/vpc`: 3-AZ VPC (`public`, `private_app`, `isolated_db`), NAT Gateways, KMS-encrypted VPC Flow Logs, S3 Gateway Endpoint, and PrivateLink Interface Endpoints (`kms`, `secretsmanager`, `sts`, `ecr.api`, `ecr.dkr`, `logs`).
- `modules/kms_secrets`: Auto-rotating KMS CMK + Secrets Manager shells (`k8sagents/runtime` and `k8sagents/migrator` — zero secret values stored in Terraform state).
- `modules/rds`: Multi-AZ RDS PostgreSQL 16 (`rds.force_ssl = 1`, `iam_database_authentication_enabled = true`, `deletion_protection = true`, 14-day backups, `manage_master_user_password = true`, TCP `5432` restricted strictly to EKS SGs) + optional TLS-required RDS Proxy.
- `modules/s3_worm`: Private S3 Object Lock (`COMPLIANCE`) buckets for `backups`, `audit_siem`, and `pty_recordings` with KMS SSE, TLS-only bucket policies, public access block, and lifecycle rules.
- `modules/eks_alb_waf`: Least-privilege IRSA roles (`control-plane`, `migrator`, `k8s-agent`), Regional WAFv2 WebACL (`Common`, `KnownBadInputs`, `SQLi`, IP rate limit), optional ACM certificate, and optional ALB mTLS Trust Store.
- `modules/observability`: KMS-encrypted CloudWatch Log Group + JSON metric filters/alarms for `ERROR` spikes and `RATE_LIMITED` / `account_locked` events.

## Usage

```bash
cd deploy/terraform/aws
cp terraform.tfvars.example terraform.tfvars
# Fill in EKS OIDC provider, node security groups, and domain values
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

### Out-of-Band Secret Provisioning

Populate `k8sagents/runtime` (`DATABASE_URL`, `JWT_SECRET` or `JWT_SIGNING_KEY_PEM`, `INTERNAL_MESH_SHARED_SECRET`) and `k8sagents/migrator` (`MIGRATOR_DATABASE_URL`) via AWS CLI or console after `terraform apply` so sensitive credentials never enter Terraform state.
