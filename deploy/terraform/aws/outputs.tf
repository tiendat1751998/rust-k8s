output "vpc_id" {
  value = module.vpc.vpc_id
}

output "private_app_subnet_ids" {
  value = module.vpc.private_app_subnet_ids
}

output "isolated_db_subnet_ids" {
  value = module.vpc.isolated_db_subnet_ids
}

output "kms_key_arn" {
  value = module.kms_secrets.kms_key_arn
}

output "kms_alias_name" {
  value = module.kms_secrets.kms_alias_name
}

output "backups_kms_key_arn" {
  value = module.kms_secrets.backups_kms_key_arn
}

output "backups_kms_alias_name" {
  value = module.kms_secrets.backups_kms_alias_name
}

output "runtime_secret_arn" {
  value = module.kms_secrets.runtime_secret_arn
}

output "migrator_secret_arn" {
  value = module.kms_secrets.migrator_secret_arn
}

output "rds_endpoint" {
  value = module.rds.endpoint
}

output "rds_resource_id" {
  value = module.rds.resource_id
}

output "rds_proxy_endpoint" {
  value = module.rds.proxy_endpoint
}

output "backups_bucket_id" {
  value = module.s3_worm.backups_bucket_id
}

output "audit_siem_bucket_id" {
  value = module.s3_worm.audit_siem_bucket_id
}

output "pty_recordings_bucket_id" {
  value = module.s3_worm.pty_recordings_bucket_id
}

output "control_plane_irsa_role_arn" {
  value = module.eks_alb_waf.control_plane_role_arn
}

output "migrator_irsa_role_arn" {
  value = module.eks_alb_waf.migrator_role_arn
}

output "agent_irsa_role_arn" {
  value = module.eks_alb_waf.agent_role_arn
}

output "wafv2_web_acl_arn" {
  value = module.eks_alb_waf.wafv2_web_acl_arn
}

output "acm_certificate_arn" {
  value = module.eks_alb_waf.acm_certificate_arn
}

output "alb_trust_store_arn" {
  value = module.eks_alb_waf.alb_trust_store_arn
}

output "control_plane_log_group_name" {
  value = module.observability.control_plane_log_group_name
}
