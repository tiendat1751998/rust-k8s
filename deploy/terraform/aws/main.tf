locals {
  common_tags = {
    Project     = "k8sagents-rust"
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

module "kms_secrets" {
  source = "./modules/kms_secrets"

  name_prefix          = var.name_prefix
  runtime_secret_name  = var.runtime_secret_name
  migrator_secret_name = var.migrator_secret_name
  tags                 = local.common_tags
}

module "vpc" {
  source = "./modules/vpc"

  name_prefix             = var.name_prefix
  vpc_cidr                = var.vpc_cidr
  single_nat_gateway      = var.single_nat_gateway
  kms_key_arn             = module.kms_secrets.kms_key_arn
  flow_log_retention_days = var.log_retention_days
  tags                    = local.common_tags
}

module "rds" {
  source = "./modules/rds"

  name_prefix                = var.name_prefix
  vpc_id                     = module.vpc.vpc_id
  db_subnet_ids              = module.vpc.isolated_db_subnet_ids
  allowed_security_group_ids = var.eks_allowed_security_group_ids
  kms_key_arn                = module.kms_secrets.kms_key_arn
  instance_class             = var.rds_instance_class
  allocated_storage_gb       = var.rds_allocated_storage_gb
  max_allocated_storage_gb   = var.rds_max_allocated_storage_gb
  backup_retention_period    = var.rds_backup_retention_period
  enable_rds_proxy           = var.enable_rds_proxy
  proxy_secret_arns          = var.rds_proxy_secret_arns
  tags                       = local.common_tags
}

module "s3_worm" {
  source = "./modules/s3_worm"

  name_prefix                   = var.name_prefix
  kms_key_arn                   = module.kms_secrets.kms_key_arn
  backups_kms_key_arn           = module.kms_secrets.backups_kms_key_arn
  backups_retention_days        = var.backups_retention_days
  audit_siem_retention_days     = var.audit_siem_retention_days
  pty_recordings_retention_days = var.pty_recordings_retention_days
  tags                          = local.common_tags
}

module "eks_alb_waf" {
  source = "./modules/eks_alb_waf"

  name_prefix                   = var.name_prefix
  eks_oidc_provider_arn         = var.eks_oidc_provider_arn
  eks_oidc_issuer_url           = var.eks_oidc_issuer_url
  k8s_namespace                 = var.k8s_namespace
  control_plane_sa_name         = var.control_plane_sa_name
  migrator_sa_name              = var.migrator_sa_name
  agent_sa_name                 = var.agent_sa_name
  kms_key_arn                   = module.kms_secrets.kms_key_arn
  backups_kms_key_arn           = module.kms_secrets.backups_kms_key_arn
  runtime_secret_arn            = module.kms_secrets.runtime_secret_arn
  migrator_secret_arn           = module.kms_secrets.migrator_secret_arn
  rds_resource_id               = module.rds.resource_id
  backups_bucket_arn            = module.s3_worm.backups_bucket_arn
  audit_siem_bucket_arn         = module.s3_worm.audit_siem_bucket_arn
  pty_recordings_bucket_arn     = module.s3_worm.pty_recordings_bucket_arn
  eks_cluster_arns              = var.eks_cluster_arns
  eks_assume_role_arns          = var.eks_assume_role_arns
  waf_rate_limit                = var.waf_rate_limit
  acm_domain_name               = var.acm_domain_name
  enable_alb_mtls_trust_store   = var.enable_alb_mtls_trust_store
  alb_mtls_trust_store_arn      = var.alb_mtls_trust_store_arn
  mtls_trust_store_ca_s3_bucket = var.mtls_trust_store_ca_s3_bucket
  mtls_trust_store_ca_s3_key    = var.mtls_trust_store_ca_s3_key
  tags                          = local.common_tags
}

module "observability" {
  source = "./modules/observability"

  name_prefix             = var.name_prefix
  kms_key_arn             = module.kms_secrets.kms_key_arn
  log_retention_days      = var.log_retention_days
  error_alarm_threshold   = var.error_alarm_threshold
  lockout_alarm_threshold = var.lockout_alarm_threshold
  alarm_sns_topic_arns    = var.alarm_sns_topic_arns
  tags                    = local.common_tags
}
