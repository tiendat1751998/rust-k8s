variable "aws_region" {
  type        = string
  description = "AWS region for EKS, RDS, S3 WORM, KMS, and observability resources"
  default     = "us-east-1"
}

variable "name_prefix" {
  type        = string
  description = "Naming prefix applied across all provisioned resources"
  default     = "k8sagents-prod"
}

variable "environment" {
  type        = string
  description = "Deployment environment label (e.g. prod, staging)"
  default     = "prod"
}

variable "vpc_cidr" {
  type        = string
  description = "Primary IPv4 CIDR block for the VPC"
  default     = "10.20.0.0/16"
}

variable "single_nat_gateway" {
  type        = bool
  description = "Set true only in non-prod to collapse 3-AZ NAT Gateways into one"
  default     = false
}

variable "eks_oidc_provider_arn" {
  type        = string
  description = "Existing EKS cluster OIDC provider ARN for IRSA trust policies"
}

variable "eks_oidc_issuer_url" {
  type        = string
  description = "Existing EKS cluster OIDC issuer URL (https://oidc.eks.<region>.amazonaws.com/id/...)"
}

variable "eks_allowed_security_group_ids" {
  type        = list(string)
  description = "EKS node/cluster security group IDs allowed to reach RDS PostgreSQL 5432"

  validation {
    condition     = length(var.eks_allowed_security_group_ids) > 0
    error_message = "eks_allowed_security_group_ids must contain at least one EKS security group ID."
  }
}

variable "k8s_namespace" {
  type    = string
  default = "k8sagents"
}

variable "control_plane_sa_name" {
  type    = string
  default = "k8sagents-control-plane"
}

variable "migrator_sa_name" {
  type    = string
  default = "k8sagents-control-plane-migrator"
}

variable "agent_sa_name" {
  type    = string
  default = "k8sagents-agent"
}

variable "runtime_secret_name" {
  type    = string
  default = "k8sagents/runtime"
}

variable "migrator_secret_name" {
  type    = string
  default = "k8sagents/migrator"
}

variable "rds_instance_class" {
  type    = string
  default = "db.m6i.large"
}

variable "rds_allocated_storage_gb" {
  type    = number
  default = 100
}

variable "rds_max_allocated_storage_gb" {
  type    = number
  default = 500
}

variable "rds_backup_retention_period" {
  type    = number
  default = 14
}

variable "enable_rds_proxy" {
  type    = bool
  default = false
}

variable "rds_proxy_secret_arns" {
  type    = list(string)
  default = []
}

variable "backups_retention_days" {
  type    = number
  default = 30
}

variable "audit_siem_retention_days" {
  type    = number
  default = 365
}

variable "pty_recordings_retention_days" {
  type    = number
  default = 365
}

variable "eks_cluster_arns" {
  type        = list(string)
  description = "Optional explicit EKS cluster ARNs for control-plane eks:DescribeCluster"
  default     = []
}

variable "eks_assume_role_arns" {
  type    = list(string)
  default = []
}

variable "waf_rate_limit" {
  type    = number
  default = 2000
}

variable "acm_domain_name" {
  type    = string
  default = ""
}

variable "enable_alb_mtls_trust_store" {
  type    = bool
  default = false
}

variable "alb_mtls_trust_store_arn" {
  type        = string
  description = "Existing ALB mTLS Trust Store ARN when enable_alb_mtls_trust_store = true"
  default     = ""
}

variable "mtls_trust_store_ca_s3_bucket" {
  type    = string
  default = ""
}

variable "mtls_trust_store_ca_s3_key" {
  type    = string
  default = ""
}

variable "log_retention_days" {
  type    = number
  default = 90
}

variable "error_alarm_threshold" {
  type    = number
  default = 10
}

variable "lockout_alarm_threshold" {
  type    = number
  default = 15
}

variable "alarm_sns_topic_arns" {
  type    = list(string)
  default = []
}
