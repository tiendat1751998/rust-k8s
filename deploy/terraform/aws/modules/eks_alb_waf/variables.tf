variable "name_prefix" {
  type = string
}

variable "eks_oidc_provider_arn" {
  type = string
}

variable "eks_oidc_issuer_url" {
  type = string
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

variable "kms_key_arn" {
  type = string
}

variable "backups_kms_key_arn" {
  type = string
}

variable "runtime_secret_arn" {
  type = string
}

variable "migrator_secret_arn" {
  type = string
}

variable "rds_resource_id" {
  type = string
}

variable "backups_bucket_arn" {
  type = string
}

variable "audit_siem_bucket_arn" {
  type = string
}

variable "pty_recordings_bucket_arn" {
  type = string
}

variable "eks_cluster_arns" {
  type        = list(string)
  description = "Explicit EKS cluster ARNs permitted for eks:DescribeCluster (zero wildcard)"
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

variable "tags" {
  type    = map(string)
  default = {}
}
