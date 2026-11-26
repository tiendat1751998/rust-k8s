variable "name_prefix" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "db_subnet_ids" {
  type = list(string)
}

variable "allowed_security_group_ids" {
  type        = list(string)
  description = "EKS security group IDs permitted to connect on TCP 5432"

  validation {
    condition     = length(var.allowed_security_group_ids) > 0
    error_message = "allowed_security_group_ids must contain at least one EKS security group ID."
  }
}

variable "kms_key_arn" {
  type = string
}

variable "engine_version" {
  type    = string
  default = "16.4"
}

variable "instance_class" {
  type    = string
  default = "db.m6i.large"
}

variable "allocated_storage_gb" {
  type    = number
  default = 100
}

variable "max_allocated_storage_gb" {
  type    = number
  default = 500
}

variable "db_name" {
  type    = string
  default = "k8sagents"
}

variable "master_username" {
  type    = string
  default = "postgres"
}

variable "backup_retention_period" {
  type    = number
  default = 14
}

variable "enable_rds_proxy" {
  type    = bool
  default = false
}

variable "proxy_secret_arns" {
  type        = list(string)
  description = "Secrets Manager ARNs registered with optional RDS Proxy IAM auth"
  default     = []
}

variable "tags" {
  type    = map(string)
  default = {}
}
