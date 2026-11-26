variable "name_prefix" {
  type        = string
  description = "Resource naming prefix"
}

variable "vpc_cidr" {
  type        = string
  description = "Primary IPv4 CIDR block for the VPC"
  default     = "10.20.0.0/16"
}

variable "single_nat_gateway" {
  type        = bool
  description = "Use a single NAT Gateway (cost saving) instead of 3-AZ NAT Gateways"
  default     = false
}

variable "kms_key_arn" {
  type        = string
  description = "KMS CMK ARN encrypting VPC Flow Logs"
}

variable "flow_log_retention_days" {
  type        = number
  description = "CloudWatch Logs retention days for VPC Flow Logs"
  default     = 90
}

variable "tags" {
  type        = map(string)
  description = "Common AWS resource tags"
  default     = {}
}
