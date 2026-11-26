variable "name_prefix" {
  type        = string
  description = "Resource naming prefix"
}

variable "runtime_secret_name" {
  type        = string
  description = "Secrets Manager name for control-plane runtime overlay"
  default     = "k8sagents/runtime"
}

variable "migrator_secret_name" {
  type        = string
  description = "Secrets Manager name for isolated migrator job"
  default     = "k8sagents/migrator"
}

variable "tags" {
  type        = map(string)
  description = "Common AWS resource tags"
  default     = {}
}
