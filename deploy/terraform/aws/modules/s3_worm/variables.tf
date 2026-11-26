variable "name_prefix" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "backups_kms_key_arn" {
  type = string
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

variable "tags" {
  type    = map(string)
  default = {}
}
