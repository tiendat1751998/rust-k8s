output "kms_key_arn" {
  value = aws_kms_key.main.arn
}

output "kms_key_id" {
  value = aws_kms_key.main.key_id
}

output "kms_alias_name" {
  value = aws_kms_alias.main.name
}

output "backups_kms_key_arn" {
  value = aws_kms_key.backups.arn
}

output "backups_kms_key_id" {
  value = aws_kms_key.backups.key_id
}

output "backups_kms_alias_name" {
  value = aws_kms_alias.backups.name
}

output "runtime_secret_arn" {
  value = aws_secretsmanager_secret.runtime.arn
}

output "runtime_secret_name" {
  value = aws_secretsmanager_secret.runtime.name
}

output "migrator_secret_arn" {
  value = aws_secretsmanager_secret.migrator.arn
}

output "migrator_secret_name" {
  value = aws_secretsmanager_secret.migrator.name
}
