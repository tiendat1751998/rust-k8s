output "endpoint" {
  value = aws_db_instance.main.endpoint
}

output "address" {
  value = aws_db_instance.main.address
}

output "port" {
  value = aws_db_instance.main.port
}

output "resource_id" {
  value = aws_db_instance.main.resource_id
}

output "security_group_id" {
  value = aws_security_group.rds.id
}

output "proxy_endpoint" {
  value = var.enable_rds_proxy ? aws_db_proxy.main[0].endpoint : null
}
