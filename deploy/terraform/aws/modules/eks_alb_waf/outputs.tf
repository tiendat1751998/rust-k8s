output "control_plane_role_arn" {
  value = aws_iam_role.control_plane.arn
}

output "migrator_role_arn" {
  value = aws_iam_role.migrator.arn
}

output "agent_role_arn" {
  value = aws_iam_role.agent.arn
}

output "wafv2_web_acl_arn" {
  value = aws_wafv2_web_acl.alb.arn
}

output "acm_certificate_arn" {
  value = var.acm_domain_name != "" ? aws_acm_certificate.alb[0].arn : null
}

output "alb_trust_store_arn" {
  value = var.enable_alb_mtls_trust_store ? (var.alb_mtls_trust_store_arn != "" ? var.alb_mtls_trust_store_arn : aws_lb_trust_store.agent_mtls[0].arn) : null
}
