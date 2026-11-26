resource "aws_wafv2_web_acl" "alb" {
  name        = "${var.name_prefix}-alb-waf"
  description = "Regional WAFv2 protection for k8sagents-rust ALB"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 10
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-common-rules"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 30
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-sqli-rules"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "RateLimitPerIP"
    priority = 40
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = var.waf_rate_limit
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-ip-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.name_prefix}-alb-waf"
    sampled_requests_enabled   = true
  }

  tags = var.tags
}

resource "aws_acm_certificate" "alb" {
  count             = var.acm_domain_name != "" ? 1 : 0
  domain_name       = var.acm_domain_name
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-alb-cert" })
}

resource "terraform_data" "alb_mtls_guard" {
  input = {
    enable_alb_mtls_trust_store = var.enable_alb_mtls_trust_store
    alb_mtls_trust_store_arn    = var.alb_mtls_trust_store_arn
  }

  lifecycle {
    precondition {
      condition     = !var.enable_alb_mtls_trust_store || var.alb_mtls_trust_store_arn != "" || (var.mtls_trust_store_ca_s3_bucket != "" && var.mtls_trust_store_ca_s3_key != "")
      error_message = "enable_alb_mtls_trust_store = true requires non-empty alb_mtls_trust_store_arn (or mtls_trust_store_ca_s3_bucket and mtls_trust_store_ca_s3_key)."
    }
  }
}

resource "aws_lb_trust_store" "agent_mtls" {
  count                            = var.enable_alb_mtls_trust_store && var.alb_mtls_trust_store_arn == "" ? 1 : 0
  name                             = "${var.name_prefix}-agent-mtls"
  ca_certificates_bundle_s3_bucket = var.mtls_trust_store_ca_s3_bucket
  ca_certificates_bundle_s3_key    = var.mtls_trust_store_ca_s3_key
  tags                             = var.tags
}
