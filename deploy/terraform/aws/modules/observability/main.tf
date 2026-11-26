resource "aws_cloudwatch_log_group" "control_plane" {
  name              = "/aws/eks/${var.name_prefix}/control-plane"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_metric_filter" "control_plane_errors" {
  name           = "${var.name_prefix}-control-plane-errors"
  log_group_name = aws_cloudwatch_log_group.control_plane.name
  pattern        = "{ $.level = \"ERROR\" }"

  metric_transformation {
    name          = "ControlPlaneErrors"
    namespace     = "K8sAgents/${var.name_prefix}"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_log_metric_filter" "auth_lockouts" {
  name           = "${var.name_prefix}-auth-lockouts"
  log_group_name = aws_cloudwatch_log_group.control_plane.name
  pattern        = "{ $.fields.code = \"RATE_LIMITED\" || $.fields.reason = \"account_locked\" }"

  metric_transformation {
    name          = "AuthLockoutsAndRateLimits"
    namespace     = "K8sAgents/${var.name_prefix}"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "control_plane_errors" {
  alarm_name          = "${var.name_prefix}-control-plane-error-spike"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = aws_cloudwatch_log_metric_filter.control_plane_errors.metric_transformation[0].name
  namespace           = aws_cloudwatch_log_metric_filter.control_plane_errors.metric_transformation[0].namespace
  period              = 300
  statistic           = "Sum"
  threshold           = var.error_alarm_threshold
  treat_missing_data  = "notBreaching"
  alarm_description   = "Control-plane emitted >= threshold ERROR JSON log events over 10m"
  alarm_actions       = var.alarm_sns_topic_arns
  tags                = var.tags
}

resource "aws_cloudwatch_metric_alarm" "auth_lockouts" {
  alarm_name          = "${var.name_prefix}-auth-lockout-spike"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = aws_cloudwatch_log_metric_filter.auth_lockouts.metric_transformation[0].name
  namespace           = aws_cloudwatch_log_metric_filter.auth_lockouts.metric_transformation[0].namespace
  period              = 300
  statistic           = "Sum"
  threshold           = var.lockout_alarm_threshold
  treat_missing_data  = "notBreaching"
  alarm_description   = "Spike in account lockouts or auth rate-limits over 5m"
  alarm_actions       = var.alarm_sns_topic_arns
  tags                = var.tags
}
