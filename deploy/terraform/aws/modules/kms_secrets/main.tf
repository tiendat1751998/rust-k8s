data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "EnableAccountRootAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogsEncryption"
    effect = "Allow"
    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${data.aws_region.current.name}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "main" {
  description             = "k8sagents-rust envelope encryption, RDS, S3 WORM, Secrets Manager, and CloudWatch Logs CMK"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = merge(var.tags, { Name = "${var.name_prefix}-cmk" })
}

resource "aws_kms_alias" "main" {
  name          = "alias/${var.name_prefix}-cmk"
  target_key_id = aws_kms_key.main.key_id
}

# Shell Secrets Manager secrets only: values are populated out-of-band so zero secrets enter Terraform state.
resource "aws_secretsmanager_secret" "runtime" {
  name                    = var.runtime_secret_name
  description             = "k8sagents-rust control-plane runtime secret overlay (DATABASE_URL for app_user, JWT, MESH)"
  kms_key_id              = aws_kms_key.main.arn
  recovery_window_in_days = 30
  tags                    = merge(var.tags, { Scope = "control-plane-runtime" })
}

resource "aws_secretsmanager_secret" "migrator" {
  name                    = var.migrator_secret_name
  description             = "k8sagents-rust isolated DDL migrator secret (MIGRATOR_DATABASE_URL for k8sagents_migrator only)"
  kms_key_id              = aws_kms_key.main.arn
  recovery_window_in_days = 30
  tags                    = merge(var.tags, { Scope = "control-plane-migrator" })
}
