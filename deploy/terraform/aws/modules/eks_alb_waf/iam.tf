data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

locals {
  oidc_provider_host = replace(var.eks_oidc_issuer_url, "https://", "")
}

data "aws_iam_policy_document" "irsa_control_plane" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_provider_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_provider_host}:sub"
      values   = ["system:serviceaccount:${var.k8s_namespace}:${var.control_plane_sa_name}"]
    }
  }
}

resource "aws_iam_role" "control_plane" {
  name               = "${var.name_prefix}-control-plane"
  assume_role_policy = data.aws_iam_policy_document.irsa_control_plane.json
  tags               = var.tags
}

data "aws_iam_policy_document" "control_plane_policy" {
  statement {
    sid       = "KmsEnvelopeAndSecretsDecrypt"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
    resources = [var.kms_key_arn]
  }

  statement {
    sid       = "KmsDecryptBackupsForAuditor"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [var.backups_kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${data.aws_region.current.name}.amazonaws.com"]
    }
  }

  statement {
    sid       = "SecretsManagerRuntimeOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.runtime_secret_arn]
  }

  statement {
    sid       = "RdsIamAppUserConnect"
    actions   = ["rds-db:connect"]
    resources = ["arn:aws:rds-db:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:dbuser:${var.rds_resource_id}/app_user"]
  }

  statement {
    sid       = "S3BackupsReadOnlyAuditor"
    actions   = ["s3:GetObject"]
    resources = ["${var.backups_bucket_arn}/*"]
  }

  statement {
    sid    = "DenyBackupsBucketMutations"
    effect = "Deny"
    actions = [
      "s3:Delete*",
      "s3:Put*",
      "s3:BypassGovernanceRetention",
    ]
    resources = [var.backups_bucket_arn, "${var.backups_bucket_arn}/*"]
  }

  statement {
    sid     = "S3AuditSiemAndPtyWriteWorm"
    actions = ["s3:PutObject", "s3:PutObjectRetention"]
    resources = [
      "${var.audit_siem_bucket_arn}/*",
      "${var.pty_recordings_bucket_arn}/*",
    ]
  }

  statement {
    sid     = "DenyAuditAndPtyDeletions"
    effect  = "Deny"
    actions = ["s3:Delete*", "s3:BypassGovernanceRetention"]
    resources = [
      var.audit_siem_bucket_arn,
      "${var.audit_siem_bucket_arn}/*",
      var.pty_recordings_bucket_arn,
      "${var.pty_recordings_bucket_arn}/*",
    ]
  }

  dynamic "statement" {
    for_each = length(var.eks_cluster_arns) > 0 ? [1] : []
    content {
      sid       = "EksDescribeScopedClusters"
      actions   = ["eks:DescribeCluster"]
      resources = var.eks_cluster_arns
    }
  }

  dynamic "statement" {
    for_each = length(var.eks_assume_role_arns) > 0 ? [1] : []
    content {
      sid       = "EksCrossAccountAssumeRole"
      actions   = ["sts:AssumeRole"]
      resources = var.eks_assume_role_arns
    }
  }
}

resource "aws_iam_role_policy" "control_plane" {
  name   = "${var.name_prefix}-control-plane"
  role   = aws_iam_role.control_plane.id
  policy = data.aws_iam_policy_document.control_plane_policy.json
}

data "aws_iam_policy_document" "irsa_migrator" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_provider_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_provider_host}:sub"
      values   = ["system:serviceaccount:${var.k8s_namespace}:${var.migrator_sa_name}"]
    }
  }
}

resource "aws_iam_role" "migrator" {
  name               = "${var.name_prefix}-migrator"
  assume_role_policy = data.aws_iam_policy_document.irsa_migrator.json
  tags               = var.tags
}

data "aws_iam_policy_document" "migrator_policy" {
  statement {
    sid       = "SecretsManagerMigratorOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.migrator_secret_arn]
  }

  statement {
    sid       = "RdsIamMigratorConnect"
    actions   = ["rds-db:connect"]
    resources = ["arn:aws:rds-db:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:dbuser:${var.rds_resource_id}/k8sagents_migrator"]
  }

  statement {
    sid       = "KmsDecryptMigratorSecret"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "migrator" {
  name   = "${var.name_prefix}-migrator"
  role   = aws_iam_role.migrator.id
  policy = data.aws_iam_policy_document.migrator_policy.json
}

data "aws_iam_policy_document" "irsa_agent" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_provider_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_provider_host}:sub"
      values   = ["system:serviceaccount:${var.k8s_namespace}:${var.agent_sa_name}"]
    }
  }
}

resource "aws_iam_role" "agent" {
  name               = "${var.name_prefix}-agent"
  assume_role_policy = data.aws_iam_policy_document.irsa_agent.json
  tags               = var.tags
}

data "aws_iam_policy_document" "agent_policy" {
  statement {
    sid       = "WriteOnlyBackupObjects"
    actions   = ["s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${var.backups_bucket_arn}/*"]
  }

  statement {
    sid       = "ListInFlightMultipartUploads"
    actions   = ["s3:ListBucketMultipartUploads"]
    resources = [var.backups_bucket_arn]
  }

  statement {
    sid    = "DenyReadDeleteAndRetentionOverride"
    effect = "Deny"
    actions = [
      "s3:GetObject*",
      "s3:DeleteObject*",
      "s3:PutObjectRetention",
      "s3:PutObjectLegalHold",
      "s3:BypassGovernanceRetention",
    ]
    resources = [var.backups_bucket_arn, "${var.backups_bucket_arn}/*"]
  }

  statement {
    sid       = "KmsEncryptBackups"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
    resources = [var.backups_kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${data.aws_region.current.name}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "agent" {
  name   = "${var.name_prefix}-agent"
  role   = aws_iam_role.agent.id
  policy = data.aws_iam_policy_document.agent_policy.json
}
