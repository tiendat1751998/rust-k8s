data "aws_caller_identity" "current" {}

locals {
  buckets = {
    backups = {
      retention_days = var.backups_retention_days
      transition_ia  = 30
    }
    audit_siem = {
      retention_days = var.audit_siem_retention_days
      transition_ia  = 30
    }
    pty_recordings = {
      retention_days = var.pty_recordings_retention_days
      transition_ia  = 30
    }
  }
}

resource "aws_s3_bucket" "worm" {
  for_each            = local.buckets
  bucket              = "${var.name_prefix}-${replace(each.key, "_", "-")}-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
  force_destroy       = false

  tags = merge(var.tags, {
    Name    = "${var.name_prefix}-${replace(each.key, "_", "-")}"
    Purpose = each.key
  })
}

resource "aws_s3_bucket_public_access_block" "worm" {
  for_each                = aws_s3_bucket.worm
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "worm" {
  for_each = aws_s3_bucket.worm
  bucket   = each.value.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "worm" {
  for_each = aws_s3_bucket.worm
  bucket   = each.value.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm" {
  for_each = aws_s3_bucket.worm
  bucket   = each.value.id

  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = each.key == "backups" ? var.backups_kms_key_arn : var.kms_key_arn
    }
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm" {
  for_each   = local.buckets
  bucket     = aws_s3_bucket.worm[each.key].id
  depends_on = [aws_s3_bucket_versioning.worm]

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = each.value.retention_days
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "worm" {
  for_each   = local.buckets
  bucket     = aws_s3_bucket.worm[each.key].id
  depends_on = [aws_s3_bucket_versioning.worm]

  rule {
    id     = "worm-lifecycle"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    transition {
      days          = each.value.transition_ia
      storage_class = "STANDARD_IA"
    }

    noncurrent_version_expiration {
      noncurrent_days = each.value.retention_days
    }
  }
}

data "aws_iam_policy_document" "worm_bucket_policy" {
  for_each = aws_s3_bucket.worm

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      each.value.arn,
      "${each.value.arn}/*",
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "DenyNonKmsExplicitEncryption"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${each.value.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringNotEqualsIfExists"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["aws:kms"]
    }
  }
}

resource "aws_s3_bucket_policy" "worm" {
  for_each   = aws_s3_bucket.worm
  bucket     = each.value.id
  policy     = data.aws_iam_policy_document.worm_bucket_policy[each.key].json
  depends_on = [aws_s3_bucket_public_access_block.worm]
}
