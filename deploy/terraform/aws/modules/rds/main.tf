resource "aws_db_subnet_group" "main" {
  name       = "${var.name_prefix}-pg16-subnets"
  subnet_ids = var.db_subnet_ids
  tags       = merge(var.tags, { Name = "${var.name_prefix}-pg16-subnets" })
}

# Explicit zero-egress security group: omitting `egress` removes AWS default wildcard outbound
# so RDS instances cannot initiate arbitrary outbound connections.
resource "aws_security_group" "rds" {
  name_prefix = "${var.name_prefix}-rds-"
  description = "Allow PostgreSQL 5432 strictly from approved EKS security groups (zero outbound egress)"
  vpc_id      = var.vpc_id

  ingress {
    description     = "PostgreSQL 16 from EKS control-plane/migrator workloads"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = var.allowed_security_group_ids
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-rds-sg" })
}

resource "aws_db_parameter_group" "pg16" {
  name_prefix = "${var.name_prefix}-pg16-"
  family      = "postgres16"
  description = "PostgreSQL 16 parameter group enforcing TLS"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  lifecycle {
    create_before_destroy = true
  }

  tags = var.tags
}

resource "aws_db_instance" "main" {
  identifier                          = "${var.name_prefix}-pg16"
  engine                              = "postgres"
  engine_version                      = var.engine_version
  instance_class                      = var.instance_class
  allocated_storage                   = var.allocated_storage_gb
  max_allocated_storage               = var.max_allocated_storage_gb
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = var.kms_key_arn
  db_name                             = var.db_name
  username                            = var.master_username
  manage_master_user_password         = true
  master_user_secret_kms_key_id       = var.kms_key_arn
  multi_az                            = true
  publicly_accessible                 = false
  iam_database_authentication_enabled = true
  deletion_protection                 = true
  backup_retention_period             = var.backup_retention_period
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "${var.name_prefix}-pg16-final"
  db_subnet_group_name                = aws_db_subnet_group.main.name
  vpc_security_group_ids              = [aws_security_group.rds.id]
  parameter_group_name                = aws_db_parameter_group.pg16.name
  ca_cert_identifier                  = "rds-ca-rsa2048-g1"
  auto_minor_version_upgrade          = true
  copy_tags_to_snapshot               = true

  tags = merge(var.tags, { Name = "${var.name_prefix}-pg16" })
}

data "aws_iam_policy_document" "rds_proxy_assume" {
  count = var.enable_rds_proxy ? 1 : 0
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["rds.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rds_proxy" {
  count              = var.enable_rds_proxy ? 1 : 0
  name               = "${var.name_prefix}-rds-proxy"
  assume_role_policy = data.aws_iam_policy_document.rds_proxy_assume[0].json
  tags               = var.tags
}

data "aws_iam_policy_document" "rds_proxy_secrets" {
  count = var.enable_rds_proxy ? 1 : 0
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = var.proxy_secret_arns
  }
  statement {
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "rds_proxy" {
  count  = var.enable_rds_proxy ? 1 : 0
  name   = "${var.name_prefix}-rds-proxy"
  role   = aws_iam_role.rds_proxy[0].id
  policy = data.aws_iam_policy_document.rds_proxy_secrets[0].json
}

resource "terraform_data" "rds_proxy_guard" {
  input = {
    enable_rds_proxy  = var.enable_rds_proxy
    proxy_secret_arns = var.proxy_secret_arns
  }

  lifecycle {
    precondition {
      condition     = !var.enable_rds_proxy || length(var.proxy_secret_arns) > 0
      error_message = "enable_rds_proxy = true requires non-empty proxy_secret_arns / rds_proxy_secret_arns."
    }
  }
}

resource "aws_db_proxy" "main" {
  count                  = var.enable_rds_proxy ? 1 : 0
  name                   = "${var.name_prefix}-pg16-proxy"
  engine_family          = "POSTGRESQL"
  require_tls            = true
  idle_client_timeout    = 1800
  role_arn               = aws_iam_role.rds_proxy[0].arn
  vpc_subnet_ids         = var.db_subnet_ids
  vpc_security_group_ids = [aws_security_group.rds.id]

  dynamic "auth" {
    for_each = toset(var.proxy_secret_arns)
    content {
      auth_scheme = "SECRETS"
      iam_auth    = "REQUIRED"
      secret_arn  = auth.value
    }
  }

  tags = var.tags
}

resource "aws_db_proxy_default_target_group" "main" {
  count         = var.enable_rds_proxy ? 1 : 0
  db_proxy_name = aws_db_proxy.main[0].name

  connection_pool_config {
    max_connections_percent      = 80
    max_idle_connections_percent = 25
    connection_borrow_timeout    = 30
  }
}

resource "aws_db_proxy_target" "main" {
  count                  = var.enable_rds_proxy ? 1 : 0
  db_proxy_name          = aws_db_proxy.main[0].name
  target_group_name      = aws_db_proxy_default_target_group.main[0].name
  db_instance_identifier = aws_db_instance.main.identifier
}
