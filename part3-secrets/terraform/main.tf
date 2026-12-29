# Part 3, task 3: storage and encryption. Access roles are in iam.tf, rotation in rotation.tf.
# No secret value appears anywhere in Terraform or its state.

locals {
  secret_prefix = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:prod/orders-api/"
  all_secrets = merge(
    { db = aws_secretsmanager_secret.orders_db.arn },
    { for name, secret in aws_secretsmanager_secret.app : name => secret.arn },
  )
}

resource "aws_kms_key" "orders" {
  description             = "orders-api secrets"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "orders" {
  name          = "alias/orders-api-secrets"
  target_key_id = aws_kms_key.orders.key_id
}

# A separate resource because the rotation function (which needs the key ARN) is named below.
data "aws_iam_policy_document" "kms" {
  # The account may manage the key but gets no Decrypt here, so an IAM policy
  # elsewhere in the account cannot grant use of this key on its own.
  statement {
    sid = "Administration"
    actions = [
      "kms:CreateAlias", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Get*",
      "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:Disable*", "kms:Delete*",
      "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    ]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }

  statement {
    sid       = "DecryptOnlyThroughSecretsManager"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type = "AWS"
      identifiers = [
        aws_iam_role.secrets_reader.arn,
        aws_iam_role.secrets_writer.arn,
        data.aws_lambda_function.rotation.role,
        var.break_glass_role_arn,
      ]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }

  statement {
    sid       = "EncryptOnlyThroughSecretsManager"
    actions   = ["kms:GenerateDataKey"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.secrets_writer.arn, data.aws_lambda_function.rotation.role]
    }
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_kms_key_policy" "orders" {
  key_id = aws_kms_key.orders.id
  policy = data.aws_iam_policy_document.kms.json
}

resource "aws_secretsmanager_secret" "orders_db" {
  name                    = "prod/orders-api/db"
  description             = "orders-api database credentials (JSON: engine, host, username, password, dbname, masterarn)"
  kms_key_id              = aws_kms_key.orders.arn
  recovery_window_in_days = 30
}

resource "aws_secretsmanager_secret" "app" {
  for_each = var.app_secret_names

  name                    = "prod/orders-api/${each.key}"
  kms_key_id              = aws_kms_key.orders.arn
  recovery_window_in_days = 30
}

# Explicit deny: even an administrator cannot read a value outside these three roles.
data "aws_iam_policy_document" "secret" {
  statement {
    sid       = "OnlyNamedRolesMayRead"
    effect    = "Deny"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values = [
        aws_iam_role.secrets_reader.arn,
        data.aws_lambda_function.rotation.role,
        var.break_glass_role_arn,
      ]
    }
  }
}

resource "aws_secretsmanager_secret_policy" "this" {
  for_each = local.all_secrets

  secret_arn          = each.value
  policy              = data.aws_iam_policy_document.secret.json
  block_public_policy = true
}
