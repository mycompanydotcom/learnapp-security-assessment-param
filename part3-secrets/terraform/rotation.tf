# Alternating-users rotation with the AWS-published function (ROTATION.md).
# Version and parameter names as used by AWS CDK for this application.

resource "aws_serverlessapplicationrepository_cloudformation_stack" "rotation" {
  name             = "orders-db-rotation"
  application_id   = "arn:aws:serverlessrepo:us-east-1:297356227824:applications/SecretsManagerRDSPostgreSQLRotationMultiUser"
  semantic_version = "1.1.759"
  capabilities     = ["CAPABILITY_IAM", "CAPABILITY_RESOURCE_POLICY"]

  parameters = {
    functionName        = "orders-db-rotation"
    endpoint            = "https://secretsmanager.${var.region}.amazonaws.com"
    kmsKeyArn           = aws_kms_key.orders.arn
    masterSecretArn     = var.db_admin_secret_arn
    vpcSubnetIds        = join(",", var.private_subnet_ids)
    vpcSecurityGroupIds = join(",", var.rotation_security_group_ids)
  }
}

data "aws_lambda_function" "rotation" {
  function_name = "orders-db-rotation"
  depends_on    = [aws_serverlessapplicationrepository_cloudformation_stack.rotation]
}

resource "aws_secretsmanager_secret_rotation" "orders_db" {
  count = var.enable_rotation ? 1 : 0

  secret_id           = aws_secretsmanager_secret.orders_db.id
  rotation_lambda_arn = data.aws_lambda_function.rotation.arn
  rotate_immediately  = false

  # First Tuesday of the month, 09:00-12:00 UTC, so people are awake if it fails.
  rotation_rules {
    schedule_expression = "cron(0 9 ? * TUE#1 *)"
    duration            = "3h"
  }

  depends_on = [aws_secretsmanager_secret_policy.this, aws_kms_key_policy.orders]
}

resource "aws_cloudwatch_metric_alarm" "rotation_errors" {
  alarm_name          = "orders-db-rotation-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = "orders-db-rotation" }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.alarm_topic_arn]
}
