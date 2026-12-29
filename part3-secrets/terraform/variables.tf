variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster"
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path, without https://"
  type        = string
  default     = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "github_repo" {
  type    = string
  default = "learnapp/platform-gitops"
}

variable "rds_instance_identifier" {
  type    = string
  default = "orders-db"
}

variable "db_admin_secret_arn" {
  description = "Secret of the database admin user, outside prod/orders-api/*. Assumption: already exists"
  type        = string
  default     = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/orders-db-admin-AbCdEf"
}

variable "private_subnet_ids" {
  description = "Subnets for the rotation function; they need a route to the database and to Secrets Manager"
  type        = list(string)
  default     = ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0bbbbbbbbbbbbbbb2"]
}

variable "rotation_security_group_ids" {
  description = "Security group the database accepts connections from"
  type        = list(string)
  default     = ["sg-0cccccccccccccccc"]
}

variable "alarm_topic_arn" {
  type    = string
  default = "arn:aws:sns:eu-west-1:111122223333:security-alerts"
}

variable "app_secret_names" {
  description = "Other orders-api secrets. Developers add a name here by pull request; values are never in Terraform"
  type        = set(string)
  default     = []
}

variable "developer_role_arn_pattern" {
  description = "IAM Identity Center role of orders developers"
  type        = string
  default     = "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_OrdersDeveloper_*"
}

variable "break_glass_role_arn" {
  description = "Emergency role that may read values; its use raises an alert"
  type        = string
  default     = "arn:aws:iam::111122223333:role/break-glass"
}

variable "enable_rotation" {
  description = "Turn on only after orders-api reads BOTH user name and password from the secret (ROTATION.md step 1)"
  type        = bool
  default     = false
}
