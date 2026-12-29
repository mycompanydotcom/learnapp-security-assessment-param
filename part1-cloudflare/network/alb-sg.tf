# Security groups for the target design (NETWORK.md). Validate-only, nothing is applied.
# Traffic reaches the origins through Cloudflare Tunnel, which only dials out,
# so neither group needs an inbound rule in the final state.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "vpc_cidr" {
  type        = string
  description = "Assumption: replace with the real VPC CIDR"
  default     = "10.0.0.0/16"
}

# Migration and rollback switch. true = Cloudflare's proxy may still reach the
# origins directly. Set to false once the tunnel has carried production for a week.
variable "allow_cloudflare_ranges" {
  type    = bool
  default = true
}

# Temporary: internal QA builds call the ALB hostname directly. Empty this list
# when they no longer do. Check the ALB access logs first.
variable "qa_direct_cidrs" {
  type    = list(string)
  default = ["192.0.2.0/28"]
}

data "cloudflare_ip_ranges" "edge" {}

locals {
  cloudflare_cidrs = var.allow_cloudflare_ranges ? data.cloudflare_ip_ranges.edge.ipv4_cidr_blocks : []
  alb_https_cidrs  = concat(local.cloudflare_cidrs, var.qa_direct_cidrs)

  # Tunnel destinations, port 7844 (Cloudflare "Tunnel with firewall" page).
  tunnel_cidrs = [for ip in [
    "198.41.192.167", "198.41.192.67", "198.41.192.57", "198.41.192.107", "198.41.192.27",
    "198.41.192.7", "198.41.192.227", "198.41.192.47", "198.41.192.37", "198.41.192.77",
    "198.41.200.13", "198.41.200.193", "198.41.200.33", "198.41.200.233", "198.41.200.53",
    "198.41.200.63", "198.41.200.113", "198.41.200.73", "198.41.200.43", "198.41.200.23",
  ] : "${ip}/32"]
}

resource "aws_security_group" "alb_public" {
  name        = "alb-public"
  description = "Public ALB for k8s ingress"
  vpc_id      = var.vpc_id

  dynamic "ingress" {
    for_each = length(local.alb_https_cidrs) > 0 ? [1] : []
    content {
      description = "HTTPS from Cloudflare (migration) and QA builds (temporary)"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = local.alb_https_cidrs
    }
  }

  egress {
    description = "To targets inside the VPC only"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "wp_blog" {
  name        = "wp-blog"
  description = "WordPress marketing blog"
  vpc_id      = var.vpc_id

  # No SSH and no port 80. Shell access is through SSM Session Manager.
  dynamic "ingress" {
    for_each = var.allow_cloudflare_ranges ? [1] : []
    content {
      description = "HTTPS from Cloudflare only, during migration"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = data.cloudflare_ip_ranges.edge.ipv4_cidr_blocks
    }
  }

  egress {
    description = "Updates, SSM, WordPress APIs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Cloudflare Tunnel (HTTP/2)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = local.tunnel_cidrs
  }

  egress {
    description = "Cloudflare Tunnel (QUIC)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = local.tunnel_cidrs
  }

  egress {
    description = "Database inside the VPC (assumption: MySQL on RDS)"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}
