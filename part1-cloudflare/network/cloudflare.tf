# Cloudflare side of the target design (NETWORK.md): tunnels, DNS, Access, TLS.
# Free Zero Trust tier plus Pro plan. No secret has a default value.

variable "account_id" {
  type    = string
  default = "0123456789abcdef0123456789abcdef"
}

variable "zone_id" {
  type    = string
  default = "0123456789abcdef0123456789abcdef"
}

variable "tunnel_secrets" {
  type        = map(string)
  description = "Base64 secret (32+ bytes) per tunnel: keys eks and wp. From Secrets Manager via TF_VAR_tunnel_secrets."
  sensitive   = true
}

variable "google_oauth_client_id" {
  type      = string
  sensitive = true
}

variable "google_oauth_client_secret" {
  type      = string
  sensitive = true
}

variable "support_group" {
  type        = string
  description = "Google Workspace group of the support staff who use admin-tool"
  default     = "support@learnapp.example"
}

variable "marketing_group" {
  type    = string
  default = "marketing@learnapp.example"
}

variable "agency_emails" {
  type        = list(string)
  description = "External agency users; they sign in with a one-time PIN"
  default     = []
}

# Today's DNS targets, used while use_tunnel is false. Import the existing records first.
# All are CNAMEs, so switching either way updates the record in place.
variable "current_origin" {
  type        = map(string)
  description = "Assumption: replace with the real ALB and EC2 public DNS names"
  default = {
    api   = "k8s-public-ingress-000000000.eu-west-1.elb.amazonaws.com"
    admin = "k8s-public-ingress-000000000.eu-west-1.elb.amazonaws.com"
    www   = "ec2-198-51-100-40.eu-west-1.compute.amazonaws.com"
  }
}

# Switch one hostname at a time (ROLLOUT.md). Setting one back to false is the rollback.
variable "use_tunnel" {
  type    = map(bool)
  default = { api = true, admin = true, www = true }
}

locals {
  tunnels = toset(["eks", "wp"])
  hosts = {
    api   = "eks"
    admin = "eks"
    www   = "wp"
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "this" {
  for_each   = local.tunnels
  account_id = var.account_id
  name       = "learnapp-${each.key}"
  secret     = var.tunnel_secrets[each.key]
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "eks" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.this["eks"].id

  config {
    ingress_rule {
      hostname = "api.learnapp.example"
      service  = "https://ingress-nginx-controller.ingress-nginx.svc.cluster.local:443"
      origin_request {
        origin_server_name = "api.learnapp.example"
        http_host_header   = "api.learnapp.example"
      }
    }

    # Straight to the service, so the ALB and public ingress no longer serve admin.
    # cloudflared also checks the Access token, so a request without one is refused.
    ingress_rule {
      hostname = "admin.learnapp.example"
      service  = "http://admin-tool.admin.svc.cluster.local:80"
      origin_request {
        access {
          required  = true
          team_name = "learnapp"
          aud_tag   = [cloudflare_zero_trust_access_application.admin.aud]
        }
      }
    }

    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "wp" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.this["wp"].id

  config {
    ingress_rule {
      hostname = "www.learnapp.example"
      service  = "https://localhost:443"
      origin_request {
        origin_server_name = "www.learnapp.example"
      }
    }

    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "origin" {
  for_each = local.hosts

  zone_id = var.zone_id
  name    = each.key
  type    = "CNAME"
  content = var.use_tunnel[each.key] ? "${cloudflare_zero_trust_tunnel_cloudflared.this[each.value].id}.cfargotunnel.com" : var.current_origin[each.key]
  proxied = true
}

# MFA is enforced by Google Workspace (2-Step Verification required for all staff).
resource "cloudflare_zero_trust_access_identity_provider" "google" {
  account_id = var.account_id
  name       = "Google Workspace"
  type       = "google-apps"

  config {
    client_id     = var.google_oauth_client_id
    client_secret = var.google_oauth_client_secret
    apps_domain   = "learnapp.example"
  }
}

resource "cloudflare_zero_trust_access_identity_provider" "pin" {
  account_id = var.account_id
  name       = "One-time PIN"
  type       = "onetimepin"
}

resource "cloudflare_zero_trust_access_application" "admin" {
  zone_id                   = var.zone_id
  name                      = "admin-tool"
  domain                    = "admin.learnapp.example"
  type                      = "self_hosted"
  session_duration          = "8h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.google.id]
  auto_redirect_to_identity = true
}

resource "cloudflare_zero_trust_access_policy" "admin_support" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.admin.id
  name           = "Support staff"
  precedence     = 1
  decision       = "allow"

  include {
    gsuite {
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google.id
      email                = [var.support_group]
    }
  }
}

# WordPress admin and login need a named person before the request reaches PHP.
resource "cloudflare_zero_trust_access_application" "wp_admin" {
  for_each = toset(["blog/wp-admin", "blog/wp-login.php"])

  zone_id          = var.zone_id
  name             = "wordpress ${each.key}"
  domain           = "www.learnapp.example/${each.key}"
  type             = "self_hosted"
  session_duration = "8h"
  allowed_idps = [
    cloudflare_zero_trust_access_identity_provider.google.id,
    cloudflare_zero_trust_access_identity_provider.pin.id,
  ]
}

resource "cloudflare_zero_trust_access_policy" "wp_admin" {
  for_each = cloudflare_zero_trust_access_application.wp_admin

  zone_id        = var.zone_id
  application_id = each.value.id
  name           = "Marketing and agency"
  precedence     = 1
  decision       = "allow"

  include {
    gsuite {
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google.id
      email                = [var.marketing_group]
    }
  }

  dynamic "include" {
    for_each = length(var.agency_emails) > 0 ? [1] : []
    content {
      email = var.agency_emails
    }
  }
}

# Public visitors need admin-ajax.php, which lives under wp-admin.
resource "cloudflare_zero_trust_access_application" "wp_ajax" {
  zone_id = var.zone_id
  name    = "wordpress admin-ajax (public)"
  domain  = "www.learnapp.example/blog/wp-admin/admin-ajax.php"
  type    = "self_hosted"
}

resource "cloudflare_zero_trust_access_policy" "wp_ajax" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.wp_ajax.id
  name           = "Public"
  precedence     = 1
  decision       = "bypass"

  include {
    everyone = true
  }
}

# Full (strict) checks the origin certificate. Raise it after the blog is on the tunnel.
variable "ssl_mode" {
  type    = string
  default = "strict"
}

resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id

  settings {
    ssl              = var.ssl_mode
    always_use_https = "on"
    min_tls_version  = "1.2"
  }
}
