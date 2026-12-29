# Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules (17 used), max 2 rate limiting rules (2 used, IP counting only).
# Evidence: FINDINGS.md. Rollout and rollback: ROLLOUT.md. Offline test: replay.py.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

# Rollout and false-positive switch. The final state is an empty list.
variable "api_managed_ruleset_exceptions" {
  type        = list(string)
  description = "API path prefixes where the Cloudflare Managed Ruleset is still skipped"
  default     = []
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id     = var.zone_id
  name        = "learnapp custom WAF"
  description = "Custom firewall rules"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # Mobile apps cannot solve challenges. The old rule also skipped managed rules; that part is gone.
  rules {
    description = "API: skip Super Bot Fight Mode only"
    expression  = "(starts_with(http.request.uri.path, \"/api/\"))"
    action      = "skip"
    action_parameters {
      phases = ["http_request_sbfm"]
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  dynamic "rules" {
    for_each = length(var.api_managed_ruleset_exceptions) > 0 ? [1] : []
    content {
      description = "Rollout only: managed rules still off for listed API paths"
      expression  = join(" or ", [for p in var.api_managed_ruleset_exceptions : "starts_with(http.request.uri.path, \"${p}\")"])
      action      = "skip"
      action_parameters {
        phases = ["http_request_firewall_managed"]
      }
      logging {
        enabled = true
      }
      enabled = true
    }
  }

  # Finding 1: web shell.
  rules {
    description = "Block PHP in WordPress uploads"
    expression  = "(starts_with(lower(http.request.uri.path), \"/blog/wp-content/uploads/\") and (lower(http.request.uri.path) contains \".php\" or lower(http.request.uri.path) contains \".phtml\" or lower(http.request.uri.path) contains \".phar\"))"
    action      = "block"
    enabled     = true
  }

  # Stopgap only, attackers change IPs. Review by 2026-08-13.
  rules {
    description = "Temp IOC: attacker IPs, 7-13 Jul 2026"
    expression  = "(ip.src in {198.51.100.210 198.51.100.211 203.0.113.200 198.51.100.77 203.0.113.45 203.0.113.46})"
    action      = "block"
    enabled     = true
  }

  # Finding 3. Stopgap until the API has MFA or breached-password checks. Review by 2026-08-13.
  rules {
    description = "Temp IOC: credential-stuffing network on login"
    expression  = "(ip.src.asnum eq 64501 and (starts_with(http.request.uri.path, \"/api/v1/auth/\") or starts_with(http.request.uri.path, \"/api/v2/auth/\")))"
    action      = "block"
    enabled     = true
  }

  # Finding 5. Was disabled for a marketing plugin; the office stays allowed.
  rules {
    description = "Block xmlrpc outside office"
    expression  = "(lower(http.request.uri.path) contains \"/xmlrpc.php\" and not ip.src in {192.0.2.0/28})"
    action      = "block"
    enabled     = true
  }

  # Finding 6. Also covers API paths still excepted from managed rules during rollout.
  rules {
    description = "Block Log4Shell lookups"
    expression  = "(lower(url_decode(http.request.uri.query)) contains \"$${jndi:\") or (lower(http.user_agent) contains \"$${jndi:\")"
    action      = "block"
    enabled     = true
  }

  # Finding 2. Virtual patch; remove once the query is parameterised.
  rules {
    description = "Temp: block SQL injection on search"
    expression  = "(starts_with(http.request.uri.path, \"/api/\") and http.request.uri.path contains \"/search\" and ((lower(url_decode(http.request.uri.query)) contains \"union\" and lower(url_decode(http.request.uri.query)) contains \"select\") or lower(url_decode(http.request.uri.query)) contains \"' or \" or lower(url_decode(http.request.uri.query)) contains \"'+or+\"))"
    action      = "block"
    enabled     = true
  }

  rules {
    description = "Block dotfiles and wp-config probes"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"wp-config\")"
    action      = "block"
    enabled     = true
  }

  rules {
    description = "Block PHP outside WordPress"
    expression  = "(http.request.uri.path contains \".php\" and not starts_with(http.request.uri.path, \"/blog/\"))"
    action      = "block"
    enabled     = true
  }

  rules {
    description = "Block legacy API v0"
    expression  = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action      = "block"
    enabled     = true
  }

  rules {
    description = "Block WebDAV methods"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action      = "block"
    enabled     = true
  }

  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # Skips only the rules below, so verified bots still hit every block above.
  rules {
    description = "Allow verified bots"
    expression  = "(cf.client.bot)"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    enabled = true
  }

  # Finding 5: now all methods, not only GET. A person (marketing at home) can pass the challenge.
  rules {
    description = "Challenge wp-login outside office"
    expression  = "(lower(http.request.uri.path) contains \"/wp-login.php\" and not ip.src in {192.0.2.0/28})"
    action      = "managed_challenge"
    enabled     = true
  }

  # Finding 4. Weak alone (a User-Agent can be faked); the real fix is in the app.
  rules {
    description = "Block unknown clients on voucher check"
    expression  = "(http.request.uri.path contains \"/vouchers/\" and not starts_with(http.user_agent, \"LearnApp/\") and not starts_with(http.user_agent, \"Mozilla/\"))"
    action      = "block"
    enabled     = true
  }

  # The Android media downloader sends plain okhttp until app v6: allow exactly that request.
  rules {
    description = "Block scripted clients: okhttp, curl, Go"
    expression  = "((starts_with(http.user_agent, \"okhttp/\") and not (http.request.method eq \"GET\" and http.request.uri.path eq \"/api/v1/media/download\" and http.request.uri.query contains \"access_token=\")) or http.user_agent contains \"curl/\" or http.user_agent contains \"Go-http-client\")"
    action      = "block"
    enabled     = true
  }

  rules {
    description = "Block empty user agent"
    expression  = "(http.user_agent eq \"\")"
    action      = "block"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules"
  kind        = "zone"
  phase       = "http_ratelimit"

  # A school NAT sent 44 logins in 55 s (old limit 30 blocked 14). Normal is 2-6 per minute.
  rules {
    description = "Login rate limit (v1 and v2)"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/auth/\") or starts_with(http.request.uri.path, \"/api/v2/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 100
      mitigation_timeout  = 60
    }
    enabled = true
  }

  # Caps fast guessing only. The observed attacker (max 3 per minute) is below any safe limit.
  rules {
    description = "Voucher check rate limit"
    expression  = "(starts_with(http.request.uri.path, \"/api/v1/vouchers/\") or starts_with(http.request.uri.path, \"/api/v2/vouchers/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 60
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
