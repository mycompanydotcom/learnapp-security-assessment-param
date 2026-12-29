# Rollout

**First the incident, not the rollout:** isolate and rebuild the blog server today (finding 1).

Pro has no log action. So before enabling a rule, replay it on recent logs (`replay.py`), enable one rule at a time, and watch Security Events. A rule stays blocking only if a day shows no real user in it; otherwise set `enabled = false`.

**Watch throughout:** login success rate, API 4xx and 5xx, p95 latency, blocks and 429s per rule, tunnel health, support tickets.

## Edge rules (tasks 2 and 3)

| Order | Change | Check | Rollback switch |
|---|---|---|---|
| 1 | Unbreak users: downloader exemption, login limit 100 | Download 403s and school 429s reach zero | Revert that rule |
| 2 | Narrow blocks: uploads PHP, xmlrpc, wp-login challenge, dotfiles | Only attacker traffic per rule | `enabled = false` |
| 3 | Temporary blocks: IOC, login network, Log4Shell, SQL injection | Same | `enabled = false` |
| 4 | Voucher client block and rate limit | No 403 or 429 for real apps | `enabled = false` |
| 5 | Managed rules on the API | No new 403s on the path | Add the path back |

For step 5, start with `api_managed_ruleset_exceptions` listing every API path except `/api/v1/search`. Then remove one entry per day, login and payments-like paths last.

## Network (task 5)

| Order | Change | Check first | Rollback switch |
|---|---|---|---|
| 1 | Apply security groups with `allow_cloudflare_ranges = true` | Load balancer logs: only Cloudflare and office connect | Revert the commit |
| 2 | Deploy connectors; test each on a temporary hostname | Tunnel healthy, error rate and latency match | Delete the test hostname |
| 3 | Turn on Access for admin and wp-admin | All support staff can sign in | Revert the change (after step 4, also move the host back) |
| 4 | Move `admin`, then `www`, then `api` (`use_tunnel`) | One business day each, metrics flat | Set that hostname to `false` |
| 5 | SSL strict | Blog already on tunnel; load balancer certificate valid | `ssl_mode = "full"` |
| 6 | After a week: `allow_cloudflare_ranges = false`, remove admin ingress | No traffic on the old path | Set `true` |
| 7 | Empty `qa_direct_cidrs` with app v6 | No direct connections in logs | Restore the CIDR |

**No downtime because:** each new path runs beside the old one before DNS moves, records are updated in place (imported first), and the old security group path stays open until the soak ends.

**Communicate:** tell support about the new admin sign-in, the mobile team about QA access, and the agency about SSM and Access, each before the change.

Every Terraform change goes through a reviewed plan. Nothing here has been applied.
