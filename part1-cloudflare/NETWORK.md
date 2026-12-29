# Network path

**Bottom line:** today anyone can skip Cloudflare and reach the load balancer and the blog server directly. In the target design the origins only dial out to Cloudflare, and admin pages need a named person with MFA.

## Ways around Cloudflare today

| # | Way in | Evidence |
|---|---|---|
| 1 | Load balancer accepts 443 from anywhere (API and admin) | `alb-sg.tf` (first commit) lines 22-28 |
| 2 | It serves the `*.learnapp.example` certificate to anyone, so scanners link its addresses to us | `CURRENT.md` line 31 |
| 3 | QA builds call the load balancer hostname directly, so the name ships inside an app | `CURRENT.md` line 32 |
| 4 | Blog server has a public IP with 80 and 443 open, including to the web shell | `alb-sg.tf` lines 43-57 |
| 5 | SSH to the blog server open to the world | `alb-sg.tf` lines 59-65 |

## Also not acceptable

- `admin-tool` is public, with local accounts and no MFA (`CURRENT.md` lines 17-18).
- SSL mode "Full" does not check the origin certificate.
- Both security groups allow all outbound traffic, which suits a web shell.
- AWS keys sit on the blog server (finding 1). Use an instance role.

## Target design

```mermaid
flowchart LR
  cust["Customers and blog readers"]
  staff["Support staff"]
  mkt["Marketing and agency"]
  subgraph cf["Cloudflare edge"]
    waf["WAF and rate limits"]
    access["Access: Google SSO with MFA, or one-time PIN"]
  end
  subgraph eks["EKS, no inbound from the internet"]
    t1["cloudflared x3"]
    ing["ingress-nginx"]
    api["api pods"]
    adm["admin-tool"]
  end
  subgraph vm["Blog server, no inbound"]
    t2["cloudflared"]
    wp["WordPress"]
  end
  cust -->|"public"| waf
  staff -->|"admin"| waf
  mkt -->|"wp-admin"| waf
  waf -->|"admin and wp-admin only"| access
  waf -->|"api"| t1
  waf -->|"blog"| t2
  access -->|"admin"| t1
  access -->|"wp-admin"| t2
  t1 --> ing
  ing --> api
  t1 --> adm
  t2 --> wp
```

Arrows show requests. The connections themselves are opened from inside, outbound on port 7844.

## Choice: Cloudflare Tunnel

**Why:** no inbound rule, so there is nothing to scan or bypass; no dependence on Cloudflare's IP list; `cloudflared` itself rejects admin requests without a valid Access token; included in the free tier.

**Trade-offs:** `cloudflared` is now in the request path (three replicas, disruption budget, alerts on tunnel health). Traffic leaves private subnets through NAT, so watch media download volume. Load balancer logs no longer see this traffic; use ingress logs.

**Rejected:** load balancer allowlist of Cloudflare ranges plus Authenticated Origin Pulls. It needs no new component, but the origin stays internet-facing; the ranges are shared by every Cloudflare customer, so a per-hostname client certificate becomes mandatory and must be rotated; and requiring client certificates on that listener breaks the QA builds that connect directly.

## Files

- `network/alb-sg.tf`: no `0.0.0.0/0` inbound. `allow_cloudflare_ranges` (migration and rollback) and `qa_direct_cidrs` (office, temporary).
- `network/cloudflare.tf`: tunnels, DNS switch per hostname, Access, SSL strict.
- `network/cloudflared.yaml`: connector for EKS. The blog server runs the same connector as a system service.

## What remains

- QA builds reach the load balancer from the office only. Testers at home lose it, so tell the mobile team first.
- Delete the `admin.learnapp.example` ingress rule when admin moves, or the QA path still serves it.
- Shell access is SSM Session Manager (logged). No SSH for the agency.
- If Access or Google is down, platform engineers use `kubectl port-forward` (audited).
- Release the blog server's public IP after the move. It is already known.
- Services inside the cluster can still reach each other; network policies are a later step.

Assumptions: `ingress-nginx` holds a valid certificate for `api.learnapp.example` (the test hostname step proves it); `admin-tool` is a service on port 80 in namespace `admin`; staff and marketing use Google Workspace groups; the WordPress database is reachable inside the VPC.
