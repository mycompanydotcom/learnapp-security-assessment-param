# learnapp security take-home

**Look first:** [`part1-cloudflare/FINDINGS.md`](part1-cloudflare/FINDINGS.md) (live web shell, SQL injection, four accounts taken over) and [`part4-vulnscan/SCAN.md`](part4-vulnscan/SCAN.md) (unauthenticated code execution and an AWS account takeover path).

## What I did

| Part | Done | Proof |
|---|---|---|
| [1](part1-cloudflare/) | Eight attack patterns, new WAF and rate limit rules, Cloudflare Tunnel design, rollout | `replay.py` agrees with 2693 of 2693 recorded actions on the old rules; the new rules block no legitimate request in the sample |
| [2](part2-incident/) | Timeline, containment that keeps the job running, EventBridge rule | The rule's logic matches all 22 attacker events and no job event |
| [3](part3-secrets/) | Terraform, manifests, two-user rotation, Argo CD and CI guardrails, AI draft review | `terraform validate`, `kubeconform`, `actionlint` |
| [4](part4-vulnscan/) | Scans, triage, fixes for the two worst issues | Exploit works before, blocked after; 7 tests pass |
| [5](part5-design/DESIGN.md) | Target, top risks, six-month plan, ownership | |

Run all checks: `scripts/check.sh` (also in GitHub Actions on every push).

## What I cut, and why

- **Nothing is applied.** No cloud or Cloudflare account, so no `terraform plan`, and Cloudflare has not parsed the rule expressions. The replay is a simulation and skips managed rules.
- **Application fixes** behind credential stuffing and voucher guessing (MFA, per-account limits) are described, not written: there is no application code for them.
- **History cleanup** is a runbook, not run.
- **Part 4** fixes two issues as asked. SQL injection and the other blockers are listed with dates.
- Rotation and Access were not exercised against live services.

## Assumptions to confirm

- QA builds are used from the office; `admin-tool` is a Kubernetes service.
- The blog server is EC2, and so is the report job's host.
- The database is PostgreSQL reachable from private subnets, with an admin secret outside `prod/orders-api/`.
- `bump-and-push.sh` promotes the image tagged with the commit SHA.

One deliberate difference from the brief: `orders-api` pods get no AWS role; only External Secrets assumes a per-namespace reader role ([why](part3-secrets/DESIGN.md)).

Cost ideas, not implemented, are at the end of [Part 5](part5-design/DESIGN.md). AI use: [`AI-USAGE.md`](AI-USAGE.md). All values in this repository are fictional.
