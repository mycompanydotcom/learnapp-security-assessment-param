# learnapp security design

**Bottom line:** close the open doors and long-lived keys in the first two months, so the SOC 2 observation period starts on controls that already run.

## 1. Target

```mermaid
flowchart LR
  subgraph staff["Trust boundary: staff"]
    idp["Google Workspace SSO and MFA"]
    bg["Break-glass, sealed, alerted"]
  end
  subgraph gh["Trust boundary: GitHub"]
    repo["Protected repos"] --> ci["Actions, OIDC"]
  end
  subgraph edge["Trust boundary: Cloudflare"]
    waf["WAF, rate limits, Access, Tunnel"]
  end
  subgraph aws["Trust boundary: AWS account, private network"]
    ecr["ECR, scanned images"] --> argo["Argo CD projects"] --> eks["EKS workloads"]
    sm["Secrets Manager, KMS"] --> eks
    eks --> data["RDS and S3, encrypted"]
    logs["CloudTrail, app and edge logs"] --> det["GuardDuty, alerts to on-call"]
  end
  users["Customers"] --> waf --> eks
  idp --> waf
  idp --> argo
  idp --> aws
  bg --> aws
  ci --> ecr
  eks --> logs
  logs --> ev["Compliance platform: evidence"]
  gh --> ev
  idp --> ev
```

## 2. Top five risks

| # | Risk (seen in) | Control |
|---|---|---|
| 1 | Long-lived and leaked keys (Parts 2, 3, 4) | OIDC and roles only, secret scanning with push protection, alerts that page |
| 2 | Code and CI that outsiders can run (Parts 1, 4) | Merge gates, no secrets on PR jobs, patched and rebuilt hosts |
| 3 | Too much access for people and pipelines (Parts 3, 4) | SSO with least privilege, no shared notes, quarterly access review |
| 4 | Origins and admin reachable around the edge (Part 1) | Tunnel only, Access with MFA |
| 5 | Nobody sees the alert (Parts 1, 2) | Central logs, GuardDuty, owned on-call channel, response runbooks |

## 3. Plan

**Me** = I build it. **Platform** = I build, they review. **Hand-off** = someone else builds it.

| Phase | Ships | Who | Auditor evidence |
|---|---|---|---|
| 0-2 months | Remove static keys and the leaked ones | Platform | IAM credential report |
| | Rotate exposed secrets; secrets standard for `orders-api` | Platform | Rotation history |
| | Origin lock and admin Access | Platform | Configuration, Access logs |
| | Branch protection, scanning gates | Me | Protected-branch settings, gate runs |
| | Organisation CloudTrail to a locked bucket, GuardDuty, alert routing | Me | Trail config, tickets from alerts |
| | Incident runbook and one exercise | Me | Exercise notes |
| 2-4 months | All services on the standard, rotation on schedule | Platform, service owners **hand-off** (they know their code) | Inventory with rotation dates |
| | SSO everywhere, first access review | Me; HR **hand-off** for joiner/leaver | Signed review |
| | Vulnerability SLAs, image rebuild routine | Me | Age of open findings |
| | Policies, risk register, supplier list in the compliance platform | Me; legal **hand-off** | Approved documents |
| 4-6 months | Backup restore test, recovery objectives | Platform | Restore record |
| | External penetration test, **hand-off** (independence) | Vendor | Report and fixes |
| | SOC 2 readiness check; ISO 27001 scope and statement of applicability | Me | Gap list, closed items |

**Deliberately later:** a SIEM (volume does not justify it yet; alerts and Athena suffice), service mesh and full network policies (large change, low return before the doors are closed), data loss tooling, bot management, Vault.

## 4. First 30 days, with my own hands

1. Delete the CI access key after moving to OIDC; inventory and deactivate unused IAM keys.
2. Rotate the leaked and in-git secrets.
3. Turn on push protection and the gitleaks gate in every repository.
4. Organisation trail, GuardDuty and one alert channel with a named owner, plus the Part 2 rule.
5. Apply the Part 1 rules and the security group change.

## 5. Developer friction

- **Merge gates.** Cheap because they block only new high findings, run in minutes, show the fix, and a false positive takes one reviewed line.
- **No direct production access or hand-made secrets.** Cheap because a new secret is a same-day, three-step change with no ticket, read access to logs stays easy, and emergency access exists and is quick, though alerted.

## Cost notes (ideas, not implemented)

The design was not shaped by these; they keep the roughly $40k budget for what matters. Prices are not quoted because I did not check them.

- Use what is already paid or free: Cloudflare Pro, Zero Trust free tier, open-source scanners.
- Secrets Manager for rotating secrets; Parameter Store for static ones.
- One KMS key per team, not per secret (trade-off: wider blast radius).
- EventBridge and Athena before a SIEM; move old logs to colder storage.
- Watch media traffic through NAT.
- Fix voucher and login abuse in the application before buying bot management.
