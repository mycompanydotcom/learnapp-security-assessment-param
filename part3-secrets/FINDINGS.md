# Part 3 findings

**Bottom line:** a live payment key is in git, and one never-rotated CI key can read every secret in the account. Paths are under `platform-gitops/`.

| Sev | Finding | Evidence | Why it matters |
|---|---|---|---|
| Critical | Live payment provider key in plain text | `apps/payments/values.yaml:9` | Anyone with repo access, a clone or old history can move money |
| Critical | CI IAM key has `secretsmanager:*` and `ecr:*` on `*` | `iam/gha-deploy-policy.json:4-5` | One leak gives every secret and every image |
| Critical | That long-lived key (from 2023) is used by pull request runs | `.github/workflows/deploy.yml:5`, `:14-16` | Anyone who can push a branch can change the workflow or script and take the key |
| High | Secrets sent by chat | `docs/secrets-runbook.md:6` | Kept in chat history and exports |
| High | Applied from laptops with cluster-admin, value on the command line | `docs/secrets-runbook.md:7-10` | Shell history, no review, no audit of who knew what |
| High | All values copied into a note every engineer can open | `docs/secrets-runbook.md:13` | No least privilege; leavers keep the values |
| High | No rotation, ever | `docs/secrets-runbook.md:16` | Any earlier exposure still works |
| High | Argo CD `default` project | `argocd/application-orders-api.yaml:7` | Any repository, namespace or cluster object is allowed |
| Medium | Password read once at start, user name fixed, no restart on change | `apps/orders-api/deployment.yaml:21-27` | Rotation would cause an outage |
| Medium | Automatic sync with prune and self-heal from `main` | `argocd/application-orders-api.yaml:10`, `:16` | A bad merge reaches production with no second look |
| Medium | Actions pinned to tags; no `permissions` block | `.github/workflows/deploy.yml:11-12`, `:19` | A moved tag runs attacker code with the key |
| Low | Pod uses the `default` service account | `apps/orders-api/deployment.yaml:14` | Any permission given to `default` reaches this pod |
| Low | No probes, resource requests or disruption budget | `apps/orders-api/deployment.yaml:15-31` | Restarts are not safe |

**First action, today:** rotate the payment key at the provider, check its transaction log, then remove it from the file and from history (runbook in [`PLAN.md`](PLAN.md)). Removing the line alone does not help: the value stays in history.
