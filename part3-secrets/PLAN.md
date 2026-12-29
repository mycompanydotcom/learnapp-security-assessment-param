# Rollout plan

| Phase | When | Do | Measure | Rollback |
|---|---|---|---|---|
| 0 | This week | Rotate the payment key and clean history (below). Replace the CI key with OIDC, then delete the IAM user. Freeze the shared note. List secret names per namespace | Old key and CI key both fail | Re-enable the CI user (deactivate first, delete after a week) |
| 1 | Weeks 1-2 | Terraform, External Secrets, `orders-api` reads the **same** values from Secrets Manager | ExternalSecret ready, no error change | Deployment points back at `orders-api-secrets` |
| 2 | Week 3 | Two-user rotation, twice (`ROTATION.md`) | Auth failures zero, one user connected | Move `AWSCURRENT` back |
| 3 | Weeks 4-10 | Other services in waves of about 5, low risk first | Services moved, secrets rotated | Per service, same as phase 1 |
| 4 | Week 8 on | Remove direct `kubectl` secret writes; CI rejects `kind: Secret` in git; alert on unexpected `GetSecretValue` | Manual changes zero | Disable the check |

**Rotating existing secrets without a big bang:** each service first moves with its current value, then rotates on its own day. Order by exposure: values in git or chat, then the shared note, then the rest. Two or three per week. Third-party keys that allow two active keys rotate by overlap; others need a planned window.

Progress numbers: services migrated, secrets rotated in the last 90 days, people who can read production values, time to add a secret.

## Removing a leaked value from git history

Rotate first. A rotated secret is harmless in history, so this is extra protection, and it has costs: all later commit hashes change, signatures and old pull request diffs are lost.

1. Rotate, confirm the old value fails, remove it from the current files (otherwise Argo CD deploys the rewrite).
2. Pause pushes, merge or close open pull requests, warn everyone with a clone.
3. In a fresh clone with [git-filter-repo](https://github.com/newren/git-filter-repo) 2.47 or later:
   ```bash
   git-filter-repo --sensitive-data-removal --replace-text ../secrets.txt
   ```
   `secrets.txt` lists the old values, stays outside the repository and is deleted afterwards. For a whole file use `--invert-paths --path <file>`.
4. `gitleaks git .` must be clean.
5. An owner lifts branch protection, runs `git push --force --mirror origin` (rejected `refs/pull/*` are expected), and restores protection.
6. Everyone clones again, or an old clone pushes the value back. Check forks.
7. Ask GitHub Support to remove cached views only if rotation cannot remove the risk.
8. Turn on push protection.

Procedure: [GitHub, removing sensitive data](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository). Not run here: this exercise has no copy of that history.
