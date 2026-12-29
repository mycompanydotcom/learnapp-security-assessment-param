# Review of the AI draft: do not merge

Paths are under `ai-draft/`. It validates, and it would both leak secrets and cause an outage.

## Blockers

**1. Any pod in the cluster can assume the app role.** `terraform/main.tf:45-49` checks only `aud`.
```diff
  StringEquals = {
    "${local.eks_issuer}:aud" = "sts.amazonaws.com"
+   "${local.eks_issuer}:sub" = "system:serviceaccount:orders:orders-secrets-reader"
  }
```

**2. It reads every production secret.** `terraform/main.tf:65`
```diff
- Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/*"
+ Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/orders-api/*"
```

**3. Any branch or pull request can push production images.** `terraform/main.tf:97-99`
```diff
- StringLike = { "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:*" }
+ # inside StringEquals:
+ "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:environment:production"
```

**4. Outage on first rotation.** `ROTATION.md:3` uses one database user: the password changes while pods hold the old one, so every new connection fails until they restart. `ROTATION.md:6` claims zero downtime; `maxUnavailable: 0` does not help, because the old pods are "healthy" but cannot connect.
```diff
- ...single-user rotation Lambda for PostgreSQL
+ ...multi-user (alternating users) rotation Lambda, username and password read from the secret
```

**5. The rollback breaks things further.** `ROTATION.md:7` restores `AWSPREVIOUS` in Secrets Manager, but with one user the database already has the new password. The restored value no longer works. Fix comes with 4.

**6. The app never sees the new password.** `k8s/external-secrets.yaml:28` writes a Secret named `orders-db`; the app reads `orders-api-secrets` (`platform-gitops/apps/orders-api/deployment.yaml:26`). Rotation changes the database only.
```diff
-    name: orders-db
+    name: orders-db-credentials   # and point the Deployment at it
```

**7. Only the password is synced.** `k8s/external-secrets.yaml:30-34`. With two users the name changes too.
```diff
+    - secretKey: DB_USER
+      remoteRef: {key: prod/orders-api/db, property: username}
```

**8. The store is open to every namespace and cannot authenticate.** `k8s/external-secrets.yaml:3-15` is a `ClusterSecretStore`: any namespace can ask it for any secret its identity reads. It signs in as `external-secrets/external-secrets`, which no role in the draft trusts, while the role at `terraform/main.tf:35-53` is for pods that never call AWS.
```diff
- kind: ClusterSecretStore
+ kind: SecretStore        # namespace orders, serviceAccountRef: orders-secrets-reader
```

**9. It will not apply.** `k8s/external-secrets.yaml:2`, `:17` use `external-secrets.io/v1beta1`, which current operator releases [no longer serve](https://external-secrets.io/v3.0.0/guides/migration-3.0/).
```diff
- apiVersion: external-secrets.io/v1beta1
+ apiVersion: external-secrets.io/v1
```

**10. Rotation does not exist.** `ROTATION.md:3` says it is enabled, but the Terraform has no `aws_secretsmanager_secret_rotation` or function. Add them (see `terraform/rotation.tf`).

## Looks suspicious, is fine

- `terraform/main.tf:18-24`, root `kms:*`: the standard statement that lets IAM manage the key and prevents lock-out. I tighten it in my version, but it does not block.
- `terraform/main.tf:80`, a hard-coded thumbprint: AWS verifies GitHub's certificate against trusted authorities, so a stale value does no harm.
- `terraform/main.tf:113-117`, `ecr:GetAuthorizationToken` on `*`: the action has no resource-level permission.
- `terraform/main.tf:13`, KMS key rotation: harmless and good. It is not secret rotation.
- `ROTATION.md:5`, Reloader `auto`: works; naming the Secret is only tidier.

## How we use AI next time

Treat its output as an untrusted pull request: before review, the author answers "who can assume each role?" and "what breaks when this value changes?" against our real manifests.
