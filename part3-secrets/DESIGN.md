# Target design

**Choice:** AWS Secrets Manager plus External Secrets Operator. Values live in one audited store, rotation is built in, apps keep reading environment variables, and three people have no extra cluster of their own to run.

```mermaid
flowchart LR
  subgraph today["Today"]
    chat["Chat and shared note"] --> laptop["Laptop with cluster-admin"] --> ks0["Hand-made Secret"]
    key["Static CI key, secretsmanager:*"]
  end
  subgraph target["Target"]
    dev["Developer: writer role, can set, cannot read"] --> sm["Secrets Manager, KMS key"]
    rot["Rotation function"] --> sm
    rot --> db[("Postgres")]
    sm --> eso["External Secrets: reader role for orders only"]
    eso --> ks["Kubernetes Secret"]
    ks --> pod["orders-api pods, no AWS permission"]
    pod --> db
    gha["GitHub Actions: OIDC, production environment"] --> ecr["ECR, push orders-api only"]
    ecr --> argo["Argo CD project orders"] --> pod
  end
  today -.->|"migrate, PLAN.md"| target
```

| Identity | How it authenticates | Can read values? |
|---|---|---|
| `orders-secrets-reader` | IRSA, one service account, `sub` and `aud` pinned | `prod/orders-api/*` only |
| Rotation function | Lambda role | The database and admin secrets |
| `orders-secrets-writer` | Developer SSO role | **No**, write only |
| `gha-deploy-oidc` | GitHub OIDC, `environment:production` | No |
| `break-glass` | Emergency only, alerted | Yes |

The secret's resource policy denies `GetSecretValue` to everyone else, administrators included.

**The pods get no AWS role.** The brief asks for a role the pods use; here the role belongs to the namespace and only External Secrets assumes it, which leaves a compromised pod with its own secret and nothing else.

**Limits.** Anyone who can create pods in `orders` can mount the Kubernetes Secret, so namespace RBAC matters. EKS should encrypt Secrets with KMS.

**Not chosen.** Vault: strong, but another critical system to run and upgrade. SOPS with KMS: ciphertext in git, no built-in rotation. Sealed Secrets: tied to a cluster key, no rotation, no access log per read.
