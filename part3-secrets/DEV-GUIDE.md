# Add a new secret in 3 steps

Same day, no ticket. You can set a production value; you can never read one back.
Example: `orders-api` needs `payment-webhook-key`.

## 1. Declare it (small pull request)

Add the name to `app_secret_names` in Terraform. A code owner reviews it, and the platform's Terraform pipeline creates an empty secret on merge.

```hcl
app_secret_names = ["payment-webhook-key"]
```

## 2. Set the value

Assume the writer role (your company sign-in), then type the value at the prompt. It never appears in shell history, git or chat.

```bash
read -rs VALUE && printf '%s' "$VALUE" | aws secretsmanager put-secret-value \
  --secret-id prod/orders-api/payment-webhook-key \
  --secret-string file:///dev/stdin && unset VALUE
```

## 3. Use it (second pull request)

Keep app secrets in their own `ExternalSecret`, so a mistake here can never stop the database password from refreshing.

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: orders-api-app-secrets
  namespace: orders
spec:
  refreshInterval: 5m
  secretStoreRef: {kind: SecretStore, name: orders-secrets-manager}
  target: {name: orders-api-app-secrets}
  data:
    - secretKey: PAYMENT_WEBHOOK_KEY
      remoteRef: {key: prod/orders-api/payment-webhook-key}
```

In the Deployment, add the variable, and add `orders-api-app-secrets` to the Reloader annotation:

```yaml
- name: PAYMENT_WEBHOOK_KEY
  valueFrom:
    secretKeyRef: {name: orders-api-app-secrets, key: PAYMENT_WEBHOOK_KEY}
```

Merge. A lead syncs production.

## Check

```bash
kubectl -n orders get externalsecret orders-api-app-secrets
```

`Ready=True` means it arrived. You do not need permission to print it.

## Rules

- Never put a value in git, chat, a ticket or a command argument.
- To change a value, repeat step 2; pods restart by themselves within minutes.
- If a value leaked, tell the security channel at once. Nobody is in trouble for reporting.
