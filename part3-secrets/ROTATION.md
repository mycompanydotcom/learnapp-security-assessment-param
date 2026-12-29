# Zero-downtime database password rotation

**Approach: two database users that take turns** (`orders_app`, `orders_app_clone`). Each rotation sets a new password on the user that is *not* in use, then points the secret at it. The pods' current credentials keep working until the rotation after that.

With a single user, the password changes at once while pods still hold the old one. Open connections survive, but every new connection fails until the pods restart.

**Pickup:** External Secrets refreshes every 5 minutes, Reloader restarts the Deployment (one extra pod, none removed until the new one is ready), and each new pod reads user and password at start. Connections peak at 4 x 20 = 80; check `max_connections` leaves room.

## Order

Prerequisites: an admin secret outside `prod/orders-api/`, and schema migrations that do not run as `orders_app` (objects would belong to whichever user created them).

1. Put today's credentials into `prod/orders-api/db` (JSON with `engine`, `host`, `username`, `password`, `dbname`, `masterarn`). Deploy `k8s/`. Pods now read both values from the new Secret. No password has changed. *Rollback:* point the Deployment back at `orders-api-secrets`.
2. Apply with `enable_rotation = true`. Nothing rotates yet.
3. In business hours: `aws secretsmanager rotate-secret --secret-id prod/orders-api/db`. The function creates the clone user, tests it and moves `AWSCURRENT`.
4. Wait for the rollout: `kubectl -n orders rollout status deploy/orders-api`.
5. **Check before any old credential stops working:**
   - all three pods started after the secret changed, and are ready;
   - no authentication failures in app or database logs;
   - only the new user holds application connections:
     ```sql
     SELECT usename, client_addr, count(*) FROM pg_stat_activity
     WHERE datname = current_database() GROUP BY 1, 2;
     ```
   - nothing else uses `orders_app` (jobs, reports, people with the shared note).
6. Rotate a **second** time. This changes `orders_app`'s password and kills the one that sat in chat and the shared note. Repeat steps 4 and 5.
7. After that the monthly schedule runs by itself.

**Rollback after a rotation:** move `AWSCURRENT` back with `update-secret-version-stage`. The previous user was not touched, so it still works. After step 6 this is also true for the version from step 3, but the original shared password is gone for good, which is the point.

**Alerts:** rotation function errors (`rotation.tf`), ExternalSecret not ready, pods restarting, database authentication failures.

Files: `k8s/externalsecret.yaml`, `deployment.yaml`, `pdb.yaml`, `platform-secretstore.yaml`; `terraform/rotation.tf`.
