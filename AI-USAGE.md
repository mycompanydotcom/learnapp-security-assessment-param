# AI usage

**Tool:** Claude Code (Anthropic), used in all five parts and the setup.

**How:** I set the constraints and made the decisions; Claude read the package, wrote the analysis, code and documents, and ran the queries, scanners, validators and tests. Nothing was applied to any cloud account.

## Where the AI was wrong, and how it was caught

1. **Voucher endpoint.** Its working notes said `/api/v1/vouchers/check`. Re-running the `jq` query before writing the rule showed `/api/v2/`. A rule or rate limit on `v1` would have protected nothing.
2. **Rotation parameter.** It planned `superuserSecretArn` for the AWS rotation app. `terraform validate` would have accepted it, since parameters are free-form. Reading the AWS CDK source showed `masterSecretArn`.
3. **Cost leaking into design.** An early plan rejected Cloudflare Tunnel partly because of NAT cost. I challenged it, and the choice was remade on security grounds; cost is now only a note.
4. **Counts and wording.** A draft said 34 low-severity probes (the query returns 30) and "130 valid voucher codes" (the log shows 130 `valid: true` answers, not distinct codes).

## What I rely on

Claims point to a query, a file and line, or a command that was run. What could not be run is listed in the README under "What I cut".
