# Incident: leaked AWS key of `svc-report-export`

**Bottom line:** someone copied four daily user exports (about 193 MB of names, emails, countries, subscription status) and was still active on 9 July through a **second key they created**. Revoking only the leaked key would not stop them.

## 1. Timeline (UTC, 2026)

| Time | Source | Key | What happened |
|---|---|---|---|
| 07 Jul 09:12 | developer | leaked | Key pushed to a public repository |
| 07 Jul 09:19:44 | 198.51.100.23 (aws-cli on Kali) | leaked | First attacker call, `GetCallerIdentity`, 7 minutes later |
| 09:20-09:21 | same | leaked | OK: `GetUser`, `ListAccessKeys`, `ListBuckets`. Denied: `ListUsers`, `ListAttachedUserPolicies` |
| 09:21-09:22 | same | leaked | Denied: `DescribeRegions`, 4 x `p3.2xlarge` in us-east-1 and eu-west-1 |
| 09:23-09:24 | same | leaked | OK: listed exports and reports, **downloaded `users-2026-07-06` and `-07`** |
| 09:25:24 | same | leaked | **OK: `CreateAccessKey`** (new key `AKIAI44QH8DHBEXAMPLE`) |
| 09:25-09:26 | same | leaked | Denied: attach `AdministratorAccess`, create user `support-backup`, `PutBucketPolicy` |
| 09:35:02 | 203.0.113.99 (Boto3) | leaked | `GetCallerIdentity` |
| 08 Jul 03:10 | 203.0.113.201 (Boto3) | new | OK: **downloaded `users-2026-07-08`** |
| 09 Jul 03:12 | 203.0.113.201 | new | OK: **downloaded `users-2026-07-09`** |
| 09 Jul 06:00 | | | We learn of it |

**Telling them apart.** The job comes from `192.0.2.200`, identifies as `aws-sdk-go-v2 app/report-exporter`, runs 02:00-02:07, and only lists and writes (18 events). It never reads an object. Everything else (22 events) is another address, another tool, another hour.

**Still a risk:** the new key is active; the leaked key is active and can overwrite reports; the copied data is gone for good. This export covers one IAM user, so other persistence is not ruled out.

## 2. Containment and rotation

Assumption: the job's VM is EC2 and its NAT address is stable.

1. **Deactivate `AKIAI44QH8DHBEXAMPLE`.** Check first: the job never used it.
2. **Access is cut here.** Add an inline deny to the user: everything unless `aws:SourceIp` is `192.0.2.200/32` (with `BoolIfExists aws:ViaAWSService=false`), and all `iam:*`. Check first: all 18 job events come from that address. Verify: the attacker's calls now fail; the leaked key still works for the job.
3. Search the organisation trail, all regions, for both key IDs and the three attacker addresses. List the user's keys. Look for new users, roles and policies.
4. Create role `report-exporter` (instance profile, IMDSv2): `s3:PutObject` on both buckets, `s3:ListBucket` on reports. **No `GetObject`.**
5. Move the job: remove the key from its config, run it once, confirm the files arrived and CloudTrail shows `AssumedRole`. Rollback: put the key back (the deny still limits it).
6. Confirm the next 02:00 run succeeds, before the customers' delivery time.
7. **Deactivate the leaked key.** Check first: `get-access-key-last-used` shows no use since step 5. Rollback: reactivate.
8. **Credentials deleted here**, after 7 good days: delete both keys, the policy and the user. Check first: no use of either key, seven successful role runs.
9. Clean up: purge `report-exporter/config/local.env` from history with `git-filter-repo` (runbook in [`../part3-secrets/PLAN.md`](../part3-secrets/PLAN.md); hygiene only, the key is already dead), turn on push protection, and send secret alerts to the on-call channel instead of an unread mailbox.

End state: no long-lived key for this job.

## 3. Detection

[`detection.json`](detection.json) is an EventBridge pattern: any call by `svc-report-export` from an address other than the job's. It would have fired at **09:19:44**, before any download. Deploy it in eu-west-1 **and** us-east-1 (IAM events), with state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` so read-only calls match. S3 reads need the data events that are already on. Target: an SNS topic that pages on-call.

Same logic against the export (22 hits, first at 09:19:44, no job events):

```bash
jq -r 'select(.userIdentity.userName=="svc-report-export" and .sourceIPAddress!="192.0.2.200")|[.eventTime,.eventName]|@tsv' cloudtrail.jsonl
```

## 4. Update for my manager

1. An AWS key was published on 7 July; an outsider used it to copy four days of user exports (names, emails, countries, subscription status).
2. They made a second key and were still downloading at 03:12 UTC today (9 July).
3. Done: scope confirmed from logs. Now: blocking their access without stopping the nightly job.
4. Pending: move the job off stored keys, check the rest of the account, clean the repository.
5. Please bring in Legal/privacy now (GDPR and UK GDPR: notify by **12 July 06:00 UTC**), plus Finance, customer success and the two enterprise account owners.
