# quote-service: scan, triage and fixes

**Bottom line: do not release.** One unauthenticated request runs code as root, and a pull request from any fork can take over the AWS account. Both are fixed in [`fixes.diff`](fixes.diff); other blockers remain.

## 1. Commands and versions

Run from outside the clone (`git clone quote-service.bundle quote-service`). gitleaks 8.30.0, trivy 0.69.1 (outside the compromised 0.69.4-0.69.6), semgrep 1.151.0, checkov 3.2.500, Docker 29.10.2.

```bash
gitleaks git --redact --report-format json --report-path gitleaks.json quote-service
trivy fs --disable-telemetry --scanners vuln,secret,misconfig quote-service
semgrep scan --metrics=off --config p/python --config p/flask --config p/dockerfile --config p/terraform --config p/github-actions quote-service
checkov -d quote-service --skip-download --quiet --compact
touch quote-service/.env && docker build -t quote-service:scan quote-service
trivy image --disable-telemetry --scanners vuln,secret quote-service:scan
```

The empty `.env` is only so the build works (remove it afterwards).

## 2. Triage

| Finding | Where | Found by | True? | Severity here | Why |
|---|---|---|---|---|---|
| Unauthenticated code execution (YAML load, PyYAML 5.3.1, CVE-2020-14343) | `app.py:87` | trivy (version) | TP | **Critical** | Proven: one request ran `id` as root |
| `pull_request_target` runs PR code with an AWS role | `ci.yml:3-21` | semgrep | TP | **Critical** | Any fork PR gets the role |
| CI role allows `*` on `*` | `infra/main.tf:120-131` | checkov | TP | **Critical** | That role is the account |
| CI role trusts `repo:learnapp/*`, no `aud` | `infra/main.tf:107-111` | **manual** | TP | **Critical** | Every repository in the org |
| AWS key in git history | `config.py:2-3` @`9452476` | gitleaks | TP | **Critical** | Deleting the line did not remove it |
| Image contains `.git` (with that key) and `.env` | `Dockerfile:6-7` | **manual** | TP | **High** | Anyone who pulls the image gets the key |
| SQL injection in search | `app.py:79` | semgrep | TP | **High** | Proven with a `UNION SELECT` |
| Export bucket readable by anyone | `infra/main.tf:32-44` | trivy, checkov | TP | **High** | Unless the content is meant to be public |
| Database port 5432 open to the world | `infra/main.tf:53-59` | **manual** (no scanner) | TP | **High** | Direct access to the database host |
| Python 3.8 base image, end of life (233 critical, 3366 high OS entries) | `Dockerfile:1` | trivy image | TP | Medium | No more fixes; most packages are unreachable |
| Container runs as root | `Dockerfile` | trivy, semgrep, checkov | TP | Medium | Made the code execution worse |
| IMDSv1 allowed, disk not encrypted | `infra/main.tf:75-82` | trivy, semgrep, checkov | TP | Medium | No instance role today |
| Mutable action tags | `ci.yml:14,17` | semgrep | TP | Medium | Fixed with the CI change |
| paramiko 2.4.0 (2 critical/high CVEs) | `requirements.txt:5` | trivy | TP | Low | Never imported, and the bugs are in server mode: remove it |
| Werkzeug and Flask CVEs | `requirements.txt:1-2` | trivy | TP | Low | Update normally |
| AWS key in test fixture | `tests/fixtures/fake_credentials.json` | gitleaks, checkov | **FP** | None | Fake, used only for a shape test |
| MD5 cache key | `app.py:50` | semgrep | **FP** | None | Not a security use |
| Binds to 0.0.0.0 | `app.py:103` | semgrep | **FP** | None | Needed in a container; production uses gunicorn |
| `subprocess` in `/api/version` | `app.py:62` | manual check | **FP** | None | Fixed arguments, no input |
| Healthcheck, EC2 monitoring, rule descriptions | several | trivy, checkov | noise | Low | Not security risks here |

Not security, but it also blocks release (manual): under gunicorn `init_db()` never runs, so `/api/quotes` returns 500; and the app host only has the database security group, so port 8080 is closed.

## 3. The two fixes, and why these two

Both let an outsider take control today with no credentials: one of the service, one of the whole account. SQL injection reaches a table of quotes; these reach everything.

- **Code execution:** `yaml.safe_load`, PyYAML 6.0.2, a bearer token on import (closed if unset), 64 KB limit, input checks.
- **CI takeover:** `pull_request` with a read-only token and no AWS role, pinned action, exact `sub` and `aud`, wildcard policy removed.

**Verified** (branch `fix/rce-and-ci`, diff taken with `git diff main`):

| Check | Before | After |
|---|---|---|
| Exploit, no token (container with `--network none`) | code ran as root | HTTP 401, nothing ran |
| Exploit, valid token | code ran as root | HTTP 400, nothing ran |
| `pytest` | 4 tests | 7 passed, including the exploit |
| `actionlint`, `terraform validate`, `git apply --check` | | pass |
| SQL injection | works | **still works** (not fixed here) |

**Code cannot fix the leaked key.** In order: deactivate it today; read CloudTrail for it and for `quote-service-ci`; apply the Terraform; rotate anything that was in `.env`; delete old images; only then purge history with `git-filter-repo` (procedure in [`../part3-secrets/PLAN.md`](../part3-secrets/PLAN.md); not run here).

## 4. Release note to the developers

1. **Today, 16 Dec:** we deactivate the leaked AWS key. The release waits for the items in lines 2 and 3.
2. **By Fri 18 Dec:** merge `fix/rce-and-ci`, set `IMPORT_TOKEN`, send it from any import client.
3. **By Mon 21 Dec, blocking:** search injection, port 5432, public bucket, `.git`/`.env` in the image, the two start-up faults.
4. **Can wait until 15 Jan:** Python 3.12 slim image, non-root user, IMDSv2, disk encryption, library updates.
5. Unsure whether something blocks? Ask me; do not wait for the release day.

## 5. CI gate

| Scanner | Blocks a merge on | When |
|---|---|---|
| gitleaks | any new finding | every PR; full history weekly |
| semgrep | severity ERROR | every PR |
| trivy (dependencies, image) | critical or high **with a fix available** | PR and nightly |
| checkov | failed checks from an agreed list (public access, `*` policies, open ports) | PRs that touch `infra/` |

Old findings are baselined for 30 days so the gate starts by blocking new ones only.

**False positive:** suppress that one finding where scanners read it (`.gitleaksignore` fingerprint, `# nosemgrep: <rule>`, `#checkov:skip=<id>:<reason>`, `.trivyignore.yaml` with `expired_at`), with a reason. Security is a required reviewer for any new suppression, entries expire within 90 days, and the job is never switched off.
