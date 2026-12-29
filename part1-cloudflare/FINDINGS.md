# Part 1 findings

**Bottom line:** four High patterns reached the origins. Today's rules stop only basic probes, and they also block real users. The new `zone.tf` stops what the edge can stop. Credential stuffing and voucher guessing need application fixes.

The log is a 7-day sample (7 to 13 July 2026), so every count is a lower bound. `LOG` below is `http-requests.jsonl` from the package (not committed).

| # | Pattern | Severity | Requests | Stopped today? | After the change |
|---|---|---|---|---|---|
| 1 | Web shell on the blog server | High | 16 | No | Blocked |
| 2 | SQL injection on search | High | 18 | No | Blocked |
| 3 | Credential stuffing | High | 900 | No | Blocked by network only |
| 4 | Voucher code guessing | High | 640 | No | Blocked by client check only |
| 5 | WordPress password guessing | Medium | 422 | No (12 GETs challenged) | Blocked or challenged |
| 6 | Log4Shell probes | Medium | 46 | Blog only (10) | Blocked |
| 7 | Path traversal | Low | 14 | Blog only (3) | Managed rules |
| 8 | `.env`, `.git`, `/api/v0` probes | Low | 30 | Yes | Blocked |

## 1. Web shell: High, someone already runs commands on the blog server

`/blog/wp-content/uploads/2026/07/cache.php`, 198.51.100.210 and .211 (AS64504), all HTTP 200, 7 to 13 July. Responses show `id`, `wp-config.php` (database password), `env` (AWS access key) and three accepted binary uploads.

```bash
jq -r 'select(.path|test("/wp-content/uploads/.*[.]php"))|[.ts,.clientIP,.query,.status,.responseNote]|@tsv' $LOG
```

**Beyond the WAF, today:** treat the server as compromised. Isolate it and rebuild it (do not clean it). Rotate the database password, the AWS key, WordPress salts and all WordPress passwords, and check CloudTrail for that key. Disable PHP execution in `uploads`. Find the entry point: the sample has no upload request, and the shell was already answering at 01:28 on 7 July.

## 2. SQL injection: High, the payload reaches the database

203.0.113.200 (AS64502) on `/api/v1/search`: 12 `UNION SELECT email,password_hash FROM users` and 6 `' OR '1'='1`, all HTTP 500 with database errors ("column count mismatch"). The attacker is one column count away from a user dump. It got through because "Skip WAF for API" turns the managed rules off.

```bash
jq -r 'select(.path=="/api/v1/search" and (.query|test("UNION|%27%20OR")))|[.clientIP,.status,.responseNote]|@tsv' $LOG | sort | uniq -c
```

**Beyond the WAF:** parameterise the query, return generic errors, give the search database user no access to `users`, and search database logs for a successful `UNION` (none in this sample).

## 3. Credential stuffing: High, four accounts were taken over

10 July 13:00 to 14:06: 900 logins from 60 IPs (AS64501), 896 failed and 4 succeeded (198.51.100.102, .138, .139, .140). At most 4 per minute per IP, so no rate limit can see it.

```bash
jq -sc 'map(select(.clientASN==64501))|{requests:length, ips:(map(.clientIP)|unique|length), ok:map(select(.status==200)|.clientIP)}' $LOG
```

**Beyond the WAF:** lock those 4 accounts, end their sessions, reset passwords and tell the users and the privacy owner. Add MFA, breached-password checks and per-account throttling. The network block stops working the day the attacker moves.

## 4. Voucher guessing: High, 130 guesses were valid

198.51.100.77 (AS64503, `python-httpx`): 640 calls to `POST /api/v2/vouchers/check`, 130 answered `"valid": true`. At most 3 per minute.

```bash
jq -sc 'map(select(.path|endswith("/vouchers/check")))|{requests:length, ips:(map(.clientIP)|unique), valid:(map(select(.responseNote|test("true")))|length)}' $LOG
```

**Beyond the WAF:** see "Rate limiting gaps". Void the guessed codes and reverse any redemption made from them.

## 5. WordPress password guessing: Medium, no success seen

203.0.113.45 and .46 (AS64500): 260 `POST /blog/wp-login.php` ("incorrect password") and 150 `POST /blog/xmlrpc.php`, each carrying about 500 guesses (all refused). The challenge only matched GET, and the xmlrpc block was disabled.

```bash
jq -r 'select(.path|test("wp-login|xmlrpc"))|[.clientIP,.method,.path,.status]|@tsv' $LOG | sort | uniq -c
```

**Beyond the WAF:** MFA for WordPress users; find the plugin that needs xmlrpc and allow its source addresses only, or remove it.

## 6. Log4Shell probes: Medium, a critical bug if anything is vulnerable

46 requests from 203.0.113.200 carry `${jndi:ldap://...}` in the User-Agent: 36 reached the API, 10 were blocked on the blog.

```bash
jq -r 'select((.userAgent+.query)|contains("${jndi:"))|[.clientIP,.host,.securityAction]|@tsv' $LOG | sort | uniq -c
```

**Beyond the WAF:** confirm no Java service uses a vulnerable Log4j and check egress logs for connections to 203.0.113.200:1389.

## 7 and 8. Traversal and probes: Low, nothing was returned

Same attacker: `../../../etc/passwd` 11 times on search ("empty result"), 3 times on the blog (blocked). A scanner (`zgrab`) made 30 requests for `.env`, `.git`, `wp-config.php.bak`, `phpinfo.php` and `/api/v0`; all got 403.

```bash
jq -r 'select((.query|test("[.][.]%2F")) and (.path|test("uploads")|not))|[.clientIP,.path,.status]|@tsv' $LOG | sort | uniq -c
jq -s 'map(select(.userAgent|test("zgrab")))|length' $LOG
```

## The current rules also hurt real users

- **85 Android media downloads blocked** (85 IPs, DE/ES/FR/IT/PL): the downloader sends plain `okhttp`. Fixed by exempting exactly that request.
- **14 school logins rate limited:** 44 logins in 55 s from one NAT address against a limit of 30. Raised to 100.

```bash
jq -r 'select((.securityAction=="block" or .securityAction=="rate_limit") and (.clientASN<64500 or .clientASN>64504) and (.userAgent|test("zgrab")|not))|[.securityRule,.path]|@tsv' $LOG | sort | uniq -c
```

## Rules removed or changed

| Old rule | Change and reason |
|---|---|
| 1 Office skips WAF on wp-admin | Removed: no rule needed skipping, and it bypassed every later rule |
| 2 Skip WAF for API | Now skips only Bot Fight Mode; managed rules apply to the API |
| 6 Threat score above 30 | Removed: Cloudflare now always reports [`cf.threat_score`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.threat_score/) as 0 |
| 8 wp-config probes | Merged into the dotfile rule |
| 10 to 12 Old IOC lists | Removed: benchmarking addresses, no hits, stale |
| 17 Disabled scraper block | Removed: disabled, no hits |
| 9 Verified bots | Moved below the blocks |

17 of 20 custom rules are used.

## Rate limiting gaps (task 3)

The voucher check has **no rate limit**, and the login limit covered `v1` but not `v2`. Without one, codes can be guessed freely; 1 in 5 guesses was valid, so the codes themselves are too easy.

For the attacker seen here, **rate limiting is the wrong tool**: at 3 requests per minute it looks like a person. The fix is in the application: require login, limit attempts per account, use long random single-use codes and answer used and invalid codes alike.

I still use the free second slot as a backstop against a fast version: 60 per minute per IP, blocked for 10 minutes. It sits above the largest honest burst seen (44 in 55 s). The sample has no honest voucher traffic, so tune it on full logs. Login: 100 per minute, blocked for 60 s (normal is 2 to 6).

## Tokens in URLs (task 4)

1. HTTPS protects the URL only on the wire: `access_token` is written to edge, load balancer and ingress logs (this log holds all 207), and anyone who reads them can replay it.
2. Each token is a `media:read` JWT naming the user, valid 15 minutes (`exp` is 900 s after the request).
3. Application (with v6): send it in the `Authorization` header, or issue a single-use URL bound to one lesson.
4. Edge (before v6): a Transform Rule moves the token into a header and strips it from the URL, once the API reads the header.
5. Until both exist, keep query strings out of our own logs (nginx `log_format` with `$uri`) and limit who can read the others.

## Proof

`python3 replay.py $LOG` evaluates the expressions in `zone.tf` against every request. It is a simulation, not Cloudflare's engine. Run on the original `zone.tf` (first commit) it agrees with the recorded action on 2693 of 2693 requests it models.

```text
pattern                    requests  stopped  if rotated
1 web shell                      16       16          16
2 SQL injection                  18       18          18
3 credential stuffing           900      900           0
4 voucher guessing              640      640           0
5 WordPress brute force         422      422         422
6 Log4Shell probes               46       46          46
7 path traversal                 14       14           0
8 config/secret probes           30       30          30

legitimate requests: 649, blocked or challenged: 0
```

"If rotated" means new addresses and a browser User-Agent. The zeros are the honest limit: patterns 3 and 4 need the application fix, and 7 relies on the managed rules, which the script does not simulate.
