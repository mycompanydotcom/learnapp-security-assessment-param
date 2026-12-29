#!/usr/bin/env python3
"""Replay the request log against the rules in zone.tf.

Usage: python3 replay.py path/to/http-requests.jsonl [zone.tf]

With a second argument it replays that file instead and counts how often the
simulation agrees with the action recorded in the log. Run it on the original
zone.tf (first commit) to check the simulator itself.

This is a simulation, not Cloudflare's engine: it reads the expressions from
zone.tf, evaluates the functions and operators they use, and approximates rate
limits per client IP. It does not simulate the Managed Ruleset or Bot Fight Mode.
"""

import json
import re
import sys
from collections import defaultdict, deque
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import unquote

ZONE = Path(__file__).with_name("zone.tf")
FIELDS = {
    "http.host": "host",
    "http.request.method": "method",
    "http.request.uri.path": "path",
    "http.request.uri.query": "query",
    "http.user_agent": "userAgent",
    "ip.src": "clientIP",
    "ip.src.asnum": "clientASN",
    "ip.src.country": "clientCountry",
}
FUNCTIONS = {
    "lower": lambda s: s.lower(),
    "url_decode": unquote,
    "starts_with": lambda s, prefix: s.startswith(prefix),
}
TOKEN = re.compile(r'\s*("(?:[^"\\]|\\.)*"|[(){},]|[^\s(){},"]+)')


def parse(expression):
    """Turn a rules-language expression into a function of one log record."""
    tokens = TOKEN.findall(expression)
    pos = 0

    def take(expected=None):
        nonlocal pos
        token = tokens[pos]
        if expected and token != expected:
            raise ValueError(f"expected {expected!r}, got {token!r} in {expression}")
        pos += 1
        return token

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def either():
        node = both()
        while peek() == "or":
            take()
            node = (lambda a, b: lambda r: a(r) or b(r))(node, both())
        return node

    def both():
        node = negation()
        while peek() == "and":
            take()
            node = (lambda a, b: lambda r: a(r) and b(r))(node, negation())
        return node

    def negation():
        if peek() == "not":
            take()
            inner = negation()
            return lambda r: not inner(r)
        if peek() == "(":
            take()
            node = either()
            take(")")
            return node
        return comparison()

    def comparison():
        left = value()
        if peek() == "eq":
            take()
            right = value()
            return lambda r: left(r) == right(r)
        if peek() == "gt":
            take()
            right = value()
            return lambda r: left(r) > right(r)
        if peek() == "contains":
            take()
            right = value()
            return lambda r: right(r) in left(r)
        if peek() == "in":
            take()
            take("{")
            items = []
            while peek() != "}":
                items.append(take().strip('"'))
            take("}")
            if any("." in item for item in items):
                nets = [ip_network(item) for item in items]
                return lambda r: any(ip_address(left(r)) in net for net in nets)
            return lambda r: str(left(r)) in items
        return left

    def value():
        token = take()
        if token.startswith('"'):
            text = re.sub(r"\\(.)", r"\1", token[1:-1])
            return lambda r: text
        if token.isdigit():
            return lambda r: int(token)
        if token in FUNCTIONS:
            take("(")
            args = [value()]
            while peek() == ",":
                take()
                args.append(value())
            take(")")
            return lambda r: FUNCTIONS[token](*(a(r) for a in args))
        if token == "cf.client.bot":
            return lambda r: False  # not recorded in the log
        if token == "cf.threat_score":
            return lambda r: 0  # Cloudflare: always 0
        key = FIELDS[token]  # unknown field: fail loudly
        return lambda r: r[key]

    node = either()
    if pos != len(tokens):
        raise ValueError(f"unparsed input in {expression}")
    return node


def hcl_string(text):
    return text.replace('\\"', '"').replace("$${", "${").replace("\\\\", "\\")


def blocks(source, opening):
    """Yield the body of every block that starts with `opening`, by brace depth."""
    for match in re.finditer(opening, source, re.M):
        depth, in_string, i = 1, False, match.end()
        while depth:
            char = source[i]
            if in_string:
                if char == "\\":
                    i += 1
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            i += 1
        yield source[match.end() : i - 1]


def load_rules(resource, zone):
    source = "\n".join(
        line for line in zone.read_text().splitlines() if not line.lstrip().startswith("#")
    )
    body = next(blocks(source, rf'^resource "cloudflare_ruleset" "{resource}" \{{'))
    rules = []
    for block in blocks(body, r"^\s*rules \{"):  # `dynamic "rules"` is off by default
        def attr(name, block=block):
            found = re.search(rf'^\s*{name}\s*=\s*("(?:[^"\\]|\\.)*"|[^\s#]+)', block, re.M)
            return found.group(1) if found else None

        if attr("enabled") != "true":
            continue
        rules.append(
            {
                "name": hcl_string(attr("description")[1:-1]),
                "match": parse(hcl_string(attr("expression")[1:-1])),
                "action": attr("action")[1:-1],
                "skip_rest": attr("ruleset") == '"current"',
                "period": int(attr("period") or 0),
                "limit": int(attr("requests_per_period") or 0),
                "timeout": int(attr("mitigation_timeout") or 0),
            }
        )
    return rules


def evaluate(records, custom, limits):
    """Return one (action, rule name) per record; action is None when let through."""
    window, blocked_until, results = defaultdict(deque), {}, []
    for record in records:
        verdict = (None, None)
        for rule in custom:
            if not rule["match"](record):
                continue
            if rule["action"] == "skip":
                if rule["skip_rest"]:
                    break
                continue
            verdict = (rule["action"], rule["name"])
            break
        if verdict[0] is None:
            now = datetime.fromisoformat(record["ts"].replace("Z", "+00:00")).timestamp()
            for rule in limits:
                if not rule["match"](record):
                    continue
                key = (rule["name"], record["clientIP"])
                if now >= blocked_until.get(key, 0):
                    seen = window[key]
                    seen.append(now)
                    while seen[0] <= now - rule["period"]:
                        seen.popleft()
                    if len(seen) <= rule["limit"]:
                        continue
                    blocked_until[key] = now + rule["timeout"]
                verdict = ("rate_limit", rule["name"])
        results.append(verdict)
    return results


def has(record, *needles):
    text = (record["path"] + "?" + record["query"]).lower()
    return any(needle in text for needle in needles)


# Ground truth, from the analysis in FINDINGS.md.
PATTERNS = {
    "1 web shell": lambda r: has(r, "/wp-content/uploads/") and ".php" in r["path"],
    "2 SQL injection": lambda r: r["path"] == "/api/v1/search" and has(r, "union", "%27%20or"),
    "3 credential stuffing": lambda r: r["clientASN"] == 64501,
    "4 voucher guessing": lambda r: r["clientASN"] == 64503,
    "5 WordPress brute force": lambda r: r["clientASN"] == 64500,
    "6 Log4Shell probes": lambda r: "${jndi:" in r["userAgent"] + r["query"],
    "7 path traversal": lambda r: r["clientASN"] == 64502 and has(r, "..%2f"),
    "8 config/secret probes": lambda r: "zgrab" in r["userAgent"],
}
ATTACKERS = range(64500, 64505)


def rotated(records, keep_user_agent):
    """Same requests from fresh addresses, with a browser User-Agent."""
    fresh = {}
    for record in records:
        ip = fresh.setdefault(record["clientIP"], f"10.9.{len(fresh) // 250}.{len(fresh) % 250}")
        agent = record["userAgent"] if keep_user_agent else "Mozilla/5.0"
        yield {**record, "clientIP": ip, "clientASN": 65000, "userAgent": agent}


def compare(records, results):
    """How often the simulation agrees with what the log says Cloudflare did."""
    stops = ("block", "managed_challenge", "rate_limit")
    modelled = [
        (record, verdict)
        for record, verdict in zip(records, results)
        if record["securityRule"] != "Cloudflare Managed Ruleset"
    ]
    agree = sum(
        verdict[0] == (r["securityAction"] if r["securityAction"] in stops else None)
        for r, verdict in modelled
    )
    print(f"agrees with the recorded action: {agree} of {len(modelled)}")
    print(f"not modelled (Managed Ruleset blocks): {len(records) - len(modelled)}")


def main(log, zone=ZONE):
    records = sorted(map(json.loads, Path(log).read_text().splitlines()), key=lambda r: r["ts"])
    custom, limits = load_rules("custom_waf", zone), load_rules("rate_limit", zone)
    print(f"{len(custom)} custom rules and {len(limits)} rate limits enabled\n")

    results = evaluate(records, custom, limits)
    if zone != ZONE:
        compare(records, results)
        return
    print(f"{'pattern':26}{'requests':>9}{'stopped':>9}{'if rotated':>12}")
    for name, matches in PATTERNS.items():
        hits = [(r, v) for r, v in zip(records, results) if matches(r)]
        moved = evaluate(
            list(rotated([r for r, _ in hits], name.startswith("6"))), custom, limits
        )
        print(
            f"{name:26}{len(hits):>9}{sum(v[0] is not None for _, v in hits):>9}"
            f"{sum(v[0] is not None for v in moved):>12}"
        )

    legit = [
        (r, v)
        for r, v in zip(records, results)
        if r["clientASN"] not in ATTACKERS and "zgrab" not in r["userAgent"]
    ]
    harmed = [(r, v) for r, v in legit if v[0] is not None]
    print(f"\nlegitimate requests: {len(legit)}, blocked or challenged: {len(harmed)}")
    for record, verdict in harmed[:10]:
        print("  ", verdict, record["method"], record["path"], record["userAgent"])


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    main(sys.argv[1], *map(Path, sys.argv[2:]))
