#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path

TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
FOLDED = re.compile(r",\s*" + TOKEN.pattern + r"\s*=")
STATUS = re.compile(r"HTTP/\d(?:\.\d)?\s+\d{3}(?:\s|$)", re.I)
RULES = {
    "format": "malformed or folded Set-Cookie line",
    "needs-secure": "SameSite=None, Partitioned and protected prefixes need Secure",
    "needs-httponly": "cookie name prefix needs HttpOnly",
    "host-path": "__Host- cookies need Path=/",
    "host-domain": "__Host- cookies must not set Domain",
    "invalid-samesite": "SameSite must be Strict, Lax or None",
    "duplicate": "repeated security attribute",
    "session-secure": "session cookie has no Secure flag",
    "session-httponly": "session cookie has no HttpOnly flag",
    "session-samesite": "session cookie has no explicit SameSite policy",
}


def inspect(lines, sessions):
    findings = []
    checked = 0
    in_headers = True
    for lineno, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if STATUS.match(line):
            in_headers = True
            continue
        if not line:
            in_headers = False
            continue
        field, sep, data = line.partition(":")
        if not in_headers or not sep or field.lower().strip() != "set-cookie":
            continue
        checked += 1
        parts = data.split(";")
        name, equals, _ = parts[0].partition("=")
        name = name.strip()
        if not equals or not TOKEN.fullmatch(name) or FOLDED.search(data):
            findings.append({"line": lineno, "cookie": None, "rule": "format"})
            continue
        attrs = {}
        repeated = False
        for part in parts[1:]:
            key, _, value = part.partition("=")
            key = key.strip().lower()
            if not key:
                continue
            if key in attrs and key in {"secure", "httponly", "samesite", "partitioned", "path", "domain"}:
                repeated = True
            attrs[key] = value.strip()
        prefix = name.lower()
        host = prefix.startswith("__host-")
        http = prefix.startswith(("__http-", "__host-http-"))
        secure_prefix = host or http or prefix.startswith("__secure-")
        samesite = attrs.get("samesite", "").lower()
        checks = [
            ("duplicate", repeated),
            ("invalid-samesite", "samesite" in attrs and samesite not in {"strict", "lax", "none"}),
            ("needs-secure", (secure_prefix or samesite == "none" or "partitioned" in attrs) and "secure" not in attrs),
            ("needs-httponly", http and "httponly" not in attrs),
            ("host-path", host and attrs.get("path") != "/"),
            ("host-domain", host and "domain" in attrs),
            ("session-secure", name in sessions and "secure" not in attrs),
            ("session-httponly", name in sessions and "httponly" not in attrs),
            ("session-samesite", name in sessions and "samesite" not in attrs),
        ]
        findings.extend({"line": lineno, "cookie": name, "rule": rule} for rule, failed in checks if failed)
    return checked, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check Set-Cookie headers without printing cookie values.")
    parser.add_argument("headers", help="response headers file or - for stdin")
    parser.add_argument("--session", action="append", default=[], metavar="NAME", help="require sensible attributes for this cookie (repeatable)")
    parser.add_argument("--json", action="store_true", help="emit a JSON object")
    args = parser.parse_args(argv)
    try:
        if args.headers == "-":
            checked, findings = inspect(sys.stdin, set(args.session))
        else:
            with Path(args.headers).open(encoding="utf-8-sig", errors="replace") as source:
                checked, findings = inspect(source, set(args.session))
    except OSError as error:
        print(f"cookieguard: cannot read headers ({error.strerror or 'I/O error'})", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"checked": checked, "findings": findings}))
    else:
        for finding in findings:
            name = finding["cookie"] or "(unparsed)"
            rule = finding["rule"]
            print(f'{finding["line"]}: {name}: {rule}: {RULES[rule]}')
        print(f"{checked} Set-Cookie line(s), {len(findings)} finding(s)")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())
