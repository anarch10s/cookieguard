import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent


def run(*args, stdin=""):
    return subprocess.run(
        [sys.executable, str(ROOT / "cookieguard.py"), *args],
        input=stdin, text=True, capture_output=True, cwd=ROOT, check=False,
    )


class CookieguardTest(unittest.TestCase):
    def test_sample_report(self):
        result = run("--session", "sid", "response.headers")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.splitlines(), [
            "3: sid: session-httponly: session cookie has no HttpOnly flag",
            "5: banner: needs-secure: SameSite=None, Partitioned and protected prefixes need Secure",
            "3 Set-Cookie line(s), 2 finding(s)",
        ])
        self.assertNotIn("demo-fake", result.stdout + result.stderr)

    def test_prefixes_and_duplicate(self):
        result = run("--json", "-", stdin="set-cookie: __hOsT-Http-id=secret; secure; SECURE; Domain=example.test; Path=/docs\n")
        data = json.loads(result.stdout)
        self.assertEqual(result.returncode, 1)
        self.assertEqual([entry["rule"] for entry in data["findings"]], ["duplicate", "needs-httponly", "host-path", "host-domain"])
        self.assertNotIn("secret", result.stdout + result.stderr)
        self.assertNotIn("example.test", result.stdout + result.stderr)

    def test_valid_expiration_and_partitioned(self):
        result = run("--json", "-", stdin="Set-Cookie: __Host-id=a; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Secure; Path=/; SameSite=None; Partitioned\n")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"checked": 1, "findings": []})

    def test_folded_header_is_not_guessed(self):
        result = run("--json", "-", stdin="Set-Cookie: a=secret, b=secret; Secure\n")
        self.assertEqual(json.loads(result.stdout)["findings"], [{"line": 1, "cookie": None, "rule": "format"}])

    def test_invalid_samesite_not_printed(self):
        result = run("--json", "-", stdin="Set-Cookie: id=a; SameSite=raw-secret\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("invalid-samesite", result.stdout)
        self.assertNotIn("raw-secret", result.stdout + result.stderr)

    def test_redirect_chain_and_body(self):
        result = run("--json", "-", stdin="HTTP/2 302\nSet-Cookie: a=b; Secure\n\nHTTP/2 200\nSet-Cookie: a=c; Secure\n\nSet-Cookie: body=not-a-header\n")
        self.assertEqual(json.loads(result.stdout), {"checked": 2, "findings": []})

    def test_missing_file(self):
        result = run("nonexistent.headers")
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read headers", result.stderr)


if __name__ == "__main__":
    unittest.main()
