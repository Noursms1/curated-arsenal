#!/usr/bin/env python3
"""The control for the `secrets` family: planted finds, clean stays silent.

    python3 scripts/secrets_fixture_control.py

Two fixtures are built in a temporary directory. The planted one holds one value
of each shape the engine knows - AWS key id, Stripe live key, GitHub token, Slack
token, JWT, generic password, PEM block - assembled at run time so this file
carries no credential shape of its own. The clean one holds a module that reads
its secrets from the environment, which is what correct code looks like.

A scanner is only proven when it finds the planted shapes *and* reports nothing
on the clean fixture: a tool that finds everything and a tool that finds nothing
look the same on a single fixture.
"""
import json
import os
import secrets as _secrets
import string
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SHAPES = (
    "aws_access_key_id", "assignment:stripe_secret_key", "assignment:github_token",
    "slack_token", "jwt", "assignment:password", "private_key",
)

CLEAN_SOURCE = '''import os


def handler(request):
    token = request.headers.get("authorization")
    api_key = os.environ.get("API_KEY")
    password = os.environ["DB_PASSWORD"]
    return token, api_key, password
'''


def _token(n, alphabet="0123456789abcdef"):
    return "".join(_secrets.choice(alphabet) for _ in range(n))


def planted_source():
    return (
        "AWS_ACCESS_KEY_ID = 'AKIA%s'\n" % _token(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        + "STRIPE_SECRET_KEY = 'sk_live_%s'\n" % _token(16)
        + "GITHUB_TOKEN = 'ghp_%s'\n" % _token(20)
        + "SLACK_BOT_TOKEN = 'xoxb-%s-%s'\n" % (_token(12), _token(8))
        + "JWT_SECRET = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhcnNlbmFsIn0.%s'\n" % _token(24)
        # A wide alphabet at 24 characters, not 16 hex characters. The detector's
        # entropy floor is 3.0 bits per character, and a 16-character hex draw lands
        # under it by chance more often than a control can tolerate - measured, 2 of
        # 20 runs - so the control failed on its own fixture rather than on the tool.
        # A control has to plant a value its detector should catch with margin.
        + "PASSWORD = '%s'\n" % _token(24, string.ascii_letters + string.digits + "!@#$%^&*")
        + "PRIVATE_KEY = '''-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA%s\n"
          "-----END RSA PRIVATE KEY----'''\n" % _token(40)
    )


def build(root):
    planted = os.path.join(root, "planted")
    clean = os.path.join(root, "clean")
    os.makedirs(planted, exist_ok=True)
    os.makedirs(clean, exist_ok=True)
    with open(os.path.join(planted, "settings.py"), "w", encoding="utf-8") as handle:
        handle.write(planted_source())
    with open(os.path.join(clean, "app.py"), "w", encoding="utf-8") as handle:
        handle.write(CLEAN_SOURCE)
    return planted, clean


def run_tool(script, target):
    done = subprocess.run(
        [sys.executable, os.path.join(ROOT, "data", "scripts", script), target],
        capture_output=True, text=True, timeout=180, cwd=ROOT,
    )
    try:
        payload = json.loads(done.stdout)
    except ValueError:
        return {"findings": [], "requests_sent": 0, "parse_error": done.stderr[-200:]}
    return payload


def control():
    with tempfile.TemporaryDirectory() as root:
        planted, clean = build(root)
        result = {}
        for script in ("api_key_leak_v5.py", "hardcoded_keys.py"):
            found = run_tool(script, planted)
            empty = run_tool(script, clean)
            shapes = sorted({str(f.get("kind")) for f in found.get("findings", []) if f.get("kind")})
            result[script] = {
                "planted_findings": len(found.get("findings", [])),
                "clean_findings": len(empty.get("findings", [])),
                "shapes": shapes,
            }
        return result


def main():
    result = control()
    ok = True
    for script, row in result.items():
        planted_ok = row["planted_findings"] > 0
        clean_ok = row["clean_findings"] == 0
        ok = ok and planted_ok and clean_ok
        print("%-22s planted %-2d clean %-2d %s" % (
            script, row["planted_findings"], row["clean_findings"],
            "ok" if planted_ok and clean_ok else "FAIL"))
    scanner = result.get("api_key_leak_v5.py", {})
    missing = [shape for shape in SHAPES if shape not in scanner.get("shapes", [])]
    if missing:
        ok = False
        print("missing shapes:", ", ".join(missing))
    print(json.dumps({"control": "ok" if ok else "failed", "detail": result}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
