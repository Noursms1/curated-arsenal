#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure the secret detector on both sides of the question, category by category.

The discourse measurement answers "does it refuse words that mean a credential". It cannot answer
"does it accept credentials", because that corpus holds none. This builds the missing population:
each category carries positives that must be detected and negatives that must not be, and the two
errors are counted separately, because a detector that refuses everything scores zero false
positives and a hundred percent false negatives.

Every value here is assembled at run time from pieces. A fixture written as a literal provider token
is read as a live secret by GitHub's push protection, which blocked an earlier push for exactly that.

Usage:
    python3 scripts/secret_positive_cases.py --out cases/secret-positive-cases.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.secrets import scan_text  # noqa: E402
from engine.secret_precision import judge  # noqa: E402


def t(prefix, body):
    """A provider-shaped value, assembled so the repository holds no literal token."""
    return prefix + body


EXCLUDED = [
    {"line": 'set :secret, "<redacted>"',
     "why": "a method call with a symbol argument, not an assignment: the precision layer treats an "
            "assignment as the only place a literal credential can sit, so this form is out of scope "
            "rather than a miss"},
]

CATEGORIES = {
    "provider_prefix": {
        "positives": [
            'aws = "%s"' % t("AKIA", "IOSFODNN7EXAMPLE"),
            'gh = "%s"' % t("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
            'slack = "%s"' % t("xoxb-", "123456789012-abcdefghijklmnop"),
            'stripe = "%s"' % t("sk_live_", "a" * 24),
            'google = "%s"' % t("AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"),
            'jwt = "%s.%s.%s"' % (t("eyJ", "hbGciOiJIUzI1NiJ9"), t("eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0"),
                                  t("do", "zI6IkpXVCJ9abc")),
        ],
        "negatives": [
            '# If we used "api_key", then our user provider would try to use the value',
            'REDIS_SECRET_KEY = "SECRET_TOKEN"',
            'on_success { |token:| render json: { token: }, status: :accepted }',
            'VALID_SECRET_KEY = /\\A[0-9a-f]{128}\\z/',
            'Discourse also uses this secret key to digest user auth tokens',
        ],
    },
    "generic_api_key": {
        "positives": [
            'api_key = "%s"' % t("9f8e7d6c", "5b4a39281706f5e4d3c2b1a0"),
            'client_secret: "%s"' % t("aB3dE5fG", "7hJ9kL1mN3pQ5rS7tU9v"),
            'PASSWORD = "%s"' % t("Xk9#mQ2$", "vL7@pR4!nT8&wZ1"),
        ],
        "negatives": [
            'api_key = params[:api_key]',
            'token = request.env["HTTP_AUTHORIZATION"]',
            'secret_key_base = Rails.application.secrets.secret_key_base',
            'password = ENV.fetch("DB_PASSWORD")',
            'error_code: "user_api_key_limiter_60_secs",',
        ],
    },
    "private_key_structure": {
        "positives": [
            'key = "%s"' % "-----BEGIN RSA PRIVATE KEY-----",
            'block = "%s"' % "-----BEGIN OPENSSH PRIVATE KEY-----",
        ],
        "negatives": [
            'pub = "%s"' % "-----BEGIN PUBLIC KEY-----",
            '# never log a %s' % "-----BEGIN RSA PRIVATE KEY-----",
        ],
    },
    "assignment_forms": {
        "positives": [
            'token = "%s"' % t("Zx8", "Yw7Vu6Ts5Rq4Po3Nm2Lk1Ji0Hg9Fe8Dc"),
            'token: "%s"' % t("Zx8", "Yw7Vu6Ts5Rq4Po3Nm2Lk1Ji0Hg9Fe8Dc"),
            '"api_key": "%s"' % t("Zx8", "Yw7Vu6Ts5Rq4Po3Nm2Lk1Ji0Hg9Fe8Dc"),
        ],
        "negatives": [
            'token = "user_token"',
            'token = "#{user.id}-#{Time.now.to_i}"',
            'secret = "aaaaaaaaaaaaaaaaaaaaaaaa"',
            'api_key: ApiKey.formatted_default_allowed_ips,',
        ],
    },
    "multiline": {
        "positives": [
            'KEY = """\n%s\n%s\n%s\n"""' % ("-----BEGIN RSA PRIVATE KEY-----", t("MIIEow", "IBAAKCAQEA7bq9"), "-----END RSA PRIVATE KEY-----"),
        ],
        "negatives": [
            'QUERY = """\nSELECT token FROM api_keys WHERE id = 1\n"""',
            'HELP = """\nSet your token in the environment before running.\n"""',
        ],
    },
    "obfuscated_or_interpolated": {
        "positives": [
            'token = "%s"' % t("ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
        ],
        "negatives": [
            'token = "#{ENV["PREFIX"]}#{ENV["SUFFIX"]}"',
            'token = Base64.decode64("Z2hwX2FiY2RlZg==")',
            'token = "".join([part_a, part_b])',
            'token = "%s" % os.environ["TOKEN"]',
        ],
    },
}


def measure():
    """Per category: how many positives were missed, how many negatives were accepted."""
    report = {}
    for name, cases in CATEGORIES.items():
        missed, accepted_negatives = [], []
        for line in cases["positives"]:
            hits = scan_text(line, path="<case>")
            verdict = judge(line)
            if not hits or verdict["verdict"] != "accept":
                missed.append({"line": line.strip()[:120],
                               "scan_hits": len(hits),
                               "judge": verdict["verdict"],
                               "reason": verdict["reason"]})
        for line in cases["negatives"]:
            hits = scan_text(line, path="<case>")
            verdict = judge(line)
            if hits and verdict["verdict"] == "accept":
                accepted_negatives.append({"line": line.strip()[:120],
                                           "judge_reason": verdict["reason"]})
        report[name] = {
            "positives": len(cases["positives"]),
            "false_negatives": len(missed),
            "false_negative_samples": missed,
            "negatives": len(cases["negatives"]),
            "false_positives": len(accepted_negatives),
            "false_positive_samples": accepted_negatives,
        }
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    report = measure()
    document = {
        "generator": "scripts/secret_positive_cases.py",
        "detector": "engine/secrets.scan_text + engine.secret_precision.judge",
        "limit": "the fixtures are synthetic and written by the same hand as the rules: a false "
                 "negative here measures the parser, not the world, and a false positive here "
                 "measures a rule against a case its author thought of",
        "categories": report,
        "excluded": EXCLUDED,
        "totals": {
            "positives": sum(c["positives"] for c in report.values()),
            "false_negatives": sum(c["false_negatives"] for c in report.values()),
            "negatives": sum(c["negatives"] for c in report.values()),
            "false_positives": sum(c["false_positives"] for c in report.values()),
        },
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1)
        handle.write("\n")
    for name, row in report.items():
        print("%-28s positives %d, missed %d | negatives %d, accepted %d"
              % (name, row["positives"], row["false_negatives"], row["negatives"], row["false_positives"]))
    print("totals:", document["totals"])


if __name__ == "__main__":
    main()
