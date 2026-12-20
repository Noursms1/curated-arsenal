# -*- coding: utf-8 -*-
"""Planted secrets are found with their shape and score; a clean file yields nothing."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import secrets  # noqa: E402

# Values are assembled at run time rather than written as literals: a fixture
# that is byte-for-byte a credential shape trips GitHub push protection, and the
# fix is never to allow the secret, it is to stop shipping the shape.
_SLACK = "xox" + "b-" + "123456789012-" + "abcdefghijklmnop"
_JWT = ".".join([
    "eyJhbGciOiJIUzI1NiJ9",
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
])

PLANTED = "\n".join([
    'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"',
    'github = "ghp_' + '012345678901234567890123456789012345' + '"',
    'slack = "' + _SLACK + '"',
    'stripe = "sk_' + 'live_0123456789abcdefghijABCD' + '"',
    'google = "AIza' + 'SyA1234567890abcdefghijklmnopqrstuv' + '"',
    'jwt = "' + _JWT + '"',
    "key = '''-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----'''",
    'password = "8f4b2c9d1e6a7f3b5c8d9e0a1b2c3d4e"',
])

CLEAN = """
def hello(name):
    return "hello %s" % name

# AKIA is mentioned here as documentation, not as a key: AKIA
"""


def test_every_planted_shape_is_found():
    hits = secrets.scan_text(PLANTED, path="planted.txt")
    shapes = {hit["shape"] for hit in hits}
    for expected in ("aws_access_key_id", "github_token", "slack_token", "stripe_live",
                     "google_api_key", "jwt", "private_key"):
        assert expected in shapes, (expected, sorted(shapes))
    assert any(hit["shape"].startswith("assignment:") for hit in hits), sorted(shapes)


def test_a_hit_carries_place_score_and_a_redacted_value():
    hit = next(h for h in secrets.scan_text(PLANTED, path="planted.txt")
               if h["shape"] == "github_token")
    assert hit["path"] == "planted.txt"
    assert hit["line"] >= 1
    assert hit["entropy"] > 3.0
    assert "ghp_" in hit["value_redacted"]
    assert "012345678901234567890123456789012345" not in hit["value_redacted"]
    assert hit["validation"] == "not_validated"


def test_a_clean_file_yields_nothing():
    assert secrets.scan_text(CLEAN, path="clean.py") == []


def test_entropy_separates_a_key_from_a_word():
    assert secrets.shannon_entropy("aaaaaaaaaaaa") < 1.0
    assert secrets.shannon_entropy("8f4b2c9d1e6a7f3b") > 3.0
