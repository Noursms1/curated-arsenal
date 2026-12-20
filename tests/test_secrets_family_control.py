# -*- coding: utf-8 -*-
"""The `secrets` family control: planted finds, clean stays silent."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import secrets_fixture_control as control  # noqa: E402


def test_every_planted_shape_is_found_and_the_clean_fixture_is_silent():
    result = control.control()
    scanner = result["api_key_leak_v5.py"]
    assert scanner["planted_findings"] > 0
    assert scanner["clean_findings"] == 0, "a clean fixture must produce no findings"
    missing = [shape for shape in control.SHAPES if shape not in scanner["shapes"]]
    assert not missing, "shapes not found: %s" % missing


def test_a_crypto_key_scanner_reports_only_crypto_keys():
    row = control.control()["hardcoded_keys.py"]
    assert row["planted_findings"] >= 1
    assert row["clean_findings"] == 0


def test_a_password_with_symbols_is_found_at_realistic_entropy():
    """The case that was silently missing: a credential whose symbols are the point.

    The rule used to reject any value with more than one character in ten outside a
    narrow set, so a password that is a third symbols - an ordinary password - was
    skipped, and the control above failed one run in four because its planted value
    sometimes looked like one.
    """
    import engine.secrets as secrets_engine

    text = "PASSWORD = 'Xk9#mQ2$vL7@pR4!'\n"
    hits = secrets_engine.scan_text(text)
    shapes = [hit["shape"] for hit in hits]
    assert "assignment:password" in shapes, "a symbol-bearing password is a password"
    hit = next(h for h in hits if h["shape"] == "assignment:password")
    assert hit["entropy"] >= secrets_engine.MIN_ASSIGNMENT_ENTROPY


def test_code_assigned_to_a_secret_shaped_name_is_still_not_a_secret():
    """The rule the old ratio was there for, kept."""
    import engine.secrets as secrets_engine

    for text in (
        'token_url = url_for("x")\n',
        "token = payload['access_token']\n",
        "client_secret = os.environ.get('X')\n",
        "PASSWORD = 'changeme'\n",
    ):
        shapes = [hit["shape"] for hit in secrets_engine.scan_text(text)]
        assert not [s for s in shapes if s.startswith("assignment:")], text
