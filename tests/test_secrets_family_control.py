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
