# -*- coding: utf-8 -*-
"""Two chain tools report nothing on the pattern they are named after.

These are expected failures, marked so they stay visible in the suite instead of
being remembered in a document. When a tool starts detecting the vulnerable half
the corresponding test flips to passing and the marker can go.
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "solidity")


def _run(tool, *args):
    done = subprocess.run([sys.executable, os.path.join(ROOT, "data", "scripts", tool), *args],
                          capture_output=True, text=True, timeout=120, cwd=ROOT)
    text = done.stdout + done.stderr
    start = text.find("{")
    return json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}


@pytest.mark.xfail(reason="reentrancy is not detected: a state write after an external call "
                          "reports no finding (docs/TOOL-MATRIX.md, chain)", strict=True)
def test_reentrant_contract_is_reported():
    payload = _run("smart_contract_scanner_reentrancy_intege.py", "--source",
                   os.path.join(FIXTURES, "reentrant.sol"))
    assert payload.get("findings"), "the canonical reentrancy pattern reported nothing"


def test_the_fixed_contract_is_not_reported():
    payload = _run("smart_contract_scanner_reentrancy_intege.py", "--source",
                   os.path.join(FIXTURES, "reentrancy_fixed.sol"))
    assert not payload.get("findings")


@pytest.mark.xfail(reason="unchecked arithmetic in a 0.7 contract is not detected "
                          "(docs/TOOL-MATRIX.md, chain)", strict=True)
def test_unchecked_arithmetic_is_reported():
    payload = _run("integer_overflow_v62.py", os.path.join(FIXTURES, "overflow_0_7.sol"))
    assert payload.get("findings"), "unchecked arithmetic in a 0.7 contract reported nothing"


def test_checked_arithmetic_is_not_reported():
    payload = _run("integer_overflow_v62.py", os.path.join(FIXTURES, "overflow_0_8.sol"))
    assert not payload.get("findings")
