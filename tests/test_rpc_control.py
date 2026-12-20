# -*- coding: utf-8 -*-
"""The ERC-20 allowance checker tells an unlimited approval from a zero one."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import rpc_control  # noqa: E402


def test_an_unlimited_allowance_is_reported_and_a_zero_one_is_not():
    result = rpc_control.control()
    assert result["control"] == "ok", result
    assert result["unlimited"]["findings"]
    assert not result["zero"]["findings"]
