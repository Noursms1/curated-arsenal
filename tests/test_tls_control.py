# -*- coding: utf-8 -*-
"""The TLS analyser must find a weak protocol and must not invent one."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import tls_control  # noqa: E402


def test_a_tls10_endpoint_is_reported_weak_and_a_modern_one_is_not():
    result = tls_control.control()
    assert result.get("control") == "ok", result
    assert "TLSv1" in result["weak"]["protocols"]
    assert any("TLSv1" in title for title in result["weak"]["findings"])
    assert "TLSv1" not in result["strong"]["protocols"]
    assert not any("TLSv1" in title for title in result["strong"]["findings"])
