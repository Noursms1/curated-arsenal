# -*- coding: utf-8 -*-
"""Synthetic APK and IPA fixtures: the manifest auditors report and stay quiet."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import mobile_control  # noqa: E402


def test_a_manifest_with_known_problems_is_reported_and_a_clean_one_is_not():
    result = mobile_control.control()
    assert result["control"] == "ok", result
    assert result["detail"]["android_control"]["findings"] > 0
    assert result["detail"]["android_clean"]["findings"] == 0
    assert result["detail"]["ios_control"]["findings"] > 0
    assert result["detail"]["ios_clean"]["findings"] == 0
