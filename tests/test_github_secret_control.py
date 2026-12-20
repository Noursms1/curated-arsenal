# -*- coding: utf-8 -*-
"""The org scanner must find a planted commit secret and not invent one."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import github_control  # noqa: E402


def test_a_planted_commit_secret_is_found_and_a_clean_repository_is_not():
    result = github_control.control()
    assert result["control"] == "ok", result
    assert result["planted_findings"] >= 1
    assert result["clean_findings"] == 0
    assert not result.get("failed_requests"), result.get("failed_requests")
