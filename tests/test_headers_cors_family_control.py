# -*- coding: utf-8 -*-
"""Every headers_cors tool fires on the family control, and every finding carries a pair."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls  # noqa: E402

FAMILY = ("cors_misconfig_probe", "http_security_header_scanner",
          "cookie_security_analyzer", "http_methods_tester", "websecscanner")


def _measure(tool_id):
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[tool_id]
    target = controls.url_for(tool_id)
    assert target, tool_id
    done = subprocess.run([sys.executable, tool["file_path"], target],
                          capture_output=True, text=True, timeout=90, cwd=ROOT)
    with A.app.app_context():
        return A._tool_payload(tool, {"status": "ok", "stdout": done.stdout,
                                      "stderr": done.stderr, "exit_code": done.returncode,
                                      "timed_out": False}, target=target, scan_id="hdr")


def test_every_tool_in_the_family_fires_and_carries_a_pair():
    for tool_id in FAMILY:
        payload = _measure(tool_id)
        findings = payload.get("findings") or []
        assert findings, (tool_id, payload.get("status"))
        paired = [f for f in findings if f.get("pair")]
        assert len(paired) == len(findings), (tool_id, len(paired), len(findings))
