# -*- coding: utf-8 -*-
"""The pipeline must carry what the tool said about its own traffic."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402


def _tool():
    with A.app.app_context():
        return {t.get("id"): t for t in A.registry().public_tools()}["xss_reflected"]


def test_requests_sent_and_diagnostics_survive_the_normaliser():
    tool = _tool()
    stdout = json.dumps({
        "tool": "ReflectedXSS", "status": "completed", "target": "http://t/?q=1",
        "findings": [], "diagnostics": [{"check": "input", "message": "one parameter"}],
        "requests_sent": 3,
    })
    with A.app.app_context():
        payload = A._tool_payload(tool, {"status": "ok", "stdout": stdout, "stderr": "",
                                         "exit_code": 0, "timed_out": False},
                                  target="http://t/?q=1", scan_id="s")
    assert payload.get("requests_sent") == 3, payload.get("requests_sent")
    assert payload.get("diagnostics"), "diagnostics must reach the loop too"
