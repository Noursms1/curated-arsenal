# -*- coding: utf-8 -*-
"""The open-redirect finding must carry the exchange that proves it."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls  # noqa: E402

TOOL = "open_redirect_advanced_30_bypass_payload"


def test_the_redirect_finding_carries_a_request_line_and_a_status_line():
    url = controls.url_for(TOOL)
    assert url, "the redirect control did not start"
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[TOOL]
        done = subprocess.run([sys.executable, tool["file_path"], url],
                              capture_output=True, text=True, timeout=90)
        payload = A._tool_payload(tool, {
            "status": "ok", "stdout": done.stdout, "stderr": done.stderr,
            "exit_code": done.returncode, "timed_out": False}, target=url, scan_id="s")
    findings = payload.get("findings") or []
    assert findings, "the control should make the tool raise a finding"
    pair = findings[0].get("pair") or {}
    assert pair, "the finding must carry a pair"
    import base64
    request = base64.b64decode((pair.get("request") or {}).get("raw") or "").decode("utf-8", "replace")
    response = base64.b64decode((pair.get("response") or {}).get("raw") or "").decode("utf-8", "replace")
    assert request.startswith("GET /") and "HTTP/1.1" in request.splitlines()[0]
    assert response.splitlines()[0].startswith("HTTP/1.1 3")
    assert "Location:" in response
