# -*- coding: utf-8 -*-
"""The introspection finding must carry the exchange that proves it."""
import base64
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls  # noqa: E402

TOOL = "gql_assessor"


def test_the_introspection_finding_carries_a_post_and_a_status_line():
    url = controls.url_for(TOOL)
    assert url, "the GraphQL control did not start"
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[TOOL]
        done = subprocess.run([sys.executable, tool["file_path"], url],
                              capture_output=True, text=True, timeout=90)
        payload = A._tool_payload(tool, {
            "status": "ok", "stdout": done.stdout, "stderr": done.stderr,
            "exit_code": done.returncode, "timed_out": False}, target=url, scan_id="s")
    findings = payload.get("findings") or []
    assert findings, "the control should make the assessor raise a finding"
    pair = findings[0].get("pair") or {}
    assert pair, "the finding must carry a pair"
    request = base64.b64decode((pair.get("request") or {}).get("raw") or "").decode("utf-8", "replace")
    response = base64.b64decode((pair.get("response") or {}).get("raw") or "").decode("utf-8", "replace")
    assert request.startswith("POST /")
    assert "Host:" in request
    assert response.splitlines()[0].startswith("HTTP/1.1 2")
