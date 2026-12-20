# -*- coding: utf-8 -*-
"""A pair a tool records must reach the run record, not stop at the response.

The gate can only judge a row that carries the exchange that proves it. A pair
that exists in the tool's output and is dropped on the way into Run History means
every finding from that route is unjudgeable - which is the state the whole
pipeline exists to avoid.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls, history  # noqa: E402


def _run_tool(tool_id, url):
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[tool_id]
        done = subprocess.run([sys.executable, tool["file_path"], url],
                              capture_output=True, text=True, timeout=90)
        return A._tool_payload(tool, {
            "status": "ok" if done.returncode == 0 else "error",
            "stdout": done.stdout, "stderr": done.stderr,
            "exit_code": done.returncode, "timed_out": False,
        }, target=url, scan_id="scan_pair_test")


def test_a_pair_from_a_real_tool_survives_into_the_run_record(tmp_path, monkeypatch):
    url = controls.url_for("cors_misconfig_probe")
    assert url, "the CORS control did not start"

    payload = _run_tool("cors_misconfig_probe", url)
    findings = payload.get("findings") or []
    assert findings, "the control should make the probe raise a finding"
    assert findings[0].get("pair"), "the payload must carry the pair before the record"

    monkeypatch.setenv("ARSENAL_STATE_PATH", str(tmp_path / "state.json"))
    book = history.History()
    entry = book.record(program="control", target=url, route="smart_scan",
                        findings=findings, tools=[], at="2026-12-20T16:00:00Z",
                        scope={"program": "control", "verification": "attested"})
    assert entry is not None

    stored = book.run(entry["run_id"]) if hasattr(book, "run") else next(
        (r for r in book.runs(limit=50) if r.get("run_id") == entry["run_id"]), None)
    assert stored, "the run must be readable back"
    kept = stored.get("findings") or []
    assert kept, "the findings must be kept"
    assert kept[0].get("pair"), "the pair must be in the run record, not only in the response"
    assert (kept[0]["pair"].get("response") or {}).get("raw"), "the pair must carry the response bytes"
