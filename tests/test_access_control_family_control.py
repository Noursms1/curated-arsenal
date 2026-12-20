# -*- coding: utf-8 -*-
"""The contract-audit check fires against a control that answers like its sources."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls  # noqa: E402


def _run(tool_id):
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[tool_id]
    env = dict(os.environ, **controls.env_for(tool_id))
    done = subprocess.run([sys.executable, tool["file_path"],
                           "0x0000000000000000000000000000000000000001"],
                          capture_output=True, text=True, timeout=60, cwd=ROOT, env=env)
    return json.loads(done.stdout)


def test_both_tools_in_the_family_have_a_control():
    assert controls.url_for("access_control")
    assert controls.url_for("idor_test")


def test_the_contract_audit_reports_what_its_sources_say():
    body = _run("access_control")
    assert body["status"] == "completed", body.get("summary")
    titles = " ".join(f["title"] for f in body["findings"]).lower()
    assert "not verified" in titles, titles
    assert "blacklist" in titles, titles


def test_the_control_is_reachable_only_because_the_sources_are_overridable():
    env = controls.env_for("access_control")
    assert env["ARSENAL_ETHERSCAN_URL"].startswith("http://127.0.0.1:")
    assert env["ARSENAL_BLACKLIST_URL"].endswith("/blacklist/%s")
