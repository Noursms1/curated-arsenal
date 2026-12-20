# -*- coding: utf-8 -*-
"""Both tools in each family fire against the family's control."""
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
    target = controls.url_for(tool_id)
    done = subprocess.run([sys.executable, tool["file_path"], target],
                          capture_output=True, text=True, timeout=90, cwd=ROOT)
    return target, json.loads(done.stdout)


def test_both_graphql_tools_fire_on_the_graphql_control():
    for tool_id in ("gql_assessor", "graphql_security_scanner_introspection_f"):
        assert controls.url_for(tool_id), tool_id
        target, body = _run(tool_id)
        assert body.get("findings"), (tool_id, body.get("summary"))


def test_the_metadata_control_looks_like_a_metadata_service():
    target, body = _run("cloud_metadata_ssrf_tester_aws_gcp_azure")
    assert body.get("findings"), body.get("summary")
    titles = " ".join(str(f.get("title")) for f in body["findings"])
    assert "metadata" in titles.lower()


def test_both_ssrf_tools_have_a_control():
    for tool_id in ("ssrf_fetch_probe", "cloud_metadata_ssrf_tester_aws_gcp_azure"):
        assert controls.url_for(tool_id), tool_id
