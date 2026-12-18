# -*- coding: utf-8 -*-
"""A workflow that scanned nothing must not report a clean result.

Step 1 of the recon workflow returned no subdomains, so step 2 had nothing to
scan and reported "status": "complete" with an empty list. That is the same
class as "not_checked": work that never ran rendered as success.
"""
from __future__ import annotations

import json
import os

from conftest import PROGRAM, SCOPE_HOST


def test_a_workflow_that_found_no_subdomains_is_not_a_success(client, auth, monkeypatch):
    from app import runner

    calls = []

    def fake_run(script_path, args=None, **kwargs):
        calls.append(list(args or []))
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps({"subdomains": []}),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]

    assert result["state"] == "nothing_to_scan"
    assert "nothing was scanned" in result["message"]
    assert SCOPE_HOST in result["message"]
    assert result["step2_scans"] == []
    # Step 1 ran, and nothing else did: no scanner was handed an empty host list.
    assert len(calls) == 1, calls


def test_the_workflow_carries_which_sources_answered(client, auth, monkeypatch):
    from app import runner

    source_status = {
        "crt": {"state": "blocked", "detail": "HTTP 502"},
        "certspotter": {"state": "empty", "detail": "answered, no subdomains for this domain"},
        "hackertarget": {"state": "empty", "detail": "answered, no subdomains for this domain"},
    }

    def fake_run(script_path, args=None, **kwargs):
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps({"subdomains": [], "source_status": source_status}),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["state"] == "nothing_to_scan"
    assert result["step1_sources"] == source_status


def test_a_workflow_that_found_subdomains_still_scans(client, auth, monkeypatch):
    from app import runner

    calls = []

    def fake_run(script_path, args=None, **kwargs):
        calls.append(list(args or []))
        if len(calls) == 1:
            stdout = {"subdomains": ["a.wild.test"]}
        else:
            stdout = {"findings": []}
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps(stdout),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert "state" not in result
    assert len(calls) == 2, calls
    assert len(result["step2_scans"]) == 1


def test_the_terminal_shows_the_nothing_to_scan_state():
    page = open(os.path.join("templates", "index.html"), encoding="utf-8").read()
    assert "nothing_to_scan" in page
    assert "result.message" in page
