# -*- coding: utf-8 -*-
"""A pipeline run reaches the hosts it was authorised for, and no others.

The single-tool route has installed the scope guard since it was written. The two
pipeline routes did not: `_run_one` was called with no `scope_hosts`, and an
absent list means the guard is never installed in the child at all, so a tool
started by a smart scan or by the recon workflow's step 2 could reach any host on
the network while the run record said it was checked against a program's scope.

These tests pin the guard's list for both routes. The list is the host each run
was authorised for, which is the same rule the single-tool route follows.
"""
from __future__ import annotations

from conftest import PROGRAM, SCOPE_HOST, patch_recon_run, recon_report


def _capture(monkeypatch):
    """Record every tool run's argv and guard scope, and answer ok."""
    from app import runner

    seen = []

    def fake_run_tool(script_path, args=None, **kwargs):
        seen.append({"args": list(args or []), "scope_hosts": kwargs.get("scope_hosts")})
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "",
                "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run_tool)
    return seen


def test_a_smart_scan_tool_is_guarded_to_the_target_it_was_authorised_for(
        client, auth, monkeypatch):
    seen = _capture(monkeypatch)
    response = client.post(
        "/api/smart_scan",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert seen, "no tool ran, so this proves nothing"
    for call in seen:
        assert call["scope_hosts"] == [SCOPE_HOST], call


def test_a_recon_scan_is_guarded_to_the_host_it_scans(
        client, auth, monkeypatch, policy_read_named_nothing):
    seen = _capture(monkeypatch)
    patch_recon_run(
        monkeypatch,
        recon_report(
            target=SCOPE_HOST,
            apex="wild.test",
            hosts=["a.wild.test"],
            resolved=["a.wild.test"],
            live=["a.wild.test"],
            sentence="one host",
        ),
    )
    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert seen, "no tool ran, so this proves nothing"
    for call in seen:
        # The scanner is handed the host it scans, and the guard is given the
        # same host: a run authorised for a.wild.test may reach a.wild.test.
        assert call["args"] == ["a.wild.test"], call
        assert call["scope_hosts"] == ["a.wild.test"], call


def test_a_guarded_pipeline_run_names_its_scope_rather_than_leaving_it_absent(
        client, auth, monkeypatch):
    """An absent list is not "no limit" in the runner: it is no guard at all.

    This is the defect stated as a test. A run with no scope_hosts gets no
    bootstrap, so the child has nothing that refuses a connection.
    """
    from engine import runner

    seen = _capture(monkeypatch)
    client.post("/api/smart_scan", json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
                headers=auth)
    assert seen
    assert all(call["scope_hosts"] is not None for call in seen)
