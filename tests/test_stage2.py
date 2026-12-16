# -*- coding: utf-8 -*-
"""A selected program drives the check: strict on the server, attributable in the result."""
from __future__ import annotations

import json

from engine import hackerone_api
from engine.scope import Asset
from engine.hackerone_api import ProgramScope

H1 = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}

SCOPE = ProgramScope(
    program="acme",
    assets=[Asset("wildcard", "acme.test"), Asset("exact", "api.acme.test")],
    out_of_scope=[Asset("exact", "legacy.acme.test")],
    fetched_at="2026-12-16T00:00:00.000Z",
    policy="Only test accounts you own. Automated scanning is allowed.",
    details={
        "*.acme.test": {
            "identifier": "*.acme.test",
            "type": "WILDCARD",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "max_severity": "critical",
        },
        "api.acme.test": {
            "identifier": "api.acme.test",
            "type": "URL",
            "eligible_for_bounty": False,
            "eligible_for_submission": True,
            "max_severity": "medium",
        },
        "legacy.acme.test": {
            "identifier": "legacy.acme.test",
            "type": "DOMAIN",
            "eligible_for_bounty": False,
            "eligible_for_submission": False,
            "max_severity": None,
        },
    },
)


def _ok_run(*args, **kwargs):
    return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}


def _patch_scope(monkeypatch, scope=SCOPE):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", lambda p, u, t, **k: scope)


def test_selected_program_runs_an_in_scope_target_and_carries_the_asset(client, auth, monkeypatch):
    from app import runner

    _patch_scope(monkeypatch)
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "acme", "scope_mode": "program", "args": ["www.acme.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "verified_hackerone"
    assert authorization["scope_mode"] == "program"
    assert authorization["program"] == "acme"
    assert authorization["asset"]["identifier"] == "*.acme.test"
    assert authorization["asset"]["eligible_for_bounty"] is True
    assert authorization["asset"]["max_severity"] == "critical"


def test_selected_program_refuses_a_target_outside_it_and_names_the_rule(client, auth, monkeypatch):
    _patch_scope(monkeypatch)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "acme", "scope_mode": "program", "args": ["elsewhere.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "not_in_scope"
    message = payload["error"]["message"]
    assert "elsewhere.test" in message
    assert "acme" in message
    assert "2 in-scope assets" in message


def test_selected_program_refuses_an_explicitly_excluded_asset(client, auth, monkeypatch):
    _patch_scope(monkeypatch)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "acme", "scope_mode": "program", "args": ["legacy.acme.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    message = response.get_json()["error"]["message"]
    assert "out of scope" in message
    assert "legacy.acme.test" in message
    assert "acme" in message


def test_selected_program_without_credentials_refuses_instead_of_falling_back(
    client, auth, monkeypatch
):
    """A committed scope file must not rescue a strict request: that is the fallback."""
    from app import runner

    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": "test-program",
            "scope_mode": "program",
            "scope_entry": "*.test-scope.test",
            "args": ["api.test-scope.test"],
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 400
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_scope_required"
    assert payload["status"] != "ok"


def test_selected_program_refuses_to_run_when_its_scope_cannot_be_fetched(
    client, auth, monkeypatch
):
    from app import runner

    def down(program, username, token, **kwargs):
        raise hackerone_api.HackerOneUnavailable("HackerOne could not be reached.")

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", down)
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "acme", "scope_mode": "program", "args": ["www.acme.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 502
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "hackerone_unavailable"
    # refused before any tool ran: there is no result to report
    assert payload["result"] is None


def test_without_a_selected_program_the_attested_path_still_works(client, auth, monkeypatch):
    from app import runner

    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": "any-program",
            "scope_entry": "example.com",
            "args": ["example.com"],
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 200
    authorization = response.get_json()["authorization"]
    assert authorization["verification"] == "attested"
    assert authorization["scope_mode"] is None


def test_run_record_carries_the_asset(client, auth, monkeypatch, capsys):
    from app import runner

    _patch_scope(monkeypatch)
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    client.post(
        "/api/run_tool/crtsh",
        json={"program": "acme", "scope_mode": "program", "args": ["www.acme.test"]},
        headers=dict(auth, **H1),
    )
    lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith("{")]
    record = json.loads(lines[-1])
    assert record["program"] == "acme"
    assert record["scope_mode"] == "program"
    assert record["asset"]["identifier"] == "*.acme.test"
    assert record["asset"]["eligible_for_bounty"] is True
    assert H1["X-HackerOne-Token"] not in json.dumps(record)


def test_the_panel_asks_for_the_strict_path_when_a_program_is_selected():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert 'body.scope_mode = "program"' in js
    # every /api/ POST carries it unless it is one of the two that never scan
    assert 'const UN_SCOPED_ROUTES = ["/api/hackerone/", "/api/chat/"]' in js
    assert 'url.indexOf("/api/") !== 0' in js
