# -*- coding: utf-8 -*-
"""Every route that can run a tool, checked for the ways a scope check can slip.

One test per route that can start a tool, plus the specific failure classes: a
route that forgot the strict path, a request that could fall back to the looser
path, a cache that serves one program's assets to another, a fetch failure that
turns into a run, and a target re-derived after the check.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from engine import hackerone_api, runner as engine_runner
from engine.hackerone_api import ProgramScope
from engine.scope import Asset

H1 = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}

SCOPE_A = ProgramScope(
    program="alpha",
    assets=[Asset("exact", "alpha.test")],
    out_of_scope=[],
    fetched_at="2026-12-16T00:00:00.000Z",
    policy="Only test accounts you own. Automated scanning is allowed.",
    details={"alpha.test": {"identifier": "alpha.test", "type": "DOMAIN",
                            "eligible_for_bounty": True, "eligible_for_submission": True,
                            "max_severity": "high"}},
)
SCOPE_B = ProgramScope(
    program="beta",
    assets=[Asset("exact", "beta.test")],
    out_of_scope=[],
    fetched_at="2026-12-16T00:00:00.000Z",
    policy="Only test accounts you own. Automated scanning is allowed.",
    details={"beta.test": {"identifier": "beta.test", "type": "DOMAIN",
                           "eligible_for_bounty": False, "eligible_for_submission": True,
                           "max_severity": "low"}},
)


@pytest.fixture(autouse=True)
def _identification_answer(policy_read_named_nothing):
    """The run starts; the identification gate has its own tests elsewhere.

    The engagement in these fixtures carries no policy text and the test
    deployment has no HackerOne key, so a recon run would be refused before the
    thing under test ran. tests/test_program_identification.py covers the gate.
    """
    return policy_read_named_nothing


@pytest.fixture
def no_runs(monkeypatch):
    """Record every attempt to start a tool, and fail the test if one happens."""
    calls = []

    def fake_run(script_path, args=None, **kwargs):
        calls.append(list(args or []))
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(engine_runner, "run_tool", fake_run)
    return calls


def _scope_for(mapping):
    monkeypatch_target = {}

    def fake(program, username, token, **kwargs):
        if program not in mapping:
            raise hackerone_api.HackerOneUnavailable("HackerOne has no such program.")
        return mapping[program]

    monkeypatch_target["fn"] = fake
    return fake


# --------------------------------------------------------------- one per route
def test_run_tool_refuses_out_of_scope_in_strict_mode(client, auth, monkeypatch, no_runs):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["beta.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    assert no_runs == []


def test_workflow_recon_refuses_out_of_scope_in_strict_mode(client, auth, monkeypatch, no_runs):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/workflow/recon",
        json={"target": "beta.test", "program": "alpha", "scope_mode": "program"},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["detail"]["reason"] == "not_in_scope"
    assert no_runs == []


def test_smart_scan_refuses_out_of_scope_in_strict_mode(client, auth, monkeypatch, no_runs):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/smart_scan",
        json={"target": "beta.test", "program": "alpha", "scope_mode": "program"},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    assert no_runs == []


def test_workflow_recon_does_not_run_when_the_scope_cannot_be_fetched(
    client, auth, monkeypatch, no_runs
):
    def down(program, username, token, **kwargs):
        raise hackerone_api.HackerOneUnavailable("HackerOne could not be reached.")

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", down)
    response = client.post(
        "/api/workflow/recon",
        json={"target": "alpha.test", "program": "alpha", "scope_mode": "program"},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 502
    assert no_runs == []


def test_smart_scan_does_not_run_when_the_scope_cannot_be_fetched(
    client, auth, monkeypatch, no_runs
):
    def down(program, username, token, **kwargs):
        raise hackerone_api.HackerOneUnavailable("HackerOne could not be reached.")

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", down)
    response = client.post(
        "/api/smart_scan",
        json={"target": "alpha.test", "program": "alpha", "scope_mode": "program"},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 502
    assert no_runs == []


def test_every_route_that_runs_a_tool_has_the_strict_check():
    """A new scan route must pass strict, or this list has to change on purpose."""
    source = Path("app.py").read_text(encoding="utf-8")
    starts = [m.start() for m in re.finditer(r"call\.authorize\(", source)]
    assert len(starts) >= 4
    for start in starts:
        window = source[start : start + 400]
        assert "strict" in window, window.split("\n")[0]


def test_the_simulator_runs_tools_through_the_runner(monkeypatch, tmp_path):
    from engine import tool_simulator

    seen = []

    def fake_run(path, args=None, **kwargs):
        seen.append(list(args or []))
        return {"status": "ok", "exit_code": 0, "stdout": "", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(engine_runner, "run_tool", fake_run)
    script = tmp_path / "tool.py"
    script.write_text("print('hi')\n", encoding="utf-8")
    tool_simulator.simulate_tool(str(script), runs=5)
    assert seen, "the simulator must run scenarios through the runner"


# --------------------------------------------------------- the specific classes
def test_a_comma_separated_target_list_is_checked_host_by_host(client, auth, monkeypatch, no_runs):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["alpha.test,beta.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    assert "beta.test" in response.get_json()["error"]["message"]
    assert no_runs == []


def test_a_strict_request_with_no_checkable_target_is_refused(client, auth, monkeypatch, no_runs):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["--verbose"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "unverified_target"
    assert no_runs == []


def test_credentials_cannot_be_downgraded_to_attested(profile, client, auth, monkeypatch, no_runs, declare_tools):
    declare_tools("crtsh")
    """Sending a token and a program never quietly becomes an attested run."""
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": "alpha",
            "scope_entry": "alpha.test",
            "args": ["alpha.test"],
            "allow_attested": True,
        },
        headers=dict(auth, **H1),
    )
    assert response.status_code == 200
    assert response.get_json()["authorization"]["verification"] == "verified_hackerone"


def test_one_program_cache_never_answers_for_another(profile, client, auth, monkeypatch, no_runs, declare_tools):
    declare_tools("crtsh")
    calls = []

    def fake(program, username, token, **kwargs):
        calls.append(program)
        return {"alpha": SCOPE_A, "beta": SCOPE_B}[program]

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", fake)
    first = client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["alpha.test"]},
        headers=dict(auth, **H1),
    )
    second = client.post(
        "/api/run_tool/crtsh",
        json={"program": "beta", "scope_mode": "program", "args": ["beta.test"]},
        headers=dict(auth, **H1),
    )
    crossed = client.post(
        "/api/run_tool/crtsh",
        json={"program": "beta", "scope_mode": "program", "args": ["alpha.test"]},
        headers=dict(auth, **H1),
    )
    assert first.status_code == 200 and second.status_code == 200
    assert first.get_json()["authorization"]["asset"]["identifier"] == "alpha.test"
    assert second.get_json()["authorization"]["asset"]["identifier"] == "beta.test"
    assert crossed.status_code == 403
    assert calls == ["alpha", "beta", "beta"]


def test_the_scope_cache_key_includes_the_account_and_the_program():
    cache = hackerone_api.ScopeCache(seconds=300)
    cache.set("user-a|alpha", SCOPE_A)
    assert cache.get("user-b|alpha") is None
    assert cache.get("user-a|beta") is None
    assert cache.get("user-a|alpha") is SCOPE_A


# ------------------------------------------------------------------- secrets
def test_no_secret_appears_in_any_response_body(client, auth, monkeypatch):
    monkeypatch.setattr(
        hackerone_api, "fetch_identity", lambda u, t, **k: {"username": "nour-h1", "name": ""}
    )
    monkeypatch.setattr(hackerone_api, "fetch_programs", lambda u, t, **k: {
        "programs": [], "count": 0, "response_keys": [], "attribute_keys": [], "fetched_at": "",
    })
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    bodies = []
    bodies.append(client.post("/api/hackerone/check", headers=dict(auth, **H1)).get_data(as_text=True))
    bodies.append(client.get("/api/hackerone/programs", headers=dict(auth, **H1)).get_data(as_text=True))
    bodies.append(client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["beta.test"]},
        headers=dict(auth, **H1),
    ).get_data(as_text=True))
    for body in bodies:
        assert H1["X-HackerOne-Token"] not in body
    # the check route names the account it authenticated as, on purpose; nothing
    # else does, and no error body names either half
    denied = client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["beta.test"]},
        headers=dict(auth, **H1),
    ).get_data(as_text=True)
    assert H1["X-HackerOne-Username"] not in denied
    assert H1["X-HackerOne-Token"] not in denied


def test_the_run_record_carries_no_secret(profile, client, auth, monkeypatch, capsys, no_runs, declare_tools):
    declare_tools("crtsh")
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["alpha.test"]},
        headers=dict(auth, **H1),
    )
    captured = capsys.readouterr()
    assert H1["X-HackerOne-Token"] not in captured.err
    assert H1["X-HackerOne-Token"] not in captured.out
    assert "alpha.test" in captured.err


def test_no_stored_file_holds_a_plaintext_key():
    """config/api_keys.json keeps hashes only."""
    payload = json.loads(Path("config/api_keys.json").read_text(encoding="utf-8"))
    assert payload["keys"]
    for entry in payload["keys"]:
        assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]), entry["label"]
        assert "key" not in entry or entry.get("key") is None


def test_the_repository_carries_no_hackerone_token_looking_string():
    """A cheap tripwire: no long secret-shaped literal outside the tests."""
    pattern = re.compile(r"HACKERONE_API_TOKEN\s*=\s*['\"][^'\"]{8,}")
    offenders = []
    for path in Path(".").rglob("*"):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.suffix not in (".py", ".json", ".md", ".yml", ".yaml", ".txt", ".js", ".html"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if pattern.search(text):
            offenders.append(str(path))
    assert offenders == []


def test_the_settings_panel_never_writes_a_secret_into_the_page():
    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    # a secret field is only ever typed into and cleared, never set from storage
    for field in ("arsenal-key-input", "h1-token"):
        assert "getElementById(\"%s\").value = sessionStorage" % field not in js
    assert "value = sessionStorage.getItem" not in js


# ------------------------------------------------- checked string == scanned string
def test_smart_scan_runs_only_targets_it_checked(client, auth, monkeypatch):
    """Whatever the planner builds, the host it runs on is the host that was checked."""
    from engine import scan_planner

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    captured = []

    def fake_run(script_path, args=None, **kwargs):
        captured.append(list(args or []))
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(engine_runner, "run_tool", fake_run)
    tools = json.loads(Path("data/tools.json").read_text(encoding="utf-8"))
    rows = tools["tools"] if isinstance(tools, dict) else tools
    by_id = {row.get("id"): row for row in rows}
    crtsh = by_id["crtsh"]
    dns = by_id["dns_records"]
    monkeypatch.setattr(
        scan_planner,
        "plan_for_target",
        lambda target, tools: [
            {"tool": crtsh, "argv": [target]},
            {"tool": dns, "argv": [target, "--json"]},
        ],
    )
    response = client.post(
        "/api/smart_scan",
        json={"target": "https://alpha.test/path", "program": "alpha", "scope_mode": "program"},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert captured
    from engine.scope import extract_host

    for argv in captured:
        hosts = [extract_host(token) for token in argv if not token.startswith("-")]
        assert hosts, argv
        for host in hosts:
            assert host in ("alpha.test",), host


def test_workflow_step_two_runs_the_host_the_chain_resolved(client, auth, monkeypatch):
    """The host handed to the scanner is the one the chain resolved, not the URL.

    Step 1 is the recon chain now, so the host comes from its report. What this
    still pins is that a URL target is reduced to its host before any tool sees
    it, and that the host is checked against the scope first.
    """

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    captured = []

    def fake_run(script_path, args=None, **kwargs):
        captured.append(list(args or []))
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps({"findings": []}),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(engine_runner, "run_tool", fake_run)
    from conftest import patch_recon_run, recon_report

    patch_recon_run(
        monkeypatch,
        recon_report(
            target="alpha.test",
            apex="alpha.test",
            hosts=["alpha.test"],
            resolved=["alpha.test"],
            live=["alpha.test"],
            sentence="one host resolved",
        ),
    )
    response = client.post(
        "/api/workflow/recon",
        json={"target": "https://alpha.test/x", "program": "alpha", "scope_mode": "program"},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert captured and captured[0] == ["alpha.test"]


def test_a_new_route_that_starts_a_tool_has_to_be_audited():
    """Every function that runs a tool must be behind a scope check."""
    source = Path("app.py").read_text(encoding="utf-8")
    functions = re.split(r"\ndef ", source)
    for body in functions:
        if "_run_one(" not in body:
            continue
        name = body.split("(")[0].strip()
        assert "call.authorize(" in body or name in ("_run_one", "_record"), (
            "%s runs a tool without a scope check" % name
        )


def test_the_api_username_is_not_written_to_the_run_record(client, auth, monkeypatch, capsys):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "program", "args": ["alpha.test"]},
        headers=dict(auth, **H1),
    )
    err = capsys.readouterr().err
    assert H1["X-HackerOne-Username"] not in err
    assert H1["X-HackerOne-Token"] not in err


def test_the_token_never_travels_in_a_url():
    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert "X-HackerOne-Token" in js
    for leak in ("?token=", "&token=", "?key=", "&key="):
        assert leak not in js


def test_an_unknown_scope_mode_is_refused_rather_than_loosened(client, auth, monkeypatch, no_runs):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", _scope_for({"alpha": SCOPE_A}))
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "alpha", "scope_mode": "strick", "args": ["alpha.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "invalid_scope_mode"
    assert no_runs == []
