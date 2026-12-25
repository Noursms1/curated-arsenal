# -*- coding: utf-8 -*-
"""HTTP behaviour: the envelope, the gates, and what a denial may not say."""
from __future__ import annotations

import json

import pytest

from conftest import PROGRAM, SCOPE_HOST, TEST_KEY

REQUIRED_KEYS = (
    "api_version",
    "scan_id",
    "started_at",
    "finished_at",
    "duration_ms",
    "tool_id",
    "tool_version",
    "status",
    "authorization",
    "error",
    "result",
    "meta",
)


def assert_envelope(response, status=None):
    payload = response.get_json()
    assert payload is not None, response.get_data(as_text=True)
    for key in REQUIRED_KEYS:
        assert key in payload, key
    assert payload["scan_id"].startswith("scan_")
    assert payload["started_at"].endswith("Z")
    assert payload["finished_at"].endswith("Z")
    if status:
        assert payload["status"] == status, payload
    return payload


# ---------------------------------------------------------------- the key
def test_missing_key_is_refused(client):
    response = client.post("/api/run_tool/cidr_subnet_calculator", json={"args": ["10.0.0.0/8"]})
    assert response.status_code == 401
    payload = assert_envelope(response, "denied")
    assert payload["error"]["code"] == "unauthorized"
    assert TEST_KEY not in response.get_data(as_text=True)


def test_wrong_key_is_refused(client):
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator",
        json={"args": ["10.0.0.0/8"]},
        headers={"X-Arsenal-Key": "wrong-key-0123456789abcdefghijkl"},
    )
    assert response.status_code == 401
    assert_envelope(response, "denied")


def test_bearer_token_is_accepted(client):
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator",
        json={"args": ["10.0.0.0/8"]},
        headers={"Authorization": "Bearer %s" % TEST_KEY},
    )
    assert response.status_code == 200


def test_no_active_key_closes_the_api(client, tmp_path):
    from app import app
    from engine.keys import KeyStore

    empty = tmp_path / "empty_keys.json"
    empty.write_text('{"version": 1, "keys": []}', encoding="utf-8")
    app.config["ARSENAL_KEY_STORE"] = KeyStore(str(empty))
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator", json={"args": ["10.0.0.0/8"]}
    )
    assert response.status_code == 503
    payload = assert_envelope(response, "denied")
    assert payload["error"]["code"] == "not_configured"
    assert payload["error"]["detail"]["reason"] == "no_active_api_keys"


def test_revoked_key_is_refused(client):
    from conftest import REVOKED_KEY

    response = client.post(
        "/api/run_tool/cidr_subnet_calculator",
        json={"args": ["10.0.0.0/8"]},
        headers={"X-Arsenal-Key": REVOKED_KEY},
    )
    assert response.status_code == 401
    payload = assert_envelope(response, "denied")
    assert payload["error"]["code"] == "unauthorized"


def test_short_key_is_refused(client):
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator",
        json={"args": ["10.0.0.0/8"]},
        headers={"X-Arsenal-Key": "too-short"},
    )
    assert response.status_code == 401


# ---------------------------------------------------------------- scope
def test_target_outside_scope_is_refused_before_running(client, auth):
    response = client.post(
        "/api/run_tool/crtsh", json={"args": ["not-listed.test"], "program": PROGRAM}, headers=auth
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["code"] == "scope_denied"
    body = response.get_data(as_text=True)
    assert SCOPE_HOST not in body
    assert "wild.test" not in body
    assert payload["result"] is None


def test_target_requires_a_program(client, auth):
    response = client.post(
        "/api/run_tool/crtsh", json={"args": ["not-listed.test"]}, headers=auth
    )
    assert response.status_code == 400
    payload = assert_envelope(response, "error")
    assert payload["error"]["detail"]["reason"] == "program_required"


def test_unregistered_program_without_credentials_is_refused(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={"args": ["not-listed.test"], "program": "no-such-program"},
        headers=auth,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "hackerone_credentials_required"


def test_unregistered_program_still_needs_a_declared_entry_when_attested(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "args": ["not-listed.test"],
            "program": "no-such-program",
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 400
    payload = assert_envelope(response, "error")
    assert payload["error"]["detail"]["reason"] == "scope_entry_required"


def test_attested_scan_is_accepted_and_says_so(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    from app import runner

    monkeypatch.setattr(
        runner,
        "run_tool",
        lambda *a, **k: {
            "status": "ok",
            "exit_code": 0,
            "stdout": "{}",
            "stderr": "",
            "duration_ms": 3,
        },
    )
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "args": ["api.any-program.test"],
            "program": "any-program",
            "scope_entry": "*.any-program.test",
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = assert_envelope(response, "ok")["authorization"]
    assert authorization["verification"] == "attested"
    assert authorization["attested_by"] == "test-caller"
    assert authorization["scope_entry"] == "*.any-program.test"
    assert authorization["verified_against"] is None


def test_attested_scan_refuses_a_target_outside_the_declaration(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "args": ["api.other.test"],
            "program": "any-program",
            "scope_entry": "*.any-program.test",
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "target_not_in_declared_entry"


def test_declaration_that_contradicts_a_stored_scope_is_refused(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={"args": [SCOPE_HOST], "program": PROGRAM, "scope_entry": "*.wild.test"},
        headers=auth,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "declaration_mismatch"


def test_authorized_target_records_the_program(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    from app import runner

    def fake_run(script_path, args=None, **kwargs):
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": '{"subdomains": ["a.%s"]}' % SCOPE_HOST,
            "stderr": "",
            "duration_ms": 5,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/run_tool/crtsh", json={"allow_attested": True, "args": [SCOPE_HOST], "program": PROGRAM}, headers=auth
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = assert_envelope(response, "ok")
    assert payload["authorization"] == {
        "program": PROGRAM,
        "program_name": "Test Program",
        "scope_entry": SCOPE_HOST,
        "scope_entry_type": "exact",
        "verification": "verified",
        "verified_against": "%s.json" % PROGRAM,
        "source": "engagement",
        "source_detail": "manual",
        "scope_stored_at": "2026-12-15T12:00:00.000Z",
        "attested_by": None,
        "rule_attestation": None,
        "scope_mode": None,
        "asset": None,
    }
    assert payload["result"]["parsed"]["subdomains"] == ["a.%s" % SCOPE_HOST]


def test_smart_scan_requires_an_authorised_target(client, auth):
    response = client.post(
        "/api/smart_scan", json={"target": "not-listed.test", "program": PROGRAM}, headers=auth
    )
    assert response.status_code == 403


def test_workflow_requires_an_authorised_target(client, auth):
    response = client.post(
        "/api/workflow/recon",
        json={"target": "not-listed.test", "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 403


# ---------------------------------------------------------------- contract
def test_local_tool_runs_and_returns_the_envelope(client, auth):
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator",
        json={"args": ["192.168.0.0/24"]},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = assert_envelope(response, "ok")
    assert payload["tool_id"] == "cidr_subnet_calculator"
    assert payload["tool_version"]
    assert payload["result"]["exit_code"] == 0
    assert payload["result"]["parsed"]["network"] == "192.168.0.0"


def test_deprecated_tool_resolves_to_its_replacement(client, auth):
    response = client.post(
        "/api/run_tool/cidr_subnet_calc", json={"args": ["192.168.0.0/24"]}, headers=auth
    )
    assert response.status_code == 200
    payload = assert_envelope(response, "ok")
    assert payload["tool_id"] == "cidr_subnet_calculator"
    assert payload["result"]["aliased_from"] == "cidr_subnet_calc"
    assert payload["result"]["deprecated"] is True


def test_unknown_tool_returns_an_envelope(client, auth):
    response = client.post("/api/run_tool/does-not-exist", json={"args": []}, headers=auth)
    assert response.status_code == 404
    payload = assert_envelope(response, "error")
    assert payload["error"]["code"] == "tool_not_found"


def test_unknown_api_path_returns_an_envelope(client):
    response = client.get("/api/nope")
    assert response.status_code == 404
    assert_envelope(response, "error")


def test_path_argument_outside_the_sandbox_is_refused(client, auth):
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator",
        json={"args": ["/etc/passwd"]},
        headers=auth,
    )
    assert response.status_code == 400
    payload = assert_envelope(response, "error")
    assert payload["error"]["code"] == "invalid_request"


def test_rate_limit_returns_429_with_retry_after(client, auth):
    """The ceiling is the plan's declared number, and the refusal names the retry.

    It used to be ARSENAL_RATE_LIMIT_PER_MINUTE, because the free plan carried a null
    that meant "whatever the deployment allows". A plan now declares its number and
    that is what a caller is held to; the variable still governs routes with no plan
    behind them, which `tests/test_invocation_limits.py` holds.
    """
    from engine import security

    security.LIMITER.reset()
    for _ in range(10):
        assert client.get("/api/whoami", headers=auth).status_code == 200
    refused = client.get("/api/whoami", headers=auth)
    assert refused.status_code == 429
    assert refused.headers["Retry-After"]
    payload = assert_envelope(refused, "denied")
    assert payload["error"]["code"] == "rate_limited"
    assert payload["error"]["detail"]["limit_per_minute"] == 10


# ---------------------------------------------------------------- health
def test_health_reports_configuration_without_secrets(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    payload = assert_envelope(response, "ok")
    config = payload["result"]["config"]
    assert config["auth_configured"] is True
    assert config["api_keys"]["active_count"] == 1
    assert config["engagements"]["engagement_count"] == 1
    body = response.get_data(as_text=True)
    assert TEST_KEY not in body
    assert SCOPE_HOST not in body
    # The label is a name the owner gave the key, and the public endpoint does
    # not publish names: tests/test_health_counts_only.py holds the whole shape.
    assert "test-caller" not in body
    from engine.keys import hash_key

    assert hash_key(TEST_KEY) not in body


def test_tools_listing_hides_deprecated_by_default(client):
    response = client.get("/api/tools")
    payload = assert_envelope(response, "ok")
    ids = {tool["tool_id"] for tool in payload["result"]["tools"]}
    assert "cidr_subnet_calculator" in ids
    assert "cidr_subnet_calc" not in ids
    assert payload["result"]["total"] == len(ids)


# ---------------------------------------------------------------- engagements


# ---------------------------------------------------------------- source is not public
def test_download_without_a_key_is_refused(client):
    response = client.get("/download/cidr_subnet_calculator")
    assert response.status_code == 401
    payload = assert_envelope(response, "denied")
    assert payload["error"]["code"] == "unauthorized"


def test_download_with_a_key_returns_the_script(client, auth):
    response = client.get("/download/cidr_subnet_calculator", headers=auth)
    assert response.status_code == 200
    assert b"ipaddress" in response.data


def test_tool_page_does_not_contain_the_source(client):
    response = client.get("/tool/cidr_subnet_calculator")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "ipaddress.ip_network" not in body
    assert "usable = total - 2" not in body
    assert "language-python" not in body
    assert "/download/" not in body


def test_index_does_not_link_to_source(client):
    body = client.get("/").get_data(as_text=True)
    assert "/download/" not in body


def test_the_pages_version_their_static_files(client, monkeypatch):
    """A bundle URL with no hash in it never busts a cache by itself: the
    version does, so a reload after a deploy fetches the new script.

    The console's assets are the tool page's now that the console is off the door; the door
    keeps the stylesheet it renders with.
    """
    import app as app_module

    assert "/static/css/style.css?v=" in client.get("/").get_data(as_text=True)
    body = client.get("/tool/crtsh").get_data(as_text=True)
    for name in ("css/style.css", "js/arsenal-client.js", "js/suggestions.js"):
        assert "/static/%s?v=" % name in body, name

    monkeypatch.setenv("VERCEL_GIT_COMMIT_SHA", "0123456789abcdef0123456789abcdef")
    app_module.static_version.cache_clear()
    try:
        assert app_module.static_version() == "0123456789ab"
        assert "arsenal-client.js?v=0123456789ab" in client.get("/tool/crtsh").get_data(as_text=True)
    finally:
        monkeypatch.undo()
        app_module.static_version.cache_clear()


def test_tools_listing_carries_no_source_or_paths(client):
    body = str(client.get("/api/tools").get_json())
    assert "data/scripts" not in body
    assert "def main" not in body


# ---------------------------------------------------------------- hackerone header
def test_handle_is_echoed_and_written_to_the_run_record(profile, client, auth, monkeypatch, capsys, declare_tools):
    declare_tools('crtsh')
    from app import runner

    seen = {}

    def fake_run(script_path, args=None, **kwargs):
        seen["handle"] = kwargs.get("hackerone_handle")
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": PROGRAM, "allow_attested": True,
            "scope_entry": SCOPE_HOST,
            "args": [SCOPE_HOST],
            "hackerone_handle": "nour",
        },
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["hackerone_handle"] == "nour"
    assert seen["handle"] == "nour"
    assert '"hackerone_handle": "nour"' in capsys.readouterr().err


def test_handle_falls_back_to_the_environment(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    from app import runner

    monkeypatch.setenv("ARSENAL_HACKERONE_HANDLE", "from-config")
    seen = {}

    def fake_run(script_path, args=None, **kwargs):
        seen["handle"] = kwargs.get("hackerone_handle")
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": PROGRAM, "allow_attested": True, "scope_entry": SCOPE_HOST, "args": [SCOPE_HOST]},
        headers=auth,
    )
    assert response.status_code == 200
    assert seen["handle"] == "from-config"


def test_no_handle_sends_nothing(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    from app import runner

    seen = {}

    def fake_run(script_path, args=None, **kwargs):
        seen["handle"] = kwargs.get("hackerone_handle")
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": PROGRAM, "allow_attested": True, "scope_entry": SCOPE_HOST, "args": [SCOPE_HOST]},
        headers=auth,
    )
    assert response.status_code == 200
    assert seen["handle"] is None
    assert response.get_json()["hackerone_handle"] is None


def test_invalid_handle_is_refused(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": PROGRAM,
            "scope_entry": SCOPE_HOST,
            "args": [SCOPE_HOST],
            "hackerone_handle": "bad handle",
        },
        headers=auth,
    )
    assert response.status_code == 400
    payload = assert_envelope(response, "error")
    assert payload["error"]["detail"]["reason"] == "invalid_handle"


# ---------------------------------------------------------------- HackerOne verification
H1_HEADERS = {"X-HackerOne-Username": "researcher", "X-HackerOne-Token": "h1-secret-token-value"}


def _fake_scope(assets=("in-scope.test",), out_of_scope=()):
    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    return ProgramScope(
        program="any-program",
        assets=[Asset("exact", value) for value in assets],
        out_of_scope=[Asset("exact", value) for value in out_of_scope],
        fetched_at="2026-12-16T00:00:00.000Z",
        policy="Automated scanning is welcome. Stay under 5 requests per second.",
    )


def _patch_lookup(monkeypatch, scope=None, error=None):
    from engine import hackerone_api

    def fake(program, username, token, **kwargs):
        if error is not None:
            raise error
        return scope

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", fake)


def _ok_run(*args, **kwargs):
    return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}


def test_hackerone_verified_scan(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    from app import runner

    _patch_lookup(monkeypatch, _fake_scope())
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    headers = dict(auth)
    headers.update(H1_HEADERS)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "any-program", "args": ["in-scope.test"]},
        headers=headers,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    authorization = assert_envelope(response, "ok")["authorization"]
    assert authorization["verification"] == "verified_hackerone"
    assert authorization["verified_against"] == "api.hackerone.com"
    assert authorization["source"] == "hackerone_api"
    assert authorization["scope_entry"] == "in-scope.test"


def test_hackerone_target_outside_scope_is_refused(client, auth, monkeypatch):
    _patch_lookup(monkeypatch, _fake_scope())
    headers = dict(auth)
    headers.update(H1_HEADERS)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "any-program", "args": ["not-listed.test"]},
        headers=headers,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "not_in_scope"


def test_hackerone_out_of_scope_wins(client, auth, monkeypatch):
    _patch_lookup(
        monkeypatch, _fake_scope(assets=("blocked.test",), out_of_scope=("blocked.test",))
    )
    headers = dict(auth)
    headers.update(H1_HEADERS)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "any-program", "args": ["blocked.test"]},
        headers=headers,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "out_of_scope"


def test_hackerone_rejection_leaks_no_credential(client, auth, monkeypatch, capsys):
    from engine.hackerone_api import HackerOneCredentialsRejected

    _patch_lookup(
        monkeypatch, error=HackerOneCredentialsRejected("HackerOne rejected the API credentials.")
    )
    headers = dict(auth)
    headers.update(H1_HEADERS)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "any-program", "args": ["in-scope.test"]},
        headers=headers,
    )
    assert response.status_code == 502
    body = response.get_data(as_text=True)
    assert H1_HEADERS["X-HackerOne-Token"] not in body
    assert H1_HEADERS["X-HackerOne-Username"] not in body
    assert H1_HEADERS["X-HackerOne-Token"] not in capsys.readouterr().err
    payload = assert_envelope(response, "error")
    assert payload["error"]["code"] == "upstream_unavailable"


def test_half_credentials_are_refused(client, auth):
    headers = dict(auth)
    headers["X-HackerOne-Username"] = "researcher"
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "any-program", "args": ["in-scope.test"]},
        headers=headers,
    )
    assert response.status_code == 400
    payload = assert_envelope(response, "error")
    assert payload["error"]["detail"]["reason"] == "hackerone_credentials_incomplete"


def test_no_credentials_and_no_file_refuses_without_opt_in(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "any-program", "args": ["in-scope.test"]},
        headers=auth,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "hackerone_credentials_required"


def test_allow_attested_opt_in_still_works(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    from app import runner

    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": "any-program",
            "scope_entry": "in-scope.test",
            "args": ["in-scope.test"],
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 200
    assert assert_envelope(response, "ok")["authorization"]["verification"] == "attested"


def test_the_settings_panel_is_wired_where_the_console_lives(client):
    """It was on the door and on the tool page. The door no longer carries a console."""
    body = client.get("/tool/crtsh").get_data(as_text=True)
    assert 'id="h1-settings"' in body
    assert "renderSettings" in body
    door = client.get("/").get_data(as_text=True)
    assert 'id="h1-settings"' not in door
    assert "renderSettings" not in door


def test_settings_panel_offers_the_arsenal_key_field():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert 'type="password" id="arsenal-key-input"' in js
    assert "Arsenal API key" in js and "HackerOne API credentials" in js
    # the storage key is unchanged, so a key saved in an open tab keeps working
    assert 'const KEY = "arsenalApiKey"' in js
    assert "function setKey" in js and "function hasKey" in js
    # never refilled from storage: the field is only ever typed into and cleared
    assert 'keyInput.value = ""' in js
    assert 'keyInput.value = sessionStorage' not in js
    # a 401 tells the user where to put the key
    assert "data.hint" in js and "settings panel" in js


def test_arsenal_key_prompt_is_a_fallback_only():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert "let askedForKey = false;" in js
    assert "if (!key && !askedForKey)" in js


def test_panel_saves_only_after_the_check_passes():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    # the key is checked before it is stored, and a refusal clears it
    assert "/api/whoami" in js
    assert "/api/hackerone/check" in js
    assert "arsenalKeyCheck" in js and "arsenalHackerOneCheck" in js
    assert "Save and check" in js
    # a reload shows the last known state rather than resetting
    assert "readCheck(KEY_STATE)" in js and "readCheck(H1_STATE)" in js
    # an outage does not block the save
    assert "Saved for this tab anyway" in js


# ------------------------------------------------- a single tool's headers
def test_a_single_tool_call_sends_the_headers_its_program_requires(client, monkeypatch, declare_tools):
    declare_tools('http_security_header_scanner')
    """The program's required headers reached pipeline runs only.

    A single-tool call sent the HackerOne handle and nothing else, so the same
    program received an identified pipeline run and an unidentified one.
    """
    from engine import program_profiles, runner

    profile = {
        "program": PROGRAM,
        "required_headers": {
            "headers": {"User-Agent": "nour-arsenal/1.0", "X-Bug-Bounty": "Intigriti-nour"},
            "problems": [],
        },
    }
    monkeypatch.setattr(program_profiles, "get_profile", lambda program: profile)
    captured = {}

    def fake_run_tool(script, args=None, **kwargs):
        captured.update(kwargs)
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "duration_ms": 0,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run_tool)
    response = client.post(
        "/api/run_tool/http_security_header_scanner",
        json={"allow_attested": True, "args": ["https://%s" % SCOPE_HOST], "program": PROGRAM},
        headers={"X-Arsenal-Key": TEST_KEY},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert captured["program_headers"] == {
        "User-Agent": "nour-arsenal/1.0",
        "X-Bug-Bounty": "Intigriti-nour",
    }


def test_a_program_with_no_required_headers_sends_none(profile, client, monkeypatch, declare_tools):
    declare_tools('http_security_header_scanner')
    from engine import program_profiles, runner

    # A profile with no required_headers block used to mean "nothing to send". It
    # now means "nobody read this program", which is a refusal. The decision that
    # this program requires no header is written as one.
    monkeypatch.setattr(program_profiles, "get_profile", lambda program: {
        "program": PROGRAM,
        "required_headers": {"headers": {}, "problems": [], "explicitly_none": True},
    })
    captured = {}

    def fake_run_tool(script, args=None, **kwargs):
        captured.update(kwargs)
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "duration_ms": 0,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run_tool)
    response = client.post(
        "/api/run_tool/http_security_header_scanner",
        json={"allow_attested": True, "args": ["https://%s" % SCOPE_HOST], "program": PROGRAM},
        headers={"X-Arsenal-Key": TEST_KEY},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert captured["program_headers"] == {}


def test_a_placeholder_header_is_rendered_from_the_handle_and_recorded(client, monkeypatch, declare_tools):
    declare_tools('http_security_header_scanner')
    """A program writes its requirement as "HackerOne-<username>".

    The handle arrives with the request, so the value is rendered for this run
    rather than baked into the profile, where it would go stale the day he
    changes his username. And the record carries it by value: a report made from
    this run has to be able to show what identified its traffic.
    """
    import app as app_module
    from engine import program_profiles, runner

    profile = {
        "program": PROGRAM,
        "required_headers": {
            "headers": {"X-Bug-Bounty": "HackerOne-<username>"},
            "problems": [],
        },
    }
    monkeypatch.setattr(program_profiles, "get_profile", lambda program: profile)
    captured = {}
    recorded = {}

    def fake_run_tool(script, args=None, **kwargs):
        captured.update(kwargs)
        return {"status": "ok", "exit_code": 0, "stdout": "", "stderr": "",
                "timed_out": False, "duration_ms": 0}

    def fake_record_run(**kwargs):
        recorded.update(kwargs)
        return kwargs

    monkeypatch.setattr(runner, "run_tool", fake_run_tool)
    monkeypatch.setattr(app_module.audit, "record_run", fake_record_run)
    response = client.post(
        "/api/run_tool/http_security_header_scanner",
        json={"allow_attested": True, "args": ["https://%s" % SCOPE_HOST],
              "program": PROGRAM, "hackerone_handle": "nour-h1"},
        headers={"X-Arsenal-Key": TEST_KEY},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert captured["program_headers"] == {"X-Bug-Bounty": "HackerOne-nour-h1"}
    assert recorded["extra"]["program_headers"] == {"X-Bug-Bounty": "HackerOne-nour-h1"}


def test_a_header_that_cannot_be_formed_refuses_the_run(client, monkeypatch):
    """No handle, so the placeholder cannot be filled: refuse, do not send it.

    Sending the literal "<username>" would look identified to nobody, and the
    program asked to be able to tell this traffic apart. So the run does not
    start, and the reason names the header.
    """
    from engine import program_profiles, runner

    profile = {
        "program": PROGRAM,
        "required_headers": {
            "headers": {"X-Bug-Bounty": "HackerOne-<username>"},
            "problems": [],
        },
    }
    monkeypatch.setattr(program_profiles, "get_profile", lambda program: profile)
    monkeypatch.delenv("ARSENAL_HACKERONE_HANDLE", raising=False)
    started = []
    monkeypatch.setattr(runner, "run_tool", lambda *a, **k: started.append(1) or {})
    response = client.post(
        "/api/run_tool/http_security_header_scanner",
        json={"allow_attested": True, "args": ["https://%s" % SCOPE_HOST], "program": PROGRAM},
        headers={"X-Arsenal-Key": TEST_KEY},
    )
    assert response.status_code == 403, response.get_data(as_text=True)
    detail = response.get_json()["error"]["detail"]
    assert detail["reason"] == "program_header_unreadable"
    assert "X-Bug-Bounty" in detail["problems"][0]
    assert started == [], "the run started with a header it could not form"


def test_the_run_route_applies_the_policy_gate_the_panel_applies(client, auth, monkeypatch):
    """A direct run is refused where the panel would refuse, not only where the scope fails.

    The panel reads the program's rule about automated tools before it offers a
    row. The run route applied the scope gate alone, so a direct call could start
    a run the panel would not offer: more permissive in the direction that
    matters. This is the control for that.
    """
    import app as app_module
    from engine import program_rules

    asked = {}

    def blocked(scope, allow_attested=False, handle=None, tool_class=None, versions=None):
        # `versions` is the policy-version list the gate passes to the read, so a
        # run's verdict can say which version of the policy it stood on.
        # The route has to ask about the tool it is about to run, not about
        # tools in general: the answer depends on the class.
        asked["tool_class"] = tool_class
        return {
            "status": "blocked",
            "message": "This program does not allow automated testing.",
            "decided_by": "rules",
            "profile": handle,
        }

    monkeypatch.setattr(app_module, "_program_policy", blocked)
    monkeypatch.setattr(app_module.runner, "run_tool", lambda *a, **k: {"status": "ok"})
    response = client.post(
        "/api/run_tool/crtsh",
        json={"args": ["in-scope.test"], "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 403, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "policy_blocked"
    assert payload["status"] != "ok"
    assert asked["tool_class"] == program_rules.tool_class("crtsh")


# ------------------------------------------------- what the scope guard is given
@pytest.mark.parametrize("argument", [
    "in-scope.test",
    "https://in-scope.test",
    "http://in-scope.test:8443/a?b=1",
    "https://IN-SCOPE.test/",
])
def test_the_scope_guard_is_given_the_host_behind_the_argument(
        argument, client, monkeypatch, profile, declare_tools):
    """The guard compares hosts, so the route has to give it a host.

    A program lists its assets by host and the scope check reads the argument
    with extract_host, so "https://api.tumblr.com" and "api.tumblr.com" are the
    same target to it. The guard was handed the argument itself, and a URL never
    equals the host it names: the run was refused as out of scope one step after
    the scope check admitted it, with nothing sent. Whatever form the argument
    takes, the guard gets the host, and the guard allows it.
    """
    declare_tools('http_security_header_scanner')
    from engine import net_guard, runner

    captured = {}

    def fake_run_tool(script, args=None, **kwargs):
        captured.update(kwargs)
        return {"status": "ok", "exit_code": 0, "stdout": "", "stderr": "",
                "timed_out": False, "duration_ms": 0}

    monkeypatch.setattr(runner, "run_tool", fake_run_tool)
    response = client.post(
        "/api/run_tool/http_security_header_scanner",
        json={"allow_attested": True, "args": [argument], "program": PROGRAM},
        headers={"X-Arsenal-Key": TEST_KEY},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert captured["scope_hosts"] == [SCOPE_HOST]
    # The guard itself allows it. This is the refusal the run actually hit:
    # the guard refuses 'api.tumblr.com': the list it was installed with does not
    # include it, and the list is named as the run's target list (24 Dec 2026).
    net_guard.check(SCOPE_HOST, 443, captured["scope_hosts"], [])


def test_a_run_the_step_reading_forbids_does_not_run_even_where_the_program_gate_allows(
        client, auth, monkeypatch):
    """The step's own reading is a gate on the run route, not a label beside it.

    `_step_or_deny` existed and was called from nowhere, so a step reading that refused
    could be recorded next to a run that went out anyway. This test states the condition
    rather than the mechanism: the program gate allows the run, the step's reading forbids
    it with a sentence, and the route returns the refusal without the tool running.
    """
    import app as app_module

    started = []

    def allowed_gate(scope, allow_attested=False, handle=None, tool_class=None, versions=None):
        return {"status": "allowed", "reason": None, "matches": [], "tool_class": tool_class}

    def forbidding_reading(**kwargs):
        return {
            "verdict": "forbidden",
            "program": PROGRAM,
            "quote": "DO NOT use automated tools or scanners. Reports as such will be closed as N/A.",
            "refusal": "Program rules forbid this: \"DO NOT use automated tools or scanners.\"",
            "step": {"kind": "tool_run", "id": "tool_run:crtsh", "tool": "crtsh",
                     "target": "in-scope.test"},
            "policy": {"policy_sha256": "0" * 64, "policy_version": {"kind": "sha256",
                                                                     "sha256": "0" * 64}},
            "conditions": [],
        }

    monkeypatch.setattr(app_module, "_program_policy", allowed_gate)
    monkeypatch.setattr(app_module, "_step_reading", forbidding_reading)
    # The counter, read through the app's own surface rather than the module: a refused
    # run that still spends a scan is what the counter decision rules out.
    before = client.get("/api/whoami", headers=auth).get_json()["result"]["quota"]
    monkeypatch.setattr(app_module.runner, "run_tool",
                        lambda *a, **k: started.append(a) or {"status": "ok"})
    response = client.post(
        "/api/run_tool/crtsh",
        json={"args": ["in-scope.test"], "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 403, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["error"]["code"] == "policy_step_refused", payload
    assert "DO NOT use automated tools" in payload["error"]["detail"]["quote"]
    assert payload["error"]["detail"]["verdict"] == "forbidden"
    assert started == [], "the tool ran on a step its own reading forbids"
    after = client.get("/api/whoami", headers=auth).get_json()["result"]["quota"]
    assert before and after, (before, after)
    assert after["used"] == before["used"], (before, after)
    assert after["remaining"] == before["remaining"], (before, after)
