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


def test_unconfigured_key_closes_the_api(client, monkeypatch):
    monkeypatch.delenv("ARSENAL_API_KEY", raising=False)
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator", json={"args": ["10.0.0.0/8"]}
    )
    assert response.status_code == 503
    payload = assert_envelope(response, "denied")
    assert payload["error"]["code"] == "not_configured"


def test_short_key_is_treated_as_unconfigured(client, monkeypatch):
    monkeypatch.setenv("ARSENAL_API_KEY", "too-short")
    response = client.post(
        "/api/run_tool/cidr_subnet_calculator", json={"args": ["10.0.0.0/8"]}
    )
    assert response.status_code == 503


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


def test_unregistered_program_is_refused(client, auth):
    response = client.post(
        "/api/run_tool/crtsh",
        json={"args": ["not-listed.test"], "program": "no-such-program"},
        headers=auth,
    )
    assert response.status_code == 403
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "program_not_registered"


def test_authorized_target_records_the_program(client, auth, monkeypatch):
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
        "/api/run_tool/crtsh", json={"args": [SCOPE_HOST], "program": PROGRAM}, headers=auth
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = assert_envelope(response, "ok")
    assert payload["authorization"] == {
        "program": PROGRAM,
        "program_name": "Test Program",
        "asset": SCOPE_HOST,
        "asset_type": "exact",
        "source": "manual",
        "scope_stored_at": "2026-12-15T12:00:00.000Z",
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


def test_rate_limit_returns_429_with_retry_after(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "1")
    from engine import security

    security.LIMITER.reset()
    first = client.post(
        "/api/run_tool/cidr_subnet_calculator", json={"args": ["10.0.0.0/8"]}, headers=auth
    )
    assert first.status_code == 200
    second = client.post(
        "/api/run_tool/cidr_subnet_calculator", json={"args": ["10.0.0.0/8"]}, headers=auth
    )
    assert second.status_code == 429
    assert second.headers["Retry-After"]
    payload = assert_envelope(second, "denied")
    assert payload["error"]["code"] == "rate_limited"


# ---------------------------------------------------------------- health
def test_health_reports_configuration_without_secrets(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    payload = assert_envelope(response, "ok")
    config = payload["result"]["config"]
    assert config["auth_configured"] is True
    assert config["engagements"]["engagement_count"] == 1
    body = response.get_data(as_text=True)
    assert TEST_KEY not in body
    assert SCOPE_HOST not in body


def test_tools_listing_hides_deprecated_by_default(client):
    response = client.get("/api/tools")
    payload = assert_envelope(response, "ok")
    ids = {tool["tool_id"] for tool in payload["result"]["tools"]}
    assert "cidr_subnet_calculator" in ids
    assert "cidr_subnet_calc" not in ids
    assert payload["result"]["total"] == len(ids)


# ---------------------------------------------------------------- engagements
def test_create_engagement_stores_a_scope(client, auth):
    response = client.post(
        "/api/engagements",
        json={
            "program": "fresh-program",
            "assets": ["api.fresh.test", "*.fresh.test"],
            "out_of_scope": ["blog.fresh.test"],
            "rate_limit_per_minute": 3,
        },
        headers=auth,
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    payload = assert_envelope(response, "ok")
    assert payload["result"]["engagement"]["program"] == "fresh-program"
    listed = client.get("/api/engagements", headers=auth)
    programs = {item["program"] for item in listed.get_json()["result"]["engagements"]}
    assert {"fresh-program", PROGRAM} <= programs


def test_create_engagement_rejects_an_empty_scope(client, auth):
    response = client.post(
        "/api/engagements", json={"program": "x", "assets": []}, headers=auth
    )
    assert response.status_code == 400


def test_engagement_detail_and_delete(client, auth):
    detail = client.get("/api/engagements/%s" % PROGRAM, headers=auth)
    assert detail.status_code == 200
    assert detail.get_json()["result"]["engagement"]["assets"]
    removed = client.delete("/api/engagements/%s" % PROGRAM, headers=auth)
    assert removed.status_code == 200
    missing = client.get("/api/engagements/%s" % PROGRAM, headers=auth)
    assert missing.status_code == 404


def test_sync_without_a_token_is_refused(client, auth):
    response = client.post("/api/engagements/%s/sync" % PROGRAM, headers=auth)
    assert response.status_code == 503
    payload = assert_envelope(response, "denied")
    assert payload["error"]["detail"]["reason"] == "hackerone_token_missing"


def test_sync_stores_the_fetched_scope(client, auth, monkeypatch):
    from engine import hackerone

    monkeypatch.setattr(
        hackerone,
        "fetch_scope",
        lambda program, timeout=20: {
            "program": program,
            "program_name": program,
            "program_url": "https://hackerone.com/%s" % program,
            "source": "hackerone_api",
            "assets": [{"type": "exact", "value": "pulled.test"}],
            "out_of_scope": [],
        },
    )
    response = client.post("/api/engagements/pulled-program/sync", headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = assert_envelope(response, "ok")
    assert payload["result"]["engagement"]["source"] == "hackerone_api"
    assert payload["result"]["engagement"]["asset_count"] == 1


def test_sync_respects_the_refresh_interval(client, auth, monkeypatch):
    from engine import hackerone

    monkeypatch.setattr(
        hackerone,
        "fetch_scope",
        lambda program, timeout=20: {
            "program": program,
            "assets": [{"type": "exact", "value": "pulled.test"}],
            "source": "hackerone_api",
        },
    )
    assert client.post("/api/engagements/cool-program/sync", headers=auth).status_code == 200
    second = client.post("/api/engagements/cool-program/sync", headers=auth)
    assert second.status_code == 429
    assert second.headers["Retry-After"]


def test_sync_without_a_token_names_the_environment_variables(client, auth):
    response = client.post("/api/engagements/%s/sync" % PROGRAM, headers=auth)
    assert response.status_code == 503
    body = response.get_data(as_text=True)
    assert "HACKERONE_API_USERNAME" in body
    assert "HACKERONE_API_TOKEN" in body


def test_sync_failure_never_echoes_the_token(client, auth, monkeypatch):
    from engine import hackerone

    monkeypatch.setenv("HACKERONE_API_USERNAME", "token-identifier")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "super-secret-token-value-0123456789")

    def boom(program, timeout=20):
        raise hackerone.HackerOneError("The HackerOne API could not be reached.")

    monkeypatch.setattr(hackerone, "fetch_scope", boom)
    response = client.post("/api/engagements/%s/sync" % PROGRAM, headers=auth)
    assert response.status_code == 502
    body = response.get_data(as_text=True)
    assert "super-secret-token-value-0123456789" not in body
    assert "token-identifier" not in body
