# -*- coding: utf-8 -*-
"""The Intigriti routes: a program's scope and rules, and what they enforce."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine import intigriti_api

FIXTURES = Path(__file__).parent / "fixtures" / "intigriti"
PAT = "pat-0123456789abcdef"
CREDENTIALS = {"X-Intigriti-Token": PAT, "X-Intigriti-Username": "nour"}


def fixture(name="program_detail.json"):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_the_program_list_comes_back_with_enum_ids(client, auth, monkeypatch):
    monkeypatch.setattr(
        intigriti_api, "fetch_programs",
        lambda pat, **k: {
            "programs": intigriti_api.parse_programs(fixture("programs_overview.json")),
            "count": 2,
            "source": "intigriti_researcher_api",
        },
    )
    response = client.get("/api/intigriti/programs", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert [item["handle"] for item in result["programs"]] == ["acme", "beta"]
    assert result["programs"][0]["status_id"] == 3
    assert PAT not in response.get_data(as_text=True)


def test_a_route_without_a_token_says_which_header_to_send(client, auth):
    response = client.get("/api/intigriti/programs", headers=auth)
    assert response.status_code == 400
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "intigriti_credentials_required"
    assert "X-Intigriti-Token" in payload["error"]["message"]


def test_a_rejected_token_is_a_502_and_never_echoed(client, auth, monkeypatch):
    def refuse(program_id, pat, timeout=15):
        raise intigriti_api.IntigritiCredentialsRejected(intigriti_api.REJECTED_MESSAGE)

    monkeypatch.setattr(intigriti_api, "fetch_program", refuse)
    response = client.get("/api/intigriti/programs/acme", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 502
    assert response.get_json()["error"]["detail"]["reason"] == "intigriti_credentials_rejected"
    assert PAT not in response.get_data(as_text=True)


def test_one_program_shows_scope_rules_and_what_they_enforce(client, auth, monkeypatch):
    monkeypatch.setattr(
        intigriti_api, "fetch_program",
        lambda program_id, pat, timeout=15: intigriti_api.parse_program(
            fixture(), fetched_at="2026-12-19T10:00:00Z"
        ),
    )
    response = client.get("/api/intigriti/programs/acme", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    result = response.get_json()["result"]

    assert result["program"]["handle"] == "acme"
    assert result["scope"]["counts"]["matchable"] == 3
    assert "*.acme.example" in result["scope"]["matchable"]
    assert result["scope"]["unmatchable"] == {"android": 1}
    assert result["rules"]["automated_tooling_per_second"] == 5
    assert result["rules"]["safe_harbour"] is True

    enforcement = result["enforcement"]
    # The card reports what a run against this program has to satisfy, and for an
    # Intigriti program that includes the code-of-conduct question: with no
    # attestation the gate is blocked on it, which is the truthful card. This
    # assertion used to read "allowed", from before the gate asked.
    assert enforcement["gate"]["status"] == "blocked"
    assert enforcement["gate"]["reason"] == "intigriti_attestation_required"
    assert enforcement["rate"] == {
        "per_second": 5,
        "per_host_per_minute": 300,
        "source": "profile",
        "quote": "Automated tooling: a maximum of 5 requests per second.",
        "default_per_host_per_minute": 4,
    }
    assert enforcement["headers"]["set"] == {"X-Bug-Bounty": "Intigriti-nour"}
    assert enforcement["headers"]["problems"] == []


def test_a_program_that_allows_no_automation_shows_a_blocked_gate(client, auth, monkeypatch):
    monkeypatch.setattr(
        intigriti_api, "fetch_program",
        lambda program_id, pat, timeout=15: intigriti_api.parse_program(
            fixture("program_zero_rate.json"), fetched_at="2026-12-19T10:00:00Z"
        ),
    )
    response = client.get("/api/intigriti/programs/acme", headers=dict(auth, **CREDENTIALS))
    result = response.get_json()["result"]
    assert result["enforcement"]["gate"]["status"] == "blocked"
    assert result["enforcement"]["rate"]["per_second"] is None
    assert result["enforcement"]["rate"]["source"] == "default"


def test_a_program_requiring_a_username_we_do_not_have_says_so(client, auth, monkeypatch):
    monkeypatch.setattr(
        intigriti_api, "fetch_program",
        lambda program_id, pat, timeout=15: intigriti_api.parse_program(
            fixture(), fetched_at="2026-12-19T10:00:00Z"
        ),
    )
    headers = dict(auth, **{"X-Intigriti-Token": PAT})
    response = client.get("/api/intigriti/programs/acme", headers=headers)
    result = response.get_json()["result"]
    assert result["enforcement"]["gate"]["status"] == "blocked"
    assert result["enforcement"]["gate"]["reason"] == "program_header_unreadable"
    assert result["enforcement"]["headers"]["problems"]


def test_the_token_check_reports_the_scheme_that_worked(client, auth, monkeypatch):
    monkeypatch.setattr(
        intigriti_api, "check_token",
        lambda pat: {"ok": True, "scheme": "basic_pair", "program_count": 1},
    )
    response = client.get("/api/intigriti/check", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    assert response.get_json()["result"]["scheme"] == "basic_pair"


def test_activities_come_back_with_both_versions(client, auth, monkeypatch):
    monkeypatch.setattr(
        intigriti_api, "fetch_activities",
        lambda pat, **k: {"activities": intigriti_api.parse_activities(fixture("activities.json")), "count": 2},
    )
    response = client.get("/api/intigriti/activities", headers=dict(auth, **CREDENTIALS))
    result = response.get_json()["result"]
    assert result["activities"][0]["from_version_id"]
    assert result["activities"][0]["to_version_id"]


def test_an_unknown_program_source_is_refused(client, auth):
    response = client.post(
        "/api/recon",
        json={"target": "in-scope.test", "program": "test-program", "program_source": "yeswehack"},
        headers=auth,
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "unknown_program_source"
