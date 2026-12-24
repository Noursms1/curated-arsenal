# -*- coding: utf-8 -*-
"""The identification reading, the refusal code, and what a refusal costs.

Nour's decision, 24 Dec: an absent required_headers block is the policy naming no
header, not an unverifiable identity - the run proceeds and the record says
`policy_named_none`, so it stays distinguishable from a run where nobody checked.
A request refused before a run starts must not spend the day's quota, and a
silence that was read must not be refused under a code that says the rules could
not be read.

The counting rule is the one tests/test_invocation_limits.py already declares:
"a request refused before it starts spends nothing". These tests hold the gate
refusals to it.
"""
from __future__ import annotations

import pytest

from conftest import PROGRAM, SCOPE_HOST, TEST_KEY

from engine import program_profiles


# ------------------------------------------- absence is a reading, not a gap
def test_a_profile_with_no_required_headers_block_names_no_header():
    """The three programs this unblocks: spacexsi, cloudflare, amazonvrp.

    Their profiles were read and carry no block. That used to be
    `policy_read_unanswered`, which refused every run on them; it is the policy
    naming no header, and the record says which reading produced that.
    """
    block = program_profiles.required_headers({"handle": "cloudflare"})
    assert block["problems"] == [], block
    assert block["headers"] == {}, block
    assert block["state"] == program_profiles.STATE_POLICY_NAMED_NONE, block
    note = program_profiles.identification_note(block)
    assert "names no identification header" in note, note


def test_a_program_nobody_read_still_refuses():
    """Absence of a profile is not the same fact as a profile that named nothing."""
    block = program_profiles.required_headers(None, program="never-read")
    assert block["state"] == program_profiles.STATE_POLICY_NOT_READ, block
    assert block["problems"], block


def test_the_committed_decision_and_the_reading_stay_two_states():
    """`explicitly_none` is a decision somebody wrote; the reading is not it."""
    committed = program_profiles.required_headers(
        {"required_headers": {"headers": {}, "problems": [], "explicitly_none": True}})
    read = program_profiles.required_headers({"handle": "cloudflare"})
    assert committed["state"] == program_profiles.STATE_POLICY_STATES_NONE
    assert read["state"] == program_profiles.STATE_POLICY_NAMED_NONE
    assert committed["state"] != read["state"]


# ------------------------------------------------------- a run that proceeds
def _ok_run(*a, **k):
    return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}


def test_a_run_on_a_profile_that_named_no_header_proceeds_and_records_it(
        client, auth, monkeypatch, declare_tools):
    """The gate no longer stops a run for a policy that asked for nothing."""
    declare_tools("http_security_header_scanner")
    from app import runner
    from engine import program_profiles as profiles

    monkeypatch.setattr(profiles, "get_profile", lambda program: {
        "handle": PROGRAM,
        "automation": {
            "state": "allowed",
            "quote": "Automated scanning of the in-scope assets is permitted.",
            "section": "Testing rules",
        },
    })
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/http_security_header_scanner",
        json={"allow_attested": True, "args": ["https://%s" % SCOPE_HOST], "program": PROGRAM},
        headers={"X-Arsenal-Key": TEST_KEY},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()
    shown = body.get("identification") or (body.get("result") or {}).get("identification")
    assert shown, body.keys()
    assert shown["state"] == program_profiles.STATE_POLICY_NAMED_NONE, shown
    assert "names no identification header" in shown["note"], shown
    # The run record carries the same block, in the same shape as the response.
    run_id = (body.get("result") or {}).get("run_id")
    assert run_id, body.keys()
    record = client.get("/api/history/run/%s" % run_id, headers={"X-Arsenal-Key": TEST_KEY})
    assert record.status_code == 200, record.get_data(as_text=True)
    kept = (record.get_json().get("result") or {}).get("run") or {}
    assert kept.get("identification") == shown, kept.get("identification")


# ------------------------------------------------------------- what it costs
def _scope(policy):
    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    return ProgramScope(
        program="unprofiled",
        assets=[Asset("wildcard", "vimeo.com")],
        out_of_scope=[],
        fetched_at="2026-12-16T00:00:00.000Z",
        details={"*.vimeo.com": {"identifier": "*.vimeo.com", "type": "WILDCARD",
                                 "eligible_for_bounty": True,
                                 "eligible_for_submission": True,
                                 "max_severity": "critical"}},
        policy=policy,
    )


def _used(client, auth):
    body = client.get("/api/whoami", headers=auth).get_json()
    return (body.get("result") or body)["quota"]["used"]


def test_a_refusal_at_the_gate_spends_nothing_and_a_started_run_spends_one(
        client, auth, monkeypatch, declare_the_catalogue):
    """Nine refusals billed nine scans before this. The counter measures scans."""
    declare_the_catalogue()
    from app import runner
    from engine import hackerone_api

    _patch_scope = lambda scope: monkeypatch.setattr(
        hackerone_api, "fetch_program_scope", lambda p, u, t, **k: scope)
    monkeypatch.setattr(
        hackerone_api, "fetch_program_detail",
        lambda h, u, t, **k: {"handle": "unprofiled", "assets": [], "exclusions": [],
                              "policy": "Please keep your traffic reasonable.",
                              "policy_truncated": False, "details_available": True,
                              "details_error": None, "details_status": 200,
                              "details_source": "program", "details_response_keys": []})
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    _patch_scope(_scope("Please keep your traffic reasonable."))

    before = _used(client, auth)
    refused = client.post(
        "/api/run_tool/crtsh",
        json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **{"X-HackerOne-Username": "nour-h1",
                              "X-HackerOne-Token": "h1-secret-token-value"}),
    )
    assert refused.status_code == 403, refused.get_data(as_text=True)
    assert refused.get_json()["error"]["detail"]["reason"] == "program_policy_silent"
    assert _used(client, auth) == before, "a refusal before the run spent a scan"

    # The same route with a policy that permits the run: this one starts, so it
    # spends exactly one.
    allowed = _scope("Automated scanning is welcome. Stay under 5 requests per second.")
    _patch_scope(allowed)
    monkeypatch.setattr(
        hackerone_api, "fetch_program_detail",
        lambda h, u, t, **k: {"handle": "unprofiled", "assets": [], "exclusions": [],
                              "policy": allowed.policy,
                              "policy_truncated": False, "details_available": True,
                              "details_error": None, "details_status": 200,
                              "details_source": "program", "details_response_keys": []})
    started = client.post(
        "/api/run_tool/crtsh",
        json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **{"X-HackerOne-Username": "nour-h1",
                              "X-HackerOne-Token": "h1-secret-token-value"}),
    )
    assert started.status_code == 200, started.get_data(as_text=True)
    assert _used(client, auth) == before + 1
