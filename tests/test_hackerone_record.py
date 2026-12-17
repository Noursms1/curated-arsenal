# -*- coding: utf-8 -*-
"""Two production defects, pinned.

1. The single-program call is read whether HackerOne wraps the record in
   {"data": ...} or answers with the bare JSON:API resource, and the policy it
   carries reaches the rule gate as well as the panel.
2. A refusal says how many assets a scan can actually check, and names the
   types it could not, instead of counting only the matchable ones.
"""
from __future__ import annotations

import sys

import pytest

from engine import hackerone_api
from engine.hackerone_api import (
    Asset,
    ProgramScope,
    fetch_program_detail,
    fetch_program_scope,
    parse_assets_counted,
)

H1 = {"X-HackerOne-Username": "hunter", "X-HackerOne-Token": "token"}

RECORD_ATTRIBUTES = {
    "handle": "coinbase",
    "name": "Coinbase",
    "state": "public_mode",
    "submission_state": "open",
    "offers_bounties": True,
    "policy": "Do not use automated scanners or automated tools against this program.",
}


class _Response:
    def __init__(self, payload, status=200):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


class _FakeRequests:
    """Answers the three calls fetch_program_detail makes, by URL."""

    def __init__(self, record_payload):
        self.record_payload = record_payload
        self.urls = []

    def get(self, url, *args, **kwargs):
        self.urls.append(str(url))
        if "scope_exclusions" in str(url):
            return _Response({"data": [], "links": {}})
        if "structured_scopes" in str(url):
            return _Response(
                {
                    "data": [
                        {
                            "attributes": {
                                "asset_type": "DOMAIN",
                                "asset_identifier": "coinbase.test",
                            }
                        }
                    ],
                    "links": {},
                }
            )
        return _Response(self.record_payload)


@pytest.fixture(autouse=True)
def clear_cache():
    hackerone_api.CACHE.clear()
    yield
    hackerone_api.CACHE.clear()


def _install(monkeypatch, fake):
    monkeypatch.setitem(sys.modules, "requests", fake)
    return fake


# ---------------------------------------------------------------- defect 1
def test_a_bare_program_record_is_read(monkeypatch):
    """The shape production returned: attributes/id/relationships/type, no "data"."""
    payload = {
        "attributes": dict(RECORD_ATTRIBUTES),
        "id": "Z2lkOi8vaGFja2Vyb25lL1Byb2dyYW0vMQ==",
        "type": "program",
        "relationships": {},
    }
    _install(monkeypatch, _FakeRequests(payload))
    detail = fetch_program_detail("coinbase", "hunter", "token")
    assert detail["details_available"] is True
    assert detail["details_source"] == "program"
    assert detail["name"] == "Coinbase"
    assert detail["state"] == "public_mode"
    assert detail["policy"] == RECORD_ATTRIBUTES["policy"]
    assert detail["policy_source"] == "program"


def test_a_wrapped_program_record_still_reads(monkeypatch):
    """The documented shape must keep working."""
    _install(monkeypatch, _FakeRequests({"data": {"attributes": dict(RECORD_ATTRIBUTES)}}))
    detail = fetch_program_detail("coinbase", "hunter", "token")
    assert detail["details_source"] == "program"
    assert detail["name"] == "Coinbase"
    assert detail["policy"] == RECORD_ATTRIBUTES["policy"]


def test_a_record_with_no_attributes_still_falls_back(monkeypatch):
    _install(monkeypatch, _FakeRequests({"data": [], "links": {}}))
    detail = fetch_program_detail("coinbase", "hunter", "token")
    assert detail["details_available"] is False
    assert detail["details_error"] == "empty_record"


def test_the_rule_gate_gets_the_policy_from_a_bare_record(monkeypatch):
    """The same unwrap feeds the policy the run-time gate reads."""
    payload = {"attributes": dict(RECORD_ATTRIBUTES), "id": "x", "type": "program"}
    _install(monkeypatch, _FakeRequests(payload))
    scope = fetch_program_scope("coinbase", "hunter", "token")
    assert scope.policy == RECORD_ATTRIBUTES["policy"]
    from engine import program_rules

    verdict = program_rules.check(scope.policy, None, "automated")
    assert verdict["status"] == "blocked"


# ---------------------------------------------------------------- defect 2
def test_assets_a_scan_cannot_check_are_counted():
    payload = {
        "data": [
            {"attributes": {"asset_type": "DOMAIN", "asset_identifier": "coinbase.test"}},
            {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "*.coinbase.test"}},
            {"attributes": {"asset_type": "IP_ADDRESS", "asset_identifier": "203.0.113.7"}},
            {"attributes": {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.coinbase.android"}},
            {"attributes": {"asset_type": "SOURCE_CODE", "asset_identifier": "https://github.com/coinbase/x"}},
        ]
    }
    assets, excluded, _details, other = parse_assets_counted(payload)
    assert len(assets) == 3
    assert excluded == []
    assert other == {"google_play_app_id": 1, "source_code": 1}


def test_a_non_scannable_asset_marked_out_of_scope_is_not_counted():
    """It cannot match a hostname either way, so it is neither scannable nor counted."""
    payload = {
        "data": [
            {
                "attributes": {
                    "asset_type": "SOURCE_CODE",
                    "asset_identifier": "https://github.com/coinbase/legacy",
                    "eligible_for_submission": False,
                }
            }
        ]
    }
    assets, excluded, _details, other = parse_assets_counted(payload)
    assert assets == []
    assert excluded == []
    assert other == {}


def test_the_refusal_says_what_it_could_and_could_not_check(client, auth, monkeypatch):
    scope = ProgramScope(
        program="coinbase",
        assets=[
            Asset("exact", "coinbase.test"),
            Asset("wildcard", "wallet.test"),
            Asset("cidr", "203.0.113.0/24"),
            Asset("exact", "api.coinbase.test"),
        ],
        out_of_scope=[],
        fetched_at="2026-12-17T00:00:00.000Z",
        policy="Only test accounts you own. Automated scanning is allowed.",
        other_assets={
            "google_play_app_id": 8,
            "apple_store_app_id": 3,
            "source_code": 5,
            "url": 1,
        },
    )
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", lambda *a, **k: scope)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "coinbase", "scope_mode": "program", "args": ["not-listed.test"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "not_in_scope"
    message = payload["error"]["message"]
    assert "does not match any asset this scan can check" in message
    assert "none of the 4 host, wildcard or IP-range entries" in message
    assert "lists 21 in-scope assets in total" in message
    assert "the other 17" in message
    assert "google_play_app_id" in message


def test_a_refusal_with_nothing_unmatchable_keeps_the_short_message():
    from engine.engagements import _not_in_scope_message

    scope = ProgramScope(program="p", assets=[Asset("exact", "a.test")])
    message = _not_in_scope_message("b.test", "p", scope)
    assert message == "Target 'b.test' matches none of the 1 in-scope assets HackerOne returns for program 'p'."
