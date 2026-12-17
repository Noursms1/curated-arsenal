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
    assets, excluded, _details, other, _counts = parse_assets_counted(payload)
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
    assets, excluded, _details, other, _counts = parse_assets_counted(payload)
    assert assets == []
    assert excluded == []
    assert other == {}


def _coinbase_scope_entries():
    """The shape HackerOne's structured_scopes page has for coinbase.

    21 entries: 16 open to submissions (4 host/wildcard/IP plus 1 cidr, and 11 of
    types a hostname scan cannot reach) and 5 listed but closed to submissions.
    Two of the source repositories pay no bounty, which is how the program card
    reads 21 assets, 14 bounty eligible, 7 not.
    """

    def entry(asset_type, identifier, submission=True, bounty=True):
        return {
            "attributes": {
                "asset_type": asset_type,
                "asset_identifier": identifier,
                "eligible_for_submission": submission,
                "eligible_for_bounty": bounty if submission else False,
            }
        }

    entries = [
        entry("DOMAIN", "coinbase.com"),
        entry("DOMAIN", "www.coinbase.com"),
        entry("WILDCARD", "*.coinbase.com"),
        entry("IP_ADDRESS", "203.0.113.7"),
        entry("CIDR", "198.51.100.0/24"),
        entry("APPLE_STORE_APP_ID", "id123456789"),
        entry("APPLE_STORE_APP_ID", "id987654321"),
        entry("GOOGLE_PLAY_APP_ID", "com.coinbase.android"),
        entry("GOOGLE_PLAY_APP_ID", "com.coinbase.ios"),
        entry("OTHER", "coinbase-hardware-wallet"),
        entry("OTHER", "coinbase-otc-desk"),
        entry("OTHER", "coinbase-cloud"),
        entry("SOURCE_CODE", "https://github.com/coinbase/a"),
        entry("SOURCE_CODE", "https://github.com/coinbase/b", bounty=False),
        entry("SOURCE_CODE", "https://github.com/coinbase/c", bounty=False),
        entry("SOURCE_CODE", "https://github.com/coinbase/d"),
        entry("DOMAIN", "retired.coinbase.com", submission=False),
        entry("DOMAIN", "staging.coinbase.com", submission=False),
        entry("CIDR", "203.0.113.0/28", submission=False),
        entry("SOURCE_CODE", "https://github.com/coinbase/archived", submission=False),
        entry("OTHER", "coinbase-decommissioned", submission=False),
    ]
    return entries


class _ScopedRequests:
    """Answers the calls the card and the run gate make, with one scope page."""

    def __init__(self, entries):
        self.entries = entries

    def get(self, url, *args, **kwargs):
        url = str(url)
        if "scope_exclusions" in url:
            return _Response({"data": [], "links": {}})
        if "structured_scopes" in url:
            return _Response({"data": self.entries, "links": {}})
        return _Response({"attributes": dict(RECORD_ATTRIBUTES), "id": "x", "type": "program"})


def test_the_card_and_the_refusal_count_one_asset_set(monkeypatch):
    """One program, one asset set: the card's numbers and the gate's add up."""
    _install(monkeypatch, _ScopedRequests(_coinbase_scope_entries()))
    detail = fetch_program_detail("coinbase", "hunter", "token")
    counts = detail["scope_counts"]
    assert counts["total"] == 21
    assert counts["matchable"] == 5
    assert sum(counts["unmatchable"].values()) == 11
    assert counts["excluded"] == 5
    # The card's own list is the same 21 entries, so its summary line adds up.
    assert len(detail["assets"]) == 21
    assert sum(1 for a in detail["assets"] if a["eligible_for_bounty"] is True) == 14

    hackerone_api.CACHE.clear()
    scope = fetch_program_scope("coinbase", "hunter", "token")
    assert scope.counts == counts
    assert len(scope.assets) == 5


def test_a_cidr_is_on_one_side_of_the_sentence_only(monkeypatch):
    """A cidr is matchable or it is not; it cannot be both in one refusal."""
    _install(monkeypatch, _ScopedRequests(_coinbase_scope_entries()))
    scope = fetch_program_scope("coinbase", "hunter", "token")
    counts = scope.counts
    assert counts["matchable_types"].get("cidr") == 1
    assert "cidr" not in counts["unmatchable"]
    # No asset type is counted in more than one bucket, and the buckets are the
    # total the program card shows.
    assert not set(counts["matchable_types"]) & set(counts["unmatchable"])
    assert (
        counts["matchable"]
        + sum(counts["unmatchable"].values())
        + counts["excluded"]
        == counts["total"]
        == 21
    )


def test_the_refusal_says_what_it_could_and_could_not_check(monkeypatch):
    from engine.engagements import _not_in_scope_message

    _install(monkeypatch, _ScopedRequests(_coinbase_scope_entries()))
    scope = fetch_program_scope("coinbase", "hunter", "token")
    message = _not_in_scope_message("com.coinbase.android", "coinbase", scope)
    assert message == (
        "Target 'com.coinbase.android' does not match any asset this scan can check "
        "for program 'coinbase'. HackerOne lists 21 assets for it: 5 a hostname scan "
        "can match (1 cidr, 2 domain, 1 ip_address, 1 wildcard), 11 of types it cannot "
        "match (2 apple_store_app_id, 2 google_play_app_id, 3 other, 4 source_code) and "
        "5 listed out of scope for submission. That is 5 + 11 + 5 = 21."
    )
    # Every type the sentence names appears once, on its own side.
    assert message.count("cidr") == 1


def test_a_program_with_no_host_assets_says_how_many_it_does_list(monkeypatch):
    entries = [e for e in _coinbase_scope_entries() if e["attributes"]["asset_type"] != "DOMAIN"
               and e["attributes"]["asset_type"] not in ("WILDCARD", "IP_ADDRESS", "CIDR")]
    _install(monkeypatch, _ScopedRequests(entries))
    with pytest.raises(hackerone_api.HackerOneUnavailable) as caught:
        fetch_program_scope("coinbase", "hunter", "token")
    message = str(caught.value)
    assert message.startswith("HackerOne returned no host assets this app can scan for that program.")
    assert "It lists 13 assets" in message
    assert "0 a hostname scan can match" not in message
    assert "11 of types it cannot match" in message
    assert "= 13" in message


def test_a_one_asset_program_is_counted_in_the_singular():
    from engine.engagements import _not_in_scope_message

    scope = ProgramScope(
        program="p",
        assets=[],
        counts={"matchable": 0, "matchable_types": {}, "unmatchable": {"other": 1},
                "excluded": 0, "total": 1},
    )
    message = _not_in_scope_message("x.test", "p", scope)
    assert "HackerOne lists 1 asset for it" in message
    assert "1 assets" not in message
    # nothing to add up, so no equation is tacked on
    assert "That is" not in message


def test_a_refusal_with_nothing_unmatchable_keeps_the_short_message():
    from engine.engagements import _not_in_scope_message

    scope = ProgramScope(program="p", assets=[Asset("exact", "a.test")])
    message = _not_in_scope_message("b.test", "p", scope)
    assert message == "Target 'b.test' matches none of the 1 in-scope assets HackerOne returns for program 'p'."
