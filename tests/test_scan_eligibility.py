# -*- coding: utf-8 -*-
"""An eligibility decision carries the evidence that produced it.

Three rules, and each one is a test here:

* eligibility is evidence - a field the source did not answer is `unknown`, and
  `unknown` closes the decision instead of degrading into `allowed`;
* silence is not permission - a policy that does not explicitly permit
  automated testing for the asset type produces no automated scan;
* a paused program is not scanned, whatever its scope lists.
"""
from __future__ import annotations

import datetime

from engine import scan_eligibility

QUOTE = "Automated scanning is welcome within scope."
VERIFIED_AT = "2026-12-30T08:00:00Z"


def _hours_ago(hours: float) -> str:
    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _profile(state: str = "allowed", quote: str = QUOTE, read_at: str = None) -> dict:
    return {
        "handle": "acme",
        "name": "Acme",
        "source": {"url": "https://hackerone.com/acme",
                   "fetched_at": read_at or _hours_ago(2),
                   "retrieved_via": "HackerOne public program record (team.policy)"},
        "automation": {"state": state, "quote": quote, "section": "Program Rules"},
        "request_rate": {"state": "stated", "quote": "Under 5 rps.", "section": "Program Rules"},
        "policy_read": {"at": read_at or _hours_ago(2), "sha256": "a" * 64},
    }


def _record(**over) -> dict:
    record = {"handle": "acme", "name": "Acme", "state": "public_mode",
              "submission_state": "open", "offers_bounties": True}
    record.update(over)
    return record


ASSETS = [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"}]


def _decide(record=None, profile=None, assets=ASSETS, verified_at=VERIFIED_AT, **kw):
    return scan_eligibility.decision(
        "acme", _record() if record is None else record,
        _profile() if profile is None else profile,
        assets, verified_at=verified_at, **kw)


# ------------------------------------------------------- eligibility is evidence
def test_verified_evidence_permits_and_carries_its_source_and_time():
    result = _decide()
    assert result["verdict"] == "allowed", result
    assert result["reason"] == scan_eligibility.REASON_ALLOWED
    assert result["unknown"] == []
    evidence = result["evidence"]
    assert evidence["program_type"]["value"] == "bug_bounty"
    assert evidence["submission_state"]["value"] == "open"
    assert evidence["asset"]["value"] == ["acme.test"]
    assert evidence["asset_type"]["value"] == ["WILDCARD"]
    assert evidence["automation_clause"]["quote"] == QUOTE
    assert evidence["automation_clause"]["source"] == scan_eligibility.SOURCE_PROFILE
    assert evidence["verified_at"]["value"] == VERIFIED_AT
    for name in scan_eligibility.EVIDENCE_FIELDS:
        assert evidence[name]["source"], name
        assert evidence[name]["state"] == scan_eligibility.VERIFIED, name


def test_an_unverified_field_closes_the_decision_and_is_named():
    result = _decide(record=_record(offers_bounties=None))
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_UNKNOWN
    assert "program_type" in result["unknown"]
    assert result["evidence"]["program_type"]["state"] == "unknown"


def test_an_asset_without_a_type_closes_the_decision():
    """The clause can permit one asset type and forbid another, so an untyped
    asset cannot be placed under either sentence."""
    assets = [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"},
              {"asset_identifier": "api.acme.test"}]
    result = _decide(assets=assets)
    assert result["verdict"] == "blocked"
    assert "asset_type" in result["unknown"]
    assert "api.acme.test" in result["evidence"]["asset_type"]["note"]


def test_no_scope_read_closes_the_decision():
    result = _decide(assets=[])
    assert result["verdict"] == "blocked"
    assert {"asset", "asset_type"} <= set(result["unknown"])


def test_no_verification_time_closes_the_decision():
    result = _decide(verified_at=None)
    assert result["verdict"] == "blocked"
    assert "verified_at" in result["unknown"]


# ------------------------------------------------------- silence is not permission
def test_a_silent_policy_produces_no_automated_scan():
    for state, quote in (("not_stated", None),
                         ("not_prohibited_in_snapshot", "Nothing here forbids scanning.")):
        result = _decide(profile=_profile(state=state, quote=quote))
        assert result["verdict"] == "blocked", state
        assert result["reason"] == scan_eligibility.REASON_NOT_STATED
        assert "does not explicitly permit automated testing" in result["note"]


def test_a_permission_about_manual_testing_is_not_a_permission_to_scan():
    result = _decide(profile=_profile(quote="Manual testing is always welcome."))
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_WITHDRAWN


def test_a_prohibition_refuses_with_its_quote():
    result = _decide(profile=_profile(state="forbidden",
                                     quote="Automated tools and scanners are prohibited."))
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_WITHDRAWN
    assert "prohibited" in result["note"]


# ------------------------------------------------------- paused is not scanned
def test_a_paused_program_is_not_scanned_even_with_scope_and_permission():
    result = _decide(record=_record(submission_state="paused"))
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_NOT_OPEN
    assert "paused" in result["note"]


def test_a_disabled_or_closed_program_is_not_scanned():
    for record in (_record(submission_state="disabled"),
                   _record(submission_state="closed"),
                   _record(state="closed")):
        result = _decide(record=record)
        assert result["verdict"] == "blocked", record
        assert result["reason"] == scan_eligibility.REASON_NOT_OPEN, record


def test_a_stale_profile_cannot_authorize_a_step():
    result = _decide(profile=_profile(read_at=_hours_ago(30)))
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_EXPIRED


def test_an_undated_profile_cannot_authorize_a_step_and_says_undated():
    profile = _profile()
    profile.pop("policy_read")
    profile["source"].pop("fetched_at")
    result = _decide(profile=profile)
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_UNDATED


# --------------------------------------------- the clause covers what it names
def _named_profile(types, state="allowed"):
    profile = _profile(state=state)
    profile["automation"]["applies_to_asset_types"] = types
    return profile


def test_a_clause_that_names_asset_types_covers_exactly_those():
    assets = [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"}]
    result = _decide(profile=_named_profile(["WILDCARD"]), assets=assets)
    assert result["verdict"] == "allowed", result
    assert result["applies_to"] == scan_eligibility.APPLIES_NAMED_TYPES
    assert result["applied_asset_types"] == ["wildcard"]


def test_an_asset_type_the_clause_does_not_name_never_inherits_it():
    assets = [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"},
              {"asset_identifier": "api.acme.test", "asset_type": "API"}]
    result = _decide(profile=_named_profile(["WILDCARD"]), assets=assets)
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_NOT_COVERED
    assert "api" in result["note"]


def test_a_named_type_the_scope_cannot_place_is_unknown_and_closes():
    assets = [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"}]
    result = _decide(profile=_named_profile(["SOURCE_CODE"]), assets=assets)
    assert result["verdict"] == "blocked"
    assert result["reason"] == scan_eligibility.REASON_SCOPE_UNKNOWN
    assert result["evidence"]["automation_clause"]["state"] == "unknown"


def test_a_clause_that_names_no_type_covers_the_assets_it_was_read_for():
    result = _decide()
    assert result["verdict"] == "allowed"
    assert result["applies_to"] == scan_eligibility.APPLIES_EVERY_ASSET
    assert result["applied_asset_types"] == ["wildcard"]
