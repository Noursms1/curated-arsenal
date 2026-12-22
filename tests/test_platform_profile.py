# -*- coding: utf-8 -*-
"""The platform profile: data, one refusal dimension, and never a price.

The promises a reader of the money model relies on, each one tested here:

  * a profile can only ever subtract from what the plan grants. For every plan,
    every capability, every platform and every record, `answer(...)["granted"]`
    implies `entitlement.granted(...)["granted"]`;
  * a profile cannot express a price at all: a price-shaped key anywhere in the
    document is an error, at any depth;
  * a state without a source is refused, and a conditional state without the
    sentence that imposes the condition is refused too;
  * the shipped HackerOne entry is not a refusal of AI-assisted work, because
    HackerOne's own Code of Conduct permits it. A later change that puts the
    false claim back has to break this file to do it.
"""
from __future__ import annotations

import copy
import json
import os

import pytest

from engine import entitlement, platform_profile
from engine.platform_profile import PlatformCatalogue

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FREE_PLAN = {"id": "free", "label": "Free", "subscription": False}
PRO_PLAN = {"id": "pro", "label": "Pro", "subscription": True}
PLANS = [None, FREE_PLAN, PRO_PLAN, {"id": "pro"}, "pro"]

FULL_AI = {
    "used": True,
    "when": "2026-12-22T09:10:00Z",
    "how": "the model proposed payload variants; each was sent and read by hand",
    "validated_by": "nour",
    "attestation": {"by": "nour", "directly_discovered": True,
                    "tested": True, "understood": True},
}
NO_AI = {"used": False, "when": None, "how": None, "validated_by": None,
         "attestation": None}


def shipped():
    return PlatformCatalogue(base_dir=ROOT)


def document():
    with open(os.path.join(ROOT, "config", "platform_profiles.json"), encoding="utf-8") as fh:
        return json.load(fh)


def write_profile(tmp_path, payload):
    path = tmp_path / "platform_profiles.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return PlatformCatalogue(str(path))


def a_platform(**over):
    base = {
        "id": "example",
        "label": "Example",
        "capabilities": [],
        "settlement": {
            "collaboration": {"state": "not_addressed",
                              "basis": {"kind": "platform_terms", "document": "Example terms",
                                        "quote": "Nothing here addresses collaboration."}},
            "split": {"state": "unavailable",
                      "basis": {"kind": "platform_terms", "document": "Example terms",
                                "quote": "No reward sharing exists on this platform."}},
            "third_party_payment": {"state": "not_addressed",
                                    "basis": {"kind": "platform_terms",
                                              "document": "Example terms",
                                              "quote": "Nothing here addresses payment."}},
        },
    }
    base.update(over)
    return base


# ------------------------------------------------------------ the shipped data
def test_the_shipped_profiles_cover_both_platforms():
    catalogue = shipped()
    assert catalogue.load_error is None, catalogue.load_error
    assert set(catalogue.ids()) == {"hackerone", "intigriti"}
    assert catalogue.read_at == "2026-12-22"


def test_every_profiled_capability_is_one_the_money_model_knows():
    catalogue = shipped()
    for platform in catalogue.platforms:
        for entry in platform["capabilities"]:
            assert entry["capability"] in entitlement.ids(), entry


def test_every_platform_term_carries_the_day_it_was_read():
    for platform in shipped().platforms:
        entries = list(platform["capabilities"])
        entries += [platform["settlement"][key] for key in
                    ("collaboration", "split", "third_party_payment")]
        for entry in entries:
            basis = entry["basis"]
            if basis["kind"] == platform_profile.TERMS:
                assert basis["read_at"], (platform["id"], entry)
                assert basis["document"], (platform["id"], entry)


def test_the_shipped_document_carries_no_price_shaped_key():
    for path, key in platform_profile._walk(document()):
        assert key not in platform_profile.FORBIDDEN_KEYS, path


def test_hackerone_permits_ai_assisted_work_and_the_profile_says_so():
    """The live Code of Conduct permits it; a refusal here would be a false claim."""
    entry = next(item for item in shipped().record_for("hackerone")["capabilities"]
                 if item["capability"] == "ai_assistance_record")
    assert entry["state"] != platform_profile.REFUSED
    assert "permits and encourages" in entry["basis"]["quote"]
    assert entry["basis"]["url"] == "https://www.hackerone.com/policies/code-of-conduct"
    assert entry["conditions"] == ["human_validation"]


def test_intigriti_makes_the_disclosure_and_the_attestation_conditions():
    entry = next(item for item in shipped().record_for("intigriti")["capabilities"]
                 if item["capability"] == "ai_assistance_record")
    assert entry["state"] == platform_profile.CONDITIONAL
    assert set(entry["conditions"]) == {"ai_use_recorded", "researcher_attestation"}
    assert "Disclose when and how AI was used" in entry["obligation"]


# ------------------------------------------------------------- the asymmetry
def test_a_profile_can_only_ever_subtract_from_the_plan():
    catalogue = shipped()
    for platform in catalogue.ids():
        for name in entitlement.ids():
            for plan in PLANS:
                for record in (None, {"ai": FULL_AI}, {"ai": NO_AI}):
                    answer = platform_profile.answer(name, plan, platform, record,
                                                    catalogue=catalogue)
                    base = entitlement.granted(name, plan)
                    if answer["granted"]:
                        assert base["granted"], (name, plan, platform, record)
                        assert answer["reason"] in (platform_profile.REASONS
                                                     + entitlement.REASONS)


def test_a_permitted_profile_cannot_grant_what_the_plan_refuses(tmp_path):
    """The plan is asked first, and its refusal is returned as it stands."""
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "policy_card",
            "state": "permitted",
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "Everything is permitted here."},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    answer = platform_profile.answer("policy_card", FREE_PLAN, "example",
                                     catalogue=catalogue)
    assert answer["granted"] is False
    assert answer["reason"] == "no_subscription"
    assert platform_profile.answer("policy_card", PRO_PLAN, "example",
                                   catalogue=catalogue)["granted"] is True


def test_a_profile_cannot_add_a_capability_the_model_does_not_have(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "free_money",
            "state": "permitted",
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "Everything is permitted here."},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    assert "free_money" in (catalogue.load_error or "")
    assert catalogue.platforms == []


# ---------------------------------------------------------------- no prices
@pytest.mark.parametrize("where", ["top", "platform", "capability", "settlement"])
def test_a_price_shaped_key_is_an_error_wherever_it_appears(tmp_path, where):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [a_platform()]}
    if where == "top":
        payload["price"] = 20
    elif where == "platform":
        payload["platforms"][0]["currency"] = "EUR"
    elif where == "capability":
        payload["platforms"][0]["capabilities"] = [{
            "capability": "policy_card", "state": "permitted",
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "Everything is permitted here."},
            "surcharge": 5,
        }]
    else:
        payload["platforms"][0]["settlement"]["split"]["fee"] = 3
    catalogue = write_profile(tmp_path, payload)
    assert "only ever refuse" in (catalogue.load_error or "")


def test_a_price_written_inside_a_quote_is_not_a_key(tmp_path):
    """A document may quote a platform's own words about money; it cannot carry a price."""
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(notes="the terms describe a fee for the work")]}
    catalogue = write_profile(tmp_path, payload)
    assert catalogue.load_error is None, catalogue.load_error


# ------------------------------------------------------------- the sources
def test_a_state_with_no_source_is_refused(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "policy_card", "state": "permitted",
            "basis": {"kind": "platform_terms", "document": "Example terms"},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    assert "no quote and no note" in (catalogue.load_error or "")


def test_a_conditional_state_without_its_obligation_is_refused(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "ai_assistance_record", "state": "conditional",
            "conditions": ["ai_use_recorded"],
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "AI use is permitted when it is disclosed."},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    assert "imposes the condition" in (catalogue.load_error or "")


def test_a_condition_this_build_cannot_check_is_refused(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "ai_assistance_record", "state": "conditional",
            "conditions": ["vibes"],
            "obligation": "Feel good about it.",
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "AI use is permitted when it is disclosed."},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    assert "cannot check" in (catalogue.load_error or "")


def test_a_conditional_state_with_no_conditions_is_refused(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "ai_assistance_record", "state": "conditional",
            "obligation": "Be careful.",
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "AI use is permitted when it is disclosed."},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    assert "no condition to check" in (catalogue.load_error or "")


def test_a_permitted_state_that_carries_conditions_is_refused(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [
        a_platform(capabilities=[{
            "capability": "ai_assistance_record", "state": "permitted",
            "conditions": ["ai_use_recorded"],
            "basis": {"kind": "platform_terms", "document": "Example terms",
                      "quote": "AI use is permitted when it is disclosed."},
        }])]}
    catalogue = write_profile(tmp_path, payload)
    assert "disagree" in (catalogue.load_error or "")


# ------------------------------------------------------------- the answers
def test_a_capability_the_profile_does_not_mention_is_not_a_refusal():
    answer = platform_profile.allowance("scope_gate", "intigriti", catalogue=shipped())
    assert answer["state"] == platform_profile.NOT_PROFILED
    assert answer["reason"] == "no_platform_rule"
    assert answer["granted"] is True


def test_an_unknown_platform_is_refused_rather_than_guessed():
    answer = platform_profile.answer("policy_card", PRO_PLAN, "bugcrowd",
                                     catalogue=shipped())
    assert answer["granted"] is False
    assert answer["reason"] == "platform_unknown"


def test_a_conditional_capability_is_unproven_until_a_record_answers_it():
    answer = platform_profile.answer("ai_assistance_record", PRO_PLAN, "intigriti",
                                     None, catalogue=shipped())
    assert answer["granted"] is False
    assert answer["reason"] == "condition_unmet"
    assert set(answer["missing"]) == {"ai_use_recorded", "researcher_attestation"}


def test_the_same_record_answers_intigriti_and_does_not_answer_hackerone():
    intigriti = platform_profile.answer("ai_assistance_record", PRO_PLAN, "intigriti",
                                        {"ai": FULL_AI}, catalogue=shipped())
    assert intigriti["granted"] is True
    assert intigriti["reason"] == "condition_met"
    hackerone = platform_profile.answer("ai_assistance_record", PRO_PLAN, "hackerone",
                                        {"ai": {"used": True, "validated_by": None}},
                                        catalogue=shipped())
    assert hackerone["granted"] is False
    assert hackerone["missing"] == ["human_validation"]


def test_a_run_that_states_no_ai_was_used_answers_both_disclosure_conditions():
    for platform in ("hackerone", "intigriti"):
        answer = platform_profile.answer("ai_assistance_record", PRO_PLAN, platform,
                                         {"ai": NO_AI}, catalogue=shipped())
        assert answer["granted"] is True, platform


def test_silence_about_ai_is_not_the_statement_that_no_ai_was_used():
    answer = platform_profile.answer("ai_assistance_record", PRO_PLAN, "intigriti",
                                     {}, catalogue=shipped())
    assert answer["granted"] is False
    assert answer["missing"] == ["ai_use_recorded", "researcher_attestation"]


# ------------------------------------------------------------- the settlement
def test_the_split_rule_comes_from_the_platform():
    hackerone = platform_profile.split("hackerone", catalogue=shipped())
    intigriti = platform_profile.split("intigriti", catalogue=shipped())
    assert hackerone["unit"] == "whole_percent"
    assert hackerone["fractional_allowed"] is False
    assert intigriti["unit"] == "weight"
    assert intigriti["fractional_allowed"] is True
    assert intigriti["maximum_collaborators"] == 9
    assert intigriti["minimum_percent"] == 1
    assert hackerone["basis"]["url"] and intigriti["basis"]["url"]


def test_a_split_on_an_unknown_platform_is_unavailable():
    rule = platform_profile.split("bugcrowd", catalogue=shipped())
    assert rule["available"] is False
    assert rule["reason"] == "platform_unknown"


def test_the_third_party_route_is_described_on_hackerone_and_unstated_on_intigriti():
    hackerone = platform_profile.third_party_payment("hackerone", catalogue=shipped())
    intigriti = platform_profile.third_party_payment("intigriti", catalogue=shipped())
    assert hackerone["state"] == "described"
    assert intigriti["state"] == platform_profile.UNSTATED
    assert "unclaimed" in intigriti["sentence"]


def test_a_platform_with_no_split_mechanism_closes_the_route(tmp_path):
    payload = {"version": 1, "read_at": "2026-12-22", "platforms": [a_platform()]}
    catalogue = write_profile(tmp_path, payload)
    rule = platform_profile.split("example", catalogue=catalogue)
    assert rule["available"] is False
    assert rule["reason"] == "split_unavailable_on_platform"


def test_the_summary_names_both_platforms_and_their_split_state():
    summary = shipped().summary()
    assert [item["id"] for item in summary["platforms"]] == ["hackerone", "intigriti"]
    assert all(item["split"] == "available" for item in summary["platforms"])
    assert summary["load_error"] is None


def test_a_broken_file_does_not_grant_anything(tmp_path):
    path = tmp_path / "platform_profiles.json"
    path.write_text("{ not json", encoding="utf-8")
    catalogue = PlatformCatalogue(str(path))
    assert catalogue.load_error
    assert platform_profile.answer("policy_card", PRO_PLAN, "hackerone",
                                   catalogue=catalogue)["granted"] is False
