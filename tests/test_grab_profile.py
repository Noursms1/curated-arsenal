# -*- coding: utf-8 -*-
"""The Grab profile: built from the committed policy text, and nothing else.

Every quotation in the profile has to appear literally in `data/policies/grab.md`, the
header has to be a template that renders per request rather than a baked value, the rate
has to be the program's `not_stated` with our pace in a separate field, and the source has
to be the saved public snapshot with its read date - never a claim that the HackerOne API
verified it, because that token is the user's and not ours.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import program_profiles  # noqa: E402

PROFILES = json.load(open(os.path.join(ROOT, "config", "program_profiles.json")))
PROFILE = PROFILES["programs"]["grab"]
POLICY = open(os.path.join(ROOT, "data", "policies", "grab.md"), encoding="utf-8").read()


def _quotes(node):
    """Every string under a "quote" key, anywhere in the profile."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("quote", "also_quotes"):
                if isinstance(value, str):
                    yield value
                else:
                    for item in value or []:
                        yield item
            else:
                for found in _quotes(value):
                    yield found
    elif isinstance(node, list):
        for item in node:
            for found in _quotes(item):
                yield found


def test_every_quote_still_appears_in_the_snapshot_which_is_a_staleness_guard():
    quotes = list(_quotes(PROFILE))
    assert quotes, "the profile carries no quotations at all"
    for quote in quotes:
        assert quote in POLICY, "a quote is not in data/policies/grab.md: %r" % quote[:120]


def test_the_header_is_a_template_and_renders_per_request():
    value = PROFILE["required_headers"]["headers"]["X-Bug-Bounty"]
    assert "<username>" in value, "the header value is baked rather than a template"
    rendered = program_profiles.required_headers(PROFILE, handle="someone")["headers"]
    assert rendered["X-Bug-Bounty"] == "HackerOne-someone"
    missing = program_profiles.required_headers(PROFILE, handle=None)
    assert missing["problems"], "a run with no handle must refuse rather than send a placeholder"


def test_the_rate_is_the_programs_not_stated_and_our_pace_is_separate():
    assert PROFILE["request_rate"]["state"] == "not_stated"
    assert PROFILE["request_rate"]["quote"] is None
    pace = PROFILE["our_pace"]
    assert pace["requests_per_minute"] > 0
    assert "ours" in pace["note"].lower(), "the pace must say it is ours, not the program's"


def test_the_automation_stance_is_written_precisely():
    automation = PROFILE["automation"]
    assert automation["state"] == program_profiles.AUTOMATION_NOT_PROHIBITED, (
        "absence of a prohibition in a snapshot is not a general permission")
    verdict = program_profiles.automation_verdict(PROFILE)
    assert verdict["needs_validation"] is True, "a not-prohibited stance still needs a decision"
    assert "does not permit it either" in verdict["message"]
    assert "without additional analysis" in automation["quote"]
    assert any("account creation" in quote for quote in _quotes(automation)), (
        "the account-creation rule is the other half of the stance and has to be quoted too")


def test_the_source_is_the_public_snapshot_with_its_read_date():
    source = PROFILE["source"]
    assert source["kind"] == "public_policy_snapshot"
    assert source["kind"] != "verified_hackerone", "the source must not claim API verification"
    assert source["snapshot"] == "data/policies/grab.md"
    assert source["read_at"].startswith("2026-12-21")
    assert os.path.isfile(os.path.join(ROOT, source["snapshot"]))


def test_the_holiday_note_carries_a_date_and_is_not_a_standing_rule():
    window = PROFILE["testing_window"]
    assert window["state"] == "not_stated"
    assert "December" in window["note"]
    assert "not a restriction" in window["note"] or "capacity note" in window["note"]


def test_the_staleness_mechanism_is_enabled_rather_than_rewritten():
    assert PROFILE["staleness"]["state"] == "enabled"
    assert "same staleness check" in PROFILE["staleness"]["note"]


def test_no_handle_is_stored_in_the_profile():
    body = json.dumps(PROFILE).lower()
    assert "wearehackerone.com" in body, "the alias rule is quoted, which is expected"
    assert "hackerone-nour" not in body, "a handle is per-request input and must not be stored"

def test_the_quote_check_is_named_as_a_staleness_guard():
    """Substring presence proves the words are in the file, not that they mean what the field says."""
    guard = PROFILE["quotes_check"]
    assert guard["kind"] == "staleness_guard"
    assert "does not prove" in guard["what_it_proves"]


def test_the_profile_names_where_the_scope_and_the_ineligible_classes_live():
    scope = PROFILE["scope_reference"]
    assert scope["kind"] == "hackerone_scope_api_read"
    assert scope["recorded_at"].startswith("cases/")
    assert "why_not_copied_here" in scope
    ineligible = PROFILE["ineligible_reference"]
    assert ineligible["state"] in ("partial", "complete")
    if ineligible["state"] == "partial":
        assert "subset" in json.dumps(ineligible).lower(), "a partial list must say it is one"
    else:
        assert "every class line" in ineligible["complete_means"]


def test_the_holiday_note_expires_by_its_own_date():
    window = PROFILE["testing_window"]
    assert window["note_expires"]
    assert "expires by its own date" in window["expiry_rule"]


def test_a_stale_profile_refuses_traffic_and_lets_the_local_experiment_run():
    on_fire = PROFILE["staleness"]["on_fire"]
    assert on_fire["program_traffic"] == "refuse"
    assert on_fire["local_experiment"].startswith("proceed")


def test_an_explicitly_empty_header_list_is_not_the_same_as_a_missing_block():
    explicit = program_profiles.required_headers(
        {"required_headers": {"headers": {}, "problems": [], "explicitly_none": True}})
    missing = program_profiles.required_headers({"handle": "x"})
    assert explicit["problems"] == [], "an explicit 'requires none' is a decision, not a gap"
    assert missing["problems"], "a missing block is a gap"


def _out_of_scope_lines():
    """Every class line in the snapshot's Out-of-Scope section, read from the file."""
    start = POLICY.index("\nOut-of-Scope Vulnerabilities\n") + 1
    framing = (
        "This section contains issues that are not accepted under this program, because they are malicious and/or because they have a low-security impact and will be immediately marked as invalid.",
        "The following findings are specifically excluded from the bounty:",
    )
    headings = {"Out-of-Scope Vulnerabilities", "Out of Scope bugs for Android apps", "Out of Scope bugs for iOS apps"}
    lines = []
    for raw in POLICY[start:].split("\n"):
        line = raw.strip()
        if not line or line in headings or line in framing:
            continue
        lines.append(line)
    return lines


def test_the_ineligible_list_is_the_whole_section_not_a_sample():
    """The structural guard: a class in the policy that is missing here fails the build."""
    listed = {entry["quote"] for entry in PROFILE["ineligible"]}
    missing = [line for line in _out_of_scope_lines() if line not in listed]
    assert not missing, "the policy excludes %d class(es) this profile does not carry, first: %r" % (
        len(missing), missing[0][:120])


def test_the_scope_reference_says_the_live_read_needs_his_token():
    scope = PROFILE["scope_reference"]
    assert "token" in scope["live_read_needs_the_token"]
    assert "saved read is what governs" in scope["live_read_needs_the_token"]
