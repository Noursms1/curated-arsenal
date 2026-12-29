# -*- coding: utf-8 -*-
"""A program profile: one program read properly, with a quote for every field.

The tests here hold the three promises the profile makes. It does not invent a
field (every quote is checked against the policy text saved beside it), it wins
over the generic keyword rules where it speaks, and it gets out of the way when
the live policy no longer matches the one it was built from.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine import program_brief, program_profiles, program_rules

ROOT = Path(__file__).resolve().parents[1]
PROFILES = program_profiles.load_profiles()

# The programs the app had already seen when the profiles were seeded.
SEEDED = ["spacexsi", "slack", "coinbase", "cloudflare", "amazonvrp", "vimeo", "basecamp"]


def _policy(handle: str) -> str:
    profile = program_profiles.get_profile(handle)
    assert profile is not None
    text = program_profiles.read_snapshot(profile)
    assert text
    return text


def _item(brief, section_id):
    for item in brief["items"]:
        if item["id"] == section_id:
            return item
    raise AssertionError("no item %s in %s" % (section_id, [i["id"] for i in brief["items"]]))


# ------------------------------------------------------------------- the loader
def test_every_seeded_program_has_a_profile():
    for handle in SEEDED:
        assert program_profiles.get_profile(handle) is not None, handle


def test_a_profile_is_found_by_its_handle_and_by_its_aliases():
    by_handle = program_profiles.get_profile("amazonvrp")
    assert by_handle is not None
    # People say "amazon", and the HackerOne handle is amazonvrp.
    assert program_profiles.get_profile("amazon") is by_handle
    assert program_profiles.get_profile("  Amazon  ") is by_handle
    assert program_profiles.get_profile("spacexsi") is program_profiles.get_profile("SpaceXSI")


def test_a_program_nobody_profiled_returns_none():
    assert program_profiles.get_profile("no-such-program") is None
    assert program_profiles.get_profile("") is None
    assert program_profiles.get_profile(None) is None


def test_every_profile_carries_the_fields_the_card_renders():
    for handle, profile in PROFILES["programs"].items():
        assert profile["handle"] == handle
        assert profile["name"]
        assert profile["source"]["url"].endswith(handle)
        assert profile["source"]["fetched_at"]
        assert program_profiles.field_of(profile, "automation") is not None
        assert "request_rate" in profile
        assert "testing_window" in profile
        assert isinstance(profile.get("ineligible"), list)
        assert isinstance(profile.get("fixed_payouts"), list)
        assert isinstance(profile.get("eligibility_exceptions"), list)
        assert isinstance(profile.get("asset_families"), list)
        assert isinstance(profile.get("cross_asset_rules"), list)


def test_a_field_the_policy_does_not_state_says_so_and_never_guesses():
    coinbase = program_profiles.get_profile("coinbase")
    rate = program_profiles.field_of(coinbase, "request_rate")
    assert rate["state"] == "not_stated"
    assert rate["quote"] is None
    assert rate["note"], "a not-stated field has to say what the policy does say instead"
    assert not program_profiles.is_stated(rate)


# ------------------------------------------------- quotes are in the policy text
@pytest.mark.parametrize("handle", SEEDED)
def test_every_quote_is_in_the_policy_text_it_names(handle):
    profile = program_profiles.get_profile(handle)
    problems = program_profiles.quote_problems(profile)
    assert problems == [], problems


def test_a_quote_that_is_not_in_the_policy_is_reported_not_shown():
    profile = json.loads(json.dumps(program_profiles.get_profile("vimeo")))
    profile["automation"]["quote"] = "Automated tools are welcome here."
    problems = program_profiles.quote_problems(profile)
    assert problems and "automation" in problems[0]


def test_the_spacexsi_policy_carries_the_four_fixed_payouts_at_five_hundred():
    profile = program_profiles.get_profile("spacexsi")
    payouts = profile["fixed_payouts"]
    assert len(payouts) == 4
    assert {entry["amount_usd"] for entry in payouts} == {500}
    categories = " ".join(entry["category"].lower() for entry in payouts)
    for expected in ("billing", "paywall", "trial reset", "subscription", "dangling dns",
                     "subdomain takeover"):
        assert expected in categories, expected
    for entry in payouts:
        assert "fixed payout" in entry["quote"].lower()
        assert entry["section"]


def test_the_spacexsi_asset_family_and_the_grey_areas_it_allows():
    profile = program_profiles.get_profile("spacexsi")
    family = profile["asset_families"][0]
    assert family["name"] == "Cursor Family"
    assert "cursor.com and subdomains" in family["assets"]
    assert "Grok Build (formerly Cursor)" in family["assets"]
    assert "Cursor Family of assets" in family["quote"]

    exceptions = " ".join(entry["case"].lower() for entry in profile["eligibility_exceptions"])
    assert "subdomain takeover" in exceptions
    assert "denial of service" in exceptions
    assert "employee credentials" in exceptions


def test_the_spacexsi_ineligible_list_is_read_as_a_list():
    profile = program_profiles.get_profile("spacexsi")
    quotes = [entry["quote"].lower() for entry in profile["ineligible"]]
    assert len(quotes) >= 30, len(quotes)
    for expected in ("system prompt extraction", "malicious mcp servers", "logout csrf",
                     "ssl/tls scan reports", "banner grabbing"):
        assert any(expected in quote for quote in quotes), expected


# ------------------------------------------- the profile wins over the rules
def test_the_profile_clears_a_generic_match_that_is_not_a_prohibition():
    """Cloudflare allows scanners. The keyword rules read one of its sentences as
    a report-only restriction; the profile has the sentence in context."""
    policy = _policy("cloudflare")
    generic = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
    assert generic["status"] == "blocked", generic

    decided = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle="cloudflare")
    assert decided["status"] == "allowed"
    assert decided["decided_by"] == "profile"
    assert decided["overridden"], "the generic match is kept so the override is visible"


def test_the_profile_blocks_where_the_generic_rules_found_nothing():
    """Basecamp's disqualifier list names automated scanning. No keyword rule
    covers that wording, and the profile does."""
    policy = _policy("basecamp")
    generic = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
    # Not blocked, and not allowed either: the only line the keyword reader matches is a
    # disqualifier bullet with no predicate, which states no rule on its own. The profile
    # read the list and its lead-in, so it is the one that can decide - which is the point
    # of the test.
    assert generic["status"] != "blocked", generic

    decided = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle="basecamp")
    assert decided["status"] == "blocked"
    assert decided["decided_by"] == "profile"
    assert "Burp Intruder" in decided["message"]


def test_allowed_but_must_validate_is_not_a_bare_permission():
    policy = _policy("spacexsi")
    decided = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle="spacexsi")
    assert decided["status"] == "allowed"
    assert decided["needs_validation"] is True
    assert "without verifying" in decided["requirement"]

    card = program_brief.build(policy, handle="spacexsi")
    item = _item(card, "automated_scanning")
    assert item["state"] == "needs_validation"
    assert "unvalidated automated findings are ineligible" in item["headline"]
    assert "without verifying" in item["quote"]


def test_the_gate_and_the_card_reach_the_same_verdict_for_every_profile():
    for handle in SEEDED:
        policy = _policy(handle)
        card = program_brief.build(policy, handle=handle)
        gate = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle=handle)
        assert card["gate"]["status"] == gate["status"], handle
        assert card["gate"]["decided_by"] == gate["decided_by"], handle


def test_a_profile_silent_about_automation_leaves_the_rules_deciding():
    """Coinbase says nothing about tools, so the generic reading stands and the
    card says the profile was silent rather than claiming a permission."""
    policy = _policy("coinbase")
    decided = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle="coinbase")
    assert decided["decided_by"] == "rules"
    assert decided.get("profile_silent") is True
    card = program_brief.build(policy, handle="coinbase")
    assert _item(card, "automated_scanning")["state"] == "not_stated"


# ------------------------------------------------------------------ the card
def test_the_card_renders_each_field_with_its_quote_and_its_section():
    card = program_brief.build(_policy("spacexsi"), handle="spacexsi")
    assert card["profile"]["handle"] == "spacexsi"
    for item in card["items"]:
        if item["quotes"]:
            for quote in item["quotes"]:
                assert quote["quote"]
                assert quote["section"], item["id"]
    assert _item(card, "required_identification")["state"] == "stated"
    assert "hacker email alias" in _item(card, "required_identification")["quote"]
    assert _item(card, "request_rate")["state"] == "not_stated"
    assert _item(card, "request_rate")["note"]


def test_the_card_carries_the_fixed_payouts_the_exceptions_and_the_family():
    card = program_brief.build(_policy("spacexsi"), handle="spacexsi")
    assert len(card["fixed_payouts"]) == 4
    assert card["fixed_payouts"][0]["amount_usd"] == 500
    assert card["fixed_payouts"][0]["quote"]
    assert card["fixed_payouts"][0]["section"]
    assert len(card["eligibility_exceptions"]) == 6
    assert card["asset_families"][0]["name"] == "Cursor Family"
    assert card["cross_asset_rules"]


def test_an_amazon_profile_is_reached_through_the_name_people_use():
    card = program_brief.build(_policy("amazonvrp"), handle="amazon")
    assert card["profile"]["handle"] == "amazonvrp"
    assert _item(card, "automated_scanning")["state"] == "allowed"
    rate = _item(card, "request_rate")
    assert rate["state"] == "stated"
    assert "5 requests per second" in rate["quote"]
    identification = _item(card, "required_identification")
    assert any("amazonvrpresearcher" in quote["quote"] for quote in identification["quotes"])


def test_the_card_keeps_the_last_posture_when_the_live_policy_has_moved_past():
    """A rewritten policy does not re-permit what the profile last read as forbidden.

    The posture survives, marked as the last one read with its date. The rest of
    the profile is a reading of a policy that has changed, so it stops applying.
    """
    card = program_brief.build("Automated scanning is welcome. Stay under 5 per second.",
                               handle="vimeo")
    assert card["profile"]["handle"] == "vimeo"
    assert card["profile_stale"]
    assert card["posture_current"] is False
    assert card["posture_note"]
    assert "2026-12-18" in card["posture_note"]
    assert "last one read" in card["posture_note"]
    assert card["gate"]["decided_by"] == "profile"
    assert card["gate"]["status"] == "blocked"
    assert card["gate"]["posture_current"] is False
    assert _item(card, "automated_scanning")["state"] == "forbidden"
    assert card["fixed_payouts"] == []


def test_a_profile_still_speaks_when_the_live_policy_cannot_be_read():
    card = program_brief.build(None, handle="vimeo")
    assert card["status"] == "profile_only"
    assert "could not be read" in card["message"]
    assert _item(card, "automated_scanning")["state"] == "forbidden"


def test_a_profile_that_could_not_be_fetched_says_so_and_carries_nothing():
    broken = {
        "handle": "unreadable",
        "name": "Unreadable Program",
        "unreadable": {
            "message": "The program's policy could not be fetched on 2026-12-18.",
            "reason": "fetch_failed",
        },
        "automation": {"state": "not_stated", "quote": None, "section": None},
        "identification": {"state": "not_stated", "quote": None, "section": None},
        "request_rate": {"state": "not_stated", "quote": None, "section": None},
        "testing_window": {"state": "not_stated", "quote": None, "section": None},
        "fixed_payouts": [],
        "eligibility_exceptions": [],
        "asset_families": [],
        "cross_asset_rules": [],
        "ineligible": [],
    }
    card = program_brief.build(
        "some policy text", handle="unreadable",
        profiles={"programs": {"unreadable": broken}},
    )
    assert card["status"] == "unavailable"
    assert card["reason"] == "profile_unreadable"
    assert "could not be fetched" in card["message"]
    assert card["items"] == []


def test_a_handle_with_no_profile_behaves_exactly_as_before():
    policy = _policy("basecamp")
    with_profile = program_brief.build(policy, handle="basecamp")
    without = program_brief.build(policy)
    assert without["profile"] is None
    assert without["gate"]["decided_by"] == "rules"
    assert with_profile["gate"]["status"] == "blocked"
    # Without the profile the generic reader has only a list item to go on, so it asks
    # rather than permitting: silence and fragments are not permissions.
    assert without["gate"]["status"] != "blocked"


def test_the_panel_says_when_a_verdict_came_from_the_profile():
    js = (ROOT / "static" / "js" / "arsenal-client.js").read_text(encoding="utf-8")
    assert "Program profile: " in js
    assert "This verdict comes from the program profile" in js
    assert "Fixed payouts this program names" in js
    assert "Grey areas this program explicitly allows" in js
    assert "Asset families" in js
    assert "Rules that cross assets" in js
    # A posture that is the last one read is labelled as such on the card, and an
    # attested posture says it once: the attestation line already dates the change.
    assert "brief.posture_note" in js
    assert "const attestedPosture = brief.gate && brief.gate.attestation_note;" in js
    css = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
    assert ".h1-profile-row" in css


# ------------------------------------- the posture, pinned to the policy text
# What each program says about automated testing, as read from the committed
# policy in data/policies/. The state, the sentence and the section are pinned
# together, because reading a sentence out of the section it sits in is how
# Slack's profile came to record a prohibition as "not forbidden to run".
POSTURES = {
    "spacexsi": (
        "needs_validation",
        "without verifying them will immediately disqualify the report",
        "Rules of Engagement",
    ),
    "slack": (
        "forbidden",
        "Scripting or other automation and brute-forcing of intended functionality",
        "Non-Qualifying Vulnerabilities (Out of Scope)",
    ),
    "coinbase": ("not_stated", None, None),
    "cloudflare": (
        "allowed",
        "Make sure that scanners have a narrow scope set",
        "Program Rules",
    ),
    "amazonvrp": (
        "allowed",
        "Limited usage of automated scanners/tools is allowed",
        "How to Conduct Testing",
    ),
    "vimeo": ("forbidden", "DO NOT use automated tools or scanners", "Dont's"),
    "basecamp": (
        "forbidden",
        "Automated scanning, mail bombing, spam, brute-forcing",
        "Disqualifiers",
    ),
}


@pytest.mark.parametrize("handle", SEEDED)
def test_the_automation_posture_is_the_one_the_policy_text_supports(handle):
    expected_state, sentence, expected_section = POSTURES[handle]
    profile = program_profiles.get_profile(handle)
    policy = _policy(handle)
    assert program_profiles.automation_state(profile) == expected_state
    entry = program_profiles.field_of(profile, "automation")
    if sentence is None:
        assert not entry.get("quote")
        assert expected_section is None
        return
    assert sentence in entry["quote"], handle
    assert sentence in policy, handle
    # The section is the heading the sentence is really under, read from the
    # committed policy and not from the profile's own label.
    assert program_profiles.section_containing(policy, entry["quote"]) == expected_section, handle
    assert program_profiles.section_problems(profile) == [], handle


@pytest.mark.parametrize("handle", SEEDED)
def test_every_profile_survives_the_section_rule(handle):
    """No profile may record a permission for a sentence in a prohibiting section.

    The loader downgrades one that does, so this is the check that the committed
    profiles do not rely on that net: they say the same thing either way.
    """
    profile = program_profiles.get_profile(handle)
    recorded = program_profiles.field_of(profile, "automation")["state"]
    assert program_profiles.automation_state(profile) == recorded, handle
    problems = program_profiles.section_problems(profile)
    assert problems == [], problems


def test_the_three_forbidden_programs_rest_on_a_prohibiting_section():
    for handle in ("slack", "vimeo", "basecamp"):
        profile = program_profiles.get_profile(handle)
        policy = _policy(handle)
        entry = program_profiles.field_of(profile, "automation")
        section = program_profiles.section_containing(policy, entry["quote"])
        assert section == entry["section"], handle
        assert program_profiles.section_is_prohibitive(policy, section), handle


def test_slack_is_forbidden_and_its_card_says_why():
    profile = program_profiles.get_profile("slack")
    policy = _policy("slack")
    entry = program_profiles.field_of(profile, "automation")
    assert entry["state"] == "forbidden"
    assert program_profiles.automation_state(profile) == "forbidden"

    # Both halves travel with the card: the prohibition and where it comes from.
    sections = [quote["section"] for quote in entry["extra_quotes"]]
    assert "Conduct Guidelines" in sections
    assert "Eligibility for the Bug Bounty Program" in sections
    note = entry["note"].lower()
    assert "prohibited" in note
    assert "disqualification" in note

    decided = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle="slack")
    assert decided["status"] == "blocked"
    assert decided["decided_by"] == "profile"

    card = program_brief.build(policy, handle="slack")
    item = _item(card, "automated_scanning")
    assert item["state"] == "forbidden"
    assert "prohibited" in item["note"].lower()
    assert card["gate"]["status"] == "blocked"


# ---------------------------------------- the section decides, not the wording
def _slack_profile(state, quote, section):
    return {
        "handle": "slack",
        "name": "Slack",
        "source": {"snapshot": "data/policies/slack.md"},
        "automation": {"state": state, "quote": quote, "section": section},
    }


def test_a_sentence_under_a_prohibiting_heading_is_never_a_permission():
    """Slack's own two sentences, filed the way a keyword reader files them.

    The failure was not a missing keyword. "Scripting or other automation" names
    automation, "Non-automated testing is allowed" names an allowance, and which
    of them decides depends on the section each one sits in.
    """
    policy = _policy("slack")
    allowed_sentence = (
        "Non-automated testing is allowed on production Slack infrastructure, "
        "preferably using dedicated test teams."
    )
    automation_sentence = (
        "Scripting or other automation and brute-forcing of intended functionality"
    )
    conduct_sentence = (
        "Performing actions that may negatively affect Salesforce system performance "
        "or its users (e.g. Spam, Phishing, Brute force, Distributed Denial of Service (DDoS))"
    )

    # The allowance, filed under a section that prohibits: not a permission.
    assert program_profiles.automation_state(
        _slack_profile("allowed", allowed_sentence, "Conduct Guidelines")
    ) == "forbidden"

    # A section label that looks harmless does not help either: the section the
    # sentence is really in is read from the policy.
    assert program_profiles.section_containing(policy, automation_sentence) == (
        "Non-Qualifying Vulnerabilities (Out of Scope)"
    )
    assert program_profiles.automation_state(
        _slack_profile("allowed", automation_sentence, "Eligibility for the Bug Bounty Program")
    ) == "forbidden"

    # A conduct guideline cannot be read as "allowed but validate first", and the
    # profile that tried says so rather than applying it.
    conduct = _slack_profile("needs_validation", conduct_sentence, "Conduct Guidelines")
    assert program_profiles.automation_state(conduct) == "forbidden"
    problems = program_profiles.section_problems(conduct)
    assert any("prohibits" in problem for problem in problems), problems


def test_the_section_rule_does_not_fire_on_a_section_that_allows_testing():
    """The rule is about the section, not about the word "scanner"."""
    policy = _policy("cloudflare")
    entry = program_profiles.field_of(program_profiles.get_profile("cloudflare"), "automation")
    assert program_profiles.section_is_prohibitive(policy, entry["section"]) is False
    assert program_profiles.automation_state(
        _slack_profile("allowed", entry["quote"], entry["section"])
    ) == "allowed"


# ------------------------------------------------ a changed policy does not unblock
def _slack_without_its_anchor(tmp_path):
    """Slack's policy with the automation sentence deleted, as a rewrite would."""
    policy = _policy("slack")
    anchor = program_profiles.field_of(program_profiles.get_profile("slack"), "automation")["quote"]
    assert anchor in policy
    rewritten = policy.replace("- " + anchor + "\n", "")
    assert anchor not in rewritten
    path = tmp_path / "slack-rewritten.md"
    path.write_text(rewritten, encoding="utf-8")
    profile = json.loads(json.dumps(program_profiles.get_profile("slack")))
    profile["source"]["snapshot"] = str(path)
    return profile, rewritten


def test_slack_still_refuses_when_its_policy_no_longer_carries_the_sentence(tmp_path):
    """The dangerous case: a program rewrites one paragraph.

    The profile stops matching, and the posture it last read still refuses the
    run, marked as the last one read with the date the policy was read.
    """
    profile, rewritten = _slack_without_its_anchor(tmp_path)
    assert program_profiles.drift(profile, rewritten)

    decided = program_rules.check(rewritten, None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert decided["status"] == "blocked"
    assert decided["decided_by"] == "profile"
    assert decided["posture_current"] is False
    assert "last one read" in decided["message"]
    assert "2026-12-18" in decided["message"]

    card = program_brief.build(rewritten, profile=profile)
    assert card["profile_stale"]
    assert card["posture_current"] is False
    assert "last one read" in card["posture_note"]
    assert "2026-12-18" in card["posture_note"]
    assert card["gate"]["status"] == "blocked"
    assert _item(card, "automated_scanning")["state"] == "forbidden"


def test_no_path_returns_allowed_for_slack(tmp_path):
    """Whatever the app can see of the policy, slack is never a permission."""
    profile, rewritten = _slack_without_its_anchor(tmp_path)
    cases = {
        "the policy it was read from": _policy("slack"),
        "a rewritten policy": rewritten,
        "no policy at all": None,
        "an empty policy": "   ",
    }
    for label, text in cases.items():
        decided = program_rules.check(text, None, program_rules.CLASS_AUTOMATED, profile=profile)
        assert decided["status"] == "blocked", label
        assert decided["needs_validation"] is False, label
        card = program_brief.build(text, profile=profile)
        assert card["gate"]["status"] == "blocked", label


def test_an_unreadable_policy_on_an_old_profile_is_expired_not_last_known():
    """A reading older than the freshness limit, with nothing read to check it.

    The note used to say only that the live policy could not be read. It now says
    that as well as the age, because the age is the fact that decides this: a
    profile inside the limit keeps the last-known treatment, and one past it is
    expired and the step stops.
    """
    card = program_brief.build(None, handle="slack")
    assert card["status"] == "profile_only"
    assert card["posture_current"] is False
    assert card["profile_freshness"]["state"] == "expired"
    assert "was not re-read for this run" in card["posture_note"]
    assert "2026-12-18" in card["posture_note"]
    assert card["gate"]["status"] == "blocked"


# ------------------------------- a last-known permission needs the caller's consent
REWRITTEN_POLICY = "Automated scanning is welcome. Stay under 5 requests per second."


def _a_profile_that_last_allowed():
    """A profile whose last reading genuinely permitted automated testing.

    Cloudflare's Program Rules permit scanners within a narrow scope, and the
    policy still says so. Slack is not usable here: it has no sentence that
    permits automated testing, so a stale-allowed Slack fixture would be a state
    the policy never had.
    """
    profile = json.loads(json.dumps(program_profiles.get_profile("cloudflare")))
    assert program_profiles.automation_state(profile) == "allowed"
    return profile


def test_a_last_known_permission_needs_the_caller_to_attest(tmp_path):
    profile = _a_profile_that_last_allowed()
    assert program_profiles.automation_state(profile) == "allowed"

    refused = program_rules.check(
        REWRITTEN_POLICY, None, program_rules.CLASS_AUTOMATED, profile=profile
    )
    assert refused["status"] == "blocked"
    assert refused["reason"] == "profile_stale_attested_required"
    assert refused["posture_current"] is False
    assert refused["attested"] is False
    message = refused["message"]
    assert "The policy has changed since this profile was read" in message
    assert "the last reading permitted automated testing" in message
    assert "recorded as attested" in message
    assert "2026-12-18" in message

    allowed = program_rules.check(
        REWRITTEN_POLICY,
        None,
        program_rules.CLASS_AUTOMATED,
        profile=profile,
        allow_attested=True,
    )
    assert allowed["status"] == "allowed"
    assert allowed["attested"] is True
    assert allowed["posture_current"] is False
    assert "recorded as attested" in allowed["attestation_note"]

    card = program_brief.build(REWRITTEN_POLICY, profile=profile)
    assert card["gate"]["status"] == "blocked"
    assert card["gate"]["reason"] == "profile_stale_attested_required"
    assert card["gate"]["attested"] is False
    assert "recorded as attested" in card["gate"]["attestation_note"]


def _hours_ago(hours: float) -> str:
    """An ISO instant this many hours before now, for a profile inside the limit."""
    import datetime

    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_a_permission_read_long_ago_cannot_be_attested_into_a_run():
    """The age of the reading is not the caller's to accept away.

    A profile read more than the freshness limit ago, with no live policy read
    for this run to check it against, is a reading nobody confirmed. The caller's
    consent covers a permission that was current when it was read and has since
    changed; it does not cover a reading that was never checked against the policy
    as it stands. The step stops with the reason named.
    """
    profile = _a_profile_that_last_allowed()
    refused = program_rules.check(None, None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert refused["status"] == "blocked"
    assert refused["reason"] == "profile_expired"
    assert refused["profile_freshness"]["state"] == "expired"
    assert "was not re-read for this run" in refused["message"]
    assert "2026-12-18" in refused["message"]
    attested = program_rules.check(
        None, None, program_rules.CLASS_AUTOMATED, profile=profile, allow_attested=True
    )
    assert attested["status"] == "blocked", "consent cannot stand in for a re-read"
    assert attested["attested"] is False
    assert attested["reason"] == "profile_expired"


def test_a_permission_read_within_the_limit_still_needs_consent_when_the_policy_cannot_be_read():
    """The last-known treatment survives for a reading that is still current."""
    profile = _a_profile_that_last_allowed()
    profile["source"]["fetched_at"] = _hours_ago(2)
    assert program_profiles.freshness(profile)["state"] == "fresh"
    refused = program_rules.check(None, None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert refused["status"] == "blocked"
    assert refused["reason"] == "profile_stale_attested_required"
    assert "The live policy could not be read" in refused["message"]
    allowed = program_rules.check(
        None, None, program_rules.CLASS_AUTOMATED, profile=profile, allow_attested=True
    )
    assert allowed["status"] == "allowed"
    assert allowed["attested"] is True


def test_a_last_known_prohibition_needs_no_consent_and_cannot_be_attested_away(tmp_path):
    profile, rewritten = _slack_without_its_anchor(tmp_path)
    refused = program_rules.check(rewritten, None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert refused["status"] == "blocked"
    assert refused["attestation_note"] is None
    attested = program_rules.check(
        rewritten, None, program_rules.CLASS_AUTOMATED, profile=profile, allow_attested=True
    )
    assert attested["status"] == "blocked", "consent cannot unlock a prohibition"
    assert attested["attested"] is False


def test_the_slack_eligibility_sentence_does_not_permit_automated_testing():
    """The sentence says what is allowed, and it is not automated testing.

    "Non-automated testing is allowed" contains the word and permits the opposite
    of automation. It sits in a section that permits, so the section rule cannot
    catch it: the subject has to.
    """
    sentence = (
        "Non-automated testing is allowed on production Slack infrastructure, "
        "preferably using dedicated test teams."
    )
    profile = {
        "handle": "slack",
        "name": "Slack",
        "source": {"snapshot": "data/policies/slack.md"},
        "automation": {
            "state": "allowed",
            "quote": sentence,
            "section": "Eligibility for the Bug Bounty Program",
        },
    }
    assert program_profiles.section_is_prohibitive(
        _policy("slack"), "Eligibility for the Bug Bounty Program"
    ) is False
    assert program_profiles.automation_state(profile) == "forbidden"
    problems = program_profiles.section_problems(profile)
    assert any("different subject" in problem for problem in problems), problems

    decided = program_rules.check(
        _policy("slack"), None, program_rules.CLASS_AUTOMATED, profile=profile
    )
    assert decided["status"] == "blocked"


def test_a_permission_for_automated_testing_still_reads_as_one():
    """The subject rule is not a blanket refusal: these sentences do permit."""
    amazon = program_profiles.field_of(program_profiles.get_profile("amazonvrp"), "automation")
    assert program_profiles.permission_attaches_to_automation(amazon["quote"]) is True
    assert program_profiles.automation_state(program_profiles.get_profile("amazonvrp")) == "allowed"
    # Cloudflare's rule constrains scanners rather than granting them in so many
    # words; it states no permission and no prohibition, and the profile reads it
    # as a permission with conditions, which is what the sentence presupposes.
    cloudflare = program_profiles.field_of(program_profiles.get_profile("cloudflare"), "automation")
    assert program_profiles.permission_attaches_to_automation(cloudflare["quote"]) is None
    assert program_profiles.automation_state(program_profiles.get_profile("cloudflare")) == "allowed"


def test_a_last_known_validation_requirement_needs_no_consent():
    spacexsi = program_profiles.get_profile("spacexsi")
    decided = program_rules.check(
        REWRITTEN_POLICY, None, program_rules.CLASS_AUTOMATED, profile=spacexsi
    )
    assert decided["status"] == "allowed"
    assert decided["needs_validation"] is True
    assert decided["attestation_note"] is None
    assert decided["posture_current"] is False


def test_every_profile_with_headers_renders_to_a_value_carrying_no_placeholder():
    """The guard that would have caught three profiles writing "{username}".

    The renderer substituted only "<username>", so a brace placeholder came back
    unchanged and the gate said allowed. Rendering every real profile with a handle
    and refusing a leftover placeholder is the check that makes that impossible to
    ship again.
    """
    handle = "nsmso"
    checked = 0
    for name, profile in sorted(PROFILES["programs"].items()):
        block = (profile or {}).get("required_headers")
        if not isinstance(block, dict):
            continue
        for header, value in (block.get("headers") or {}).items():
            rendered, problem = program_profiles.render_required_value(value, handle, header)
            assert problem is None, "%s %s: %s" % (name, header, problem)
            assert not program_profiles.PLACEHOLDER_SHAPE_RE.search(rendered), (
                "%s %s still carries a placeholder after rendering: %r" % (name, header, rendered))
            checked += 1
    assert checked >= 4, "the check found fewer profiles than the registry holds: %d" % checked


def test_the_three_profiles_that_wrote_a_brace_placeholder_now_render():
    expected = {
        ("grab", "X-Bug-Bounty"): "HackerOne-nsmso",
        ("robinhood", "X-Bug-Bounty"): "nsmso",
        ("twilio", "X-Bug-Bounty"): "nsmso-twilio",
        ("wolt", "X-HackerOne-Research"): "nsmso",
    }
    for (name, header), want in expected.items():
        value = PROFILES["programs"][name]["required_headers"]["headers"][header]
        rendered, problem = program_profiles.render_required_value(value, "nsmso", header)
        assert problem is None, problem
        assert rendered == want, "%s %s rendered %r" % (name, header, rendered)


def test_a_brace_placeholder_renders_like_the_angle_bracket_one():
    for value in ("{username}", "<username>", "{ username }", "< USERNAME >"):
        rendered, problem = program_profiles.render_required_value(value, "nsmso", "X-Bug-Bounty")
        assert problem is None, (value, problem)
        assert rendered == "nsmso", (value, rendered)


def test_an_unrendered_placeholder_is_a_problem_rather_than_a_silent_pass():
    """The silence itself: a placeholder this renderer cannot fill used to come back
    unchanged with no problem, and a run carrying it identified nobody."""
    rendered, problem = program_profiles.render_required_value("{apikey}", "nsmso", "X-Bug-Bounty")
    assert rendered == "{apikey}"
    assert problem, "a placeholder that cannot be filled came back with no problem"
    assert "identify nobody" in problem

    rendered, problem = program_profiles.render_required_value("<token>", "nsmso", "X-Bug-Bounty")
    assert problem, "an angle-bracket placeholder that cannot be filled came back with no problem"


def test_a_handle_is_still_required_for_either_placeholder_shape():
    for value in ("{username}", "<username>"):
        rendered, problem = program_profiles.render_required_value(value, None, "X-Bug-Bounty")
        assert problem and "carries none" in problem, (value, problem)
