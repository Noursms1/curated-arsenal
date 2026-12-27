# -*- coding: utf-8 -*-
"""A profile is a reading of a policy on a date, and the date is a fact of its own.

`drift` notices a policy that was replaced under a profile: the sentence the
profile quotes is no longer in the text. It cannot notice a policy that moved
somewhere else. A program can raise its rate, add an exclusion or move its testing
window and leave the automation sentence word for word, and the profile is then
wrong while every quote still matches.

So the age of the reading is checked on its own. Past `FRESH_FOR_HOURS` the
profile is not a reading of the policy as it stands until the text this run read
carries every sentence the profile quotes. With nothing read for the run there is
nothing to re-read it against, and the step stops: the caller's consent covers a
permission that was current when it was read and has since changed, not a reading
nobody checked.
"""
from __future__ import annotations

import copy
import datetime
import json

from engine import policy_read, program_brief, program_profiles, program_rules, step_policy

AUTOMATION_QUOTE = "Automated scanning is welcome within scope."
RATE_QUOTE = "Keep automated traffic under 5 requests per second."
OTHER_QUOTE = "Do not test third-party services."


def _profile(read_at: str = "2026-12-18T13:50:00Z", **overrides) -> dict:
    """A profile whose last reading permitted automated testing."""
    profile = {
        "handle": "acme",
        "name": "Acme",
        "source": {
            "url": "https://hackerone.com/acme",
            "fetched_at": read_at,
            "retrieved_via": "HackerOne public program record (team.policy)",
        },
        "automation": {
            "state": "allowed",
            "quote": AUTOMATION_QUOTE,
            "section": "Program Rules",
        },
        "request_rate": {
            "state": "stated",
            "quote": RATE_QUOTE,
            "section": "Program Rules",
        },
        "testing_window": {"state": "not_stated", "quote": None, "section": None},
    }
    profile.update(overrides)
    return profile


def _policy(*, automation: str = AUTOMATION_QUOTE, rate: str = RATE_QUOTE,
            extra: str = "") -> str:
    return "# Acme\n\n## Program Rules\n\n%s\n\n%s\n\n%s\n" % (automation, rate, extra)


def _hours_ago(hours: float) -> str:
    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------- the age of a reading
def test_a_reading_inside_the_limit_is_fresh():
    record = program_profiles.freshness(_profile(_hours_ago(2)))
    assert record["state"] == "fresh"
    assert record["fresh"] is True
    assert 1.0 < record["age_hours"] < 3.0


def test_a_reading_past_the_limit_with_nothing_read_is_expired():
    record = program_profiles.freshness(_profile(), _policy())
    assert record["state"] == "reread", "the live text carries every quote"

    record = program_profiles.freshness(_profile(), None)
    assert record["state"] == "expired"
    assert record["fresh"] is False
    assert record["reason"] == "not_reread"
    assert record["age_hours"] > program_profiles.FRESH_FOR_HOURS
    assert "was not re-read for this run" in record["note"]


def test_a_reading_past_the_limit_is_reread_against_the_text_the_run_read():
    record = program_profiles.freshness(_profile(), _policy())
    assert record["state"] == "reread"
    assert record["fresh"] is True
    assert record["missing"] == []
    assert record["checked"] == 2, "the two sentences this profile quotes"


def test_a_reading_past_the_limit_whose_quote_is_gone_has_changed():
    record = program_profiles.freshness(_profile(), _policy(rate="Traffic limits are set per customer."))
    assert record["state"] == "changed"
    assert record["fresh"] is False
    assert record["missing"], "the rate sentence is not in the live text"
    assert "out of date" in record["note"]


def test_an_undated_reading_cannot_be_aged_and_says_so():
    profile = _profile()
    del profile["source"]["fetched_at"]
    record = program_profiles.freshness(profile, None)
    assert record["state"] == "undated"
    assert record["fresh"] is False
    assert "records no date" in record["note"]
    # A re-read still confirms it: the text answers the question the date could not.
    assert program_profiles.freshness(profile, _policy())["state"] == "reread"


def test_an_undated_reading_cannot_authorize_a_step_and_the_reason_says_undated():
    """No date means no proof the reading is under the freshness limit.

    Nour's ruling, 27 Dec 2026: an undated profile is treated as expired in the
    allow decision and displayed as undated as the reason. The display is
    `undated` because the reading is not known to be old, it is known to be
    undateable, and the refusal says that rather than calling it expired. The
    gate refuses until the policy is read again, and consent does not stand in
    for the date.
    """
    profile = _profile()
    del profile["source"]["fetched_at"]
    refused = program_rules.check(None, None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert refused["status"] == "blocked"
    assert refused["reason"] == "profile_undated"
    assert refused["profile_freshness"]["state"] == "undated"
    assert "records no date" in refused["message"]
    attested = program_rules.check(
        None, None, program_rules.CLASS_AUTOMATED, profile=profile, allow_attested=True
    )
    assert attested["status"] == "blocked"
    assert attested["reason"] == "profile_undated"
    assert attested["attested"] is False
    # A re-read still clears it: the text answers the question the date could not.
    reread = program_rules.check(_policy(), None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert reread["status"] == "allowed"
    assert reread["profile_freshness"]["state"] == "reread"


def test_an_intigriti_profile_is_current_by_construction():
    profile = _profile()
    profile["source"] = {"retrieved_via": "intigriti_researcher_api"}
    record = program_profiles.freshness(profile, None)
    assert record["state"] == "current_by_construction"
    assert record["fresh"] is True


# ------------------------------------------------------------- what the gate does
def test_a_stale_profile_cannot_authorize_a_step():
    """The done test. On main this run was allowed, because the caller attested.

    A profile read on 2026-12-18 with no live policy read for this run is not a
    reading of the policy as it stands, and no amount of caller consent makes it
    one. The gate stops the step and names the age.
    """
    profile = _profile()
    decided = program_rules.check(
        None, None, program_rules.CLASS_AUTOMATED, profile=profile, allow_attested=True
    )
    assert decided["status"] == "blocked"
    assert decided["reason"] == "profile_expired"
    assert decided["attested"] is False
    assert decided["profile_freshness"]["state"] == "expired"
    assert "2026-12-18" in decided["message"]


def test_a_stale_profile_the_run_re_read_still_authorizes_the_step():
    """The other half of the rule: a re-read is what clears the age, nothing else."""
    decided = program_rules.check(
        _policy(), None, program_rules.CLASS_AUTOMATED, profile=_profile()
    )
    assert decided["status"] == "allowed"
    assert decided["posture_current"] is True
    assert decided["profile_freshness"]["state"] == "reread"
    assert decided["profile_freshness"]["checked"] == 2


def test_a_stale_profile_whose_re_read_lost_a_quote_cannot_authorize_a_step():
    decided = program_rules.check(
        _policy(rate="Traffic limits are set per customer."),
        None,
        program_rules.CLASS_AUTOMATED,
        profile=_profile(),
        allow_attested=True,
    )
    assert decided["status"] == "blocked"
    assert decided["reason"] == "profile_changed"
    assert decided["attested"] is False


def test_a_fresh_profile_keeps_the_last_known_treatment():
    """Inside the limit, an unread policy is the caller's to accept, as before."""
    profile = _profile(_hours_ago(2))
    refused = program_rules.check(None, None, program_rules.CLASS_AUTOMATED, profile=profile)
    assert refused["status"] == "blocked"
    assert refused["reason"] == "profile_stale_attested_required"
    allowed = program_rules.check(
        None, None, program_rules.CLASS_AUTOMATED, profile=profile, allow_attested=True
    )
    assert allowed["status"] == "allowed"
    assert allowed["attested"] is True


# ------------------------------------------------------------- what the record says
def test_the_step_record_carries_the_stale_marker():
    reader = policy_read.PolicyRead(program="acme", text=None, read_ok=False,
                                    profile=_profile())
    one_step = step_policy.step(kind=step_policy.STEP_TOOL_RUN, tool="dns_lookup",
                                target="acme.test", program="acme")
    record = reader.step(one_step)
    assert record["verdict"] == step_policy.VERDICT_FORBIDDEN
    assert record["policy"]["profile_freshness"]["state"] == "expired"
    assert step_policy.may_run(record)["run"] is False


def test_the_card_carries_the_stale_marker():
    card = program_brief.build(None, profile=_profile())
    assert card["profile_freshness"]["state"] == "expired"
    assert card["posture_current"] is False
    assert "was not re-read for this run" in card["posture_note"]
    assert card["gate"]["status"] == "blocked"


def test_a_re_read_profile_puts_no_stale_marker_on_the_card():
    card = program_brief.build(_policy(), profile=_profile())
    assert card["profile_freshness"]["state"] == "reread"
    assert card["posture_current"] is True
    assert card["posture_note"] is None


def test_the_profile_file_is_not_edited_by_a_re_read():
    """A re-read confirms the reading; it does not rewrite the profile on disk."""
    before = json.dumps(program_profiles.get_profile("cloudflare"), sort_keys=True)
    snapshot = program_profiles.read_snapshot(program_profiles.get_profile("cloudflare"))
    program_rules.check(snapshot, None, program_rules.CLASS_AUTOMATED,
                        profile=copy.deepcopy(program_profiles.get_profile("cloudflare")))
    after = json.dumps(program_profiles.get_profile("cloudflare"), sort_keys=True)
    assert before == after
