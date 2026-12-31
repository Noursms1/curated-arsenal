# -*- coding: utf-8 -*-
"""The cadence: a schedule a program's own policy allows, and nothing faster.

Each test here is one of the claims the module makes. The policies are synthetic on
purpose: a test that read `data/policies/*.md` would start failing when a program
rewrites its policy, and that is a change in the world rather than a defect in the
cadence.
"""
from __future__ import annotations

import json

from engine import cadence, estate, policy_read, program_profiles
from engine.access import FileStateStore


class _Store(FileStateStore):
    """A store that keeps the document in memory, so a test writes nothing."""

    kind = "memory"

    def __init__(self):
        self.doc = None
        self.path = ":memory:"

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


def _moment(stamp):
    """A real instant, because the read records one and not a string."""
    import datetime

    return datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc)


def _profile(*, automation="allowed", rate="stated", read_at="2026-12-30T00:00:00Z",
             quote="Limited usage of automated scanners is allowed.",
             rate_quote="Send no more than 5 requests per second."):
    profile = {
        "handle": "acme",
        "name": "Acme",
        "source": {"retrieved_via": "hackerone_api", "read_at": read_at},
        "automation": {"state": automation, "quote": quote, "section": "Rules"},
        "identification": {"state": "not_stated", "quote": None, "section": None},
        "testing_window": {"state": "not_stated", "quote": None, "section": None},
    }
    if rate == "stated":
        profile["request_rate"] = {"state": "stated", "per_second": 5,
                                   "quote": rate_quote, "section": "Rules"}
    else:
        profile["request_rate"] = {"state": "not_stated", "quote": None, "section": None}
    return profile


ALLOWED_TEXT = (
    "Rules of engagement\n\n"
    "Limited usage of automated scanners is allowed. Send no more than 5 requests per "
    "second. Do not test customer accounts.\n"
)

FORBIDDEN_TEXT = (
    "Rules of engagement\n\n"
    "DO NOT use automated tools or scanners. Reports as such will be closed as N/A.\n"
)

NO_RATE_TEXT = (
    "Rules of engagement\n\n"
    "Limited usage of automated scanners is allowed. Keep traffic low.\n"
)

ASSETS = [
    {"type": "exact", "endpoint": "app.acme.test"},
    {"type": "exact", "endpoint": "api.acme.test"},
]


def _read(text=ALLOWED_TEXT, profile=None, program="acme"):
    return policy_read.PolicyRead(
        program=program, text=text, source="test", read_at=_moment("2026-12-31T00:00:00Z"),
        profile=profile if profile is not None else _profile())


def test_a_program_whose_policy_forbids_automation_is_refused_by_name():
    plan = cadence.plan(_read(FORBIDDEN_TEXT,
                              _profile(automation="forbidden",
                                       quote="DO NOT use automated tools or scanners.")),
                        assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.REFUSED
    assert cadence.AUTOMATION_FORBIDDEN in plan["reasons"]
    # The sentence that refuses it travels with the refusal: a refusal a reader cannot
    # check is a refusal they have to take on trust.
    assert "DO NOT use automated tools" in (plan["automation"].get("quote") or "")
    assert plan["pace"]["interval_seconds"] is None
    assert "refused" in plan["sentence"]


def test_a_refusal_is_not_answered_with_a_slower_schedule():
    """A refused program is refused, not unscheduled: the two are different claims."""
    plan = cadence.plan(_read(FORBIDDEN_TEXT, _profile(automation="forbidden")),
                        assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] != cadence.UNSCHEDULED
    # And the scheduling questions are not asked of it, so a silence cannot sit beside a
    # prohibition where a reader would take the silence for the reason.
    assert cadence.RATE_NOT_STATED not in plan["reasons"]
    assert cadence.ASSETS_UNKNOWN not in plan["reasons"]
    assert cadence.due(plan)["due"] is False


def test_a_policy_that_states_no_rate_is_not_scheduled_and_gets_no_default():
    plan = cadence.plan(_read(NO_RATE_TEXT, _profile(rate="not_stated")),
                        assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.UNSCHEDULED
    assert plan["reasons"] == [cadence.RATE_NOT_STATED]
    assert plan["pace"]["interval_seconds"] is None
    # No number is invented anywhere in the plan: a default interval here would be this
    # app's pace sent under the program's name.
    assert plan["rate"]["per_second"] is None
    assert cadence.due(plan)["due"] is False


def test_the_interval_is_the_pass_own_window_at_the_rate_the_policy_states():
    plan = cadence.plan(_read(), assets=ASSETS,
                        tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.SCHEDULED
    assert plan["rate"]["per_second"] == 5.0
    # One formula, in engine.estate: the same call the run's own pace comes from.
    paced = estate.rate_for({"request_rate": {"state": "stated",
                                              "quote": "Send no more than 5 requests per second."}},
                            len(ASSETS))
    assert plan["pace"]["interval_seconds"] == paced["window_seconds"]
    assert plan["pace"]["planned_requests"] == len(ASSETS)
    assert plan["pace"]["count_is_lower_bound"] is False


def test_a_wildcard_makes_the_window_a_lower_bound_and_nothing_fires():
    assets = [{"type": "wildcard", "endpoint": "*.acme.test"}] + ASSETS
    plan = cadence.plan(_read(), assets=assets, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["scope"]["count_is_lower_bound"] is True
    assert plan["pace"]["count_is_lower_bound"] is True
    fired = cadence.due(plan, last_finished_at="2026-12-31T00:00:00Z",
                        now="2027-01-01T00:00:00Z")
    assert fired["due"] is False
    assert fired["reason"] == "interval_is_a_lower_bound"


def test_an_enumerated_request_count_replaces_the_lower_bound():
    assets = [{"type": "wildcard", "endpoint": "*.acme.test"}]
    plan = cadence.plan(_read(), assets=assets, planned_requests=12,
                        tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.SCHEDULED
    assert plan["pace"]["count_is_lower_bound"] is False
    assert plan["pace"]["planned_requests"] == 12


def test_a_policy_that_was_not_read_is_unknown_and_never_scheduled():
    plan = cadence.plan(policy_read.PolicyRead(program="acme", text=None),
                        assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.UNSCHEDULED
    assert cadence.POLICY_NOT_HELD in plan["reasons"]
    assert plan["policy"]["sha256"] is None


def test_a_reading_whose_quoted_sentence_is_gone_refuses_the_schedule():
    text = "Rules of engagement\n\nWe have rewritten this section entirely.\n"
    plan = cadence.plan(_read(text), assets=ASSETS,
                        tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.REFUSED
    assert cadence.POLICY_CHANGED in plan["reasons"]


def test_a_reading_with_no_date_cannot_carry_a_standing_decision():
    profile = _profile(read_at=None)
    profile["source"] = {"retrieved_via": "hackerone_api"}
    plan = cadence.plan(_read(NO_RATE_TEXT, profile), assets=ASSETS,
                        tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.REFUSED
    assert cadence.POLICY_UNDATED in plan["reasons"]


def test_a_schedule_stands_on_a_person_s_reading_and_not_on_a_keyword_match():
    plan = cadence.plan(policy_read.PolicyRead(program="acme", text=ALLOWED_TEXT),
                        assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["state"] == cadence.UNSCHEDULED
    assert cadence.NO_PROFILE in plan["reasons"]


def test_nothing_outside_the_asset_list_reaches_the_scope_hash():
    assets = ASSETS + [
        {"type": "exact", "endpoint": "old.acme.test", "in_scope": False},
        {"type": "exact", "endpoint": "beta.acme.test", "eligible_for_submission": False},
        {"type": "exact"},
    ]
    plan = cadence.plan(_read(), assets=assets, tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["scope"]["assets"] == 2
    assert [item["why"] for item in plan["scope"]["excluded"]] == [
        cadence.EXCLUDED_OUT_OF_SCOPE, cadence.EXCLUDED_NOT_SUBMITTABLE,
        cadence.EXCLUDED_NO_ENDPOINT]
    # An excluded row is named, never dropped, and it cannot move the hash two passes are
    # compared on.
    same = cadence.plan(_read(), assets=list(ASSETS), tools=[{"id": "crtsh", "version": "1.0"}])
    assert plan["scope"]["sha256"] == same["scope"]["sha256"]


def test_a_tool_without_a_version_is_not_scheduled():
    plan = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh"}])
    assert plan["state"] == cadence.UNSCHEDULED
    assert plan["reasons"] == [cadence.TOOL_VERSION_UNKNOWN]
    assert plan["tools"] == []


def test_two_plans_are_the_same_plan_only_on_the_same_four_things():
    base = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    other_tool = cadence.plan(_read(), assets=ASSETS,
                              tools=[{"id": "crtsh", "version": "2.0"}])
    other_scope = cadence.plan(_read(), assets=ASSETS[:1],
                               tools=[{"id": "crtsh", "version": "1.0"}])
    assert base["plan_id"] == cadence.plan(_read(), assets=ASSETS,
                                           tools=[{"id": "crtsh", "version": "1.0"}])["plan_id"]
    assert base["plan_id"] != other_tool["plan_id"]
    assert base["plan_id"] != other_scope["plan_id"]


def test_every_count_carries_its_population_and_its_denominator():
    plans = [
        cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}]),
        cadence.plan(_read(NO_RATE_TEXT, _profile(rate="not_stated")), assets=ASSETS,
                     tools=[{"id": "crtsh", "version": "1.0"}]),
        cadence.plan(_read(FORBIDDEN_TEXT, _profile(automation="forbidden")), assets=ASSETS,
                     tools=[{"id": "crtsh", "version": "1.0"}]),
    ]
    summary = cadence.population(plans, total=65)
    assert summary["planned"]["value"] == 3
    assert summary["planned"]["population"] == "programs a cadence plan was asked for"
    assert sum(item["value"] for item in summary["by_state"].values()) == 3
    # The programs no plan was asked for are counted, not assumed either way.
    assert summary["listed"]["value"] == 65
    assert summary["not_planned"]["value"] == 62
    assert "neither scheduled nor refused" in summary["not_planned"]["note"]
    for item in summary["by_reason"].values():
        assert item["population"].startswith("reasons a program is not scheduled")


def test_a_scheduled_plan_records_a_run_that_carries_its_identity():
    from engine import history

    book = history.History(_Store())
    plan = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    entry = cadence.record(book, plan, target="app.acme.test",
                           at="2026-12-31T01:00:00Z", policy_text=ALLOWED_TEXT,
                           findings=[], tools_run=[{"id": "crtsh", "version": "1.0"}])
    assert entry["schedule"]["plan_id"] == plan["plan_id"]
    assert entry["schedule"]["interval_seconds"] == plan["pace"]["interval_seconds"]
    identity = entry["identity"]
    assert identity["policy_sha256"] == plan["policy"]["sha256"]
    assert identity["scope_sha256"] == plan["scope"]["sha256"]
    assert identity["tools_sha256"] == plan["tools_sha256"]
    assert identity["unknown"] == []


def test_a_plan_that_is_not_scheduled_records_nothing():
    from engine import history

    book = history.History(_Store())
    plan = cadence.plan(_read(NO_RATE_TEXT, _profile(rate="not_stated")), assets=ASSETS,
                        tools=[{"id": "crtsh", "version": "1.0"}])
    assert cadence.record(book, plan, target="app.acme.test", at="2026-12-31T01:00:00Z",
                          policy_text=NO_RATE_TEXT) is None
    assert book.runs() == []


def test_a_pass_is_due_only_after_the_window_the_policy_implies():
    plan = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    interval = plan["pace"]["interval_seconds"]
    early = cadence.due(plan, last_finished_at="2026-12-31T00:00:00Z",
                        now="2026-12-31T00:00:01Z")
    assert early["due"] is False and early["reason"] == "not_yet"
    late = cadence.due(plan, last_finished_at="2026-12-31T00:00:00Z",
                       now="2027-01-01T00:00:00Z")
    assert late["due"] is True
    assert late["interval_seconds"] == interval


def test_a_policy_that_states_a_testing_window_is_not_fired_automatically():
    """A stated window travels with the plan as a condition, and a person schedules in it.

    The card's window line is what this reads, and the plan is set here rather than parsed
    so the test is about the firing rule and not about the card's reader.
    """
    plan = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    plan["conditions"]["testing_window"] = {
        "state": "stated", "quote": "Testing is permitted only between 02:00 and 06:00 UTC.",
        "section": "Rules of engagement"}
    fired = cadence.due(plan, last_finished_at="2026-12-31T00:00:00Z",
                        now="2027-01-01T00:00:00Z")
    assert fired["due"] is False
    assert fired["reason"] == "testing_window_not_encoded"
    assert "02:00 and 06:00" in (fired["window"].get("quote") or "")


def test_the_module_carries_no_default_rate_anywhere():
    """The one constant a default would live in does not exist."""
    for name in dir(cadence):
        assert "DEFAULT" not in name.upper(), name
    assert not hasattr(estate, "DEFAULT_RATE")


def test_two_stamps_of_one_instant_compare_as_instants():
    """A due check on text would fire early or hold for good on a formatting difference."""
    plan = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    interval = plan["pace"]["interval_seconds"]
    # One stamp with milliseconds and one without, one instant apart by less than the
    # interval: not due.
    early = cadence.due(plan, last_finished_at="2026-12-31T00:00:00.000Z",
                        now="2026-12-31T00:00:01Z")
    assert early["due"] is False
    assert early["reason"] == "not_yet"
    # The same interval later, written without milliseconds on one side: due.
    late = cadence.due(plan, last_finished_at="2026-12-31T00:00:00.000Z",
                       now="2026-12-31T01:00:00Z")
    assert late["due"] is True
    assert late["interval_seconds"] == interval


def test_a_stamp_this_module_cannot_read_is_not_evidence_that_time_passed():
    plan = cadence.plan(_read(), assets=ASSETS, tools=[{"id": "crtsh", "version": "1.0"}])
    outcome = cadence.due(plan, last_finished_at="not a stamp",
                          now="2027-01-01T00:00:00Z")
    assert outcome["due"] is False
