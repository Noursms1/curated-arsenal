# -*- coding: utf-8 -*-
"""The programs a hunt runs over are a query, not a list.

"The 65" was a count of programs whose scope had been read on one day. A program
that rewrites its policy, closes its submissions or leaves the account's list is
not one of them any more, and no count written down anywhere changes when that
happens. So the set is computed from two current facts on every ask: the profiles,
and what the platform says about each program today.
"""
from __future__ import annotations

import copy
import datetime

from engine import hunt_population, program_profiles

AUTOMATION_QUOTE = "Automated scanning is welcome within scope."
RATE_QUOTE = "Keep automated traffic under 5 requests per second."
FORBIDDEN_QUOTE = "Automated tools and scanners are prohibited."


def _hours_ago(hours: float) -> str:
    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _profile(read_at: str = None, state: str = "allowed", quote: str = AUTOMATION_QUOTE) -> dict:
    return {
        "handle": "acme",
        "name": "Acme",
        "source": {
            "url": "https://hackerone.com/acme",
            "fetched_at": read_at or _hours_ago(2),
            "retrieved_via": "HackerOne public program record (team.policy)",
        },
        "automation": {"state": state, "quote": quote, "section": "Program Rules"},
        "request_rate": {"state": "stated", "quote": RATE_QUOTE, "section": "Program Rules"},
        "testing_window": {"state": "not_stated", "quote": None, "section": None},
    }


def _policy() -> str:
    return "# Acme\n\n## Program Rules\n\n%s\n\n%s\n" % (AUTOMATION_QUOTE, RATE_QUOTE)


def _open(handle: str = "acme") -> dict:
    return {"handle": handle, "name": handle.title(), "state": "public_mode",
            "submission_state": "open"}


def _set(profiles: dict) -> dict:
    return {"version": 1, "programs": profiles}


# --------------------------------------------------------------- the done test
def test_a_program_whose_policy_withdrew_automation_leaves_the_set():
    """The done test: no list is edited, and the program is gone on the next run."""
    programs = [_open("acme")]
    before = hunt_population.members(programs, _set({"acme": _profile()}))
    assert before["handles"] == ["acme"]

    withdrawn = _set({"acme": _profile(state="forbidden", quote=FORBIDDEN_QUOTE)})
    after = hunt_population.members(programs, withdrawn)
    assert after["handles"] == []
    assert after["count"] == 0
    assert after["excluded"] == [{
        "handle": "acme",
        "reason": hunt_population.REASON_WITHDRAWN,
        "note": after["excluded"][0]["note"],
    }]
    assert "forbids automated testing" in after["excluded"][0]["note"]
    assert FORBIDDEN_QUOTE in after["excluded"][0]["note"]


# --------------------------------------------------------------- entering
def test_a_program_enters_on_a_readable_current_profile_alone():
    """Nothing but the profile makes a program a member."""
    programs = [_open("acme"), _open("beta")]
    profiles = _set({"acme": _profile()})
    assert hunt_population.members(programs, profiles)["handles"] == ["acme"]

    profiles["programs"]["beta"] = dict(_profile(), handle="beta", name="Beta")
    assert hunt_population.members(programs, profiles)["handles"] == ["acme", "beta"]


def test_a_program_nobody_profiled_is_named_not_silently_dropped():
    result = hunt_population.members([_open("beta")], _set({}))
    assert result["handles"] == []
    assert result["excluded"][0]["reason"] == hunt_population.REASON_NO_PROFILE
    assert result["excluded_count"] == 1


def test_a_policy_silent_about_automation_leaves_the_set():
    """Silence is not permission: no automated scan, and the reason is recorded."""
    for state, quote in (("not_stated", None),
                         ("not_prohibited_in_snapshot", "Nothing here forbids scanning.")):
        silent = _profile(state=state, quote=quote)
        result = hunt_population.members([_open("acme")], _set({"acme": silent}))
        assert result["handles"] == [], state
        assert result["excluded"][0]["reason"] == hunt_population.REASON_NOT_STATED
        assert "does not explicitly permit automated testing" in result["excluded"][0]["note"]


def test_a_member_carries_the_evidence_and_is_not_authorized_without_it():
    """Membership is a fact about profiles; a scan needs evidence of its own."""
    result = hunt_population.members([_open("acme")], _set({"acme": _profile()}))
    member = result["members"][0]
    assert member["scan_authorized"] is False
    assert result["authorized"] == []
    assert set(member["eligibility"]["unknown"]) >= {"asset", "asset_type", "verified_at"}
    assert member["eligibility"]["reason"] == "evidence_unknown"


def test_a_member_with_its_scope_and_read_time_is_authorized():
    result = hunt_population.members(
        [dict(_open("acme"), offers_bounties=True)],
        _set({"acme": _profile()}),
        assets={"acme": [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"}]},
        verified_at=_hours_ago(0.1))
    member = result["members"][0]
    assert member["scan_authorized"] is True
    assert result["authorized"] == ["acme"]
    assert member["eligibility"]["evidence"]["asset"]["value"] == ["acme.test"]
    assert member["eligibility"]["evidence"]["automation_clause"]["quote"] == AUTOMATION_QUOTE


# --------------------------------------------------------------- leaving
def test_a_closed_program_leaves_the_set():
    profiles = _set({"acme": _profile()})
    for record in (dict(_open("acme"), state="closed"),
                   dict(_open("acme"), submission_state="disabled")):
        result = hunt_population.members([record], profiles)
        assert result["handles"] == [], record
        assert result["excluded"][0]["reason"] == hunt_population.REASON_CLOSED


def test_a_state_this_app_does_not_know_is_not_read_as_closed():
    """A value nobody recognises must not silently remove a program from the set."""
    record = dict(_open("acme"), state="sandbox_mode", submission_state="reviewing")
    result = hunt_population.members([record], _set({"acme": _profile()}))
    assert result["handles"] == ["acme"]


def test_a_program_whose_submissions_are_paused_leaves_the_set():
    """Paused is not closed, and it is still not scanned until it reopens."""
    record = dict(_open("acme"), submission_state="paused")
    result = hunt_population.members([record], _set({"acme": _profile()}))
    assert result["handles"] == []
    assert result["excluded"][0]["reason"] == hunt_population.REASON_CLOSED
    assert "paused" in result["excluded"][0]["note"]


def test_a_program_no_longer_in_the_accounts_list_leaves_the_set():
    result = hunt_population.members([], _set({"acme": _profile()}))
    assert result["handles"] == []
    assert result["excluded"][0]["reason"] == hunt_population.REASON_NOT_LISTED


def test_an_unreadable_profile_is_not_a_membership():
    broken = {"handle": "acme", "name": "Acme",
              "unreadable": {"message": "the policy could not be fetched"}}
    result = hunt_population.members([_open("acme")], _set({"acme": broken}))
    assert result["handles"] == []
    assert result["excluded"][0]["reason"] == hunt_population.REASON_UNREADABLE


def test_a_profile_past_its_freshness_limit_leaves_until_the_run_re_reads_it():
    """The population and the run gate stand on one reading of \"current\"."""
    old = _profile(read_at="2026-12-18T13:50:00Z")
    stale = hunt_population.members([_open("acme")], _set({"acme": old}))
    assert stale["handles"] == []
    assert stale["excluded"][0]["reason"] == hunt_population.REASON_EXPIRED
    assert "was not re-read for this run" in stale["excluded"][0]["note"]

    reread = hunt_population.members([_open("acme")], _set({"acme": old}),
                                     texts={"acme": _policy()})
    assert reread["handles"] == ["acme"]
    assert reread["members"][0]["freshness"] == "reread"


def test_a_profile_whose_re_read_lost_a_quote_leaves():
    old = _profile(read_at="2026-12-18T13:50:00Z")
    rewritten = "# Acme\n\n## Program Rules\n\n%s\n\nTraffic limits are set per customer.\n" % (
        AUTOMATION_QUOTE,)
    result = hunt_population.members([_open("acme")], _set({"acme": old}),
                                     texts={"acme": rewritten})
    assert result["handles"] == []
    assert result["excluded"][0]["reason"] == hunt_population.REASON_CHANGED


# --------------------------------------------------------------- the shape of the answer
def test_the_answer_says_which_programs_it_could_not_place():
    profiles = _set({"acme": _profile(), "gone": _profile()})
    result = hunt_population.members([_open("acme"), _open("beta")], profiles)
    assert result["reader"] == hunt_population.READER
    assert result["handles"] == ["acme"]
    assert result["count"] == 1
    reasons = {row["handle"]: row["reason"] for row in result["excluded"]}
    assert reasons == {"gone": hunt_population.REASON_NOT_LISTED,
                       "beta": hunt_population.REASON_NO_PROFILE}


def test_the_seeded_profiles_are_all_out_until_they_are_re_read_today():
    """A real fact about this tree: every committed profile is past the limit."""
    result = hunt_population.members(
        [{"handle": handle, "state": "public_mode", "submission_state": "open"}
         for handle in program_profiles.load_profiles()["programs"]])
    assert result["handles"] == []
    reasons = {row["reason"] for row in result["excluded"]}
    assert reasons == {hunt_population.REASON_EXPIRED}


def test_the_route_reports_the_population_beside_the_list(client, auth, monkeypatch):
    """The program list says which of its rows a hunt would run over now."""
    from engine import hackerone_api

    programs = {"programs": [{"handle": "acme", "name": "Acme", "state": "public_mode"},
                             {"handle": "beta", "name": "Beta"}],
                "count": 2, "response_keys": ["data"], "attribute_keys": ["handle"],
                "fetched_at": "2026-12-27T00:00:00.000Z"}
    monkeypatch.setattr(hackerone_api, "fetch_programs", lambda u, t, **k: copy.deepcopy(programs))
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    result = client.get("/api/hackerone/programs", headers=headers).get_json()["result"]
    population = result["population"]
    assert population["reader"] == hunt_population.READER
    assert population["handles"] == []
    reasons = {row["handle"]: row["reason"] for row in population["excluded"]}
    # The two rows the list carried and nobody profiled.
    assert reasons.pop("acme") == hunt_population.REASON_NO_PROFILE
    assert reasons.pop("beta") == hunt_population.REASON_NO_PROFILE
    # Every seeded profile names a program this list did not carry.
    assert set(reasons.values()) == {hunt_population.REASON_NOT_LISTED}
