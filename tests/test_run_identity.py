# -*- coding: utf-8 -*-
"""Two runs are one measurement repeated, or they are two measurements.

The identity a comparison stands on is the program, the policy version, the scope and the
tool versions. These tests are about the three answers that comparison can give: the same
measurement, a difference that is named and refused, and a difference a person recorded
and can read past. The fourth - a component nobody recorded - is neither of those and is
tested as what it is.
"""
from __future__ import annotations

import json

from engine import findings, history
from engine.access import FileStateStore

ASSETS = [{"type": "exact", "endpoint": "app.acme.test"},
          {"type": "exact", "endpoint": "api.acme.test"}]
POLICY_TEXT = "Rules of engagement\n\nLimited usage of automated scanners is allowed.\n"


class _Store(FileStateStore):
    kind = "memory"

    def __init__(self):
        self.doc = None
        self.path = ":memory:"

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


def _finding(title, severity="medium"):
    return findings.make_finding(
        title=title, target="app.acme.test", severity=severity,
        tool={"id": "crtsh", "version": "1.0"}, kind=title,
        evidence_items=[findings.evidence("output", "seen", title)])


def _run(at, items, *, policy=POLICY_TEXT, assets=ASSETS, tools=None,
         target="app.acme.test", program="acme"):
    return history.make_run(
        program=program, target=target, route="cadence", findings=items, at=at,
        tools=tools if tools is not None else [{"id": "crtsh", "version": "1.0"}],
        scope_assets=assets)


def _kept(at, items, **kwargs):
    book = history.History(_Store())
    entry = book.append(_run(at, items, **kwargs),
                        policy={"text": kwargs.get("policy", POLICY_TEXT),
                                "source": "test", "read_at": at})
    return book, entry


def test_a_run_carries_the_four_things_a_comparison_reads():
    _, entry = _kept("2026-12-31T00:00:00Z", [_finding("Missing HSTS")])
    identity = history.identity_of(entry)
    assert identity["program"] == "acme"
    assert identity["policy_sha256"] == entry["policy"]["sha256"]
    assert identity["scope_sha256"] == history.assets_sha256(ASSETS)
    assert identity["tools_sha256"] == history.tools_sha256(
        [{"id": "crtsh", "version": "1.0"}])[0]
    assert identity["unknown"] == []


def test_a_tool_with_no_version_makes_the_tool_identity_unknown():
    sha, unknown = history.tools_sha256([{"id": "crtsh", "version": "1.0"}, {"id": "nmap"}])
    assert sha is None
    assert unknown == ["nmap"]


def test_an_empty_scope_has_no_hash_because_it_is_not_a_measurement():
    assert history.assets_sha256([]) is None
    assert history.assets_sha256(None) is None


def test_two_runs_on_one_measurement_are_compared_and_say_what_changed():
    book, first = _kept("2026-12-31T00:00:00Z",
                        [_finding("Stays"), _finding("Goes"), _finding("Moves", "low")])
    second = book.append(_run("2026-12-31T01:00:00Z",
                              [_finding("Stays"), _finding("Moves", "high"),
                               _finding("Appears")]),
                         policy={"text": POLICY_TEXT, "source": "test",
                                 "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second)
    assert comparison["state"] == "comparable"
    assert comparison["comparable"] is True
    delta = comparison["diff"]
    assert [item["title"] for item in delta["new"]] == ["Appears"]
    assert [item["title"] for item in delta["gone"]] == ["Goes"]
    assert [item["title"] for item in delta["unchanged"]] == ["Stays"]
    # "Still there" and "still there, and different" are two answers.
    assert [item["title"] for item in delta["changed"]] == ["Moves"]
    assert delta["changed"][0]["fields"] == ["severity"]
    assert delta["changed"][0]["previous"]["severity"] == "low"
    assert delta["changed"][0]["current"]["severity"] == "high"


def test_a_changed_policy_version_refuses_the_comparison_and_names_it():
    book, first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    second = book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays"), _finding("New")]),
                         policy={"text": POLICY_TEXT + "\nA new clause was added.\n",
                                 "source": "test", "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second)
    assert comparison["state"] == "incomparable"
    assert comparison["diff"] is None
    assert [item["field"] for item in comparison["unexplained"]] == ["policy_sha256"]
    assert "policy_sha256" in comparison["refusal"]["sentence"]
    assert comparison["refusal"]["code"] == "runs_not_comparable"


def test_a_different_scope_refuses_the_comparison():
    book, first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    second = book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays")],
                              assets=ASSETS[:1]),
                         policy={"text": POLICY_TEXT, "source": "test",
                                 "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second)
    assert comparison["state"] == "incomparable"
    assert [item["field"] for item in comparison["unexplained"]] == ["scope_sha256"]


def test_a_different_tool_version_refuses_the_comparison():
    book, first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    second = book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays")],
                              tools=[{"id": "crtsh", "version": "2.0"}]),
                         policy={"text": POLICY_TEXT, "source": "test",
                                 "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second)
    assert comparison["state"] == "incomparable"
    assert [item["field"] for item in comparison["unexplained"]] == ["tools_sha256"]


def test_a_recorded_difference_is_carried_rather_than_hidden():
    book, first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    second = book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays")],
                              tools=[{"id": "crtsh", "version": "2.0"}]),
                         policy={"text": POLICY_TEXT, "source": "test",
                                 "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second, accept=[
        {"field": "tools_sha256", "reason": "the tool was upgraded, the class it checks is the same"}])
    assert comparison["state"] == "comparable"
    assert comparison["diff"]["unchanged"][0]["title"] == "Stays"
    assert comparison["accepted"][0]["field"] == "tools_sha256"
    assert "upgraded" in comparison["accepted"][0]["reason"]
    assert comparison["refusal"] is None


def test_an_acceptance_with_no_reason_does_not_accept_anything():
    book, first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    second = book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays")],
                              tools=[{"id": "crtsh", "version": "2.0"}]),
                         policy={"text": POLICY_TEXT, "source": "test",
                                 "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second, accept=[{"field": "tools_sha256"}])
    assert comparison["state"] == "incomparable"


def test_an_acceptance_for_a_difference_that_is_not_there_is_reported():
    book, first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    second = book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays")]),
                         policy={"text": POLICY_TEXT, "source": "test",
                                 "read_at": "2026-12-31T01:00:00Z"})
    comparison = history.compare(first, second, accept=[
        {"field": "tools_sha256", "reason": "carried over from the last comparison"}])
    assert comparison["state"] == "comparable"
    assert comparison["accepted"] == []
    assert comparison["accept_unused"][0]["field"] == "tools_sha256"


def test_a_run_kept_before_identity_existed_is_compared_without_the_claim():
    book = history.History(_Store())
    first = book.append(history.make_run(program="acme", target="app.acme.test",
                                         route="smart_scan", findings=[_finding("Stays")],
                                         at="2026-12-30T00:00:00Z",
                                         tools=[{"id": "crtsh", "version": "1.0"}]))
    second = book.append(history.make_run(program="acme", target="app.acme.test",
                                          route="smart_scan", findings=[_finding("Stays")],
                                          at="2026-12-31T00:00:00Z",
                                          tools=[{"id": "crtsh", "version": "1.0"}]))
    comparison = history.compare(first, second)
    assert comparison["state"] == "identity_unknown"
    assert comparison["comparable"] is True
    # The diff is produced, and the caveat names what nobody recorded.
    assert comparison["diff"]["unchanged"][0]["title"] == "Stays"
    assert set(comparison["unknown"]) == {"policy_sha256", "scope_sha256"}
    assert "does not claim the two were the same measurement" in comparison["caveat"]


def test_a_difference_between_two_runs_beats_an_unknown_in_the_same_comparison():
    book = history.History(_Store())
    first = book.append(history.make_run(program="acme", target="app.acme.test",
                                         route="smart_scan", findings=[_finding("Stays")],
                                         at="2026-12-30T00:00:00Z",
                                         tools=[{"id": "crtsh", "version": "1.0"}]))
    second = book.append(history.make_run(program="acme", target="app.acme.test",
                                          route="smart_scan", findings=[_finding("Stays")],
                                          at="2026-12-31T00:00:00Z",
                                          tools=[{"id": "crtsh", "version": "2.0"}]))
    comparison = history.compare(first, second)
    assert comparison["state"] == "incomparable"
    assert [item["field"] for item in comparison["unexplained"]] == ["tools_sha256"]


def test_the_target_view_refuses_rather_than_merging_two_measurements():
    book, _first = _kept("2026-12-31T00:00:00Z", [_finding("Stays")])
    book.append(_run("2026-12-31T01:00:00Z", [_finding("Stays"), _finding("New")],
                     assets=ASSETS[:1]),
                policy={"text": POLICY_TEXT, "source": "test",
                        "read_at": "2026-12-31T01:00:00Z"})
    latest = book.latest_with_diff("acme", "app.acme.test")
    assert latest["diff"] is None
    assert latest["comparison"]["state"] == "incomparable"
    assert latest["comparison"]["refusal"]["code"] == "runs_not_comparable"


def test_the_target_view_still_answers_a_first_run():
    book = history.History(_Store())
    latest = book.latest_with_diff("acme", "nothing.test")
    assert latest["run"] is None
    assert latest["comparison"] is None
    assert latest["diff"]["has_previous"] is False


def test_a_run_that_carries_its_policy_as_text_is_identified_by_its_hash():
    """Runs kept before the reference was a record still say which version they stood on."""
    entry = history.make_run(program="acme", target="app.acme.test", route="smart_scan",
                             findings=[], at="2026-12-30T00:00:00Z",
                             tools=[{"id": "crtsh", "version": "1.0"}])
    entry["policy"] = POLICY_TEXT
    identity = history.identity_of(entry)
    assert identity["policy_sha256"] == history._sha(POLICY_TEXT)
    assert "policy_sha256" not in identity["unknown"]


def test_a_recorded_scope_hash_identifies_a_list_that_is_not_kept():
    """A long asset list is named by its hash, so the record stays inside the byte cap."""
    entry = history.make_run(program="acme", target="app.acme.test", route="cadence",
                             findings=[], at="2026-12-30T00:00:00Z",
                             tools=[{"id": "crtsh", "version": "1.0"}],
                             scope_sha256=history.assets_sha256(ASSETS))
    assert entry["scope_assets"] is None
    assert history.identity_of(entry)["scope_sha256"] == history.assets_sha256(ASSETS)
