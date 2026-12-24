# -*- coding: utf-8 -*-
"""A list nobody read is not a list that excludes nothing.

Airtable's policy parsed 40 ineligible lines, none carrying a class id, and the deployment
has no profile for the program. The filter was handed `[]` for that, decided "no rejected
class", and the run record said "this program's list excludes no class, so no finding here
is excluded by it" - while the tool reported four classes the program explicitly refuses.
The run was described as clean and it was not.

The fix is not in the classes; it is in the difference between an empty list and no list.
`None` means nobody read one, and every surface that reports the decision now says so:
the decision carries `exclusions_determined: False`, the findings are not marked
admissible, and the submission gate refuses them. An empty list that WAS read keeps
meaning what it says.
"""
from __future__ import annotations

import json

from conftest import PROGRAM, SCOPE_HOST
from engine import class_filter

TOOL = "http_security_header_scanner"


def _findings():
    return [
        {"id": "f1", "class": "missing_security_header"},
        {"id": "f2", "class": ""},
    ]


# ------------------------------------------------------------------ the decision
def test_an_unread_list_is_not_a_list_that_excludes_nothing():
    decision = class_filter.decide(TOOL, None)
    assert decision["decision"] == class_filter.PASSES
    assert decision["exclusions_determined"] is False
    assert decision["coverage"]["read"] is False
    assert decision["coverage"]["rows"] == 0
    assert "an unread list is not an empty one" in decision["reason"]
    assert "no rejected class" not in decision["reason"]
    # The decision to keep running and refuse the submission is the owner's, and the
    # record says both halves of it: what went ahead, and what stops.
    assert "proceeded with its exclusions undetermined" in decision["reason"]
    assert "submission gate refuses" in decision["reason"]


def test_a_list_that_was_read_and_is_empty_still_passes_and_says_so():
    decision = class_filter.decide(TOOL, [])
    assert decision["decision"] == class_filter.PASSES
    assert decision["exclusions_determined"] is True
    assert decision["coverage"]["read"] is True
    assert decision["reason"] == "no rejected class"


def test_an_unread_list_does_not_turn_a_refusal_into_a_pass():
    """The flag is about what is unknown, not a way out of a decision the classes force."""
    decision = class_filter.decide("cookie_security_analyzer", None)
    assert decision["decision"] == class_filter.NEEDS_DECISION
    assert decision["exclusions_determined"] is False


# ------------------------------------------------------------------ the findings
def test_findings_from_a_run_with_no_list_are_not_marked_admissible():
    decision = class_filter.decide(TOOL, None)
    marked = class_filter.mark_findings(decision, _findings())
    assert [row["admissible"] for row in marked] == [False, False]
    for row in marked:
        assert "not shown to be admissible" in row["admissible_reason"]
        # The sentence the defect was reported on must be gone from the record.
        assert "excludes no class" not in row["admissible_reason"]


def test_findings_from_a_read_list_that_excludes_nothing_are_admissible():
    decision = class_filter.decide(TOOL, [])
    marked = class_filter.mark_findings(decision, _findings())
    assert all(row["admissible"] is True for row in marked)
    assert "excludes no class" in marked[0]["admissible_reason"]


def test_a_run_with_no_list_is_not_described_as_clean_anywhere_in_its_decision():
    decision = class_filter.decide(TOOL, None)
    shown = class_filter.present(decision)
    assert shown["exclusions_determined"] is False
    assert "excludes no class" not in json.dumps(shown)


# ------------------------------------------------------------------ the submission
def test_the_submission_gate_refuses_what_the_exclusions_were_never_read_for():
    decision = class_filter.decide(TOOL, None)
    gate = class_filter.submission_gate(decision, _findings())
    assert gate["allowed"] is False
    assert "an unread list is not an empty one" in gate["reason"]


def test_the_submission_gate_still_allows_a_read_list_that_excludes_nothing():
    decision = class_filter.decide(TOOL, [])
    assert class_filter.submission_gate(decision, _findings())["allowed"] is True


# ------------------------------------------------------------------ the run record
def test_the_run_record_carries_the_undetermined_list(client, auth, declare_tools, profile,
                                                      monkeypatch):
    """The record a person reads back after a run says the exclusions were not read.

    `profile` is a program whose requirements were read and which carries no ineligible
    list - the shape every program without an entry in config/program_profiles.json has.
    """
    from app import runner

    declare_tools("crtsh")
    monkeypatch.setattr(runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
        "stdout": json.dumps({"findings": [{"title": "x", "class": "missing_security_header"}]})})
    response = client.post("/api/run_tool/crtsh",
                           json={"program": PROGRAM, "allow_attested": True,
                                 "scope_entry": SCOPE_HOST, "args": [SCOPE_HOST]},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]

    decision = result["class_filter"]
    assert decision["exclusions_determined"] is False
    assert decision["coverage"]["read"] is False
    assert "unread list" in decision["coverage"]["explanation"]
    assert result["submission"]["allowed"] is False
    assert result["findings"], "the finding is kept in the record"
    assert all(row["admissible"] is False for row in result["findings"])

    kept = client.get("/api/history/target",
                      query_string={"program": PROGRAM, "target": SCOPE_HOST},
                      headers=auth).get_json()["result"]
    context = (kept.get("run") or {}).get("context") or []
    recorded = [item for item in context if item.get("kind") == "class_filter"]
    assert recorded, "the run record must carry the class decision"
    assert recorded[0]["exclusions_determined"] is False
    assert recorded[0]["coverage"]["read"] is False


def test_a_read_list_still_explains_its_counts(client, auth, declare_tools, monkeypatch):
    """The other side of the same sentence: a list that WAS read keeps its numbers.

    The explanation is where the numbers become readable - how many rows map to a class,
    how many are marked unmapped on purpose, how many carry no class id - and that
    sentence must not be lost to the fix for the unread case.
    """
    from app import runner
    from engine import program_profiles

    monkeypatch.setattr(program_profiles, "get_profile", lambda program: {
        "required_headers": {"headers": {}, "problems": [], "explicitly_none": True},
        "ineligible": [{"quote": "Missing security headers.", "class": "unmapped"}],
    })
    declare_tools("crtsh")
    monkeypatch.setattr(runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
        "stdout": json.dumps({"findings": []})})
    response = client.post("/api/run_tool/crtsh",
                           json={"program": PROGRAM, "allow_attested": True,
                                 "scope_entry": SCOPE_HOST, "args": [SCOPE_HOST]},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    coverage = response.get_json()["result"]["class_filter"]["coverage"]
    assert coverage["read"] is True
    assert coverage["rows"] == 1
    assert "no library class corresponds to the line" in coverage["explanation"]
