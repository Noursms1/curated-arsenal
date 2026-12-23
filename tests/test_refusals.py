# -*- coding: utf-8 -*-
"""The refusals page and the records behind it.

Three things are tested here, and each one is a promise the page makes to a
reader who has no way to check it himself:

  * every record is complete and still true: the quote is in the policy it names,
    under the heading it names, the code line is inside the symbol it names, the
    test exists, and the commit is in this repository's history;
  * the coverage number on the page is the one `engine/tally.py` computes from
    the registry, so the page cannot state a number the rows do not support;
  * the page is reachable with no key, no login and no account, and the sentence
    it uses is "we could not determine permission" rather than a claim about the
    program.
"""
from __future__ import annotations

import json
import os
import re

import pytest

from engine import pipeline, program_profiles, refusals, tally

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RECORDS = refusals.load()
NAMES = [record["program"] for record in RECORDS]


# --------------------------------------------------------------- the records
@pytest.mark.parametrize("record", RECORDS, ids=NAMES)
def test_every_record_is_complete_and_still_true(record):
    """A record that has drifted is worse than no record: it reads as a check."""
    problems = refusals.problems(record, git=True)
    assert problems == [], problems


def test_a_record_names_a_program_only_when_it_is_public(tmp_path):
    directory = tmp_path / "data" / "refusals"
    directory.mkdir(parents=True)
    (directory / "private.json").write_text(
        json.dumps({"program": "A Private Program", "handle": "private", "public": False}),
        encoding="utf-8",
    )
    loaded = refusals.load(str(tmp_path))
    assert loaded == []


def test_every_loaded_record_is_public():
    for record in RECORDS:
        assert record["public"] is True, record["program"]


def test_the_record_directory_is_not_empty():
    """A page with nothing on it would pass every test above."""
    assert len(RECORDS) >= 3, NAMES


def test_a_quote_that_is_not_in_its_policy_is_a_problem():
    """Only a record with a committed snapshot can be checked this way, so pick one."""
    record = json.loads(json.dumps(
        next(r for r in RECORDS if r.get("policy_snapshot") and r["clause"]["quote"])
    ))
    record["clause"]["quote"] = "Automated scanning is permitted without limit."
    problems = refusals.problems(record)
    assert any("not in" in problem for problem in problems), problems


def test_a_reading_that_refuses_twice_is_a_problem():
    record = json.loads(json.dumps(RECORDS[0]))
    # Flip whichever branch is currently the permitting one: the records are
    # ordered by program, and the first one states its refusal first, so a fixed
    # index flipped a refusal into a refusal and the check never ran.
    record["readings"][1]["outcome"] = "refused"
    problems = refusals.problems(record)
    assert any("permit and one has to refuse" in problem for problem in problems), problems


def test_a_record_that_blames_the_program_is_a_problem():
    record = json.loads(json.dumps(RECORDS[0]))
    record["ruling"]["sentence"] = "The program is wrong about its own policy."
    problems = refusals.problems(record)
    assert any("failure being recorded is ours" in problem for problem in problems), problems
    assert any("could not determine permission" in problem for problem in problems), problems


def test_a_code_line_outside_its_symbol_is_a_problem():
    record = json.loads(json.dumps(RECORDS[0]))
    record["code"][0]["line"] = 1
    problems = refusals.problems(record)
    assert any("is not inside" in problem for problem in problems), problems


# ----------------------------------------------------------------- the page
def test_the_page_carries_every_record(client):
    response = client.get("/refusals")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    for record in RECORDS:
        assert record["program"] in body, record["program"]


def test_the_page_states_the_generated_coverage_and_not_a_typed_one(client):
    """The written number and the generated one are the same number, or this fails."""
    response = client.get("/refusals")
    body = response.get_data(as_text=True)
    table = tally.counts()
    kept = table["counter_tools"]["value"]
    live = table["live_tools"]["value"]
    without = table["live_tools_without_counter"]["value"]

    written = re.search(r"(\d+)\s+of\s+(\d+)\s+live tools", body)
    assert written, "the page states no coverage"
    assert (int(written.group(1)), int(written.group(2))) == (kept, live), written.group(0)

    rest = re.search(r"(\d+)\s+never\s+call", body)
    assert rest, "the page does not state how many never call the counter"
    assert int(rest.group(1)) == without, rest.group(0)

    assert refusals.coverage() == {"kept": kept, "live": live, "without": without}


def test_the_page_needs_no_key_and_no_login(client):
    response = client.get("/refusals")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "no key, no login and no account" in body
    # Nothing on the page asks for a credential, and the page does not carry the
    # header name the paid API uses.
    assert "X-Arsenal-Key" not in body


def test_the_page_says_the_failure_is_ours(client):
    body = client.get("/refusals").get_data(as_text=True)
    assert "could not determine permission" in body.lower()
    for phrase in refusals.BLAMING:
        assert phrase not in body.lower(), phrase


def test_the_page_says_it_is_not_a_hunt_log(client):
    body = client.get("/refusals").get_data(as_text=True)
    assert "not vulnerability reports" in body


def test_the_refusals_page_still_answers_and_the_door_points_at_the_repository(client):
    """The door's one closing line points at the repository; the refusals page it used to
    link is still served."""
    assert client.get("/refusals").status_code == 200
    body = client.get("/").get_data(as_text=True)
    assert "github.com/Noursms1/curated-arsenal" in body


# ------------------------------------------------------- the documented number
def test_the_documented_coverage_is_the_generated_one():
    """`docs/VERDICTS.md` states the same coverage, and it is pinned here too."""
    text = open(os.path.join(ROOT, "docs", "VERDICTS.md"), encoding="utf-8").read()
    # The sentence wraps across lines, and a wrap is not a change of number.
    text = re.sub(r"\s+", " ", text)
    match = re.search(
        r"(\d+) live ids sit in the registry\. (\d+) of their scripts call the counter "
        r"and (\d+) never do",
        text,
    )
    assert match, "docs/VERDICTS.md no longer states the coverage this test pins"
    table = tally.counts()
    assert int(match.group(1)) == table["live_tools"]["value"], match.group(0)
    assert int(match.group(2)) == table["counter_tools"]["value"], match.group(0)
    assert int(match.group(3)) == table["live_tools_without_counter"]["value"], match.group(0)


# ------------------------------------------------------------- the open defect
@pytest.mark.xfail(
    strict=True,
    reason="Coinbase's policy is silent on automation, and the gate has no refusing "
           "state for silence: it runs on the caller's authority. This test is the "
           "record's own alarm. When the gate refuses silence this turns into XPASS, "
           "the suite fails, and data/refusals/coinbase.json has to be rewritten as a "
           "refusal rather than left as an open defect.",
)
def test_a_silent_policy_is_not_a_permission():
    """Silence, on its own, does not refuse a run.

    The header question is a different record, and it is set aside here so the
    only thing under test is what the gate does with a policy that never
    mentions tooling: with a header recorded, this profile reaches the run as
    `unstated`, which the product reads as the caller's authority.
    """
    profile = json.loads(json.dumps(program_profiles.get_profile("coinbase")))
    assert profile is not None
    profile["required_headers"] = {"headers": {}, "problems": []}
    gate = pipeline.gate_for(profile, handle="nsmso")
    assert gate["status"] == "blocked", (
        "a policy that never mentions tooling reached the run as %r" % gate["status"]
    )
