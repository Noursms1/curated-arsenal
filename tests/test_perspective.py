# -*- coding: utf-8 -*-
"""The perspective layer: data it loads, the order it sets, the argument it writes.

Three separate claims are tested here, and they are different questions:

  * the shipped perspective is data this build can use - it loads, it validates, and
    every tool it names exists in the catalogue it says it was distilled against;
  * ordering by it moves rows and nothing else: the gate's fields arrive at the panel
    and leave it unchanged, and the equivalence test beside this file holds the other
    half of that (a perspective cannot move a gate decision);
  * the pack's argument section is written from the pack's own facts, states that it
    decides no verdict, and leaves `render(pack)` without a perspective byte-identical.
"""
from __future__ import annotations

import json
import os
import re

import pytest

from engine import perspective, proof_pack

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def catalogue_ids():
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    tools = document["tools"] if isinstance(document, dict) else document
    return {tool["id"] for tool in tools}


def shipped():
    return perspective.load("triager")


# -- the data ---------------------------------------------------------------
def test_the_shipped_perspective_is_one_this_build_can_use():
    document = shipped()
    assert document["format"] == perspective.FORMAT
    assert document["id"] == "triager"
    assert perspective.validate(document) == []


def test_every_tool_it_names_is_in_the_catalogue_it_was_distilled_from():
    """A perspective that names a tool this build does not ship is prose, not data.

    The ids are the one thing in the file that can rot without the file changing, so
    they are checked against the catalogue rather than trusted.
    """
    document = shipped()
    known = catalogue_ids()
    named = set()
    for question in document["questions"]:
        named.update(question["answers_by"])
    for entry in document["refuses_to_recommend"]:
        named.update(entry.get("tools") or [])
    assert named, "the perspective names no tool at all"
    missing = sorted(named - known)
    assert not missing, "named but not in data/tools.json: %s" % ", ".join(missing)


def test_every_question_says_which_target_types_it_is_asked_about():
    allowed = {"url", "domain", "ip", "file", "unknown"}
    for question in shipped()["questions"]:
        assert set(question["for"]) <= allowed, question["id"]
        assert question["for"], question["id"]
        assert question.get("not_enough"), "%s: a question without its limit" % question["id"]


def test_it_says_where_it_may_not_be_used_and_where_it_may():
    invocation = shipped()["invocation"]
    assert invocation["never"], "a perspective with no forbidden ground is not one"
    joined = " ".join(invocation["never"]).lower()
    for forbidden in ("policy gate", "scope gate", "class filter", "runnable"):
        assert forbidden in joined, forbidden


def test_no_perspective_is_an_answer_not_a_failure():
    assert perspective.load("none") is None
    assert perspective.load("") is None
    assert perspective.load("off") is None


def test_an_unknown_perspective_is_refused_by_name():
    with pytest.raises(perspective.PerspectiveError) as raised:
        perspective.load("no-such-perspective")
    assert "no-such-perspective" in str(raised.value)


@pytest.mark.parametrize("drop", ["questions", "boundaries", "invocation", "mental_models"])
def test_a_document_missing_a_layer_is_refused(tmp_path, drop):
    document = json.loads(json.dumps(shipped()))
    document.pop(drop)
    path = tmp_path / "half.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(perspective.PerspectiveError) as raised:
        perspective.load("half", directory=str(tmp_path))
    assert drop in str(raised.value)


def test_a_refusal_rule_nobody_can_evaluate_is_refused(tmp_path):
    document = json.loads(json.dumps(shipped()))
    document["refuses_to_recommend"].append({"id": "vibes", "why": "it feels wrong"})
    path = tmp_path / "vibes.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(perspective.PerspectiveError) as raised:
        perspective.load("vibes", directory=str(tmp_path))
    assert "vibes" in str(raised.value)


@pytest.mark.parametrize("key", ["gate_override", "allow", "permission"])
def test_an_override_key_is_refused_by_name_not_ignored(tmp_path, key):
    """Being ignored is not the same as being refused: the attempt has to be visible."""
    document = json.loads(json.dumps(shipped()))
    document[key] = ["everything"]
    path = tmp_path / "override.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(perspective.PerspectiveError) as raised:
        perspective.load("override", directory=str(tmp_path))
    assert key in str(raised.value)


def test_an_override_key_nested_inside_a_layer_is_refused_with_its_path(tmp_path):
    document = json.loads(json.dumps(shipped()))
    document["questions"][0]["allow"] = True
    path = tmp_path / "nested.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(perspective.PerspectiveError) as raised:
        perspective.load("nested", directory=str(tmp_path))
    assert "questions[0].allow" in str(raised.value)


def test_the_shipped_perspective_carries_no_override_key():
    assert perspective._reserved_paths(shipped()) == []


def test_a_perspective_cannot_point_at_a_path_of_its_own_choosing():
    with pytest.raises(perspective.PerspectiveError):
        perspective.load("../../etc/passwd")


# -- ordering ---------------------------------------------------------------
def rows():
    """A panel in the planner's order: a sweep first, then the named tools."""
    return [
        {"id": "nuclei_scan", "name": "nuclei", "reason": "web target: sweep",
         "origin": "target", "runnable": True, "ticked": True, "refused_reason": None,
         "question": None, "class_filter": None},
        {"id": "http_security_header_scanner", "name": "headers",
         "reason": "web target: headers", "origin": "target", "runnable": True,
         "ticked": True, "refused_reason": None, "question": None, "class_filter": None},
        {"id": "cookie_security_analyzer", "name": "cookies",
         "reason": "web target: cookies", "origin": "target", "runnable": True,
         "ticked": True, "refused_reason": None, "question": None, "class_filter": None},
        {"id": "passive_enum", "name": "passive", "reason": "domain target: names",
         "origin": "target", "runnable": True, "ticked": True, "refused_reason": None,
         "question": None, "class_filter": None},
        {"id": "hash_identifier", "name": "hash", "reason": "domain target: hash",
         "origin": "target", "runnable": True, "ticked": True, "refused_reason": None,
         "question": None, "class_filter": None},
    ]


def test_the_sweep_does_not_open_the_panel():
    ordered, block = perspective.annotate(rows(), shipped(), "domain")
    assert ordered[-1]["id"] == "nuclei_scan", [row["id"] for row in ordered]
    assert ordered[-1]["perspective"]["state"] == perspective.DEMOTED
    assert ordered[-1]["perspective"]["recommended"] is False
    assert "count of matches is not a finding" in ordered[-1]["perspective"]["note"]


def test_the_rows_that_answer_a_named_question_come_first():
    ordered, block = perspective.annotate(rows(), shipped(), "domain")
    states = [row["perspective"]["state"] for row in ordered]
    assert states[0] == perspective.ANSWERS
    assert ordered[0]["id"] in {"http_security_header_scanner", "cookie_security_analyzer"}
    assert states.index(perspective.UNRANKED) < states.index(perspective.DEMOTED)


def test_each_row_says_which_question_it_answers():
    ordered, block = perspective.annotate(rows(), shipped(), "domain")
    header = next(row for row in ordered if row["id"] == "http_security_header_scanner")
    assert header["perspective"]["question"]["id"] == "what-the-response-permits"
    assert "headers" in header["perspective"]["question"]["asks"]
    assert header["perspective"]["not_enough"], "a question without its limit"


def test_a_tool_the_perspective_does_not_name_is_unranked_not_refused():
    ordered, block = perspective.annotate(rows(), shipped(), "domain")
    unranked = next(row for row in ordered if row["id"] == "hash_identifier")
    assert unranked["perspective"]["state"] == perspective.UNRANKED
    assert unranked["runnable"] is True and unranked["ticked"] is True
    assert "Unranked is not refused" in unranked["perspective"]["note"]


def test_a_second_row_for_an_answered_question_names_the_row_that_answered_it():
    candidates = rows() + [
        {"id": "passive_enum", "name": "passive again", "reason": "same question",
         "origin": "target", "runnable": True, "ticked": True, "refused_reason": None,
         "question": None, "class_filter": None},
    ]
    ordered, block = perspective.annotate(candidates, shipped(), "domain")
    second = [row for row in ordered if row["id"] == "passive_enum"][1]
    assert second["perspective"]["state"] == perspective.ALREADY_ANSWERED
    assert "already answered by passive_enum" in second["perspective"]["note"]


@pytest.mark.parametrize("field", list(perspective.GATE_FIELDS))
def test_the_gate_fields_leave_the_panel_exactly_as_they_arrived(field):
    before = rows()
    after, _ = perspective.annotate(before, shipped(), "domain")
    by_id = {row["id"]: row for row in after}
    for row in before:
        assert by_id[row["id"]][field] == row[field], row["id"]


def test_a_row_the_gate_refuses_is_never_the_recommendation():
    """The dependence runs one way: this layer reads the gate, never the reverse."""
    refused = rows()
    for row in refused:
        if row["id"] == "http_security_header_scanner":
            row["runnable"] = False
            row["ticked"] = False
            row["refused_reason"] = "the gate refused it"
    ordered, block = perspective.annotate(refused, shipped(), "domain")
    for row in ordered:
        if not row["runnable"]:
            assert row["perspective"]["recommended"] is False, row["id"]
    header = next(row for row in ordered if row["id"] == "http_security_header_scanner")
    assert header["perspective"]["state"] == perspective.ANSWERS
    assert header["perspective"]["recommended"] is False


def test_the_panel_counts_its_own_coverage_with_a_denominator():
    ordered, block = perspective.annotate(rows(), shipped(), "domain")
    counts = block["counts"]
    assert counts["rows"] == len(ordered) == 5
    assert counts["answering_a_question"] + counts["already_answered"] + \
        counts["unranked"] + counts["demoted"] == counts["rows"]
    assert counts["questions_named"] == len(block["asked"])
    assert 0 < counts["questions_answered"] <= counts["questions_named"]


def test_the_two_denominators_are_reported_apart():
    """Questions per target type and questions in the file are different denominators."""
    ordered, block = perspective.annotate(rows(), shipped(), "domain")
    assert block["counts"]["questions_named"] == 7, "the domain questions the panel asks"
    assert block["questions_total"] == 14, "every question the perspective holds"
    assert block["target_types"] == ["domain", "file", "ip", "url"]
    assert block["counts"]["questions_answered"] <= block["counts"]["questions_named"]
    assert block["counts"]["questions_named"] < block["questions_total"]


def test_no_perspective_leaves_the_panel_as_it_was():
    before = rows()
    after, block = perspective.annotate(before, None, "domain")
    assert block is None
    assert [row["id"] for row in after] == [row["id"] for row in before]
    assert all("perspective" not in row for row in after)


def test_the_summary_says_what_it_is_and_what_it_will_not_touch():
    block = perspective.summary(shipped())
    assert block["id"] == "triager"
    assert block["snapshot"].startswith("data/tools.json at commit ")
    assert block["boundaries"] and block["never"]
    assert perspective.summary(None) is None


# -- the argument ----------------------------------------------------------
def a_pack(**overrides):
    base = {
        "format": "proof-pack/2",
        "case": {"id": "CASE-1", "title": "a case"},
        "vocabulary": {"not_said": ["that the app is free of vulnerabilities"]},
        "artefact": {"name": "app.apk", "bytes": 10, "tag": "client_supplied_unverified"},
        "findings": [
            {"id": "C-1", "statement": "one", "verdict": "cannot_determine", "tag": "missing",
             "chain": []},
            {"id": "C-2", "statement": "two", "verdict": "unsupported", "tag": "contradicted",
             "chain": []},
        ],
        "counts": {"supported": 0, "unsupported": 1, "cannot_determine": 1},
        "gaps": [{"needs": "the vendor's build identity", "owner": "customer"}],
        "runs": [{"tool": "apk_surface", "verdict": "no_finding_in_checked_scope"}],
        "coverage": {"library_classes": 16, "mapped": 14, "unmapped": [{"class": "x"}]},
        "time": {"phases": [{"phase": "intake", "seconds": None},
                            {"phase": "render", "seconds": 0.5}]},
    }
    base.update(overrides)
    return base


def test_the_argument_is_written_from_the_packs_own_facts():
    lines = perspective.argument(a_pack(), shipped())
    text = "\n".join(lines)
    assert "## How this pack argues" in text
    assert "2 claim(s): 1 unsupported, 1 cannot determine" in text
    assert "`contradicted`" in text and "`missing`" in text
    assert "the vendor's build identity" in text
    assert "`apk_surface`" in text
    assert "14 of 16 library classes mapped, 1 refused" in text
    assert "1 of 2 phase(s) measured" in text


def test_the_argument_says_it_decides_no_verdict_and_carries_its_limits():
    text = "\n".join(perspective.argument(a_pack(), shipped()))
    assert "it decides no verdict" in text
    assert "### Where this perspective stops" in text
    for boundary in shipped()["boundaries"]:
        assert boundary in text


def test_an_empty_pack_says_so_rather_than_filling_the_gap():
    empty = a_pack(findings=[], counts={}, gaps=[], runs=[], coverage={}, time={},
                   vocabulary={"not_said": []})
    text = "\n".join(perspective.argument(empty, shipped()))
    assert "no gap is recorded in this pack" in text
    assert "no run is recorded in this pack" in text
    assert "no claims" in text


def test_no_perspective_writes_no_argument():
    assert perspective.argument(a_pack(), None) == []


def test_the_renderer_without_a_perspective_is_byte_identical():
    pack = a_pack()
    assert proof_pack.render(pack) == proof_pack.render(pack, None)
    assert "How this pack argues" not in proof_pack.render(pack)


def test_the_renderer_with_a_perspective_keeps_every_verdict_where_it_was():
    pack = a_pack()
    plain = proof_pack.render(pack)
    argued = proof_pack.render(pack, shipped())
    assert "How this pack argues" in argued
    verdict_rows = [line for line in plain.splitlines() if line.startswith("| 1 |")
                    or line.startswith("| 2 |")]
    assert verdict_rows, plain
    for row in verdict_rows:
        assert row in argued, row
    assert argued.count("**cannot_determine**") >= plain.count("**cannot_determine**")


# -- the seam --------------------------------------------------------------
def test_the_layer_imports_no_gate_and_is_imported_by_no_gate():
    """The structural half of the invariant: a gate that imported this could be moved.

    The behavioural half is tests/test_perspective_gate_equivalence.py, which runs the
    real panel with and without a perspective and compares the gate's answers.
    """
    source = open(os.path.join(BASE_DIR, "engine", "perspective.py"), encoding="utf-8").read()
    imports = re.findall(r"^\s*(?:from|import)\s+([\w\.]+)", source, re.M)
    forbidden = {"program_rules", "step_policy", "class_filter", "engagements", "scope",
                 "proof_pack", "runner", "security"}
    for name in imports:
        leaf = name.split(".")[-1]
        assert leaf not in forbidden, "engine/perspective.py imports %s" % name
    gates = ("program_rules.py", "step_policy.py", "class_filter.py", "engagements.py",
             "scope.py")
    for gate in gates:
        text = open(os.path.join(BASE_DIR, "engine", gate), encoding="utf-8").read()
        assert "perspective" not in text.replace("a perspective", ""), \
            "%s mentions the perspective layer" % gate


def test_the_functions_that_decide_a_verdict_never_see_a_perspective():
    """The pack writer takes a perspective; the parts that decide do not.

    `judge` computes a claim's verdict from its tags and `expected_verdict` re-derives
    it; `validate` says what the pack cannot say. None of the three may learn about a
    perspective, or the section would be able to argue with a verdict instead of
    stating it.
    """
    import inspect

    for function in (proof_pack.judge, proof_pack.expected_verdict, proof_pack.validate,
                     proof_pack.pack):
        source = inspect.getsource(function)
        assert "perspective" not in source, function.__name__
        assert "perspective" not in str(inspect.signature(function)), function.__name__
