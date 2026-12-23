# -*- coding: utf-8 -*-
"""The ineligible-class filter: four cases, and an override that is not a whitelist."""
from __future__ import annotations

from engine import class_filter

REJECTED = [
    {"class": "missing_security_header", "row": 4,
     "quote": "Missing security headers without a demonstrated impact are not eligible."},
    {"class": "open_redirect", "row": 7,
     "quote": "Open redirects on their own are not eligible."},
]

DECLARED = {
    "tools": {
        "header_scanner": {"output_classes": ["missing_security_header"]},
        "mixed_scanner": {"output_classes": ["missing_security_header", "exposed_file"]},
        "brute_forcer": {"output_classes": ["exposed_file"], "action": "brute_force"},
        "clean_scanner": {"output_classes": ["exposed_file"]},
        "strange_scanner": {"output_classes": ["not_a_known_class"]},
        "empty_declaration": {"output_classes": []},
    },
    "prohibited_actions": ["brute_force", "account_creation"],
}

GOOD_OVERRIDE = {
    "class": "missing_security_header",
    "presumed_impact": "a clickjackable payout action on the merchant console",
    "asset": "merchant.grab.example",
    "evidence_required": "the action performed inside a frame with the payout confirmed",
    "scope": {"run_id": "run-1", "tool_id": "header_scanner", "asset": "merchant.grab.example"},
    "expires_with_run": True,
    "class_row": 4,
}


def test_case_1_a_tool_whose_only_output_is_rejected_is_filtered_with_its_quote():
    decision = class_filter.decide("header_scanner", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.FILTERED
    assert "Missing security headers" in decision["quote"]


def test_case_2_mixed_output_passes_and_the_rejected_part_is_suppressed_and_recorded():
    decision = class_filter.decide("mixed_scanner", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.PARTIAL
    assert decision["suppressed"] == ["missing_security_header"]
    assert "exposed_file" in decision["classes"]


def test_case_3_an_unmapped_class_waits_for_a_decision_rather_than_passing():
    unknown = class_filter.decide("strange_scanner", REJECTED, DECLARED)
    assert unknown["decision"] == class_filter.NEEDS_DECISION
    assert "not_a_known_class" in unknown["reason"]

    undeclared = class_filter.decide("nobody_declared_me", REJECTED, DECLARED)
    assert undeclared["decision"] == class_filter.NEEDS_DECISION
    assert "no output classes are declared" in undeclared["reason"]

    empty = class_filter.decide("empty_declaration", REJECTED, DECLARED)
    assert empty["decision"] == class_filter.NEEDS_DECISION


def test_case_4_a_prohibited_action_is_filtered_even_with_a_clean_output_class():
    decision = class_filter.decide("brute_forcer", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.FILTERED
    assert "brute_force" in decision["reason"]


def test_a_clean_tool_passes_with_no_quote():
    decision = class_filter.decide("clean_scanner", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.PASSES
    assert decision["quote"] is None


def test_an_override_with_every_field_passes_the_class_it_names():
    decision = class_filter.decide("header_scanner", REJECTED, DECLARED, override=GOOD_OVERRIDE)
    assert decision["decision"] == class_filter.PASSES
    assert decision["override"]["ok"] is True
    assert decision["override"]["class_row"] == 4


def test_an_override_missing_a_field_is_refused():
    for field in ("presumed_impact", "asset", "evidence_required", "class_row"):
        broken = dict(GOOD_OVERRIDE)
        broken.pop(field)
        honoured = class_filter.check_override(broken, "header_scanner", "missing_security_header")
        assert not honoured["ok"], field
        assert any(field in problem for problem in honoured["problems"]), field


def test_an_override_that_does_not_expire_is_a_whitelist_and_is_refused():
    broken = dict(GOOD_OVERRIDE, expires_with_run=False)
    honoured = class_filter.check_override(broken, "header_scanner", "missing_security_header")
    assert not honoured["ok"]
    assert any("whitelist" in problem for problem in honoured["problems"])


def test_an_override_for_another_tool_or_class_is_refused():
    other_tool = dict(GOOD_OVERRIDE, scope=dict(GOOD_OVERRIDE["scope"], tool_id="clean_scanner"))
    assert not class_filter.check_override(other_tool, "header_scanner",
                                           "missing_security_header")["ok"]
    other_class = dict(GOOD_OVERRIDE, **{"class": "open_redirect"})
    assert not class_filter.check_override(other_class, "header_scanner",
                                           "missing_security_header")["ok"]


def test_a_refused_override_does_not_silently_pass_the_run():
    decision = class_filter.decide("header_scanner", REJECTED, DECLARED,
                                   override={"class": "missing_security_header"})
    assert decision["decision"] == class_filter.FILTERED
    assert decision["override"]["ok"] is False


def test_every_declaration_names_a_known_class_or_no_finding_at_all():
    """The file grows; its shape is the invariant, not the count.

    Until 2026-12-23 this test asserted the exact set of twelve ids, so that a
    declaration could not arrive without someone saying here what answered for
    it. The set is now a product decision that grows in batches - the observation
    loop's seven rows, the inventory tools that produce no finding, and the APK
    and hunt rows that came before - so the exact set is the wrong thing to pin.
    What must hold for every row, whatever the count, is the shape:

    * an action, and a `why` that says what the row answers for and what it does
      not claim;
    * either classes from `engine/class_library.py`, or `emits_no_findings` - and
      never both, because a row that says both has not decided what it produces;
    * a tool id the catalogue carries, or one of the two manual tools the hunt
      path registers by hand before the catalogue learned about them.

    A class the library does not know is still the sharpest failure this test
    can catch: `decide` refuses it, but a made-up class that happened to match a
    profile row would read as a pass it never earned.
    """
    import json
    import os

    declarations = class_filter.load_declarations()
    known = set(class_filter.declared_classes())
    assert known, "the class library is unreadable, so nothing below can be checked"

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    catalogue = {tool["id"] for tool in
                 json.load(open(os.path.join(root, "data", "tools.json")))["tools"]}
    registered_by_hand = {"manual_get_under_guard", "manual_get_waypoint_edge_check"}

    assert "brute_force" in declarations["prohibited_actions"]
    assert len(declarations["tools"]) > 12, (
        "the batch that answered for the observation loop and the inventory tools is gone")

    for tool_id, row in sorted(declarations["tools"].items()):
        assert tool_id in catalogue or tool_id in registered_by_hand, (
            "%r is declared and no tool by that id exists" % tool_id)
        assert set(row) <= {"action", "output_classes", "emits_no_findings", "why"}, (
            "%r carries a key the filter does not read: %s" % (tool_id, sorted(row)))
        assert str(row.get("action") or "").strip(), "%r declares no action" % tool_id
        assert str(row.get("why") or "").strip(), (
            "%r does not say what it answers for" % tool_id)
        classes = row.get("output_classes") or []
        if row.get("emits_no_findings") is True:
            assert not classes, (
                "%r both names classes and declares that it emits none" % tool_id)
            continue
        assert classes, "%r names no output classes" % tool_id
        assert set(classes) <= known, (
            "%r names a class the library does not know: %s"
            % (tool_id, sorted(set(classes) - known)))

    # The rows that were answered for by hand keep their own reasons, and a
    # change to them should be a visible edit rather than a silent one.
    header_row = declarations["tools"]["http_security_header_scanner"]
    assert header_row["action"] == "read"
    assert set(header_row["output_classes"]) <= known
    package_row = declarations["tools"]["apk_surface"]
    assert package_row["action"] == "local_file_read"
    assert set(package_row["output_classes"]) <= known
