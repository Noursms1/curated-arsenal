# -*- coding: utf-8 -*-
"""The money model: what a confirmed finding settles for, and what refuses it.

Every test here is one of the promises the record makes to the person reading it
later:

  * a finding is billable on evidence, not on a verdict word alone and never on
    someone's word at all;
  * the member who ran the scan is the member who submits, and a record that
    cannot show the two agreeing is refused;
  * the split route is open only on a program whose collaboration setting is
    known to enable it, and the invoice route never carries a percentage;
  * a field the record cannot fill is a refusal, never a default.

The last test is the one that keeps the module honest about what it is not: it
files nothing, so it cannot submit a report on anyone's behalf.
"""
from __future__ import annotations

import copy
import os

import pytest

from engine import settlement
from engine import verdict as verdict_model

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HASH = "a" * 64


def a_contract(**over):
    """A passing evidence contract: stored input, fired control, scope, provenance."""
    base = {
        "evidence": [{"location": "runs/scan-1/request.txt", "sha256": HASH}],
        "control": {"fired": True, "ref": "tests/test_settlement.py::test_confirm"},
        "context": {"asset": "in-scope.test", "method": "GET", "path": "/search"},
        "reproducibility": {
            "stored_request": {"path": "runs/scan-1/request.txt"},
            "sha256": HASH,
        },
        "scope": {"program": "test-program", "in_scope": True},
        "provenance": {"build": "curated-arsenal@e57907b", "source": "tool run"},
    }
    base.update(over)
    return base


def a_finding(**over):
    finding = {
        "id": "f_0123456789ab",
        "kind": "finding",
        "title": "Reflected marker in the search page",
        "severity": "medium",
        "confidence": "firm",
        "target": "in-scope.test",
        "evidence": [{"kind": "request", "label": "probe", "excerpt": "GET /search?q=1"}],
        "contract": a_contract(),
    }
    finding.update(over)
    return finding


def a_run(verdict="found", **over):
    run = {
        "scan_id": "scan-1",
        "program": "test-program",
        "tool_id": "reflected_marker",
        "tool_version": "1.0",
        "target": "in-scope.test",
        "status": "ok",
        "verdict": {
            "verdict": verdict,
            "billable": verdict in verdict_model.BILLABLE,
            "reason": ("found_with_pair" if verdict == "found"
                       else "no_finding_in_checked_scope"),
            "sentence": "Found: 1 finding, each carrying what produced it.",
            # The middle verdict is about a scope, and a record of it without the
            # scope is refused rather than read as a property of the target.
            "limits": ({"surface": "in-scope.test",
                        "check_class": verdict_model.CHECK_CLASS_TRAFFIC,
                        "at": "2026-12-22T10:00:00Z"}
                       if verdict == "no_finding_in_checked_scope" else None),
        },
        # A run states whether AI was used. A platform whose terms make the AI
        # record a condition cannot settle a run that says nothing at all, so the
        # record says the fact in one word rather than leaving it open.
        "ai": {"used": False, "when": None, "how": None, "validated_by": None,
               "attestation": None},
        "finding": a_finding(),
    }
    run.update(over)
    return run


def a_settlement(**over):
    args = {
        "platform": "hackerone",
        "ran_by": "nsmso",
        "submits": "nsmso",
        "tool_disclosed": True,
        "program_collaboration": settlement.COLLABORATION_ENABLED,
        "mode": settlement.BOUNTY_SPLIT,
        "ratio": 25,
        "report": "hackerone.com/reports/1234567",
        "collaborators": ["arsenal-account"],
        "collaborators_have_program_access": True,
        "at": "2026-12-22T03:00:00Z",
    }
    args.update(over)
    return settlement.settle(a_run(), **args)


# ------------------------------------------------------------- confirmation
def test_a_found_finding_with_a_contract_is_confirmed():
    answer = settlement.confirm(a_run())
    assert answer["confirmed"] is True
    assert answer["reason"] == "reproducible_evidence"
    assert answer["confidence"] == "firm"
    assert answer["missing"] == []


def test_a_run_that_reported_no_finding_in_its_scope_has_nothing_to_settle():
    answer = settlement.confirm(a_run(verdict="no_finding_in_checked_scope"))
    assert answer["confirmed"] is False
    assert answer["reason"] == "not_found"
    # The sentence carries the scope with the word, so a reader cannot take the
    # verdict as a statement about the target.
    assert "no_finding_in_checked_scope" in answer["sentence"]
    assert "in-scope.test" in answer["sentence"]
    # The verdict's own sentence is carried, not replaced by a second vocabulary.
    assert "carrying what produced it" in answer["sentence"]


def test_a_run_that_examined_nothing_is_not_billable():
    answer = settlement.confirm(a_run(verdict="not-checked"))
    assert answer["confirmed"] is False
    assert answer["reason"] == "not_found"


def test_a_finding_with_no_contract_is_not_confirmed():
    run = a_run()
    run["finding"] = a_finding(contract=None)
    answer = settlement.confirm(run)
    assert answer["confirmed"] is False
    assert answer["reason"] == "no_contract"


def test_a_contract_missing_reproducibility_is_not_confirmed():
    contract = a_contract()
    contract["reproducibility"] = {"stored_request": {"path": "runs/scan-1/request.txt"}}
    run = a_run()
    run["finding"] = a_finding(contract=contract)
    answer = settlement.confirm(run)
    assert answer["confirmed"] is False
    assert answer["reason"] == "contract_incomplete"
    assert answer["missing"] == ["reproducibility"]


def test_a_contract_whose_control_never_fired_is_not_confirmed():
    contract = a_contract()
    contract["control"] = {"fired": False, "ref": "tests/test_settlement.py::test_confirm"}
    run = a_run()
    run["finding"] = a_finding(contract=contract)
    answer = settlement.confirm(run)
    assert answer["confirmed"] is False
    assert "control" in answer["missing"]


def test_a_row_that_is_not_a_finding_is_not_read_as_one():
    """The container gate decides what a finding is, here as everywhere."""
    run = a_run()
    run["finding"] = a_finding(kind="diagnostic")
    run.pop("findings", None)
    run["finding"] = dict(run["finding"], kind="diagnostic")
    answer = settlement.confirm(run)
    assert answer["confirmed"] is False
    assert answer["reason"] == "no_finding"


def test_several_findings_and_none_named_is_a_refusal():
    run = a_run()
    run.pop("finding")
    run["findings"] = [a_finding(), a_finding(id="f_ffffffffffff", title="Second")]
    answer = settlement.confirm(run)
    assert answer["confirmed"] is False
    assert answer["reason"] == "finding_not_named"


def test_the_named_finding_is_the_one_confirmed():
    run = a_run()
    run.pop("finding")
    first = a_finding()
    second = a_finding(id="f_ffffffffffff", contract=None)
    run["findings"] = [first, second]
    assert settlement.confirm(run, first)["confirmed"] is True
    assert settlement.confirm(run, second)["reason"] == "no_contract"


def test_a_run_with_no_verdict_is_a_caller_defect_not_a_finding():
    run = a_run()
    run.pop("verdict")
    with pytest.raises(verdict_model.VerdictMissing):
        settlement.confirm(run)


# ------------------------------------------------------------ the two routes
def test_routes_are_two_and_name_the_fields_each_needs():
    routes = {route["mode"]: route for route in settlement.routes()}
    assert set(routes) == set(settlement.MODES)
    assert set(settlement.FIELDS) <= set(routes[settlement.SERVICE_INVOICE]["requires"])
    for field in settlement.ROUTE_FIELDS[settlement.BOUNTY_SPLIT]:
        assert field in routes[settlement.BOUNTY_SPLIT]["requires"]


def test_the_split_route_is_unavailable_while_collaboration_is_unknown():
    answer = settlement.available(settlement.COLLABORATION_UNKNOWN, "hackerone")
    open_modes = answer["available"]
    assert settlement.BOUNTY_SPLIT not in open_modes
    assert settlement.SERVICE_INVOICE in open_modes
    split = next(item for item in answer["routes"] if item["mode"] == settlement.BOUNTY_SPLIT)
    assert split["reason"] == "collaboration_unknown"


def test_both_routes_are_open_on_a_collaboration_enabled_program():
    answer = settlement.available(settlement.COLLABORATION_ENABLED, "hackerone")
    assert set(answer["available"]) == set(settlement.MODES)


# ------------------------------------------------------------ the settlement
def test_an_invoice_is_recorded_on_a_confirmed_finding():
    answer = a_settlement(mode=settlement.SERVICE_INVOICE, ratio=None, report=None)
    assert answer["ok"] is True, answer
    record = answer["record"]
    assert record["mode"] == settlement.SERVICE_INVOICE
    assert record["ratio_percent"] is None
    assert record["ran_by"] == record["submits"] == "nsmso"
    assert record["tool_disclosed"] is True
    assert record["finding"] == "f_0123456789ab"
    assert record["verdict"] == "found"


def test_a_split_is_recorded_with_the_agreed_percentage_and_the_report():
    answer = a_settlement()
    assert answer["ok"] is True, answer
    record = answer["record"]
    assert record["mode"] == settlement.BOUNTY_SPLIT
    assert record["ratio_percent"] == 25
    assert record["report"] == "hackerone.com/reports/1234567"
    assert record["program_collaboration"] == settlement.COLLABORATION_ENABLED


def test_a_split_on_a_program_whose_setting_is_unknown_is_refused():
    answer = a_settlement(program_collaboration=None)
    assert answer["ok"] is False
    assert answer["reason"] == "collaboration_unknown"
    assert answer["record"] is None


def test_a_split_on_a_program_that_disables_collaboration_is_refused():
    answer = a_settlement(program_collaboration=settlement.COLLABORATION_DISABLED)
    assert answer["ok"] is False
    assert answer["reason"] == "collaboration_disabled"


def test_a_split_with_no_ratio_is_refused():
    answer = a_settlement(ratio=None)
    assert answer["ok"] is False
    assert answer["reason"] == "ratio_missing"
    assert answer["field"] == "ratio"


def test_a_fraction_is_not_read_as_a_percentage():
    answer = a_settlement(ratio=0.25)
    assert answer["ok"] is False
    assert answer["reason"] == "ratio_invalid"


def test_a_percentage_outside_one_to_a_hundred_is_refused():
    assert a_settlement(ratio=0)["reason"] == "ratio_invalid"
    assert a_settlement(ratio=101)["reason"] == "ratio_invalid"


def test_a_split_without_the_customers_report_is_refused():
    answer = a_settlement(report=None)
    assert answer["ok"] is False
    assert answer["reason"] == "report_missing"
    assert answer["field"] == "report"


def test_an_invoice_never_carries_a_percentage():
    answer = a_settlement(mode=settlement.SERVICE_INVOICE, ratio=25)
    assert answer["ok"] is False
    assert answer["reason"] == "share_on_service_invoice"


def test_a_submitter_who_is_not_the_runner_is_refused():
    answer = a_settlement(submits="someone-else")
    assert answer["ok"] is False
    assert answer["reason"] == "submitter_is_not_runner"
    assert "reputation" in answer["sentence"]


def test_a_tool_that_is_not_disclosed_is_refused():
    answer = a_settlement(tool_disclosed=False)
    assert answer["ok"] is False
    assert answer["reason"] == "tool_not_disclosed"


def test_a_record_that_does_not_say_whether_the_tool_was_disclosed_is_refused():
    answer = a_settlement(tool_disclosed=None)
    assert answer["ok"] is False
    assert answer["reason"] == "missing_field"
    assert answer["field"] == "tool_disclosed"


def test_a_record_that_does_not_say_who_ran_it_is_refused():
    answer = a_settlement(ran_by=None)
    assert answer["ok"] is False
    assert answer["reason"] == "missing_field"
    assert answer["field"] == "ran_by"


def test_a_record_that_does_not_say_who_submits_is_refused():
    answer = a_settlement(submits="")
    assert answer["ok"] is False
    assert answer["reason"] == "missing_field"
    assert answer["field"] == "submits"


def test_an_unknown_route_is_refused():
    answer = a_settlement(mode="bounty_share")
    assert answer["ok"] is False
    assert answer["reason"] == "unknown_mode"


def test_an_unconfirmed_finding_cannot_be_settled():
    """The confirmation is asked here, not accepted from whoever calls it."""
    run = a_run(verdict="no_finding_in_checked_scope")
    answer = settlement.settle(run, ran_by="nsmso", submits="nsmso", tool_disclosed=True,
                               mode=settlement.SERVICE_INVOICE)
    assert answer["ok"] is False
    assert answer["reason"] == "finding_not_confirmed"
    assert answer["record"] is None
    assert answer["confirmation"]["reason"] == "not_found"


def test_every_refusal_is_in_the_closed_set():
    answers = [
        a_settlement(submits="someone-else"),
        a_settlement(ratio=None),
        a_settlement(mode="nonsense"),
        a_settlement(tool_disclosed=False),
    ]
    for answer in answers:
        assert answer["reason"] in settlement.REASONS, answer


def test_the_record_carries_no_key_and_no_secret():
    """A settlement record travels further than the run that produced it."""
    record = a_settlement()["record"]
    text = repr(record).lower()
    for word in ("api_key", "token", "secret", "password", "x-arsenal-key"):
        assert word not in text, word


def test_a_record_is_not_shared_with_the_run_it_reads():
    run = a_run()
    before = copy.deepcopy(run)
    settlement.settle(run, ran_by="nsmso", submits="nsmso", tool_disclosed=True,
                      mode=settlement.SERVICE_INVOICE)
    assert run == before


# ------------------------------------------------------- what this module is not
def test_the_module_files_nothing():
    """The member who ran the scan submits; a module that could send would be the defect."""
    import ast

    path = os.path.join(ROOT, "engine", "settlement.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
            imported.update(alias.name for alias in node.names)
    for name in imported:
        assert "hackerone" not in name.lower(), name
        assert "submit" not in name.lower(), name
    assert not [name for name in dir(settlement) if "submit" in name.lower()
                or "send" in name.lower()]


# ------------------------------------------------------ the platform's own rule
def test_a_split_on_intigriti_takes_a_fractional_weight():
    """Intigriti splits by weight, and a weight may be fractional."""
    answer = a_settlement(platform="intigriti", ratio=12.5,
                          report="app.intigriti.com/submission/abc")
    assert answer["ok"] is True, answer
    record = answer["record"]
    assert record["platform"] == "intigriti"
    assert record["ratio_percent"] == 12.5
    assert record["ratio_rule"]["unit"] == "weight"
    assert record["ratio_rule"]["fractional_allowed"] is True
    assert record["ratio_rule"]["maximum_collaborators"] == 9


def test_a_fraction_is_refused_where_the_platform_splits_by_whole_percent():
    answer = a_settlement(ratio=12.5)
    assert answer["ok"] is False
    assert answer["reason"] == "ratio_invalid"
    assert "whole numbers only" in answer["sentence"]


def test_a_share_below_the_platform_floor_is_refused_on_either_platform():
    assert a_settlement(platform="intigriti", ratio=0.5)["reason"] == "ratio_invalid"
    assert a_settlement(platform="hackerone", ratio=0)["reason"] == "ratio_invalid"


def test_more_collaborators_than_the_platform_allows_is_refused():
    answer = a_settlement(platform="intigriti", ratio=10,
                          collaborators=["c%d" % index for index in range(10)])
    assert answer["ok"] is False
    assert answer["reason"] == "too_many_collaborators"
    assert answer["field"] == "collaborators"


def test_a_collaborator_whose_program_access_is_not_stated_is_refused():
    answer = a_settlement(platform="intigriti", ratio=10,
                          collaborators_have_program_access=None)
    assert answer["ok"] is False
    assert answer["reason"] == "collaborator_access_unverified"


def test_a_settlement_on_an_unknown_platform_is_refused():
    for platform in (None, "", "bugcrowd"):
        answer = a_settlement(platform=platform)
        assert answer["ok"] is False, platform
        assert answer["reason"] == "platform_unknown"


def test_a_platform_with_no_usable_split_closes_the_route():
    answer = settlement.available(settlement.COLLABORATION_ENABLED, "bugcrowd")
    assert settlement.BOUNTY_SPLIT not in answer["available"]
    assert settlement.SERVICE_INVOICE in answer["available"]


# --------------------------------------------------- the AI record, as a condition
def a_full_ai_record(**over):
    block = {
        "used": True,
        "when": "2026-12-22T09:10:00Z",
        "how": "the model proposed payload variants; each was sent and read by hand",
        "validated_by": "nour",
        "attestation": {"by": "nour", "directly_discovered": True,
                        "tested": True, "understood": True},
    }
    block.update(over)
    return block


def test_a_run_that_says_nothing_about_ai_cannot_settle_on_intigriti():
    run = a_run()
    run.pop("ai")
    answer = settlement.settle(run, platform="intigriti", ran_by="nsmso", submits="nsmso",
                               tool_disclosed=True, mode=settlement.SERVICE_INVOICE)
    assert answer["ok"] is False
    assert answer["reason"] == "ai_record_missing"
    assert answer["field"] == "ai"


def test_the_disclosure_and_the_attestation_are_both_required_on_intigriti():
    run = a_run(ai={"used": True, "when": None, "how": None, "validated_by": None,
                    "attestation": None})
    answer = settlement.settle(run, platform="intigriti", ran_by="nsmso", submits="nsmso",
                               tool_disclosed=True, mode=settlement.SERVICE_INVOICE)
    assert answer["ok"] is False
    assert answer["reason"] == "ai_record_incomplete"
    assert set(answer["missing"]) == {"ai_use_recorded", "researcher_attestation"}
    assert "directly discovered, tested, and understood" in answer["sentence"]


def test_a_record_that_answers_the_conditions_settles_on_intigriti():
    run = a_run(ai=a_full_ai_record())
    answer = settlement.settle(run, platform="intigriti", ran_by="nsmso", submits="nsmso",
                               tool_disclosed=True, mode=settlement.SERVICE_INVOICE)
    assert answer["ok"] is True, answer
    assert answer["record"]["ai"]["attestation"]["tested"] is True
    assert answer["record"]["platform"] == "intigriti"


def test_a_run_that_states_no_ai_was_used_answers_the_condition():
    answer = settlement.settle(a_run(), platform="intigriti", ran_by="nsmso", submits="nsmso",
                               tool_disclosed=True, mode=settlement.SERVICE_INVOICE)
    assert answer["ok"] is True, answer


def test_hackerone_requires_the_human_validation_and_not_the_disclosure():
    run = a_run(ai={"used": True, "when": None, "how": None, "validated_by": None,
                    "attestation": None})
    answer = settlement.settle(run, platform="hackerone", ran_by="nsmso", submits="nsmso",
                               tool_disclosed=True, mode=settlement.SERVICE_INVOICE)
    assert answer["ok"] is False
    assert answer["reason"] == "ai_record_incomplete"
    assert answer["missing"] == ["human_validation"]
    validated = a_run(ai={"used": True, "when": None, "how": None, "validated_by": "nour",
                          "attestation": None})
    assert settlement.settle(validated, platform="hackerone", ran_by="nsmso", submits="nsmso",
                             tool_disclosed=True,
                             mode=settlement.SERVICE_INVOICE)["ok"] is True


def test_an_invoice_says_what_the_platform_says_about_paying_a_third_party():
    answer = a_settlement(platform="intigriti", mode=settlement.SERVICE_INVOICE,
                          ratio=None, report=None)
    assert answer["ok"] is True, answer
    terms = answer["record"]["third_party_payment"]
    assert terms["state"] == "not_addressed"
    assert "neither permit nor forbid" in answer["sentence"]
    # The report stays with the member: an invoice record carries none of it.
    assert answer["record"]["report"] is None


def test_an_invoice_is_refused_a_percentage_on_intigriti_too():
    answer = a_settlement(platform="intigriti", mode=settlement.SERVICE_INVOICE, ratio=10)
    assert answer["ok"] is False
    assert answer["reason"] == "share_on_service_invoice"
