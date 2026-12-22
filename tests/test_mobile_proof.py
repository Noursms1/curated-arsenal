# -*- coding: utf-8 -*-
"""The proof stage's four bounds, each one tested by the run it has to refuse.

The program these bounds are built for excludes reports generated *solely* by
automated scanners or tools without manual validation, clear reproduction steps
and demonstrated security impact, and the exclusions around that sentence close a
rooted device, runtime manipulation in a modified environment, and an impact that
needs the victim to install an application. A refusal that is only a paragraph in
a document is not a bound, so each of the four classes is driven here by the run
that has to be refused, and each refusal is read for three things: the code, the
sentence, and the program's own words it rests on.

The control matters as much as the refusals. A finding that declares a clean
environment, no victim install, a boundary with its evidence and a full human
chain must be admitted, or every test above would pass on a module that refuses
everything. That admitted case is the first test in the file.

Nothing here touches a device: the records are the shapes engine/mobile_proof.py
reads, and the quotes are the ones config/mobile_stages.json carries for
Capital.com, read from the file rather than copied into this test.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import mobile_proof as proof  # noqa: E402
from engine import mobile_route, verdict  # noqa: E402


CLEAN_ENVIRONMENT = {
    "root": False,
    "build": "store",
    "instrumentation": "none",
    "runtime_modification": False,
    "device": "emulator",
}

HUMAN = {
    "chose_path": "Nour picked the provider component from the ranked survey",
    "hypothesis": "the provider answers an unprivileged caller with rows the app "
                  "treats as its own",
    "ran_proof": "one query at the bare authority from the harness app",
    "reproduced": "the same query returned the same populated columns twice, offline",
    "impact": "an app with no permissions reads the account email the target stores",
}

PAIR = {
    "request": "am start -n com.capital.trading/.Export --es pct_marker PCTMARK-01",
    "response": "cursor: 3 columns, email populated",
}


def finding(**overrides):
    """A finding that passes every bound, with one thing changed per test."""
    record = {
        "component": "com.capital.trading/.Export",
        "evidence_class": "sensitive_data_leak",
        "method": "harness",
        "environment": dict(CLEAN_ENVIRONMENT),
        "victim_install": "none",
        "boundary": {"kind": "sensitive_data", "evidence": "cursor column email populated"},
        "human": dict(HUMAN),
        "proof": {"pair": dict(PAIR), "impact": "the email column came back populated"},
    }
    record.update(overrides)
    return record


def codes(result):
    return [refusal["code"] for refusal in result["refusals"]]


def only(result):
    assert len(result["refusals"]) == 1, codes(result)
    return result["refusals"][0]


# ---------------------------------------------------------------------------
# The control: a clean finding is admitted
# ---------------------------------------------------------------------------
def test_a_clean_finding_is_proven_and_the_verdict_layer_says_found():
    result = proof.judge("capitalcom", finding())
    assert result["state"] == proof.PROVEN, result["sentence"]
    assert result["refusals"] == []
    assert result["verdict"]["verdict"] == verdict.FOUND
    assert result["verdict"]["billable"] is True
    assert result["verdict"]["reason"] == "found_with_pair"


def test_the_admitted_finding_still_carries_the_interpretation_it_rests_on():
    # A harness app that asks for no permission is a stronger argument than a
    # malicious one, and it is still our reading of the program's sentence. It
    # travels as an interpretation, so it is never quoted back as the program's.
    result = proof.judge("capitalcom", finding())
    assert result["interpretations"], "the harness path has to carry its reading"
    interpretation = result["interpretations"][0]
    assert interpretation["not_a_policy_quote"] is True
    assert "harness" in interpretation["what"]


# ---------------------------------------------------------------------------
# 1. environment_modified
# ---------------------------------------------------------------------------
def test_root_is_refused_and_the_sentence_names_it():
    result = proof.judge("capitalcom", finding(
        environment=dict(CLEAN_ENVIRONMENT, root=True)))
    assert codes(result) == [proof.ENVIRONMENT_MODIFIED]
    refusal = only(result)
    assert "root" in refusal["sentence"]
    assert refusal["quote"] == "Attacks that only work on jailbroken or rooted devices"
    assert refusal["section"] == "Issues Requiring Unrealistic or Compromised Environments"


def test_a_repackaged_build_is_refused():
    result = proof.judge("capitalcom", finding(
        environment=dict(CLEAN_ENVIRONMENT, build="repackaged")))
    refusal = only(result)
    assert refusal["code"] == proof.ENVIRONMENT_MODIFIED
    assert "repackaged build" in refusal["sentence"]


def test_frida_inside_the_app_is_refused():
    result = proof.judge("capitalcom", finding(
        environment=dict(CLEAN_ENVIRONMENT, instrumentation="frida")))
    refusal = only(result)
    assert refusal["code"] == proof.ENVIRONMENT_MODIFIED
    assert "frida instrumentation" in refusal["sentence"]
    assert refusal["quote"] == "Runtime manipulation in modified environments"


def test_a_runtime_modification_is_refused():
    result = proof.judge("capitalcom", finding(
        environment=dict(CLEAN_ENVIRONMENT, runtime_modification=True)))
    assert "a runtime modification of the target" in only(result)["sentence"]


def test_an_emulator_is_recorded_as_an_unmodified_runtime_and_not_as_permission():
    result = proof.judge("capitalcom", finding())
    environment = next(bound for bound in result["bounds"] if bound["id"] == "environment")
    assert environment["state"] == mobile_route.OPEN
    assert environment["evidence"]["recorded_as"] == (
        "an unmodified runtime environment for the app")
    assert environment["evidence"]["not_a_permission"] is True
    assert "not a permission" in (environment["note"] or "")
    # And nothing in the program's own words was read as an emulator clause.
    quoted = " ".join(quote["quote"] for quote in result["policy_context"]["quotes"])
    assert "emulator" not in quoted.lower()


# ---------------------------------------------------------------------------
# 2. requires_victim_install
# ---------------------------------------------------------------------------
def test_a_victim_install_is_refused():
    result = proof.judge("capitalcom", finding(victim_install="harness"))
    refusal = only(result)
    assert refusal["code"] == proof.REQUIRES_VICTIM_INSTALL
    assert "installs the harness" in refusal["sentence"]
    assert refusal["quote"] == "Installing malicious applications or extensions"
    assert refusal["section"] == "Issues Requiring Unrealistic or Compromised Environments"


def test_another_app_the_victim_would_not_have_is_refused():
    result = proof.judge("capitalcom", finding(victim_install="third_party_app"))
    refusal = only(result)
    assert refusal["code"] == proof.REQUIRES_VICTIM_INSTALL
    assert "another app they would not realistically have" in refusal["sentence"]


# ---------------------------------------------------------------------------
# 3. access_without_boundary
# ---------------------------------------------------------------------------
def test_reachability_alone_is_refused():
    result = proof.judge("capitalcom", finding(boundary="none"))
    refusal = only(result)
    assert refusal["code"] == proof.ACCESS_WITHOUT_BOUNDARY
    assert "reachability alone is not a finding" in refusal["sentence"]
    assert refusal["quote"].startswith("Clipboard or pasteboard leakage")
    assert refusal["section"] == "Mobile-Specific Exclusions"


def test_a_boundary_named_without_evidence_cannot_be_determined():
    result = proof.judge("capitalcom", finding(boundary={"kind": "sensitive_data"}))
    assert result["refusals"] == []
    assert result["state"] == proof.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == proof.UNDECLARED
    assert any(item["bound"] == "boundary" for item in result["missing"])


def test_a_boundary_the_tool_does_not_know_is_not_a_boundary_crossed():
    result = proof.judge("capitalcom", finding(
        boundary={"kind": "looks_interesting", "evidence": "it answered"}))
    assert result["refusals"] == []
    assert result["state"] == proof.CANNOT_DETERMINE


# ---------------------------------------------------------------------------
# 4. human_decision_missing
# ---------------------------------------------------------------------------
def test_a_run_with_no_human_chain_is_refused_and_lists_what_is_missing():
    result = proof.judge("capitalcom", finding(human=None))
    refusal = only(result)
    assert refusal["code"] == proof.HUMAN_DECISION_MISSING
    assert "who chose this path" in refusal["sentence"]
    assert "the impact, explained" in refusal["sentence"]
    assert refusal["quote"] == (
        "Reports generated solely by automated vulnerability scanners or tools "
        "without manual validation, clear reproduction steps, and demonstrated "
        "security impact")
    assert refusal["section"] == "Issues Without Demonstrable Security Impact"
    assert refusal["evidence"]["missing"] == list(proof.HUMAN_CHAIN)


def test_a_partial_human_chain_is_refused_for_the_part_that_is_missing():
    human = dict(HUMAN)
    human["reproduced"] = "   "
    refusal = only(proof.judge("capitalcom", finding(human=human)))
    assert refusal["code"] == proof.HUMAN_DECISION_MISSING
    assert refusal["evidence"]["missing"] == ["reproduced"]
    assert "how it was reproduced" in refusal["sentence"]


# ---------------------------------------------------------------------------
# The verdict: three answers, one vocabulary
# ---------------------------------------------------------------------------
def test_every_refusal_is_not_checked_never_billable_and_never_clean():
    runs = {
        proof.ENVIRONMENT_MODIFIED: finding(
            environment=dict(CLEAN_ENVIRONMENT, root=True)),
        proof.REQUIRES_VICTIM_INSTALL: finding(victim_install="harness"),
        proof.ACCESS_WITHOUT_BOUNDARY: finding(boundary="none"),
        proof.HUMAN_DECISION_MISSING: finding(human={}),
    }
    for code, record in runs.items():
        result = proof.judge("capitalcom", record)
        decision = result["verdict"]
        assert decision["verdict"] == verdict.NOT_CHECKED, code
        assert decision["billable"] is False, code
        assert decision["reason"] == code, code
        assert decision["sentence"].startswith("Refused:"), code
        # The verdict a record may be written with is the layer's own word.
        assert verdict.require(decision) == verdict.NOT_CHECKED


def test_an_undeclared_bound_is_not_a_bound_that_passed():
    result = proof.judge("capitalcom", finding(environment=None))
    assert result["refusals"] == []
    assert result["state"] == proof.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == proof.UNDECLARED
    assert result["verdict"]["billable"] is False
    assert any(item["bound"] == "environment" for item in result["missing"])


def test_a_proof_with_no_pair_or_impact_is_not_a_finding():
    result = proof.judge("capitalcom", finding(proof={"pair": dict(PAIR)}))
    assert result["state"] == proof.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == proof.INCOMPLETE
    assert result["verdict"]["verdict"] == verdict.NOT_CHECKED


def test_a_broken_run_is_not_a_clean_result():
    result = proof.judge("capitalcom", finding(),
                         run={"refusal": {"class": "network_not_cut",
                                          "detail": "egress still worked"}})
    assert result["state"] == proof.BROKEN
    assert result["verdict"]["reason"] == proof.CHECK_BROKEN
    assert result["verdict"]["verdict"] == verdict.NOT_CHECKED
    assert "network_not_cut" in result["verdict"]["sentence"]


def test_a_crash_stops_the_proof_as_a_closed_class():
    result = proof.judge("capitalcom", finding(),
                         run={"stopped_on_crash": "com.capital.trading/.Push",
                              "class_closed": "crash_only"})
    assert result["state"] == proof.BROKEN
    assert result["verdict"]["reason"] == proof.CHECK_BROKEN


def test_a_program_with_no_record_cannot_be_determined():
    result = proof.judge("nobody-has-read-this-policy", finding())
    assert result["state"] == proof.CANNOT_DETERMINE
    assert result["verdict"]["reason"] == proof.UNRECORDED
    assert result["policy_context"]["quotes"] == []
    assert result["policy_context"]["silence"]


# ---------------------------------------------------------------------------
# The policy a finding carries
# ---------------------------------------------------------------------------
def test_every_finding_carries_the_programs_policy_quoted():
    context = proof.judge("capitalcom", finding())["policy_context"]
    assert context["program"] == "capitalcom"
    assert context["source"].startswith("https://app.intigriti.com/")
    assert context["produce"]["state"] == "bounded"
    assert context["produce"]["section"] == "Issues Without Demonstrable Security Impact"
    kinds = {quote["kind"] for quote in context["quotes"]}
    assert {"result", "environment", "interaction", "mobile_class"} <= kinds
    for quote in context["quotes"]:
        assert quote["quote"] and quote["section"], quote


def test_the_silence_about_the_stage_is_recorded_as_silence():
    context = proof.judge("capitalcom", finding())["policy_context"]
    silence = " ".join(context["silence"]).lower()
    assert "never says dynamic testing" in silence
    assert "never says dynamic testing of the android app is permitted" in silence


def test_the_four_codes_are_the_vocabulary_and_the_verdict_layer_knows_them():
    assert proof.REFUSALS == (
        "environment_modified", "requires_victim_install",
        "access_without_boundary", "human_decision_missing")
    for code in proof.REFUSALS:
        assert code in verdict.REASONS, code
    for reason in (proof.UNDECLARED, proof.INCOMPLETE, proof.UNRECORDED, proof.CHECK_BROKEN):
        assert reason in verdict.REASONS, reason


# ---------------------------------------------------------------------------
# The existing refusals are not weakened by the new ones
# ---------------------------------------------------------------------------
def test_the_route_still_refuses_what_it_refused():
    lead = {"stage": "produce", "evidence_class": "sensitive_data_leak",
            "method": "harness", "repack": False}
    closed = mobile_route.resolve("gojek", dict(lead))
    assert closed["verdict"] == "closes"
    assert closed["stop"]["refusal"] == mobile_route.PROGRAM_CLOSED

    instrumented = mobile_route.resolve(
        "grab", dict(lead, method="instrumentation"),
        observations={"environment": {
            "state": "stays_alive",
            "source": {"run": "https://example.invalid/actions/runs/1",
                       "commit": "abcdef0", "probe": "scripts/probe.sh"}}})
    assert instrumented["stop"]["refusal"] == mobile_route.INSTRUMENTATION_CLOSED


def test_the_two_vocabularies_do_not_collide():
    # One code means one thing: the route's gates and the proof's bounds share no
    # word, so a reader who sees a code knows which decision produced it.
    assert set(mobile_route.REFUSALS) & set(proof.REFUSALS) == set()


def test_the_render_names_each_refusal_and_its_quote():
    rendered = proof.render(proof.judge("capitalcom", finding(
        boundary="none", human={})))
    assert "`access_without_boundary`" in rendered
    assert "`human_decision_missing`" in rendered
    assert "Mobile-Specific Exclusions" in rendered
    assert "Verdict: `not-checked`" in rendered
