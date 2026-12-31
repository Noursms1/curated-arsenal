# -*- coding: utf-8 -*-
"""The route resolver, checked against the records it reads.

The point of these tests is the verdict: a closed program stops before any stage
is considered, a bounded stage runs with its ceiling attached, an unknown gate
blocks and names the test that settles it, and a program whose gates all open
returns an open path. A resolver that quietly read an unknown gate as open would
pass none of the last two.

The fixtures are the real records in config/mobile_stages.json wherever a real
program carries the case: Gojek is closed to submissions with a permitted produce
stage, PayPal's produce stage is bounded, and Grab's record closes the crash,
runtime work and a repack. One program is written here from scratch, because no
record in the repository has every gate open.
"""

from __future__ import annotations

import copy
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))

import apk_provenance  # noqa: E402
from engine import mobile_route  # noqa: E402


# Every gate open, so the resolver has a case where nothing stops.
OPEN_POLICY = {
    "version": 1,
    "programs": {
        "openprogram": {
            "checked": "2026-12-22",
            "basis_strength": "explicit",
            "accepting_submissions": True,
            "source": "https://hackerone.com/openprogram",
            "stages": {
                "discover": {"state": "not_governed"},
                "unpack": {"state": "offline"},
                "analyse": {"state": "offline"},
                "produce": {
                    "state": "permitted",
                    "quote": "Testing our Android app for data exposure is in scope.",
                    "section": "Scope",
                },
            },
            "mobile_classes": {"state": "open", "quote": None},
        }
    },
}

OPEN_LEAD = {
    "stage": "produce",
    "evidence_class": "sensitive_data_leak",
    "method": "harness",
    "repack": False,
    "reporter_signal": 3.0,
}

OPEN_OBSERVATIONS = {"environment": {
    "state": "stays_alive",
    "note": "launched and stayed up",
    "source": {"run": "https://example.invalid/actions/runs/1", "commit": "abcdef0",
               "probe": "scripts/probe.sh"},
}}
OPEN_INTEL = {"subject_to_signal_requirement": False, "signal_requirement": None}

LEAD = {
    "stage": "produce",
    "evidence_class": "sensitive_data_leak",
    "method": "harness",
    "repack": False,
}


def gate(result, gid):
    for entry in result["gates"]:
        if entry["id"] == gid:
            return entry
    raise AssertionError("no gate %r in the route" % gid)


def test_a_closed_program_stops_at_the_first_gate_before_any_stage_is_considered():
    result = mobile_route.resolve("gojek", dict(LEAD))

    assert result["verdict"] == "closes"
    assert result["stop"]["gate"] == 1
    assert result["stop"]["id"] == "accepting_submissions"
    assert result["stop"]["refusal"] == "program_not_accepting_submissions"
    assert "not accepting submissions" in gate(result, "accepting_submissions")["quote"]

    # The stage is never judged: the gate after the stop is unreached and carries
    # no state at all, rather than a state this run did not read.
    assert gate(result, "stage")["reached"] is False
    assert gate(result, "stage")["state"] is None
    assert gate(result, "stage")["source"] is None
    assert all(entry["reached"] is False for entry in result["gates"][1:])


def test_a_bounded_stage_does_not_stop_the_path_and_carries_its_constraints_forward():
    result = mobile_route.resolve(
        "paypal", dict(LEAD),
        observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL,
    )

    assert result["verdict"] == "open", result["why"]
    assert result["stop"] is None
    assert gate(result, "stage")["state"] == "bounded"
    assert gate(result, "stage")["quote"].startswith("As part of your research, do not modify")

    carried = {entry["id"]: entry["constraints"] for entry in result["constraints"]}
    assert "stage" in carried
    quotes = [q["quote"] for q in carried["stage"]["policy_quotes"]]
    assert any("do not modify any files or data" in q for q in quotes)
    assert any("rooted, jailbroken, or otherwise modified device" in q for q in quotes)
    # The record's own constraint says it is ours rather than the program's words.
    ours = [c for c in carried["stage"]["record_constraints"] if c.get("not_a_policy_quote")]
    assert ours and "unmodified device" in ours[0]["constraint"]


def test_an_unknown_gate_blocks_the_path_and_names_the_test_that_settles_it():
    # PayPal's record permits the path but nothing has launched the app, so the
    # environment gate is unknown and names the test that settles it.
    result = mobile_route.resolve("paypal", dict(LEAD))

    assert result["verdict"] == "blocked"
    assert result["stop"]["gate"] == 4
    assert result["stop"]["id"] == "environment"
    assert "emulator" in result["stop"]["settles"]
    assert "logcat" in result["stop"]["settles"]
    assert gate(result, "environment")["state"] == "unknown"
    assert gate(result, "evidence_class")["reached"] is False


def test_an_unrecorded_signal_requirement_blocks_at_the_last_gate():
    result = mobile_route.resolve("grab", dict(LEAD), observations=OPEN_OBSERVATIONS)

    assert result["verdict"] == "blocked"
    assert result["stop"]["gate"] == 8
    assert result["stop"]["id"] == "signal"
    assert "HackerOne API" in result["stop"]["settles"]
    assert "Signal" in result["stop"]["settles"]


def test_a_program_with_every_gate_open_returns_an_open_path_with_no_stops():
    result = mobile_route.resolve(
        "openprogram", dict(OPEN_LEAD),
        policy=OPEN_POLICY, observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL,
    )

    assert result["verdict"] == "open", result["why"]
    assert result["stop"] is None
    assert result["constraints"] == []
    assert [entry["state"] for entry in result["gates"]] == ["open"] * 8
    assert all(entry["reached"] for entry in result["gates"])


def test_the_crash_alone_is_closed_where_the_leak_is_admitted():
    lead = dict(LEAD, evidence_class="crash")
    result = mobile_route.resolve("grab", lead, observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL)

    assert result["verdict"] == "closes"
    assert result["stop"]["gate"] == 5
    assert result["stop"]["refusal"] == "evidence_class_closed"
    assert "Crashes due to malformed Intents" in gate(result, "evidence_class")["quote"]


def test_runtime_instrumentation_is_closed_on_a_program_that_names_frida():
    lead = dict(LEAD, method="instrumentation")
    result = mobile_route.resolve("grab", lead, observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL)

    assert result["verdict"] == "closes"
    assert result["stop"]["gate"] == 6
    assert result["stop"]["refusal"] == "instrumentation_closed"
    assert "Frida" in gate(result, "instrumentation")["quote"]


def test_a_repack_is_closed_by_the_policys_clause_or_by_the_records_own_constraint():
    # Gojek closes a modified APK in the policy's words. Flipping the program open
    # to submissions is the fixture's doing, so the repack gate is the one that answers.
    open_gojek = copy.deepcopy(mobile_route.load_policy())
    open_gojek["programs"]["gojek"]["accepting_submissions"] = True

    result = mobile_route.resolve(
        "gojek", dict(LEAD, repack=True),
        policy=open_gojek, observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL,
    )
    assert result["verdict"] == "closes"
    assert result["stop"]["gate"] == 7
    assert result["stop"]["refusal"] == "repack_forbidden"
    assert "modified APK/IPA through an unofficial system" in gate(result, "repackaging")["quote"]

    # Grab's policy names no such clause; the closure there is the record's own
    # constraint, and it says so rather than reading as the program's words.
    result = mobile_route.resolve(
        "grab", dict(LEAD, repack=True),
        observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL,
    )
    assert result["stop"]["gate"] == 7
    assert gate(result, "repackaging")["source_kind"] == "record"
    assert gate(result, "repackaging")["evidence"]["not_a_policy_quote"] is True


def test_a_signal_below_the_requirement_leaves_the_path_open_and_marks_the_outcome_trial():
    intel = {"subject_to_signal_requirement": True, "signal_requirement": 1.0}
    result = mobile_route.resolve(
        "grab", dict(LEAD, reporter_signal=None),
        observations=OPEN_OBSERVATIONS, intel=intel,
    )
    assert result["verdict"] == "blocked"           # both numbers are needed to judge it
    assert result["stop"]["gate"] == 8

    result = mobile_route.resolve(
        "grab", dict(LEAD, reporter_signal=0.4),
        observations=OPEN_OBSERVATIONS, intel=intel,
    )
    assert result["verdict"] == "open"              # a trial is not a stop
    assert result["stop"] is None
    assert gate(result, "signal")["state"] == "open"
    assert result["outcome"]["state"] == "trial"
    assert result["outcome"]["marker"] == mobile_route.SIGNAL_TRIAL
    assert result["outcome"]["signal_requirement"] == 1.0
    assert result["outcome"]["reporter_signal"] == 0.4
    assert "at or above 1.0" in result["outcome"]["moves"]
    assert "trial" in result["why"]

    at_requirement = mobile_route.resolve(
        "grab", dict(LEAD, reporter_signal=1.0),
        observations=OPEN_OBSERVATIONS, intel=intel,
    )
    assert at_requirement["outcome"]["state"] == "counted"


def test_an_environment_observation_advances_the_gate_only_when_it_carries_its_evidence():
    # The launch the probe observed is a record, so the gate reads it and passes.
    recorded = mobile_route.resolve("grab", dict(LEAD))
    assert gate(recorded, "environment")["state"] == "open"
    assert gate(recorded, "environment")["evidence"]["source"]["run"].endswith("50954120954")
    assert gate(recorded, "environment")["evidence"]["source"]["commit"] == "a3813df"
    assert recorded["stop"]["gate"] == 8            # and the route moves on to the Signal read

    # The same words with no source are an assertion, and the gate does not pass on it.
    asserted = mobile_route.resolve(
        "grab", dict(LEAD), observations={"environment": {"state": "stays_alive"}})
    assert gate(asserted, "environment")["state"] == "unknown"
    assert "run, the commit and the probe" in gate(asserted, "environment")["settles"]
    assert asserted["stop"]["gate"] == 4

    # A recorded launch covers the package it names and no other.
    other = mobile_route.resolve("grab", dict(LEAD, package="com.grabtaxi.driver2"))
    assert gate(other, "environment")["state"] == "unknown"
    assert "com.grabtaxi.driver2" in gate(other, "environment")["settles"]


def test_grab_end_to_end_is_open_with_the_trial_outcome_and_no_stops():
    intel = {"subject_to_signal_requirement": True, "signal_requirement": 1.0}
    result = mobile_route.resolve("grab", dict(LEAD, reporter_signal=0.4), intel=intel)

    assert result["verdict"] == "open", result["why"]
    assert [entry["state"] for entry in result["gates"]] == ["open"] * 8
    assert result["outcome"]["state"] == "trial"
    assert result["constraints"] == []


def test_no_state_is_upgraded_on_inference():
    # A state the module does not know is unknown, not open.
    policy = copy.deepcopy(mobile_route.load_policy())
    policy["programs"]["grab"]["stages"]["produce"]["state"] = "probably_fine"
    result = mobile_route.resolve(
        "grab", dict(LEAD), policy=policy, observations=OPEN_OBSERVATIONS, intel=OPEN_INTEL,
    )
    assert gate(result, "stage")["state"] == "unknown"
    assert result["verdict"] == "blocked"
    assert result["stop"]["gate"] == 2

    # A program with no record is unknown at the first gate, never open.
    result = mobile_route.resolve("norecordprogram", dict(LEAD))
    assert gate(result, "accepting_submissions")["state"] == "unknown"
    assert result["verdict"] == "blocked"
    assert result["stop"]["gate"] == 1


def test_the_stage_gate_speaks_the_tools_own_refusal_vocabulary():
    # The tool refuses a closed program through policy_closed(), so the class is
    # compared against what that function returns rather than against the tuple
    # of classes the tool lists for its other refusals.
    closed, _ = apk_provenance.policy_closed(
        {"program": "x", "accepting_submissions": False})
    assert closed == mobile_route.PROGRAM_CLOSED
    assert mobile_route.STAGE_FORBIDDEN in apk_provenance.REFUSAL_CLASSES
    assert mobile_route.STAGE_SILENT in apk_provenance.REFUSAL_CLASSES


def test_the_route_reads_the_repository_record_rather_than_a_copy():
    result = mobile_route.resolve("Grabtaxi", dict(LEAD))
    assert result["program"] == "grab"                       # the profile's alias resolves
    assert gate(result, "accepting_submissions")["source"].startswith("config/mobile_stages.json")
    assert gate(result, "stage")["state"] == "open"
    assert gate(result, "stage")["evidence"]["state"] == "permitted"
    assert "malformed Intents" in gate(result, "stage")["quote"]


def test_an_offline_no_service_contact_stage_opens_and_carries_no_quote():
    """A stage that reads a package already in hand contacts no service.

    It opens the path the way `offline` does, and it carries no quote because no
    sentence of the policy authorises it: the automation clause is about scanners
    against a service, and this stage sends nothing.
    """
    record = {"stages": {"analyse": {"state": "offline_no_service_contact"}}}
    gate = mobile_route.gate_stage("amazonvrp", record, {"stage": "analyse"})
    assert gate["state"] == mobile_route.OPEN
    assert gate["quote"] is None


def test_the_amazonvrp_record_opens_its_offline_stages_and_bounds_produce():
    """The record in the repository, read by the gate rather than trusted by eye."""
    import json

    with open(mobile_route.POLICY_FILE, encoding="utf-8") as handle:
        policy = json.load(handle)
    record = policy["programs"]["amazonvrp"]
    for stage in ("unpack", "analyse"):
        gate = mobile_route.gate_stage("amazonvrp", record, {"stage": stage})
        assert gate["state"] == mobile_route.OPEN, stage
    produce = mobile_route.gate_stage("amazonvrp", record, {"stage": "produce"})
    assert produce["state"] == mobile_route.BOUNDED
    assert "5 requests per second" in produce["constraints"]["rate"]
