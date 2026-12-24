# -*- coding: utf-8 -*-
"""The three states as transitions, not names.

`failed_guard` is terminal, so the fix is a new run. `blocked_missing_input` resumes when
the input arrives, and is a new plan and a new approval when the input that arrives is not
the one the plan named. `paused_needs_decision` resumes on a decision recorded against
that run, and that decision is never approval of a different plan.

Every case here has two faces: the transition that is allowed, and the one that is
refused, because a state machine that has only ever been seen to accept is a state
machine nobody has tested.
"""
from __future__ import annotations

import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from engine import net_guard, run_evidence, run_plan  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = _load("benchmark_pause_states", "scripts/benchmark.py")

PRESENT = "docs/RUN-PLAN.md"  # a file that is in this tree, so its hash can be real


def _step(identity=None, side="positive"):
    identity = identity or {"served": "/reflect?q=1"}
    return {"kind": "measure_control", "tool": "xss_reflected", "side": side,
            "expect": run_plan.EXPECT[side], "input": identity, "timeout_s": 45,
            "expects_connection": "served" in identity}


def _plan(steps=None):
    steps = steps if steps is not None else [_step()]
    positives = sum(1 for step in steps if step.get("side") == "positive")
    negatives = len(steps) - positives
    document = {
        "plan_version": run_plan.PLAN_VERSION,
        "schema": run_plan.SCHEMA,
        "kind": "benchmark",
        "code_commit": run_plan.code_commit(ROOT),
        "dataset": run_plan.BENCHMARK_DATASET,
        "code": [{"path": "scripts/benchmark.py",
                  "sha256": run_plan.file_hash(os.path.join(ROOT, "scripts/benchmark.py"))}],
        "environment": run_plan.environment(),
        "instrument_sha256": run_plan.instrument_hash(run_plan.instrument_manifest(ROOT)),
        "fixture_set_hash": run_plan.fixture_set_hash(steps),
        "steps": steps,
        "denominators": {"positives": positives, "negatives": negatives,
                         "samples": positives + negatives},
        "network": {"mode": "local_only", "scope": ["127.0.0.1"],
                    "expected_hosts": ["127.0.0.1"],
                    "expected_connections": 0,
                    "expected_requests": positives + negatives,
                    "request_unit": "tool_invocation"},
        "writes": [{"path": "docs/BENCHMARK.md", "kind": "report"},
                   {"path": "docs/runs/<plan>/plan.json", "kind": "plan"},
                   {"path": "docs/runs/<plan>/instrument.json", "kind": "instrument"},
                   {"path": "docs/runs/<plan>/actual.json", "kind": "execution record"}],
        "attempts": {"path": "docs/runs/<plan>/attempts/"},
        "release_conditions": [dict(row) for row in run_plan.RELEASE_CONDITIONS],
        "guard_row_counts": {"stop_conditions": len(run_plan.STOP_CONDITIONS),
                             "release_conditions": len(run_plan.RELEASE_CONDITIONS)},
        "secrets": [],
        "stop_conditions": [dict(condition) for condition in run_plan.STOP_CONDITIONS],
    }
    return run_plan.seal(document)


def _samples(count=1):
    return [{"tool": "xss_reflected", "side": "positive", "state": "true positive",
             "connections": 1}][:count]


def _results():
    return {"xss_reflected": {"version": "1", "status": "green", "sides": 2,
                              "positive_state": benchmark.TP, "negative_states": []}}


# --------------------------------------------------------------------------
# blocked_missing_input: the run does not start, and the input's arrival decides
# --------------------------------------------------------------------------
def test_a_missing_input_stops_the_run_before_a_single_sample(tmp_path, monkeypatch):
    """A fixture that is not there is work that cannot start, not a sample that came back
    empty. The run records the block and spends nothing on the other samples."""
    plan = _plan(steps=[_step({"path": "tests/fixtures/absent.bin", "sha256": "0" * 64})])
    run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")

    def fail_measure(*args, **kwargs):
        raise AssertionError("a blocked run must not measure anything")

    monkeypatch.setattr(benchmark, "measure", fail_measure)
    assert benchmark.main(["--write", "--plan", str(stored), "--plan-dir", str(tmp_path)]) == 1

    records = run_evidence.actuals(plan["plan_sha256"], str(tmp_path))
    assert len(records) == 1
    assert records[0]["state"] == run_evidence.BLOCKED_MISSING_INPUT
    assert records[0]["reason"]["code"] == "input_missing"
    assert records[0]["counts"]["samples"] == 0
    assert "resume" in records[0]["resume"]


def _blocked_record(plan, approval, run_id="run-blocked000001"):
    """A blocked execution record, as the executor writes one when an input is absent."""
    return {"run_id": run_id, "plan_sha256": plan["plan_sha256"],
            "approval_sha256": approval["approval_sha256"], "approved_by": approval["approved_by"],
            "state": run_evidence.BLOCKED_MISSING_INPUT,
            "reason": {"code": "input_missing", "detail": "the fixture is not there"},
            "resume": run_evidence.RESUME[run_evidence.BLOCKED_MISSING_INPUT]}


def test_a_blocked_run_resumes_when_the_input_arrives_unchanged(tmp_path):
    """The input arrives and is the one the plan named: the run continues."""
    identity = {"path": PRESENT, "sha256": run_plan.file_hash(os.path.join(ROOT, PRESENT))}
    plan = _plan(steps=[_step(identity)])
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    blocked = _blocked_record(plan, approval)

    # This plan's sample reads a file and never reaches the fixture server, so its sample
    # carries no connection and the plan says it should not.
    samples = [{"tool": "xss_reflected", "side": "positive", "state": "true positive",
                "connections": 0}]
    resumed = run_evidence.resume(plan, blocked, samples=samples, requests=1,
                                  directory=str(tmp_path), root=ROOT)
    assert resumed["state"] == run_evidence.COMPLETED
    assert resumed["resumed_from"] == blocked["run_id"]
    assert resumed["run_id"] != blocked["run_id"]


def test_a_blocked_run_is_a_new_plan_when_the_input_arrives_with_a_different_hash(tmp_path):
    """The same input with another hash is not the run that was approved."""
    identity = {"path": PRESENT, "sha256": "0" * 64}  # the file is there, the hash is not its own
    plan = _plan(steps=[_step(identity)])
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    blocked = _blocked_record(plan, approval, run_id="run-blocked000002")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.resume(plan, blocked, samples=_samples(1), requests=1,
                            directory=str(tmp_path), root=ROOT)
    assert refused.value.code == "cannot_resume"
    assert "no longer describes what would run" in refused.value.detail
    assert "new plan" in run_evidence.can_resume(blocked, inputs_changed=True)["needs"]


def test_a_plan_whose_own_target_is_outside_its_own_scope_pauses(tmp_path):
    """A refusal that is the plan contradicting itself is a decision, and it is a person's."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = [{"tool": "xss_reflected", "side": "positive", "state": "test run failure",
                "connections": 0,
                "refusals": [{"host": "127.0.0.1", "port": 8000, "claimed_host": None,
                              "cause": net_guard.UNDECLARED_TARGET,
                              "reason": "the plan's declared target is not in the plan's scope"}],
                "detail": "this application's guard refused '127.0.0.1': this run's target list does not include it, so the request was not sent"}]
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=1,
                                 network_undeclared=1, directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.PAUSED_NEEDS_DECISION
    assert actual["reason"]["code"] == "scope_drift"
    assert "example.test" not in json.dumps(actual["reason"]), (
        "the reason carries the count, not the connection: the record is not a log of hosts")


# --------------------------------------------------------------------------
# paused_needs_decision: a decision against this run, and nothing more
# --------------------------------------------------------------------------
def test_a_paused_run_resumes_on_a_recorded_decision(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    paused = run_evidence.record(plan, {"approval": approval}, samples=_samples(1), requests=99,
                                 directory=str(tmp_path), root=ROOT)
    assert paused["state"] == run_evidence.PAUSED_NEEDS_DECISION

    decision = run_evidence.decide(plan, paused,
                                   "the extra requests were the fixture server's, count them once",
                                   "Nour", directory=str(tmp_path))
    resumed = run_evidence.resume(plan, paused, samples=_samples(1), requests=1,
                                  decision_record=decision,
                                  directory=str(tmp_path), root=ROOT)
    assert resumed["state"] == run_evidence.COMPLETED
    assert resumed["decision"].startswith("the extra requests")
    assert resumed["decision_sha256"] == decision["decision_sha256"]
    assert resumed["resumed_from"] == paused["run_id"]


def test_a_paused_run_does_not_resume_without_the_decision(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    paused = run_evidence.record(plan, {"approval": approval}, samples=_samples(1), requests=99,
                                 directory=str(tmp_path), root=ROOT)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.resume(plan, paused, samples=_samples(1), requests=1,
                            directory=str(tmp_path), root=ROOT)
    assert refused.value.code == "decision_required"
    assert "not an approval of a different plan" in refused.value.detail


def test_a_decision_is_recorded_against_its_run_and_the_run_it_continues_is_untouched(tmp_path):
    """Two records, never one rewritten: the paused run stays exactly as it was."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    paused = run_evidence.record(plan, {"approval": approval}, samples=_samples(1), requests=99,
                                 directory=str(tmp_path), root=ROOT)
    before = json.loads(json.dumps(paused))
    decision = run_evidence.decide(plan, paused, "count them once", "Nour",
                                   directory=str(tmp_path))
    resumed = run_evidence.resume(plan, paused, samples=_samples(1), requests=1,
                                  decision_record=decision, directory=str(tmp_path), root=ROOT)
    after = run_evidence.find_actual(plan["plan_sha256"], paused["run_id"], str(tmp_path))
    assert after == before, "an execution record is written once and never edited"
    assert resumed["run_id"] in [record["run_id"]
                                 for record in run_evidence.actuals(plan["plan_sha256"],
                                                                    str(tmp_path))]


# --------------------------------------------------------------------------
# failed_guard: terminal
# --------------------------------------------------------------------------
def test_a_failed_guard_cannot_be_resumed(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    failed = run_evidence.record(plan, {"approval": approval}, samples=_samples(1), requests=1,
                                 writes=[{"path": "app.py"}], directory=str(tmp_path),
                                 root=ROOT)
    assert failed["state"] == run_evidence.FAILED_GUARD
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.resume(plan, failed, samples=_samples(1), requests=1,
                            directory=str(tmp_path), root=ROOT)
    assert refused.value.code == "cannot_resume"
    assert "never a resume" in str(refused.value)


def test_a_run_from_another_plan_cannot_be_resumed_here(tmp_path):
    """A resume continues one run of one plan; it never carries a record across plans."""
    plan = _plan()
    other = _plan(steps=[_step(), _step(side="negative")])
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    paused = run_evidence.record(plan, {"approval": approval}, samples=_samples(1), requests=99,
                                 directory=str(tmp_path), root=ROOT)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.resume(other, paused, samples=_samples(1), requests=1,
                            decision_record={}, directory=str(tmp_path), root=ROOT)
    assert refused.value.code == "cannot_resume"
    assert "belongs to plan" in refused.value.detail
