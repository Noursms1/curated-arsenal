# -*- coding: utf-8 -*-
"""The obligations the contract states, each with the refusal that makes it checkable.

Every case here was a gap in the first draft: the guard was late, the approval was
claimed beyond what it proves, the evidence lived only on the machine that made it, and
the execution record described a publication that had not happened yet. Each is now a
refusal, and a refusal nobody has seen fire is not one.
"""
from __future__ import annotations

import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in os.sys.path:
    os.sys.path.insert(0, ROOT)

from engine import run_evidence, run_plan  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = _load("benchmark_contract", "scripts/benchmark.py")


def _step(identity=None, side="positive"):
    identity = identity or {"served": "/reflect?q=1"}
    return {"kind": "measure_control", "tool": "xss_reflected", "side": side,
            "expect": run_plan.EXPECT[side], "input": identity, "timeout_s": 45,
            "expects_connection": "served" in identity}


def _plan(steps=None, **overrides):
    steps = steps if steps is not None else [_step()]
    positives = sum(1 for step in steps if step.get("side") == "positive")
    negatives = len(steps) - positives
    document = {
        "plan_version": run_plan.PLAN_VERSION,
        "schema": run_plan.SCHEMA,
        "kind": "benchmark",
        "code_commit": run_plan.code_commit(ROOT),
        "dataset": run_plan.BENCHMARK_DATASET,
        "code": [{"path": "engine/controls.py",
                  "sha256": run_plan.file_hash(os.path.join(ROOT, "engine/controls.py"))}],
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
    document.update(overrides)
    return run_plan.seal(document)


def _approved(tmp_path, **overrides):
    plan = _plan(**overrides)
    run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    return plan


def _samples():
    return [{"tool": "xss_reflected", "side": "positive", "state": "true positive",
             "connections": 1}]


# --------------------------------------------------------------------------
# 1. The first guard is before the work, and it checks the plan and the tree
# --------------------------------------------------------------------------
def test_the_guard_refuses_a_changed_code_path_before_any_work(tmp_path):
    plan = _approved(tmp_path)
    changed = dict(plan)
    changed["code"] = [{"path": "engine/controls.py", "sha256": "0" * 64}]
    changed = run_plan.seal(changed)
    run_evidence.approve(changed, "Nour", directory=str(tmp_path))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(changed, directory=str(tmp_path))
    assert refused.value.code == "code_changed"


def test_the_guard_refuses_a_missing_fixture_before_any_work(tmp_path):
    plan = _approved(tmp_path, steps=[_step({"path": "tests/fixtures/absent.bin",
                                             "sha256": "0" * 64})])
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "input_missing"


def test_the_guard_refuses_a_fixture_that_changed_before_any_work(tmp_path):
    """The file is there and it is not the one the plan hashed."""
    identity = {"path": "docs/RUN-PLAN.md", "sha256": "0" * 64}
    plan = _approved(tmp_path, steps=[_step(identity)])
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "fixture_changed"


def test_the_guard_refuses_a_different_environment_before_any_work(tmp_path):
    environment = dict(run_plan.environment())
    environment["python"] = "0.0.0"
    plan = _approved(tmp_path, environment=environment)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "environment_changed"
    assert "python" in refused.value.detail


def test_the_guard_refuses_a_missing_named_secret_before_any_work(tmp_path):
    plan = _approved(tmp_path, secrets=[{"name": "ARSENAL_CONTRACT_TEST_SECRET",
                                         "required": True}])
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path), environ={})
    assert refused.value.code == "secret_missing"
    assert "ARSENAL_CONTRACT_TEST_SECRET" in refused.value.detail


def test_the_guard_refuses_a_second_measurement_on_a_spent_approval(tmp_path):
    """One approval, one measurement: the second is a second decision, and a release is not
    a refund.

    The approval is spent when the first measurement starts. Handing the claim back is an
    audited act that frees the directory, not a way to measure again with the same words:
    otherwise a run could be repeated until a result looked good and only one published.
    """
    plan = _approved(tmp_path)
    first = run_evidence.authorise(plan, directory=str(tmp_path))
    assert first["reservation"] and os.path.isfile(first["reservation"])
    assert first["attempt_id"].startswith("attempt-")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "approval_used"
    assert first["attempt_id"] in refused.value.detail
    # The release frees the claim and records itself. It does not free the approval.
    released = run_evidence.release(first, reason="the command timed out",
                                    directory=str(tmp_path),
                                    environ={"ARSENAL_OPERATOR": "Nour"})
    assert released["released"] == [first["reservation"]]
    assert not os.path.isfile(first["reservation"])
    assert released["attempt"]["state"] == "cancelled"
    assert released["attempt"]["released_by"] == "Nour"
    with pytest.raises(run_evidence.EvidenceError) as again:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert again.value.code == "approval_used"


# --------------------------------------------------------------------------
# 2. The approval is attestation, and the decision is its own record
# --------------------------------------------------------------------------
def test_a_decision_cannot_be_taken_on_a_run_that_is_not_paused(tmp_path):
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    actual = run_evidence.record(plan, mandate, samples=_samples(), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.COMPLETED
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.decide(plan, actual, "ship it", "Nour", directory=str(tmp_path))
    assert refused.value.code == "not_paused"


def test_a_resume_refuses_a_decision_taken_on_another_run(tmp_path):
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    paused = run_evidence.record(plan, mandate, samples=_samples(), requests=99,
                                 directory=str(tmp_path), root=ROOT)
    assert paused["state"] == run_evidence.PAUSED_NEEDS_DECISION
    decision = run_evidence.decide(plan, paused, "count them once", "Nour",
                                   directory=str(tmp_path))
    other = dict(paused)
    other["run_id"] = "run-someoneelse"
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.resume(plan, other, samples=_samples(), requests=1,
                            decision_record=decision, directory=str(tmp_path), root=ROOT)
    assert refused.value.code == "decision_not_bound"


# --------------------------------------------------------------------------
# 3. The evidence is in the commit beside the number
# --------------------------------------------------------------------------
def test_a_published_report_carries_its_plan_and_its_record(tmp_path, monkeypatch):
    plan = _approved(tmp_path)
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    destination = tmp_path / "BENCHMARK.md"
    outcome = benchmark.publish_run(
        {"xss_reflected": {"version": "1", "status": "green", "sides": 2,
                           "positive_state": benchmark.TP, "positive_connections": 1,
                           "negative_states": [], "negative_connections": []}},
        str(stored), path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
        destination=str(destination), directory=str(tmp_path), evidence_root=str(tmp_path))
    assert outcome["actual"]["state"] == run_evidence.COMPLETED
    assert outcome["actual"]["publication"] == {"status": "pending"}
    assert outcome["written"]["published_sha256"] == run_plan.file_hash(str(destination))
    assert outcome["written"]["actual_sha256"], "the receipt pins the record it describes"
    text = destination.read_text(encoding="utf-8")
    assert "## Published under" in text
    assert plan["plan_sha256"] in text
    assert plan["fixture_set_hash"] in text
    assert outcome["actual"]["run_id"] in text


def test_the_publication_is_pending_until_the_receipt_exists(tmp_path):
    """The record is written before the move, so a failed move cannot read as published."""
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    actual = run_evidence.record(plan, mandate, samples=_samples(), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["publication"] == {"status": "pending"}
    with pytest.raises(run_evidence.EvidenceError):
        run_evidence.publish(plan, actual, str(tmp_path / "nothing.md"), "docs/BENCHMARK.md",
                             destination=str(tmp_path / "out.md"), root=ROOT,
                             directory=str(tmp_path))


# --------------------------------------------------------------------------
# 4. A write nobody declared is found by the snapshot, not by a promise
# --------------------------------------------------------------------------
def test_a_write_during_the_run_outside_the_permitted_paths_fails_the_guard(tmp_path):
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    tree = {"before_sha256": "a", "after_sha256": "b",
            "changed_outside_permitted": [{"path": "app.py", "before": "x", "after": "y"}]}
    actual = run_evidence.record(plan, mandate, samples=_samples(), requests=1, tree=tree,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "write_outside_permitted"


def test_the_snapshot_notices_a_file_that_changed_and_permits_the_one_it_names():
    before = {"app.py": "one", "docs/BENCHMARK.md": "old"}
    after = {"app.py": "one", "docs/BENCHMARK.md": "new"}
    assert run_plan.snapshot_diff(before, after, ["docs/BENCHMARK.md"]) == []
    assert run_plan.snapshot_diff(before, after, []) == [
        {"path": "docs/BENCHMARK.md", "before": "old", "after": "new"}]


# --------------------------------------------------------------------------
# 5. The hash is recomputable by someone who was not there
# --------------------------------------------------------------------------
def test_a_float_has_no_canonical_form():
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.plan_hash({"plan_version": 2, "timeout": 1.5})
    assert refused.value.code == "canonical_number"


def test_a_document_with_one_key_twice_is_refused_when_it_is_read(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text('{"plan_version": 2, "plan_version": 3}', encoding="utf-8")
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.load(str(path))
    assert refused.value.code == "duplicate_key"


def test_the_same_document_hashes_the_same_way_regardless_of_key_order():
    one = {"b": 1, "a": [1, 2], "c": {"z": True, "y": None}}
    two = {"c": {"y": None, "z": True}, "a": [1, 2], "b": 1}
    assert run_plan.canonical(one) == run_plan.canonical(two)
    assert run_plan.canonical({"t": "é"}) == '{"t":"é"}', "UTF-8, not an escape"


# --------------------------------------------------------------------------
# 6. The scope is a budget, and the run stops before it is exceeded
# --------------------------------------------------------------------------
def test_the_run_stops_before_it_exceeds_the_request_budget(monkeypatch):
    """A scoped run that would send more than the plan authorised stops before the extra
    request, rather than pausing for a decision after it has gone out."""
    calls = {"n": 0}

    def fake_run_one(tool_id, target, timeout, scope_hosts=None, expected_hosts=None,
                     scope_list_name=None):
        calls["n"] += 1
        return {"state": "reported", "fired": True, "findings": 1,
                "connections": 1, "refusals": []}

    monkeypatch.setattr(benchmark, "run_one", fake_run_one)
    monkeypatch.setattr(benchmark, "matrix_rows",
                        lambda path=None: {"xss_reflected": "green", "idor_test": "green"})
    monkeypatch.setattr(benchmark, "versions", lambda: {})
    with pytest.raises(benchmark.BudgetExceeded) as stopped:
        benchmark.measure(timeout=5, scope_hosts=["127.0.0.1"], budget=1)
    assert calls["n"] == 1, "the second invocation never happened"
    assert "stopped before the next one" in stopped.value.detail


def test_a_run_that_exceeded_its_budget_is_a_failed_guard_named_scope_exceeded(tmp_path):
    """The code the executor records when the budget stops it, and the state it puts the run in."""
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    actual = run_evidence.record(
        plan, mandate, samples=_samples(), requests=1,
        stopped={"code": "scope_exceeded",
                 "detail": "the plan authorised 1 tool invocations and the schedule has more"},
        directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "scope_exceeded"


def test_a_claim_left_by_a_dead_run_is_released_by_name_and_the_release_is_recorded(tmp_path):
    """The recovery for a process that died between the claim and its record.

    The claim goes so the directory is usable again, and the ledger keeps who released it,
    when, and why. A release with no person or no reason is refused: a silent release is the
    back door that would make an approval reusable.
    """
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    assert os.path.isfile(mandate["reservation"])
    with pytest.raises(run_evidence.EvidenceError) as anonymous:
        run_evidence.release(mandate, reason="the process died", directory=str(tmp_path),
                                 environ={})
    assert anonymous.value.code == "release_without_actor_or_reason"
    with pytest.raises(run_evidence.EvidenceError) as unreasoned:
        run_evidence.release(mandate, directory=str(tmp_path),
                                 environ={"ARSENAL_OPERATOR": "Nour"})
    assert unreasoned.value.code == "release_without_actor_or_reason"
    released = run_evidence.release(mandate, reason="the process died",
                                    directory=str(tmp_path),
                                    environ={"ARSENAL_OPERATOR": "Nour"})
    assert released["released"] == [mandate["reservation"]]
    recorded = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                        plan["plan_sha256"], str(tmp_path))
    assert recorded["state"] == "cancelled"
    assert recorded["released_by"] == "Nour"
    assert "the process died" in recorded["reason"]
    assert recorded["finished_at"]


def test_a_template_approval_is_not_claimed_so_it_is_not_locked_to_one_run(tmp_path):
    plan = _plan()
    run_evidence.approve(plan, "Nour", scope="template",
                         expires_at="2099-01-01T00:00:00Z", directory=str(tmp_path))
    first = run_evidence.authorise(plan, directory=str(tmp_path))
    second = run_evidence.authorise(plan, directory=str(tmp_path))
    assert first["reservation"] is None and second["reservation"] is None


def test_a_published_report_with_no_receipt_is_a_finding(tmp_path):
    """The receipt gap: a process that dies after the move leaves a report and no receipt."""
    plan = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    actual = run_evidence.record(plan, mandate, samples=_samples(), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    findings = run_evidence.chain(plan, directory=str(tmp_path), root=ROOT)
    assert [finding["code"] for finding in findings] == ["publication_unreceipted"]
    assert actual["state"] == run_evidence.COMPLETED


def test_a_receipt_that_does_not_match_the_report_is_a_finding(tmp_path):
    plan = _approved(tmp_path)
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    destination = tmp_path / "BENCHMARK.md"
    benchmark.publish_run(
        {"xss_reflected": {"version": "1", "status": "green", "sides": 2,
                           "positive_state": benchmark.TP, "positive_connections": 1,
                           "negative_states": [], "negative_connections": []}},
        str(stored), path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
        destination=str(destination), directory=str(tmp_path), evidence_root=str(tmp_path))
    assert run_evidence.chain(plan, directory=str(tmp_path), root=str(tmp_path)) == []
    destination.write_text("someone edited the published table\n", encoding="utf-8")
    findings = run_evidence.chain(plan, directory=str(tmp_path), root=str(tmp_path))
    assert [finding["code"] for finding in findings] == ["published_changed"]
