# -*- coding: utf-8 -*-
"""The one-run rule, and one measurement at a time.

Two rules that are about the run rather than about a sample:

  * An approval is spent when a measurement starts, not when one publishes. Every attempt
    leaves a record of its start, its end and why it ended, and a second measurement against
    a spent approval is refused. A claim can be given back, and that release is an audited
    act: it frees the directory and does not free the approval.
  * One measurement at a time in a directory. A second run against the same fixture server
    and the same temp files produces failures that belong to neither, so it does not start.

The defect these tests exist for was in how the steps compose, not in any step alone: the
command authorised, measured, and then authorised again to publish, and the second call
found the claim the first call had just taken. So the last test here runs the three steps in
the order the command runs them.
"""
from __future__ import annotations

import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from engine import run_evidence, run_plan  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = _load("benchmark_one_run", "scripts/benchmark.py")


def _step(tool="xss_reflected", side="positive", served="/reflect?q=1", timeout=45,
          expects_connection=True):
    return {"kind": "measure_control", "tool": tool, "side": side,
            "expect": run_plan.EXPECT[side], "input": {"served": served},
            "timeout_s": timeout, "expects_connection": expects_connection}


def _plan(steps=None, **overrides):
    steps = steps if steps is not None else [_step(),
                                             _step(side="negative", served="/clean?q=1")]
    document = {
        "plan_version": run_plan.PLAN_VERSION,
        "schema": run_plan.SCHEMA,
        "kind": "benchmark",
        "code_commit": run_plan.code_commit(ROOT),
        "dataset": run_plan.BENCHMARK_DATASET,
        "code": run_plan._code_hashes(ROOT),
        "environment": run_plan.environment(),
        "instrument_sha256": run_plan.instrument_hash(run_plan.instrument_manifest(ROOT)),
        "fixture_set_hash": run_plan.fixture_set_hash(steps),
        "steps": steps,
        "denominators": {
            "positives": sum(1 for s in steps if s["side"] == "positive"),
            "negatives": sum(1 for s in steps if s["side"] == "negative"),
            "samples": len(steps),
        },
        "network": {"mode": "local_only", "scope": ["127.0.0.1"],
                    "expected_hosts": ["127.0.0.1"],
                    "expected_connections": sum(1 for s in steps if s["expects_connection"]),
                    "expected_requests": len(steps),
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
        "stage_writes": {"run": ["docs/BENCHMARK.md"]},
        "temp_files": {"path": "/tmp", "count": 0},
    }
    document.update(overrides)
    document["plan_sha256"] = run_plan.plan_hash(document)
    run_plan.validate(document, root=ROOT)
    return document


def _results(connections=1):
    return {"xss_reflected": {
        "status": "green", "version": "1", "sides": 2,
        "positive_state": benchmark.TP, "positive_connections": connections,
        "positive_refusals": [],
        "negative_states": [benchmark.TN], "negative_connections": [connections],
        "negative_refusals": [[]],
        "connections": connections * 2}}


def _approved(tmp_path, **overrides):
    plan = _plan(**overrides)
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    return plan, str(stored)


def _publish(tmp_path, stored, mandate):
    return benchmark.publish_run(_results(), stored,
                                 path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                                 destination=str(tmp_path / "BENCHMARK.md"),
                                 directory=str(tmp_path), evidence_root=str(tmp_path),
                                 mandate=mandate)


# --------------------------------------------------------------------------
# The approval is spent at the start of a measurement
# --------------------------------------------------------------------------
def test_the_first_publish_consumes_the_approval_and_a_second_one_is_refused(tmp_path):
    """The pass face and the refusal face of the same rule, on one mandate."""
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    outcome = _publish(tmp_path, stored, mandate)
    assert outcome["actual"]["state"] == run_evidence.COMPLETED
    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "published"
    assert attempt["finished_at"]

    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "approval_used"


def test_a_released_mandate_does_not_publish(tmp_path):
    """The claim was given back, so the run it belonged to has nothing to publish on."""
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    run_evidence.release(mandate, reason="the command timed out",
                         directory=str(tmp_path),
                         environ={"ARSENAL_OPERATOR": "Nour"})
    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "approval_released"


def test_an_expired_mandate_does_not_publish(tmp_path):
    """A template that expired between the start and the publication does not publish."""
    plan = _plan()
    run_evidence.approve(plan, "Nour", scope="template", expires_at="2099-01-01T00:00:00Z",
                         directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    mandate["approval"]["expires_at"] = "2000-01-01T00:00:00Z"
    mandate["mandate_sha256"] = run_evidence.mandate_sha256(
        mandate["approval"]["approval_sha256"], plan["plan_sha256"],
        mandate["reservation"], mandate["attempt_id"])
    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "approval_expired"


def test_an_edited_mandate_does_not_publish(tmp_path):
    """A mandate is the four facts hashed together, not an object two functions pass around."""
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    mandate["attempt_id"] = "attempt-somebody-elses"
    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "mandate_edited"


def test_every_attempt_is_recorded_even_when_it_never_publishes(tmp_path):
    """An abort is a fact in the ledger: its start, its end and the reason it ended."""
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    run_evidence.finish_attempt(mandate["attempt"], "refused",
                                "code_changed: engine/net_guard.py moved",
                                directory=str(tmp_path))
    attempts = run_evidence.attempts(plan["plan_sha256"], str(tmp_path))
    assert len(attempts) == 1
    assert attempts[0]["state"] == "refused"
    assert "code_changed" in attempts[0]["reason"]
    assert attempts[0]["started_at"] and attempts[0]["finished_at"]


# --------------------------------------------------------------------------
# One measurement at a time
# --------------------------------------------------------------------------
def test_a_second_measurement_cannot_start_while_one_is_live(tmp_path):
    """The interference that voided a run: two measurements, one directory, no lock."""
    held = run_evidence.acquire_run_lock(str(tmp_path), attempt_id="attempt-one")
    try:
        with pytest.raises(run_evidence.EvidenceError) as refused:
            run_evidence.acquire_run_lock(str(tmp_path))
        assert refused.value.code == "run_in_progress"
        assert "still running" in refused.value.detail
        assert str(os.getpid()) in refused.value.detail
    finally:
        assert run_evidence.release_run_lock(held) == [held]
    again = run_evidence.acquire_run_lock(str(tmp_path))
    assert os.path.isfile(again)
    run_evidence.release_run_lock(again)


def test_a_lock_left_by_a_dead_process_is_reported_and_named(tmp_path):
    """A lock nobody holds is still a decision: the refusal says the pid is gone."""
    target = run_evidence.lock_path(str(tmp_path))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump({"pid": 999999, "attempt_id": "attempt-dead",
                   "started_at": "2026-12-23T00:00:00Z"}, handle)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.acquire_run_lock(str(tmp_path))
    assert refused.value.code == "run_in_progress"
    assert "gone" in refused.value.detail
    assert "scripts/run_plan.py release" in refused.value.detail


# --------------------------------------------------------------------------
# The composition: the order the command runs, which is what broke
# --------------------------------------------------------------------------
def test_the_three_steps_compose_on_one_claim(monkeypatch, tmp_path):
    """authorise, measure, publish - on the claim taken at the start.

    This is the defect as a test. Each step was right on its own and the sequence refused
    itself, because the publish step authorised again and found the claim the authorise step
    had just taken.
    """
    plan, stored = _approved(tmp_path)

    monkeypatch.setattr(benchmark, "run_one", lambda tool_id, target, timeout, **kwargs: {
        "state": "reported", "fired": True, "findings": 1,
        "connections": 1, "refusals": []})
    monkeypatch.setattr(benchmark, "matrix_rows", lambda path=None: {"xss_reflected": "green"})
    monkeypatch.setattr(benchmark, "versions", lambda: {})

    lock = run_evidence.acquire_run_lock(str(tmp_path))
    try:
        mandate = run_evidence.authorise(plan, directory=str(tmp_path))
        results = benchmark.measure(timeout=5, scope_hosts=benchmark.plan_scope(plan),
                                    expected_hosts=benchmark.plan_expected_hosts(plan),
                                    budget=plan["network"]["expected_requests"])
        assert results["xss_reflected"]["positive_state"] == benchmark.TP
        outcome = _publish(tmp_path, stored, mandate)
        assert outcome["actual"]["state"] == run_evidence.COMPLETED
        assert outcome["written"]["published_sha256"]
    finally:
        run_evidence.release_run_lock(lock)
    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "published"


def test_a_claim_without_an_attempt_is_still_refused(tmp_path):
    """The narrow race the claim file still covers: it exists and the ledger entry does not."""
    plan, _stored = _approved(tmp_path)
    claim = run_evidence.claim_path(plan, run_evidence.load_approval(plan["plan_sha256"],
                                                                     str(tmp_path)),
                                    str(tmp_path))
    os.makedirs(os.path.dirname(claim), exist_ok=True)
    open(claim, "w", encoding="utf-8").write("2026-12-23T00:00:00Z\n")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "approval_in_use"


def test_a_mandate_for_an_attempt_the_ledger_never_saw_does_not_publish(tmp_path):
    """A hand-made mandate names an attempt; the ledger is what says the attempt existed."""
    import shutil

    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    shutil.rmtree(run_evidence.attempts_dir(plan["plan_sha256"], str(tmp_path)))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "attempt_unrecorded"


def test_an_attempt_cannot_end_in_a_state_that_is_not_one(tmp_path):
    """The ledger's states are closed: an attempt ends published, refused, blocked or cancelled."""
    plan, _stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.finish_attempt(mandate["attempt"], "looked fine",
                                    "no reason", directory=str(tmp_path))
    assert refused.value.code == "attempt_state"


def test_a_publication_failure_leaves_the_attempt_publishable_and_not_measurable(tmp_path):
    """Two permissions, not one: publishing again is allowed, measuring again is not.

    The plan copy beside the record is not the approved plan, so the publication refuses. The
    attempt is still measured, the failure is on its record, and a second publication on the
    same attempt goes through once the copy is right. Measuring again stays refused.
    """
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    copy = tmp_path / "docs" / "runs" / plan["plan_sha256"] / "plan.json"
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(json.dumps(dict(plan, dataset="controls-v1"), indent=2), encoding="utf-8")

    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "plan_copy_changed"

    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "measuring", (
        "a publication failure is not the end of the measurement: %r" % (attempt,))
    assert attempt["publication_failures"][0]["code"] == "plan_copy_changed"

    # Measuring again is refused: the approval was spent at the transition.
    with pytest.raises(run_evidence.EvidenceError) as again:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert again.value.code == "approval_used"

    # Publishing again is allowed on the same attempt.
    copy.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    outcome = _publish(tmp_path, stored, mandate)
    assert outcome["actual"]["state"] == run_evidence.COMPLETED
    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "published"
    assert len(attempt["publication_failures"]) == 1


def test_the_fixture_server_is_one_per_process_on_its_own_port():
    """Isolation is not only the lock: each process serves its fixtures on its own port."""
    from engine import controls

    first = controls._Server.get()
    assert first is controls._Server.get(), "one server per process"
    assert first.port > 0
    assert controls.url_for("xss_reflected") == "http://127.0.0.1:%d/reflect?q=1" % first.port


def test_a_release_needs_a_verified_operator_and_a_reason(tmp_path):
    """The actor is the operator identity the run is under, never a name someone typed.

    Both refusals leave the claim and the attempt exactly as they were: a refused release is
    not a partial release.
    """
    plan, _stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    claim = mandate["reservation"]
    with pytest.raises(run_evidence.EvidenceError) as no_actor:
        run_evidence.release(mandate, reason="the process died", directory=str(tmp_path),
                             environ={})
    assert no_actor.value.code == "release_without_actor_or_reason"
    assert os.path.isfile(claim), "a refused release removed the claim"
    with pytest.raises(run_evidence.EvidenceError) as no_reason:
        run_evidence.release(mandate, directory=str(tmp_path),
                             environ={"ARSENAL_OPERATOR": "Nour"})
    assert no_reason.value.code == "release_without_actor_or_reason"
    assert os.path.isfile(claim)
    recorded = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                        plan["plan_sha256"], str(tmp_path))
    assert recorded["state"] == "measuring", "a refused release ended the attempt"
    released = run_evidence.release(mandate, reason="the process died", directory=str(tmp_path),
                                    environ={"ARSENAL_OPERATOR": "Nour"})
    assert released["attempt"]["released_by"] == "Nour"


def test_the_release_condition_is_its_own_list_and_not_a_stop_condition():
    """A row that refuses a release act when nothing is running is not a stop condition."""
    stop_codes = {row["code"] for row in run_plan.STOP_CONDITIONS}
    release_codes = {row["code"] for row in run_plan.RELEASE_CONDITIONS}
    assert release_codes == {"release_without_actor_or_reason"}
    assert not (stop_codes & release_codes), (
        "one fact listed as both a stop and a release condition: %r" % (stop_codes & release_codes))
    assert "release_reason" not in stop_codes


def test_a_second_release_condition_is_a_declaration_change_and_not_a_refusal(monkeypatch):
    """The count is this plan's fact, not a number the code remembers.

    A plan with two release conditions is refused only when its own declaration still says
    one: the rows and the declaration disagree. Declared as two, the same two rows validate,
    so a future condition enters by diff and by approval rather than by an edit to a constant.
    """
    rows = [dict(row) for row in run_plan.RELEASE_CONDITIONS]
    rows.append({"code": "release_after_publication", "action": "refuse_release",
                 "detail": "a claim is not released after the run it belongs to published"})
    stops = [dict(row) for row in run_plan.STOP_CONDITIONS]
    document = _plan()
    document["release_conditions"] = rows
    document["guard_row_counts"] = {"stop_conditions": len(stops),
                                     "release_conditions": 1}
    document["plan_sha256"] = run_plan.plan_hash(document)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(document, root=ROOT)
    assert refused.value.code == "guard_row_counts"

    document["guard_row_counts"] = {"stop_conditions": len(stops),
                                     "release_conditions": len(rows)}
    document["plan_sha256"] = run_plan.plan_hash(document)
    run_plan.validate(document, root=ROOT)


def test_one_guard_code_in_both_lists_is_refused():
    """Permanent, schema-level: a fact is declared once, in one list."""
    document = _plan()
    row = dict(run_plan.RELEASE_CONDITIONS[0])
    document["stop_conditions"] = list(document["stop_conditions"]) + [row]
    document["guard_row_counts"] = {
        "stop_conditions": len(document["stop_conditions"]),
        "release_conditions": len(document["release_conditions"])}
    document["plan_sha256"] = run_plan.plan_hash(document)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(document, root=ROOT)
    assert refused.value.code == "guard_rows_duplicated"


def test_a_failed_guard_closes_the_attempt_with_its_condition(tmp_path):
    """A run that stops leaves the ledger saying it stopped.

    The attempt is what a reader opens to see whether anything is still running. After the
    2026-12-25 run it said `measuring` with no end, because a refused publication raised
    before the attempt was finished - so the one record that would have said "nothing is
    running" was the one record left open. The publication is still refused; what changes is
    that the attempt is closed, with the condition and the detail, against the run.
    """
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        benchmark.publish_run(
            _results(), stored, path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
            destination=str(tmp_path / "BENCHMARK.md"), directory=str(tmp_path),
            evidence_root=str(tmp_path), mandate=mandate,
            stopped={"code": "sample_incomplete",
                     "detail": "54 samples ended with no state; the first line was "
                               "NameError: name 'net_guard' is not defined"})
    assert refused.value.code == "not_published"
    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "refused"
    assert attempt["finished_at"]
    assert "failed_guard" in attempt["reason"]
    assert "sample_incomplete" in attempt["reason"]
    assert "net_guard" in attempt["reason"]


def test_a_completed_run_that_cannot_publish_keeps_its_attempt_open(tmp_path):
    """Measured and not published is a live attempt: the failure is recorded, the state is not.

    Publication is a separate permission from measurement, so a run that measured correctly
    and could not publish may publish again on the same attempt and may not measure again.
    The attempt therefore stays open, and the failure is kept against it so the second
    attempt to publish is a reader's fact rather than a silence. This is the case that had
    no test while the commit message described it.
    """
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    # The plan copy written beside the record has to be the approved bytes. Put something
    # else there, and the publication refuses at the step that would have replaced it.
    copy_path = os.path.join(str(tmp_path), "docs", "runs", plan["plan_sha256"], "plan.json")
    os.makedirs(os.path.dirname(copy_path), exist_ok=True)
    with open(copy_path, "w", encoding="utf-8") as handle:
        handle.write('{"not": "the approved plan"}\n')
    with pytest.raises(run_evidence.EvidenceError) as refused:
        _publish(tmp_path, stored, mandate)
    assert refused.value.code == "plan_copy_changed"
    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "measuring"
    assert attempt["finished_at"] is None
    assert [failure["code"] for failure in attempt["publication_failures"]] == [
        "plan_copy_changed"]


def test_a_blocked_run_leaves_its_attempt_open_for_the_resume(tmp_path):
    """The named exception, walked: a missing input is supplyable, so the attempt is not ended.

    `input_missing` is the stop a person can resolve. Closing the attempt there would spend a
    claim the resume still needs, so the rule closes every state but the resumable ones and
    this is the resumable one saying so.
    """
    plan, stored = _approved(tmp_path)
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        benchmark.publish_run(
            _results(), stored, path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
            destination=str(tmp_path / "BENCHMARK.md"), directory=str(tmp_path),
            evidence_root=str(tmp_path), mandate=mandate,
            stopped={"code": "input_missing",
                     "detail": "the fixture for xss_reflected positive was not on disk"})
    assert refused.value.code == "not_published"
    attempt = run_evidence.attempt_for(mandate["approval"]["approval_sha256"],
                                       plan["plan_sha256"], str(tmp_path))
    assert attempt["state"] == "measuring"
    assert attempt["finished_at"] is None
    # The refusal itself is still a fact on the attempt: what did not happen is recorded,
    # and what did not end stays open. The resume reads both.
    assert [failure["code"] for failure in attempt["publication_failures"]] == [
        "not_published"]
    # And a reader can tell this open attempt from a failed one without the code table:
    # the failure names the run state it was refused for.
    assert attempt["publication_failures"][0]["run_state"] == "blocked_missing_input"
