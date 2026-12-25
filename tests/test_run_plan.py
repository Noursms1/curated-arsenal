# -*- coding: utf-8 -*-
"""The run plan: three records, and a guard that refuses before it publishes.

The acceptance test is first in this file, because it is the one that decides whether
any of the rest is real: change one denominator after the approval, and the executor has
to refuse before it writes a single character into `docs/BENCHMARK.md`. A guard that
publishes anyway is decoration.

Every case has two faces, the refusal and the pass: a check that has only ever been seen
to accept has not been seen to fire.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from engine import net_guard, run_evidence, run_plan  # noqa: E402


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = _load("benchmark_under_test", "scripts/benchmark.py")
run_plan_cli = _load("run_plan_cli", "scripts/run_plan.py")


def _step(tool="xss_reflected", side="positive", served="/reflect?q=1", timeout=45,
          expects_connection=True):
    return {"kind": "measure_control", "tool": tool, "side": side,
            "expect": run_plan.EXPECT[side], "input": {"served": served},
            "timeout_s": timeout, "expects_connection": expects_connection}


def _plan(steps=None, **overrides):
    """A small plan that passes validation, built from the real code hashes.

    The benchmark builder is exercised by its own test below; the cases here need a plan
    they can take apart one field at a time, so they start from a valid one.
    """
    steps = steps if steps is not None else [_step(), _step(side="negative", served="/clean?q=1")]
    positives = sum(1 for step in steps if step.get("side") == "positive")
    negatives = len(steps) - positives
    document = {
        "plan_version": run_plan.PLAN_VERSION,
        "schema": run_plan.SCHEMA,
        "kind": "benchmark",
        "code_commit": run_plan.code_commit(ROOT),
        "dataset": run_plan.BENCHMARK_DATASET,
        "code": [{"path": rel, "sha256": run_plan.file_hash(os.path.join(ROOT, rel))}
                 for rel in ("scripts/benchmark.py", "engine/controls.py")],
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


def _samples(count=2):
    # The served samples in the fixture plan are expected to open a connection, so each one
    # carries the count its guard judged. A sample with no count is a sample that never got
    # there, which the guard now refuses.
    return [{"tool": "xss_reflected", "side": "positive", "state": "true positive",
             "connections": 1},
            {"tool": "xss_reflected", "side": "negative", "state": "true negative",
             "connections": 1}][:count]


# --------------------------------------------------------------------------
# The acceptance test: the gate
# --------------------------------------------------------------------------
def test_changing_one_denominator_after_approval_refuses_before_a_byte_is_written(tmp_path):
    """One sample removed from the plan after the approval, and nothing is published.

    This is the case that failed on 2026-12-22: a table published over denominators that
    the run did not have. The plan is what makes the denominator checkable, and the
    approval is what makes the plan the approved one.
    """
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="ok, run it", directory=str(tmp_path))

    # The same plan with one sample taken out, re-sealed so its own hash is consistent.
    smaller = _plan(steps=[_step()])
    smaller["denominators"] = {"positives": 1, "negatives": 0, "samples": 1}
    smaller = run_plan.seal(smaller)

    with pytest.raises(run_plan.PlanError) as refused:
        run_evidence.authorise(smaller, directory=str(tmp_path))
    assert refused.value.code == "approval_missing", (
        "the approval names the plan it approved; a plan with a different denominator is a "
        "different plan and this approval does not cover it")
    assert smaller["plan_sha256"][:12] in refused.value.detail, (
        "the refusal names the plan that has no approval, so a reader knows which one to approve")
    assert smaller["plan_sha256"] != plan["plan_sha256"]

    # And through the executor that publishes: the destination keeps its bytes.
    destination = tmp_path / "BENCHMARK.md"
    destination.write_text("the published table\n", encoding="utf-8")
    before = destination.read_bytes()
    stored = tmp_path / "tampered.json"
    stored.write_text(json.dumps(smaller), encoding="utf-8")
    with pytest.raises(run_plan.PlanError):
        benchmark.publish_run(_results(), str(stored),
                              path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                              destination=str(destination), directory=str(tmp_path),
                              evidence_root=str(tmp_path))
    assert destination.read_bytes() == before, "not one character of the report changed"


def _results(count=2):
    """Two samples, as `measure()` returns them: one fired, one stayed silent."""
    results = {"xss_reflected": {"version": "1", "status": "green", "sides": 2,
                                 "positive_state": benchmark.TP,
                                 "positive_connections": 1,
                                 "negative_states": [benchmark.TN],
                                 "negative_connections": [1]}}
    if count == 1:
        results["xss_reflected"]["negative_states"] = []
        results["xss_reflected"]["negative_connections"] = []
    return results


def test_the_same_denominator_change_is_refused_even_with_the_approval_in_place(tmp_path):
    """A stale approval copied beside the new plan is still not an approval of it."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    changed = _plan(steps=[_step()])
    changed["denominators"] = {"positives": 1, "negatives": 0, "samples": 1}
    changed = run_plan.seal(changed)
    # Put the old approval where the new plan's directory is: the mistake this catches is
    # a copy, not a person.
    target = run_plan.directory_for(changed["plan_sha256"], str(tmp_path))
    os.makedirs(target, exist_ok=True)
    with open(os.path.join(target, "approval.json"), "w", encoding="utf-8") as handle:
        json.dump(approval, handle)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(changed, directory=str(tmp_path))
    assert refused.value.code == "approval_not_bound"
    assert plan["plan_sha256"][:12] in refused.value.detail
    assert changed["plan_sha256"][:12] in refused.value.detail


def test_an_approved_plan_publishes_and_records_the_hash_of_what_it_wrote(tmp_path):
    """The pass face: the approval holds, the run matches, the report moves into place."""
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    destination = tmp_path / "BENCHMARK.md"
    outcome = benchmark.publish_run(_results(), str(stored),
                                    path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                                    destination=str(destination), directory=str(tmp_path),
                                    evidence_root=str(tmp_path))
    assert destination.is_file()
    assert outcome["written"]["published_sha256"] == run_plan.file_hash(str(destination))
    assert outcome["actual"]["state"] == run_evidence.COMPLETED
    assert outcome["actual"]["approval_sha256"] == outcome["approval"]["approval_sha256"]


# --------------------------------------------------------------------------
# The plan itself
# --------------------------------------------------------------------------
def test_a_fixture_nothing_schedules_cannot_reach_a_plan(monkeypatch):
    """The ssrf_v7 defect: a fixture in engine/controls.py and no row in the matrix.

    The run iterates the matrix, so the fixture never executes and the dataset counts a
    sample that cannot run. The plan refuses to be built, which is the earliest possible
    place to stop it.
    """
    from engine import tool_matrix

    real = tool_matrix.rows()

    def without_one(path=None):
        dropped = dict(real)
        dropped.pop("apk_surface")
        return dropped

    monkeypatch.setattr(tool_matrix, "rows", without_one)
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.build_benchmark_plan(root=ROOT)
    assert refused.value.code == "fixture_unscheduled"
    assert "apk_surface" in refused.value.detail


def test_the_plan_built_from_the_repository_counts_its_own_steps(monkeypatch):
    """The pass face, and the denominators come from the steps rather than a constant."""
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    positives = sum(1 for step in plan["steps"] if step["side"] == "positive")
    negatives = len(plan["steps"]) - positives
    assert plan["denominators"] == {"positives": positives, "negatives": negatives,
                                    "samples": positives + negatives}
    assert plan["fixture_set_hash"] == run_plan.fixture_set_hash(plan["steps"])
    assert {entry["path"] for entry in plan["code"]} == set(run_plan.CODE_PATHS)


def test_an_uncommitted_tree_cannot_be_planned(monkeypatch):
    """A plan names a commit; uncommitted changes are in no commit, so nothing is named."""
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: True)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.build_benchmark_plan(root=ROOT)
    assert refused.value.code == "tree_dirty"


def test_the_plan_hash_covers_the_denominators():
    """Two plans that differ only in a denominator are two plans."""
    one = _plan()
    two = _plan()
    two["denominators"] = dict(one["denominators"])
    two["denominators"]["positives"] = one["denominators"]["positives"] + 1
    assert run_plan.plan_hash(one) != run_plan.plan_hash(two)


def test_a_plan_is_immutable_and_an_edited_one_is_refused(tmp_path):
    """Written once, and an edit after the fact is a different document, not a change."""
    plan = _plan()
    path = run_plan.save(plan, directory=str(tmp_path))
    assert run_plan.save(plan, directory=str(tmp_path)) == path, "the same plan is the same file"
    edited = json.loads(open(path, encoding="utf-8").read())
    edited["steps"][0]["timeout_s"] = 30
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(edited, handle)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.load(path)
    assert refused.value.code == "plan_hash_stale"


def test_a_free_command_is_not_a_step():
    """There is no step whose payload is a command, and a field the kind does not take is
    refused by name rather than ignored."""
    shell = _plan(steps=[{"kind": "shell", "command": "rm -rf /"}])
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(shell)
    assert "unknown_step_kind" in str(refused.value)

    extra = _step()
    extra["command"] = "curl http://example.test"
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(_plan(steps=[extra]))
    assert "unknown_field" in str(refused.value)
    assert "command" in str(refused.value)


def test_a_secret_is_a_name_and_never_a_value():
    """The plan carries the names of the secrets it needs; a value in any field is refused."""
    named = _plan(secrets=[{"name": "HACKERONE_API_TOKEN", "required": True}])
    run_plan.validate(named)

    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(_plan(secrets=[{"name": "ghp_0123456789abcdef"}]))
    assert "secret_name" in str(refused.value)

    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(_plan(temp_files={"path": "/tmp/sk-live-0123456789abcdef"}))
    assert "secret_value_found" in str(refused.value)


def test_a_positive_step_that_expects_silence_is_refused():
    """A fixture built to be found and an expectation of silence are two different claims."""
    step = _step()
    step["expect"] = "silent"
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(_plan(steps=[step]))
    assert "expect" in str(refused.value)


def test_a_plan_about_a_path_outside_the_code_set_is_refused():
    """A plan cannot widen the thing it governs by naming another file."""
    code = [{"path": "app.py", "sha256": "0" * 64}]
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(_plan(code=code))
    assert "code_path" in str(refused.value)


# --------------------------------------------------------------------------
# The actual, and the states it can end in
# --------------------------------------------------------------------------
def test_a_run_that_executed_a_sample_the_plan_does_not_name_is_not_published(tmp_path):
    """A missing sample is not a zero, and the report is not written over it."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(1), requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_missing"
    destination = tmp_path / "BENCHMARK.md"
    destination.write_text("before\n", encoding="utf-8")
    staging = tmp_path / "rendered.md"
    staging.write_text("after\n", encoding="utf-8")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.publish(plan, actual, str(staging), str(destination), root=ROOT,
                             directory=str(tmp_path))
    assert refused.value.code == "not_published"
    assert destination.read_text(encoding="utf-8") == "before\n"


def test_a_fixture_that_did_not_run_blocks_the_run_and_a_changed_hash_needs_a_new_plan(tmp_path):
    """blocked_missing_input resumes when the input arrives - and not when it changes."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    # A plan whose fixture is a file that is not there.
    missing = _plan(steps=[dict(_step(), input={"path": "tests/fixtures/absent.bin",
                                                "sha256": "0" * 64})])
    missing_approval = run_evidence.approve(missing, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(missing, missing_approval, samples=_samples(1), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.BLOCKED_MISSING_INPUT
    assert actual["reason"]["code"] == "input_missing"

    resumed = run_evidence.can_resume(actual, inputs_changed=False)
    assert resumed["allowed"] is True
    changed = run_evidence.can_resume(actual, inputs_changed=True)
    assert changed["allowed"] is False
    assert "new plan" in changed["needs"]
    assert approval["plan_sha256"] != missing["plan_sha256"]


def test_a_request_count_deviation_pauses_for_a_decision_that_is_not_an_approval(tmp_path):
    """paused_needs_decision records the decision against this run and nothing else."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=99,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.PAUSED_NEEDS_DECISION
    assert actual["reason"]["code"] == "request_count_drift"
    assert run_evidence.can_resume(actual)["allowed"] is True
    assert "never approval of a different plan" in run_evidence.can_resume(actual)["why"]


def test_a_failed_guard_is_terminal_for_that_run(tmp_path):
    """The fix is a new run; a resume that erases the failure is not a fix."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 writes=[{"path": "app.py"}], directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "write_outside_permitted"
    assert run_evidence.can_resume(actual)["allowed"] is False
    assert "never a resume" in run_evidence.RESUME[run_evidence.FAILED_GUARD]


def test_a_secret_shaped_value_in_the_output_refuses_publication(tmp_path):
    """Refused, not redacted: a redaction after publication is the same secret published."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 secrets_findings=["ghp_"], directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "secret_value_found"
    assert run_evidence.scan_for_secrets("a report with ghp_abc in it") == ["ghp_"]
    assert run_evidence.scan_for_secrets("a clean report") == []


def test_a_network_attempt_in_disabled_mode_stops_the_run(tmp_path):
    """A request in disabled mode is recorded, not ignored."""
    plan = _plan(network={"mode": "disabled", "scope": [], "expected_hosts": ["127.0.0.1"],
                          "expected_requests": 2, "request_unit": "tool_invocation",
                          "expected_connections": 0})
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = [{"tool": "xss_reflected", "side": "positive", "state": "test run failure",
                "detail": "this application's guard refused 'example.test': this run's target list does not include it, so the request was not sent"},
               _samples(2)[1]]
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 network_attempts=1, directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "network_attempted"


def test_the_code_commit_may_be_older_than_the_commit_that_carries_the_plan(tmp_path):
    """The trap: committing the plan moves HEAD, and the plan still describes the code.

    The guard compares the code paths and the fixtures, and asks only that the commit the
    code came from is in this history. A plan whose code commit is unknown to the branch
    is refused, because that tree is not that code plus commits on top of it.
    """
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    older = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                directory=str(tmp_path), root=ROOT)
    assert older["state"] == run_evidence.COMPLETED

    unknown = _plan(code_commit="0" * 40)
    unknown_approval = run_evidence.approve(unknown, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(unknown, unknown_approval, samples=_samples(2), requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "code_commit_not_in_history"


def test_a_changed_code_path_is_refused_at_execution(tmp_path):
    """A changed path the plan names as code is refused at execution.

    This is the instrument half only: `engine/controls.py` is one of the eight CODE_PATHS.
    The subject half - a tool's own bytes changing while those eight stand still - is
    tests/test_instrument_binding.py::test_a_newer_commit_that_edits_a_tool_and_reseals_it_is_refused_before_the_work,
    which is the case this docstring used to claim for a test that only moved a code path.
    """
    plan = _plan()
    plan["code"] = [{"path": "engine/controls.py", "sha256": "0" * 64}]
    plan = run_plan.seal(plan)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "code_changed"


# --------------------------------------------------------------------------
# The approval record
# --------------------------------------------------------------------------
def test_an_approval_names_a_person_and_is_written_once(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", words="ok", directory=str(tmp_path))
    assert approval["approved_by"] == "Nour"
    assert approval["scope"] == "one_run"
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.approve(plan, "someone else", directory=str(tmp_path))
    assert refused.value.code == "approval_not_immutable"
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.approve(plan, "  ", directory=str(tmp_path))
    assert refused.value.code == "approver_required"


def test_a_one_run_approval_is_spent_by_its_run(tmp_path):
    """A second run is a second decision, even against the same plan."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                        directory=str(tmp_path), root=ROOT)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "approval_used"


def test_a_template_approval_has_to_expire_and_does(tmp_path):
    plan = _plan()
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.approve(plan, "Nour", scope="template", directory=str(tmp_path))
    assert refused.value.code == "template_expiry"

    run_evidence.approve(plan, "Nour", scope="template",
                         expires_at="2026-12-22T20:00:00Z", directory=str(tmp_path))
    run_evidence.authorise(plan, directory=str(tmp_path), at="2026-12-22T19:00:00Z")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path), at="2026-12-22T21:00:00Z")
    assert refused.value.code == "approval_expired"


def test_the_executor_refuses_before_it_measures(monkeypatch, tmp_path):
    """No approval, no requests: the guard is before the work, not after it."""
    measured = {"called": False}

    def fail_measure(*args, **kwargs):
        measured["called"] = True
        raise AssertionError("measure must not run without an approved plan")

    monkeypatch.setattr(benchmark, "measure", fail_measure)
    assert benchmark.main(["--write"]) == 1
    assert measured["called"] is False

    plan = _plan()
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    assert benchmark.main(["--write", "--plan", str(stored), "--plan-dir", str(tmp_path)]) == 1
    assert measured["called"] is False, "a plan nobody approved does not authorise a request"


def test_the_command_line_plans_approves_and_verifies(monkeypatch, tmp_path, capsys):
    """The three records through the command a person actually runs."""
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    assert run_plan_cli.main(["--plan-dir", str(tmp_path), "plan", "benchmark",
                              "--out", str(tmp_path / "plan.json")]) == 0
    assert run_plan_cli.main(["--plan-dir", str(tmp_path), "verify",
                              str(tmp_path / "plan.json")]) == 1, "a plan with no approval"
    assert run_plan_cli.main(["--plan-dir", str(tmp_path), "approve",
                              str(tmp_path / "plan.json"), "--by", "Nour"]) == 0
    assert run_plan_cli.main(["--plan-dir", str(tmp_path), "verify",
                              str(tmp_path / "plan.json")]) == 0
    assert run_plan_cli.main(["--plan-dir", str(tmp_path), "actuals",
                              str(tmp_path / "plan.json")]) == 0
    assert "no execution record" in capsys.readouterr().out


def test_an_inline_fixture_is_a_sample_with_the_content_it_writes(monkeypatch):
    """The two controls whose fixture is the value itself, not a file or a served route.

    multi_decoder_v2 and url_extractor ran in the measurement and were absent from the
    plan, so a plan built from this repository authorised 36 samples for a run that
    measures 38. A fixture the builder could not express is a sample it dropped.
    """
    import hashlib

    from engine import controls

    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    steps = {step["tool"]: step for step in plan["steps"] if step["side"] == "positive"}
    for tool in ("multi_decoder_v2", "url_extractor"):
        assert tool in steps, "%s ran in the measurement and is not a sample in the plan" % tool
        content = controls.CONTROLS[tool]["fixture"]
        assert steps[tool]["input"]["inline"] == hashlib.sha256(content.encode("utf-8")).hexdigest()
        assert steps[tool]["input"]["suffix"] == (controls.CONTROLS[tool].get("fixture_suffix") or "")
    # And the plan's own count now matches what the measurement produces.
    assert plan["denominators"]["positives"] == sum(
        1 for step in plan["steps"] if step["side"] == "positive")


def test_a_fixture_the_builder_cannot_express_refuses_the_plan(monkeypatch):
    """The other face: it refuses instead of vanishing.

    Forcing the builder to fail on one control's fixture must stop the plan, the same way
    a fixture with no matrix row does, and it must name the control.
    """
    real = run_plan._input_for

    def fails_for_one(root, tool, spec):
        return None if tool == "url_extractor" else real(root, tool, spec)

    monkeypatch.setattr(run_plan, "_input_for", fails_for_one)
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.build_benchmark_plan(root=ROOT)
    assert refused.value.code == "fixture_not_expressible"
    assert "url_extractor" in refused.value.detail


def test_an_inline_fixture_that_changed_is_caught_after_the_run(monkeypatch):
    """verify_fixtures re-checks the content, not only the file fixtures."""
    from engine import controls, run_evidence

    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    checked = [entry for entry in run_evidence.verify_fixtures(plan, ROOT)
               if entry["path"].startswith("inline fixture")]
    assert checked, "no inline fixture was verified at all"
    assert all(entry["matches"] for entry in checked)
    spec = dict(controls.CONTROLS["url_extractor"])
    monkeypatch.setitem(controls.CONTROLS, "url_extractor",
                        dict(spec, fixture="a different fixture entirely\n"))
    changed = [entry for entry in run_evidence.verify_fixtures(plan, ROOT)
               if entry["path"] == "inline fixture for url_extractor"]
    assert changed and changed[0]["matches"] is False


# --------------------------------------------------------------------------
# The record is in the tree, and the permitted list is the set of writes
# --------------------------------------------------------------------------
def test_the_plan_permits_only_the_writes_the_run_makes(monkeypatch):
    """Every file the run writes is in the list, including the ones named after the run.

    The defect this replaces: the list named two tree paths nothing wrote and omitted the
    receipt, so a receipt existed where nobody declared it.
    """
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    kinds = [entry["kind"] for entry in plan["writes"]]
    # The approval is an input to the run, not one of its writes: it is recorded by the
    # person who gave it, before the run starts, and a permitted list that included it would
    # authorise the run to write a decision it never made.
    # "instrument" is the manifest of the measured subject: written by the plan generator
    # beside the plan, and permitted here because it is the file the plan's own hash names.
    assert kinds == ["report", "plan", "instrument", "execution record", "receipt", "attempts"]
    assert not any("approval" in entry["path"] for entry in plan["writes"])
    assert plan["writes"][0]["path"] == "docs/BENCHMARK.md"
    for entry in plan["writes"][1:]:
        assert entry["path"].startswith("docs/runs/<plan>/")
        assert not os.path.isabs(entry["path"]) and ".." not in entry["path"].split("/")

    resolved = run_plan.permitted_paths(plan, "run-abc123")
    assert "<run>" not in " ".join(resolved) and "<plan>" not in " ".join(resolved)
    assert any(path.endswith("/actual-run-abc123.json") for path in resolved)
    assert any(path.endswith("/receipt-run-abc123.json") for path in resolved)
    assert all(path.startswith("docs/") for path in resolved)


def test_the_receipt_lands_where_the_plan_says_it_does(tmp_path):
    """The record paths are in the tree, and the run's own writes are the permitted set."""
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    outcome = benchmark.publish_run(_results(), str(stored),
                                    path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                                    destination=str(tmp_path / "BENCHMARK.md"),
                                    directory=str(tmp_path), evidence_root=str(tmp_path))
    run_id = outcome["actual"]["run_id"]
    permitted = set(run_plan.permitted_paths(plan, run_id))
    written = {entry["path"] for entry in outcome["actual"]["writes"]}
    assert written == permitted
    receipt = tmp_path / plan["plan_sha256"] / ("receipt-%s.json" % run_id)
    assert receipt.is_file(), "the receipt is not where the run's records live"
    record = tmp_path / plan["plan_sha256"] / ("actual-%s.json" % run_id)
    assert record.is_file()
    # With no override the records live in the tree, beside the report they describe.
    assert run_evidence.records_dir(plan["plan_sha256"], root="/srv/arsenal") == \
        "/srv/arsenal/docs/runs/%s" % plan["plan_sha256"]
    assert run_evidence.records_dir(plan["plan_sha256"], directory=str(tmp_path)) == \
        str(tmp_path / plan["plan_sha256"])


# --------------------------------------------------------------------------
# The fixture files the run writes outside the tree are declared, recorded, removed
# --------------------------------------------------------------------------
def test_the_plan_declares_the_fixture_files_the_run_writes(monkeypatch):
    """Every fixture the run writes, declared before the run rather than after.

    Four inline fixtures (two positive, two twins) and thirteen copied ones, counted
    from the control table rather than typed: the number is the fixture set, and the
    fixture set is what a run measures. The thirteenth is the deep reader's planted
    package, which is a file rather than inline text.
    """
    from engine import controls

    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    declared = plan["temp_files"]
    # Every fixture the run writes is a sample the plan names, and a twin is a sample:
    # a negative fixture the plan could not count would run unaccounted for.
    fixtures = [spec for spec in controls.CONTROLS.values()]
    for twin in controls.NEGATIVE_TWINS.values():
        fixtures.extend(twin if isinstance(twin, list) else [twin])
    assert declared["inline"] == sum(1 for spec in fixtures
                                     if isinstance(spec, dict)
                                     and isinstance(spec.get("fixture"), str))
    assert declared["copied"] == sum(1 for spec in fixtures
                                     if isinstance(spec, dict) and "fixture_path" in spec)
    assert declared["inline"] == 4 and declared["copied"] == 13
    assert declared["count"] == 17 and declared["deleted"] is True
    assert declared["path"] == tempfile.gettempdir()
    assert "record" in declared["recorded"]


def test_a_fixture_file_is_removed_at_the_end_and_the_record_says_so(tmp_path, monkeypatch):
    """The pass face: written, tracked, removed, and the count is in the record."""
    from engine import controls

    path = controls.fixture_for("url_extractor")
    assert path and os.path.isfile(path)
    assert path in controls.written_files(), "a file written outside the tree was not tracked"
    outcome = controls.remove_written_files()
    assert path in outcome["removed"] and outcome["failed"] == []
    assert not os.path.exists(path)
    assert controls.written_files() == []
    # A second call is empty rather than an error: a run that removed them has nothing to do.
    assert controls.remove_written_files() == {"removed": [], "failed": []}


def test_the_run_record_carries_what_was_removed(tmp_path):
    """The record names the deletion, so a reader does not have to trust that it happened."""
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    outcome = benchmark.publish_run(_results(), str(stored),
                                    path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                                    destination=str(tmp_path / "BENCHMARK.md"),
                                    directory=str(tmp_path), evidence_root=str(tmp_path),
                                    temp_files={"removed": ["/tmp/one"], "failed": []})
    assert outcome["actual"]["temp_files"] == {"removed": ["/tmp/one"], "failed": []}


def test_a_plan_nobody_approved_has_no_approval_file_and_no_record(tmp_path):
    """The refusal is the state: no approval file, no record, and the run does not start.

    A published approval carrying a person's name against a hash they refused is the one
    artifact that must never exist, so absence is what the guard produces rather than a gap
    somebody could mistake for a directory that is merely incomplete.
    """
    plan = _plan()
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "approval_missing"
    assert not (tmp_path / "approval.json").exists()
    assert run_evidence.actuals(plan["plan_sha256"], directory=str(tmp_path)) == []


# --------------------------------------------------------------------------
# The connections floor: below it stops, above it is recorded, unknown refuses
# --------------------------------------------------------------------------
def _floor_plan(floor):
    return _plan(network={"mode": "local_only", "scope": ["127.0.0.1"],
                          "expected_hosts": ["127.0.0.1"],
                          "expected_requests": 2, "request_unit": "tool_invocation",
                          "expected_connections": floor})


def _one_expected_zero_plan():
    """A plan with one served sample and one that reads a file and never connects."""
    steps = [_step(),
             _step(side="negative", served="/clean?q=1", expects_connection=False)]
    return _plan(steps=steps)


def test_a_sample_that_never_connected_is_not_hidden_by_another_that_connected_twice(tmp_path):
    """The owner's exact scenario: the total is unchanged, and the run must still fail.

    One sample expected to connect judges zero and another judges two, so the sum is the same
    as two samples judging one each. A total check passes here; a per-sample check does not.
    """
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0]["connections"] = 0
    samples[1]["connections"] = 2
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_no_connection"
    assert sum(sample["connections"] for sample in samples) == 2, "the total did not move"


def test_a_sample_expected_to_connect_and_connecting_publishes(tmp_path):
    """The pass face: every expected-connect sample judged at least one connection."""
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.COMPLETED


def test_a_sample_that_should_not_connect_and_did_is_a_refusal(tmp_path):
    """The other side of the same rule: an unexpected connection is a deviation."""
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    plan = _one_expected_zero_plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[1]["connections"] = 3
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "unexpected_connection"


# --------------------------------------------------------------------------
# The refusal codes that no test had seen refuse
# Each of these was a row in the contract table with an empty fourth column.
# --------------------------------------------------------------------------
def test_a_plan_file_that_is_not_json_is_refused_as_unreadable(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text("{not json at all", encoding="utf-8")
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.load(str(path))
    assert refused.value.code == "plan_unreadable"


def test_a_plan_file_that_is_a_list_is_not_a_plan(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.load(str(path))
    assert refused.value.code == "plan_not_a_document"


def test_a_second_plan_at_the_same_hash_is_refused_as_not_immutable(tmp_path):
    plan = _plan()
    target = tmp_path / plan["plan_sha256"]
    target.mkdir(parents=True)
    other = _plan()
    other["steps"][0]["timeout_s"] = 30
    other["plan_sha256"] = run_plan.plan_hash(other)
    (target / "plan.json").write_text(json.dumps(other), encoding="utf-8")
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.save(plan, directory=str(tmp_path))
    assert refused.value.code == "plan_not_immutable"


def test_an_approval_edited_after_it_was_written_is_refused(tmp_path):
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    path = tmp_path / plan["plan_sha256"] / "approval.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    record["words"] = "go, and also change the denominators"
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=str(tmp_path))
    assert refused.value.code == "approval_edited"


def test_an_approval_scope_that_is_neither_one_run_nor_template_is_refused(tmp_path):
    plan = _plan()
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.approve(plan, "Nour", scope="forever", directory=str(tmp_path))
    assert refused.value.code == "approval_scope"


def test_a_decision_without_a_person_who_took_it_is_refused(tmp_path):
    plan = _plan()
    run_plan.save(plan, directory=str(tmp_path), root=ROOT)
    paused = run_evidence.record(plan, {}, samples=_samples(2), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert paused["state"] == run_evidence.PAUSED_NEEDS_DECISION, paused["reason"]
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.decide(plan, paused, "go ahead", "", directory=str(tmp_path))
    assert refused.value.code == "decider_required"


def test_a_decision_edited_after_it_was_written_is_refused(tmp_path):
    plan = _plan()
    run_plan.save(plan, directory=str(tmp_path), root=ROOT)
    paused = run_evidence.record(plan, {}, samples=_samples(2), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert paused["state"] == run_evidence.PAUSED_NEEDS_DECISION, paused["reason"]
    edited = {"run_id": paused["run_id"], "decision": "go ahead",
              "decided_by": "Nour", "decision_sha256": "0" * 64}
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.resume(plan, paused, samples=_samples(2), requests=2,
                            decision_record=edited, directory=str(tmp_path))
    assert refused.value.code == "decision_edited"


def test_a_sample_with_no_state_is_a_refusal_to_publish(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0] = {"tool": samples[0]["tool"], "side": samples[0]["side"], "state": "",
                  "connections": 1}
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_unstated"


def test_a_run_stopped_on_a_changed_plan_hash_is_a_failed_guard(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 stopped={"code": "plan_hash_changed",
                                          "detail": "the approval names another hash"},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "plan_hash_changed"


def test_publishing_a_report_that_was_never_rendered_is_refused(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 directory=str(tmp_path), root=ROOT)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.publish(plan, actual, str(tmp_path / "never-rendered.md"),
                             "docs/BENCHMARK.md", directory=str(tmp_path), root=str(tmp_path))
    assert refused.value.code == "nothing_to_publish"


def test_an_execution_record_written_twice_is_refused(tmp_path):
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    first = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                directory=str(tmp_path), root=ROOT)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                            directory=str(tmp_path), root=ROOT, run_id=first["run_id"])
    assert refused.value.code == "actual_not_immutable"


def test_a_network_mode_outside_the_contract_is_refused(tmp_path):
    plan = _plan(network={"mode": "open", "scope": [], "expected_connections": 0,
                          "expected_requests": 2, "request_unit": "tool_invocation"})
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.save(plan, directory=str(tmp_path))
    assert refused.value.code == "network_mode"


def test_a_write_path_outside_the_tree_is_refused(tmp_path):
    plan = _plan(writes=[{"path": "/etc/passwd", "kind": "report"}])
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.save(plan, directory=str(tmp_path))
    assert refused.value.code == "write_path"


def test_a_fixture_path_that_is_not_there_is_refused(tmp_path):
    from engine import controls

    spec = dict(controls.CONTROLS["apk_surface"])
    spec["fixture_path"] = "tests/fixtures/apk_surface/not-there.apk"
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan._input_for(ROOT, "apk_surface", spec)
    assert refused.value.code == "fixture_missing"


def test_a_tree_with_no_commit_cannot_name_one(tmp_path):
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.code_commit(str(tmp_path))
    assert refused.value.code == "no_commit"


# --------------------------------------------------------------------------
# Precedence, and the stage in the name: the owner's ruling of 2026-12-23
# --------------------------------------------------------------------------
def test_a_write_refusal_outranks_a_pause_and_the_drift_stays_listed(tmp_path):
    """A refusal and a drift together is a refusal; the drift is recorded, not prettified."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0] = {"tool": samples[0]["tool"], "side": samples[0]["side"], "state": "",
                  "connections": 1}
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_unstated"
    codes = [item["code"] for item in actual["deviations"]]
    assert "request_count_drift" in codes, "the drift was dropped instead of recorded"
    assert actual["state"] != run_evidence.PAUSED_NEEDS_DECISION


def test_a_drift_alone_still_pauses(tmp_path):
    """The narrow claim survives: one deviation, and a decision can resolve it."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=1,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.PAUSED_NEEDS_DECISION
    assert actual["reason"]["code"] == "request_count_drift"


def test_a_stop_by_the_executor_on_the_request_count_is_its_own_terminal_code(tmp_path):
    """request_count_stop: the samples did not complete, so a decision cannot complete them."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 stopped={"code": "request_count_drift",
                                          "detail": "the executor stopped before the next call"},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "request_count_stop"


def test_a_stop_wins_over_a_drift_found_afterwards(tmp_path):
    """Both present: the stop names the state, and the drift is still in the list."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=1,
                                 stopped={"code": "request_count_drift", "detail": "stopped"},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "request_count_stop"
    codes = [item["code"] for item in actual["deviations"]]
    assert "request_count_drift" in codes


def test_a_run_blocked_before_work_is_not_a_failed_guard_for_having_no_samples(tmp_path):
    """A run that never started has no samples; that is the block, not a missing sample."""
    plan = _plan()
    run_plan.save(plan, directory=str(tmp_path), root=ROOT)
    actual = run_evidence.record(plan, {}, samples=[], requests=0,
                                 stopped={"code": "input_missing", "detail": "the fixture is not there"},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.BLOCKED_MISSING_INPUT
    assert actual["reason"]["code"] == "input_missing"


def test_fixture_files_left_behind_refuse_the_write(tmp_path):
    """Cleanup that did not happen is a deviation in the record, not housekeeping."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 temp_files={"written": ["/tmp/a", "/tmp/b"],
                                             "removed": ["/tmp/a"], "failed": []},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "fixture_files_left"


def test_fixture_files_all_removed_publish(tmp_path):
    """The pass face: written and removed, and the run is not refused for it."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 temp_files={"written": ["/tmp/a"], "removed": ["/tmp/a"],
                                             "failed": []},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.COMPLETED


def test_a_fixture_file_that_would_not_go_refuses_the_write(tmp_path):
    """A deletion that failed is named, with the path."""
    plan = _plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    actual = run_evidence.record(plan, {"approval": approval}, samples=_samples(2), requests=2,
                                 temp_files={"written": ["/tmp/a"], "removed": [],
                                             "failed": [{"path": "/tmp/a", "why": "permission denied"}]},
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "fixture_files_left"
    assert "/tmp/a" in actual["reason"]["detail"]


def test_the_plan_declares_what_each_stage_writes(monkeypatch):
    """Plan generation, approval and the run each write their own files, and plan.json twice."""
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    stages = plan["stage_writes"]
    assert stages["plan generation"] == ["docs/runs/<plan>/plan.json",
                                         "docs/runs/<plan>/instrument.json"]
    assert stages["approval"] == ["docs/runs/<plan>/approval.json"]
    assert "docs/BENCHMARK.md" in stages["run"]
    assert "docs/runs/<plan>/plan.json" in stages["run"]
    assert "twice" in stages["note"]
    run_paths = [entry["path"] for entry in plan["writes"]]
    # The permitted list is every path this plan may write, across the stages that write:
    # the generator writes the plan and its instrument manifest, the run writes the report
    # and its own records.
    assert sorted(run_paths) == sorted(set(stages["plan generation"]) | set(stages["run"]))


def test_a_plan_copy_that_is_not_the_approved_plan_refuses_the_write(tmp_path):
    """The approval is bound to the plan's hash, so its copy beside the record must match."""
    plan = _plan()
    run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    # The copy the planner wrote is edited in place: same path, different bytes.
    copy = tmp_path / "docs" / "runs" / plan["plan_sha256"] / "plan.json"
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(json.dumps(dict(plan, dataset="controls-v1"), indent=2), encoding="utf-8")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        benchmark.publish_run(_results(), str(stored),
                              path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                              destination=str(tmp_path / "BENCHMARK.md"),
                              directory=str(tmp_path), evidence_root=str(tmp_path))
    assert refused.value.code == "plan_copy_changed"


def _refused(cause, host="127.0.0.1", reason="the guard refused it"):
    """One refusal as the guard records it: verdict, cause and words."""
    return {"host": host, "port": 8000, "claimed_host": None, "cause": cause,
            "reason": reason}


def test_a_crashed_sample_stops_the_run_and_is_not_read_as_a_negative(tmp_path):
    """A tool that broke measured nothing, and the stop says so.

    It is not a negative and not a confirmed zero: a sample that crashed after it connected
    would otherwise pass the connection check and publish as a sample that found nothing.
    """
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0] = {"tool": "xss_reflected", "side": "positive", "state": "test run failure",
                  "connections": 0, "refusals": [],
                  "detail": "no JSON report (exit 1, stderr 'Traceback')"}
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_incomplete"
    assert "xss_reflected" in actual["reason"]["detail"]


def test_a_crash_after_a_connection_still_stops_the_run_for_incompleteness(tmp_path):
    """The connection check passes and the run still does not publish.

    The sample did reach the fixture server, so nothing about its connection is wrong. What
    is wrong is that it produced no result, and the code says that and not connection.
    """
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0] = {"tool": "xss_reflected", "side": "positive", "state": "test run failure",
                  "connections": 1, "refusals": [],
                  "detail": "timed out after 45 seconds"}
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_incomplete"
    codes = {item["code"] for item in actual["deviations"]}
    assert "sample_no_connection" not in codes


def test_a_crashed_expected_zero_sample_is_incomplete_not_confirmed_zero(tmp_path):
    """The five expected-zero samples are not exempt: a crash there is still no measurement."""
    plan = _one_expected_zero_plan()
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = [{"tool": "xss_reflected", "side": "positive", "state": "true positive",
                "connections": 1, "refusals": [], "detail": ""},
               {"tool": "xss_reflected", "side": "negative", "state": "test run failure",
                "connections": 0, "refusals": [], "detail": "no JSON report (exit 2)"}]
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "sample_incomplete"
    assert "negative" in actual["reason"]["detail"]


def test_a_target_the_plan_declares_but_does_not_scope_pauses_for_a_decision(tmp_path):
    """The plan contradicts itself: its fixture goes somewhere its own scope excludes.

    Nothing left the scope. A person says which side to correct, so this pauses.
    """
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0] = {"tool": "xss_reflected", "side": "positive", "state": "test run failure",
                  "connections": 0,
                  "refusals": [_refused(net_guard.UNDECLARED_TARGET,
                                        reason="'127.0.0.1' is the target this run's plan "
                                               "declares for its fixture and it is not in the "
                                               "plan's own scope (10.0.0.5)")],
                  "detail": "this application's guard refused '127.0.0.1': this run's target list does not include it, so the request was not sent"}
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 network_undeclared=1, directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.PAUSED_NEEDS_DECISION
    assert actual["reason"]["code"] == "scope_drift"


def test_an_attempt_outside_the_approved_scope_stops_the_run(tmp_path):
    """Something tried to leave the scope it was given. The guard blocked it; the run stops.

    This is not the pause: no decision taken afterwards makes an attempt that already
    happened authorised.
    """
    plan = _floor_plan(2)
    approval = run_evidence.approve(plan, "Nour", directory=str(tmp_path))
    samples = _samples(2)
    samples[0] = {"tool": "xss_reflected", "side": "positive", "state": "test run failure",
                  "connections": 0,
                  "refusals": [_refused(net_guard.OUTSIDE_APPROVED_SCOPE, host="example.test",
                                        reason="an attempt to reach 'example.test' was made "
                                               "and it is outside the approved scope")],
                  "detail": "this application's guard refused 'example.test': this run's target list does not include it, so the request was not sent"}
    actual = run_evidence.record(plan, {"approval": approval}, samples=samples, requests=2,
                                 network_attempts=1, directory=str(tmp_path), root=ROOT)
    assert actual["state"] == run_evidence.FAILED_GUARD
    assert actual["reason"]["code"] == "network_attempted"
    codes = {item["code"] for item in actual["deviations"]}
    assert "scope_drift" not in codes


def test_a_refusal_is_read_from_the_guard_log_and_not_from_the_sample_reason(tmp_path):
    """The field that decides is measured, not written.

    A sample whose reason repeats the guard's words but whose guard log shows no refusal is
    a tool making a claim, and it gets no exemption. The reverse - a refusal the guard
    recorded and a reason that says nothing - is still a refusal, because the guard is the
    party that decided.
    """
    claimed = {"xss_reflected": {
        "status": "active", "version": "?", "sides": 1,
        "positive": "http://127.0.0.1:1/reflect", "negatives": [],
        "positive_state": "test run failure", "positive_connections": 0,
        "positive_refusals": [],
        "positive_reason": "'example.test' is not in this run scope, so the request was not "
                           "sent (OutOfScope)"}}
    sample = benchmark.samples_from(claimed)[0]
    assert sample["refusals"] == [], (
        "a tool's own words were taken as the guard's verdict: %r" % (sample,))
    assert run_evidence.undeclared_targets([sample]) == 0
    assert run_evidence.network_attempts([sample]) == 0

    recorded = {"xss_reflected": {
        "status": "active", "version": "?", "sides": 1,
        "positive": "http://127.0.0.1:1/reflect", "negatives": [],
        "positive_state": "test run failure", "positive_connections": 0,
        "positive_refusals": [_refused(net_guard.OUTSIDE_APPROVED_SCOPE)],
        "positive_reason": "no JSON report (exit 1)"}}
    sample = benchmark.samples_from(recorded)[0]
    assert sample["refusals"], "the guard's own refusal was not carried into the sample"
    assert run_evidence.network_attempts([sample]) == 1




def test_publishing_with_the_mandate_the_run_holds_does_not_claim_the_approval_twice(tmp_path):
    """The first complete run of the success path found this: the CLI authorised, measured,
    then authorised again to publish, and the second call found its own claim on the one-run
    approval and refused the run it had just made.

    The claim is taken once, by the run that owns it. A command that authorised before it
    measured hands that mandate to the publish step.
    """
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    destination = tmp_path / "BENCHMARK.md"
    outcome = benchmark.publish_run(_results(), str(stored),
                                    path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                                    destination=str(destination), directory=str(tmp_path),
                                    evidence_root=str(tmp_path), mandate=mandate)
    assert destination.is_file()
    assert outcome["actual"]["state"] == run_evidence.COMPLETED
    assert outcome["actual"]["approval_sha256"] == mandate["approval"]["approval_sha256"]


def test_a_mandate_taken_for_another_plan_is_refused(tmp_path):
    """Handing over a mandate does not widen it: it names the plan it was taken for."""
    plan = _plan()
    run_evidence.approve(plan, "Nour", words="go", directory=str(tmp_path))
    stored = tmp_path / "plan.json"
    stored.write_text(json.dumps(plan), encoding="utf-8")
    mandate = run_evidence.authorise(plan, directory=str(tmp_path))
    other = _plan(dataset="controls-v1")
    # A mandate that is internally consistent and still names another plan: the hash is
    # recomputed, so this is not caught as an edit. It is caught as what it is.
    mandate["plan_sha256"] = other["plan_sha256"]
    mandate["mandate_sha256"] = run_evidence.mandate_sha256(
        mandate["approval"]["approval_sha256"], other["plan_sha256"],
        mandate["reservation"], mandate["attempt_id"])
    with pytest.raises(run_evidence.EvidenceError) as refused:
        benchmark.publish_run(_results(), str(stored),
                              path=os.path.join(ROOT, "docs", "BENCHMARK.md"),
                              destination=str(tmp_path / "BENCHMARK.md"),
                              directory=str(tmp_path), evidence_root=str(tmp_path),
                              mandate=mandate)
    assert refused.value.code == "approval_scope"


def test_the_same_content_hashes_the_same_twice(monkeypatch):
    """A real regeneration, not a re-read: the hash is reproducible from the content.

    The defect: created_at was inside the document, so two generations of the same tree a
    second apart produced two hashes and a person was asked to approve a number that
    described a moment rather than a plan.
    """
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    first = run_plan.build_benchmark_plan(root=ROOT)
    second = run_plan.build_benchmark_plan(root=ROOT)
    assert first["plan_sha256"] == second["plan_sha256"], (
        "two generations of the same content hashed differently")
    assert "created_at" not in first
    assert run_plan.plan_hash(json.loads(json.dumps(first))) == first["plan_sha256"]


def test_a_plan_that_carries_a_creation_time_is_refused():
    """The timestamp lives beside the plan, where the hash does not pretend to cover it."""
    plan = _plan()
    plan["created_at"] = "2026-12-23T00:00:00Z"
    plan["plan_sha256"] = run_plan.plan_hash(plan)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(plan, root=ROOT)
    assert refused.value.code == "created_at"


def test_the_generation_time_is_recorded_beside_the_plan_and_not_in_it(tmp_path, monkeypatch):
    """generated.json says when this content was first generated; the plan says what it is."""
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    code = run_plan_cli.main(["--plan-dir", str(tmp_path), "plan", "benchmark",
                              "--out", str(tmp_path / "copy.json")])
    assert code == 0
    plan = json.load(open(str(tmp_path / "copy.json"), encoding="utf-8"))
    generated = os.path.join(str(tmp_path), plan["plan_sha256"], "generated.json")
    assert os.path.isfile(generated), generated
    record = json.load(open(generated, encoding="utf-8"))
    assert record["plan_sha256"] == plan["plan_sha256"]
    assert record["generated_at"]
    assert "created_at" not in plan


def test_the_sidecar_is_written_by_save_so_every_path_that_stores_a_plan_dates_it(tmp_path,
                                                                                monkeypatch):
    """Not the CLI's private habit: the one function that writes a plan on disk dates it.

    A programmatic caller that saves gets the record; a caller that only builds a plan in
    memory has nothing on disk and dates nothing. The first generation of a hash keeps its
    time, so saving the same plan again does not rewrite it.
    """
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    stored = run_plan.save(plan, directory=str(tmp_path))
    sidecar = os.path.join(os.path.dirname(stored), run_plan.GENERATED_NAME)
    assert os.path.isfile(sidecar)
    first = json.load(open(sidecar, encoding="utf-8"))
    assert first["plan_sha256"] == plan["plan_sha256"]
    assert first["generated_at"]
    run_plan.save(plan, directory=str(tmp_path))
    assert json.load(open(sidecar, encoding="utf-8")) == first, (
        "saving the same plan again rewrote the generation time")


def test_a_stored_plan_loads_back_to_the_hash_it_was_saved_under(tmp_path):
    """Generate, save, load: the document that comes back is the one that went in, and the
    sidecar beside it names that hash.

    The hash is only a contract if a stored plan can be read back to it. Two things can
    break that without any file changing: a loader that reads the document under different
    rules than the writer sealed it with, and a sidecar naming a plan that is no longer the
    one beside it. Either makes the approval's hash unverifiable at the moment it is needed,
    which is the moment after something has gone wrong.
    """
    plan = _plan()
    stored = run_plan.save(plan, directory=str(tmp_path), root=ROOT)
    loaded = run_plan.load(stored, root=ROOT)
    assert loaded == plan, "the plan read back is not the plan written"
    assert loaded["plan_sha256"] == run_plan.plan_hash(loaded) == plan["plan_sha256"]
    sidecar = json.load(open(os.path.join(os.path.dirname(stored), run_plan.GENERATED_NAME),
                            encoding="utf-8"))
    assert sidecar["plan_sha256"] == loaded["plan_sha256"], (
        "the sidecar names %s and the plan that loads beside it hashes to %s"
        % (sidecar["plan_sha256"], loaded["plan_sha256"]))



def test_the_generated_plan_round_trips_through_disk_unchanged(tmp_path, monkeypatch):
    """The real document, not a small fixture: thirty-eight steps, their inputs and their
    hashes, written and read back to the same hash.

    A small plan can round-trip while the generated one cannot - a fixture path with a
    non-ASCII byte, a nested input that the writer orders differently from the reader, a
    number that arrives as something else. The plan that gets approved is the generated one,
    so the generated one is the one this test stores and reloads.
    """
    monkeypatch.setattr(run_plan, "tree_dirty", lambda root=ROOT: False)
    plan = run_plan.build_benchmark_plan(root=ROOT)
    stored = run_plan.save(plan, directory=str(tmp_path))
    loaded = run_plan.load(stored, root=ROOT)
    assert loaded == plan, "the generated plan read back is not the plan that was written"
    assert loaded["plan_sha256"] == run_plan.plan_hash(loaded)
    sidecar = json.load(open(os.path.join(os.path.dirname(stored), run_plan.GENERATED_NAME),
                            encoding="utf-8"))
    assert sidecar["plan_sha256"] == loaded["plan_sha256"], (
        "the sidecar names %s and the generated plan that loads beside it hashes to %s"
        % (sidecar["plan_sha256"], loaded["plan_sha256"]))
    assert len(loaded["steps"]) == loaded["denominators"]["samples"] > 1


# --------------------------------------------------------------------------
# The canonical form, pinned
# --------------------------------------------------------------------------
# A known document, the exact bytes `canonical()` must produce for it, and the hash of
# those bytes. Every rule in the docstring has a place in this text:
#
#   sorted keys, at every depth      "a" < "big" < "ctl" < "nested" < "z", and inside
#                                    "nested", "alpha" < "beta"
#   no whitespace between tokens     `,` and `:` with nothing after them
#   UTF-8 characters, not escapes    "é", "β" and "→" appear as themselves
#   control characters are escaped   the 0x01 in "ctl" is the six characters \u0001
#   integers only, written in full   -1, 0 and a thirty-digit integer, no exponent
#   true, false, null                the only literals
#
# If any of that changes, this test fails here rather than every hash in the project
# changing silently and every approval in the record becoming unverifiable.
CANONICAL_FIXTURE = {
    "a": [1, 0, -1, True, False, None],
    "big": 123456789012345678901234567890,
    "ctl": "a\u0001b",
    "nested": {"beta": "β", "alpha": "é"},
    "z": "a→b",
}
CANONICAL_TEXT = ('{"a":[1,0,-1,true,false,null],"big":123456789012345678901234567890,'
                  '"ctl":"a\\u0001b","nested":{"alpha":"é","beta":"β"},"z":"a→b"}')
CANONICAL_SHA256 = "a6ee7260185ce710fdec2469adf85a0eaf4436422a4d4dfb6609b13cbb3d6b07"


def test_the_canonical_form_is_pinned_by_a_known_document():
    """The bytes, not just the hash: a changed escaping rule is a change to every hash in
    the project, and this names which rule moved."""
    assert run_plan.canonical(CANONICAL_FIXTURE) == CANONICAL_TEXT
    # The hash is of the literal text, not of whatever the code happens to produce: this
    # line recomputes it from the pinned bytes, so the two literals check each other.
    assert hashlib.sha256(CANONICAL_TEXT.encode("utf-8")).hexdigest() == CANONICAL_SHA256
    assert run_plan.plan_hash(CANONICAL_FIXTURE) == CANONICAL_SHA256


def test_the_simplest_document_hashes_to_its_pinned_value():
    """One key, one value, one hash. A reader reimplementing the form has a second, tiny
    case to check against, and a change to the form cannot hide in a large document."""
    assert run_plan.canonical({"k": "v"}) == '{"k":"v"}'
    assert run_plan.plan_hash({"k": "v"}) == (
        "666c1aa02e8068c6d5cc1d3295009432c16790bec28ec8ce119d0d1a18d61319")


def test_the_hash_field_itself_is_outside_the_hash():
    """`plan_sha256` is removed before hashing, so the same content seals to the same hash
    however many times it is sealed - and a document carrying a different hash for the same
    content is a document that was edited."""
    once = run_plan.seal(dict(CANONICAL_FIXTURE))
    twice = run_plan.seal(dict(once))
    assert once == twice
    assert run_plan.plan_hash(once) == CANONICAL_SHA256
    assert run_plan.plan_hash(twice) == CANONICAL_SHA256


@pytest.mark.parametrize("value", [0.0, -0.0, 1.5, float("nan"), float("inf")])
def test_no_float_has_a_canonical_form_negative_zero_included(value):
    """Negative zero is the case worth naming: it compares equal to 0 and prints as -0.0,
    so a form that accepted it would carry two spellings of one value into a hash. It is
    refused like every other float rather than normalised to 0, because normalising is a
    rule a reader has to know and cannot see in the document."""
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.canonical({"n": value})
    assert refused.value.code == "canonical_number"
