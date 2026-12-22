# -*- coding: utf-8 -*-
"""The CI graph: required jobs read from the repository, and a verdict that names the job.

"CI is green" in a message is a claim about a badge. These tests hold the claim that
replaces it: the required jobs come from the branch protection definition or the workflow
at the merge commit, a required job that is skipped, cancelled or absent is not green, and
a re-run is a new attempt beside the failed one rather than a replacement for it.
"""
from __future__ import annotations

import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in os.sys.path:
    os.sys.path.insert(0, ROOT)

from engine import ci_graph  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "ci_evidence_cli", os.path.join(ROOT, "scripts", "ci_evidence.py"))
ci_evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci_evidence)

CI = os.path.join(ROOT, ".github", "workflows", "ci.yml")
SHA = "8bb1065448b475c7262a835604343fefcf92808a"


def _job(name, conclusion="success", steps=None):
    return {"name": name, "status": "completed", "conclusion": conclusion,
            "steps": steps or [{"name": "Run the suite", "conclusion": conclusion}]}


def _run(attempt=1, conclusion="success", jobs=None, sha=SHA, run_id=1):
    return {"id": run_id, "run_attempt": attempt, "head_sha": sha, "status": "completed",
            "conclusion": conclusion, "html_url": "https://example.test/run/%d" % run_id,
            "jobs": jobs if jobs is not None else [
                _job("tests (python 3.10)"), _job("tests (python 3.12)"),
                _job("registry is consistent"), _job("no committed secrets"),
                _job("security_lab image")]}


# --------------------------------------------------------------------------
# The graph
# --------------------------------------------------------------------------
def test_the_repositorys_own_workflow_parses_into_jobs():
    """Triggers are shaped like job ids; reading the whole file turned them into jobs."""
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    assert set(graph["jobs"]) == {"test", "registry", "secrets", "security_lab"}
    assert graph["jobs"]["test"]["name"] == "tests (python ${{ matrix.python-version }})"
    assert all(job["steps"] for job in graph["jobs"].values()), "every job has steps"


def test_a_dependency_on_a_job_that_does_not_exist_is_refused():
    text = "jobs:\n  a:\n    name: a\n    needs: b\n    steps:\n      - run: echo\n"
    with pytest.raises(ci_graph.GraphError) as refused:
        ci_graph.parse_workflow(text, "bad.yml")
    assert refused.value.code == "dangling_need"
    assert "no job b" in refused.value.detail


def test_a_cycle_is_refused():
    text = ("jobs:\n  a:\n    needs: b\n    steps:\n      - run: echo\n"
            "  b:\n    needs: a\n    steps:\n      - run: echo\n")
    with pytest.raises(ci_graph.GraphError) as refused:
        ci_graph.parse_workflow(text, "cycle.yml")
    assert refused.value.code == "cycle"


def test_needs_is_read_from_a_block_list_as_well_as_a_scalar():
    text = ("jobs:\n  a:\n    needs:\n      - b\n      - c\n    steps:\n      - run: echo\n"
            "  b:\n    steps:\n      - run: echo\n  c:\n    steps:\n      - run: echo\n")
    graph = ci_graph.parse_workflow(text, "block.yml")
    assert graph["jobs"]["a"]["needs"] == ["b", "c"]


# --------------------------------------------------------------------------
# Required jobs: read, never written
# --------------------------------------------------------------------------
def test_required_jobs_come_from_the_workflow_when_there_is_no_protection():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    required = ci_graph.required_jobs(graph, None)
    assert required["source"] == "the workflow at the merge commit"
    assert required["jobs"] == sorted(graph["jobs"])


def test_required_jobs_come_from_branch_protection_when_it_can_be_read():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    protection = {"required_status_checks": {"contexts": ["registry is consistent",
                                                          "no committed secrets"]}}
    required = ci_graph.required_jobs(graph, protection)
    assert required["source"] == "branch protection"
    assert required["jobs"] == ["registry", "secrets"]


# --------------------------------------------------------------------------
# The verdict
# --------------------------------------------------------------------------
def test_a_green_run_is_green():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    verdict = ci_graph.evaluate(graph, _run())
    assert verdict["green"] is True
    assert verdict["not_green"] == []


def test_a_skipped_required_job_is_not_green():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    jobs = [_job("tests (python 3.10)"), _job("tests (python 3.12)"),
            _job("registry is consistent"), _job("no committed secrets"),
            _job("security_lab image", conclusion="skipped")]
    verdict = ci_graph.evaluate(graph, _run(jobs=jobs))
    assert verdict["green"] is False
    assert verdict["not_green"] == ["security_lab"]


def test_a_cancelled_required_job_is_not_green():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    jobs = [_job("tests (python 3.10)", conclusion="cancelled"), _job("tests (python 3.12)"),
            _job("registry is consistent"), _job("no committed secrets"),
            _job("security_lab image")]
    verdict = ci_graph.evaluate(graph, _run(jobs=jobs))
    assert verdict["green"] is False
    assert "test" in verdict["not_green"]


def test_a_required_job_the_run_does_not_contain_is_not_green():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    verdict = ci_graph.evaluate(graph, _run(jobs=[_job("tests (python 3.10)")]))
    missing = [row for row in verdict["jobs"] if row["state"] == ci_graph.MISSING]
    assert verdict["green"] is False
    assert missing and missing[0]["instances"] == 0


def test_a_matrix_job_is_green_only_when_every_instance_is():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    jobs = [_job("tests (python 3.10)"),
            _job("tests (python 3.12)", conclusion="failure"),
            _job("registry is consistent"), _job("no committed secrets"),
            _job("security_lab image")]
    verdict = ci_graph.evaluate(graph, _run(jobs=jobs))
    row = next(row for row in verdict["jobs"] if row["job"] == "test")
    assert row["instances"] == 2
    assert row["state"] == "failure"
    assert verdict["green"] is False


def test_the_failing_step_is_named():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    failing = _job("registry is consistent", conclusion="failure",
                   steps=[{"name": "Set up job", "conclusion": "success"},
                          {"name": "tools.json matches data/scripts", "conclusion": "failure"}])
    jobs = [_job("tests (python 3.10)"), _job("tests (python 3.12)"), failing,
            _job("no committed secrets"), _job("security_lab image")]
    verdict = ci_graph.evaluate(graph, _run(jobs=jobs))
    row = next(row for row in verdict["jobs"] if row["job"] == "registry")
    assert row["step"]["step"] == "tools.json matches data/scripts"


def test_a_green_run_on_another_commit_is_not_this_commit():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    record = ci_graph.record(graph, SHA, [_run(sha="0" * 40)])
    assert record["verdict"]["green"] is False
    assert "the commit under review" in record["verdict"]["reason"]


def test_a_rerun_is_a_new_attempt_and_the_failed_one_stays_in_the_record():
    """The record keeps both attempts; the verdict is the newest one's."""
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    failed = _run(attempt=1, conclusion="failure", run_id=1,
                  jobs=[_job("tests (python 3.10)", conclusion="failure"),
                        _job("tests (python 3.12)"), _job("registry is consistent"),
                        _job("no committed secrets"), _job("security_lab image")])
    rerun = _run(attempt=2, conclusion="success", run_id=1)
    record = ci_graph.record(graph, SHA, [failed, rerun])
    assert [attempt["attempt"] for attempt in record["attempts"]] == [1, 2]
    assert record["attempts"][0]["green"] is False
    assert record["verdict"] == {"green": True, "attempt": 2,
                                 "reason": "every required job concluded success on the merge commit"}


def test_an_unfinished_attempt_is_not_green():
    with open(CI, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), "ci.yml")
    running = _run()
    running["status"] = "in_progress"
    record = ci_graph.record(graph, SHA, [running])
    assert record["verdict"]["green"] is False
    assert "has not finished" in record["verdict"]["reason"]


# --------------------------------------------------------------------------
# The command
# --------------------------------------------------------------------------
def test_runs_for_keeps_only_this_workflow_on_this_commit(monkeypatch):
    payload = {"workflow_runs": [
        {"id": 1, "head_sha": SHA, "path": ".github/workflows/ci.yml"},
        {"id": 2, "head_sha": SHA, "path": ".github/workflows/android-emulator.yml"},
        {"id": 3, "head_sha": "0" * 40, "path": ".github/workflows/ci.yml"},
    ]}

    def fake_fetch(url, headers, timeout=20):
        if "/jobs" in url:
            return 200, json.dumps({"jobs": [_job("tests (python 3.10)")]}).encode()
        return 200, json.dumps(payload).encode()

    monkeypatch.setattr(ci_evidence, "_fetch", fake_fetch)
    runs = ci_evidence.runs_for("owner/name", SHA, ".github/workflows/ci.yml")
    assert [run["id"] for run in runs] == [1]
    assert runs[0]["jobs"][0]["name"] == "tests (python 3.10)"


def test_the_gate_exit_codes_are_green_not_green_and_unknown(monkeypatch, capsys):
    def green_fetch(url, headers, timeout=20):
        if "/protection" in url:
            return 404, b""
        if "/jobs" in url:
            return 200, json.dumps({"jobs": [
                _job("tests (python 3.10)"), _job("tests (python 3.12)"),
                _job("registry is consistent"), _job("no committed secrets"),
                _job("security_lab image")]}).encode()
        return 200, json.dumps({"workflow_runs": [
            {"id": 1, "run_attempt": 1, "head_sha": SHA, "status": "completed",
             "conclusion": "success", "path": ".github/workflows/ci.yml"}]}).encode()

    monkeypatch.setattr(ci_evidence, "_fetch", green_fetch)
    assert ci_evidence.main(["--json", "gate", "--repo", "owner/name", "--sha", SHA]) == 0

    def red_fetch(url, headers, timeout=20):
        if "/jobs" in url:
            return 200, json.dumps({"jobs": [
                _job("tests (python 3.10)", conclusion="failure"),
                _job("tests (python 3.12)"), _job("registry is consistent"),
                _job("no committed secrets"), _job("security_lab image")]}).encode()
        if "/protection" in url:
            return 404, b""
        return 200, json.dumps({"workflow_runs": [
            {"id": 1, "run_attempt": 1, "head_sha": SHA, "status": "completed",
             "conclusion": "failure", "path": ".github/workflows/ci.yml"}]}).encode()

    monkeypatch.setattr(ci_evidence, "_fetch", red_fetch)
    assert ci_evidence.main(["--json", "gate", "--repo", "owner/name", "--sha", SHA]) == 1

    monkeypatch.setattr(ci_evidence, "_fetch", lambda url, headers, timeout=20: (200, b'{"workflow_runs": []}'))
    assert ci_evidence.main(["--json", "gate", "--repo", "owner/name", "--sha", SHA]) == 2
    assert "no run of" in capsys.readouterr().err


def test_the_graph_command_prints_the_dependencies(monkeypatch, capsys):
    assert ci_evidence.main(["graph", "--workflow", CI]) == 0
    out = capsys.readouterr().out
    assert "registry" in out and "security_lab" in out
    assert "needs: -" in out
