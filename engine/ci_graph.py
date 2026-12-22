# -*- coding: utf-8 -*-
"""CI as a graph of jobs, read from the workflow, and checked against the run.

"CI is green" in a message is a claim about a badge. It is not a claim about a commit,
and on 2026-12-22 a green was reported for a run that had not finished on the commit it
was reported for. The badge is a colour; what a reader needs is the graph.

Three facts make the graph, and all three are read rather than typed:

* **the required jobs** come from the branch protection definition when it can be read,
  and from the workflow at the merge commit otherwise. A list of required jobs written
  into the evidence record would be a claim about the repository made by whoever wrote
  the record, which is the thing this replaces.
* **the dependencies** are the `needs:` edges in the workflow, so a reader can see which
  job was allowed to run before which, and which one stopped the rest.
* **the attempts** are every run of that workflow on that commit. A re-run is a new
  attempt beside the failed one, never a replacement: a record that keeps only the
  latest attempt cannot show that the first one failed.

A required job is green only when it concluded `success`. `skipped`, `cancelled`,
`neutral` and `failure` are all not green, and so is a job the run does not contain: a
required job that did not run is the one case where "no result" reads as a pass.

The workflow is parsed rather than imported: PyYAML is not a dependency of this project,
and `engine.preflight` already reads workflow text the same way for the same reason.
"""
from __future__ import annotations

import glob
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")

GREEN = "success"
NOT_GREEN = ("failure", "cancelled", "skipped", "timed_out", "neutral", "action_required",
             "stale")
MISSING = "missing"


class GraphError(ValueError):
    """A workflow that does not describe a graph a run can be judged against."""

    def __init__(self, code: str, detail: str):
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------
# Reading a workflow: the subset this repository's workflows use
# --------------------------------------------------------------------------
def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _value(text: str) -> Any:
    """A scalar as written: a quoted string, an inline list, or the bare word."""
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        return [_value(part) for part in text[1:-1].split(",") if part.strip()]
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _blocks(lines: Sequence[str]) -> List[Tuple[int, str]]:
    """The lines that carry content: no blank lines, no whole-line comments."""
    kept = []
    for line in lines:
        stripped = line.rstrip("\n")
        if not stripped.strip() or stripped.lstrip().startswith("#"):
            continue
        kept.append((_indent(stripped), stripped.strip()))
    return kept


def _section(blocks: Sequence[Tuple[int, str]], key: str) -> List[Tuple[int, str]]:
    """The lines under a top-level key, as (indent, text), up to the next top-level key."""
    for position, (indent, text) in enumerate(blocks):
        if indent == 0 and text.split(":", 1)[0].strip() == key:
            rest = []
            for later in blocks[position + 1:]:
                if later[0] == 0:
                    break
                rest.append(later)
            return rest
    return []


def _job_id(text: str) -> Optional[str]:
    match = re.match(r"^([A-Za-z0-9_-]+):\s*$", text)
    return match.group(1) if match else None


def _needs(lines: Sequence[Tuple[int, str]]) -> List[str]:
    """The `needs:` of one job: a scalar, an inline list, or a block list."""
    for position, (_indent_, text) in enumerate(lines):
        if not text.startswith("needs:"):
            continue
        value = text.split(":", 1)[1].strip()
        if value:
            parsed = _value(value)
            return [str(item) for item in parsed] if isinstance(parsed, list) else [str(parsed)]
        found = []
        for indent, later in lines[position + 1:]:
            if later.startswith("- "):
                found.append(str(_value(later[2:])))
            elif indent <= lines[position][0]:
                break
        return found
    return []


def _steps(lines: Sequence[Tuple[int, str]]) -> List[Dict[str, Any]]:
    """The steps of one job, by name: what a failing step is reported as."""
    steps: List[Dict[str, Any]] = []
    key_indent = None
    for indent, text in lines:
        if key_indent is None:
            if text.startswith("steps:"):
                key_indent = indent
            continue
        if indent <= key_indent and not text.startswith("- "):
            break  # a sibling key of the job ends the list
        if text.startswith("- "):
            steps.append({})
            text = text[2:]
        if not steps:
            continue
        if text.startswith("name:"):
            steps[-1]["name"] = str(_value(text.split(":", 1)[1]))
        elif text.startswith("uses:"):
            steps[-1]["uses"] = str(_value(text.split(":", 1)[1]))
        elif text.startswith("run:"):
            steps[-1]["run"] = str(_value(text.split(":", 1)[1])) or "run"
    return steps


def parse_workflow(text: str, name: str = "<workflow>") -> Dict[str, Any]:
    """One workflow as a graph: its jobs, each with its name, needs and steps.

    Only the `jobs:` section is read. A trigger key (`push:`, `workflow_dispatch:`) is
    shaped like a job id and sits at the same depth, and reading the whole file turned
    every trigger into a job that no run contains.
    """
    blocks = _blocks(text.split("\n"))
    section = _section(blocks, "jobs")
    if not section:
        raise GraphError("no_jobs", "%s has no jobs section" % name)
    job_indent = min(indent for indent, line in section if _job_id(line))
    jobs: Dict[str, Dict[str, Any]] = {}
    current = None
    body: Dict[str, List[Tuple[int, str]]] = {}
    for indent, line in section:
        if indent == job_indent and _job_id(line):
            current = _job_id(line)
            jobs[current] = {"id": current, "name": None, "needs": [], "steps": []}
            body[current] = []
            continue
        if current is None:
            continue
        body[current].append((indent, line))
        if indent == job_indent + 2 and line.startswith("name:"):
            jobs[current]["name"] = str(_value(line.split(":", 1)[1]))
    for job_id, job in jobs.items():
        job["needs"] = _needs(body[job_id])
        job["steps"] = _steps(body[job_id])
    graph = {"workflow": name, "jobs": jobs}
    validate(graph)
    return graph


def problems(graph: Dict[str, Any]) -> List[Dict[str, str]]:
    """A dependency on a job that is not there, or a cycle: both refuse the graph."""
    found: List[Dict[str, str]] = []
    jobs = graph.get("jobs") or {}
    for job_id, job in jobs.items():
        for need in job.get("needs") or []:
            if need not in jobs:
                found.append({"code": "dangling_need",
                              "detail": "%s needs %s, and there is no job %s in %s"
                                        % (job_id, need, need, graph.get("workflow"))})
    # A cycle makes a job depend on itself through others, and no run can satisfy it.
    state: Dict[str, int] = {}

    def visit(job_id: str, path: List[str]) -> None:
        if state.get(job_id) == 1:
            cycle = " -> ".join(path[path.index(job_id):] + [job_id])
            found.append({"code": "cycle", "detail": "a job depends on itself: %s" % cycle})
            return
        if state.get(job_id) == 2:
            return
        state[job_id] = 1
        for need in jobs.get(job_id, {}).get("needs") or []:
            if need in jobs:
                visit(need, path + [job_id])
        state[job_id] = 2

    for job_id in jobs:
        visit(job_id, [])
    return found


def validate(graph: Dict[str, Any]) -> None:
    found = problems(graph)
    if found:
        raise GraphError(found[0]["code"], "; ".join(item["detail"] for item in found))


def load(directory: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every workflow in the directory, parsed. Each is its own run, so each is its own graph."""
    graphs = []
    for path in sorted(glob.glob(os.path.join(directory or WORKFLOWS, "*.yml")) +
                       glob.glob(os.path.join(directory or WORKFLOWS, "*.yaml"))):
        with open(path, encoding="utf-8") as handle:
            graphs.append(parse_workflow(handle.read(), os.path.basename(path)))
    return graphs


def find(graphs: Iterable[Dict[str, Any]], workflow: str) -> Dict[str, Any]:
    for graph in graphs:
        if graph["workflow"] == workflow:
            return graph
    raise GraphError("unknown_workflow", "%s is not a workflow in this repository" % workflow)


# --------------------------------------------------------------------------
# Required jobs: read, never written by the caller
# --------------------------------------------------------------------------
def required_jobs(graph: Dict[str, Any],
                  protection: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The jobs a run of this workflow has to pass, and where that list came from.

    `protection` is the branch protection payload when it could be read. Its
    `required_status_checks.contexts` are status check names, not job ids, so a context
    matches a job when it is the job's rendered name or its id. Without protection every
    job in the workflow is required: a workflow that runs a job nobody requires is a
    workflow that does not need the job, and that is a decision for the repository, not
    for whoever is reading the run.
    """
    jobs = graph.get("jobs") or {}
    if protection:
        contexts = ((protection.get("required_status_checks") or {}).get("contexts")
                    or (protection.get("required_status_checks") or {}).get("checks") or [])
        names = []
        for context in contexts:
            label = str((context or {}).get("context") if isinstance(context, dict) else context)
            for job_id, job in jobs.items():
                if label in (job_id, job.get("name")):
                    names.append(job_id)
        return {"source": "branch protection", "jobs": sorted(set(names)),
                "contexts": [str(c) for c in contexts]}
    return {"source": "the workflow at the merge commit", "jobs": sorted(jobs), "contexts": []}


# --------------------------------------------------------------------------
# Judging one run against the graph
# --------------------------------------------------------------------------
def _literal_name(pattern: Optional[str], job_id: str) -> str:
    """The part of a job's rendered name that is not a matrix expression."""
    if not pattern:
        return job_id
    return pattern.split("${{", 1)[0].strip() or job_id


def _instances(graph_job: Dict[str, Any], api_jobs: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The API jobs that are this graph job, matrix instances included.

    A matrix job is one required job with several instances, so the match is on the
    literal part of the rendered name: `tests (python ${{ matrix.python-version }})`
    answers to `tests (python 3.10)` and `tests (python 3.12)`.
    """
    literal = _literal_name(graph_job.get("name"), graph_job["id"])
    found = []
    for job in api_jobs:
        name = str(job.get("name") or "")
        if name == literal or name.startswith(literal) or name == graph_job["id"]:
            found.append(job)
    return found


def _failing_step(job: Dict[str, Any]) -> Optional[Dict[str, str]]:
    for step in job.get("steps") or []:
        if str(step.get("conclusion") or "") in NOT_GREEN or \
                str(step.get("conclusion") or "") == "failure":
            return {"job": str(job.get("name")), "step": str(step.get("name"))}
    return None


def evaluate(graph: Dict[str, Any], run: Dict[str, Any],
             protection: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One run against the graph: each required job's state, and the failing step."""
    required = required_jobs(graph, protection)
    api_jobs = run.get("jobs") or []
    rows = []
    for job_id in required["jobs"]:
        graph_job = (graph.get("jobs") or {}).get(job_id) or {"id": job_id}
        instances = _instances(graph_job, api_jobs)
        if not instances:
            rows.append({"job": job_id, "state": MISSING, "instances": 0,
                         "conclusion": None, "step": None})
            continue
        conclusions = [str(job.get("conclusion") or "") for job in instances]
        if all(conclusion == GREEN for conclusion in conclusions):
            state = GREEN
        else:
            state = next(conclusion for conclusion in conclusions if conclusion != GREEN)
        failing = next((_failing_step(job) for job in instances
                        if str(job.get("conclusion") or "") != GREEN
                        and _failing_step(job)), None)
        rows.append({"job": job_id, "state": state or "in progress",
                     "instances": len(instances),
                     "conclusion": ",".join(conclusions), "step": failing})
    green = bool(rows) and all(row["state"] == GREEN for row in rows)
    return {"required": required, "jobs": rows, "green": green,
            "not_green": [row["job"] for row in rows if row["state"] != GREEN]}


def record(graph: Dict[str, Any], merge_commit: str, runs: Sequence[Dict[str, Any]],
           protection: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The evidence record for one commit: every attempt, and the verdict on the last.

    Attempts are kept in the order they were made. The verdict is the newest attempt's,
    because that is the state of the commit now; the earlier attempts stay in the record,
    because a run that failed and was re-run is a fact about this commit.
    """
    attempts = []
    for run in sorted(runs, key=lambda item: (int(item.get("run_attempt") or 1),
                                              str(item.get("id") or ""))):
        verdict = evaluate(graph, run, protection)
        attempts.append({
            "run_id": run.get("id"),
            "attempt": int(run.get("run_attempt") or 1),
            "head_sha": run.get("head_sha"),
            "status": run.get("status"),
            "conclusion": run.get("conclusion"),
            "url": run.get("html_url"),
            "jobs": verdict["jobs"],
            # A run that has not finished is not a green one, whatever its jobs say so
            # far: the conclusion of an unfinished run is the absence of a conclusion.
            "green": (verdict["green"]
                      and str(run.get("head_sha") or "") == merge_commit
                      and str(run.get("status") or "") == "completed"),
            "not_green": verdict["not_green"],
        })
    latest = attempts[-1] if attempts else None
    return {
        "workflow": graph.get("workflow"),
        "merge_commit": merge_commit,
        "required": required_jobs(graph, protection),
        "attempts": attempts,
        "verdict": {
            "green": bool(latest and latest["green"]),
            "attempt": latest["attempt"] if latest else None,
            "reason": ("every required job concluded success on the merge commit"
                       if latest and latest["green"]
                       else _reason(latest, merge_commit)),
        },
    }


def _reason(latest: Optional[Dict[str, Any]], merge_commit: str) -> str:
    if latest is None:
        return "no run of this workflow exists for this commit"
    if str(latest.get("head_sha") or "") != merge_commit:
        return ("the newest run is on %s and the commit under review is %s"
                % (str(latest.get("head_sha"))[:12], merge_commit[:12]))
    if latest.get("status") not in (None, "completed"):
        return "the newest attempt has not finished (%s)" % latest.get("status")
    failed = ", ".join(latest.get("not_green") or []) or "no job"
    return "not green: %s. A required job that is skipped, cancelled or missing is not green" % failed
