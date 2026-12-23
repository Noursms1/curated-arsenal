#!/usr/bin/env python3
"""Read the CI graph for a commit, and say whether it is green as a fact about jobs.

    python3 scripts/ci_evidence.py graph --workflow .github/workflows/ci.yml
    python3 scripts/ci_evidence.py required --repo Noursms1/curated-arsenal --branch main
    python3 scripts/ci_evidence.py evidence --repo Noursms1/curated-arsenal --sha <sha>
    python3 scripts/ci_evidence.py gate --repo Noursms1/curated-arsenal --sha <sha>

`evidence` prints the record: the merge commit, the required jobs and where that list
came from, every attempt at that commit with each job's state and the failing step, and
the verdict on the newest attempt. `--write PATH` keeps it.

`gate` is the promotion check, and it is the same record reduced to an exit code:

    0  every required job concluded success on this commit
    1  at least one required job is not green, and the reason names it
    2  nothing refused, but the question could not be answered here: no token, no run for
       the commit, or the API could not be read. Not a pass.

A token is read from the environment, never from an argument, so it does not land in a
shell history or a process list: --token-env names the variable (default: GITHUB_TOKEN,
then GH_TOKEN). The repository is public, so `evidence` and `gate` also work without one
for the runs themselves; only the branch protection definition needs it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import ci_graph  # noqa: E402


def _token(names):
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value, name
    return None, None


def _fetch(url, headers, timeout=20):
    """One GET, as (status, body). The only thing here that uses the network."""
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read() or b""


def _json(body):
    try:
        return json.loads(body.decode("utf-8") if isinstance(body, bytes) else body)
    except (ValueError, AttributeError):
        return None


def _api(repo, path, token=None):
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = "Bearer %s" % token
    status, body = _fetch("https://api.github.com/repos/%s%s" % (repo, path), headers)
    return status, _json(body)


def runs_for(repo, sha, workflow_path, token=None):
    """Every run of one workflow on one commit, newest attempt last.

    A re-run of the same commit is another attempt on the same run, and GitHub reports it
    as `run_attempt` on that run. A second run object for the same commit is a second
    attempt too, and both are returned: the record keeps them all.
    """
    status, payload = _api(repo, "/actions/runs?head_sha=%s&per_page=50" % sha, token)
    if status != 200 or not isinstance(payload, dict):
        return None
    wanted = []
    for run in payload.get("workflow_runs") or []:
        path = str(run.get("path") or "")
        if workflow_path and os.path.basename(path) != os.path.basename(workflow_path):
            continue
        if str(run.get("head_sha") or "") != sha:
            continue
        wanted.append(run)
    runs = []
    for run in wanted:
        status, jobs = _api(repo, "/actions/runs/%s/jobs?per_page=100" % run.get("id"), token)
        if status != 200 or not isinstance(jobs, dict):
            return None
        attempt = dict(run)
        attempt["jobs"] = jobs.get("jobs") or []
        runs.append(attempt)
    return runs


def protection_for(repo, branch, token=None):
    """The branch protection definition, or None when it cannot be read.

    A 404 is a repository without protection and a 403 is a token without the permission
    to read it; neither is evidence that the workflow's own jobs are the required ones,
    so the record says which source it used.
    """
    status, payload = _api(repo, "/branches/%s/protection" % branch, token)
    if status == 200 and isinstance(payload, dict):
        return payload
    return None


def _print_record(record):
    print("workflow      %s" % record["workflow"])
    print("merge commit  %s" % record["merge_commit"])
    print("required      %s (%s)"
          % (", ".join(record["required"]["jobs"]), record["required"]["source"]))
    for attempt in record["attempts"]:
        print("attempt %d     run %s, %s, %s"
              % (attempt["attempt"], attempt["run_id"], attempt["status"],
                 attempt["conclusion"]))
        for job in attempt["jobs"]:
            step = ""
            if job.get("step"):
                step = "  failing step: %s" % job["step"]["step"]
            print("  %-28s %-12s instances=%d%s" % (job["job"], job["state"],
                                                    job["instances"], step))
    verdict = record["verdict"]
    print("verdict       %s: %s" % ("green" if verdict["green"] else "not green",
                                    verdict["reason"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--token-env", action="append", default=None,
                        help="variable to read a token from (default: GITHUB_TOKEN, GH_TOKEN)")
    sub = parser.add_subparsers(dest="command", required=True)

    graph_cmd = sub.add_parser("graph", help="the graph one workflow describes")
    graph_cmd.add_argument("--workflow", required=True)

    required_cmd = sub.add_parser("required", help="the required jobs and where the list came from")
    required_cmd.add_argument("--repo", required=True)
    required_cmd.add_argument("--branch", default="main")
    required_cmd.add_argument("--workflow", default=".github/workflows/ci.yml")

    evidence_cmd = sub.add_parser("evidence", help="the evidence record for one commit")
    evidence_cmd.add_argument("--repo", required=True)
    evidence_cmd.add_argument("--sha", required=True)
    evidence_cmd.add_argument("--branch", default="main")
    evidence_cmd.add_argument("--workflow", default=".github/workflows/ci.yml")
    evidence_cmd.add_argument("--write", help="keep the record here")

    gate_cmd = sub.add_parser("gate", help="promotion check: 0 green, 1 not green, 2 unknown")
    gate_cmd.add_argument("--repo", required=True)
    gate_cmd.add_argument("--sha", required=True)
    gate_cmd.add_argument("--branch", default="main")
    gate_cmd.add_argument("--workflow", default=".github/workflows/ci.yml")

    args = parser.parse_args(argv)
    token, _name = _token(args.token_env or ["GITHUB_TOKEN", "GH_TOKEN"])

    if args.command == "graph":
        try:
            with open(args.workflow, encoding="utf-8") as handle:
                graph = ci_graph.parse_workflow(handle.read(), os.path.basename(args.workflow))
        except (OSError, ci_graph.GraphError) as exc:
            print("refused: %s" % exc, file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(graph, indent=2, sort_keys=True))
            return 0
        for job_id, job in graph["jobs"].items():
            print("%-18s %-52s needs: %s  steps: %d"
                  % (job_id, job.get("name") or "(no name)", ", ".join(job["needs"]) or "-",
                     len(job["steps"])))
        return 0

    workflow_path = args.workflow
    if not os.path.isabs(workflow_path):
        workflow_path = os.path.join(ROOT, workflow_path)

    if args.command == "required":
        protection = protection_for(args.repo, args.branch, token)
        with open(workflow_path, encoding="utf-8") as handle:
            graph = ci_graph.parse_workflow(handle.read(), os.path.basename(workflow_path))
        required = ci_graph.required_jobs(graph, protection)
        if args.json:
            print(json.dumps(required, indent=2, sort_keys=True))
        else:
            print("%s (%s)" % (", ".join(required["jobs"]), required["source"]))
        return 0

    runs = runs_for(args.repo, args.sha, workflow_path, token)
    if runs is None:
        print("unknown: the runs for %s on %s could not be read" % (args.repo, args.sha[:12]),
              file=sys.stderr)
        return 2
    if not runs:
        print("unknown: no run of %s exists for %s"
              % (os.path.basename(workflow_path), args.sha[:12]), file=sys.stderr)
        return 2
    with open(workflow_path, encoding="utf-8") as handle:
        graph = ci_graph.parse_workflow(handle.read(), os.path.basename(workflow_path))
    record = ci_graph.record(graph, args.sha, runs, protection_for(args.repo, args.branch, token))

    if args.command == "evidence":
        if args.write:
            with open(args.write, "w", encoding="utf-8") as handle:
                json.dump(record, handle, indent=2, sort_keys=True)
                handle.write("\n")
        if args.json:
            print(json.dumps(record, indent=2, sort_keys=True))
        else:
            _print_record(record)
        return 0 if record["verdict"]["green"] else 1

    if args.json:
        print(json.dumps(record["verdict"], indent=2, sort_keys=True))
    else:
        _print_record(record)
    return 0 if record["verdict"]["green"] else 1


if __name__ == "__main__":
    sys.exit(main())
