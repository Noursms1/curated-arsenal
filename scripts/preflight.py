#!/usr/bin/env python3
"""Run the pre-push checks in one command, before anything expensive is built.

`scripts/presubmit.py` runs the suite; this runs the checks that catch the failures
the suite cannot see, because they happen outside the repository: a workflow input
the action will split, a push that would join a busy concurrency group, a token
that cannot touch the path the push changes, a package whose native code the device
cannot map, a HackerOne identity that two sources disagree about, and a local green
that covered a selection rather than the suite.

Each check answers `ok`, `refused` or `unknown`, and an `unknown` is not a pass:

    0  every check that ran said ok
    1  at least one check refused; the detail says what to change
    2  nothing refused, but something could not be established here

The cases and the evidence behind each check are `docs/CI-LESSONS.md`.

Usage:
    python3 scripts/preflight.py workflows
    python3 scripts/preflight.py token --repo owner/name
    python3 scripts/preflight.py push-gate --repo owner/name --ref main
    python3 scripts/preflight.py apk-abi --apk /path/app.apk --abilist x86_64,x86
    python3 scripts/preflight.py hackerone-identity --username nsmso
    python3 scripts/preflight.py suite
    python3 scripts/preflight.py all --repo owner/name --ref main

A token is read from the environment, never from an argument, so it does not land
in a shell history or a process list: --token-env names the variable (default:
GITHUB_TOKEN, then GH_TOKEN).
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

from engine import preflight  # noqa: E402

WORKFLOWS = os.path.join(ROOT, ".github", "workflows")


def _workflow_files():
    return sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml")) +
                  glob.glob(os.path.join(WORKFLOWS, "*.yaml")))


def _token(names):
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value, name
    return None, None


def _fetch(url, headers, timeout=20):
    """One GET, as (status, headers, body). The only thing here that uses the network."""
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers or {}), error.read() or b""


def _collected_count(tests, junit=""):
    """How many tests this tree collects in `tests`, or None if it cannot be counted.

    `--collect-only` with a junit report gives the count without running anything, and
    it is the same measurement the record's own number came from, so the two are
    comparable. A caller that already holds a report passes it instead.
    """
    import subprocess

    if junit:
        return preflight.junit_test_count(junit)
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", tests, "--collect-only", "-q"],
            cwd=ROOT, capture_output=True, text=True)
    except OSError:
        return None
    return preflight.collected_from_output(result.stdout)


def _print(record, as_json):
    if as_json:
        return
    if as_json:
        return
    state = record.get("state")
    mark = {preflight.OK: "ok     ", preflight.REFUSED: "REFUSED",
            preflight.UNKNOWN: "unknown"}.get(state, str(state))
    print("%s  %-22s %s" % (mark, record.get("check"), record.get("detail")))
    for finding in record.get("findings") or []:
        print("         %s:%s  %s" % (finding.get("workflow"), finding.get("line"),
                                      finding.get("detail")))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable records")
    sub = parser.add_subparsers(dest="command")

    # `--json` is accepted before or after the subcommand: a shell writes
    # `preflight.py apk-abi --json`, and a flag that only works in one position is a
    # flag that silently prints prose into a JSON reader.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help=argparse.SUPPRESS)

    workflows = sub.add_parser("workflows", help="workflow script inputs are one line", parents=[common])
    workflows.add_argument("--path", action="append", default=[],
                           help="a workflow file (default: every file in .github/workflows)")

    token = sub.add_parser("token", help="the token's permissions, read before building", parents=[common])
    token.add_argument("--repo", required=True, help="owner/name")
    token.add_argument("--path", default="actions/workflows",
                       help="the repository path the token is asked about")
    token.add_argument("--token-env", action="append", default=[],
                       help="variable to read the token from (default GITHUB_TOKEN, GH_TOKEN)")

    gate = sub.add_parser("push-gate", help="no run for this ref is queued or in progress", parents=[common])
    gate.add_argument("--repo", required=True, help="owner/name")
    gate.add_argument("--ref", default="main", help="branch the push goes to")
    gate.add_argument("--token-env", action="append", default=[])

    abi = sub.add_parser("apk-abi", help="the package's native ABIs against the device's", parents=[common])
    abi.add_argument("--apk", required=True)
    abi.add_argument("--abilist", default=os.environ.get("ANDROID_ABILIST", ""),
                     help="the device's ro.product.cpu.abilist, comma separated")

    identity = sub.add_parser("hackerone-identity", parents=[common],
                              help="the API username and the outbound handle agree")
    identity.add_argument("--username", required=True,
                          help="the HackerOne username the run authenticates as")

    suite = sub.add_parser("suite", parents=[common],
                           help="the last local run covered the suite this tree has")
    suite.add_argument("--record", default=os.path.join(ROOT, preflight.RECORD_NAME),
                       help="the run record scripts/presubmit.py writes")
    suite.add_argument("--tests", default=preflight.SUITE, help="the selection that is the suite")
    suite.add_argument("--junit", default="",
                       help="count this junit report instead of collecting now")

    every = sub.add_parser("all", help="every check, over what was given", parents=[common])
    every.add_argument("--repo", default="")
    every.add_argument("--ref", default="main")
    every.add_argument("--token-env", action="append", default=[])
    every.add_argument("--apk", default="")
    every.add_argument("--abilist", default=os.environ.get("ANDROID_ABILIST", ""))
    every.add_argument("--username", default="")
    every.add_argument("--record", default=os.path.join(ROOT, preflight.RECORD_NAME))

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    records = []
    if args.command in ("workflows", "all"):
        paths = getattr(args, "path", []) or _workflow_files()
        records.append(preflight.workflow_scripts(paths))

    if args.command in ("token", "all"):
        repo = getattr(args, "repo", "")
        if not repo:
            records.append({
                "check": "token_permission",
                "state": preflight.UNKNOWN,
                "detail": "no --repo was given, so the token's permissions were not read",
            })
        else:
            token_value, _name = _token(getattr(args, "token_env", []) or
                                        ["GITHUB_TOKEN", "GH_TOKEN"])
            records.append(preflight.token_permission(
                _fetch, repo, token_value, path=getattr(args, "path", "actions/workflows")))

    if args.command in ("push-gate", "all"):
        repo = getattr(args, "repo", "")
        if not repo:
            records.append({
                "check": "push_series",
                "state": preflight.UNKNOWN,
                "detail": "no --repo was given, so the runs for this ref were not read",
            })
        else:
            token_value, _name = _token(getattr(args, "token_env", []) or
                                        ["GITHUB_TOKEN", "GH_TOKEN"])
            if not token_value:
                records.append(preflight.push_series(None))
            else:
                runs = preflight.fetch_runs(_fetch, repo, getattr(args, "ref", "main"),
                                            token_value)
                records.append(preflight.push_series(runs))

    if args.command in ("apk-abi", "all"):
        apk = getattr(args, "apk", "")
        if not apk:
            records.append({
                "check": "abi_run_path",
                "state": preflight.UNKNOWN,
                "detail": "no --apk was given, so no package's ABIs were compared",
            })
        else:
            records.append(preflight.apk_abi_check(apk, getattr(args, "abilist", "")))

    if args.command in ("hackerone-identity", "all"):
        username = getattr(args, "username", "")
        from engine import hackerone_header

        handle = os.environ.get(hackerone_header.HANDLE_ENV)
        if handle is None:
            records.append({
                "check": "hackerone_identity",
                "state": preflight.UNKNOWN,
                "detail": "%s is not set in this shell, and the deployment's value is "
                          "not visible from here, so the two sources cannot be "
                          "compared. Set it to the deployment's value to run the check."
                          % hackerone_header.HANDLE_ENV,
            })
        else:
            state = hackerone_header.identity_state(username, handle)
            records.append({
                "check": "hackerone_identity",
                "state": preflight.REFUSED
                if state["state"] == hackerone_header.DISAGREES else preflight.OK,
                "detail": state["detail"],
                "username": state["username"],
                "handle": state["handle"],
            })

    if args.command in ("suite", "all"):
        record_path = getattr(args, "record", os.path.join(ROOT, preflight.RECORD_NAME))
        tests = getattr(args, "tests", preflight.SUITE)
        collected = _collected_count(tests, getattr(args, "junit", ""))
        record = None
        if os.path.exists(record_path):
            try:
                with open(record_path, "r", encoding="utf-8") as handle:
                    record = json.load(handle)
            except (OSError, ValueError):
                record = None
        records.append(preflight.suite_coverage(record, collected, suite=tests))

    if args.json:
        print(json.dumps(records, indent=2))
    else:
        for record in records:
            _print(record, as_json=False)

    states = [record.get("state") for record in records]
    if preflight.REFUSED in states:
        return 1
    if preflight.UNKNOWN in states or not records:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
