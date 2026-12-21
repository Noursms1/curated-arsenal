#!/usr/bin/env python3
"""Run the hunt loop for one question against one target, and record the verdict.

    python3 scripts/investigate.py --target https://example.com/ --question stored_input

The case file is kept at `--case` (default: `cases/<host>.json` in the repository,
overridable with $ARSENAL_CASES). It is committed, because a case file in scratch is a
case file that does not exist: the sandbox has restarted mid-night once already, and the
(tool, angle, target) key that stops a repeat only works while the record survives. A
second pass loads it, skips what was already tried, and runs only the angles still unknown.
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import controls, investigation, runtrace  # noqa: E402

# Each question, with the angles that ask it in genuinely different ways: a
# different request, not the same request under another tool's name.
QUESTIONS = {
    "stored_input": [
        {"tool": "xss_stored",
         "angle": "submit through a form and re-read the page that serves it"},
    ],
    "reflected_input": [
        {"tool": "xss_reflected",
         "angle": "put the payload in a query parameter and read the same response"},
    ],
    "injection": [
        {"tool": "sql_injection_error_based_time_based_boo",
         "angle": "send a quote in a parameter and compare against a noise baseline"},
    ],
    "secret_exposure": [
        {"tool": "target_secret_exposure",
         "angle": "read the page and the bundles it serves for a credential-shaped value, with provenance per value"},
    ],
    "open_redirect": [
        {"tool": "open_redirect_advanced_30_bypass_payload",
         "angle": "ask the redirect parameter for another host and read the Location"},
    ],
    "graphql_schema": [
        {"tool": "gql_assessor",
         "angle": "ask the endpoint for its schema with an introspection query and read whether it answers"},
    ],
    "server_side_fetch": [
        {"tool": "ssrf_fetch_probe",
         "angle": "point a URL parameter at an address the server was not given and read whether it fetched it"},
    ],
}


def _default_case_path(target):
    from urllib.parse import urlsplit
    host = urlsplit(target).netloc.replace(":", "_") or "target"
    base = os.environ.get("ARSENAL_CASES") or os.path.join(ROOT, "cases")
    return os.path.join(base, "%s.json" % host)


def _preflight(target, timeout=15):
    """Ask the target once before any payload: a 404 is not a clean target.

    The loop's first real run recorded a clean verdict on a host whose every path
    answered 404. Nothing was reflected because nothing was there, and the silence
    was written down as if the application had been tested. One request here stops
    that: if the URL a question is about does not answer, the question is
    `cannot_determine` with the status in the reason.
    """
    import requests
    try:
        answer = requests.get(target, timeout=timeout, allow_redirects=True,
                              headers={"User-Agent": "arsenal-investigate/1.0"})
    except requests.RequestException as exc:
        return "%s: %s" % (type(exc).__name__, exc)
    if answer.status_code >= 400:
        return ("the target answered HTTP %d, so a finding-free response proves "
                "nothing" % (answer.status_code,))
    return None


def _runner(target):
    """Run one tool against the target and hand back the normalised payload."""
    import subprocess
    import app as A

    def run_one(tool_id, angle):
        with A.app.app_context():
            tools = {t.get("id"): t for t in A.registry().public_tools()}
        tool = tools.get(tool_id)
        if not tool:
            return {"status": "not_checked", "error": "no such tool in the catalogue",
                    "findings": []}
        argv = [sys.executable, tool["file_path"], target]
        if tool_id == "oauth_2_0_misconfig_tester_redirect_uri":
            argv = [sys.executable, tool["file_path"], "--endpoint", target]
        env = dict(os.environ)
        # The rate a program publishes is enforced at the transport, not in the tool: see
        # sitecustomize.py. PYTHONPATH has to carry the repo so the child imports it.
        interval = os.environ.get("ARSENAL_MIN_REQUEST_INTERVAL")
        if interval:
            env["PYTHONPATH"] = ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=90,
                                  cwd=ROOT, env=env)
            result = {"status": "ok" if done.returncode == 0 else "error",
                      "stdout": done.stdout, "stderr": done.stderr,
                      "exit_code": done.returncode, "timed_out": False}
        except subprocess.TimeoutExpired:
            result = {"status": "timeout", "stdout": "", "stderr": "", "timed_out": True}
        with A.app.app_context():
            return A._tool_payload(tool, result, target=target, scan_id="investigate")

    return run_one


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--question", default="all",
                        choices=sorted(QUESTIONS) + ["all"],
                        help="which question to ask; 'all' (the default) rotates through every "
                             "angle in the table, so an angle is not merely callable by name")
    parser.add_argument("--program", default=None)
    parser.add_argument("--case", default=None)
    parser.add_argument("--max-attempts", type=int, default=None)
    parser.add_argument("--source", default="", help="where the questions came from")
    parser.add_argument("--surface", choices=investigation.SURFACES, default=None,
                        help="is the parameter (or path) the application's own, or one we "
                             "assembled to have something to send? A clean on the second is "
                             "not a clean on the first.")
    args = parser.parse_args()

    blocked = _preflight(args.target)
    case = investigation.CaseFile(args.case or _default_case_path(args.target),
                                  args.target, args.program)
    if blocked:
        payload = {"status": "not_checked", "error": blocked, "findings": [],
                   "diagnostics": [{"check": "preflight", "message": blocked}],
                   "requests_sent": 1}
        report = investigation.investigate(
            target=args.target, question=args.question,
            angles=[{"tool": "preflight", "angle": "does the target answer at all"}],
            case=case, run_one=lambda tool, angle: payload, max_attempts=1,
            surface=args.surface)
        report["case"] = case.path
        print(json.dumps(report, indent=2))
        return 0
    if args.question == "all":
        # Every question, in table order, against the same case file: the rotation is this loop,
        # not a person typing a name.
        reports = []
        for name in QUESTIONS:
            reports.append(investigation.investigate(
                target=args.target, question=name, angles=QUESTIONS[name], case=case,
                run_one=_runner(args.target), max_attempts=args.max_attempts,
                surface=args.surface))
        report = {"target": args.target, "questions": reports,
                  "rotation": [r["question"] if "question" in r else n
                               for r, n in zip(reports, QUESTIONS)]}
    else:
        report = investigation.investigate(
            target=args.target,
            question=args.question,
            angles=QUESTIONS[args.question],
            case=case,
            run_one=_runner(args.target),
            max_attempts=args.max_attempts,
            surface=args.surface,
        )
    report["case"] = case.path
    trace = os.environ.get("ARSENAL_TRACE") or os.path.join(
        os.path.dirname(os.path.abspath(case.path)), "runs.txt")
    line = runtrace.run_line(case.data, source=args.source)
    runtrace.append(trace, line)
    report["trace"] = {"path": trace, "line": line}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
