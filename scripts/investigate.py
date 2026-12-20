#!/usr/bin/env python3
"""Run the hunt loop for one question against one target, and record the verdict.

    python3 scripts/investigate.py --target https://example.com/ --question stored_input

The case file is kept at `--case` (default: $ARSENAL_STATE_PATH/../cases/<host>.json,
or /tmp/arsenal-cases/<host>.json). A second pass loads it, skips what was already
tried, and only runs the angles that are still unknown.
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
    "open_redirect": [
        {"tool": "open_redirect_advanced_30_bypass_payload",
         "angle": "ask the redirect parameter for another host and read the Location"},
    ],
}


def _default_case_path(target):
    from urllib.parse import urlsplit
    host = urlsplit(target).netloc.replace(":", "_") or "target"
    base = os.environ.get("ARSENAL_CASES") or "/tmp/arsenal-cases"
    return os.path.join(base, "%s.json" % host)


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
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=90,
                                  cwd=ROOT)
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
    parser.add_argument("--question", required=True, choices=sorted(QUESTIONS))
    parser.add_argument("--program", default=None)
    parser.add_argument("--case", default=None)
    parser.add_argument("--max-attempts", type=int, default=None)
    parser.add_argument("--source", default="", help="where the questions came from")
    parser.add_argument("--surface", choices=investigation.SURFACES, default=None,
                        help="is the parameter (or path) the application's own, or one we "
                             "assembled to have something to send? A clean on the second is "
                             "not a clean on the first.")
    args = parser.parse_args()

    case = investigation.CaseFile(args.case or _default_case_path(args.target),
                                  args.target, args.program)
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
