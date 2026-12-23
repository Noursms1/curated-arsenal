#!/usr/bin/env python3
"""Run the whole suite in one invocation before a push. A chunk boundary is not a suite.

This exists because a chunked local run stopped before three tests that CI then caught.
The comment in the test file that said so was already written and was walked over, so the
rule is a command instead: `python scripts/presubmit.py` exits non-zero on any failure,
and a push follows it.

It runs the suite as one pytest invocation, which is what CI does, rather than a list of
files chosen by hand. It also writes down what it ran, in `.presubmit.json`: the count
the run reported and the selection it used. That file is what
`scripts/preflight.py suite` reads, so a green is a number somebody can check rather
than a memory. A failed run deletes the record instead of leaving the previous green
behind, because a stale green beside a red run is the same lie as no run at all.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

from engine import preflight  # noqa: E402

RECORD = os.path.join(ROOT, preflight.RECORD_NAME)
SUITE = preflight.SUITE


def _commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                       text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _write_record(path, reported, selection, commit):
    record = {
        "reported": reported,
        "selection": list(selection),
        "commit": commit,
        "finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(
            timespec="seconds"),
        "what_this_is": (
            "The count one local suite run reported and the selection it used. "
            "scripts/preflight.py suite compares it with the number this tree "
            "collects now; an absent or short record is a refusal, not a pass."),
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
        handle.write("\n")
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quiet", action="store_true", help="less output")
    parser.add_argument("--record", default=RECORD, help="where to write the run record")
    parser.add_argument("--tests", default=SUITE, help="the selection to run")
    args = parser.parse_args(argv)

    # A record from an earlier green must not survive a red run: the check would read
    # it and call this tree covered.
    if os.path.exists(args.record):
        os.remove(args.record)

    handle, junit = tempfile.mkstemp(suffix=".xml", prefix="presubmit-")
    os.close(handle)
    command = [sys.executable, "-m", "pytest", args.tests, "-q", "--junitxml", junit]
    if args.quiet:
        command.append("--no-header")
    try:
        result = subprocess.run(command, cwd=ROOT)
    except OSError as exc:
        os.unlink(junit)
        sys.stderr.write("\npresubmit: the suite could not be started: %s\n" % exc)
        return 2

    reported = preflight.junit_test_count(junit)
    if result.returncode != 0:
        os.unlink(junit)
        sys.stderr.write(
            "\npresubmit: the suite failed, so this tree does not get pushed. A chunked "
            "run that stopped early is what let a red tree reach main once already, and "
            "no record was written: a green from an earlier run is not this run.\n")
        return result.returncode

    _write_record(args.record, reported, [args.tests], _commit())
    os.unlink(junit)
    print("presubmit: %s tests reported, selection %s, record written to %s"
          % (reported, args.tests, os.path.relpath(args.record, ROOT)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
