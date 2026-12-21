#!/usr/bin/env python3
"""Run the whole suite in one invocation before a push. A chunk boundary is not a suite.

This exists because a chunked local run stopped before three tests that CI then caught.
The comment in the test file that said so was already written and was walked over, so the
rule is a command instead: `python scripts/presubmit.py` exits non-zero on any failure,
and a push follows it.

It runs the suite as one pytest invocation, which is what CI does, rather than a list of
files chosen by hand.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quiet", action="store_true", help="less output")
    args = parser.parse_args(argv)
    command = [sys.executable, "-m", "pytest", "tests", "-q"]
    if args.quiet:
        command.append("--no-header")
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode != 0:
        sys.stderr.write(
            "\npresubmit: the suite failed, so this tree does not get pushed. A chunked run that stopped early "
            "is what let a red tree reach main once already.\n")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
