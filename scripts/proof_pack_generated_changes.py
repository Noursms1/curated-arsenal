#!/usr/bin/env python3
"""Decide whether a run has generated files worth proposing, and only those.

The device run produces a record and a pack. They have to reach the repository, and
they must not arrive by a job pushing wherever it likes: the job that writes them is
also the job that would benefit from a green result, so its write is scoped to the
files it generates and everything else is a refusal.

Three answers, because "no changes" and "changes I am not allowed to make" are
different facts and only one of them is fine:

  0   the run changed the generated set and nothing else; print the paths
  10  nothing changed: the committed files are what this run produced
  11  something outside the generated set changed; print it and refuse
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

# The generated set, exactly. A path outside this list is not the run's to write.
GENERATED = (
    "cases/proof-pack-sample/sample.apk",
    "cases/proof-pack-sample/signed.json",
    "cases/proof-pack-sample/local-run/observation.json",
    "cases/proof-pack-sample/out/",
)

OK, NOTHING, REFUSED = 0, 10, 11


def _git(repo, *args):
    result = subprocess.run(["git", "-C", repo, *args],
                            capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise SystemExit("git %s failed: %s" % (" ".join(args), result.stderr.strip()[:400]))
    return result.stdout


def changed_paths(repo):
    """Every path this run touched, tracked or not, relative to the repository."""
    paths = []
    for line in _git(repo, "status", "--porcelain", "--untracked-files=all").splitlines():
        if not line.strip():
            continue
        # "XY path" and "XY old -> new" are the two shapes that carry a path.
        entry = line[3:]
        if " -> " in entry:
            entry = entry.split(" -> ", 1)[1]
        paths.append(entry.strip().strip('"'))
    return sorted(set(paths))


def is_generated(path):
    for allowed in GENERATED:
        if allowed.endswith("/"):
            if path.startswith(allowed):
                return True
        elif path == allowed:
            return True
    return False


def classify(repo):
    paths = changed_paths(repo)
    if not paths:
        return NOTHING, [], []
    allowed = [path for path in paths if is_generated(path)]
    refused = [path for path in paths if not is_generated(path)]
    if refused:
        return REFUSED, allowed, refused
    return OK, allowed, []


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    code, allowed, refused = classify(args.repo)
    if args.json:
        print(json.dumps({"verdict": {OK: "generated", NOTHING: "nothing",
                                      REFUSED: "refused"}[code],
                          "generated": allowed, "refused": refused}, indent=1))
    elif code == NOTHING:
        print("nothing to propose: the committed files are what this run produced")
    elif code == REFUSED:
        print("refusing: this run changed files outside the generated set: %s"
              % ", ".join(refused))
    else:
        print("this run changed the generated set and nothing else: %s"
              % ", ".join(allowed))
    return code


if __name__ == "__main__":
    sys.exit(main())
