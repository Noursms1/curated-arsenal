#!/usr/bin/env python3
"""Ask whether this run observed what the committed record already says.

Exit 0 when the two records describe the same observation, 1 when they do not, and
2 when one of them cannot be read. A comparison that cannot be made is not an
answer: the caller treats anything but 0 as "different", so an unreadable record is
proposed and reviewed rather than skipped in silence.

The rule itself lives in engine/proof_pack.py's `same_observations`, with the rest of
the proof-pack helpers, because it is a statement about what a record means and not
a shell convenience.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import proof_pack  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--committed", required=True, help="the record in the tree")
    parser.add_argument("--fresh", required=True, help="the record this run wrote")
    args = parser.parse_args(argv)

    records = []
    for path in (args.committed, args.fresh):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                records.append(json.load(handle))
        except (OSError, ValueError) as exc:
            print("unreadable: %s: %s" % (path, exc))
            return 2

    if proof_pack.same_observations(records[0], records[1]):
        print("the run observed what the committed record already says")
        return 0
    print("the run observed something different")
    return 1


if __name__ == "__main__":
    sys.exit(main())
