#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure `engine.secret_precision` against the 1,792 SEC-SECRET entries Blackbox
reported on discourse/discourse, and write the result to a case file.

Two measures, because they answer different questions:

* **excerpt** - the line the detector itself put in the ledger, which is the line a
  human opens first. `[REDACTED]` in it is Blackbox's own masking.
* **file lines** - every line in the flagged files that contains a word meaning a
  credential, whether or not the detector chose it. Wider, so it catches the rule
  accepting something the detector never reported.

Neither measure can say anything about recall: discourse holds no live credential,
so there is nothing to find. The accepted provider shapes in
`tests/test_secret_precision.py` are the only evidence on that side.

Reproducing the inputs (the numbers are only re-derivable if these exist):

    git clone --filter=blob:none --no-checkout https://github.com/discourse/discourse /tmp/discourse
    git -C /tmp/discourse sparse-checkout set --no-cone "$(tr '\\n' ' ' < cases/discourse-flagged-paths.txt)"
    git -C /tmp/discourse checkout <discourse-commit>   # recorded in the case file
    # ledger: `python3 -m blackbox ledger list --project discourse-discourse --format json > /tmp/ledger.json`
    # (Blackbox v0.8.6; the local ledger database is not in the tree, so this step needs a rescan)

Usage:
    python3 scripts/secret_precision_report.py \\
        --ledger /tmp/ledger.json --paths cases/discourse-flagged-paths.txt --repo /tmp/discourse \\
        --out cases/discourse-secret-precision.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.secret_precision import judge  # noqa: E402

WORD = re.compile(r"(secret|token|api[_-]?key|password|credential|passwd)", re.I)


def _split(lines):
    accepted, refused = [], Counter()
    for line in lines:
        verdict = judge(line)
        if verdict["verdict"] == "accept":
            accepted.append({"line": line.strip()[:200], "reason": verdict["reason"]})
        else:
            refused[verdict["reason"]] += 1
    return accepted, refused


def _head_commit(repo):
    try:
        out = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%H %ci"],
                             capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or None
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger", required=True, help="JSON list of Blackbox ledger entries")
    ap.add_argument("--paths", required=True, help="one repo-relative path per line")
    ap.add_argument("--repo", required=True, help="checkout the paths are relative to")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    entries = json.load(open(args.ledger, encoding="utf-8"))
    excerpts = [e["last_excerpt"] for e in entries if e.get("last_excerpt")]
    excerpt_ok, excerpt_refused = _split(excerpts)

    paths = [p.strip() for p in open(args.paths, encoding="utf-8") if p.strip()]
    missing, candidates = [], []
    for path in paths:
        full = os.path.join(args.repo, path)
        if not os.path.exists(full):
            missing.append(path)
            continue
        with open(full, encoding="utf-8", errors="replace") as handle:
            for line in handle.read().split("\n"):
                if WORD.search(line):
                    candidates.append(line)
    file_ok, file_refused = _split(candidates)

    report = {
        "detector": "blackbox SEC-SECRET",
        "project": "discourse-discourse",
        "repo": "github.com/discourse/discourse",
        "repo_commit": _head_commit(args.repo),
        "generator": "scripts/secret_precision_report.py",
        "generated_from": {"ledger": args.ledger, "paths": args.paths, "repo": args.repo},
        "ledger_entries": len(entries),
        "measure_excerpt": {
            "lines": len(excerpts),
            "accepted": len(excerpt_ok),
            "refused": len(excerpts) - len(excerpt_ok),
            "accepted_samples": excerpt_ok[:10],
            "refusal_reasons": dict(excerpt_refused.most_common()),
        },
        "measure_file_lines": {
            "paths": len(paths),
        "paths_file": args.paths,
            "paths_missing": missing,
            "word_match_lines": len(candidates),
            "accepted": len(file_ok),
            "refused": len(candidates) - len(file_ok),
            "accepted_samples": file_ok[:30],
            "refusal_reasons": dict(file_refused.most_common()),
        },
        "recall": "unmeasured: discourse holds no live credential to find; the accepted "
                  "provider shapes in tests/test_secret_precision.py are synthetic.",
        "manual_baseline": "5 of the first 5 opened entries were false (comments, a regex, "
                           "a Redis key named SECRET_TOKEN, a block parameter).",
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=1)
        handle.write("\n")
    print("excerpts: %d lines, %d accepted" % (len(excerpts), len(excerpt_ok)))
    print("file lines: %d candidates over %d paths, %d accepted"
          % (len(candidates), len(paths), len(file_ok)))
    for sample in file_ok[:10]:
        print("  ACCEPT", sample["line"][:110])


if __name__ == "__main__":
    main()
