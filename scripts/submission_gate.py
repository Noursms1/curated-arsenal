# -*- coding: utf-8 -*-
"""Print the submission gate for one program, condition by condition, with quotes.

This is the reading aid the gate is built on: every condition, the state the
evidence gives it, whether the policy words it as a requirement or a preference,
and the sentence it was read from. A verdict without its quoted sentence is an
assertion, so this prints both or nothing.

    python3 scripts/submission_gate.py --handle dyson \
        --evidence tests/fixtures/submission/dyson-2026-12-24.json
    python3 scripts/submission_gate.py --policy /tmp/policy.md --evidence /tmp/report.json

It reads local files only and sends nothing.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import submission_brief  # noqa: E402

POLICY_DIR = os.path.join(BASE_DIR, "data", "policies")
WIDTH = 78


def _wrap(text: str, indent: str = "      ") -> str:
    words = str(text or "").split()
    lines, line = [], ""
    for word in words:
        if len(line) + len(word) + 1 > WIDTH:
            lines.append(line)
            line = word
        else:
            line = (line + " " + word).strip()
    if line:
        lines.append(line)
    return ("\n" + indent).join(lines)


def _policy(handle: str, path: str | None) -> str:
    target = path or os.path.join(POLICY_DIR, "%s.md" % handle)
    with open(target, "r", encoding="utf-8") as source:
        return source.read()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handle", default=None, help="program handle, read from data/policies/<handle>.md")
    parser.add_argument("--policy", default=None, help="a policy text file to read instead")
    parser.add_argument("--evidence", default=None, help="a JSON evidence bundle describing the report")
    parser.add_argument("--json", action="store_true", help="print the whole gate as JSON")
    args = parser.parse_args(argv)

    if not args.handle and not args.policy:
        parser.error("give --handle or --policy")

    policy = _policy(args.handle or "", args.policy)
    evidence = None
    if args.evidence:
        with open(args.evidence, "r", encoding="utf-8") as source:
            evidence = json.load(source)

    result = submission_brief.build(policy, evidence, handle=args.handle)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    print("program:  %s" % (args.handle or args.policy))
    print("verdict:  %s" % result["verdict"].upper())
    print("policy:   sha256 %s" % (result["policy_sha256"] or "")[:16])
    print("evidence: %s" % (evidence.get("source") if evidence else "none read"))
    if result["blocked_by"]:
        print("blocked:  %s" % ", ".join(result["blocked_by"]))
    if result["unresolved"]:
        print("unsettled: %s" % ", ".join(result["unresolved"]))
    print()

    for condition in result["conditions"]:
        print("%-28s %-6s %-13s %s" % (
            condition["label"], condition["severity"].upper(),
            condition["state"].upper(), ""))
        print("      %s" % _wrap(condition["note"]))
        shown = condition.get("quotes") or []
        for row in shown[:3]:
            where = row.get("section") or row.get("source") or "policy"
            print("      %s [%s]: \"%s\"" % (where, row.get("severity"), _wrap(row.get("quote"))))
        if condition.get("lead_in"):
            print("      lead-in: \"%s\"" % _wrap(condition["lead_in"]))
        print()
    print(submission_brief.DISCLAIMER)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
