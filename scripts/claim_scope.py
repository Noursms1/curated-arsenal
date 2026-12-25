# -*- coding: utf-8 -*-
"""Which claims in the sample can reach a verdict on this tree, and what each one waits on.

One command, no behaviour change: it reads the committed pack's links and the sample's
claims, calls the same `proof_pack.judge` the pack calls, and prints a table. It exists
because the scope of the first version is a list of claims, not a flag on the product:
a claim that carries every caller gap can still reach a verdict when its chain does not
need the caller, and a claim with no caller gap can still be refused for a link nobody
supplied.

For each claim that cannot reach a verdict, the table names what it waits on:

  * the caller bundle - the missing fields, by path;
  * the record - a record that carries no caller block cannot carry the claim even with
    the code in place, so the claim waits on the re-render as well;
  * another missing link, by id and kind.

Usage:
    python3 scripts/claim_scope.py            # the table
    python3 scripts/claim_scope.py --json     # the same, for a machine
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "scripts") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "scripts"))

from engine import proof_pack  # noqa: E402
import build_proof_pack_sample as sample  # noqa: E402

VERDICTS = (proof_pack.SUPPORTED, proof_pack.UNSUPPORTED)


def scope(case_dir=None):
    """Every claim, its verdict, and what it waits on when it has none."""
    case_dir = case_dir or sample.CASE_DIR
    pack_path = os.path.join(case_dir, "out", "proof-pack.json")
    with open(pack_path, encoding="utf-8") as handle:
        pack = json.load(handle)
    links = {link["id"]: link for link in pack.get("links") or []}
    with open(os.path.join(case_dir, "local-run", "observation.json"), encoding="utf-8") as handle:
        record = json.load(handle)
    record_problem = proof_pack.record_kind_problem(record)
    rows = []
    for claim in sample.build_claims():
        verdict = proof_pack.judge(claim, list(links.values()))
        missing_links = [lid for lid in claim["chain"]
                         if (links.get(lid) or {}).get("tag") == "missing"]
        caller_gaps = []
        for lid in claim["chain"]:
            run = (links.get(lid) or {}).get("run") or {}
            caller_gaps.extend(run.get("caller_gaps") or [])
        waits_on = []
        if verdict["verdict"] not in VERDICTS:
            if claim.get("requires") == "unrelated_caller" and caller_gaps:
                waits_on.append({"on": "the caller bundle", "detail": caller_gaps})
                if record_problem or not (record.get("probe") or {}).get("caller"):
                    waits_on.append({
                        "on": "the record",
                        "detail": ("the committed record is %s and carries no caller block, "
                                   "so this claim waits on the re-render as well as the code"
                                   % (record.get("kind") or "unclassified"))})
            for lid in missing_links:
                waits_on.append({"on": "link %s" % lid,
                                 "detail": (links.get(lid) or {}).get("kind")})
        rows.append({
            "claim": claim["id"],
            "statement": claim["statement"],
            "verdict": verdict["verdict"],
            "requires": claim.get("requires"),
            "reaches_a_verdict": verdict["verdict"] in VERDICTS,
            "carries_caller_gaps": bool(caller_gaps),
            "waits_on": waits_on,
        })
    return {
        "case": pack.get("case"),
        "record_kind": record.get("kind"),
        "record_carries_caller": bool((record.get("probe") or {}).get("caller")),
        "claims": rows,
        "summary": {
            "claims": len(rows),
            "with_a_verdict": sum(1 for row in rows if row["reaches_a_verdict"]),
            "per_claim_not_pack_wide": (
                "A claim carrying caller gaps reaches a verdict when its chain does not need "
                "the caller, so the refusal is per-claim and not a flag on the pack."),
        },
    }


def render(result):
    lines = ["# Claim scope on this tree", ""]
    lines.append("record: `%s`, caller block present: %s"
                 % (result["record_kind"], "yes" if result["record_carries_caller"] else "no"))
    lines.append("")
    lines.append("| claim | verdict | reaches a verdict | waits on |")
    lines.append("| --- | --- | --- | --- |")
    for row in result["claims"]:
        waits = "; ".join(entry["on"] for entry in row["waits_on"]) or "-"
        lines.append("| %s | %s | %s | %s |"
                     % (row["claim"], row["verdict"],
                        "yes" if row["reaches_a_verdict"] else "no", waits))
    lines.append("")
    lines.append("Claim by claim, so the pack cannot be read as all-or-nothing:")
    lines.append("")
    for row in result["claims"]:
        if row["reaches_a_verdict"] and row["carries_caller_gaps"]:
            why = ("reaches a verdict (%s) although its run link carries the same caller "
                   "gaps: its chain does not need the caller" % row["verdict"])
        elif row["reaches_a_verdict"]:
            why = "reaches a verdict (%s)" % row["verdict"]
        elif row["requires"] == "unrelated_caller":
            why = ("refused for the caller bundle, and it is the claim that requires it - "
                   "the refusal is not pack-wide")
        else:
            why = ("refused for a link nobody supplied (%s), not for the caller"
                   % ", ".join(entry["on"] for entry in row["waits_on"]))
        lines.append("- **%s**: %s" % (row["claim"], why))
    lines.append("")
    lines.append("%d of %d claims reach a verdict on this tree. %s"
                 % (result["summary"]["with_a_verdict"], result["summary"]["claims"],
                    result["summary"]["per_claim_not_pack_wide"]))
    for row in result["claims"]:
        if row["reaches_a_verdict"]:
            continue
        lines.append("")
        lines.append("## %s" % row["claim"])
        lines.append("")
        lines.append(row["statement"])
        for entry in row["waits_on"]:
            lines.append("")
            lines.append("- waits on %s" % entry["on"])
            detail = entry["detail"]
            if isinstance(detail, list):
                for gap in detail:
                    lines.append("  - %s" % gap)
            else:
                lines.append("  - %s" % detail)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--case", default=None)
    args = parser.parse_args(argv)
    result = scope(args.case)
    if args.json:
        print(json.dumps(result, indent=1, sort_keys=True))
    else:
        print(render(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
