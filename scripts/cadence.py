"""What each program's own policy allows as a cadence, printed with its denominators.

This prints the answer `engine.cadence` computes and nothing else. It reads only what this
tree holds - the policy texts under `data/policies/`, the readings under
`config/program_profiles.json`, and the asset lists under `data/engagements/` - so every
number below is reproducible from a commit, and a program whose policy this tree does not
hold is reported as `policy_not_held` rather than assumed to be either schedulable or
refused.

The program list a deployment runs over comes from the platform, live. `--total` says how
long that list is so the programs this tree cannot plan are counted instead of dropped:
they are neither scheduled nor refused, and the count says so.

    python3 scripts/cadence.py
    python3 scripts/cadence.py --total 65 --json
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from typing import Any, Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import cadence, policy_read, program_profiles  # noqa: E402

POLICIES = os.path.join(ROOT, "data", "policies")
ENGAGEMENTS = os.path.join(ROOT, "data", "engagements")


def _assets_for(handle: str) -> Any:
    """The asset list this tree holds for a program, or None when it holds none.

    None and an empty list are different answers: None is "no scope was read here", an
    empty list is "the scope was read and nothing in it may be touched". Only the second
    is evidence about the program.
    """
    path = os.path.join(ENGAGEMENTS, "%s.json" % handle)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle_file:
        document = json.load(handle_file)
    assets = document.get("assets")
    return assets if isinstance(assets, list) else None


def plans(handles: List[str] | None = None) -> List[Dict[str, Any]]:
    """One plan per program this tree can read a policy for, plus any asked for by name."""
    found: Dict[str, str] = {}
    for path in sorted(glob.glob(os.path.join(POLICIES, "*.md"))):
        found[os.path.basename(path)[:-3]] = path
    for handle in handles or ():
        found.setdefault(handle, None)
    out = []
    for handle in sorted(found):
        path = found[handle]
        text = open(path, encoding="utf-8").read() if path else None
        read = policy_read.PolicyRead(
            program=handle, text=text,
            source=("data/policies/%s.md" % handle) if path else None,
            profile=program_profiles.get_profile(handle),
        )
        out.append(cadence.plan(read, assets=_assets_for(handle)))
    return out


def table(rows: List[Dict[str, Any]]) -> str:
    lines = ["| program | state | why | rate | gap |", "| --- | --- | --- | --- | --- |"]
    for plan in rows:
        rate = plan["rate"].get("per_second")
        pace = plan["pace"].get("interval_seconds")
        lines.append("| %s | %s | %s | %s | %s |" % (
            plan.get("program") or "",
            plan["state"],
            ", ".join(plan["reasons"]) or "-",
            ("%.4g/s" % rate) if rate else "none stated",
            ("%.1f s" % pace) if pace else "none",
        ))
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--programs", default="",
                        help="comma-separated handles to plan as well, e.g. ones with no "
                             "policy text held here")
    parser.add_argument("--total", type=int, default=None,
                        help="how many programs the deployment's own list holds, so the "
                             "ones this tree cannot plan are counted")
    parser.add_argument("--json", action="store_true", help="print the plans as JSON")
    args = parser.parse_args(argv)
    handles = [item.strip() for item in args.programs.split(",") if item.strip()]
    rows = plans(handles)
    summary = cadence.population(rows, total=args.total)
    if args.json:
        print(json.dumps({"plans": rows, "counts": summary}, indent=2))
        return 0
    print(table(rows))
    print()
    print("planned: %d of the programs this tree can plan (%s)"
          % (summary["planned"]["value"], summary["planned"]["population"]))
    for state, counter in summary["by_state"].items():
        print("  %-12s %d" % (state, counter["value"]))
    for code, counter in summary["by_reason"].items():
        print("  %-24s %d  (%s)" % (code, counter["value"], counter["population"]))
    if "listed" in summary:
        print("listed by the deployment: %d, of which %d have no plan here"
              % (summary["listed"]["value"], summary["not_planned"]["value"]))
        print("  %s" % summary["not_planned"]["note"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
