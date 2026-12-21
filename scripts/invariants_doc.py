#!/usr/bin/env python3
"""Generate docs/INVARIANTS.md from data/invariants.json, so there is one source.

Two files carrying the same content drift. This one is the registry; the document is its
rendering, and a test fails when the committed document is not what this produces. Every
count in the document is computed from the entries by state - a count typed by hand is the
same failure as a counter kept beside a list.
"""

from __future__ import annotations

import argparse
import collections
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTRY = os.path.join(ROOT, "data", "invariants.json")
DOC = os.path.join(ROOT, "docs", "INVARIANTS.md")

HEADER = """# Invariants: behaviours that are locked, and the gate that keeps them

<!-- generated from data/invariants.json by scripts/invariants_doc.py; do not edit by hand -->

A habit of withdrawing claims is not a system. This is the system: behaviours this
repository has proven, where losing one quietly would be worse than never having had it.
The registry is `data/invariants.json` and this page is generated from it, so there is one
source of truth. The gate is `tests/test_invariants.py`, which runs in the same pytest
invocation as the rest of the suite.

## The three states

- **proven** - the behaviour exists and the correct-face test passes.
- **locked** - the correct face plus a breaking control that is refused, the test passes
  when run alone, the document is generated from this single source, and CI is green.
- **pending** - not yet proven at all.

A branch proves a behaviour and writes its breaking control. Promotion to `locked` happens
only after the merge and a green CI, and only the registry owner promotes.

## The exit is a record, not a deletion

An entry leaves a state only through a recorded change carrying the reason, who decided,
the date and what replaces it. The old entry stays in the registry, marked. A change to the
bar itself is recorded as a downgrade whose reason is the tightening of the definition, so
that a later reader does not mistake it for a behaviour that broke.
"""


def counts(entries):
    """Every count in the document comes from here, never from a sentence."""
    return collections.Counter(entry["state"] for entry in entries)


def render(registry):
    entries = registry.get("entries") or []
    by_state = counts(entries)
    lines = [HEADER]

    lines.append("## By state\n")
    lines.append("| state | entries |")
    lines.append("| --- | --- |")
    for state in ("locked", "proven", "pending"):
        lines.append("| %s | %d |" % (state, by_state.get(state, 0)))
    lines.append("| **total** | **%d** |" % len(entries))

    for state in ("locked", "proven", "pending"):
        group = [entry for entry in entries if entry["state"] == state]
        if not group:
            continue
        lines.append("\n## %s\n" % state.capitalize())
        for entry in group:
            lines.append("### `%s`\n" % entry["id"])
            lines.append("%s\n" % entry["statement"])
            lines.append("- **scope**: %s" % entry["scope"])
            proof = (entry.get("proof") or {}).get("tests") or []
            lines.append("- **correct-face tests**: %s" % (", ".join("`%s`" % node for node in proof) or "_empty_"))
            control = entry.get("breaking_control") or {}
            controls = control.get("tests") or []
            lines.append("- **breaking control**: %s" % (
                ("%s - %s" % (", ".join("`%s`" % node for node in controls), control.get("why", "")))
                if controls else ("_empty_ - %s" % control.get("why", ""))))
            commits = entry.get("branch_or_commit") or []
            lines.append("- **commits**: %s" % (", ".join("`%s`" % c for c in commits) or "_empty_"))
            lines.append("- **blocker**: %s%s" % (entry.get("blocker_code") or "_empty_",
                                                   (" - " + entry["blocker_note"]) if entry.get("blocker_note") else ""))
            for requirement in entry.get("requirements") or []:
                lines.append("- **requirement**: %s" % requirement)
            lines.append("- **proven**: %s" % (entry.get("proven_at") or "_not yet_"))
            lines.append("- **why it matters**: %s\n" % entry["why_it_matters"])

    downgrades = registry.get("downgrades") or []
    if downgrades:
        lines.append("## Recorded changes to the bar\n")
        for row in downgrades:
            lines.append("- **%s** - %s, decided by %s: %s -> %s for %s. %s" % (
                row["date"], row["reason"], row["decided_by"], row["from"], row["to"],
                ", ".join("`%s`" % name for name in row["entries"]), row["note"]))

    return "\n".join(lines).rstrip("\n") + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write the document")
    args = parser.parse_args(argv)
    body = render(json.load(open(REGISTRY, encoding="utf-8")))
    if args.write:
        open(DOC, "w", encoding="utf-8").write(body)
        print("wrote %s" % os.path.relpath(DOC, ROOT))
    else:
        print(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
