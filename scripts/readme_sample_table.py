"""Generate the README's sample table from the pack it links to.

The README used to carry its own hand-written verdict for the sample pack, and it
drifted: it said `supported` for the claim the pack answers `cannot_determine`.
That is the one sentence this project cannot afford to get wrong - a verdict is
computed from the pack, and a table typed beside the pack is a claim about the
pack that nobody checks.

So the table is not typed. It is written here, from
`cases/proof-pack-sample/out/proof-pack.json`, between two markers in README.md,
and `tests/test_readme_sample_table.py` fails when the block and the pack
disagree. Change the pack, run `python scripts/readme_sample_table.py --write`,
and the README follows. Change the README by hand and the test refuses it.

The counts are counted from the pack's own `counts` block, which the pack
computes from its findings; this script does not count anything itself.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
PACK = ROOT / "cases" / "proof-pack-sample" / "out" / "proof-pack.json"

BEGIN = "<!-- sample-table:begin -->"
END = "<!-- sample-table:end -->"

VERDICTS = ("supported", "not_supported", "cannot_determine")


def load_pack(path: Path = PACK) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def counts_from_pack(pack: dict) -> dict:
    """The pack's own counts, checked against its findings rather than trusted."""
    findings = pack.get("findings") or []
    counted = {name: 0 for name in VERDICTS}
    for finding in findings:
        verdict = finding.get("verdict")
        if verdict not in counted:
            raise SystemExit("finding %r carries an unknown verdict %r" % (finding.get("id"), verdict))
        counted[verdict] += 1
    stated = pack.get("counts")
    if not isinstance(stated, dict):
        raise SystemExit("the pack carries no counts block")
    for name in VERDICTS:
        if int(stated.get(name, -1)) != counted[name]:
            raise SystemExit(
                "the pack's counts say %s=%r and its findings count %d"
                % (name, stated.get(name), counted[name])
            )
    if sum(counted.values()) != len(findings):
        raise SystemExit("the verdicts do not add up to the findings")
    return counted


def render(pack: dict) -> str:
    findings = pack.get("findings") or []
    counted = counts_from_pack(pack)
    lines = [
        BEGIN,
        "",
        "| claim, in the pack's words | verdict | weakest link |",
        "| --- | --- | --- |",
    ]
    for finding in findings:
        statement = " ".join(str(finding.get("statement") or "").split())
        verdict = finding.get("verdict")
        tag = finding.get("tag") or ""
        if not statement:
            raise SystemExit("finding %r has no statement" % finding.get("id"))
        lines.append("| %s | `%s` | `%s` |" % (statement, verdict, tag))
    lines += [
        "",
        "Counts from the pack: %d supported, %d not_supported, %d cannot_determine."
        % (counted["supported"], counted["not_supported"], counted["cannot_determine"]),
        "",
        END,
    ]
    return "\n".join(lines)


def current_block(text: str) -> str:
    if BEGIN not in text or END not in text:
        raise SystemExit("README.md has no %s ... %s block" % (BEGIN, END))
    start = text.index(BEGIN)
    end = text.index(END, start) + len(END)
    return text[start:end]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite the block in README.md")
    args = parser.parse_args(argv)

    pack = load_pack()
    rendered = render(pack)
    text = README.read_text(encoding="utf-8")

    if args.write:
        if rendered == current_block(text):
            print("README.md is already the block the pack produces")
            return 0
        start = text.index(BEGIN)
        end = text.index(END, start) + len(END)
        README.write_text(text[:start] + rendered + text[end:], encoding="utf-8")
        print("wrote the sample block in README.md")
        return 0

    if rendered != current_block(text):
        print("README.md's sample block is not the block the pack produces", file=sys.stderr)
        return 1
    print("README.md's sample block matches the pack")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
