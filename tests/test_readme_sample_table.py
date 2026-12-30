"""The README's sample table is the pack's table, or the build fails.

Written after the README said `supported` for the claim the pack answers
`cannot_determine`. The pack was right and the README was wrong, and nothing
failed: a hand-written sentence about a computed result has no owner and drifts
the moment the result changes.

Three things are asserted here, in the order they can go wrong:

1. the block between the markers in README.md is exactly what
   `scripts/readme_sample_table.py` renders from the pack;
2. each claim in that block carries the verdict the pack gives it, named one by
   one, so a failure says which claim and which two verdicts;
3. the counts sentence is the pack's own counts;
4. no other file in the repository repeats the old claim as `supported` - the
   sentence that was wrong once was likely to be copied, so the guard is over the
   whole tree rather than over the README alone.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
PACK = ROOT / "cases" / "proof-pack-sample" / "out" / "proof-pack.json"

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
_TEXT_SUFFIXES = {".md", ".py", ".json", ".html", ".txt", ".yml", ".yaml", ".tsx", ".ts", ".js"}


def _generator():
    spec = importlib.util.spec_from_file_location(
        "readme_sample_table", ROOT / "scripts" / "readme_sample_table.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pack() -> dict:
    return json.loads(PACK.read_text(encoding="utf-8"))


def _block(text: str) -> str:
    generator = _generator()
    return generator.current_block(text)


def _rows(block: str) -> list[list[str]]:
    rows = []
    for line in block.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if all(set(cell) <= set("- ") for cell in cells):
            continue
        rows.append(cells)
    return rows[1:]  # the header


def test_the_readme_block_is_what_the_generator_renders():
    generator = _generator()
    text = README.read_text(encoding="utf-8")
    assert _block(text) == generator.render(_pack()), (
        "README.md's sample block is not the block scripts/readme_sample_table.py "
        "renders from the pack; run `python scripts/readme_sample_table.py --write`"
    )


def test_each_claim_carries_the_verdict_the_pack_gives_it():
    pack = _pack()
    rows = _rows(_block(README.read_text(encoding="utf-8")))
    findings = pack["findings"]
    assert len(rows) == len(findings), (
        "the README shows %d claims and the pack holds %d" % (len(rows), len(findings))
    )
    for row, finding in zip(rows, findings):
        claim, verdict, tag = row[0], row[1].strip("`"), row[2].strip("`")
        assert " ".join(finding["statement"].split()) == claim, (
            "row %r is not the pack's claim %r" % (claim[:60], finding["statement"][:60])
        )
        assert verdict == finding["verdict"], (
            "the README says %r for %r and the pack says %r"
            % (verdict, claim[:60], finding["verdict"])
        )
        assert tag == finding["tag"], (
            "the README says the weakest link is %r for %r and the pack says %r"
            % (tag, claim[:60], finding["tag"])
        )


def test_the_counts_sentence_is_the_packs_own_counts():
    pack = _pack()
    counted = {"supported": 0, "not_supported": 0, "cannot_determine": 0}
    for finding in pack["findings"]:
        counted[finding["verdict"]] += 1
    block = _block(README.read_text(encoding="utf-8"))
    sentence = "Counts from the pack: %d supported, %d not_supported, %d cannot_determine." % (
        counted["supported"],
        counted["not_supported"],
        counted["cannot_determine"],
    )
    assert sentence in block, "the README's counts sentence is not the pack's counts: %r" % sentence
    for name, value in counted.items():
        assert int(pack["counts"][name]) == value, (
            "the pack's counts block says %s=%r and its findings count %d"
            % (name, pack["counts"][name], value)
        )


def test_no_other_file_repeats_the_claim_as_supported():
    """The claim that was wrong once was copied; catch the copies, not just the README."""
    needle = "Any app on the device can start"
    offenders = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        if _SKIP_DIRS & set(path.relative_to(ROOT).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if needle not in text:
            continue
        for match in re.finditer(re.escape(needle), text):
            window = text[max(0, match.start() - 400): match.start() + 600]
            if "`supported`" in window or "**supported**" in window:
                offenders.append(str(path.relative_to(ROOT)))
                break
    assert not offenders, (
        "a file still gives the exported-activity claim `supported`: %s" % ", ".join(sorted(set(offenders)))
    )


def test_the_old_sentence_is_gone():
    text = README.read_text(encoding="utf-8")
    assert "One claim is carried by" not in text, (
        "README.md still asserts which claim the evidence carries; the pack's table "
        "is the only place a verdict may be stated"
    )
