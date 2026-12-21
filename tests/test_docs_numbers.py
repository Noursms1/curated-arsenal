"""A number in a document is either computed from a file or it is not written.

An independent reviewer found documents carrying counts that had drifted from the registry, and a
first version of this test that only caught five phrasings. The rule here is the one that does not
depend on phrasing: prose carries no counts. A generated file may state numbers, because a generator
computes them; a sentence may not, because nothing recomputes a sentence.

One exception, a ratchet: docs/.prose-counts-baseline.txt lists the sentences that still carry a
count. A new one fails the test, and so does a listed one that has since been fixed, so the list can
only shrink.
"""

import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import wiring_audit  # noqa: E402

GENERATED = {"docs/WIRING-AUDIT.md", "docs/PROGRAM-ORDER-COMPETITION.md"}
COUNT_NOUNS = ("tools", "ids", "scripts", "entries", "questions", "angles", "rows",
               "canonical", "retired")
COUNT_RE = re.compile(r"\b(\d+)\s+(%s)\b" % "|".join(COUNT_NOUNS), re.I)
BASELINE = os.path.join(ROOT, "docs", ".prose-counts-baseline.txt")


def _documents():
    paths = [os.path.join(ROOT, "README.md")]
    paths += sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
    return [p for p in paths if os.path.relpath(p, ROOT).replace(os.sep, "/") not in GENERATED]


def _prose(path):
    text = open(path).read()
    text = re.sub(r"<!--\s*generated:begin\s*-->.*?<!--\s*generated:end\s*-->", "", text, flags=re.S)
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    return text


def violations():
    found = []
    for path in _documents():
        for i, line in enumerate(_prose(path).split("\n"), 1):
            if line.lstrip().startswith("|"):
                continue
            for m in COUNT_RE.finditer(line):
                found.append("%s:%d %s %s" % (os.path.relpath(path, ROOT).replace(os.sep, "/"),
                                              i, m.group(1), m.group(2)))
    return sorted(found)


def test_no_new_count_in_prose():
    assert os.path.exists(BASELINE), "docs/.prose-counts-baseline.txt is missing"
    baseline = {l.strip() for l in open(BASELINE) if l.strip()}
    current = set(violations())
    new = sorted(current - baseline)
    stale = sorted(baseline - current)
    assert not new, "prose that states a count (move it into a generated table):\n" + "\n".join(new)
    assert not stale, ("these no longer state a count - remove them from the baseline:\n"
                       + "\n".join(stale))


def test_the_tool_matrix_summary_matches_its_own_rows():
    text = open(os.path.join(ROOT, "docs", "TOOL-MATRIX.md")).read()
    counts = {}
    for line in text.split("\n"):
        if not re.match(r"^\| `[^`]+` \|", line):
            continue
        bold = re.findall(r"\*\*([^*]+)\*\*", line)
        status = bold[-1].strip() if bold else "unmeasured"
        counts[status] = counts.get(status, 0) + 1
    summary = text.split("## Counts", 1)[1].split("##", 1)[0]
    for status, n in counts.items():
        assert re.search(r"\| %s \| %d \|" % (re.escape(status), n), summary), (
            "the matrix has %d rows of %s but its Counts table disagrees" % (n, status))
    assert "| **total** | **%d** |" % sum(counts.values()) in summary


def test_the_tool_matrix_lists_only_live_tools():
    tools = json.load(open(os.path.join(ROOT, "data", "tools.json")))["tools"]
    deprecated = {t["id"] for t in tools if t.get("deprecated")}
    text = open(os.path.join(ROOT, "docs", "TOOL-MATRIX.md")).read()
    listed = set(re.findall(r"^\| `([^`]+)` \|", text, re.M))
    assert not (listed & deprecated), "deprecated ids still in the matrix: %s" % (listed & deprecated)
    assert len(listed) == len(wiring_audit.audit()), (
        "the matrix lists %d tools, the registry has %d canonical"
        % (len(listed), len(wiring_audit.audit())))


def test_the_generated_audit_is_current():
    import subprocess

    path = os.path.join(ROOT, "docs", "WIRING-AUDIT.md")
    before = open(path).read()
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "wiring_audit.py"), "--write"],
                   check=True, capture_output=True, cwd=ROOT)
    assert open(path).read() == before, "docs/WIRING-AUDIT.md was stale; regenerate it"
