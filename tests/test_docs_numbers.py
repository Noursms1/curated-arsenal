"""A number in a document is either computed from a file or it is not written.

An independent reviewer found six documents carrying counts that had drifted from the registry.
These tests are the rule that stops it happening again: every count a document states has to agree
with the file it claims to describe, or the document has to stop stating it.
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


def _truth():
    tools = json.load(open(os.path.join(ROOT, "data", "tools.json")))["tools"]
    return {
        "registry": len(tools),
        "scripts": len(glob.glob(os.path.join(ROOT, "data", "scripts", "*.py"))),
        "canonical": len(wiring_audit.audit()),
    }


def _documents():
    paths = [os.path.join(ROOT, "README.md")]
    paths += sorted(glob.glob(os.path.join(ROOT, "docs", "*.md")))
    return paths


PATTERNS = [
    (re.compile(r"(\d+) ids in the registry"), "registry"),
    (re.compile(r"from (\d+) scripts"), "scripts"),
    (re.compile(r"holds (\d+) entries"), "registry"),
    (re.compile(r"(\d+) canonical"), "canonical"),
    (re.compile(r"\| canonical tools \| \d+ \| (\d+) \|"), "canonical"),
]


def test_every_stated_count_matches_the_file_it_describes():
    truth = _truth()
    wrong = []
    for path in _documents():
        text = open(path).read()
        for pattern, key in PATTERNS:
            for match in pattern.finditer(text):
                if int(match.group(1)) != truth[key]:
                    line = text[: match.start()].count("\n") + 1
                    wrong.append("%s:%d says %s %s, the file says %d" % (
                        os.path.relpath(path, ROOT), line, match.group(1), key, truth[key]))
    assert not wrong, "hand-written counts that drifted:\n" + "\n".join(wrong)


def test_the_generated_documents_are_current():
    """Regenerating must not change the committed bytes."""
    import subprocess

    before = {}
    for name in ("WIRING-AUDIT.md",):
        path = os.path.join(ROOT, "docs", name)
        before[name] = open(path).read()
    subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "wiring_audit.py"), "--write"],
                   check=True, capture_output=True, cwd=ROOT)
    for name, old in before.items():
        assert open(os.path.join(ROOT, "docs", name)).read() == old, (
            "docs/%s was stale; regenerate it" % name)
