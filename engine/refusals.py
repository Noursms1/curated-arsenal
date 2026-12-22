# -*- coding: utf-8 -*-
"""The refusals: what this catalogue could not determine, kept as records.

A refusal is the most perishable thing the catalogue produces. The night it
happens the reason is exact: a sentence, the heading it sits under, the two
readings, the line that decided. A week later the same refusal is remembered as
"a conservative gate", which is not a record and cannot be checked, argued with
or opened.

So each refusal is a file under `data/refusals/`, and `app.py` serves them at
`/refusals` with no key, no login and no account. Free refusal is the
advertisement; the audit record is what is paid for.

Three rules the loader checks, because they are easy to break by writing well:

  * a program is named only if it is public: `public` must be true, and a record
    that is not public is not loaded at all;
  * the sentence is "we could not determine permission", never "the program is
    wrong": the failure being recorded is ours;
  * a quote is verbatim from the policy the record names, under the heading the
    record names, or the record says the policy was silent.

What a record is not: a vulnerability report. These are readings of a program's
own rules about tooling. Nothing here carries a host, a path, a request or a
response, and the page says so before it shows the first case.

The coverage number on the page is computed by `engine/tally.py` from the
registry and the scripts, never typed: a page that states a number has to be
able to answer for it, and fixing the tools that do not count then shows up as a
change to a number a reader can see.
"""
from __future__ import annotations

import glob
import json
import os
import re
import subprocess
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECTORY = os.path.join("data", "refusals")
REPOSITORY = "https://github.com/Noursms1/curated-arsenal"

REQUIRED = ("program", "handle", "public", "policy_url", "policy_snapshot",
            "read_at", "clause", "readings", "ruling", "opens_when", "code",
            "test", "commit")

OUTCOMES = ("permitted", "refused")
STATUSES = ("refused", "open")
TEST_STATES = ("passing", "xfail")

# The sentence every record has to carry, and the kind of sentence it may not.
SENTENCE = "could not determine permission"
BLAMING = ("program is wrong", "program is incorrect", "the program erred",
           "misread the program", "violates its own policy", "program's mistake")

_HEADING = re.compile(r"^#{1,6}\s+(.+)$")


def record_paths(root: Optional[str] = None) -> List[str]:
    """Every record file, in a stable order."""
    root = os.path.abspath(root or ROOT)
    return sorted(glob.glob(os.path.join(root, DIRECTORY, "*.json")))


def load(root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every record that may be shown, ordered refused first then open, then by name.

    A record whose `public` is not true is left out rather than shown: naming a
    private program is the one mistake that cannot be taken back.
    """
    root = os.path.abspath(root or ROOT)
    records = []
    for path in record_paths(root):
        with open(path, "r", encoding="utf-8") as handle:
            record = json.load(handle)
        if record.get("public") is not True:
            continue
        record["path"] = os.path.relpath(path, root).replace(os.sep, "/")
        records.append(record)
    records.sort(key=lambda r: (str((r.get("ruling") or {}).get("status")) != "refused",
                                str(r.get("program") or "")))
    return records


def coverage(root: Optional[str] = None) -> Dict[str, Any]:
    """The counter coverage the page states, computed from the rows.

    `kept` of `live` live tools call the counter that makes a run's request
    count real; `without` never do, and their clean runs read `not-checked`
    until they do. One definition lives in `engine/tally.py`, so the page, the
    documents and the test that pins them cannot disagree.
    """
    from engine import tally as tally_module

    rows = tally_module.Rows.from_worktree(root)
    table = tally_module.counts(rows)
    return {
        "kept": table["counter_tools"]["value"],
        "live": table["live_tools"]["value"],
        "without": table["live_tools_without_counter"]["value"],
    }


def blob_url(path: Optional[str], line: Optional[int] = None,
             sha: Optional[str] = None) -> str:
    """A link to one file at a commit, one line of it, or the commit itself."""
    if not path:
        return "%s/commit/%s" % (REPOSITORY, sha) if sha else REPOSITORY
    url = "%s/blob/%s/%s" % (REPOSITORY, sha or "main", path)
    return "%s#L%d" % (url, int(line)) if line else url


# --------------------------------------------------------------------------
# Is the record still true?
# --------------------------------------------------------------------------
def _flat(text: Optional[str]) -> str:
    return re.sub(r"\s+", " ", str(text or "").replace("**", "")).strip().lower()


def _read(root: str, relative: str) -> Optional[str]:
    try:
        with open(os.path.join(root, relative), "r", encoding="utf-8",
                  errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _symbol_span(text: str, symbol: str) -> Optional[tuple]:
    """The line a def starts on and the line the next top-level def starts on."""
    lines = text.split("\n")
    start = None
    for index, line in enumerate(lines):
        if re.match(r"^(def|class)\s+%s\b" % re.escape(symbol), line):
            start = index + 1
            break
    if start is None:
        return None
    end = len(lines)
    for index in range(start, len(lines)):
        if re.match(r"^(def|class)\s+", lines[index]):
            end = index + 1
            break
    return start, end


def problems(record: Dict[str, Any], root: Optional[str] = None,
             git: bool = False) -> List[str]:
    """Everything wrong with one record, in the words a fix needs.

    `git` adds the check that the commit exists, which needs a checkout and is
    therefore the test's job rather than the page's.
    """
    root = os.path.abspath(root or ROOT)
    found: List[str] = []
    program = record.get("program") or record.get("handle") or "a record"

    for key in REQUIRED:
        if key not in record:
            found.append("%s: no %r" % (program, key))
    if found:
        return found

    if record["public"] is not True:
        found.append("%s: public is not true, and a program is named only if it is public"
                     % program)

    for phrase in BLAMING:
        if phrase in json.dumps(record).lower():
            found.append("%s: the record says %r. The failure being recorded is ours, not "
                         "the program's" % (program, phrase))

    sentence = str((record.get("ruling") or {}).get("sentence") or "")
    if SENTENCE not in sentence.lower():
        found.append("%s: the ruling does not say %r" % (program, SENTENCE))

    status = str((record.get("ruling") or {}).get("status") or "")
    if status not in STATUSES:
        found.append("%s: ruling status %r is not one of %s"
                     % (program, status, ", ".join(STATUSES)))

    readings = record.get("readings") or []
    outcomes = [str((reading or {}).get("outcome")) for reading in readings]
    if len(readings) != 2:
        found.append("%s: %d readings; both branches of the interpretation are stated, so "
                     "there are two" % (program, len(readings)))
    elif sorted(outcomes) != sorted(OUTCOMES):
        found.append("%s: the readings end in %s; one has to permit and one has to refuse"
                     % (program, ", ".join(outcomes)))

    clause = record.get("clause") or {}
    if clause.get("silence") is True:
        if clause.get("quote") or clause.get("section"):
            found.append("%s: a silent policy has no quote and no section, but the record "
                         "carries one" % program)
    else:
        if not clause.get("quote") or not clause.get("section"):
            found.append("%s: a clause needs a quote and the heading it sits under" % program)
        snapshot = record.get("policy_snapshot")
        body = _read(root, snapshot) if snapshot else None
        if body is None and not record.get("quote_verified"):
            found.append("%s: no policy snapshot and no record of where the quote was read"
                         % program)
        if body is not None and _flat(clause.get("quote")) not in _flat(body):
            found.append("%s: the quote is not in %s, so it is not the program's words"
                         % (program, snapshot))
        if body is not None and clause.get("quote") and clause.get("section"):
            from engine import program_profiles

            actual = program_profiles.section_containing(body, clause["quote"])
            if actual and _flat(actual) != _flat(clause["section"]):
                found.append("%s: the quote sits under %r, and the record says %r"
                             % (program, actual, clause["section"]))

    if not str(record.get("opens_when") or "").strip():
        found.append("%s: no condition that would open it" % program)

    code = record.get("code") or []
    if not code:
        found.append("%s: no code line that refused" % program)
    for entry in code:
        path = entry.get("path")
        symbol = entry.get("symbol")
        line = entry.get("line")
        text = _read(root, str(path or ""))
        if text is None:
            found.append("%s: %s does not exist" % (program, path))
            continue
        span = _symbol_span(text, str(symbol or ""))
        if span is None:
            found.append("%s: %s defines no %r" % (program, path, symbol))
            continue
        if not isinstance(line, int) or not (span[0] <= line < span[1]):
            found.append("%s: %s:%s is not inside %s, which spans %d-%d"
                         % (program, path, line, symbol, span[0], span[1]))

    test = record.get("test")
    if test is None:
        if status == "refused":
            found.append("%s: a refusal names the test that refused it" % program)
    else:
        text = _read(root, str(test.get("path") or ""))
        name = str(test.get("name") or "")
        if text is None:
            found.append("%s: %s does not exist" % (program, test.get("path")))
        elif not re.search(r"^def\s+%s\b" % re.escape(name), text, re.M):
            found.append("%s: %s defines no %r" % (program, test.get("path"), name))
        if str(test.get("state")) not in TEST_STATES:
            found.append("%s: test state %r is not one of %s"
                         % (program, test.get("state"), ", ".join(TEST_STATES)))

    if status == "open" and not (record.get("defect") or {}).get("what"):
        found.append("%s: an open case says what the defect is" % program)

    commit = record.get("commit") or {}
    sha = str(commit.get("sha") or "")
    if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        found.append("%s: %r is not a commit sha" % (program, sha))
    elif git:
        done = subprocess.run(["git", "-C", root, "cat-file", "-e", sha + "^{commit}"],
                              capture_output=True, text=True)
        if done.returncode != 0:
            found.append("%s: commit %s is not in this repository's history" % (program, sha))

    return found
