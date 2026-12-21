# -*- coding: utf-8 -*-
"""One definition per number, and every reader of it agrees.

The README said 153 ids while the registry held 165. Nothing computed the sentence, so
nothing failed. `engine/tally.py` is now the one place a count is computed from its rows,
with the predicate that defines the set beside it; `docs/NUMBERS.md` is generated from it,
`/api/counts` serves it, and `tests/test_docs_numbers.py` compares every sentence that
states a number with it.

These tests hold the parts that are not about prose: that a count is computed rather than
typed, that its parts add up to its whole, that the document lists every count, that a
snapshot names the commit it was taken at, and that the route a page would read serves the
same table rather than a second copy.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import engine.tally as tally_module  # noqa: E402


def test_every_count_is_computed_and_named():
    table = tally_module.counts()
    assert set(table) == set(tally_module.NAMES), "a count is defined but not named"
    for name, entry in table.items():
        assert isinstance(entry["value"], int) and entry["value"] >= 0, name
        assert entry["predicate"].strip(), "%s has no predicate, so nobody can say what it counts" % name
        assert entry["source"], "%s does not name the rows it is counted from" % name


def test_a_name_nobody_defines_is_refused():
    try:
        tally_module.value("tool_count")
    except KeyError as exc:
        assert "registry_records" in exc.args[0], "the refusal does not name the counts that exist"
    else:
        raise AssertionError("an undefined count was served; every number must come from a definition")


def test_the_parts_add_up_to_the_whole():
    broken = [d for d in tally_module.decompositions() if not d["holds"]]
    assert not broken, "these no longer add up: %s" % [d["arithmetic"] for d in broken]


def test_the_document_lists_every_count():
    text = open(os.path.join(ROOT, "docs", "NUMBERS.md"), encoding="utf-8").read()
    table = tally_module.counts()
    for name in tally_module.NAMES:
        assert "| `%s` | %d |" % (name, table[name]["value"]) in text, (
            "docs/NUMBERS.md does not carry `%s` at %d - regenerate it"
            % (name, table[name]["value"]))


def test_a_snapshot_records_its_commit():
    commits = tally_module.load_snapshots()
    assert commits, ("docs/.counts-snapshots.json is empty; a document that quotes a past "
                     "measurement has nothing to be checked against")
    for sha, record in commits.items():
        assert record.get("sha", "").startswith(sha), "%s does not resolve to a commit" % sha
        assert record.get("committed_at"), "%s does not record when it was committed" % sha
        missing = [name for name in tally_module.NAMES if name not in record.get("counts", {})]
        assert not missing, "%s does not record %s; regenerate it" % (sha, missing)


def test_the_api_serves_the_same_table(client):
    response = client.get("/api/counts")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "ok"
    served = {entry["name"]: entry["value"] for entry in payload["result"]["counts"]}
    computed = {name: entry["value"] for name, entry in tally_module.counts().items()}
    assert served == computed, "the route and the module disagree, so a page could hold a stale number"
    assert payload["result"]["document"] == "docs/NUMBERS.md"
