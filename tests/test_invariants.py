# -*- coding: utf-8 -*-
"""The gate on the locked behaviours.

The registry is not documentation. A locked entry names a test, and this file makes the
build fail if that test is missing, skipped, xfail'd or does not pass. An entry leaves
locked only through an exit record with a reason, who decided, the date and what
replaces it - and the old entry stays in the file, marked.
"""

import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTRY = json.load(open(os.path.join(ROOT, "data", "invariants.json")))
ENTRIES = REGISTRY["entries"]
DOC = open(os.path.join(ROOT, "docs", "INVARIANTS.md"), encoding="utf-8").read()
STATES = {"locked", "exited"}


def test_every_entry_is_well_formed():
    seen = set()
    for entry in ENTRIES:
        assert entry["id"] not in seen, "duplicate id: %s" % entry["id"]
        seen.add(entry["id"])
        assert entry["state"] in STATES, entry["id"]
        assert entry["behaviour"].strip(), entry["id"]
        assert entry["locked_at"], entry["id"]


def test_a_locked_entry_has_a_proof_that_exists():
    for entry in ENTRIES:
        if entry["state"] != "locked":
            continue
        proof = entry.get("proof") or {}
        node = proof.get("test")
        assert node, "%s is locked with no proof: an entry with no proof is not an entry" % entry["id"]
        path, _, name = node.partition("::")
        assert os.path.isfile(os.path.join(ROOT, path)), "%s: %s is gone" % (entry["id"], path)
        source = open(os.path.join(ROOT, path), encoding="utf-8").read()
        assert "def %s(" % name in source, "%s: the test %s was renamed or removed" % (entry["id"], name)
        window = source[source.find("def %s(" % name):]
        window = window[:window.find("\ndef ")] if "\ndef " in window else window
        assert "skip" not in window, "%s: the test carries a skip" % entry["id"]
        assert "xfail" not in window, "%s: the test carries an xfail" % entry["id"]


def test_every_locked_test_passes_on_its_own():
    """The proof has to run, not merely exist. A weakened assertion fails here."""
    for entry in ENTRIES:
        if entry["state"] != "locked":
            continue
        node = entry["proof"]["test"]
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", node, "-p", "no:cacheprovider"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, "%s: its proof does not pass\n%s\n%s" % (
            entry["id"], result.stdout[-1500:], result.stderr[-800:])


def test_an_exit_carries_its_reason_and_what_replaces_it():
    for entry in ENTRIES:
        if entry["state"] != "exited":
            continue
        exit_record = entry.get("exit") or {}
        for field in ("reason", "decided_by", "date", "replaced_by"):
            assert exit_record.get(field), "%s: the exit does not carry %s" % (entry["id"], field)


def test_the_document_lists_every_locked_id():
    for entry in ENTRIES:
        if entry["state"] == "locked":
            assert "`%s`" % entry["id"] in DOC, "%s is locked but the document does not list it" % entry["id"]
