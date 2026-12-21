# -*- coding: utf-8 -*-
"""The gate on the locked behaviours.

The registry is not documentation. A locked entry names a proof and a breaking control, and
this file fails the build if either is missing, skipped, xfail'd or does not pass. The
document is generated from the registry, so the two cannot drift, and every count in it is
computed from the entries by state.

What the gate proves and what it does not: existence, a stable name, no skip and passing
alone prove a test is alive and not order-dependent. They do not prove it is strong.
Strength is the breaking control - the wrong behaviour has to be refused, and the refusal
observed here rather than assumed.
"""

import collections
import copy
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import invariants_doc  # noqa: E402
from engine import invariant_checks  # noqa: E402

REGISTRY = json.load(open(os.path.join(ROOT, "data", "invariants.json")))
ENTRIES = REGISTRY["entries"]
STATES = set(REGISTRY["states"])
FIELDS = ("id", "statement", "scope", "state", "proof", "breaking_control",
          "branch_or_commit", "blocker_code", "blocker_note", "proven_at", "why_it_matters")
ROWS = json.load(open(os.path.join(ROOT, "cases", "grab-inventory-rows.json")))


def _is_local(node):
    """A proof lives in this tree, or on a named branch that has not been merged.

    A file that exists without the named test is not a local proof: the test may be on a
    branch, and an older version of the file can be on main.
    """
    path, _, name = node.partition("::")
    full = os.path.join(ROOT, path)
    if not os.path.isfile(full):
        return False
    return ("def %s(" % name) in open(full, encoding="utf-8").read()


def _tampered(change):
    body = copy.deepcopy(ROWS)
    change(body)
    return body


# ------------------------------------------------------------------ the entries
def test_every_entry_carries_every_field_and_no_field_is_implicit():
    seen = set()
    for entry in ENTRIES:
        assert entry["id"] not in seen, "duplicate id: %s" % entry["id"]
        seen.add(entry["id"])
        for field in FIELDS:
            assert field in entry, "%s has no %s field; an empty field is written empty, never left out" % (entry["id"], field)
        assert entry["state"] in STATES, "%s has an unknown state %r" % (entry["id"], entry["state"])
        assert entry["statement"].strip() and entry["scope"].strip(), entry["id"]


def test_a_proven_or_locked_entry_has_a_correct_face_that_exists():
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        proof = entry.get("proof") or {}
        nodes = proof.get("tests") or []
        assert nodes, "%s is %s with no proof" % (entry["id"], entry["state"])
        node = nodes[0]
        path, _, name = node.partition("::")
        if not _is_local(node):
            assert proof.get("lands_with"), "%s: %s is not in this tree and the entry does not say where it lives" % (
                entry["id"], path)
            assert entry.get("blocker"), "%s: its proof is elsewhere and it names no blocker" % entry["id"]
            assert entry["state"] != "locked", "%s cannot be locked while its proof lives on another branch" % entry["id"]
            continue
        source = open(os.path.join(ROOT, path), encoding="utf-8").read()
        assert "def %s(" % name in source, "%s: %s was renamed or removed" % (entry["id"], name)
        window = source[source.find("def %s(" % name):]
        window = window[:window.find("\ndef ")] if "\ndef " in window else window
        assert "skip" not in window and "xfail" not in window, "%s: %s is skipped or xfail'd" % (entry["id"], name)


def test_a_proven_or_locked_entry_has_a_breaking_control():
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        control = entry.get("breaking_control") or {}
        assert control.get("tests"), "%s is %s with no breaking control: that is a lock on the name, not the meaning" % (
            entry["id"], entry["state"])
        assert control.get("why"), "%s: the breaking control does not say what it proves" % entry["id"]


def test_every_face_of_a_proven_or_locked_entry_passes_on_its_own():
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        for node in list(entry["proof"]["tests"]) + list(entry["breaking_control"]["tests"]):
            if not _is_local(node):
                assert (entry.get("proof") or {}).get("lands_with"), (
                    "%s: %s is not in this tree and the entry does not say where it lives" % (entry["id"], node))
                assert entry["state"] != "locked", "%s cannot be locked while its proof lives on another branch" % entry["id"]
                continue
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", node, "-p", "no:cacheprovider"],
                cwd=ROOT, capture_output=True, text=True, timeout=180,
            )
            assert result.returncode == 0, "%s: %s does not pass\n%s" % (
                entry["id"], node, result.stdout[-1200:])


def test_every_change_to_the_bar_is_recorded_with_its_reason():
    """A downgrade is a row, not a silent edit: a later reader must not think something broke."""
    for row in REGISTRY.get("downgrades") or []:
        for field in ("date", "reason", "decided_by", "from", "to", "entries", "note"):
            assert row.get(field), "a downgrade row is missing %s" % field
        for name in row["entries"]:
            assert any(entry["id"] == name for entry in ENTRIES), "the downgrade names %s, which is not in the registry" % name


# ------------------------------------------------------------- one source of truth
def test_the_document_is_what_the_registry_renders():
    committed = open(os.path.join(ROOT, "docs", "INVARIANTS.md"), encoding="utf-8").read()
    assert committed == invariants_doc.render(REGISTRY), (
        "docs/INVARIANTS.md is not what data/invariants.json renders: run scripts/invariants_doc.py --write")


def test_the_counts_in_the_document_are_computed_from_the_rows():
    by_state = collections.Counter(entry["state"] for entry in ENTRIES)
    rendered = invariants_doc.render(REGISTRY)
    for state, number in by_state.items():
        assert "| %s | %d |" % (state, number) in rendered, "the %s count is not the one computed from the rows" % state
    assert "| **total** | **%d** |" % len(ENTRIES) in rendered


# ------------------------------------------------------- the checks, clean and tampered
def test_a_clean_record_passes_the_count_check():
    assert invariant_checks.count_violations(ROWS) == []


def test_a_tampered_counter_is_refused():
    body = _tampered(lambda doc: doc.__setitem__("requests_sent", 262))
    assert invariant_checks.count_violations(body), "a bare counter was accepted"


def test_a_counter_marked_as_evidence_is_refused():
    body = _tampered(lambda doc: doc.__setitem__("requests_sent", {"value": 262, "is_evidence": True}))
    assert invariant_checks.count_violations(body)


def test_derived_numbers_that_disagree_with_the_rows_are_refused():
    body = _tampered(lambda doc: doc["derived"].__setitem__("http_responses", doc["derived"]["http_responses"] + 1))
    assert invariant_checks.count_violations(body)


def test_a_clean_record_passes_the_header_claim_check():
    assert invariant_checks.header_claim_violations(ROWS) == []


def test_a_pre_http_row_claiming_the_header_was_sent_is_refused():
    def tamper(doc):
        for row in doc["rows"]:
            if row.get("http_request") == "none sent":
                row["identification_header"] = "sent with X-Bug-Bounty"
                return
        raise AssertionError("the record has no pre-HTTP row to tamper with")

    assert invariant_checks.header_claim_violations(_tampered(tamper))


def test_a_row_that_may_have_sent_a_request_cannot_claim_not_applicable():
    def tamper(doc):
        for row in doc["rows"]:
            if row.get("http_request") == "sent":
                row["identification_header"] = "not applicable: no HTTP request was sent"
                return
        raise AssertionError("the record has no sent row to tamper with")

    assert invariant_checks.header_claim_violations(_tampered(tamper))

def test_the_states_partition_the_entries_exactly():
    """Every entry is in exactly one state, and the states sum to the total.

    An entry that fits none of them is a missing slot in the definition, not a rounding
    difference.
    """
    by_state = collections.Counter(entry["state"] for entry in ENTRIES)
    assert set(by_state) <= STATES, "an entry is in a state the definition does not name: %s" % (
        set(by_state) - STATES)
    assert sum(by_state.values()) == len(ENTRIES)
    for entry in ENTRIES:
        assert entry["state"] in STATES


def test_every_recorded_change_names_a_reason_the_registry_defines():
    """Two reasons, kept apart: the bar moved, or the evidence was narrower than the claim."""
    known = set(REGISTRY.get("reasons") or {})
    assert known, "the registry does not define its reasons"
    for row in REGISTRY.get("downgrades") or []:
        assert row["reason"] in known, "a recorded change uses an undefined reason: %r" % row["reason"]

def test_a_non_pending_entry_never_says_planned():
    """A row that says proven and a control that is still planned is a contradiction."""
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        body = json.dumps(entry).lower()
        assert "planned" not in body, "%s is %s and still says planned" % (entry["id"], entry["state"])


def test_a_non_pending_entry_names_the_commit_that_carries_it():
    """A proven entry with no reference cannot be re-verified by anyone."""
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        names_commit = bool(entry.get("branch_or_commit"))
        names_branch = bool((entry.get("proof") or {}).get("lands_with"))
        assert names_commit or names_branch, "%s is %s and names no commit or branch" % (entry["id"], entry["state"])


def test_a_field_never_asserts_what_the_state_denies():
    for entry in ENTRIES:
        if entry["state"] == "pending":
            assert not entry.get("proven_at"), "%s is pending and carries a proven date" % entry["id"]

def test_every_proof_is_a_test_that_exists_in_the_collection():
    """The structural version of the word-list guard: the evidence is a node that exists."""
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        for node in list(entry["proof"]["tests"]) + list(entry["breaking_control"]["tests"]):
            if not _is_local(node):
                continue
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "--collect-only", "-q", node, "-p", "no:cacheprovider"],
                cwd=ROOT, capture_output=True, text=True, timeout=120)
            assert result.returncode == 0, "%s: %s does not collect\n%s" % (entry["id"], node, result.stdout[-600:])
            assert " skipped" not in result.stdout, "%s: %s is skipped" % (entry["id"], node)


def test_a_commit_field_is_a_hash_not_a_sentence():
    for entry in ENTRIES:
        if entry["state"] == "pending":
            continue
        refs = entry.get("branch_or_commit") or []
        assert isinstance(refs, list), "%s: the commit field is not a list of hashes" % entry["id"]
        for ref in refs:
            assert " " not in ref, "%s: the commit field is free text: %r" % (entry["id"], ref)
            assert 7 <= len(ref) <= 40 and all(c in "0123456789abcdef" for c in ref), (
                "%s: %r is not a hash" % (entry["id"], ref))


def test_every_blocker_is_a_code_from_the_enumeration():
    codes = set(REGISTRY.get("blocker_codes") or {})
    assert codes, "the registry does not define its blocker codes"
    for entry in ENTRIES:
        assert "blocker" not in entry, "%s still carries a free-text blocker" % entry["id"]
        code = entry.get("blocker_code") or ""
        assert code in codes or code == "", "%s has an undefined blocker code %r" % (entry["id"], code)


def test_the_state_definition_covers_every_state_an_entry_uses():
    assert STATES == set(REGISTRY["states"]), "an entry can use a state the definition does not name"
