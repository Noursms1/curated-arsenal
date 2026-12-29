# -*- coding: utf-8 -*-
"""The boundary register: what it claims, and what the map's occurrences say back.

The map enumerates the occurrences a boundary is made of - an environment read, a job field
written or read, a child started by module name. It cannot know what any of them *is*: which
deployment sets a variable, which function puts a field into a job, which module a child name
resolves to. That is the register's job, and this module is the only thing that compares the
two.

Three numbers, and they are a partition rather than a sum that happens to add up:

    covered    an occurrence some row claims
    excluded   an occurrence an exclusion names, with a reason
    uncovered  an occurrence nobody names

Every occurrence in the map's boundary set is in exactly one of them, and `partition` is what
proves it: the three sets are pairwise disjoint and together they are the whole set. A
register whose numbers add up while an occurrence sits in two of them is not a register.

WHAT A CLAIM IS, AND WHAT IT IS NOT

A claim is `{kind, path, symbol, subject, hints}`, plus `occurrences` when the same link really
is made more than once in one function.

The **symbol is part of the identity**: the same file can read the same field in two
functions, and a claim that named the file alone would cover both while proving neither. The
consequence is deliberate and worth naming: **renaming a function breaks the claim**, and the
occurrence it used to cover comes back as uncovered. That is a review alarm, not an accident -
the link moved, and a person has to say it still means the same thing.

The **line is a hint and is not part of the identity**, because it moves under unrelated
edits. But a hint is still evidence a person reads, so `hints` must list one line per declared
occurrence and must be the lines the matcher actually found. A hint that points somewhere else
is `boundary_claim_hint_mismatch`: the review would otherwise be shown a position the link
does not have.

A symbol and a subject do not always pick out one occurrence: `engine/ci_graph.py` reads
`job["needs"]` twice in `parse_workflow`. So a claim declares **how many occurrences it stands
for** (`occurrences`, default 1), and a count that no longer matches is
`boundary_claim_count_moved` rather than a silent double cover. A new read in that function
therefore surfaces as a case to review, which is the whole point of counting.

TWO KINDS OF OVERLAP, NAMED SEPARATELY

    boundary_overlap         one occurrence claimed by a coverage row AND named by an exclusion
    boundary_duplicate_claim one occurrence claimed twice: two rows, or two claims in one row

They are different mistakes with different fixes, so they are different codes. The word
"overlap" alone would let a duplicated row hide inside a partition that still adds up.

WHAT THE FAILURES ARE CALLED

    boundary_row_incomplete               a row missing the half that makes it a boundary
    boundary_claim_unused                 a claim that resolves to nothing: the row outlived the code
    boundary_claim_count_moved            a claim that stands for a different number of occurrences than it declares
    boundary_claim_hint_mismatch          the hints are not the lines the matcher found
    boundary_duplicate_claim              one occurrence claimed by two claims
    boundary_exclusion_count_moved        the exclusion set is not the size it says it is
    boundary_overlap                      an occurrence is both covered and excluded
    boundary_occurrence_uncovered         an occurrence nobody names
    boundary_register_malformed           the file does not have the shape this reads

A malformed register is a DECLARED STATE, not a crash and not an empty one: `report` returns
`state: malformed` with the reason and no counts, so a caller cannot print "covered 0" and let
a broken file look like a register with nothing in it.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

KIND_OF_ROW = {
    "env_var": ("env_read",),
    "job_field": ("job_field_write", "job_field_read"),
    "child_process": ("child_process",),
}

BOUNDARY_KINDS = ("env_read", "job_field_write", "job_field_read", "child_process")

CLAIM_FIELDS = ("kind", "path", "symbol", "subject")


class RegisterError(Exception):
    """The register is not the shape this reads. Raised, never guessed around."""


def _occurrences_of(entry: Dict[str, Any], where: str) -> int:
    declared = entry.get("occurrences", 1)
    if not isinstance(declared, int) or isinstance(declared, bool) or declared < 1:
        raise RegisterError("%s declares %r occurrences; it must be a whole number of at least 1"
                            % (where, declared))
    return declared


def _hints_of(entry: Dict[str, Any], where: str, declared: int) -> List[int]:
    hints = entry.get("hints")
    if not isinstance(hints, list) or not hints:
        raise RegisterError("%s carries no hints; a claim shows the line of every occurrence it "
                            "stands for" % where)
    if any(not isinstance(hint, int) or isinstance(hint, bool) for hint in hints):
        raise RegisterError("%s has a hint that is not a line number: %r" % (where, hints))
    if len(hints) != declared:
        raise RegisterError("%s declares %d occurrence(s) and shows %d hint(s); the review must "
                            "see every position" % (where, declared, len(hints)))
    return hints


def _claim(entry: Any, where: str) -> Tuple[Tuple[str, str, str, str], int, List[int]]:
    if not isinstance(entry, dict):
        raise RegisterError("%s is not an object" % where)
    missing = [field for field in CLAIM_FIELDS if not entry.get(field)]
    if missing:
        raise RegisterError("%s has no %s" % (where, ", ".join(missing)))
    declared = _occurrences_of(entry, where)
    hints = _hints_of(entry, where, declared)
    key = (str(entry["kind"]), str(entry["path"]), str(entry["symbol"]), str(entry["subject"]))
    return key, declared, hints


def _check_exclusion(exclusion: Any, index: int) -> None:
    if not isinstance(exclusion, dict):
        raise RegisterError("exclusion %d is not an object" % index)
    if not str(exclusion.get("reason") or "").strip():
        raise RegisterError("exclusion %d carries no reason; an anonymous exclusion is a silent "
                            "absorption" % index)
    expected = exclusion.get("expected")
    if not isinstance(expected, int) or isinstance(expected, bool) or expected < 0:
        raise RegisterError("exclusion %d declares no expected count; without it the set can "
                            "grow in silence" % index)
    covers = exclusion.get("covers")
    if not isinstance(covers, list) or not covers:
        raise RegisterError("exclusion %d covers nothing" % index)
    for position, cover in enumerate(covers):
        _claim(cover, "exclusion %d cover %d" % (index, position))


def load(path: str) -> Dict[str, Any]:
    """Read the register, or say why it cannot be read.

    Everything a row needs to be a row is checked here rather than at match time: a row that
    names a field and no producer is not a boundary, and finding that out later would report
    it as an uncovered occurrence, which is a different sentence about a different thing. The
    same goes for an exclusion with no reason or no expected count: it is a malformed file,
    not a carve-out that happens to be empty.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise RegisterError("the register could not be read: %s" % exc)
    except ValueError as exc:
        raise RegisterError("the register is not JSON: %s" % exc)
    return load_from(document)


def load_from(document: Any) -> Dict[str, Any]:
    """The same validation for a register that is already in memory."""
    if not isinstance(document, dict):
        raise RegisterError("the register is not an object")
    rows = document.get("rows")
    if not isinstance(rows, list) or not rows:
        raise RegisterError("the register carries no rows")
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise RegisterError("row %d is not an object" % index)
        kind = row.get("kind")
        if kind not in KIND_OF_ROW:
            raise RegisterError("row %d has the kind %r, which is not one of %s"
                                % (index, kind, ", ".join(sorted(KIND_OF_ROW))))
        if not row.get("subject") or not row.get("id"):
            raise RegisterError("row %d has no id or no subject" % index)
        covers = row.get("covers")
        if not isinstance(covers, list) or not covers:
            raise RegisterError("row %r covers nothing" % row.get("id"))
        for position, cover in enumerate(covers):
            kind_of_claim = _claim(cover, "row %r cover %d" % (row.get("id"), position))[0][0]
            if kind_of_claim not in KIND_OF_ROW[kind]:
                raise RegisterError("row %r is a %s and claims a %s"
                                    % (row.get("id"), kind, kind_of_claim))
    exclusions = document.get("exclusions") or []
    if not isinstance(exclusions, list):
        raise RegisterError("exclusions is not a list")
    for index, exclusion in enumerate(exclusions):
        _check_exclusion(exclusion, index)
    return document


def _occurrence_key(occurrence: Dict[str, Any]) -> Tuple[str, str, str, str]:
    return (str(occurrence.get("kind")), str(occurrence.get("path")),
            str(occurrence.get("symbol")), str(occurrence.get("detail")))


def match(occurrences: Sequence[Dict[str, Any]], register: Dict[str, Any]) -> Dict[str, Any]:
    """Covered, excluded, uncovered, and every way a claim can be wrong.

    `occurrences` is the map's boundary set. The result is a partition of it plus the claims
    that did not hold up; nothing here writes, decides a merge or knows what a boundary means.
    """
    boundary = [o for o in occurrences if o.get("kind") in BOUNDARY_KINDS]
    by_key: Dict[Tuple[str, str, str, str], List[int]] = {}
    lines: Dict[int, int] = {}
    for position, occurrence in enumerate(boundary):
        by_key.setdefault(_occurrence_key(occurrence), []).append(position)
        lines[position] = int(occurrence.get("line") or 0)

    problems: List[Dict[str, Any]] = []
    covered: List[int] = []
    excluded: List[int] = []
    owner: Dict[int, Dict[str, str]] = {}
    claims_used = 0
    claims_total = 0

    def take(entry: Any, where: str, row_id: str, into: List[int], bucket: str) -> None:
        nonlocal claims_used
        key, declared, hints = _claim(entry, where)
        hits = by_key.get(key) or []
        if not hits:
            problems.append({"code": "boundary_claim_unused", "row": row_id, "claim": list(key),
                             "detail": "the claim names a link the code does not have"})
            return
        if len(hits) != declared:
            problems.append({"code": "boundary_claim_count_moved", "row": row_id,
                             "claim": list(key), "declared": declared, "found": len(hits),
                             "detail": "the claim stands for %d occurrence(s) and the code has %d"
                                       % (declared, len(hits))})
            return
        found_lines = sorted(lines[position] for position in hits)
        if sorted(hints) != found_lines:
            problems.append({"code": "boundary_claim_hint_mismatch", "row": row_id,
                             "claim": list(key), "hints": sorted(hints), "found": found_lines,
                             "detail": "the hints are not the lines the matcher found"})
        claims_used += 1
        for position in hits:
            holders = owner.setdefault(position, {})
            if bucket in holders:
                # two claims of the same kind naming one occurrence: a duplicate row
                problems.append({"code": "boundary_duplicate_claim", "row": row_id,
                                 "other_row": holders[bucket], "claim": list(key),
                                 "line": lines[position], "in": bucket,
                                 "detail": "this occurrence is already claimed by another %s "
                                           "claim" % bucket})
                continue
            # a coverage claim and an exclusion naming the same occurrence is a different
            # mistake: it is reported as boundary_overlap once both sets are known, so the
            # occurrence is recorded in both rather than swallowed here.
            holders[bucket] = row_id
            into.append(position)

    for row in register.get("rows") or []:
        for position, cover in enumerate(row.get("covers") or []):
            claims_total += 1
            take(cover, "row %r cover %d" % (row.get("id"), position), str(row.get("id")),
                 covered, "covered")

    exclusion_expected: Optional[int] = None
    for number, exclusion in enumerate(register.get("exclusions") or []):
        if not isinstance(exclusion, dict):
            raise RegisterError("an exclusion is not an object")
        if not str(exclusion.get("reason") or "").strip():
            raise RegisterError("an exclusion carries no reason")
        expected = exclusion.get("expected")
        if isinstance(expected, int) and not isinstance(expected, bool):
            exclusion_expected = expected
        for position, cover in enumerate(exclusion.get("covers") or []):
            claims_total += 1
            take(cover, "exclusion %d cover %d" % (number, position), "<exclusion>", excluded,
                 "excluded")

    overlap = sorted(set(covered) & set(excluded))
    for position in overlap:
        problems.append({"code": "boundary_overlap",
                         "claim": list(_occurrence_key(boundary[position])),
                         "line": lines[position],
                         "detail": "a coverage row claims it and an exclusion names it: the "
                                   "exclusion is not a partition"})

    uncovered = sorted(set(range(len(boundary))) - set(covered) - set(excluded))
    for position in uncovered:
        problems.append({"code": "boundary_occurrence_uncovered",
                         "claim": list(_occurrence_key(boundary[position])),
                         "line": lines[position],
                         "detail": "no row claims this occurrence and no exclusion names it"})

    if exclusion_expected is not None and exclusion_expected != len(excluded):
        problems.append({"code": "boundary_exclusion_count_moved",
                         "expected": exclusion_expected, "found": len(excluded),
                         "detail": "the exclusion set is not the size it declares; a new "
                                   "occurrence may have joined it silently"})

    sentence = ("covered %d, excluded %d, uncovered %d, of %d"
                % (len(covered), len(excluded), len(uncovered), len(boundary)))
    duplicate = any(p["code"] == "boundary_duplicate_claim" for p in problems)
    return {
        "state": "ok",
        "boundary_occurrences": len(boundary),
        "covered": len(covered),
        "excluded": len(excluded),
        "uncovered": len(uncovered),
        "claims": claims_total,
        "claims_used": claims_used,
        "claims_unused": claims_total - claims_used,
        "rows": len(register.get("rows") or []),
        "partition": (not overlap and not uncovered and not duplicate
                      and len(set(covered) | set(excluded) | set(uncovered)) == len(boundary)),
        "sentence": sentence,
        "problems": problems,
    }


def report(register_path: str, occurrences: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """`load` and `match` together, with a register that cannot be read as a declared state.

    A malformed register returns no counts at all. Returning zeros would let a caller print
    "covered 0, excluded 0, uncovered 0" for a file that says nothing, which reads as a
    register with an empty denominator rather than a register that could not be read.
    """
    try:
        register = load(register_path)
    except RegisterError as exc:
        return {"state": "malformed",
                "boundary_occurrences": sum(1 for o in occurrences
                                            if o.get("kind") in BOUNDARY_KINDS),
                "covered": None, "excluded": None, "uncovered": None,
                "claims": None, "claims_used": None, "claims_unused": None,
                "rows": 0, "partition": False,
                "sentence": "the register could not be read: %s" % exc,
                "problems": [{"code": "boundary_register_malformed", "detail": str(exc)}]}
    return match(occurrences, register)
