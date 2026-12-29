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

A claim is `{kind, path, symbol, subject}`, plus `occurrences` when the same link really is
made more than once in one function.

The **symbol is part of the identity**: the same file can read the same field in two
functions, and a claim that named the file alone would cover both while proving neither. The
consequence is deliberate and worth naming: **renaming a function breaks the claim**, and the
occurrence it used to cover comes back as uncovered. That is a review alarm, not an accident -
the link moved, and a person has to say it still means the same thing.

The **line is a hint and is not compared**: it moves under unrelated edits, and a register
that goes red because a docstring grew two lines is a register nobody keeps green. But a
symbol and a subject do not always pick out one occurrence: `engine/ci_graph.py` reads
`job["needs"]` in `parse_workflow` twice. So a claim declares **how many occurrences it
stands for** (`occurrences`, default 1), and a count that no longer matches is
`boundary_claim_count_moved` rather than a silent double cover. A new read in that function
therefore surfaces as a case to review, which is the whole point of counting.

WHAT THE FAILURES ARE CALLED

    boundary_row_incomplete               a row missing the half that makes it a boundary
    boundary_claim_unused                 a claim that resolves to nothing: the row outlived the code
    boundary_claim_count_moved            a claim that stands for a different number of occurrences than it declares
    boundary_exclusion_count_moved        the exclusion set is not the size it says it is
    boundary_overlap                      an occurrence is both covered and excluded
    boundary_occurrence_uncovered         an occurrence nobody names
    boundary_register_malformed           the file does not have the shape this reads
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


def _claim(entry: Any, where: str) -> Tuple[str, str, str, str]:
    if not isinstance(entry, dict):
        raise RegisterError("%s is not an object" % where)
    missing = [field for field in CLAIM_FIELDS if not entry.get(field)]
    if missing:
        raise RegisterError("%s has no %s" % (where, ", ".join(missing)))
    return (str(entry["kind"]), str(entry["path"]), str(entry["symbol"]), str(entry["subject"]))


def load(path: str) -> Dict[str, Any]:
    """Read the register, or say why it cannot be read.

    Everything a row needs to be a row is checked here rather than at match time: a row that
    names a field and no producer is not a boundary, and finding that out later would report
    it as an uncovered occurrence, which is a different sentence about a different thing.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise RegisterError("the register could not be read: %s" % exc)
    except ValueError as exc:
        raise RegisterError("the register is not JSON: %s" % exc)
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
            kind_of_claim = _claim(cover, "row %r cover %d" % (row.get("id"), position))[0]
            if kind_of_claim not in KIND_OF_ROW[kind]:
                raise RegisterError("row %r is a %s and claims a %s"
                                    % (row.get("id"), kind, kind_of_claim))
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
    index: Dict[Tuple[str, str, str, str], List[int]] = {}
    for position, occurrence in enumerate(boundary):
        index.setdefault(_occurrence_key(occurrence), []).append(position)

    problems: List[Dict[str, Any]] = []
    covered: List[int] = []
    claims_used = 0
    claims_total = 0
    for row in register.get("rows") or []:
        for position, cover in enumerate(row.get("covers") or []):
            claims_total += 1
            key = _claim(cover, "row %r cover %d" % (row.get("id"), position))
            hits = index.get(key) or []
            if not hits:
                problems.append({"code": "boundary_claim_unused", "row": row.get("id"),
                                 "claim": list(key),
                                 "detail": "the claim names a link the code does not have"})
                continue
            declared = int(cover.get("occurrences") or 1)
            if len(hits) != declared:
                problems.append({"code": "boundary_claim_count_moved", "row": row.get("id"),
                                 "claim": list(key), "declared": declared, "found": len(hits),
                                 "detail": "the claim stands for %d occurrence(s) and the "
                                           "code has %d" % (declared, len(hits))})
                continue
            claims_used += 1
            covered.extend(hits)

    excluded: List[int] = []
    exclusion_expected: Optional[int] = None
    for exclusion in register.get("exclusions") or []:
        if not isinstance(exclusion, dict):
            raise RegisterError("an exclusion is not an object")
        if not exclusion.get("reason"):
            raise RegisterError("an exclusion carries no reason")
        expected = exclusion.get("expected")
        if isinstance(expected, int):
            exclusion_expected = expected
        for position, cover in enumerate(exclusion.get("covers") or []):
            key = _claim(cover, "exclusion cover %d" % position)
            hits = index.get(key) or []
            if not hits:
                problems.append({"code": "boundary_claim_unused", "row": "<exclusion>",
                                 "claim": list(key),
                                 "detail": "an exclusion names an occurrence the code does not have"})
                continue
            declared = int(cover.get("occurrences") or 1)
            if len(hits) != declared:
                problems.append({"code": "boundary_claim_count_moved", "row": "<exclusion>",
                                 "claim": list(key), "declared": declared, "found": len(hits),
                                 "detail": "the exclusion stands for %d occurrence(s) and the "
                                           "code has %d" % (declared, len(hits))})
                continue
            excluded.extend(hits)

    overlap = sorted(set(covered) & set(excluded))
    for position in overlap:
        problems.append({"code": "boundary_overlap",
                         "claim": list(_occurrence_key(boundary[position])),
                         "detail": "covered and excluded at once: the exclusion is not a partition"})

    uncovered = sorted(set(range(len(boundary))) - set(covered) - set(excluded))
    for position in uncovered:
        problems.append({"code": "boundary_occurrence_uncovered",
                         "claim": list(_occurrence_key(boundary[position])),
                         "detail": "no row claims this occurrence and no exclusion names it"})

    if exclusion_expected is not None and exclusion_expected != len(excluded):
        problems.append({"code": "boundary_exclusion_count_moved",
                         "expected": exclusion_expected, "found": len(excluded),
                         "detail": "the exclusion set is not the size it declares; a new "
                                   "occurrence may have joined it silently"})

    sentence = ("covered %d, excluded %d, uncovered %d, of %d"
                % (len(covered), len(excluded), len(uncovered), len(boundary)))
    return {
        "boundary_occurrences": len(boundary),
        "covered": len(covered),
        "excluded": len(excluded),
        "uncovered": len(uncovered),
        "claims": claims_total,
        "claims_used": claims_used,
        "claims_unused": claims_total - claims_used,
        "claim_count": claims_total,
        "rows": len(register.get("rows") or []),
        "partition": (not overlap and not uncovered
                      and len(set(covered) | set(excluded) | set(uncovered)) == len(boundary)),
        "sentence": sentence,
        "problems": problems,
    }


def report(register_path: str, occurrences: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """`load` and `match` together, with a register that cannot be read reported as a problem."""
    try:
        register = load(register_path)
    except RegisterError as exc:
        return {"boundary_occurrences": sum(1 for o in occurrences
                                            if o.get("kind") in BOUNDARY_KINDS),
                "rows": 0, "covered": 0, "excluded": 0, "uncovered": 0,
                "claims": 0, "claims_used": 0, "claims_unused": 0, "partition": False,
                "sentence": "the register could not be read",
                "problems": [{"code": "boundary_register_malformed", "detail": str(exc)}]}
    return match(occurrences, register)
