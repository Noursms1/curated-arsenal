"""The checks behind the locked invariants, callable on a clean or a tampered record.

A lock whose only test passes on the clean tree has not been shown to detect a dirty
one. These functions take the record and return the violations they find, so a control
can feed them a record with the wrong behaviour in it and watch them refuse it.
"""

from __future__ import annotations

from typing import Any, Dict, List


def count_violations(rows_doc: Dict[str, Any]) -> List[str]:
    """Every way a count can stop being derived from the rows it describes."""
    problems: List[str] = []
    rows = rows_doc.get("rows") or []
    derived = rows_doc.get("derived") or {}
    counter = rows_doc.get("requests_sent")

    if isinstance(counter, int):
        problems.append("the request count is a bare number, which reads as evidence")
    elif isinstance(counter, dict) and counter.get("is_evidence") is not False:
        problems.append("the counter is present but not marked as non-evidence")

    answered = sum(1 for row in rows if row.get("status") is not None)
    second = sum(1 for row in rows if row.get("note"))

    if derived.get("rows") != len(rows):
        problems.append("the derived row count disagrees with the rows")
    if derived.get("http_responses") != answered:
        problems.append("the derived response count disagrees with the rows")
    if derived.get("documented_second_attempts") != second:
        problems.append("the derived second-attempt count disagrees with the rows")
    if derived.get("floor_on_attempts") != len(rows) + second:
        problems.append("the attempts floor is not one per row plus the documented second attempt")
    if derived.get("floor_on_documented_request_lines") != answered:
        problems.append("the documented request-line floor is not the answered rows")
    return problems


def header_claim_violations(rows_doc: Dict[str, Any]) -> List[str]:
    """Every way a row can claim something about a header it never carried."""
    problems: List[str] = []
    for row in rows_doc.get("rows") or []:
        sent = row.get("http_request")
        claim = row.get("identification_header") or ""
        if sent == "none sent" and not claim.startswith("not applicable"):
            problems.append("%s: no request was sent but the header is not marked not applicable" % row.get("host"))
        if sent != "none sent" and "not applicable" in claim:
            problems.append("%s: the row may have sent a request but claims the header was not applicable" % row.get("host"))
        if sent in (None, "") and claim:
            problems.append("%s: the row says nothing about whether a request was sent, yet makes a claim" % row.get("host"))
    return problems
