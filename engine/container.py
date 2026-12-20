# -*- coding: utf-8 -*-
"""The findings container: what a row is, and what has to be true before it counts.

Two failures this module exists to prevent, both seen in this repository:

  * a tool writes its own failure - "no target given", "connection refused" - into
    the findings container, and every consumer downstream counts it as a finding;
  * a marker arrives without the request and response that produced it, so nobody
    can reproduce it, and it is rejected for exactly that reason.

The rules are here and nowhere else. A single definition, so a call site cannot
decide for itself what a finding is.

**Kind.** Every row carries one: `finding`, `not_result`, `no_target` or
`diagnostic`. The wrapper boundary normalises the kind and nothing else. A row
with no kind, or with a kind this build does not know (including the wrong case,
"Finding"), becomes `not_result`: a default must never be the permissive one. A
row that is not a dict cannot carry a kind, so it becomes a diagnostic string.

**Promotion.** A row becomes a finding in Run History only when its kind is
`finding` *and* it carries the proof of what produced it - a `request_ref` or
evidence. That test belongs at the promotion gate, after the pair is attached,
not at the boundary: at the boundary the pair does not exist yet, and applying
the test there would demote every row before anything could attach one.

**The pair.** `pair_id` is derived from the scan and the finding's fingerprint,
never from a row index: rows get grouped and filtered, an index moves, and the
same finding would take a different id on the next run.
"""
from __future__ import annotations

import base64
from typing import Any, Dict, Iterable, List, Optional

KINDS = ("finding", "not_result", "no_target", "diagnostic")
DEFAULT_KIND = "not_result"
PAIR_STATES = ("unverified", "verified", "failed")


def normalise_kind(value: Any) -> str:
    """The row's kind, or the safe default.

    Absent, unrecognised and wrong-case all resolve to `not_result`. Being strict
    here is the point: the permissive answer would let a tool's own error text be
    counted as a finding, which is the failure this module exists to stop.
    """
    if isinstance(value, str):
        # Exact match, no case folding: "Finding" is a tool's own invention, not
        # this schema's word, and accepting it would let a near-miss pass as the
        # real thing. The vocabulary is four exact strings.
        cleaned = value.strip()
        if cleaned in KINDS:
            return cleaned
    return DEFAULT_KIND


def normalise_row(row: Any, index: int = 0) -> Dict[str, Any]:
    """One row, with its kind decided at the boundary and nothing else changed."""
    if not isinstance(row, dict):
        return {
            "kind": "diagnostic",
            "diagnostic": str(row)[:2000],
            "row_index": index,
        }
    out = dict(row)
    out["kind"] = normalise_kind(row.get("kind"))
    out["row_index"] = index
    return out


def normalise_rows(rows: Optional[Iterable[Any]]) -> List[Dict[str, Any]]:
    """Every row of a findings container, normalised at the boundary."""
    if not rows:
        return []
    return [normalise_row(row, index) for index, row in enumerate(rows)]


def is_promotable(row: Dict[str, Any]) -> bool:
    """Whether this row may appear in Run History as a finding.

    Applied at the promotion gate, after the pair is attached. The kind alone is
    not enough: a finding with nothing that produced it cannot be reproduced, and
    an unreproducible finding is the largest single rejection reason.
    """
    if not isinstance(row, dict):
        return False
    if normalise_kind(row.get("kind")) != "finding":
        return False
    return bool(row.get("request_ref") or row.get("evidence"))


def split(rows: Iterable[Any]) -> Dict[str, List[Dict[str, Any]]]:
    """The container split the way the record keeps it: findings, and everything else."""
    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    for row in normalise_rows(rows):
        if is_promotable(row):
            findings.append(row)
        else:
            if row.get("kind") == "finding":
                # A finding that cannot be promoted is still evidence of something
                # the tool saw; it is kept, labelled, and not counted.
                row = dict(row, kind="diagnostic", demoted="no_request_or_evidence")
            diagnostics.append(row)
    return {"findings": findings, "diagnostics": diagnostics}


# ------------------------------------------------------------------ the pair
def normalise_url(url: str) -> str:
    """A URL reduced to what identifies the endpoint: no query order, no trailing slash."""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(str(url or "").strip())
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))


def finding_fingerprint(row: Dict[str, Any]) -> str:
    """What makes two rows the same finding, for pair identity.

    Method, the endpoint, and the field the assertion reads. Not the observed
    value: an IDOR that exposes a different user on the same endpoint is the same
    vulnerability, and folding the value in would give it a new identity the
    moment the data changed. Not a timestamp or a row index either - both move
    without the finding changing. The adapter's own `fingerprint` is kept for
    display and comparison, not for identity, because it may carry a position.
    """
    import hashlib

    method = str((row or {}).get("method") or (row or {}).get("http_method") or "").strip().upper()
    url = normalise_url((row or {}).get("url") or (row or {}).get("request_url") or
                        (row or {}).get("endpoint") or "")
    field = str((row or {}).get("assertion_field") or (row or {}).get("assertion")
                or (row or {}).get("kind_field") or "").strip()
    param = str((row or {}).get("param") or (row or {}).get("parameter") or "").strip()
    basis = "|".join([method, url, field, param])
    if not any((method, url, field, param)):
        # Nothing request-shaped to identify it by: fall back to the adapter's
        # fingerprint, which is what a local tool with no HTTP exchange has.
        basis = "local|" + str((row or {}).get("fingerprint") or
                               (row or {}).get("title") or "")
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


def pair_id(scan_id: str, row: Dict[str, Any]) -> str:
    """A pair's identity: the finding it proves, and only that.

    Not the scan and not the row index. A later run that finds the same thing must
    land on the same pair and append a replay; keying the id by scan would open a
    second pair for one finding, and an index would give it a new identity every
    time the list was reordered. The scan is recorded inside the pair, not in its
    name.
    """
    return "pp_%s" % finding_fingerprint(row)


class ScanIdCollision(RuntimeError):
    """Two runs claimed the same scan id. The second is refused, not renamed."""


def assert_unique_scan_id(scan_id: str, existing: Iterable[str]) -> str:
    """The scan id must not already be in use.

    A collision means two runs would join to one pair set. Renaming the id would
    hide that: the mangled id looks valid and joins to the wrong run. So it
    raises, and the run is refused.
    """
    wanted = str(scan_id or "").strip()
    if not wanted:
        raise ScanIdCollision("a run needs a scan id")
    if wanted in {str(item or "").strip() for item in existing}:
        raise ScanIdCollision(
            "scan id %r is already in use; two runs cannot share one" % wanted
        )
    return wanted


def new_pair(scan_id: str, row: Dict[str, Any], *, tool_id: str = "",
             tool_version: str = "", captured_at: str = "",
             request_bytes: bytes = b"", response_bytes: bytes = b"",
             response_status: Optional[int] = None,
             response_headers: Optional[Dict[str, str]] = None,
             assertion_field: str = "") -> Dict[str, Any]:
    """The proof pair, raw bytes kept as received.

    The raw bytes are the truth; the parsed view is for display only, and the
    curl is generated from `request.raw` when it is shown, never stored, so a bug
    in the generator cannot become part of the record.
    """
    return {
        "pair_id": pair_id(scan_id, row),
        "scan_id": str(scan_id or ""),
        "tool_id": tool_id,
        "tool_version": tool_version,
        "captured_at": captured_at,
        "request": {
            "raw": base64.b64encode(request_bytes or b"").decode("ascii"),
        },
        "response": {
            "raw": base64.b64encode(response_bytes or b"").decode("ascii"),
            "status": response_status,
            "headers": dict(response_headers or {}),
        },
        "assertion": {"field": assertion_field, "observed": None, "kind": None},
        "replays": [],
        "state": "unverified",
    }


def pair_complete(pair: Dict[str, Any]) -> bool:
    """Both halves of the exchange are present, as bytes."""
    request = (pair or {}).get("request") or {}
    response = (pair or {}).get("response") or {}
    return bool(str(request.get("raw") or "").strip()) and bool(
        str(response.get("raw") or "").strip())


def replay_matches(pair: Dict[str, Any], replay: Dict[str, Any]) -> bool:
    """Whether a replay reproduced the pair, on the field the assertion names.

    Defined, not judged: the status must match and the asserted field's observed
    value must match exactly. A finding that varies run to run is handled by
    choosing a stable field for the assertion, not by loosening this comparison.
    """
    response = (pair or {}).get("response") or {}
    assertion = (pair or {}).get("assertion") or {}
    if replay.get("status") != response.get("status"):
        return False
    field = str(assertion.get("field") or "").strip()
    if not field:
        return False
    return replay.get(field) == assertion.get("observed")


def attach_replay(pair: Dict[str, Any], replay: Dict[str, Any]) -> Dict[str, Any]:
    """Record a replay and move the pair's state on it. Nothing is guessed."""
    out = dict(pair or {})
    replays = list(out.get("replays") or [])
    matched = replay_matches(out, replay)
    replays.append(dict(replay, matched=matched))
    out["replays"] = replays
    if pair_complete(out) and any(item.get("matched") for item in replays):
        out["state"] = "verified"
    elif pair_complete(out) and replays:
        out["state"] = "failed"
    else:
        out["state"] = "unverified"
    return out
