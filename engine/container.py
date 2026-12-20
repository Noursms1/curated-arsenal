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
import re
from typing import Any, Dict, Iterable, List, Optional

from engine import entry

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
    """One row, with its kind decided at the boundary and nothing else changed.

    The kind is decided by `engine.entry`, so the rule lives in one place: a row whose
    kind is missing or unrecognised is a `not_result`, and an unrecognised kind is kept
    under `kind_original` so an adapter's mapping bug stays visible.
    """
    if not isinstance(row, dict):
        return {
            "kind": "diagnostic",
            "diagnostic": str(row)[:2000],
            "row_index": index,
        }
    out = entry.normalize_row(row)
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

    A row whose tool recorded an HTTP exchange must carry that exchange as a pair.
    The rule only ever tightens: a row with no exchange evidence is judged exactly
    as before, so the static families - a manifest audit, a hash identifier, a
    certificate search - are not demoted for lacking something they never had.
    """
    if not isinstance(row, dict):
        return False
    if normalise_kind(row.get("kind")) != "finding":
        return False
    if pair_complete(row.get("pair") or {}):
        return True
    if has_exchange(row.get("evidence")):
        # The tool kept the request and the response, so the proof exists and the
        # finding must carry it. Without the pair it is a claim, not a result.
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
                reason = ("no_pair_for_recorded_exchange"
                          if has_exchange(row.get("evidence"))
                          else "no_request_or_evidence")
                row = dict(
                    row,
                    kind="diagnostic",
                    demoted=reason,
                    # Diagnostics are read as sentences elsewhere; a demoted row
                    # without one would collapse into every other row that has no
                    # message, and several demotions would read as one.
                    message="not counted as a finding (%s): %s"
                            % (reason, str(row.get("title") or "untitled").strip()),
                )
            diagnostics.append(row)
    return {"findings": findings, "diagnostics": diagnostics}


# ------------------------------------------------------------------ the pair
# A path segment that is an identifier rather than a word. Twenty objects of one
# collection are one endpoint; the id in the path is the data, not the shape.
_ID_SEGMENT = re.compile(
    r"^(?:\d+"                                            # 1, 42, 90125
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"  # uuid
    r"|[0-9a-fA-F]{8,}"                                    # long hex, a digest
    r"|[A-Za-z0-9_-]*\d[A-Za-z0-9_-]{11,})$"              # a long token with a digit
)


def template_url(url: str) -> str:
    """A URL reduced to the shape of the endpoint: no query, no trailing slash, no id.

    `/api/v1/orders/4711` and `/api/v1/orders/4712` are one endpoint, so they are
    one pair. The concrete id, the account and the observed value are evidence and
    live in the pair and its replays, never in the identity.
    """
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(str(url or "").strip())
    path = parts.path.rstrip("/") or "/"
    segments = ["{id}" if _ID_SEGMENT.match(segment) else segment
                for segment in path.split("/")]
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), "/".join(segments), "", ""))


def normalise_url(url: str) -> str:
    """The endpoint a URL names, with its ids templated."""
    return template_url(url)


def finding_fingerprint(row: Dict[str, Any]) -> str:
    """What makes two rows the same finding, for pair identity.

    The class, the method and the templated endpoint. Not the account and not the
    observed value: an IDOR that exposes a different user is the same
    vulnerability, and folding either in would open a second pair for one finding -
    which also breaks the acceptance test, since two accounts are how an IDOR is
    proved. Not a timestamp or a row index either; both move without the finding
    changing. The adapter's own `fingerprint` is kept for display and comparison,
    not for identity, because it may carry a position.
    """
    import hashlib

    klass = str((row or {}).get("finding_kind") or (row or {}).get("assertion_kind")
                or (row or {}).get("kind_class") or "").strip().lower()
    method = str((row or {}).get("method") or (row or {}).get("http_method") or "").strip().upper()
    url = template_url((row or {}).get("url") or (row or {}).get("request_url") or
                       (row or {}).get("endpoint") or "")
    basis = "|".join([klass, method, url])
    if not any((klass, method, url)):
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

    Defined, not judged, and **an absent value on either side is never a match**.
    A comparison that cannot be evaluated is an unknown with a reason, never a
    negative: two missing statuses are not agreement, and a field the replay does
    not carry is not a disagreement. Both mistakes turn an unknown into a result,
    which is the failure this module exists to stop.
    """
    response = (pair or {}).get("response") or {}
    assertion = (pair or {}).get("assertion") or {}
    field = str(assertion.get("field") or "").strip()
    if not field:
        return False
    observed = assertion.get("observed")
    if observed is None or (isinstance(observed, str) and not observed.strip()):
        # Nothing was observed, so nothing can match it.
        return False
    if not isinstance(replay, dict):
        return False
    if replay.get("status") is None or response.get("status") is None:
        return False
    if replay.get("status") != response.get("status"):
        return False
    if field not in replay:
        return False
    value = replay.get(field)
    if value is None or (isinstance(value, str) and not value.strip()):
        return False
    return value == observed


def attach_replay(pair: Dict[str, Any], replay: Dict[str, Any]) -> Dict[str, Any]:
    """Record a replay and move the pair's state on it. Nothing is guessed.

    A replay the assertion cannot be read from is **not recorded**: it is not a
    failed replay, it is a replay that could not be compared, and a pair carrying
    one would read as a finding that failed verification rather than one nobody
    was able to check. The pair stays `unverified` and says why.
    """
    out = dict(pair or {})
    assertion = out.get("assertion") or {}
    field = str(assertion.get("field") or "").strip()
    replays = list(out.get("replays") or [])
    comparable = (
        bool(field)
        and isinstance(replay, dict)
        and assertion.get("observed") is not None
        and field in replay
        and replay.get(field) is not None
    )
    if not comparable:
        out["replays"] = replays
        out["assertion_not_reextractable"] = (
            "no_assertion_field" if not field else "value_absent_from_replay")
        out["state"] = ("verified"
                        if pair_complete(out) and any(item.get("matched") for item in replays)
                        else "unverified")
        return out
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

# ------------------------------------------------- the exchange, as evidence
# The tool-side contract writes the exchange into the finding's own evidence, as
# items of kind `request` and `response`. That is the one shape every family that
# touches a target already uses, so the pair is built from it rather than from a
# per-tool rule: a family that records its exchange gets a pair, and a family
# that never touches a target records none.
EXCHANGE_KINDS = ("request", "response")

# `data/scripts/_contract.py` caps an evidence excerpt at 400 characters. The
# pair keeps what the tool kept and says so, rather than passing a capped excerpt
# off as the raw exchange.
EXCERPT_CAP = 400

# The field a replay has to agree on. Status is the one value every exchange in
# this repository carries in the same place, so it is the assertion a pair can
# make across families without inventing a per-class vocabulary the replay
# machinery does not produce.
ASSERTION_FIELD = "status_code"


_REQUEST_LINE = re.compile(r"^[A-Z]{3,7}\s+\S+\s+HTTP/\d(?:\.\d)?\s*$")
_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+\d{3}\b")


def looks_like_request_line(item: Any) -> bool:
    """Whether an evidence excerpt is the request as it went on the wire.

    The `request` and `response` kinds name a role in the report, not the wire.
    Most tools in this repository put a summary under `response` - a list of ids,
    a header count, a location header - and one puts its status code under
    `request`. A pair may only be built from what is actually the exchange, so the
    first line has to be the real thing.
    """
    if not isinstance(item, dict):
        return False
    first = str(item.get("excerpt") or "").splitlines()[:1]
    return bool(first and _REQUEST_LINE.match(first[0].strip()))


def looks_like_status_line(item: Any) -> bool:
    """Whether an evidence excerpt opens with a real status line."""
    if not isinstance(item, dict):
        return False
    first = str(item.get("excerpt") or "").splitlines()[:1]
    return bool(first and _STATUS_LINE.match(first[0].strip()))


def has_exchange(evidence_items: Any) -> bool:
    """Whether the row rests on an HTTP exchange the tool actually recorded.

    Both halves, as wire: a request line and a status line. A tool that kept only
    one of them recorded a claim about the exchange, not the exchange, and the gate
    must not demand a pair it is impossible to build.
    """
    request, response = exchange_from_evidence(evidence_items)
    return request is not None and response is not None


def exchange_from_evidence(evidence_items: Any):
    """The exchange the finding rests on: the last request sent, and the answer to it.

    A tool that probes usually records two exchanges: the baseline it compared
    against and the probe that differed. The last one is the one whose answer is
    the finding; taking the first would prove the control instead of the finding.
    """
    request = None
    response = None
    last_complete = None
    for item in evidence_items or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip().lower()
        if kind == "request" and looks_like_request_line(item):
            request, response = item, None
        elif kind == "response" and request is not None and response is None \
                and looks_like_status_line(item):
            response = item
            # A tool that probes several times lists several requests. The pair
            # is the last exchange that has both halves: taking the last request
            # on its own threw away a pair that a later probe had already
            # completed, which is how a real finding ended up with no proof.
            last_complete = (request, response)
    if last_complete is not None:
        return last_complete
    return request, response


def status_from_response(excerpt: Any) -> Optional[int]:
    """The status the tool recorded, or nothing. Never inferred from context."""
    text = str(excerpt or "")
    first = text.splitlines()[0] if text else ""
    match = _STATUS_LINE.match(first.strip())
    if match:
        return int(match.group(0).split()[-1])
    return None


def _excerpt_text(item: Optional[Dict[str, Any]]) -> str:
    return str((item or {}).get("excerpt") or "")


def attach_pair(row: Any, *, scan_id: str = "", tool_id: str = "",
                tool_version: str = "", captured_at: str = "") -> Any:
    """Give one finding the pair that proves it, when the tool recorded one.

    Nothing is invented: the bytes are the tool's own evidence excerpt, the status
    is parsed from its own status line, and a row with no recorded exchange comes
    back untouched so the gate can see it has none.
    """
    if not isinstance(row, dict):
        return row
    if row.get("pair"):
        return row
    if normalise_kind(row.get("kind")) != "finding":
        return row
    request, response = exchange_from_evidence(row.get("evidence"))
    if request is None or response is None:
        return row
    request_text = _excerpt_text(request)
    response_text = _excerpt_text(response)
    if not request_text.strip() or not response_text.strip():
        return row
    marked = dict(row, assertion_field=ASSERTION_FIELD)
    pair = new_pair(
        scan_id,
        marked,
        tool_id=tool_id,
        tool_version=tool_version,
        captured_at=captured_at,
        request_bytes=request_text.encode("utf-8"),
        response_bytes=response_text.encode("utf-8"),
        response_status=status_from_response(response_text),
        assertion_field=ASSERTION_FIELD,
    )
    pair["source"] = "tool_evidence"
    pair["request"]["truncated"] = len(request_text) >= EXCERPT_CAP
    pair["response"]["truncated"] = len(response_text) >= EXCERPT_CAP
    pair["assertion"]["observed"] = pair["response"]["status"]
    pair["assertion"]["kind"] = str(row.get("finding_kind") or "").strip() or None
    out = dict(row)
    out["pair"] = pair
    out["pair_id"] = pair["pair_id"]
    out["request_ref"] = pair["pair_id"]
    out["assertion_field"] = ASSERTION_FIELD
    return out


def attach_pairs(rows: Any, **kwargs: Any) -> List[Dict[str, Any]]:
    """Attach a pair to every row that recorded an exchange, in one place."""
    return [attach_pair(row, **kwargs) for row in (rows or [])]
