# -*- coding: utf-8 -*-
"""One exchange with a target, recorded so it can be read and checked later.

The product is observation, so the run is the unit everything else rests on. A
run carries:

    the request and the response, each with its own hash
    the tool, its version, and the hash of the script that ran
    the checks that allowed it: scope, the policy field that was read, and the
                    identification requirement it had to meet
    the timing, and the count of requests it actually sent
    the reason, when nothing was sent at all

Three statuses, and the difference between them is the whole point:

    completed  a response was captured. request_count is at least one.
    refused    nothing was sent, and a named reason says why. This is a recorded
               outcome, not an absence: an absence cannot be counted, quoted or
               argued with.
    failed     something was sent or attempted and the exchange did not finish.

Two rules the record enforces rather than describes:

* A refusal carries a reason from engine.observation.reasons. A run that says
  "refused" with no reason is the record this project cannot keep, so build()
  raises instead of writing it.
* A hash is over the record as stored, which means over the redacted form. When
  anything was masked the record says so and lists what, because a hash that
  silently covers a different string than the one that went on the wire would
  look like proof of the exchange and be proof of the redaction.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from engine.observation import canonical, reasons

SCHEMA = "arsenal-run/1"

COMPLETED = "completed"
REFUSED = "refused"
FAILED = "failed"
STATUSES = (COMPLETED, REFUSED, FAILED)

# Response headers worth keeping: they answer "what came back" without turning
# the record into a copy of the target's headers. A set-cookie is a credential
# and is never kept.
KEPT_RESPONSE_HEADERS = ("content-type", "content-length", "location", "content-language")

RUN_ID_PREFIX = "run_"


class RunRecordInvalid(ValueError):
    """The record would say something it cannot support."""


def _request_record(request: Dict[str, Any]) -> Dict[str, Any]:
    body = request.get("body")
    if isinstance(body, (bytes, bytearray)):
        body = bytes(body).decode("utf-8", "replace")
    normalised = {
        "method": (request.get("method") or "").upper(),
        "url": request.get("url") or "",
        "headers": dict(request.get("headers") or {}),
        "body": body,
    }
    record = dict(normalised)
    record["hash"] = canonical.digest(normalised)
    record["redacted"] = bool(request.get("redacted"))
    return record


def _response_record(response: Dict[str, Any]) -> Dict[str, Any]:
    body = response.get("body")
    if isinstance(body, str):
        body = body.encode("utf-8")
    body = bytes(body or b"")
    headers = {}
    for name, value in (response.get("headers") or {}).items():
        if str(name).lower() in KEPT_RESPONSE_HEADERS:
            headers[str(name).lower()] = str(value)
    hashed = {
        "status": int(response.get("status") or 0),
        "headers": headers,
        "body_sha256": canonical.hash_bytes(body),
        "body_bytes": len(body),
    }
    record = dict(hashed)
    record["body_excerpt"] = str(response.get("body_excerpt") or "")
    record["hash"] = canonical.digest(hashed)
    return record


def build(*, submission_id: str, tool: Dict[str, Any], checks: Dict[str, Any],
          request: Optional[Dict[str, Any]] = None,
          response: Optional[Dict[str, Any]] = None,
          timing: Optional[Dict[str, Any]] = None,
          request_count: int = 0, status: str = COMPLETED,
          refusal: Optional[Dict[str, Any]] = None,
          redactions: Iterable[Dict[str, Any]] = (),
          attempt: int = 1) -> Dict[str, Any]:
    """Assemble one run record and refuse it if it would say more than it has."""
    record: Dict[str, Any] = {
        "schema": SCHEMA,
        "submission_id": submission_id,
        "attempt": int(attempt),
        "status": status,
        "request": _request_record(request) if request else None,
        "response": _response_record(response) if response else None,
        "tool": {
            "id": (tool or {}).get("id"),
            "version": (tool or {}).get("version"),
            "script_sha256": (tool or {}).get("script_sha256"),
        },
        "checks": dict(checks or {}),
        "timing": dict(timing or {}),
        "request_count": int(request_count),
        "refusal": dict(refusal) if refusal else None,
        "redactions": list(redactions),
    }
    body = {key: value for key, value in record.items() if key != "run_id"}
    record["run_id"] = RUN_ID_PREFIX + canonical.short(canonical.digest(body), 24)
    problems = verify(record)
    if problems:
        raise RunRecordInvalid("; ".join(problems))
    return record


def refusal(reason: str, detail: Optional[str] = None) -> Dict[str, Any]:
    if not reasons.known(reason):
        raise RunRecordInvalid("unknown refusal reason: %r" % (reason,))
    return {"reason": reason, "sentence": reasons.sentence(reason), "detail": detail}


def verify(record: Any) -> List[str]:
    """What is wrong with this run record, as a list of sentences."""
    problems: List[str] = []
    if not isinstance(record, dict):
        return ["a run record is a mapping"]
    if record.get("schema") != SCHEMA:
        problems.append("the schema is %r, not %r" % (record.get("schema"), SCHEMA))
    status = record.get("status")
    if status not in STATUSES:
        problems.append("the status %r is not one of %s" % (status, ", ".join(STATUSES)))
        return problems
    request = record.get("request")
    response = record.get("response")
    refusal_record = record.get("refusal")
    count = int(record.get("request_count") or 0)

    if status == COMPLETED:
        if response is None:
            problems.append("a completed run carries the response it captured")
        if count < 1:
            problems.append("a completed run sent at least one request")
        if refusal_record:
            problems.append("a completed run carries no refusal")
        if request is None:
            problems.append("a completed run carries the request it sent")
    elif status == REFUSED:
        if count != 0:
            problems.append("a refused run sent nothing")
        if response is not None:
            problems.append("a refused run captured no response")
        if not isinstance(refusal_record, dict) or not reasons.known(refusal_record.get("reason")):
            problems.append("a refused run carries a named reason")
    elif status == FAILED:
        if not isinstance(refusal_record, dict) or not reasons.known(refusal_record.get("reason")):
            problems.append("a failed run carries a named reason")

    if isinstance(request, dict):
        normalised = {key: request.get(key) for key in ("method", "url", "headers", "body")}
        if request.get("hash") != canonical.digest(normalised):
            problems.append("the request hash covers the request as stored")
        if request.get("redacted") and not record.get("redactions"):
            problems.append("a redacted request lists what was masked")
    if isinstance(response, dict):
        hashed = {key: response.get(key) for key in
                  ("status", "headers", "body_sha256", "body_bytes")}
        if response.get("hash") != canonical.digest(hashed):
            problems.append("the response hash covers the response as stored")
        if not canonical.is_digest(response.get("body_sha256")):
            problems.append("the response body carries its hash")
    if record.get("run_id"):
        body = {key: value for key, value in record.items() if key != "run_id"}
        expected = RUN_ID_PREFIX + canonical.short(canonical.digest(body), 24)
        if record["run_id"] != expected:
            problems.append("the run id is the hash of the record")
    else:
        problems.append("the run carries an id")
    return problems


def chain_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    """What the audit chain carries about this run: enough to find it, nothing it cannot prove."""
    return {
        "run_id": record.get("run_id"),
        "submission_id": record.get("submission_id"),
        "status": record.get("status"),
        "request_hash": (record.get("request") or {}).get("hash"),
        "response_hash": (record.get("response") or {}).get("hash"),
        "request_count": record.get("request_count"),
        "refusal": (record.get("refusal") or {}).get("reason"),
    }
