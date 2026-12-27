# -*- coding: utf-8 -*-
"""The single response contract for every API response.

Every JSON response is one envelope, with the same keys in the same order:

    {
      "api_version":  "1",
      "scan_id":      "scan_9f2c...",          # stable id for this request
      "started_at":   "2026-12-15T18:49:38.412Z",
      "finished_at":  "2026-12-15T18:49:39.007Z",
      "duration_ms":  595,
      "tool_id":      "crtsh" | null,
      "tool_version": "1.0.0" | null,
      "status":       "ok" | "error" | "denied" | "timeout",
      "authorization": {"program_id": ..., "program_name": ..., "asset": ...} | null,
      "error":        {"code": ..., "message": ..., "detail": ...} | null,
      "result":       {...} | null,
      "meta":         {"api_version": "1"}
    }

Machine fields are English only: keys, status values, error codes and enum
values. Arabic is allowed in human-facing text (descriptions, tool stdout,
review bodies), never in a field a program is expected to parse.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

API_VERSION = "1"

SCAN_ID_PREFIX = "scan_"

# Status values are a closed enum.
STATUS_OK = "ok"
STATUS_ERROR = "error"
STATUS_DENIED = "denied"
STATUS_TIMEOUT = "timeout"
STATUSES = (STATUS_OK, STATUS_ERROR, STATUS_DENIED, STATUS_TIMEOUT)

# Canonical severity enum, ordered from least to most severe.
SEVERITIES = ("unknown", "info", "low", "medium", "high", "critical")

# Error codes are a closed enum. Clients may switch on these.
ERROR_CODES = (
    "invalid_request",
    "invalid_target",
    "not_found",
    "unauthorized",
    "not_configured",
    "scope_denied",
    # A run the step's own reading refused, with the sentence that refused it. Its own
    # code because it is not a scope answer and not the program gate's: the caller is
    # being told that this step, as cited, may not run.
    "policy_step_refused",
    # A step the policy does not settle takes the person's approval, and only that:
    # a forbidden step is not approvable at all, a permitted one needs no approval,
    # and an approval that could not be stored is its own refusal rather than a run
    # that quietly proceeds without the record.
    "not_approvable",
    "approval_not_stored",
    # An approval that exists and cannot be re-applied, because the time recorded with
    # it is missing, unreadable, or carries no timezone. Its own code rather than a
    # generic failure: the approval is real, the record of when it was given is not
    # usable, and assuming a timezone would invent when somebody said yes.
    "approval_time_unreadable",
    "session_refused",
    "session_unavailable",
    # The attestation a run stands on: none was made for this operator and program,
    # the one that exists covers an older version of the rules, or there is no
    # verified operator to attest at all. And the store that holds those records
    # being down is its own refusal, never a reason to let a run through.
    "attestation_required",
    "attestation_store_unavailable",
    "rate_limited",
    # A write that lost a race with another write to the same document. Nothing was
    # written by the losing attempt, so the caller's action is to try again; it is its
    # own code rather than a generic failure because the retry is the whole answer.
    "state_conflict",
    # The two refusals a costly operation can meet that a cheap one cannot: the
    # day's quota is gone, or the key already has its one run in flight. Separate
    # codes because they ask the caller to do different things - wait for midnight
    # or wait for the run to finish.
    "quota_exhausted",
    "concurrency_limited",
    # A repeated request that carries a key: the key is bound to a different
    # request (conflict), the same request is still running (in_progress), or it was
    # accepted and nothing recorded how it ended (unknown). Three codes because the
    # caller does something different with each: send a new key, wait, or decide
    # whether to risk a second run.
    # A key may run the tools its operation set names. Two refusals: no set at all
    # (the key was never given one, so it runs nothing) and a tool the set does not
    # name. Separate because one asks for an assignment and the other asks for a
    # tool to be added to a set that exists.
    "scope_not_approved",
    "ops_not_assigned",
    "ops_not_allowed",
    "idempotency_conflict",
    "idempotency_in_progress",
    "idempotency_unknown",
    "tool_not_found",
    "tool_file_missing",
    "tool_timeout",
    "tool_failed",
    "dependency_missing",
    "upstream_unavailable",
    "internal_error",
    # Artefact intake, identity, binding and fetch. Each one is a different
    # refusal a caller acts on differently: an upload that is too large is not a
    # bad request to retry, and a fetch token that expired is not a denial of
    # the artefact's existence.
    "file_required",
    "provenance_required",
    "empty_artefact",
    "artefact_too_large",
    "unsupported_type",
    "artefact_not_found",
    "artefact_missing",
    "store_not_configured",
    "fetch_secret_missing",
    "fetch_denied",
    "fetch_expired",
    # The signing identity comes from a verifier, so its refusals are their own
    # codes: a proof about another build is not the same as a file that does not
    # verify, and neither is a store that could not be read.
    "proof_malformed",
    "proof_schema_unsupported",
    "proof_apk_hash_mismatch",
    "signing_not_verified",
    "verifier_unavailable",
    "verifier_timed_out",
    # A package given to a file-reading tool. Each one is a different refusal: an
    # upload that is too large for this deployment is not a bad request to retry,
    # and an argument list that never asks for the file is a caller error, not a
    # refusal of the file.
    "package_too_large",
    "package_argument_required",
    "package_unreadable",
    "empty_package",
    # An upload that did not finish inside the deployment's deadline is not a
    # package that is too large: the same package over a faster link arrives, so
    # the caller is told to retry on one rather than to find a smaller file.
    "upload_deadline_exceeded",
)

# Fields that carry a severity enum. Anything in here is rewritten to one of
# SEVERITIES, whatever language or emoji the tool emitted.
SEVERITY_KEYS = frozenset(
    {
        "severity",
        "level",
        "risk",
        "risk_level",
        "risk_rating",
        "threat_level",
        "criticality",
        "max_severity",
    }
)

_ARABIC_AND_EMOJI = re.compile(r"[^\w\s\u0600-\u06FF]+", re.UNICODE)
_SPACES = re.compile(r"\s+")

# Normalised string -> canonical severity. Covers the English variants the
# tools emit plus the Arabic labels advanced_domain_scanner_v2 used to print
# ("🔴 خطير", "🟠 متوسط الخطورة", "🟡 منخفض", "🟢 آمن").
_SEVERITY_ALIASES: Dict[str, str] = {
    # English
    "critical": "critical",
    "crit": "critical",
    "severe": "critical",
    "urgent": "critical",
    "danger": "critical",
    "dangerous": "critical",
    "high": "high",
    "major": "high",
    "important": "high",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "warning": "medium",
    "low": "low",
    "minor": "low",
    "info": "info",
    "informational": "info",
    "information": "info",
    "note": "info",
    "safe": "info",
    "none": "unknown",
    "unknown": "unknown",
    "n a": "unknown",
    "na": "unknown",
    "unrated": "unknown",
    # Arabic
    "\u062e\u0637\u064a\u0631": "critical",              # خطير
    "\u062e\u0637\u064a\u0631\u0629": "critical",        # خطيرة
    "\u062d\u0631\u062c": "critical",                    # حرج
    "\u0639\u0627\u0644\u064a": "high",                  # عالي
    "\u0639\u0627\u0644\u064a\u0629": "high",            # عالية
    "\u0645\u062a\u0648\u0633\u0637": "medium",          # متوسط
    "\u0645\u062a\u0648\u0633\u0637 \u0627\u0644\u062e\u0637\u0648\u0631\u0629": "medium",
    "\u0645\u0646\u062e\u0641\u0636": "low",             # منخفض
    "\u0645\u0646\u062e\u0641\u0636\u0629": "low",       # منخفضة
    "\u0622\u0645\u0646": "info",                        # آمن
    "\u0627\u0645\u0646": "info",                        # امن
    "\u0645\u0639\u0644\u0648\u0645\u0627\u062a\u064a": "info",  # معلوماتي
}


def utc_now() -> datetime:
    """Current time, timezone aware, UTC."""
    return datetime.now(timezone.utc)


def isoformat(moment: datetime) -> str:
    """UTC ISO-8601 with milliseconds and a trailing Z, e.g. 2026-12-15T18:49:38.412Z."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (moment.microsecond // 1000)


def new_scan_id() -> str:
    """A fresh scan id. One per API request, echoed in the response."""
    return SCAN_ID_PREFIX + uuid.uuid4().hex


def canonical_severity(value: Any) -> str:
    """Map any severity spelling to one of SEVERITIES.

    Emoji and punctuation are stripped, so "🔴 خطير" and "CRITICAL" and
    " critical " all become "critical". Anything unrecognised becomes
    "unknown" rather than passing an arbitrary string through.
    """
    if value is None:
        return "unknown"
    if not isinstance(value, str):
        return "unknown"
    text = _SPACES.sub(" ", _ARABIC_AND_EMOJI.sub(" ", value)).strip().lower()
    if not text:
        return "unknown"
    if text in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[text]
    # "high severity", "risk level high" style values
    for word in text.split(" "):
        if word in _SEVERITY_ALIASES:
            return _SEVERITY_ALIASES[word]
    for phrase, severity in _SEVERITY_ALIASES.items():
        if " " in phrase and phrase in text:
            return severity
    return "unknown"


def normalize_payload(value: Any) -> Any:
    """Recursively rewrite severity fields in a parsed tool payload.

    Only values under a key in SEVERITY_KEYS change; every other field is
    passed through untouched.
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in SEVERITY_KEYS and not isinstance(
                item, (dict, list)
            ):
                out[key] = canonical_severity(item)
            else:
                out[key] = normalize_payload(item)
        return out
    if isinstance(value, (list, tuple)):
        return [normalize_payload(item) for item in value]
    return value


def envelope(
    *,
    scan_id: str,
    started_at: datetime,
    finished_at: Optional[datetime] = None,
    tool_id: Optional[str] = None,
    tool_version: Optional[str] = None,
    status: str = STATUS_OK,
    result: Any = None,
    error: Optional[Dict[str, Any]] = None,
    authorization: Optional[Dict[str, Any]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the response envelope. Key order is fixed on purpose."""
    finished = finished_at or utc_now()
    if status not in STATUSES:
        raise ValueError("unknown status: %r" % (status,))
    duration_ms = int(round((finished - started_at).total_seconds() * 1000))
    payload: Dict[str, Any] = {
        "api_version": API_VERSION,
        "scan_id": scan_id,
        "started_at": isoformat(started_at),
        "finished_at": isoformat(finished),
        "duration_ms": max(duration_ms, 0),
        "tool_id": tool_id,
        "tool_version": tool_version,
        "status": status,
        "authorization": authorization,
        "error": error,
        "result": normalize_payload(result) if result is not None else None,
        "meta": {"api_version": API_VERSION},
    }
    if extra:
        for key, value in extra.items():
            if key not in payload:
                payload[key] = value
    return payload


def error(code: str, message: str, detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """An error object for the envelope's "error" field."""
    if code not in ERROR_CODES:
        raise ValueError("unknown error code: %r" % (code,))
    return {"code": code, "message": message, "detail": detail}


def status_for_http(http_status: int) -> str:
    """Which envelope status belongs with an HTTP status code."""
    if http_status == 408 or http_status == 504:
        return STATUS_TIMEOUT
    if http_status in (401, 403, 429, 503):
        return STATUS_DENIED
    if http_status >= 400:
        return STATUS_ERROR
    return STATUS_OK
