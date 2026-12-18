# -*- coding: utf-8 -*-
"""Confirming a finding by re-issuing the request that produced it.

HackerOne programs almost universally disqualify automated findings that were
not validated. A finding is therefore a candidate until this module has either
confirmed it or said why it could not be confirmed:

  validated           the exact recorded request was re-issued, the response
                      still carries the condition that made it a finding, and
                      the confirming pair is added to its evidence;
  not_validated       the request answered and the condition is gone;
  could_not_validate  nothing was re-issued, and why.

The rules that matter, and they are the whole point:

  * only the request already recorded in the evidence is re-issued, unchanged:
    no new payloads, no variants, no second attempt with a different header;
  * the program comes first: a forbidden posture means no validation requests at
    all, and every finding says so;
  * the rate is one request a second unless told otherwise, and the number of
    requests per run is capped;
  * a finding is never labelled submittable until it is validated, and the
    report block says which state it is in;
  * this confirms or it does not. It never turns one finding into another.
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from engine import program_rules
from engine.findings import report_block, report_fields, sort_findings

VALIDATED = "validated"
NOT_VALIDATED = "not_validated"
COULD_NOT_VALIDATE = "could_not_validate"
STATES = (VALIDATED, NOT_VALIDATED, COULD_NOT_VALIDATE)

NO_REQUEST = "no_reproducible_request"
TARGET_REFUSED = "target_refused"
PROGRAM_PROHIBITS = "program_prohibits"
CLASS_NOT_CONFIRMABLE = "class_not_confirmable"
CAP_REACHED = "cap_reached"

REASONS = (NO_REQUEST, TARGET_REFUSED, PROGRAM_PROHIBITS, CLASS_NOT_CONFIRMABLE, CAP_REACHED)

DEFAULT_RATE_SECONDS = 1.0
DEFAULT_MAX_REQUESTS = 10

# Facts, not vulnerabilities: re-issuing a DNS lookup or a header read confirms
# a record, not a finding somebody could submit, so it is not attempted.
FACT_KINDS = frozenset({
    "subdomain", "dns_record", "edge_cdn", "network", "technology_version",
})

# Anything whose proof arrives somewhere else: re-issuing the request cannot
# confirm it, and pretending otherwise would be the false claim this module
# exists to prevent. An OAST service is a separate decision.
BLIND_KINDS = frozenset({
    "blind", "blind_xss", "blind_ssrf", "blind_rce", "blind_sqli", "oast",
    "stored_xss", "stored", "second_order", "ssrf_blind", "xss_blind",
})

_ABSENT_WORDS = ("missing", "absent", "not set", "not present", "no ",
                 "lacks", "without", "unset", "omitted")

_REQUEST_LINE = re.compile(r"^(?P<method>[A-Z]{3,8})\s+(?P<path>\S+)\s+HTTP/\d(?:\.\d)?$")


def _lower(text: Any) -> str:
    return str(text or "").lower()


def kind_of(finding: Dict[str, Any]) -> str:
    """The finding's kind, from the field or from the front of its fingerprint."""
    kind = _lower(finding.get("kind")).strip()
    if kind:
        return kind
    parts = str(finding.get("fingerprint") or "").split(":")
    return _lower(parts[0]) if parts and parts[0] else ""


def mode_of(finding: Dict[str, Any]) -> str:
    """Whether the finding is the presence of something or its absence.

    A missing header is confirmed by the header still being missing, which is a
    different check from a string still appearing in the response.
    """
    haystack = " ".join([
        _lower(finding.get("title")), _lower(finding.get("checked")),
        _lower(finding.get("kind")),
    ])
    return "absent" if any(word in haystack for word in _ABSENT_WORDS) else "present"


def marker_of(finding: Dict[str, Any]) -> str:
    """The token that made this a finding: its own detail, else its title."""
    for key in ("detail", "fingerprint"):
        value = str(finding.get(key) or "").strip()
        if value and len(value) >= 3:
            if key == "fingerprint":
                # a fingerprint is kind:target:detail; the last part is the token
                parts = value.split(":")
                value = parts[-1] if len(parts) > 1 else value
            return value
    return str(finding.get("title") or "").strip()


def extract_request(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The request already recorded in the finding's evidence, or None.

    Only an exact request line with a method and a path counts. A path fragment
    or a URL alone is not a request this module can re-issue unchanged.
    """
    for item in finding.get("evidence") or []:
        if not isinstance(item, dict) or item.get("kind") != "request":
            continue
        excerpt = str(item.get("excerpt") or "")
        # Some tools double-escape the newlines in their own output, so a
        # recorded request can arrive as one line with a literal backslash-n.
        if "\\n" in excerpt and "\n" not in excerpt:
            excerpt = excerpt.replace("\\n", "\n").replace("\\r", "")
        lines = [line.rstrip() for line in excerpt.splitlines() if line.strip()]
        if not lines:
            continue
        match = _REQUEST_LINE.match(lines[0].strip())
        if not match:
            continue
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, _, value = line.partition(":")
                headers[name.strip()] = value.strip()
        target = str(finding.get("target") or "").strip()
        path = match.group("path")
        host = headers.get("Host") or ""
        if path.startswith("http://") or path.startswith("https://"):
            url = path
        elif target.startswith("http://") or target.startswith("https://"):
            url = target.rstrip("/") + "/" + path.lstrip("/")
        elif host:
            url = "https://" + host + ("" if path.startswith("/") else "/") + path.lstrip("/")
        elif target:
            url = "https://" + target + ("" if path.startswith("/") else "/") + path.lstrip("/")
        else:
            continue
        headers.pop("Host", None)
        return {"method": match.group("method"), "url": url, "headers": headers,
                "recorded": excerpt}
    return None


def _default_send(request: Dict[str, Any]) -> Dict[str, Any]:
    import requests

    try:
        response = requests.request(
            request["method"], request["url"], headers=request.get("headers") or {},
            timeout=20, allow_redirects=False,
        )
    except Exception as exc:  # noqa: BLE001 - a failed send is a state, not a crash
        return {"refused": True, "reason": "%s: %s" % (type(exc).__name__, exc)}
    body = response.text or ""
    headers = "\n".join("%s: %s" % (name, value) for name, value in response.headers.items())
    return {
        "status_code": response.status_code,
        "excerpt": ("HTTP/%s %s\n%s\n\n%s" % (
            getattr(response, "raw", None) and getattr(response.raw, "version", 11) or 11,
            response.status_code, headers, body[:1500])).strip(),
        "text": headers + "\n" + body,
    }


def _apply(finding: Dict[str, Any], state: str, *, reason: Optional[str] = None,
           detail: str = "", request: Optional[Dict[str, Any]] = None,
           response: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Attach the validation state, the evidence and the rebuilt report block."""
    result = dict(finding)
    result["validation"] = {
        "state": state,
        "reason": reason,
        "detail": detail,
        "request": ({"method": request["method"], "url": request["url"]} if request else None),
        "status_code": (response or {}).get("status_code"),
    }
    # A finding is never submittable until it is validated.
    result["submittable"] = state == VALIDATED
    evidence = list(result.get("evidence") or [])
    if state == VALIDATED and request and response:
        evidence.append({"kind": "request", "label": "validation request",
                         "excerpt": request.get("recorded") or "%s %s" % (
                             request["method"], request["url"])})
        evidence.append({"kind": "response", "label": "validation response",
                         "excerpt": str(response.get("excerpt") or "")[:1500]})
    elif state == NOT_VALIDATED and response:
        evidence.append({"kind": "response", "label": "validation response",
                         "excerpt": str(response.get("excerpt") or "")[:1500]})
    result["evidence"] = evidence
    result["report"] = report_fields(result)
    result["report_block"] = report_block(result)
    return result


def validate_findings(
    findings: List[Dict[str, Any]],
    *,
    policy: Optional[str] = None,
    profile: Optional[Dict[str, Any]] = None,
    handle: Optional[str] = None,
    send: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    rate_seconds: float = DEFAULT_RATE_SECONDS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    sleep: Callable[[float], None] = time.sleep,
    rules: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Give every finding a validation state, and summarise the run.

    `send` is injected so a test can answer without a network, and so the same
    code path is used for real requests.
    """
    send = send or _default_send
    verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED,
                                  rules=rules, profile=profile, handle=handle)
    prohibited = verdict.get("status") == "blocked"

    used = 0
    validated = not_validated = could_not = 0
    results: List[Dict[str, Any]] = []
    for finding in sort_findings(findings or []):
        kind = kind_of(finding)
        if prohibited:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=PROGRAM_PROHIBITS,
                                  detail=verdict.get("message") or
                                  "The program's rules forbid automated requests."))
            could_not += 1
            continue
        if kind in FACT_KINDS:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=CLASS_NOT_CONFIRMABLE,
                                  detail="This is a recorded fact, not a finding that a "
                                         "request can confirm."))
            could_not += 1
            continue
        if kind in BLIND_KINDS:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=CLASS_NOT_CONFIRMABLE,
                                  detail="A blind class is confirmed by where its traffic "
                                         "arrives, not by re-issuing this request."))
            could_not += 1
            continue
        request = extract_request(finding)
        if request is None:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=NO_REQUEST,
                                  detail="Its evidence holds no exact request to re-issue."))
            could_not += 1
            continue
        if used >= max_requests:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=CAP_REACHED,
                                  detail="This run's %d validation requests were already used."
                                         % max_requests, request=request))
            could_not += 1
            continue
        if used and rate_seconds:
            sleep(rate_seconds)
        used += 1
        response = send(request) or {}
        if response.get("refused"):
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=TARGET_REFUSED,
                                  detail=str(response.get("reason") or "the request failed"),
                                  request=request))
            could_not += 1
            continue
        text = _lower(response.get("text"))
        marker = _lower(marker_of(finding))
        mode = mode_of(finding)
        still_there = bool(marker) and marker in text
        if mode == "absent":
            confirmed = not still_there
            detail = ("The condition is still absent from the response." if confirmed else
                      "The response now carries %r, which it did not before." % marker)
        else:
            confirmed = still_there
            detail = ("The response still carries %r." % marker if confirmed else
                      "The response no longer carries %r." % marker)
        state = VALIDATED if confirmed else NOT_VALIDATED
        results.append(_apply(finding, state, detail=detail, request=request, response=response))
        if confirmed:
            validated += 1
        else:
            not_validated += 1

    summary = {
        "total": len(results),
        "validated": validated,
        "not_validated": not_validated,
        "could_not_validate": could_not,
        "requests_used": used,
        "max_requests": max_requests,
        "rate_seconds": rate_seconds,
        "program_prohibits": prohibited,
        "policy_status": verdict.get("status"),
        "policy_message": verdict.get("message"),
    }
    return results, summary


def summary_line(summary: Dict[str, Any]) -> str:
    """One sentence for the run summary, in the order a reader asks."""
    total = summary.get("total") or 0
    parts = ["%d finding%s" % (total, "" if total == 1 else "s")]
    if summary.get("validated"):
        parts.append("%d validated" % summary["validated"])
    if summary.get("not_validated"):
        parts.append("%d not validated" % summary["not_validated"])
    if summary.get("could_not_validate"):
        parts.append("%d could not be validated" % summary["could_not_validate"])
    line = ", ".join(parts) + "."
    if summary.get("program_prohibits"):
        line += " The program forbids automated requests, so nothing was re-issued."
    return line
