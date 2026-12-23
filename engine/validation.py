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
from urllib.parse import parse_qsl, urlsplit

from engine import container, program_rules
from engine.findings import report_block, report_fields, sort_findings

VALIDATED = "validated"
NOT_VALIDATED = "not_validated"
COULD_NOT_VALIDATE = "could_not_validate"
STATES = (VALIDATED, NOT_VALIDATED, COULD_NOT_VALIDATE)

NO_REQUEST = "no_reproducible_request"
TARGET_REFUSED = "target_refused"
PROGRAM_PROHIBITS = "program_prohibits"
POSTURE_UNKNOWN = "posture_unknown"
CLASS_NOT_CONFIRMABLE = "class_not_confirmable"
NO_COMPARABLE_EVIDENCE = "no_comparable_evidence"
CAP_REACHED = "cap_reached"
MANUAL_REPLAY = "manual_replay"

REASONS = (NO_REQUEST, TARGET_REFUSED, PROGRAM_PROHIBITS, POSTURE_UNKNOWN,
           CLASS_NOT_CONFIRMABLE, NO_COMPARABLE_EVIDENCE, CAP_REACHED, MANUAL_REPLAY)

# A re-issue is a second send of the same request, so it obeys the same method rule as
# a replay: a read-only method goes on its own, anything else waits for a person.
READ_ONLY_METHODS = ("GET", "HEAD")

# A finding whose tool records no request at all, and whose whole claim is about
# the one response to a GET of the target it names: a missing header, a cookie
# flag, a disclosed version. Re-issuing that GET is the same request; any other
# class is left alone, because a GET is not what produced it.
TARGET_GET_KINDS = frozenset({
    "missing_security_header", "security_header", "missing_header", "missing-header",
    "missing_hsts", "missing-hsts", "insecure_cookie", "cookie_security",
    "cookie_flags", "cookies", "server_version", "technology_version",
    "version_disclosure", "missing_csp", "cors",
})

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

# A redirect finding is a statement about one header: the destination the answer
# named. What confirms it is the host in that header, never the payload appearing
# somewhere in the response - a locale redirect that carries the parameter along
# (`/?return_to=//example.org/` answering `Location: /en/?return_to=//example.org/`)
# contains the payload twice and sends the browser nowhere, and that is a finding
# that was raised on a live host and withdrawn.
REDIRECT_KINDS = frozenset({
    "open_redirect", "open_redirect_bypass", "open-redirect", "openredirect",
    "redirect", "unvalidated_redirect",
})

_LOCATION_HEADER = re.compile(r"^location:\s*(?P<value>\S.*)$", re.IGNORECASE | re.MULTILINE)

_REQUEST_LINE = re.compile(r"^(?P<method>[A-Z]{3,8})\s+(?P<path>\S+)\s+HTTP/\d(?:\.\d)?$")
# The catalogue's tools record the request they sent as a label - "GET <url>" -
# with the payload or parameter in the excerpt, not as an HTTP dump. That label
# is the request, so it is re-issued as it stands.
_REQUEST_LABEL = re.compile(r"^(?P<method>[A-Z]{3,8})\s+(?P<where>\S+)$")
_PAYLOAD_SEPARATOR = " = "


def _lower(text: Any) -> str:
    return str(text or "").lower()


def kind_of(finding: Dict[str, Any]) -> str:
    """The finding's kind, from the field or from the front of its fingerprint."""
    # The class, not the container kind: a finding's container kind is always
    # "finding" now, and reading it here would make every class look the same.
    kind = _lower(finding.get("finding_kind") or finding.get("kind")).strip()
    if kind and kind != "finding":
        return kind
    parts = str(finding.get("fingerprint") or "").split(":")
    return _lower(parts[0]) if parts and parts[0] else ""


def is_description(text: Any) -> bool:
    """Whether a finding's own words are prose rather than the value it sent.

    `not_validated` means the gate re-issued the request and compared the same
    condition and it was gone. A sentence such as "open redirect through the
    return_to parameter (//evil.com)" is not a string any answer carries, so its
    absence is not evidence that the condition is gone - it is evidence that
    nothing was compared. Whitespace is the test: a payload, a header name and a
    version string are one token, and a description is not.
    """
    return any(character.isspace() for character in str(text or "").strip())


def mode_of(finding: Dict[str, Any]) -> str:
    """Whether the finding is the presence of something or its absence.

    A missing header is confirmed by the header still being missing, which is a
    different check from a string still appearing in the response.
    """
    haystack = " ".join([
        _lower(finding.get("title")), _lower(finding.get("checked")),
        _lower(finding.get("finding_kind") or finding.get("kind")),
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

    Two shapes count, because the catalogue writes both: an exact request line
    with a method and a path, and the tool's own label - "GET <url>" - with the
    payload beside it. A path fragment or a URL alone is not a request this
    module can re-issue unchanged.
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
            labelled = _request_from_label(str(item.get("label") or ""), finding)
            if labelled is not None:
                return labelled
            continue
        match = _REQUEST_LINE.match(lines[0].strip())
        if not match:
            labelled = _request_from_label(str(item.get("label") or ""), finding)
            if labelled is not None:
                return labelled
            continue
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, _, value = line.partition(":")
                headers[name.strip()] = value.strip()
        path = match.group("path")
        url = _absolute(path, headers.get("Host") or "", finding)
        if url is None:
            continue
        headers.pop("Host", None)
        return {"method": match.group("method"), "url": url, "headers": headers,
                "recorded": excerpt}
    return None


def _scheme_and_authority(value: Any) -> Tuple[Optional[str], str]:
    """A recorded host or target split into the scheme it was written with, if any."""
    text = str(value or "").strip().rstrip("/")
    if text.startswith("http://"):
        return "http", text[len("http://"):]
    if text.startswith("https://"):
        return "https", text[len("https://"):]
    return None, text


def _absolute(where: str, host: str, finding: Dict[str, Any]) -> Optional[str]:
    """A URL for a recorded path, from the path itself, its Host, or the target.

    The path keeps its leading slash and the URL keeps the scheme the finding
    recorded: dropping either turns "/object/1" into "hostobject/1" and a plain
    HTTP target into an HTTPS request that never reaches it.
    """
    where = str(where or "").strip()
    if not where:
        return None
    if where.startswith("http://") or where.startswith("https://"):
        return where
    target = str(finding.get("target") or "").strip()
    scheme, authority = _scheme_and_authority(host)
    if not authority:
        scheme, authority = _scheme_and_authority(target)
    if not authority and target:
        # A target with a path of its own: the recorded path hangs off its root.
        return target.rstrip("/") + "/" + where.lstrip("/")
    if not authority:
        return None
    return "%s://%s/%s" % (scheme or "https", authority, where.lstrip("/"))


def _request_from_label(label: str, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A request recorded as the tool's own "GET <url>" label."""
    text = str(label or "").strip()
    if not text:
        return None
    match = _REQUEST_LABEL.match(text)
    if not match:
        return None
    url = _absolute(match.group("where"), "", finding)
    if url is None:
        return None
    return {"method": match.group("method"), "url": url, "headers": {}, "recorded": text}


def payload_of(finding: Dict[str, Any]) -> Optional[str]:
    """The payload the tool recorded sending, when its evidence names one.

    A reflected-XSS or open-redirect finding is a statement about a value that
    was sent, so that value - not the description of the parameter - is what the
    response has to still carry for the finding to hold. Reading the parameter
    name instead marks a live finding as gone, which is the one wrong answer
    this module must not give.
    """
    for item in finding.get("evidence") or []:
        if not isinstance(item, dict) or item.get("kind") != "request":
            continue
        excerpt = str(item.get("excerpt") or "").strip()
        if not excerpt:
            continue
        first = excerpt.splitlines()[0].strip()
        if _REQUEST_LINE.match(first):
            # An HTTP dump carries the payload in its request line, not beside it.
            continue
        if _PAYLOAD_SEPARATOR in first:
            value = first.split(_PAYLOAD_SEPARATOR, 1)[1].strip()
        else:
            value = first
        if len(value) >= 3:
            return value[:400]
    return None


_NAME_TOKEN = re.compile(r"\b([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+)\b")


def target_request(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The plain GET of the target, for a class whose finding is one response.

    The tool recorded no request line, but it named the URL it read, and this
    class is a statement about the response to reading it. Nothing is invented:
    the request is the target the finding already carries.
    """
    if kind_of(finding) not in TARGET_GET_KINDS:
        return None
    target = str(finding.get("target") or "").strip()
    if not (target.startswith("http://") or target.startswith("https://")):
        return None
    return {"method": "GET", "url": target, "headers": {},
            "recorded": "GET %s" % target}


def absent_marker_of(finding: Dict[str, Any]) -> str:
    """What a missing thing is called, which is what the response is read for.

    For a missing header the token has to be the header's name: the sentence
    that describes its absence never appears in a response, so reading for that
    would call a fixed issue still present.
    """
    for text in (str(finding.get("title") or ""), str(finding.get("detail") or "")):
        match = _NAME_TOKEN.search(text)
        if match:
            return match.group(1)
    return marker_of(finding)


def _host_of(value: Any) -> str:
    """The host a URL or a bare host names, lowercased, or "" when it names none."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def location_of(response: Dict[str, Any]) -> Optional[str]:
    """The Location the answer carried, read from the headers it recorded."""
    text = str((response or {}).get("excerpt") or (response or {}).get("text") or "")
    match = _LOCATION_HEADER.search(text)
    return match.group("value").strip() if match else None


def redirect_payload(finding: Dict[str, Any]) -> Optional[str]:
    """The destination the tool put in the request, read from the URL it sent.

    A redirect finding's evidence is the request line, so the payload is not
    beside it the way a reflected-XSS tool writes one: it is in the query. Reading
    the human sentence instead compares a description against a page, which no
    answer can satisfy.
    """
    request = extract_request(finding)
    if request is None:
        return None
    try:
        query = urlsplit(str(request.get("url") or "")).query
    except ValueError:
        return None
    for _, value in parse_qsl(query, keep_blank_values=True):
        if value and ("//" in value or "://" in value):
            return value
    return None


def confirm_redirect(finding: Dict[str, Any],
                     response: Dict[str, Any]) -> Tuple[bool, str]:
    """Whether the answer still redirects to the host the payload asked for.

    The comparison is on the parsed host of the Location, at both ends: the
    destination has to be a different host from the one the request went to, and
    it has to be the payload's host. A payload that appears in the Location's
    query while the Location stays on the target's own host is the false positive
    this class is famous for, and a lookalike host (`example.org.evil.test`) is
    not the payload's host.
    """
    location = location_of(response)
    if not location:
        return False, "The answer carries no Location header, so nothing was redirected."
    target = str(finding.get("target") or "").strip()
    request = extract_request(finding) or {}
    target_host = _host_of(target) or _host_of(request.get("url"))
    location_host = _host_of(location)
    if not location_host:
        return False, ("The Location is %r, a path on this site, so the browser was not "
                       "sent off it." % location)
    if target_host and location_host == target_host:
        return False, ("The Location names %s, the same host the request went to: the "
                       "payload was carried in the query and the browser went nowhere."
                       % location_host)
    payload_host = _host_of(redirect_payload(finding))
    if payload_host and (location_host == payload_host
                         or location_host.endswith("." + payload_host)):
        return True, "The Location names %s, the host the payload asked for." % location_host
    return False, ("The Location names %s, which is neither the host the request went to "
                   "nor the host the payload asked for." % location_host)


_STATUS_IN_EVIDENCE = re.compile(r"HTTP/\d(?:\.\d)?\s+(?P<code>\d{3})")


def original_status(finding: Dict[str, Any]) -> Optional[int]:
    """The status the first observation recorded, when its evidence states one."""
    for item in finding.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        match = _STATUS_IN_EVIDENCE.search(str(item.get("excerpt") or ""))
        if match:
            return int(match.group("code"))
    return None


def _status_class(code: Optional[int]) -> Optional[str]:
    if not code:
        return None
    return "%dxx" % (int(code) // 100)


def proof_pair(request: Dict[str, Any], response: Dict[str, Any]) -> Dict[str, Any]:
    """The bytes that went out and the bytes that came back, kept with the finding."""
    request_bytes = str(request.get("recorded") or "")
    if not request_bytes:
        request_bytes = "%s %s\n%s" % (
            request.get("method") or "GET", request.get("url") or "",
            "\n".join("%s: %s" % (name, value)
                      for name, value in sorted((request.get("headers") or {}).items())),
        )
    return {
        "request_bytes": request_bytes.strip(),
        "request_url": request.get("url"),
        "request_method": request.get("method"),
        "response_bytes": str(response.get("excerpt") or response.get("text") or "")[:8000],
        "status_code": response.get("status_code"),
    }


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


def _pair_for(finding: Dict[str, Any], proof: Dict[str, Any],
              request: Dict[str, Any], response: Dict[str, Any],
              state: str) -> Dict[str, Any]:
    """The pair a re-issued finding carries, and its first replay.

    The bytes are the ones the re-issue actually used. When the request had to be
    rebuilt from method, URL and headers because the tool recorded no bytes, the
    pair says so: a reconstruction passed off as the wire is the same failure as a
    summary passed off as a response.

    The re-issue is replay 1 when the assertion can be read from it. It is the same
    execution that produced the pair, and it is recorded as a replay rather than
    assumed to match: `attach_replay` decides, and it does not call a value it
    cannot read a mismatch.
    """
    status = proof.get("status_code")
    pair = container.new_pair(
        str(finding.get("scan_id") or ""),
        finding,
        tool_id=str((finding.get("tool") or {}).get("id") or ""),
        tool_version=str((finding.get("tool") or {}).get("version") or ""),
        captured_at=str(finding.get("last_seen") or ""),
        request_bytes=str(proof.get("request_bytes") or "").encode("utf-8"),
        response_bytes=str(proof.get("response_bytes") or "").encode("utf-8"),
        response_status=status,
        assertion_field="status_code",
    )
    pair["source"] = "validation_reissue"
    # A label like "GET https://app/" is a reconstruction, not the wire: the tool
    # never kept the bytes. Only a real request line counts as recorded.
    recorded = str(request.get("recorded") or "").strip()
    pair["request"]["synthetic"] = not container.looks_like_request_line(
        {"excerpt": recorded})
    pair["assertion"]["observed"] = status
    pair["assertion"]["kind"] = str(finding.get("finding_kind") or "").strip() or None
    if state == VALIDATED and status is not None:
        pair = container.attach_replay(
            pair, {"status": status, "status_code": status})
    return pair


def _apply(finding: Dict[str, Any], state: str, *, reason: Optional[str] = None,
           detail: str = "", request: Optional[Dict[str, Any]] = None,
           response: Optional[Dict[str, Any]] = None,
           replay_mode: str = "auto") -> Dict[str, Any]:
    """Attach the validation state, the evidence and the rebuilt report block."""
    result = dict(finding)
    result["replay_mode"] = replay_mode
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
    if request and response:
        # The proof pair: what was sent and what came back, kept on the finding so a
        # report carries the evidence rather than a claim about it. Built for a
        # finding that did not survive the re-issue too - "we have the exchange and
        # it no longer shows the thing" is a different state from "we have nothing".
        proof = proof_pair(request, response)
        result["proof"] = proof
        result["pair"] = _pair_for(result, proof, request, response, state)
        result["pair_id"] = result["pair"]["pair_id"]
        result["request_ref"] = result["pair_id"]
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
    headers: Optional[Dict[str, str]] = None,
    allow_unstated: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Give every finding a validation state, and summarise the run.

    `send` is injected so a test can answer without a network, and so the same
    code path is used for real requests. `headers` are the headers the program
    requires on every request: a re-issue without them is a request the program
    asked not to receive, and its refusal would be read as the finding being
    gone.

    A program whose posture on automated testing was never read gets no request,
    for the same reason the badge never reads a rate field as a permission: not
    read is not permitted. `allow_unstated` is the operator saying so explicitly,
    and the summary records that the override was taken rather than a policy.
    """
    send = send or _default_send
    program_headers = {str(name): str(value)
                       for name, value in (headers or {}).items() if str(name or "").strip()}
    # The operator's consent covers the re-issue the same way it covered the run:
    # a permission that was read once and may have moved, or none that could be
    # read at all, runs only when it was given, and the summary says so.
    verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED,
                                  rules=rules, profile=profile, handle=handle,
                                  allow_attested=allow_unstated)
    prohibited = verdict.get("status") == "blocked"
    # Not read is not permitted. A program nobody profiled, and whose policy text
    # could not be read, is a program whose permission nobody has; re-issuing a
    # finding there is a request made on the operator's authority alone.
    unstated = verdict.get("status") in (None, "unknown") and not allow_unstated
    override_taken = bool(allow_unstated and verdict.get("status") in (None, "unknown"))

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
        if unstated:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=POSTURE_UNKNOWN,
                                  detail=verdict.get("message") or
                                  ("The program's posture on automated testing was never read, "
                                   "so nothing was re-issued.")))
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
            request = target_request(finding)
        if request is None:
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=NO_REQUEST,
                                  detail="Its evidence holds no exact request to re-issue."))
            could_not += 1
            continue
        method = str(request.get("method") or "GET").strip().upper()
        if method not in READ_ONLY_METHODS:
            # Not sent. A re-issue that repeats a write is not a verification, and
            # it would also spend the program's rate limit on the destructive half
            # of a batch. It waits for explicit confirmation.
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=MANUAL_REPLAY,
                                  detail=("A %s is not re-issued automatically; it records "
                                          "replay_mode: manual and waits for confirmation."
                                          % method),
                                  request=request, replay_mode="manual"))
            could_not += 1
            continue
        mode = mode_of(finding)
        payload = payload_of(finding)
        if (kind not in REDIRECT_KINDS and mode == "present" and not payload
                and is_description(marker_of(finding))):
            # The record gives the condition as a sentence and names no value that
            # was sent. Matching that sentence against an answer is not a
            # comparison, so no request is spent on it and the state says so.
            results.append(_apply(
                finding, COULD_NOT_VALIDATE, reason=NO_COMPARABLE_EVIDENCE,
                detail=("Its record states the condition as a description and names no value "
                        "that was sent, so there is nothing in an answer to compare it with."),
                request=request))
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
        if program_headers:
            request = dict(request, headers={**program_headers,
                                             **(request.get("headers") or {})})
        response = send(request) or {}
        if response.get("refused"):
            results.append(_apply(finding, COULD_NOT_VALIDATE, reason=TARGET_REFUSED,
                                  detail=str(response.get("reason") or "the request failed"),
                                  request=request))
            could_not += 1
            continue
        if kind in REDIRECT_KINDS:
            # The class's own proof: the destination host in the Location header,
            # not a string anywhere in the answer.
            confirmed, detail = confirm_redirect(finding, response)
        else:
            text = _lower(response.get("text"))
            marker = _lower(marker_of(finding))
            # The payload is what the tool sent; the description of the parameter is
            # not a string any response is expected to carry.
            recorded = _lower(payload)
            if recorded and mode == "present":
                token = recorded
            elif mode == "absent":
                token = _lower(absent_marker_of(finding))
            else:
                token = marker
            still_there = bool(token) and token in text
            if mode == "absent":
                confirmed = not still_there
                detail = ("The condition is still absent from the response." if confirmed else
                          "The response now carries %r, which it did not before." % token)
            else:
                confirmed = still_there
                detail = ("The response still carries %r." % token if confirmed else
                          "The response no longer carries %r." % token)
        state = VALIDATED if confirmed else NOT_VALIDATED
        before = original_status(finding)
        if state == VALIDATED and before and _status_class(before) != _status_class(
                response.get("status_code")):
            # Not the same exchange: a 200 that is now a 404, or the reverse, means
            # the condition was met under different terms.
            state = NOT_VALIDATED
            detail = ("The re-issue answered %s where the first observation answered %d, "
                      "so it is not the same exchange." % (
                          response.get("status_code") or "nothing", before))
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
        "headers_sent": sorted(program_headers),
        "program_prohibits": prohibited,
        "posture_unstated": unstated,
        "posture_override": override_taken,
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
    if summary.get("posture_unstated"):
        line += (" The program's posture on automated testing was never read, so nothing "
                 "was re-issued.")
    return line
