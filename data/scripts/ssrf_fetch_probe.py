# CATEGORY: Web
"""SSRF: did the server fetch an address it was not given, and can I prove it?

The doubt this tool exists to settle: a parameter that takes a URL looks like it
might be fetched server-side, and nothing else in the catalogue answers it with
evidence a reviewer can check. ``ssrf_v7`` pairs each candidate with a control
and compares them, but in practice both sides land on "no usable answer" and it
reports them as equal, so its silence on a real target proves nothing.

This tool asks the same question and keeps the two exchanges. For every
candidate address it sends one GET, and one GET for a control value of the same
length whose host cannot resolve. It reports a finding only when the candidate
produced something the control did not: a different status class, a body that
differs by more than the tolerance, or a marker (metadata page, /etc/passwd line,
loopback service banner) the control body does not carry. Every finding carries
the proof pair: the exact request bytes and the response bytes for the candidate
and for its control, so a reader can re-issue both and see the difference.

Requests are counted from the first line and reported as ``requests_sent``. The
budget is declared before the first request: two requests per candidate, and the
tool refuses to run rather than exceed ``--max-requests``.
"""
import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlsplit, urlunsplit

import requests

import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

_contract.count_requests()

TOOL = "ssrf_fetch_probe"

# Addresses that must never be reachable from the target's own network. Each is
# paired with a same-length control host that cannot resolve.
CANDIDATES: Tuple[str, ...] = (
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1/",
    "http://[0:0:0:0:0:0:0:1]/",
    "http://10.0.0.1/",
)

MARKERS = (
    "ami-id", "instance-id", "role-name", "security-credentials",
    "secret-access-key", "AKIA", "root:x:0:0", "169.254.169.254",
)

LENGTH_TOLERANCE = 32


def control_for(candidate: str) -> str:
    """A value of the same length whose host cannot resolve.

    The length has to match: a server that filters on length would otherwise look
    different for a reason that has nothing to do with SSRF. The host is a fixed
    non-resolving name and the path carries the filler, so a short address such
    as ``http://[::1]/`` still gets a control that is both the same length and
    impossible to resolve.
    """
    parts = urlsplit(candidate)
    head = "%s://c.invalid" % parts.scheme
    tail = (parts.query and "?" + parts.query) or ""
    room = len(candidate) - len(head) - len(tail)
    path = "/" + ("c" * max(0, room - 1)) if room > 0 else ""
    control = head + path + tail
    return control[:len(candidate)]


def with_value(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    pairs.append((param, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def guess_param(url: str) -> Optional[str]:
    for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        return name
    return None


def exchange(url: str, timeout: int) -> Dict[str, Any]:
    """One GET, kept whole: the request bytes and the response bytes."""
    request = requests.Request("GET", url)
    prepared = request.prepare()
    record = {
        "request_method": "GET",
        "request_url": url,
        "request_bytes": "%s %s HTTP/1.1\nHost: %s\n\n" % (
            prepared.method, prepared.path_url, urlsplit(url).netloc),
        "completed": False,
    }
    try:
        answer = requests.get(url, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        record["error"] = "%s: %s" % (type(exc).__name__, exc)
        return record
    body = answer.text or ""
    record.update({
        "completed": True,
        "status_code": answer.status_code,
        "response_length": len(body.encode("utf-8", "replace")),
        "body": body,
        "response_bytes": "HTTP/1.1 %d %s\nContent-Type: %s\n\n%s" % (
            answer.status_code, answer.reason or "",
            answer.headers.get("Content-Type", ""), body),
    })
    return record


def _echo_free(body: str, url: str) -> str:
    """The body with the parameter's own value taken out.

    A page that echoes the query string is longer by exactly the value it echoes,
    so a length difference between a candidate and its control can be the
    reflection rather than a fetch. Both forms are removed - raw and
    percent-encoded - before anything is compared.
    """
    try:
        values = parse_qs(urlsplit(url or "").query)
    except ValueError:
        return body
    for group in values.values():
        for value in group:
            if not value or len(value) < 4:
                continue
            once = quote(value, safe="")
            for form in (value, quote(value), once, quote(once, safe="")):
                if form:
                    body = body.replace(form, "<value>")
    return body


def judge(candidate: Dict[str, Any], control: Dict[str, Any]) -> Dict[str, Any]:
    """Whether the candidate caused something the control did not."""
    if not candidate.get("completed") and not control.get("completed"):
        return {"signal": False, "why": "neither the candidate nor its control answered"}
    if not candidate.get("completed"):
        return {"signal": False, "why": "the candidate request did not complete"}
    if not control.get("completed"):
        return {"signal": True, "confidence": "tentative",
                "why": "the candidate answered while its control could not be fetched"}
    # A refusal is not a fetch. When the candidate is refused (403, 406, 429, 503,
    # or any error status) while the control is served, the difference is the
    # target declining to answer, not evidence that it made the request. Reading
    # a WAF block page as a successful server-side fetch is how a status
    # comparison turns into a false high.
    cand_status = candidate["status_code"]
    ctrl_status = control["status_code"]
    if cand_status >= 400 and ctrl_status < 400:
        return {"signal": False,
                "why": "the candidate was refused with %s while the control was served %s; "
                       "a refusal is not a fetch" % (cand_status, ctrl_status)}
    if cand_status // 100 != ctrl_status // 100:
        return {"signal": True, "why": "status %s against a control of %s"
                % (cand_status, ctrl_status)}
    candidate_body = _echo_free(candidate.get("body") or "", candidate.get("request_url") or "")
    control_body = _echo_free(control.get("body") or "", control.get("request_url") or "")
    gap = abs(len(candidate_body) - len(control_body))
    if gap > LENGTH_TOLERANCE:
        return {"signal": True,
                "why": "body length differs from the control by %d bytes once the echoed "
                       "value is removed" % gap}
    new = [m for m in MARKERS if m in candidate_body and m not in control_body]
    if new:
        return {"signal": True, "why": "the body carries markers the control does not: %s"
                % ", ".join(new)}
    return {"signal": False, "why": "the response matches its control"}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("url", nargs="?", default=None,
                        help="a URL whose parameter carries the address")
    parser.add_argument("--url", dest="url_option", default=None,
                        help="the same URL, for a caller that passes it as a flag")
    parser.add_argument("--param", default=None, help="the parameter to replace (default: the first one)")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--max-requests", type=int, default=12,
                        help="refuse to run when the candidate set would cost more than this")
    args = parser.parse_args(argv)
    args.url = args.url or args.url_option
    if not args.url:
        print(json.dumps(_contract.not_checked(
            tool=TOOL, target=None, reason="no URL was given", check="argument")))
        return 0

    param = args.param or guess_param(args.url)
    if not param:
        print(json.dumps(_contract.not_checked(
            tool=TOOL, target=args.url,
            reason="the URL carries no parameter to replace", check="parameter")))
        return 0

    cost = 2 * len(CANDIDATES)
    if cost > args.max_requests:
        print(json.dumps(_contract.not_checked(
            tool=TOOL, target=args.url, check="budget",
            reason="the candidate set costs %d requests and the cap is %d"
                   % (cost, args.max_requests),
            results={"planned_requests": cost, "cap": args.max_requests})))
        return 0

    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    results: Dict[str, Any] = {"parameter": param, "planned_requests": cost,
                               "pairs": [], "tool_said": {}}
    for candidate in CANDIDATES:
        control = control_for(candidate)
        cand_url = with_value(args.url, param, candidate)
        ctrl_url = with_value(args.url, param, control)
        cand = exchange(cand_url, args.timeout)
        ctrl = exchange(ctrl_url, args.timeout)
        verdict = judge(cand, ctrl)
        pair = {
            "candidate": candidate, "control": control,
            "verdict": verdict["why"],
            "candidate_status": cand.get("status_code"),
            "control_status": ctrl.get("status_code"),
        }
        results["pairs"].append(pair)
        if not cand.get("completed") and not ctrl.get("completed"):
            diagnostics.append({"check": "request", "candidate": candidate,
                                "message": "neither request completed"})
            continue
        if verdict["signal"]:
            findings.append(_contract.finding(
                title="Server-side fetch of an address the parameter was not given",
                severity="high", confidence=verdict.get("confidence", "firm"),
                kind="ssrf",
                detail="%s %s: %s" % (param, candidate, verdict["why"]),
                checked="GET with %s=%s and its same-length control" % (param, candidate),
                evidence_items=[
                    _contract.evidence("request", "candidate request", cand["request_bytes"]),
                    _contract.evidence("response", "candidate response", cand["response_bytes"]),
                    _contract.evidence("request", "control request", ctrl["request_bytes"]),
                    _contract.evidence("response", "control response", ctrl.get("response_bytes", "")),
                ],
                why_it_matters="The server fetched an address the client did not supply, which "
                               "reaches services bound to its own host or network.",
                remediation="Resolve the address and refuse private, loopback and metadata ranges "
                            "before fetching; do not follow redirects to them.",
            ))
            findings[-1]["proof_pair"] = {
                "request_bytes": cand["request_bytes"],
                "request_url": cand_url,
                "request_method": "GET",
                "response_bytes": cand["response_bytes"],
                "status_code": cand.get("status_code"),
                "control": {
                    "request_url": ctrl_url,
                    "request_bytes": ctrl["request_bytes"],
                    "response_bytes": ctrl.get("response_bytes", ""),
                    "status_code": ctrl.get("status_code"),
                },
            }

    results["tool_said"] = {"pairs_judged": len(results["pairs"]),
                            "signals": len(findings),
                            "requests": _contract.requests_sent()}
    note = "%d of %d candidate(s) showed a difference its control did not; %d request(s)" % (
        len(findings), len(CANDIDATES), _contract.requests_sent())
    payload = _contract.report(tool=TOOL, target=args.url, findings=findings,
                               results=results, diagnostics=diagnostics,
                               summary=_contract.summary_line(args.url, findings, note, diagnostics))
    _contract.add_requests_sent(payload)
    print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
