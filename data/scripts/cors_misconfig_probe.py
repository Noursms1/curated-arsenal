# CATEGORY: Web
"""CORS: does the response hand my origin access it should not have?

The doubt this tool exists to settle: a response can be read cross-origin by any
site the server chooses to trust, and nothing in the catalogue answers that
question with evidence a reviewer can check. A `Access-Control-Allow-Origin: *`
alone is not a vulnerability; a server that echoes back whatever `Origin` it is
sent, together with `Access-Control-Allow-Credentials: true`, is - any site can
read authenticated responses.

It asks with two GETs per URL and keeps both exchanges:

  * one with no `Origin` header, the baseline;
  * one with `Origin: <probe>`, a site that has no business being trusted.

A finding needs the second response to carry `Access-Control-Allow-Origin` equal
to the probe origin (a reflection) while also allowing credentials, or to carry
the probe origin with a wildcard-like policy that includes credentials. The
proof pair is both requests and both responses, header blocks included, so a
reader can re-issue them and see the pair for themselves.

Requests are counted from the first line and reported as `requests_sent`: two per
URL, declared before the first one, and the tool refuses to run when the URL set
would cost more than `--max-requests`.
"""
import argparse
import json
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import requests

import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

_contract.count_requests()

TOOL = "cors_misconfig_probe"
PROBE_ORIGIN = "https://arsenal-probe.example"
REQUESTS_PER_URL = 2


def _request_bytes(method: str, url: str, headers: Dict[str, str]) -> str:
    parts = urlsplit(url)
    lines = ["%s %s HTTP/1.1" % (method, parts.path or "/")]
    lines.append("Host: %s" % parts.netloc)
    for name, value in sorted(headers.items()):
        lines.append("%s: %s" % (name, value))
    return "\n".join(lines) + "\n\n"


def _response_bytes(answer: Any, keep: List[str]) -> str:
    head = ["HTTP/1.1 %d %s" % (answer.status_code, answer.reason or "")]
    for name in keep:
        value = answer.headers.get(name)
        if value is not None:
            head.append("%s: %s" % (name, value))
    body = answer.text or ""
    return "\n".join(head) + "\n\n" + body


def judge(baseline: Dict[str, Any], probe: Dict[str, Any], origin: str) -> Dict[str, Any]:
    """Whether the response gave the probe origin something it should not have."""
    if not probe.get("completed"):
        return {"signal": False, "why": "the probe request did not complete"}
    allow = (probe.get("allow_origin") or "").strip()
    creds = (probe.get("allow_credentials") or "").strip().lower() == "true"
    if allow == origin and creds:
        return {"signal": True, "confidence": "firm",
                "why": "the response reflects the probe origin and allows credentials"}
    if allow == origin:
        return {"signal": True, "confidence": "tentative",
                "why": "the response reflects the probe origin, without allowing credentials"}
    if allow == "*" and creds:
        # A wildcard origin with credentials is not a finding, and not a
        # tentative one either: a browser refuses a response that carries
        # `Access-Control-Allow-Origin: *` together with
        # `Access-Control-Allow-Credentials: true`, so no caller can read a
        # credentialed response under it. Reporting it as credentials access
        # claimed more than the bytes support.
        return {"signal": False,
                "why": "the response allows any origin with credentials, which a browser "
                       "refuses to honour, so the pair proves nothing"}
    if allow == "*":
        return {"signal": False, "why": "the response allows any origin without credentials, which is not a finding"}
    if allow:
        return {"signal": False, "why": "the response allows %s, which is not the probe origin" % allow}
    return {"signal": False, "why": "the response carries no Access-Control-Allow-Origin"}


def fetch(url: str, timeout: int, origin: Optional[str]) -> Dict[str, Any]:
    headers = {"User-Agent": "curated-arsenal/cors_misconfig_probe"}
    if origin:
        headers["Origin"] = origin
    record: Dict[str, Any] = {"request_method": "GET", "request_url": url,
                              "request_bytes": _request_bytes("GET", url, headers),
                              "completed": False}
    try:
        answer = requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        record["error"] = "%s: %s" % (type(exc).__name__, exc)
        return record
    keep = ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
            "Access-Control-Allow-Methods", "Vary"]
    record.update({
        "completed": True,
        "status_code": answer.status_code,
        "allow_origin": answer.headers.get("Access-Control-Allow-Origin"),
        "allow_credentials": answer.headers.get("Access-Control-Allow-Credentials"),
        "response_bytes": _response_bytes(answer, keep),
    })
    return record


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("url", nargs="?", default=None, help="the URL to ask")
    parser.add_argument("--url", dest="url_option", default=None, help="the same URL as a flag")
    parser.add_argument("--origin", default=PROBE_ORIGIN, help="the origin to claim")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--max-requests", type=int, default=8)
    args = parser.parse_args(argv)
    args.url = args.url or args.url_option
    if not args.url:
        print(json.dumps(_contract.not_checked(tool=TOOL, target=None,
                                               reason="no URL was given", check="argument")))
        return 0
    if REQUESTS_PER_URL > args.max_requests:
        print(json.dumps(_contract.not_checked(
            tool=TOOL, target=args.url, check="budget",
            reason="this check costs %d requests and the cap is %d" % (REQUESTS_PER_URL, args.max_requests),
            results={"planned_requests": REQUESTS_PER_URL, "cap": args.max_requests})))
        return 0

    baseline = fetch(args.url, args.timeout, None)
    probe = fetch(args.url, args.timeout, args.origin)
    verdict = judge(baseline, probe, args.origin)
    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    if not baseline.get("completed") and not probe.get("completed"):
        diagnostics.append({"check": "request", "message": "neither request completed"})
    if verdict["signal"]:
        finding = _contract.finding(
            title="CORS policy trusts an arbitrary origin",
            severity="high" if verdict.get("confidence") == "firm" else "medium",
            confidence=verdict.get("confidence", "firm"),
            kind="cors_misconfiguration",
            detail="%s: %s" % (args.url, verdict["why"]),
            checked="GET with no Origin and GET with Origin: %s" % args.origin,
            evidence_items=[
                _contract.evidence("request", "baseline request", baseline["request_bytes"]),
                _contract.evidence("response", "baseline response", baseline.get("response_bytes", "")),
                _contract.evidence("request", "probe request", probe["request_bytes"]),
                _contract.evidence("response", "probe response", probe.get("response_bytes", "")),
            ],
            why_it_matters="Any site can make a browser send an authenticated request to this "
                           "endpoint and read the response, which turns a victim's session into data "
                           "the attacker can read.",
            remediation="Allow only the origins that need access, compare them against an allow-list, "
                        "and never reflect an arbitrary Origin with credentials.",
        )
        finding["proof_pair"] = {
            "request_bytes": probe["request_bytes"],
            "request_url": args.url,
            "request_method": "GET",
            "response_bytes": probe.get("response_bytes", ""),
            "status_code": probe.get("status_code"),
            "baseline": {
                "request_bytes": baseline["request_bytes"],
                "response_bytes": baseline.get("response_bytes", ""),
                "status_code": baseline.get("status_code"),
            },
        }
        findings.append(finding)

    results = {"origin": args.origin, "planned_requests": REQUESTS_PER_URL,
               "verdict": verdict["why"],
               "baseline_status": baseline.get("status_code"),
               "probe_status": probe.get("status_code"),
               "allow_origin": probe.get("allow_origin"),
               "allow_credentials": probe.get("allow_credentials"),
               "requests": _contract.requests_sent()}
    note = "%s (%d request(s))" % (verdict["why"], _contract.requests_sent())
    payload = _contract.report(tool=TOOL, target=args.url, findings=findings, results=results,
                               diagnostics=diagnostics,
                               summary=_contract.summary_line(args.url, findings, note, diagnostics))
    _contract.add_requests_sent(payload)
    print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
