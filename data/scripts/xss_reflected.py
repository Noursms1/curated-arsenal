# CATEGORY: Web
"""Reflected XSS: send a payload in a parameter, look for it unencoded in the response.

The first version appended one entry per payload whether or not anything was
reflected, so the findings list was mostly non-findings, and a request that never
completed came back as an empty string, which read as "the payload was not
reflected". This version separates the three:

    findings     the payload came back unencoded in the body
    results      every parameter and payload, with what happened to it
    diagnostics  a request that could not be made, so the parameter was not tested

A parameter whose request failed is reported as not tested, never as safe.
"""
import argparse
import json
import re
import sys
import time
import urllib.parse
from typing import Any, Dict, List

import requests
import os

# The runner starts a tool with its own directory on sys.path, so a sibling
# module imports by name. This keeps that true for a harness that loads the file
# directly, too.
import os as _contract_os
import sys as _contract_sys

_contract_sys.path.insert(0, _contract_os.path.dirname(_contract_os.path.abspath(__file__)))
import _contract  # noqa: E402

# Count the traffic this tool sends: the envelope carries requests_sent.
_contract.count_requests()

# The loop that sends a baseline and each payload lives in engine/replay.py. This
# tool keeps its own payload set and its own reflection test; what it no longer
# keeps is the loop, the insertion and the request cap.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402


def _request_line(url: str) -> str:
    """The request as it went out, in the shape a pair needs."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    return "GET %s HTTP/1.1\nHost: %s\n\n" % (path, parts.netloc)


def _status_block(status, body: str, payload: str) -> str:
    """The status line, and the reflected bytes that are the finding."""
    code = status if isinstance(status, int) else 0
    return "HTTP/1.1 %s\n\n%s" % (code, _snippet(body, payload))


def _session_headers():
    """The test-account session this run was given, if any.

    A session arrives in the environment, never in the arguments: the runner
    passes it for a tool that declares it can use one. With none, this is empty
    and the tool makes the same anonymous request it always did.
    """
    out = {}
    cookie = os.environ.get("ARSENAL_SESSION_COOKIE", "").strip()
    if cookie:
        out["Cookie"] = cookie
    for line in os.environ.get("ARSENAL_SESSION_HEADERS", "").splitlines():
        name, _, value = line.partition(":")
        if name.strip() and value.strip():
            out[name.strip()] = value.strip()
    return out



TOOL_NAME = "ReflectedXSSScanner"
VERSION = "1.1"

SLEEP_INTERVAL = 0.5
DEFAULT_TIMEOUT = 10
MAX_EVIDENCE = 400

PAYLOADS = [
    "<script>alert(1)</script>",
    "\"'><script>alert(1)</script>",
    "javascript:alert(1)",
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
]


DEFAULT_PARAMS = ("q", "s", "search", "query", "id", "name", "url")


def extract_params(url: str) -> List[Dict[str, Any]]:
    """Return a list of query parameters with their positions."""
    parsed = urllib.parse.urlparse(url)
    return [{"name": name, "value": value}
            for name, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)]


def build_url(base_url: str, param_name: str, payload: str) -> str:
    """Replace the value of param_name with payload and rebuild the URL."""
    parsed = urllib.parse.urlparse(base_url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    new_query = [(name, payload if name == param_name else value) for name, value in query]
    rebuilt = parsed._replace(query=urllib.parse.urlencode(new_query, doseq=True))
    return urllib.parse.urlunparse(rebuilt)


def _fetch_for_replay(req):
    """The transport this tool has always used, in replay's response shape.

    Two things are this tool's policy rather than the layer's: it follows
    redirects, and it carries the test-account session the runner handed it. Both
    stay here so adopting the loop does not change a single request.
    """
    began = time.monotonic()
    try:
        resp = requests.request(
            req.get("method") or "GET",
            req.get("url") or "",
            headers=req.get("headers") or _session_headers() or None,
            data=req.get("body"),
            timeout=DEFAULT_TIMEOUT,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        return {
            "status": None, "length": 0, "body": "", "headers": {}, "content_type": "",
            "location": "", "elapsed_ms": int((time.monotonic() - began) * 1000),
            "error": "%s: %s" % (type(exc).__name__, exc),
        }
    headers = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
    return {
        "status": resp.status_code,
        "length": len(resp.content or b""),
        "body": (resp.text or "")[:replay.BODY_LIMIT],
        "headers": headers,
        "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
        "location": headers.get("location") or "",
        "elapsed_ms": int((time.monotonic() - began) * 1000),
        "error": "",
    }


def reflected_in(response: str, payload: str) -> bool:
    """Whether the payload came back unencoded.

    Only the raw payload counts. A decoded match means the server received the
    payload and the body shows its decoded form, which is the same reflection;
    an encoded form (`&lt;script&gt;`) does not count, which is the point of the
    check.
    """
    if not response:
        return False
    if payload in response:
        return True
    try:
        decoded = urllib.parse.unquote(payload)
        return decoded != payload and decoded in response
    except Exception:
        return False


# A `javascript:` payload is only executable where a browser will read it as a URL:
# an href, a src, an action. A page that echoes it as text - the safe twin escapes the
# markup and leaves the colon and parentheses alone - shows the string and executes
# nothing, and calling that a reflected XSS was the one false positive in the benchmark.
ATTRIBUTE_CONTEXT = re.compile(
    r"(?:href|src|action|formaction|data)\s*=\s*[\"']?\s*javascript:alert\(1\)", re.I)


def _dangerous_reflection(body: str, payload: str) -> bool:
    """Whether the reflected payload could execute where it landed.

    Three ways a reflected payload is inert even though it came back:

    - it was sent percent-encoded and came back still encoded, so the page shows
      `%3Cscript%3E...` and a browser renders it as text. The benchmark's clean twin
      answers exactly that, and it was the one false positive;
    - it is a `javascript:` URL echoed as text rather than placed in an attribute;
    - the tag was encoded on the way back, which `reflected_in` already refuses.
    """
    if not reflected_in(body, payload):
        return False
    decoded = urllib.parse.unquote(payload)
    if decoded != payload:
        return decoded in body
    if payload.strip().lower().startswith("javascript:"):
        return bool(ATTRIBUTE_CONTEXT.search(body))
    return True


def scan_url(target: str) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    tried: List[Dict[str, Any]] = []
    hits: Dict[str, List[Dict[str, str]]] = {}
    params = extract_params(target)
    assumed: List[str] = []
    if not params:
        # A bare host is not a refusal. The tool used to stop here with "no query
        # parameters to test", which closed the question as cannot-determine on
        # every fresh target - the parameter was never the target's, it was ours
        # to pick. The names it picks are named in the diagnostics, so a reader
        # knows what was guessed and a real parameter can be supplied instead.
        params = [{"name": name, "value": ""} for name in DEFAULT_PARAMS]
        assumed = list(DEFAULT_PARAMS)
        diagnostics.append({
            "check": "input",
            "message": "the URL carried no query parameters, so these were probed as "
                       "assumed names: %s" % ", ".join(DEFAULT_PARAMS)})

    for param in params:
        # No baseline: this check has never sent one, and a baseline would be a
        # request the cap pays for and the report does not use.
        run = replay.run(
            replay.request("GET", target, place={"in": "query", "name": param["name"]}),
            PAYLOADS,
            baseline=False,
            max_requests=len(PAYLOADS),
            delay=SLEEP_INTERVAL,
            timeout=DEFAULT_TIMEOUT,
            fetcher=_fetch_for_replay,
        )
        for attempt in run["attempts"]:
            payload = attempt["payload"]
            answer = attempt["response"]
            test_url = attempt["url"]
            error = answer.get("error") or ""
            if error:
                diagnostics.append({
                    "check": "reflect:%s" % param["name"],
                    "message": "the request for parameter %s failed: %s"
                               % (param["name"], error),
                })
                tried.append({"parameter": param["name"], "payload": payload,
                              "result": "not_checked"})
                continue
            body = answer.get("body") or ""
            vulnerable = _dangerous_reflection(body, payload)
            tried.append({"parameter": param["name"], "payload": payload,
                          "result": "reflected" if vulnerable else "not_reflected"})
            if vulnerable:
                # One finding per parameter, not per payload: the parameter is the
                # vulnerability and the payloads are the proof of it. Four entries
                # for one parameter is four copies of the same report.
                hits.setdefault(param["name"], []).append(
                    {"payload": payload, "url": test_url, "body": body,
                     "status": answer.get("status") or answer.get("status_code")})

    for name, payload_hits in hits.items():
        evidence = []
        for hit in payload_hits:
            # The pair is the wire: a request line, then the status line that
            # answered it. A prose excerpt ("parameter q = <script>") cannot be
            # re-issued, so a row that carried one could never be judged.
            evidence.append({"kind": "request", "label": "the payload request",
                             "excerpt": _request_line(hit["url"])})
            evidence.append({"kind": "response", "label": "the answer",
                             "excerpt": _status_block(hit.get("status"), hit["body"],
                                                      hit["payload"])})
        findings.append({
            "title": "Reflected XSS in parameter '%s'" % name,
            "severity": "high",
            "confidence": "firm",
            "kind": "reflected_xss",
            "detail": "parameter %s" % name,
            "checked": ("sent %d payload(s) in parameter %s and looked for each unencoded in "
                        "the response" % (len(payload_hits), name)),
            "evidence": evidence,
            "why_it_matters": ("The application writes the value back without encoding it, so "
                               "script in that parameter runs in a visitor's browser under "
                               "this origin."),
            "remediation": ("Encode the parameter on output, or reject the characters that "
                            "carry markup."),
        })

    checked = sum(1 for item in tried if item["result"] != "not_checked")
    status = "completed" if checked else "not_checked"
    report = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target,
        "status": status,
        "summary": _summary(target, len(params), len(tried), checked, findings, diagnostics),
        "findings": findings,
        "diagnostics": diagnostics,
        "results": {"parameters": tried,
                    "assumed_parameters": assumed,
                    "counts": {"parameters": len(params), "requests": len(tried),
                               "completed": checked, "reflected": len(findings)}},
    }
    if status == "not_checked":
        report["error"] = (diagnostics[0]["message"] if diagnostics
                           else "no request completed")
    return report


def _snippet(body: str, payload: str) -> str:
    index = body.find(payload)
    if index < 0:
        return body[:MAX_EVIDENCE]
    start = max(0, index - 120)
    return body[start:start + MAX_EVIDENCE]


def _summary(target, params, requests_made, checked, findings, diagnostics):
    if not checked:
        return ("Not checked: none of the %d request(s) to %s completed (%d failed), so no "
                "parameter was tested." % (requests_made, target, len(diagnostics)))
    if findings:
        return ("%d of %d parameter(s) on %s reflected a payload unencoded; %d request(s) "
                "completed, %d failed."
                % (len(findings), params, target, checked, len(diagnostics)))
    return ("%d parameter(s) on %s tested with %d payload(s) each and none came back "
            "unencoded; %d request(s) failed and are named below."
            % (params, target, len(PAYLOADS), len(diagnostics)))


def self_test() -> int:
    """Exercise the reflection check with no network at all."""
    body = "<html><body><p>results for <script>alert(1)</script></p></body></html>"
    assert reflected_in(body, "<script>alert(1)</script>") is True
    encoded = "<html><body><p>&lt;script&gt;alert(1)&lt;/script&gt;</p></body></html>"
    assert reflected_in(encoded, "<script>alert(1)</script>") is False
    assert reflected_in("", "<script>alert(1)</script>") is False
    report = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": None,
        "status": "self-test",
        "summary": "Self-test passed: reflection is detected unencoded and not encoded.",
        "findings": [],
        "diagnostics": [],
        "results": {"checks": ["raw reflection", "encoded body", "empty body"]},
    }
    print(json.dumps(report, indent=2))
    print("Self-test passed: offline, no request was made.", file=sys.stderr)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Reflected XSS detection tool")
    parser.add_argument("target", nargs="?", help="Target URL to scan")
    parser.add_argument("--self-test", action="store_true", help="Run an offline self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())
    if not args.target:
        print(json.dumps({
            "tool": TOOL_NAME, "version": VERSION, "target": None,
            "status": "not_checked",
            "summary": "Not checked: no target URL was given.",
            "findings": [],
            "diagnostics": [{"check": "input", "message": "No target URL provided"}],
            "results": {},
        }, indent=2))
        sys.exit(1)

    report = scan_url(args.target)
    _contract.add_requests_sent(report)
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()
