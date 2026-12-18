# CATEGORY: Web
"""SSRF: does a URL parameter make the server fetch an address it should not?

The first version set ``potential_vuln`` when the response body contained any of
the words "aws", "metadata", "internal", "root" or "admin". Every page that links
to ``/admin`` therefore produced four SSRF findings, and the captured run did
exactly that against a static test page. It also reported ``completed`` while
dropping request exceptions on the floor.

This version asks the question the way it has to be asked: a **control**. Each
candidate address is paired with a control URL of the same length that no server
should be able to fetch. A finding needs a difference the candidate causes and
the control does not:

  * a different HTTP status,
  * a body length that differs by more than the tolerance, or
  * a metadata marker in the body that the control body does not carry.

A request that never completed is a diagnostic, never a finding and never a
clean result.
"""
import argparse
import json
import logging
import sys
import time
from typing import Any, Dict, List, Optional

import requests
import os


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



TOOL_NAME = "SSRFScanner"
VERSION = "1.1.0"

DEFAULT_TIMEOUT = 5
SLEEP_BETWEEN_REQUESTS = 0.5
LENGTH_TOLERANCE = 32
MAX_EVIDENCE = 300

# What a metadata service says about itself, and a normal page does not.
METADATA_MARKERS = (
    "ami-id",
    "instance-id",
    "security-credentials",
    "computemetadata",
    "meta-data/",
    "latest/meta-data",
)

CANDIDATES = [
    "http://127.0.0.1",
    "http://169.254.169.254",
    "http://[::1]",
    "http://localhost",
]

# A control that cannot resolve or connect from anywhere: if the response to it
# differs from the response to the candidate, the difference is about the
# candidate. Kept the same length as the candidate it is paired with.
CONTROL_HOST = "http://control.invalid"


def load_payloads(file_path: str) -> List[str]:
    try:
        with open(file_path, "r", encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]
    except OSError as exc:
        logging.error("could not read the payload file %s: %s", file_path, exc)
        return []


def build_url(target: str, payload: str) -> str:
    """Put the payload where the target says, or as a url parameter."""
    if "{payload}" in target:
        return target.replace("{payload}", payload)
    separator = "&" if "?" in target else "?"
    return "%s%surl=%s" % (target, separator, payload)


def control_for(payload: str) -> str:
    """A control value of the same length that no server should fetch."""
    pad = max(0, len(payload) - len(CONTROL_HOST))
    return CONTROL_HOST + ("x" * pad)


def probe(target: str, payload: str) -> Dict[str, Any]:
    """One request, with the failure kept rather than swallowed."""
    url = build_url(target, payload)
    record = {"payload": payload, "url": url, "http_status": None,
              "response_length": None, "error": None, "body": ""}
    try:
        response = requests.get(url, timeout=DEFAULT_TIMEOUT,
                                headers=_session_headers())
        record["http_status"] = response.status_code
        record["body"] = response.text or ""
        record["response_length"] = len(response.content)
    except requests.RequestException as exc:
        record["error"] = "%s: %s" % (type(exc).__name__, exc)
    return record


def _markers(body: str) -> List[str]:
    lowered = (body or "").lower()
    return [marker for marker in METADATA_MARKERS if marker in lowered]


def judge(candidate: Dict[str, Any], control: Dict[str, Any]) -> Dict[str, Any]:
    """Whether the candidate caused something the control did not.

    Returns {"signal": bool, "why": str}. A pair of failures is not a signal and
    not a clean result: it is "not checked", which the caller decides.
    """
    if candidate["error"] and control["error"]:
        return {"signal": False, "why": "both requests failed"}
    if candidate["error"]:
        return {"signal": False, "why": "the candidate request failed"}
    if control["error"]:
        # The control failing while the candidate answered is itself a
        # difference: the server reached the candidate and could not reach the
        # control. That is worth reporting, at tentative confidence.
        return {"signal": True,
                "why": "the candidate answered while the control could not be fetched"}
    if candidate["http_status"] != control["http_status"]:
        return {"signal": True,
                "why": "status %s against a control of %s"
                       % (candidate["http_status"], control["http_status"])}
    length_gap = abs((candidate["response_length"] or 0) - (control["response_length"] or 0))
    if length_gap > LENGTH_TOLERANCE:
        return {"signal": True,
                "why": "body length differs from the control by %d bytes" % length_gap}
    control_markers = set(_markers(control["body"]))
    new_markers = [m for m in _markers(candidate["body"]) if m not in control_markers]
    if new_markers:
        return {"signal": True,
                "why": "the body carries metadata markers the control does not: %s"
                       % ", ".join(sorted(new_markers))}
    return {"signal": False, "why": "the response matches the control"}


def scan(target: str, payloads: List[str]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    records: List[Dict[str, Any]] = []

    for payload in payloads:
        candidate = probe(target, payload)
        time.sleep(SLEEP_BETWEEN_REQUESTS)
        control = probe(target, control_for(payload))
        time.sleep(SLEEP_BETWEEN_REQUESTS)
        verdict = judge(candidate, control)
        records.append({
            "payload": payload,
            "candidate_status": candidate["http_status"],
            "control_status": control["http_status"],
            "candidate_length": candidate["response_length"],
            "control_length": control["response_length"],
            "result": "signal" if verdict["signal"] else (
                "not_checked" if candidate["error"] else "no_signal"),
            "why": verdict["why"],
        })
        if candidate["error"]:
            diagnostics.append({
                "check": "ssrf:%s" % payload,
                "message": "the request for %s failed: %s" % (payload, candidate["error"]),
            })
            continue
        if verdict["signal"]:
            findings.append({
                "title": "Possible SSRF: the server fetched %s" % payload,
                "severity": "high",
                "confidence": ("tentative" if control["error"] else "firm"),
                "kind": "possible_ssrf",
                "detail": "%s: %s" % (payload, verdict["why"]),
                "checked": ("requested %s with %s in the parameter and compared it with a "
                            "control value of the same length" % (target, payload)),
                "evidence": [
                    {"kind": "request", "label": candidate["url"],
                     "excerpt": "candidate payload %s" % payload},
                    {"kind": "request", "label": control["url"],
                     "excerpt": "control %s" % control_for(payload)},
                    {"kind": "response", "label": "difference", "excerpt": verdict["why"]},
                    {"kind": "response", "label": "candidate body",
                     "excerpt": candidate["body"][:MAX_EVIDENCE]},
                ],
                "why_it_matters": ("The server made a request to an address the parameter "
                                   "named, which is how internal services and metadata "
                                   "endpoints are reached from outside."),
                "remediation": ("Resolve the parameter against an allowlist, and refuse "
                                "loopback, link-local and metadata addresses before the "
                                "request is made."),
            })

    completed = sum(1 for record in records if record["result"] != "not_checked")
    status = "completed" if completed else "not_checked"
    report = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target,
        "status": status,
        "summary": _summary(target, records, completed, findings, diagnostics),
        "findings": findings,
        "diagnostics": diagnostics,
        "results": {"requests": records,
                    "counts": {"payloads": len(payloads), "completed": completed,
                               "findings": len(findings)}},
    }
    if status == "not_checked":
        report["error"] = (diagnostics[0]["message"] if diagnostics
                           else "no request completed")
    return report


def _summary(target, records, completed, findings, diagnostics):
    if not completed:
        return ("Not checked: none of the %d payload(s) against %s completed (%d failed), so "
                "nothing was established." % (len(records), target, len(diagnostics)))
    if findings:
        return ("%d payload(s) against %s produced a difference the control did not; %d of "
                "%d completed." % (len(findings), target, completed, len(records)))
    return ("%d of %d payload(s) against %s completed and every response matched its "
            "control; %d failed and are named below."
            % (completed, len(records), target, len(diagnostics)))


def self_test() -> int:
    """Exercise the comparison with canned responses. Contacts nothing."""
    ok = {"error": None, "http_status": 200, "response_length": 500, "body": "welcome"}
    same = {"error": None, "http_status": 200, "response_length": 500, "body": "welcome"}
    assert judge(ok, same)["signal"] is False, "an identical control must not be a signal"

    metadata = {"error": None, "http_status": 200, "response_length": 500,
                "body": "ami-id: i-1234 instance-id: i-1234"}
    assert judge(metadata, same)["signal"] is True, "metadata markers must be a signal"

    other_status = dict(ok, http_status=403)
    assert judge(other_status, same)["signal"] is True, "a status difference must be a signal"

    big = dict(ok, response_length=900)
    assert judge(big, same)["signal"] is True, "a length gap must be a signal"

    failed = dict(ok, error="ConnectionError: refused")
    assert judge(failed, same)["signal"] is False
    assert judge(failed, failed)["why"] == "both requests failed"

    print(json.dumps({
        "tool": TOOL_NAME, "version": VERSION, "target": None,
        "status": "self-test",
        "summary": "Self-test passed: an identical control is not a signal, and status, "
                   "length and metadata differences are.",
        "findings": [], "diagnostics": [],
        "results": {"checks": ["identical control", "metadata marker", "status gap",
                               "length gap", "both failed"]},
    }, ensure_ascii=False, indent=2))
    print("Self-test passed: offline, no request was made.", file=sys.stderr)
    return 0


def main():
    parser = argparse.ArgumentParser(description="SSRF detection with a control comparison.")
    parser.add_argument("--url", help="Target URL, with `{payload}` where the value goes.")
    parser.add_argument("--payloads", help="Path to a file of payloads, one per line.")
    parser.add_argument("--self-test", action="store_true", help="Run an offline self-test")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())
    if not args.url:
        print(json.dumps({"tool": TOOL_NAME, "version": VERSION, "target": None,
                          "status": "not_checked",
                          "summary": "Not checked: no target URL was given.",
                          "findings": [],
                          "diagnostics": [{"check": "input",
                                           "message": "Target URL is required"}],
                          "results": {}}, indent=2))
        sys.exit(1)

    payloads = load_payloads(args.payloads) if args.payloads else list(CANDIDATES)
    if not payloads:
        logging.error("no payloads loaded")
        sys.exit(1)

    report = scan(args.url, payloads)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()
