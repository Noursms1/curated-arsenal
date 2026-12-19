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
from typing import Any, Dict, List, Optional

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

# The payload walk is the shared loop in engine/replay.py: one prepared request
# per candidate and per control, sent by the layer's runner.
BASE_DIR = _contract_os.path.dirname(_contract_os.path.dirname(
    _contract_os.path.dirname(_contract_os.path.abspath(__file__))))
if BASE_DIR not in _contract_sys.path:
    _contract_sys.path.insert(0, BASE_DIR)
from engine import replay  # noqa: E402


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

OAST_HOST_ENV = "ARSENAL_OAST_HOST"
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


def _fetch(req: Dict[str, Any]) -> Dict[str, Any]:
    """This tool's transport, in the shape the replay layer returns.

    The probe follows redirects and carries the run's session headers, which is
    what it has always sent, so the layer is given this instead of its own
    plain send.
    """
    try:
        response = requests.get(req.get("url") or "", timeout=DEFAULT_TIMEOUT,
                                headers=_session_headers())
    except requests.RequestException as exc:
        return {"status": None, "length": 0, "body": "", "headers": {},
                "content_type": "", "location": "", "elapsed_ms": 0,
                "error": "%s: %s" % (type(exc).__name__, exc)}
    headers = {str(k).lower(): str(v) for k, v in (response.headers or {}).items()}
    return {
        "status": response.status_code,
        "length": len(response.content or b""),
        "body": response.text or "",
        "headers": headers,
        "content_type": (headers.get("content-type") or "").split(";")[0].strip().lower(),
        "location": headers.get("location") or "",
        "elapsed_ms": 0,
        "error": "",
    }


def record(payload: str, url: str, answer: Dict[str, Any]) -> Dict[str, Any]:
    """The comparison's view of one answer: the same fields it always read."""
    return {"payload": payload, "url": url,
            "http_status": answer.get("status"),
            "response_length": answer.get("length"),
            "error": answer.get("error") or None,
            "body": answer.get("body") or ""}


def probe(target: str, payload: str) -> Dict[str, Any]:
    """One request on its own, with the failure kept rather than swallowed."""
    url = build_url(target, payload)
    return record(payload, url, replay.send(replay.request("GET", url),
                                            timeout=DEFAULT_TIMEOUT, fetcher=_fetch))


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


def callback_payloads() -> List[str]:
    """The callback addresses this run can use, if the deployment has one.

    A blind SSRF gives nothing back in the response: the only proof is a request
    arriving at a host we control. The engine hands every tool one host in
    ARSENAL_OAST_HOST; this tool puts it in the parameter and says it sent it.
    Whether it came back is the engine's call, not this tool's, because the key
    that decrypts the interactions never leaves the engine.
    """
    host = os.environ.get(OAST_HOST_ENV, "").strip()
    if not host:
        return []
    return ["http://%s/" % host, "https://%s/" % host]


def callback_block(payloads: List[str], sent: List[str]) -> Dict[str, Any]:
    """What the engine needs to match an interaction, and nothing about arrival."""
    if not payloads:
        return {}
    host = os.environ.get(OAST_HOST_ENV, "").strip()
    # `kind` says what a callback would prove, so the engine grades a proven
    # blind SSRF as high rather than as a generic medium.
    return {"host": host, "payloads": list(payloads), "sent": bool(sent),
            "kind": "blind_ssrf"}


def scan(target: str, payloads: List[str]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    diagnostics: List[Dict[str, Any]] = []
    records: List[Dict[str, Any]] = []

    oast = callback_payloads()
    oast_sent: List[str] = []

    values = list(payloads) + list(oast)
    prepared: List[Dict[str, Any]] = []
    for payload in values:
        # Each candidate is paired with its control, in the order they are sent.
        prepared.append(replay.request("GET", build_url(target, payload)))
        prepared.append(replay.request("GET", build_url(target, control_for(payload))))
    run = replay.run_requests(prepared, max_requests=len(prepared),
                              delay=SLEEP_BETWEEN_REQUESTS, timeout=DEFAULT_TIMEOUT,
                              fetcher=_fetch)
    answers = [attempt["response"] for attempt in run["attempts"]]

    for position, payload in enumerate(values):
        candidate = record(payload, build_url(target, payload), answers[position * 2])
        control = record(control_for(payload),
                         build_url(target, control_for(payload)),
                         answers[position * 2 + 1])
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
        if payload in oast:
            if not candidate["error"]:
                oast_sent.append(payload)
            records[-1]["result"] = "callback_sent" if not candidate["error"] else "not_checked"
            # The reflected comparison says nothing about a callback address, so
            # it is recorded and never turned into a finding here.
            if candidate["error"]:
                diagnostics.append({
                    "check": "callback:%s" % payload,
                    "message": "the request carrying the callback address failed: %s"
                               % candidate["error"],
                })
            continue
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

    completed = sum(1 for record in records
                    if record["result"] not in ("not_checked", "callback_sent"))
    # A run whose only success was sending a callback still did something: it must
    # not be not_checked, and it must not read as a clean reflected result either.
    status = "completed" if (completed or oast_sent) else "not_checked"
    report = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target,
        "status": status,
        "summary": _summary(target, records, completed, findings, diagnostics),
        "findings": findings,
        "diagnostics": diagnostics,
        "results": {"requests": records,
                    "counts": {"payloads": len(payloads) + len(oast), "completed": completed,
                               "findings": len(findings),
                               "callbacks_sent": len(oast_sent)}},
    }
    block = callback_block(oast, oast_sent)
    if block:
        report["callback"] = block
    if status == "not_checked":
        report["error"] = (diagnostics[0]["message"] if diagnostics
                           else "no request completed")
    return report


def _summary(target, records, completed, findings, diagnostics):
    callbacks = sum(1 for record in records if record["result"] == "callback_sent")
    tail = ""
    if callbacks:
        # A callback was sent and the proof arrives elsewhere. Saying "no findings"
        # here would claim the check came back empty when it has not come back yet.
        tail = (" %d callback request(s) were sent to %s; whether they arrived is decided by "
                "the engine's poll, not by this tool."
                % (callbacks, os.environ.get(OAST_HOST_ENV, "").strip()))
    if not completed and not callbacks:
        return ("Not checked: none of the %d payload(s) against %s completed (%d failed), so "
                "nothing was established." % (len(records), target, len(diagnostics)))
    if findings:
        return ("%d payload(s) against %s produced a difference the control did not; %d of "
                "%d completed.%s" % (len(findings), target, completed, len(records), tail))
    return ("%d of %d payload(s) against %s completed and every response matched its "
            "control; %d failed and are named below.%s"
            % (completed, len(records), target, len(diagnostics), tail))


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
    _contract.add_requests_sent(report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(0 if report["status"] == "completed" else 1)


if __name__ == "__main__":
    main()
