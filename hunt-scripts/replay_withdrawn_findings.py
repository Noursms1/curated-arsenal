#!/usr/bin/env python3
"""The three withdrawn findings, re-run through the validation gate.

Problem: three findings were raised on live hosts and later withdrawn, and none of
their case records carries a validation state - the gate existed and had never
touched a real finding. Re-running them is the first test of it: if the gate passes
any of the three, the gate is the problem and not the place it is called from. The
open-redirect one was withdrawn because its payload matched as a substring of a
same-host `Location`; the two SQLi ones on developer.playcanvas.com and
kit.snapchat.com were withdrawn because the page ignored the parameter.

Input: the three case records under `cases/`, read for the one attempt each marks
`kind: finding` with a `superseded` note; `config/program_profiles.json` through the
engine, for each case's program. The request is REBUILT from the case record - the
recorded target with the payload the record names - because the tool's own request
log is not in the tree. Every line says that it was rebuilt, and nothing is
presented as the wire.

Output: one line per finding - program, class, state, reason, the request that went
out and the status that answered - then the gate's own summary counts. `--dry-run`
prints what would be sent and sends nothing. Exit 0 when all three came out with a
state, 2 when a case could not be read or a payload could not be established, which
is not a pass.

Date: 2026-12-23

Evidence: run 2026-12-23 00:34, 00:35 and 01:10 UTC against help.sketchfab.com, developer.playcanvas.com and kit.snapchat.com, no host outside those three touched. Before the posture rule: 3 findings entered, 0 validated, 3 not_validated, 3 requests. After it, by default: 3 entered, 0 judged, 3 could_not_validate (posture_unknown), 0 requests, because neither snapchat nor epicgames has a posture that was read. With the operator's explicit override recorded: 3 judged, 0 validated, 1 not_validated (the redirect: 'the Location names help.sketchfab.com, the same host the request went to: the payload was carried in the query and the browser went nowhere'), 2 could_not_validate (no_comparable_evidence: a boolean-differential names no value to compare), 1 request used.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import findings as findings_model  # noqa: E402
from engine import redirects, validation  # noqa: E402

CASES = (
    "cases/help.sketchfab.com.json",
    "cases/developer.playcanvas.com.json",
    "cases/kit.snapchat.com.json",
)


def _withdrawn(case: Dict[str, Any]) -> Tuple[str, Optional[Dict[str, Any]]]:
    """The attempt this record marks as a finding that was later withdrawn."""
    for name, question in (case.get("questions") or {}).items():
        for attempt in question.get("attempts") or []:
            if attempt.get("kind") == "finding" and attempt.get("superseded"):
                return str(question.get("name") or name), attempt
    return "", None


def _payload(question: str, attempt: Dict[str, Any]) -> Tuple[str, str]:
    """The value the tool sent, from the record's own words, and where it came from."""
    detail = str(attempt.get("detail") or "")
    note = str(attempt.get("superseded") or "")
    if "redirect" in question or "redirect" in detail.lower():
        start, end = detail.find("("), detail.find(")")
        if 0 <= start < end:
            return detail[start + 1:end].strip(), "the value in the finding's own detail"
        return "", ""
    if "injection" in question:
        if "trailing quote" in note:
            return "'", "the trailing quote the withdrawal note names"
        return "", ""
    return "", ""


def _request_line(url: str) -> str:
    """The request in the shape the gate re-issues, as the tools record it."""
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    return "GET %s HTTP/1.1\nHost: %s\n\n" % (path, parts.netloc)


def _test_url(question: str, attempt: Dict[str, Any], payload: str) -> str:
    """The URL that carried the payload, rebuilt from the recorded target."""
    target = str(attempt.get("target") or "").strip()
    if not target:
        return ""
    if "redirect" in question or "redirect" in str(attempt.get("detail") or "").lower():
        # The tool replaces the destination parameter's value with the payload.
        parts = urlsplit(target)
        names = [pair.split("=", 1)[0] for pair in parts.query.split("&") if pair]
        if not names:
            return ""
        return redirects.with_param(target, names[0], payload)
    # The injection tool appends the payload to the value that is already there.
    return target + payload


def _finding(case_path: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """One finding in the engine's shape, rebuilt from its case record."""
    with open(os.path.join(ROOT, case_path), encoding="utf-8") as handle:
        case = json.load(handle)
    question, attempt = _withdrawn(case)
    if attempt is None:
        return None, "%s holds no withdrawn finding" % case_path
    payload, source = _payload(question, attempt)
    if not payload:
        return None, "%s names no payload this script can establish" % case_path
    url = _test_url(question, attempt, payload)
    if not url:
        return None, "%s holds no target to rebuild the request from" % case_path
    # The kind the tool itself writes, so the gate sees the class it will see live.
    kind = "open_redirect_bypass" if "redirect" in question else "sql_injection"
    detail = str(attempt.get("detail") or "").split(" (superseded")[0]
    if kind == "sql_injection":
        # The finding's own detail line, in the shape the tool writes it.
        detail = "boolean-based: parameter %s" % str(attempt.get("target") or "").split("=")[-1].split("&")[0]
    finding = findings_model.make_finding(
        title=detail or question,
        target=url,
        tool={"id": str(attempt.get("tool") or ""), "version": ""},
        severity="high" if kind == "sql_injection" else "medium",
        confidence="firm",
        checked="rebuilt from %s: %s" % (case_path, source),
        why_it_matters="withdrawn after it was raised on a live host",
        evidence_items=[findings_model.evidence("request", "the payload request",
                                                _request_line(url))],
        kind=kind,
        detail=detail,
        last_seen=str(attempt.get("at") or ""),
    )
    finding["program"] = str(case.get("program") or "")
    return finding, ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true",
                        help="print what would be sent and send nothing")
    parser.add_argument("--allow-unstated-posture", action="store_true",
                        help="the operator's explicit consent to re-issue where the "
                             "program's posture was never read; recorded as an override")
    parser.add_argument("--rate", type=float, default=validation.DEFAULT_RATE_SECONDS)
    parser.add_argument("--max-requests", type=int, default=len(CASES))
    args = parser.parse_args()

    rebuilt: List[Dict[str, Any]] = []
    for case_path in CASES:
        finding, problem = _finding(case_path)
        if finding is None:
            print("could not rebuild %s: %s" % (case_path, problem), file=sys.stderr)
            return 2
        rebuilt.append(finding)

    if args.dry_run:
        for finding in rebuilt:
            print("%-28s %-14s %s" % (finding["program"], finding["finding_kind"],
                                      finding["target"]))
        print("%d finding(s) rebuilt from the case records; nothing was sent."
              % len(rebuilt))
        return 0

    results, summary = validation.validate_findings(
        rebuilt,
        policy=None,
        rate_seconds=args.rate,
        max_requests=args.max_requests,
        allow_unstated=args.allow_unstated_posture,
    )
    for finding in results:
        state = finding.get("validation") or {}
        request = state.get("request") or {}
        print("%-12s %-14s %-18s %-20s %s -> %s" % (
            finding.get("program"), finding.get("finding_kind"),
            state.get("state"), state.get("reason") or "-",
            request.get("url") or "-", state.get("status_code") or "-"))
        print("             %s" % (state.get("detail") or ""))
    print()
    print(validation.summary_line(summary))
    print("policy posture: %s (%s)" % (summary.get("policy_status"),
                                       summary.get("policy_message") or "no rule text"))
    print("requests used: %d of %d" % (summary.get("requests_used"), summary.get("max_requests")))
    if summary.get("posture_override"):
        print("posture override: taken by the operator, not read from a program")
    return 0 if summary.get("total") == len(rebuilt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
