# -*- coding: utf-8 -*-
"""Composing a HackerOne report, showing it, and only then sending it.

Submitting under the user's account speaks as them to a third party, so this
module never sends on its own. It is three steps and each one is separate:

  compose   build the report text and the exact API body, and write them to a
            file a person can read verbatim. Nothing leaves the machine.
  dry_run   print the request that would be sent - method, URL, headers without
            the secret, and the body byte for byte - so a wrong field is caught
            before it reaches HackerOne.
  send      one POST, one attempt, no retry. A duplicate report is worse than a
            failed one, so a failure comes back with the response body and the
            caller decides what happens next.

The approval is per report: nothing here keeps a standing permission, and a
caller that wants to send has to say so for that report.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

API_URL = "https://api.hackerone.com/v1/hackers/reports"
SEVERITIES = ("none", "low", "medium", "high", "critical")
MAX_TITLE = 200

# The API takes a numeric weakness id from HackerOne's own taxonomy. A title
# alone is not one, so a compose without an id says so instead of guessing.
WEAKNESS_HINT = (
    "weakness_id must be an id from HackerOne's weakness taxonomy "
    "(api.hackerone.com/v1/program_weaknesses is the customer API; the hacker API "
    "publishes the same ids in the report form). A class name is not an id."
)


class SubmitError(Exception):
    """A submission step that could not be completed, with the reason."""


def weaknesses(program: str, *, username: str, token: str,
               timeout: int = 25) -> List[Dict[str, Any]]:
    """The weakness ids this program's report form accepts, from the API."""
    import requests

    url = "https://api.hackerone.com/v1/hackers/programs/%s/weaknesses" % program
    out: List[Dict[str, Any]] = []
    seen_pages = 0
    while url and seen_pages < 20:
        seen_pages += 1
        try:
            response = requests.get(url, auth=(username, token), timeout=timeout,
                                    headers={"Accept": "application/json"})
        except Exception as exc:  # noqa: BLE001 - a failed read is a result, not a crash
            raise SubmitError("the weakness list could not be read: %s" % exc)
        if response.status_code >= 400:
            raise SubmitError("the weakness list answered %d: %s"
                              % (response.status_code, (response.text or "")[:200]))
        document = response.json() or {}
        for row in document.get("data") or []:
            attributes = row.get("attributes") or {}
            out.append({"id": row.get("id"), "name": attributes.get("name") or ""})
        # The list is paged; a name on a later page is still an id this program
        # accepts, so every page is read.
        url = ((document.get("links") or {}).get("next")) or None
    return out


def resolve_weakness(program: str, name: str, *, username: str, token: str) -> Optional[str]:
    """The id for a weakness name, from the program's own list, or None."""
    wanted = str(name or "").strip().lower()
    if not wanted:
        return None
    for row in weaknesses(program, username=username, token=token):
        if str(row["name"]).strip().lower() == wanted:
            return str(row["id"])
    return None


def _trim(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def report_text(report: Dict[str, Any]) -> str:
    """The report as a person reads it, before any JSON exists."""
    lines: List[str] = []
    lines.append("# %s" % _trim(report.get("title") or "Untitled", MAX_TITLE))
    lines.append("")
    lines.append("- Program: %s" % (report.get("program") or "not named"))
    lines.append("- Asset: %s" % (report.get("asset") or "not named"))
    lines.append("- Severity: %s" % (report.get("severity") or "not set"))
    lines.append("- Weakness: %s" % (report.get("weakness") or "not set"))
    if report.get("weakness_id"):
        lines.append("- Weakness id: %s" % report["weakness_id"])
    lines.append("")
    lines.append("## Summary")
    lines.append(str(report.get("summary") or "").strip() or "(none)")
    lines.append("")
    lines.append("## Steps to reproduce")
    for index, step in enumerate(report.get("steps") or [], start=1):
        lines.append("%d. %s" % (index, str(step).strip()))
    if not report.get("steps"):
        lines.append("(none)")
    lines.append("")
    lines.append("## Evidence")
    for item in report.get("evidence") or []:
        label = item.get("label") or item.get("kind") or "evidence"
        lines.append("### %s" % label)
        lines.append("```")
        lines.append(str(item.get("excerpt") or "").strip())
        lines.append("```")
        lines.append("")
    lines.append("## Impact")
    lines.append(str(report.get("impact") or "").strip() or "(none)")
    lines.append("")
    if report.get("remediation"):
        lines.append("## Remediation")
        lines.append(str(report["remediation"]).strip())
        lines.append("")
    validation = report.get("validation") or {}
    if validation:
        lines.append("## Validation")
        lines.append(
            "- State: %s" % (validation.get("state") or "unknown")
        )
        if validation.get("request"):
            lines.append("- Request re-issued: %s %s" % (
                validation["request"].get("method"), validation["request"].get("url")))
        if validation.get("status_code"):
            lines.append("- Response status: %s" % validation["status_code"])
        if validation.get("detail"):
            lines.append("- What it showed: %s" % validation["detail"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def problems(report: Dict[str, Any]) -> List[str]:
    """What is missing before this could be filed, in the order it matters."""
    out: List[str] = []
    if not report.get("program"):
        out.append("the program handle is not named")
    if not report.get("asset"):
        out.append("the asset is not named")
    if not report.get("title"):
        out.append("the title is empty")
    elif len(str(report["title"])) > MAX_TITLE:
        out.append("the title is longer than %d characters" % MAX_TITLE)
    severity = str(report.get("severity") or "").lower()
    if severity not in SEVERITIES:
        out.append("severity must be one of %s" % ", ".join(SEVERITIES))
    if not report.get("weakness_id"):
        out.append(WEAKNESS_HINT)
    if not str(report.get("summary") or "").strip():
        out.append("the summary is empty")
    if not report.get("steps"):
        out.append("there are no reproduction steps")
    validation = report.get("validation") or {}
    if validation.get("state") != "validated":
        out.append("the finding is not validated, so it is not submittable")
    return out


def payload(report: Dict[str, Any]) -> Dict[str, Any]:
    """The exact JSON body the API would receive."""
    attributes: Dict[str, Any] = {
        "team_handle": str(report.get("program") or "").strip(),
        "title": _trim(report.get("title"), MAX_TITLE),
        "vulnerability_information": report_text(report),
        "severity_rating": str(report.get("severity") or "").lower(),
    }
    if report.get("impact"):
        attributes["impact"] = str(report["impact"]).strip()
    if report.get("weakness_id"):
        attributes["weakness_id"] = report["weakness_id"]
    if report.get("structured_scope_id"):
        attributes["structured_scope_id"] = report["structured_scope_id"]
    return {"data": {"type": "report", "attributes": attributes}}


def dry_run(report: Dict[str, Any], *, username: str = "") -> Dict[str, Any]:
    """What would be sent, without sending it."""
    issues = problems(report)
    return {
        "would_send": "POST %s" % API_URL,
        "auth": "HTTP Basic, username %s and the token from the vault" % (username or "(not named)"),
        "content_type": "application/json",
        "ready": not issues,
        "problems": issues,
        "body": payload(report),
        "body_bytes": len(json.dumps(payload(report)).encode("utf-8")),
        "text": report_text(report),
    }


def compose(report: Dict[str, Any], *, username: str = "") -> Dict[str, Any]:
    """The report text, the body and the problems, as one document to show."""
    return {
        "report": dict(report),
        "text": report_text(report),
        "body": payload(report),
        "dry_run": dry_run(report, username=username),
        "problems": problems(report),
    }


def submission_refusal(report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Why this report may not be sent, when its run says so.

    A report composed from a run carries that run's class decision. Where the
    program excludes a class and the findings cannot be shown to be outside it,
    this is the last place before the network, so it refuses here rather than
    trusting the screen that composed the text.
    """
    decision = report.get("class_filter")
    if not isinstance(decision, dict):
        return None
    from . import class_filter

    findings = report.get("findings") or report.get("evidence") or []
    gate = class_filter.submission_gate(decision, findings)
    return None if gate.get("allowed") else gate


def send(report: Dict[str, Any], *, username: str, token: str,
         timeout: int = 30) -> Dict[str, Any]:
    """One POST, one attempt. The caller has already shown the text and said send.

    No retry: a failed submission that is retried blindly can create the same
    report twice, and a duplicate is worse than a failure. What came back is
    returned as it arrived, so the caller can read it and decide.
    """
    refusal = submission_refusal(report)
    if refusal:
        return {"sent": False, "status": 0, "refused": True,
                "reason": refusal["reason"], "blocked_classes": refusal["blocked"]}
    import requests

    issues = problems(report)
    if issues:
        return {"sent": False, "status": None, "problems": issues,
                "body": None, "error": "the report is not ready to send"}
    body = payload(report)
    try:
        response = requests.post(API_URL, auth=(username, token), timeout=timeout,
                                 headers={"Accept": "application/json",
                                          "Content-Type": "application/json"},
                                 json=body)
    except Exception as exc:  # noqa: BLE001 - a failed send is a result, not a crash
        return {"sent": False, "status": None, "problems": [], "body": None,
                "error": "%s: %s" % (type(exc).__name__, exc)}
    text = response.text or ""
    parsed: Any = None
    try:
        parsed = json.loads(text) if text.strip() else None
    except ValueError:
        parsed = None
    created = None
    if isinstance(parsed, dict):
        created = (parsed.get("data") or {}).get("id") if isinstance(parsed.get("data"), dict) else None
    return {
        "sent": 200 <= response.status_code < 300,
        "status": response.status_code,
        "problems": [],
        "created_id": created,
        "body": text[:4000],
        "parsed": parsed if isinstance(parsed, dict) else None,
        "attempts": 1,
    }


def main(argv: Optional[List[str]] = None) -> int:
    """compose | dry-run | send, one report at a time, from the command line.

    `send` refuses unless --confirm carries this report's exact title: the closest
    a command line gets to "this one, the one I just read".
    """
    import argparse
    import os
    import sys

    parser = argparse.ArgumentParser(description="Compose, dry-run or send one HackerOne report.")
    parser.add_argument("action", choices=("compose", "dry-run", "send"))
    parser.add_argument("--report", required=True, help="JSON file describing the finding")
    parser.add_argument("--out", help="where to write the composed report (compose only)")
    parser.add_argument("--username", default=os.environ.get("HACKERONE_USERNAME", ""))
    parser.add_argument("--confirm", help="send only: the exact title being submitted")
    args = parser.parse_args(argv)

    with open(args.report, "r", encoding="utf-8") as handle:
        report = json.load(handle)

    token = os.environ.get("HACKERONE_TOKEN", "")
    if report.get("weakness") and not report.get("weakness_id") and token:
        resolved = resolve_weakness(report.get("program") or "", report["weakness"],
                                    username=args.username, token=token)
        if resolved:
            report["weakness_id"] = resolved

    document = compose(report, username=args.username)
    if args.action == "compose":
        target = args.out or (args.report + ".composed.md")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(document["text"])
            handle.write("\n---\n\n")
            handle.write(json.dumps(document["body"], indent=2))
        print("written: %s" % target)
        for problem in document["problems"]:
            print("  problem: %s" % problem)
        return 0

    if args.action == "dry-run":
        print(json.dumps(document["dry_run"], indent=2))
        return 0

    if str(args.confirm or "") != str(report.get("title") or ""):
        print("refusing to send: --confirm must be the exact title of this report", file=sys.stderr)
        return 2
    if not token:
        print("HACKERONE_TOKEN is not set; nothing was sent.", file=sys.stderr)
        return 2
    result = send(report, username=args.username, token=token)
    print(json.dumps(result, indent=2))
    return 0 if result.get("sent") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
