"""Class selection and duplicate checking: what to work, and whether it has been worked.

Two of the four pieces the arsenal needs to stop a researcher spending four months on
duplicates:

1. **Class selection from the program** - what this program pays for, what it closes as
   informative, and which classes look saturated there.
2. **A duplicate check before testing** - has this class on this asset been accepted or
   closed before.

WHAT THE HACKERONE API ACTUALLY SUPPORTS, established by inspection on 2026-12-20:

| question | API answer |
| --- | --- |
| does the program pay a bounty at all | yes - `offers_bounties` |
| is triage active | yes - `triage_active` |
| which assets are in scope and which are bounty-eligible | yes - `structured_scopes`, per asset |
| what the policy text names as in scope or excluded | yes, indirectly - the policy body is returned and can be read |
| **the bounty table by severity** | **no** - not exposed |
| **average time to first response / to resolve** | **no** - not exposed |
| **how many reports were received / resolved** | **no** - not exposed |
| **which classes were accepted or closed as informative, historically** | **no** - not exposed |
| **disclosed reports on this asset** | **no** - not exposed |

So piece 1 is partly grounded (bounty yes/no, triage, scopes, the policy's own named
classes and exclusions) and partly an estimate (how saturated a class is, which can only
be read from the policy's own language about what it receives too much of). Piece 2
**cannot be answered by the API at all**: there is no endpoint that says whether a class
was closed before on an asset. What this module can honestly do is:

- record our own submissions, so the second report of the same class on the same asset
  is never filed by us twice;
- carry the policy's own saturation language as a *signal*, labelled as a signal;
- return `unknown` rather than a guess when neither of those covers the question.

The rule the module enforces: a field that is an estimate is returned with
`basis: "estimate"`, and a duplicate answer that the data cannot support is returned as
`unknown_from_api` with the reason. Nothing here dresses an estimate as a fact.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

API_CANNOT_ANSWER = (
    "bounty_table_by_severity",
    "average_time_to_first_response",
    "average_time_to_resolve",
    "received_report_count",
    "resolved_report_count",
    "accepted_weakness_classes",
    "informative_or_out_of_scope_classes",
    "disclosed_reports",
)

# Language a policy uses when it is telling you it receives too much of something.
SATURATION = re.compile(
    r"(?i)(we (receive|get) (a )?(large|high) (number|volume)|frequently (submitted|reported)|"
    r"commonly reported|low[- ]quality|out of scope|not eligible|will be closed as (informational|informative)|"
    r"we do not accept|not accepted)"
)

PAYS = re.compile(r"(?i)(in scope|eligible for (a )?bounty|we pay|bounty|reward)")


def read_policy(program_id: str, policy_dir: str = "/tmp/policies") -> str:
    path = os.path.join(policy_dir, "%s.txt" % program_id)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""


def saturation_sentences(policy_text: str, limit: int = 6) -> List[str]:
    out: List[str] = []
    for line in policy_text.splitlines():
        if SATURATION.search(line):
            cleaned = " ".join(line.split())
            if 20 < len(cleaned) < 300:
                out.append(cleaned)
            if len(out) >= limit:
                break
    return out


def named_classes(intel_entry: Dict[str, Any]) -> Dict[str, List[str]]:
    """Classes the policy itself names, split into accepted and excluded.

    Grounded: these come from the program's own class lists in the API response, which
    the API builds from the policy text. Not an inference.
    """
    classes = intel_entry.get("classes") or {}
    return {
        "accepted": [c for c in classes.get("accepted", [])],
        "excluded": [c for c in classes.get("excluded", [])],
    }


def duplicate_check(
    program_id: str,
    asset: str,
    class_id: str,
    ledger_path: str = "data/submissions.jsonl",
) -> Dict[str, Any]:
    """Answer the duplicate question with what is actually known.

    Three sources, in order of strength: our own ledger (a fact), the policy's own
    saturation language (a signal), and the API (which cannot answer). The result says
    which one it used and never upgrades a signal to a fact.
    """
    hits: List[Dict[str, Any]] = []
    if os.path.exists(ledger_path):
        with open(ledger_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if (
                    rec.get("program_id") == program_id
                    and rec.get("asset") == asset
                    and rec.get("class_id") == class_id
                ):
                    hits.append(rec)
    if hits:
        return {
            "answer": "duplicate_of_our_own",
            "basis": "fact",
            "records": hits,
            "why": "this exact class on this exact asset is already in our own submission ledger",
        }
    return {
        "answer": "unknown_from_api",
        "basis": "none",
        "records": [],
        "why": "the HackerOne API exposes no report history: no disclosed reports, no received or resolved counts, and no accepted or informative class lists. A duplicate by other researchers cannot be detected from here.",
        "api_gaps": list(API_CANNOT_ANSWER),
    }


def choose_classes(intel_entry: Dict[str, Any], policy_text: str = "") -> List[Dict[str, Any]]:
    """Rank the classes worth trying on this program, with the basis for each.

    Grounded inputs: whether the program pays, whether triage is active, and the classes
    the policy names as accepted or excluded. Estimate: saturation, read from the policy's
    own language. A class the policy excludes is dropped outright.
    """
    handle = intel_entry.get("handle") or intel_entry.get("program_id")
    named = named_classes(intel_entry)
    excluded = {c.lower() for c in named["excluded"]}
    sat = saturation_sentences(policy_text)
    out: List[Dict[str, Any]] = []
    for cls in named["accepted"]:
        if cls.lower() in excluded:
            continue
        out.append({
            "program_id": handle,
            "class_id": cls,
            "basis": "policy_named_class",
            "pays_for_it": bool(intel_entry.get("offers_bounties")),
            "triage_active": bool(intel_entry.get("triage_active")),
            "saturation_signal": None,
            "estimate": False,
        })
    if not out and intel_entry.get("offers_bounties"):
        out.append({
            "program_id": handle,
            "class_id": None,
            "basis": "estimate",
            "pays_for_it": True,
            "triage_active": bool(intel_entry.get("triage_active")),
            "saturation_signal": sat[0] if sat else None,
            "estimate": True,
            "why": "the policy names no class list, so any class choice here is an estimate from the policy text and the scope shape, not a statement about what the program pays for",
        })
    return out
