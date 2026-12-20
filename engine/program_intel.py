"""Program intelligence from the platform's own data, and the gaps it leaves.

The API exposes what a program *is*: whether it pays, whether triage is active,
how old it is, whether a signal requirement stands in front of a submission,
whether credentials are available, and the policy text. It does not expose what a
program *pays for*: no bounty table by severity, no response-time averages, no
resolved-report counts, no accepted or informative weakness classes, no disclosed
reports.

That gap is recorded rather than papered over: `NOT_EXPOSED` is part of the output,
because knowing where we are blind is worth as much as the numbers we have. Nothing
here guesses a payout, and no score is presented as money.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

NOT_EXPOSED = (
    "bounty_table_by_severity",
    "average_time_to_first_response",
    "average_time_to_resolve",
    "resolved_report_count",
    "received_report_count",
    "accepted_weakness_classes",
    "informative_or_out_of_scope_classes",
    "disclosed_reports",
)

# Classes a program can name in its policy. Kept as plain phrases so the match is
# readable in the record rather than buried in a regex.
NAMED_CLASSES = (
    "remote code execution", "rce", "sql injection", "ssrf", "server-side request forgery",
    "cross-site scripting", "xss", "csrf", "authentication", "authorization", "session",
    "horizontal privilege escalation", "privilege escalation", "idor",
    "insecure direct object reference", "information disclosure", "data exposure",
    "open redirect", "subdomain takeover", "business logic", "race condition",
    "deserialization", "xxe", "path traversal", "command injection", "api",
)

FOCUS_MARKERS = ("focus", "we are particularly interested", "priority", "out of scope",
                 "excluded", "we do not accept", "not eligible")


def _sentences(text: str) -> List[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text or "") if s.strip()]


def named_classes(policy_text: str) -> Dict[str, List[str]]:
    """What a policy names as in scope, and what it names as excluded.

    A sentence that sits under an exclusion marker is read as excluded; everything
    else that names a class is read as accepted-or-focused. The record keeps the
    sentence so a reader can disagree with the classification.
    """
    accepted: List[str] = []
    excluded: List[str] = []
    for sentence in _sentences(policy_text):
        low = sentence.lower()
        hits = [name for name in NAMED_CLASSES if name in low]
        if not hits:
            continue
        is_excluded = any(marker in low for marker in ("out of scope", "excluded", "not eligible",
                                                       "we do not accept", "not accepted",
                                                       "won't accept", "will not accept"))
        for name in hits:
            (excluded if is_excluded else accepted).append(name)
    return {"accepted": sorted(set(accepted)), "excluded": sorted(set(excluded))}


def intel(program: Dict[str, Any], *, scope_assets: Optional[Iterable[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """One program's intelligence record, with the gaps named."""
    attributes = (program or {}).get("attributes") or program or {}
    policy = attributes.get("policy") or ""
    eligibility = attributes.get("submission_eligibility") or {}
    requirements = attributes.get("submission_requirements") or {}
    assets = list(scope_assets or [])
    source = [a for a in assets if (a.get("type") or "").upper() == "SOURCE_CODE"]
    record = {
        "handle": attributes.get("handle"),
        "name": attributes.get("name"),
        "currency": attributes.get("currency"),
        "offers_bounties": bool(attributes.get("offers_bounties")),
        "triage_active": bool(attributes.get("triage_active")),
        "submission_state": attributes.get("submission_state"),
        "started_accepting_at": attributes.get("started_accepting_at"),
        "signal_requirement": requirements.get("signal_requirement"),
        "subject_to_signal_requirement": eligibility.get("subject_to_signal_requirement"),
        "remaining_trial_reports": eligibility.get("remaining_trial_reports"),
        "credentials_available": attributes.get("credentials_available"),
        "asset_counts": _asset_counts(assets),
        "source_code_assets": [a.get("asset") for a in source],
        "classes": named_classes(policy),
        "not_exposed": list(NOT_EXPOSED),
    }
    record["expected_value"] = expected_value(record)
    return record


def _asset_counts(assets: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for asset in assets:
        kind = (asset.get("type") or "UNKNOWN").upper()
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def expected_value(record: Dict[str, Any]) -> Dict[str, Any]:
    """A score from what the API exposes, with every component named.

    This is not money and it is not a payout estimate: the bounty table is not
    exposed, so no dollar figure can be derived. It ranks programs by how much of
    what they pay for we could actually reach.
    """
    reasons: List[str] = []
    score = 0.0
    if record.get("offers_bounties"):
        score += 2.0
        reasons.append("pays a bounty (+2)")
    if record.get("triage_active"):
        score += 1.0
        reasons.append("triage is active (+1)")
    if record.get("subject_to_signal_requirement") is False:
        score += 1.0
        reasons.append("no signal requirement in front of a submission (+1)")
    elif record.get("subject_to_signal_requirement") is True:
        score -= 1.0
        reasons.append("signal requirement stands in front of a submission (-1)")
    trials = record.get("remaining_trial_reports")
    if isinstance(trials, int) and trials <= 0:
        score -= 1.0
        reasons.append("no trial reports left (-1)")
    if record.get("credentials_available"):
        score += 1.5
        reasons.append("the program provides credentials (+1.5)")
    if record.get("source_code_assets"):
        score += 1.5
        reasons.append("%d source-code asset(s) in scope (+1.5)" % len(record["source_code_assets"]))
    counts = record.get("asset_counts") or {}
    breadth = counts.get("URL", 0) + counts.get("WILDCARD", 0)
    if breadth >= 50:
        score += 1.0
        reasons.append("%d web assets in scope (+1)" % breadth)
    accepted = (record.get("classes") or {}).get("accepted") or []
    if accepted:
        score += min(len(accepted), 6) * 0.25
        reasons.append("%d named class(es) the policy speaks to (+%.2f)" % (len(accepted), min(len(accepted), 6) * 0.25))
    return {"score": round(score, 2), "reasons": reasons,
            "is_money": False,
            "note": "a reach score from exposed fields; the bounty table is not exposed, so this is not a payout estimate"}


def rank(records: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(records, key=lambda r: (-(r.get("expected_value") or {}).get("score", 0), str(r.get("handle"))))


def class_to_run(record: Dict[str, Any]) -> Dict[str, str]:
    """Which class is worth running here, and why, from what the policy names."""
    accepted = (record.get("classes") or {}).get("accepted") or []
    counts = record.get("asset_counts") or {}
    if record.get("source_code_assets") and any(c in accepted for c in ("remote code execution", "rce", "deserialization", "sql injection")):
        return {"class": "source_review",
                "why": "the program lists source-code assets and names an injection or memory class; code-level evidence is the strongest form here"}
    if record.get("credentials_available"):
        return {"class": "authorization_two_account",
                "why": "the program provides credentials, so an owner/second-account/anonymous comparison is possible without a signup"}
    for candidate in ("horizontal privilege escalation", "idor", "authorization", "session"):
        if candidate in accepted:
            return {"class": "authorization_two_account",
                    "why": "the policy names %s, which is what the two-account check measures" % candidate}
    if counts.get("WILDCARD", 0) > 0:
        return {"class": "subdomain_takeover",
                "why": "wildcard assets are in scope, which is where a dangling CNAME would live"}
    return {"class": "cors_misconfiguration",
            "why": "the default when nothing narrower is named: cheap to run and cheap to read"}
