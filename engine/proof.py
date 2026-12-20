# -*- coding: utf-8 -*-
"""Detection is a candidate. Impact is the finding.

A tool that fires gives you a pair: the request and the response that show the
condition. That proves *detection*. A report built on detection alone comes back
informative, so a candidate has to be taken one step further - the exploitation
request that shows the effect, and, where the effect is visual, a rendered proof
of it.

Two kinds of evidence, kept apart and both required:

  pair      the exchange the tool recorded: this is what proves the check fired
  impact    the exploitation exchange: this is what proves the effect

The policy ceiling is enforced here, in code, not in a note. A proof runs inside
the program's rules: the minimum effect that demonstrates it, no real data beyond
what the proof needs, no modification, no persistence, no escalation. If the only
way to demonstrate the effect would exceed those, the finding is `cannot_prove`
and is not exploited further. A finding that says cannot_prove is worth more than
one that quietly broke a program's rules to look convincing.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

PROVEN = "proven"
CANNOT_PROVE = "cannot_prove"
BLOCKED_BY_POLICY = "blocked_by_policy"
CANDIDATE = "candidate"

# The rules a proof may not cross. Each one is a thing a proof is tempted to do
# in order to look convincing, and each one is out of bounds regardless of how
# good the finding would look afterwards.
CEILING = {
    "read_only": "the proof reads; it does not create, edit or delete anything",
    "minimum_effect": "the smallest effect that demonstrates the condition, not the largest available",
    "no_bulk_data": "no real user data beyond what the proof itself needs to show",
    "no_persistence": "nothing is left behind: no account, no payload that stays, no scheduled change",
    "no_escalation": "the proof does not chain into a second system or a wider privilege",
}

# Effects that are visual and cannot be proven by a response body alone.
VISUAL_KINDS = ("reflected_xss", "stored_xss", "dom_xss", "open_redirect")


# Only these states may be counted as a finding anywhere - a summary, a matrix, a
# number that leaves the repo. `cannot_prove` is a recorded outcome, not a
# finding, and the difference has to survive the counting.
COUNTABLE = (PROVEN,)


def countable(state: str) -> bool:
    """Whether a proof state may be counted as a finding."""
    return (state or "").lower() in COUNTABLE


def needs_render(kind: str) -> bool:
    """Whether this kind of effect has to be shown, not described."""
    return (kind or "").lower() in VISUAL_KINDS


def policy_check(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Whether a planned exploitation step stays inside the ceiling.

    `plan` names what the step would do: {"writes": bool, "deletes": bool,
    "creates_persistent": bool, "bulk_data": bool, "escalates": bool,
    "reads": bool}. Anything not stated is treated as not permitted, so a plan
    that forgets to say it is read-only does not get the benefit of the doubt.
    """
    refusals = []
    if plan.get("writes") or plan.get("deletes"):
        refusals.append(CEILING["read_only"])
    if plan.get("creates_persistent"):
        refusals.append(CEILING["no_persistence"])
    if plan.get("bulk_data"):
        refusals.append(CEILING["no_bulk_data"])
    if plan.get("escalates"):
        refusals.append(CEILING["no_escalation"])
    if refusals:
        return {"allowed": False, "state": BLOCKED_BY_POLICY,
                "reason": "; ".join(refusals)}
    return {"allowed": True, "state": CANDIDATE, "reason": "inside the ceiling"}


def judge(
    *,
    kind: str,
    pair: Optional[Dict[str, Any]],
    impact: Optional[Dict[str, Any]] = None,
    rendered: Optional[str] = None,
    plan: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The proof verdict for one candidate finding.

    `pair` is the detection exchange, `impact` the exploitation exchange,
    `rendered` the path of a screenshot when the effect is visual.
    """
    if not pair:
        return {"state": CANNOT_PROVE, "reason": "no detection pair: nothing to exploit from"}
    if plan is not None:
        decision = policy_check(plan)
        if not decision["allowed"]:
            return {"state": BLOCKED_BY_POLICY, "reason": decision["reason"],
                    "pair": pair, "impact": impact, "rendered": rendered}
    if not impact:
        return {"state": CANNOT_PROVE,
                "reason": "detection only: the effect has not been shown",
                "pair": pair, "impact": None, "rendered": None}
    if needs_render(kind) and not rendered:
        return {"state": CANNOT_PROVE,
                "reason": "the effect is visual and no rendered proof was taken",
                "pair": pair, "impact": impact, "rendered": None}
    return {"state": PROVEN, "reason": "the effect was shown and recorded",
            "pair": pair, "impact": impact, "rendered": rendered}
