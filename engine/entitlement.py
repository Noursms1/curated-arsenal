# -*- coding: utf-8 -*-
"""What the subscription sells, and what stays outside it.

The defect this exists to stop: a product that charges for a service without
ever saying what the service is. Then the price is attached to the whole app,
a caller cannot tell what they are buying, and the one thing that should be
free - the refusal - ends up behind the same wall as everything else.

So the line is written down here, once, as a closed set:

  sold   the policy and authorisation service. Reading a program's own rules for
         the target before a run, checking the target against the program's
         stored scope, and keeping the record of what the run was worth are the
         work a subscription pays for.
  free   what the catalogue could not determine, with the record of each
         refusal. `/refusals` has no key, no login and no account, and the
         sentence is in this module so a later change has to argue with a test
         rather than quietly move the page behind a plan.

Nothing here charges anybody. This build has no payment processor, so a plan
that is a subscription is a fact about the plan, not proof that money moved.
What the module answers is the question that has to be settled before any of
that matters: for this capability, on this plan, is the caller entitled.

The line is drawn from the plan record and never from the plan's name. A plan
id on its own does not say whether it is a subscription, so a caller that hands
one over is refused rather than assumed to be on the paid layer - the same rule
the gate applies to a policy that never mentions tooling.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

SOLD = "sold"
FREE = "free"

SIDES = (SOLD, FREE)

# The catalogue of what the product does, and which side of the line it is on.
# A capability that is not in this tuple does not exist for the money model:
# an unknown name is refused rather than granted, because a default here would
# be the permissive one.
CAPABILITIES = (
    {
        "id": "policy_card",
        "side": SOLD,
        "sentence": "reading the program's own rules for the target before a run",
    },
    {
        "id": "scope_gate",
        "side": SOLD,
        "sentence": "checking the target against the program's stored scope",
    },
    {
        "id": "run_record",
        "side": SOLD,
        "sentence": "the record of each run, with the verdict that says what it was worth",
    },
    {
        "id": "settlement_record",
        "side": SOLD,
        "sentence": "the record of what a confirmed finding settles for, and on what terms",
    },
    {
        "id": "ai_assistance_record",
        "side": SOLD,
        "sentence": ("recording when and how AI was used on a run, with the researcher's "
                     "attestation that the finding was directly discovered, tested and "
                     "understood"),
    },
    {
        "id": "team_profiles",
        "side": SOLD,
        "sentence": "profiles for a team working the same program",
    },
    {
        "id": "agent_wiring",
        "side": SOLD,
        "sentence": "the wiring that lets an agent drive the catalogue",
    },
    {
        "id": "refusals_page",
        "side": FREE,
        "sentence": "what the catalogue could not determine, with the record of each refusal",
    },
    {
        "id": "access_request",
        "side": FREE,
        "sentence": "asking for access, before there is a key to present",
    },
)

# Why a capability was granted or refused. A closed set, so a refusal a caller
# cannot look up cannot happen.
REASONS = (
    "subscription",
    "outside_the_paid_layer",
    "no_subscription",
    "plan_unknown",
    "capability_unknown",
)


class CapabilityUnknown(ValueError):
    """A capability name this build does not know."""


def catalogue() -> List[Dict[str, Any]]:
    """Every capability, with its side of the line, as records rather than tuples."""
    return [dict(item) for item in CAPABILITIES]


def capability(name: Any) -> Optional[Dict[str, Any]]:
    """One capability, or None when this build does not know the name."""
    wanted = str(name or "").strip()
    for item in CAPABILITIES:
        if item["id"] == wanted:
            return dict(item)
    return None


def ids(side: Optional[str] = None) -> List[str]:
    """The capability ids, on one side of the line or on both."""
    return [item["id"] for item in CAPABILITIES
            if side is None or item["side"] == side]


def sold() -> List[Dict[str, Any]]:
    return [dict(item) for item in CAPABILITIES if item["side"] == SOLD]


def free() -> List[Dict[str, Any]]:
    return [dict(item) for item in CAPABILITIES if item["side"] == FREE]


def _plan_subscribes(plan: Any) -> Optional[bool]:
    """Whether this plan is a subscription, or None when it cannot be read.

    A record is the only thing that answers it. `{"id": "pro"}` without the flag
    is not a subscription and is not a free plan either: it is a record that
    does not say, and saying nothing is not saying no.
    """
    if not isinstance(plan, dict):
        return None
    flag = plan.get("subscription")
    if isinstance(flag, bool):
        return flag
    return None


def _plan_label(plan: Any) -> str:
    if isinstance(plan, dict):
        return str(plan.get("id") or plan.get("label") or "").strip()
    return ""


def granted(name: Any, plan: Any) -> Dict[str, Any]:
    """Whether this plan entitles a caller to this capability, and why.

    Free capabilities are granted to everyone, including a caller with no plan
    record at all: the refusals page is outside the paid layer by design, and a
    product that made its own refusal page depend on a paid record would be
    selling the thing it says is free.
    """
    item = capability(name)
    label = _plan_label(plan)

    if item is None:
        return {
            "capability": str(name or ""),
            "plan": label,
            "side": None,
            "granted": False,
            "reason": "capability_unknown",
            "sentence": ("Refused: %r is not a capability this build knows, so it is "
                         "not granted." % (name,)),
        }

    if item["side"] == FREE:
        return {
            "capability": item["id"],
            "plan": label,
            "side": FREE,
            "granted": True,
            "reason": "outside_the_paid_layer",
            "sentence": ("Granted: %s is outside the paid layer, so it does not depend "
                         "on a subscription." % item["sentence"]),
        }

    subscribes = _plan_subscribes(plan)
    if subscribes is None:
        return {
            "capability": item["id"],
            "plan": label,
            "side": SOLD,
            "granted": False,
            "reason": "plan_unknown",
            "sentence": ("Refused: the plan record does not say whether it is a "
                         "subscription, and a plan id on its own is not an answer."),
        }

    if not subscribes:
        return {
            "capability": item["id"],
            "plan": label,
            "side": SOLD,
            "granted": False,
            "reason": "no_subscription",
            "sentence": ("Refused: %s is what a subscription sells, and this plan is not "
                         "one." % item["sentence"]),
        }

    return {
        "capability": item["id"],
        "plan": label,
        "side": SOLD,
        "granted": True,
        "reason": "subscription",
        "sentence": "Granted: %s is covered by this subscription." % item["sentence"],
    }


def status(plan: Any) -> Dict[str, Any]:
    """The whole picture for one plan: what it covers, what it does not, and the words.

    Every capability is answered, so the answer cannot be read as a list of what
    happens to be granted: what is refused is on it too, with the reason.
    """
    answers = [granted(item["id"], plan) for item in CAPABILITIES]
    covered = [answer["capability"] for answer in answers if answer["granted"]]
    refused = [answer["capability"] for answer in answers if not answer["granted"]]
    subscribes = _plan_subscribes(plan)
    label = _plan_label(plan)

    if subscribes is None:
        sentence = ("No plan record was read, so nothing in the paid layer is granted; "
                    "the free capabilities are.")
    elif subscribes:
        sentence = ("The subscription covers the policy and authorisation service and "
                    "the record it leaves; the refusals page stays outside it.")
    else:
        sentence = ("This plan is not a subscription, so the policy and authorisation "
                    "service is not granted; the refusals page is, and always is.")

    return {
        "plan": label,
        "subscription": subscribes,
        "covered": covered,
        "refused": refused,
        "answers": answers,
        "sentence": sentence,
    }
