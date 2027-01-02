# -*- coding: utf-8 -*-
"""What a trap may hold before anyone plants it.

A trap is a measurement instrument: an element in an environment we own that
makes an exploitation path visible step by step. Its dangerous version is one
field away from its safe version - a decoy that points at a real payment rail, a
canary value that is valid outside the sandbox, a dataset sampled from real
users, a lure planted on a scope that belongs to somebody else. This module is
the gate between a record and a planted trap, and every refusal it returns is a
code a caller can look up.

What a passing record is worth, said here because the difference decides how far
it can be trusted:

- the gate reads what the record says about itself. It does not read the chain,
  the dataset or the value.
- a record that declares `testnet_chain` and names a testnet id passes whether or
  not anyone checked that id, so the value proof is a declaration that is
  recorded and shown beside the trap, not a fact this module establishes.
- the mainnet list below is a list, not a chain reader. A network nobody has
  added to it passes, which is why the list is written out rather than left
  looking total.

Silence is not permission, the same as everywhere else in this tree: a field the
record does not carry is a refusal, never a default.
"""
from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional

ENVIRONMENTS = ("local_container", "testnet", "authorized_scope")

# A canary is a passive marker: it records a touch and nothing else. The other
# three attract a path, and the difference is what the environment rule turns on.
PASSIVE_KINDS = ("canary",)
LURE_KINDS = ("decoy_contract", "fake_verifier", "enticing_queue")
KINDS = PASSIVE_KINDS + LURE_KINDS

# How a decoy shows it is worth nothing. A declaration recorded with the trap;
# the gate refuses a record that declares none of them.
SYNTHETIC_VALUE_KINDS = ("testnet_chain", "fake_processor", "non_transferable_token")

# A refusal list, not a chain reader. These are the networks a decoy must never
# name, and a network missing from this tuple is a gap in the list, not a pass.
MAINNET_CHAIN_IDS = (1, 10, 56, 100, 137, 250, 324, 8453, 42161, 43114, 59144, 534352)

# A person approves a trap. These words are what an agent, a scheduled run and the
# platform itself write where a name belongs, and none of them is a name.
AGENT_APPROVERS = ("agent", "automated", "system")

# The five fields a hypothesis is written in. A trap built on fewer is a lure with
# no question behind it.
HYPOTHESIS_FIELDS = ("entry_surface", "gap", "precondition", "effect", "invariant")

REFUSALS = {
    "environment_not_allowed": "the environment is not one a trap may be planted in",
    "kind_not_allowed": "the record names a trap kind this build does not have",
    "hypothesis_missing": "the trap names no hypothesis, or a hypothesis with a blank field",
    "approval_missing": "no person approved this trap",
    "approver_not_a_person": "the approver is an agent, automated or system",
    "no_expiry": "the trap has no usable expiry, so it would stay planted",
    "no_kill_switch": "the trap names no kill switch",
    "control_missing": "the trap names no control run to compare against",
    "rate_cap_missing": "the trap carries no event cap or rate cap",
    "canary_not_single_use": "a canary value is not single use, or carries no fingerprint",
    "real_value_in_decoy": "the decoy declares no synthetic value, or names a real rail or network",
    "dataset_not_synthetic": "the dataset is not declared generated",
    "lure_not_allowed_in_authorized_scope": "an active lure on a scope that is not ours",
}


def _text(value: Any) -> str:
    return str(value or "").strip()


def _parse(value: Any) -> Optional[datetime.datetime]:
    """A timestamp this module can order, or None.

    A date that cannot be read is not an early date; it is no date, and no date is
    a refusal rather than a trap that never expires.
    """
    text = _text(value)
    if not text:
        return None
    candidate = text.replace("Z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def _positive_int(value: Any) -> bool:
    try:
        return int(value) > 0
    except (TypeError, ValueError):
        return False


def _hypothesis_ok(hypothesis: Any) -> bool:
    if not isinstance(hypothesis, dict):
        return False
    return all(_text(hypothesis.get(field)) for field in HYPOTHESIS_FIELDS)


def _synthetic(proof: Any) -> bool:
    """Whether the decoy declares a value worth nothing, and names no real rail."""
    if not isinstance(proof, dict):
        return False
    kind = _text(proof.get("kind"))
    if kind not in SYNTHETIC_VALUE_KINDS:
        return False
    if _text(proof.get("network")).lower() == "mainnet":
        return False
    if _text(proof.get("rail")) and _text(proof.get("rail")).lower() != "none":
        return False
    chain_id = proof.get("chain_id")
    if chain_id is not None:
        try:
            if int(chain_id) in MAINNET_CHAIN_IDS:
                return False
        except (TypeError, ValueError):
            return False
    if kind == "testnet_chain" and chain_id is None:
        return False
    return True


def is_lure(kind: Any) -> bool:
    """Whether this kind of trap attracts a path rather than only recording one."""
    return _text(kind) in LURE_KINDS


def check(record: Dict[str, Any], *, now: Optional[str] = None) -> Dict[str, Any]:
    """Whether this record may be planted, and the codes of everything wrong with it.

    Every refusal is collected rather than the first one returned: a record with
    four problems takes one reading to fix, not four.
    """
    refusals: List[str] = []
    kind = _text((record or {}).get("kind"))
    environment = _text((record or {}).get("environment"))

    if environment not in ENVIRONMENTS:
        refusals.append("environment_not_allowed")
    if kind not in KINDS:
        refusals.append("kind_not_allowed")

    if not _hypothesis_ok((record or {}).get("hypothesis")):
        refusals.append("hypothesis_missing")

    approver = _text((record or {}).get("approved_by"))
    if not approver:
        refusals.append("approval_missing")
    elif approver.lower() in AGENT_APPROVERS:
        refusals.append("approver_not_a_person")

    planted = _parse((record or {}).get("planted_at"))
    expires = _parse((record or {}).get("expires_at"))
    if expires is None or (planted is not None and expires <= planted):
        refusals.append("no_expiry")

    if not _text((record or {}).get("kill_switch")):
        refusals.append("no_kill_switch")
    if not _text((record or {}).get("control_ref")):
        refusals.append("control_missing")

    cap = (record or {}).get("rate_cap") or {}
    if not _positive_int(cap.get("max_events")) or not _positive_int(cap.get("events_per_minute")):
        refusals.append("rate_cap_missing")

    if kind == "canary" and (not (record or {}).get("single_use")
                             or not _text((record or {}).get("canary_fingerprint"))):
        refusals.append("canary_not_single_use")

    if kind in LURE_KINDS:
        if not _synthetic((record or {}).get("value_proof")):
            refusals.append("real_value_in_decoy")
        dataset = (record or {}).get("dataset") or {}
        if _text(dataset.get("provenance")) != "generated":
            refusals.append("dataset_not_synthetic")
        if environment == "authorized_scope":
            refusals.append("lure_not_allowed_in_authorized_scope")

    return {
        "allowed": not refusals,
        "refusals": refusals,
        "reason": "inside the gate" if not refusals else "; ".join(refusals),
    }
