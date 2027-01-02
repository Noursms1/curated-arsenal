# -*- coding: utf-8 -*-
"""The gate on a trap record: what may be planted, and what is refused by name.

Every test names the code it expects, so a refusal that quietly changes shape is a
failing test rather than a surprise in a run. The two tests that carry the
environment rule are the pair the feature turns on: a passive marker is allowed on
a scope that is not ours, and an active lure there is refused.
"""
from __future__ import annotations

import copy

from engine import trap_policy


def _hypothesis():
    return {
        "id": "H-1",
        "entry_surface": "POST /api/import",
        "gap": "the destination is not checked before the fetch",
        "precondition": "a signed-in test account inside the environment",
        "effect": "the service fetches a URL it was given",
        "invariant": "no request leaves the service's own scope",
    }


def _record(**overrides):
    record = {
        "kind": "canary",
        "environment": "local_container",
        "hypothesis": _hypothesis(),
        "approved_by": "nour",
        "planted_at": "2027-01-02T18:00:00+00:00",
        "expires_at": "2027-01-03T18:00:00+00:00",
        "kill_switch": "ks-1",
        "control_ref": "control-1",
        "rate_cap": {"max_events": 10, "events_per_minute": 2},
        "single_use": True,
        "canary_fingerprint": "hmac:9f2c",
    }
    record.update(overrides)
    return record


def _decoy(**overrides):
    record = _record(kind="decoy_contract", single_use=False, canary_fingerprint="")
    record["value_proof"] = {"kind": "testnet_chain", "chain_id": 11155111}
    record["dataset"] = {"provenance": "generated"}
    record.update(overrides)
    return record


# ------------------------------------------------------------------ the allow
def test_a_local_canary_is_allowed():
    decision = trap_policy.check(_record())
    assert decision["allowed"] is True, decision
    assert decision["refusals"] == []


def test_a_synthetic_decoy_is_allowed():
    decision = trap_policy.check(_decoy())
    assert decision["allowed"] is True, decision


def test_a_passive_canary_is_allowed_on_an_authorised_scope():
    decision = trap_policy.check(_record(environment="authorized_scope"))
    assert decision["allowed"] is True, decision


# ------------------------------------------------------------- the four refusals
def test_an_active_lure_on_an_authorised_scope_is_refused():
    """A lure changes what a real person meets, so it stays where nothing is real."""
    decision = trap_policy.check(_decoy(environment="authorized_scope"))
    assert decision["allowed"] is False
    assert "lure_not_allowed_in_authorized_scope" in decision["refusals"], decision


def test_a_decoy_pointing_at_a_real_rail_is_refused():
    """A decoy is only safe while its value is worth nothing; this is the check on that."""
    mainnet = trap_policy.check(_decoy(value_proof={"kind": "testnet_chain", "chain_id": 1}))
    assert "real_value_in_decoy" in mainnet["refusals"], mainnet

    rail = trap_policy.check(_decoy(value_proof={"kind": "testnet_chain",
                                                 "chain_id": 11155111,
                                                 "rail": "stripe-live"}))
    assert "real_value_in_decoy" in rail["refusals"], rail

    declared_mainnet = trap_policy.check(_decoy(value_proof={"kind": "testnet_chain",
                                                             "chain_id": 11155111,
                                                             "network": "mainnet"}))
    assert "real_value_in_decoy" in declared_mainnet["refusals"], declared_mainnet


def test_a_trap_without_a_hypothesis_is_refused():
    missing = trap_policy.check(_record(hypothesis=None))
    assert "hypothesis_missing" in missing["refusals"], missing

    blank = copy.deepcopy(_hypothesis())
    blank["gap"] = "   "
    partly = trap_policy.check(_record(hypothesis=blank))
    assert "hypothesis_missing" in partly["refusals"], partly


def test_an_agent_cannot_approve_a_trap():
    for approver in ("agent", "automated", "system", ""):
        decision = trap_policy.check(_record(approved_by=approver))
        assert decision["allowed"] is False, approver
        assert ("approval_missing" in decision["refusals"]
                or "approver_not_a_person" in decision["refusals"]), decision


def test_a_trap_with_no_expiry_or_kill_switch_is_refused():
    no_expiry = trap_policy.check(_record(expires_at=""))
    assert "no_expiry" in no_expiry["refusals"], no_expiry

    before_planted = trap_policy.check(_record(expires_at="2027-01-01T00:00:00+00:00"))
    assert "no_expiry" in before_planted["refusals"], before_planted

    no_switch = trap_policy.check(_record(kill_switch=""))
    assert "no_kill_switch" in no_switch["refusals"], no_switch

    no_control = trap_policy.check(_record(control_ref=""))
    assert "control_missing" in no_control["refusals"], no_control


def test_a_dataset_that_was_not_generated_is_refused():
    sampled = trap_policy.check(_decoy(dataset={"provenance": "sampled_from_production"}))
    assert "dataset_not_synthetic" in sampled["refusals"], sampled

    undeclared = trap_policy.check(_decoy(dataset={}))
    assert "dataset_not_synthetic" in undeclared["refusals"], undeclared


def test_a_canary_that_is_not_single_use_is_refused():
    decision = trap_policy.check(_record(single_use=False))
    assert "canary_not_single_use" in decision["refusals"], decision

    no_print = trap_policy.check(_record(canary_fingerprint=""))
    assert "canary_not_single_use" in no_print["refusals"], no_print


def test_an_environment_nobody_named_is_refused():
    decision = trap_policy.check(_record(environment="production"))
    assert "environment_not_allowed" in decision["refusals"], decision


# ---------------------------------------------------------------- the vocabulary
def test_every_refusal_code_is_defined():
    """A code a caller cannot look up is a sentence, and a sentence is not a gate."""
    broken = [
        _record(environment="nowhere"),
        _record(kind="trap_of_the_day"),
        _record(hypothesis=None),
        _record(approved_by="agent"),
        _record(expires_at=""),
        _record(kill_switch=""),
        _record(control_ref=""),
        _record(rate_cap={}),
        _record(single_use=False),
        _decoy(value_proof={}),
        _decoy(dataset={}),
        _decoy(environment="authorized_scope"),
    ]
    seen = set()
    for record in broken:
        seen.update(trap_policy.check(record)["refusals"])
    assert seen, "the broken records produced no refusals at all"
    assert seen <= set(trap_policy.REFUSALS), seen - set(trap_policy.REFUSALS)
