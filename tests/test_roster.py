# -*- coding: utf-8 -*-
"""The roster as a contract: ten roles, one gate, and the tests that break it.

The owner's rule for this file: an army without a roster is a number, and a
roster without a gate is names. So the tests here are the gate. Each one breaks
one sentence of the contract and asserts the refusal by its name, and
`test_every_refusal_in_the_closed_set_is_raised_by_a_fixture` fails when a
refusal exists with no test that triggers it - because a rule nobody can trigger
is a rule nobody can check.

The policy sentences are the product's own: the readings come from
`engine.policy_read` over the saved policies in `data/policies/`, so a step is
admitted or refused by the same gate the app uses, not by a fixture that agrees
with the roster by construction.
"""
from __future__ import annotations

import importlib
import os
import pathlib
import re
import sys
from contextlib import contextmanager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pytest

from engine import policy_read, roster, scope, step_policy
from engine.observation import claims as claims_mod

DOCUMENT = pathlib.Path(ROOT) / "docs" / "AGENT-ROSTER.md"

VIMEO = open(os.path.join(ROOT, "data", "policies", "vimeo.md"), encoding="utf-8").read()
AMAZON = open(os.path.join(ROOT, "data", "policies", "amazonvrp.md"), encoding="utf-8").read()
SILENT = "# Policy\n\nPlease be nice to us.\n"


@contextmanager
def refuses(code: str):
    """Assert the refusal by name. A different code is a different rule failing."""

    with pytest.raises(roster.RosterRefusal) as caught:
        yield
    assert caught.value.code == code, "%s: %s" % (caught.value.code, caught.value)


def reading_for(text: str, **one_step):
    program = one_step.get("program")
    handle = policy_read.PolicyRead(program=program, text=text,
                                    source="data/policies/%s.md" % program)
    return handle.step(step_policy.step(**one_step))


def step_for(program: str = "amazonvrp", target: str = "amazon.com", **overrides):
    fields = dict(kind=step_policy.STEP_TOOL_RUN, id="dns_enum", tool="dns_enum",
                  target=target, program=program)
    fields.update(overrides)
    return step_policy.step(**fields)


def authorization_for(program: str = "amazonvrp", entry: str = "amazon.com",
                      kind: str = "exact", verification: str = "verified"):
    return scope.Authorization(
        program=program, program_name=program, scope_entry=entry,
        scope_entry_type=kind, verification=verification,
        source="data/policies/%s.md" % program,
        scope_stored_at="2026-12-26T00:00:00Z")


OWNER = "owner-agent"


def a_session(gate: roster.Gate, agent: str = OWNER) -> roster.Session:
    return gate.open_session(agent)


def a_plan(gate: roster.Gate, steps=("dns_enum",)) -> roster.Plan:
    return gate.seal_plan(list(steps))


def a_grant(gate: roster.Gate, role_key: str = "executor", program: str = "amazonvrp",
            target: str = "amazon.com", agent: str = "agent-x",
            session=None) -> roster.Permission:
    return gate.grant(role_key=role_key, program=program, target=target,
                      for_agent=agent, session=session or a_session(gate))


def gate_and_stamp(role_key: str = "executor", program: str = "amazonvrp",
                   target: str = "amazon.com", text: str = "", agent: str = "agent-x"):
    gate = roster.Gate()
    session = a_session(gate)
    a_plan(gate)
    permission = a_grant(gate, role_key, program, target, agent, session)
    one = step_for(program=program, target=target)
    reading = reading_for(text or AMAZON, **one)
    stamp = gate.enter(role_key=role_key, agent=agent, step=one, permission=permission,
                       authorization=authorization_for(program, target), reading=reading)
    return gate, stamp


def an_output(role_key: str = "executor", kind: str = "", agent: str = "agent-x", **fields):
    found = roster.role(role_key)
    base = dict(role=found.key, agent=agent, kind=kind or found.output_kind)
    base.update(fields)
    return roster.Output(**base)


def a_fact(item_id: str = "e1", value: str = "12", step: str = "dns_enum"):
    return roster.Evidence(id=item_id, kind="engine_fact", step=step, value=value)


# --------------------------------------------------------------------------
# The roster is the owner's table, and the document says the same thing
# --------------------------------------------------------------------------


def test_the_roster_carries_the_ten_roles_in_the_owners_words() -> None:
    assert len(roster.ROLES) == 10
    assert len(roster.ROLE_KEYS) == len(set(roster.ROLE_KEYS)) == 10
    for found in roster.ROLES:
        assert found.owns.strip(), found.key
        assert found.may_not and all(item.strip() for item in found.may_not), found.key
        assert found.emits.strip(), found.key
        assert found.name_ar.strip(), found.key


def test_the_role_table_is_the_one_the_other_repository_pins() -> None:
    """A role edited in one repository must fail here, not drift into two contracts."""

    assert roster.role_table_digest() == roster.ROLE_TABLE_SHA256
    assert len(roster.ROLE_TABLE_SHA256) == 64
    assert roster.ROLE_TABLE_SHA256 == roster.ROLE_TABLE_SHA256.lower()


def test_every_boundary_names_a_symbol_that_exists_and_is_callable() -> None:
    """A boundary that names nothing is a sentence in a document, not a guard."""

    for found in roster.ROLES:
        if not found.bound:
            assert found.unbound_because.strip(), found.key
            continue
        for reference in found.enforced_by:
            module_name, _, symbol = reference.partition(":")
            module = importlib.import_module(module_name)
            assert callable(getattr(module, symbol)), reference


def test_the_applier_is_unbound_here_and_says_why() -> None:
    found = roster.role("applier")
    assert not found.bound
    assert "never modifies" in found.unbound_because


def test_the_document_and_the_module_name_the_same_roles() -> None:
    assert DOCUMENT.exists(), "docs/AGENT-ROSTER.md is where the product's contracts live"
    text = DOCUMENT.read_text(encoding="utf-8")
    for found in roster.ROLES:
        assert found.name in text, found.name
        assert found.name_ar in text, found.name_ar
        assert found.key in text, found.key


def test_the_document_says_where_the_framework_sits() -> None:
    text = DOCUMENT.read_text(encoding="utf-8")
    for sentence in ("above the engine", "off by default", "outside the measurement path",
                     "local model or no model"):
        assert sentence in text, sentence


def test_the_roster_imports_no_agent_framework_and_no_telemetry() -> None:
    source = pathlib.Path(roster.__file__).read_text(encoding="utf-8")
    for forbidden in ("opentelemetry", "google.adk", "google_adk", "vertexai",
                      "import socket", "import requests", "import urllib", "http.client"):
        assert forbidden not in source, forbidden


def test_a_refusal_name_this_repository_did_not_invent() -> None:
    invented = set(roster.REFUSALS) - (set(roster.SHARED_VOCABULARY) | set(roster.ARSENAL_ONLY))
    assert not invented, invented


def test_the_shared_names_not_raised_here_are_the_ones_this_product_cannot_check() -> None:
    not_raised = set(roster.SHARED_VOCABULARY) - set(roster.REFUSALS)
    assert not_raised == set(roster.NOT_RAISED_HERE)
    assert not (set(roster.REFUSALS) & set(roster.NOT_RAISED_HERE))
    for code, why in roster.NOT_RAISED_HERE.items():
        assert why.strip(), code


# --------------------------------------------------------------------------
# Entering: permission, scope, policy sentence, input identity
# --------------------------------------------------------------------------


def test_a_step_without_a_policy_sentence_never_enters() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.com")
    with refuses(roster.POLICY_SENTENCE_MISSING):
        gate.enter(role_key="executor", agent="agent-x", step=step_for(),
                   permission=permission, authorization=authorization_for(), reading=None)
    assert [entry for entry in gate.record() if entry["kind"] == "enter"] == []


def test_a_forbidden_program_refuses_the_step_with_its_own_sentence() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "vimeo", "vimeo.com")
    one = step_for(program="vimeo", target="vimeo.com")
    reading = reading_for(VIMEO, **one)
    assert reading["verdict"] == step_policy.VERDICT_FORBIDDEN
    with pytest.raises(roster.RosterRefusal) as caught:
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for("vimeo", "vimeo.com"), reading=reading)
    assert caught.value.code == roster.POLICY_SENTENCE_FORBIDS_THE_STEP
    assert "DO NOT use automated tools" in str(caught.value)


def test_silence_is_not_permission() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "silent", "silent.test")
    one = step_for(program="silent", target="silent.test")
    reading = reading_for(SILENT, **one)
    assert reading["verdict"] == step_policy.VERDICT_NOT_STATED
    with refuses(roster.POLICY_SENTENCE_NOT_THE_USERS_DECISION):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for("silent", "silent.test"), reading=reading)


def test_a_reading_taken_for_another_step_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.com")
    other = step_for(id="other_step")
    reading = reading_for(AMAZON, **other)
    with refuses(roster.POLICY_SENTENCE_FOR_ANOTHER_STEP):
        gate.enter(role_key="executor", agent="agent-x", step=step_for(),
                   permission=permission, authorization=authorization_for(), reading=reading)


def test_no_permission_is_a_named_refusal() -> None:
    gate = roster.Gate()
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.PERMISSION_MISSING):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=None,
                   authorization=authorization_for(), reading=reading)


def test_a_hand_made_permission_is_refused() -> None:
    gate = roster.Gate()
    mine = roster.Permission(id="sha256:" + "0" * 64, role="executor",
                             program="amazonvrp", target="amazon.com")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.PERMISSION_MISSING):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=mine,
                   authorization=authorization_for(), reading=reading)


def test_a_permission_for_another_role_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "planner", "amazonvrp", "amazon.com")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.PERMISSION_NOT_FOR_THIS_ROLE):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)


def test_a_permission_for_another_scope_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.co.uk")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.PERMISSION_SCOPE_MISMATCH):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)


def test_no_authorization_is_a_named_refusal() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.com")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.SCOPE_MISSING):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=None, reading=reading)


def test_an_authorization_without_its_verification_word_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.com")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.SCOPE_MISSING):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(verification=""), reading=reading)


def test_a_target_outside_the_authorised_entry_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.co.uk")
    one = step_for(target="amazon.co.uk")
    reading = reading_for(AMAZON, **one)
    with refuses(roster.SCOPE_TARGET_MISMATCH):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for("amazonvrp", "amazon.com"), reading=reading)


def test_an_authorization_for_another_program_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.com")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.SCOPE_TARGET_MISMATCH):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for("vimeo", "amazon.com"), reading=reading)


def test_an_input_without_an_identity_is_refused() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "executor", "amazonvrp", "amazon.com")
    one = step_for(id=None)
    reading = reading_for(AMAZON, **one)
    with refuses(roster.INPUT_IDENTITY_MISSING):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)


def test_a_role_outside_the_roster_is_refused() -> None:
    gate = roster.Gate()
    with refuses(roster.ROLE_UNKNOWN):
        gate.enter(role_key="scout", agent="agent-x", step=step_for(), permission=None,
                   authorization=None, reading=None)


def test_the_applier_is_refused_by_name_because_this_product_has_nothing_to_apply() -> None:
    gate = roster.Gate()
    permission = a_grant(gate, "applier", "amazonvrp", "amazon.com")
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.ROLE_NOT_BOUND_IN_THIS_PRODUCT):
        gate.enter(role_key="applier", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)
    with refuses(roster.ROLE_NOT_BOUND_IN_THIS_PRODUCT):
        gate.assign("applier", "agent-x")


def test_an_admitted_step_is_recorded_with_its_identity_and_hashes() -> None:
    gate, stamp = gate_and_stamp()
    entered = [entry for entry in gate.record() if entry["kind"] == "enter"]
    assert len(entered) == 1
    assert entered[0]["agent"] == "agent-x"
    assert entered[0]["step"] == "dns_enum"
    assert entered[0]["input_hash"].startswith("sha256:")
    assert stamp.policy_quote and stamp.policy_sha256
    assert stamp.id.startswith("sha256:")


# --------------------------------------------------------------------------
# Leaving: what may be handed back, and what may never be
# --------------------------------------------------------------------------


def test_an_external_output_without_a_stamp_is_refused() -> None:
    gate, _stamp = gate_and_stamp()
    with refuses(roster.EXTERNAL_OUTPUT_WITHOUT_STAMP):
        gate.publish({"text": "12 findings"}, channel="hackerone")


def test_a_hand_made_stamp_is_refused() -> None:
    gate, stamp = gate_and_stamp()
    forged = roster.Stamp(id="sha256:" + "1" * 64, role=stamp.role, agent=stamp.agent,
                          step_id=stamp.step_id, program=stamp.program, target=stamp.target,
                          scope_digest=stamp.scope_digest, policy_sha256=stamp.policy_sha256,
                          policy_quote=stamp.policy_quote, input_hash=stamp.input_hash,
                          at=stamp.at)
    with refuses(roster.STAMP_NOT_ISSUED):
        gate.leave(forged, an_output("executor"))


def test_a_stamp_issued_to_another_agent_is_refused() -> None:
    gate, stamp = gate_and_stamp(agent="agent-x")
    with refuses(roster.STAMP_NOT_THIS_AGENTS):
        gate.leave(stamp, an_output("executor", agent="agent-y"))


def test_an_agent_cannot_emit_another_roles_output() -> None:
    gate, stamp = gate_and_stamp(role_key="executor")
    with refuses(roster.OUTPUT_NOT_THIS_ROLES):
        gate.leave(stamp, an_output("executor", kind="narrative", text="12 findings"))


def test_a_narrative_writer_emits_a_number_that_was_not_in_its_input() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    output = an_output("narrative_writer", text="13 findings",
                       sentences=(roster.Sentence(text="13 findings", evidence=("e1",)),),
                       evidence=(a_fact(value="12"),))
    with refuses(roster.NUMBER_NOT_FROM_THE_ENGINE):
        gate.leave(stamp, output)


def test_the_same_sentence_passes_once_the_engine_registered_the_number() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    output = an_output("narrative_writer", text="12 findings",
                       sentences=(roster.Sentence(text="12 findings", evidence=("e1",)),),
                       evidence=(a_fact(value="12"),))
    stamped = gate.leave(stamp, output)
    published = gate.publish(stamped, channel="report")
    assert published["kind"] == "publish"
    assert published["output_hash"] == stamped.output_hash


def test_a_sentence_without_evidence_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    output = an_output("narrative_writer", text="the target is reachable",
                       sentences=(roster.Sentence(text="the target is reachable"),),
                       evidence=(a_fact(),))
    with refuses(roster.SENTENCE_WITHOUT_EVIDENCE):
        gate.leave(stamp, output)


def test_a_claim_published_without_evidence_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="the host is exposed", state=claims_mod.SUPPORTED),))
    with refuses(roster.CLAIM_WITHOUT_EVIDENCE):
        gate.leave(stamp, output)


def test_a_verdict_outside_the_three_states_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="looks exposed", state="probably"),))
    with refuses(roster.VERDICT_UNKNOWN_STATE):
        gate.leave(stamp, output)


def test_an_unknown_claim_counted_as_a_success_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="could not be determined",
                     state=claims_mod.CANNOT_DETERMINE, counted_as_success=True),))
    with refuses(roster.UNKNOWN_TURNED_INTO_SUCCESS):
        gate.leave(stamp, output)


def test_an_unknown_claim_withheld_from_the_output_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="could not be determined",
                     state=claims_mod.CANNOT_DETERMINE),),
        withheld=("c1",))
    with refuses(roster.UNKNOWN_HIDDEN):
        gate.leave(stamp, output)


def test_a_claim_citing_evidence_outside_the_pack_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="the host is exposed", state=claims_mod.SUPPORTED,
                     evidence=("e9",)),), evidence=(a_fact(),))
    with refuses(roster.EVIDENCE_NOT_IN_PACK):
        gate.leave(stamp, output)


def test_model_prose_is_never_evidence() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="the host is exposed", state=claims_mod.SUPPORTED,
                     evidence=("e1",)),),
        evidence=(roster.Evidence(id="e1", kind="model_prose", step="dns_enum",
                                  value="looks exposed"),))
    with refuses(roster.MODEL_PROSE_IS_NOT_EVIDENCE):
        gate.leave(stamp, output)


def test_a_secret_in_any_output_is_refused_without_repeating_it() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    secret = "ghp_" + "a" * 30
    output = an_output("narrative_writer", text="the token is " + secret,
                       sentences=(roster.Sentence(text="the token is " + secret,
                                                  evidence=("e1",)),),
                       evidence=(a_fact(),))
    with pytest.raises(roster.RosterRefusal) as caught:
        gate.leave(stamp, output)
    assert caught.value.code == roster.SECRET_IN_OUTPUT
    assert secret not in str(caught.value)


def test_a_finding_that_fails_the_seven_part_contract_is_refused() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    output = an_output("claim_builder", claims=(
        roster.Claim(id="c1", text="the host is exposed", state=claims_mod.SUPPORTED,
                     evidence=("e1",)),),
        evidence=(a_fact(),),
        finding={"evidence": [{"location": "runs/1.txt", "sha256": "a" * 64}],
                 "context": {"asset": "amazon.com"},
                 "reproducibility": {"stored_request": {"sha256": "b" * 64}},
                 "scope": {"program": "amazonvrp", "in_scope": True},
                 "provenance": {"build": "0.8.9", "source": "dns_enum"}})
    with pytest.raises(roster.RosterRefusal) as caught:
        gate.leave(stamp, output)
    assert caught.value.code == roster.FINDING_CONTRACT_INCOMPLETE
    assert "control" in str(caught.value)


def test_a_plan_is_never_published_externally() -> None:
    gate, stamp = gate_and_stamp(role_key="planner")
    stamped = gate.leave(stamp, an_output("planner"))
    with refuses(roster.INTERNAL_OUTPUT_PUBLISHED):
        gate.publish(stamped, channel="hackerone")


def test_a_stamp_does_not_cover_bytes_that_changed_after_it() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    output = an_output("narrative_writer", text="12 findings",
                       sentences=(roster.Sentence(text="12 findings", evidence=("e1",)),),
                       evidence=(a_fact(value="12"),))
    stamped = gate.leave(stamp, output)
    edited = roster.Stamped(stamp=stamp, output=an_output(
        "narrative_writer", text="12 findings and more",
        sentences=(roster.Sentence(text="12 findings and more", evidence=("e1",)),),
        evidence=(a_fact(value="12"),)), output_hash=stamped.output_hash)
    with refuses(roster.STAMP_DOES_NOT_MATCH_OUTPUT):
        gate.publish(edited, channel="report")


def test_a_published_output_is_recorded_with_identity_hash_and_time() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    output = an_output("narrative_writer", text="12 findings",
                       sentences=(roster.Sentence(text="12 findings", evidence=("e1",)),),
                       evidence=(a_fact(value="12"),))
    gate.publish(gate.leave(stamp, output), channel="report")
    published = [entry for entry in gate.record() if entry["kind"] == "publish"]
    assert len(published) == 1
    assert published[0]["agent"] == "agent-x"
    assert published[0]["step"] == "dns_enum"
    assert published[0]["output_hash"].startswith("sha256:")
    assert published[0]["at"].endswith("Z")
    assert gate.verify_record()["entries"] == len(gate.record())


# --------------------------------------------------------------------------
# The record: append-only, hash-chained, and it keeps the refusals too
# --------------------------------------------------------------------------


def test_a_refusal_is_recorded_too() -> None:
    gate, _stamp = gate_and_stamp()
    with pytest.raises(roster.RosterRefusal) as caught:
        gate.publish({"text": "nothing"}, channel="hackerone")
    gate.refuse(caught.value, agent="agent-x", step="dns_enum")
    refusals = [entry for entry in gate.record() if entry["kind"] == "refusal"]
    assert len(refusals) == 1
    assert refusals[0]["code"] == roster.EXTERNAL_OUTPUT_WITHOUT_STAMP
    assert refusals[0]["party"] == "app_guard"
    assert gate.verify_record()["entries"] == len(gate.record())


def test_the_record_cannot_be_rewritten() -> None:
    gate, _stamp = gate_and_stamp()
    with refuses(roster.RECORD_IS_APPEND_ONLY):
        gate.rewrite(1, kind="enter")


def test_the_record_is_a_hash_chain_and_an_edit_breaks_it() -> None:
    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    output = an_output("narrative_writer", text="12 findings",
                       sentences=(roster.Sentence(text="12 findings", evidence=("e1",)),),
                       evidence=(a_fact(value="12"),))
    gate.publish(gate.leave(stamp, output), channel="report")
    entries = gate.record()
    entries[1]["agent"] = "agent-y"
    with pytest.raises(roster.RosterRefusal) as caught:
        roster.verify_record(entries)
    assert caught.value.code == roster.RECORD_CHAIN_BROKEN
    assert "entry 2" in str(caught.value)


def test_the_recorder_cannot_be_the_executor() -> None:
    gate = roster.Gate()
    gate.assign("executor", "agent-x")
    with refuses(roster.RECORDER_IS_THE_EXECUTOR):
        gate.assign("incident_recorder", "agent-x")


def test_the_roster_is_not_live_until_the_recorder_is_owned() -> None:
    gate = roster.Gate()
    assert "incident_recorder_unowned" in gate.ready_for_live()
    assert "narrative_writer_unowned_provider_decision" in gate.ready_for_live()
    assert "role_unbound:applier" in gate.ready_for_live()
    gate.assign("incident_recorder", "agent-r")
    gate.assign("narrative_writer", "agent-w")
    assert gate.ready_for_live() == ["role_unbound:applier",
                                     "grant_mint_outside_the_agent_process"]


def test_a_grant_minted_by_the_agent_it_grants_is_refused() -> None:
    gate = roster.Gate()
    session = gate.open_session("agent-x")
    with refuses(roster.SELF_GRANTED_PERMISSION):
        gate.grant(role_key="executor", program="amazonvrp", target="amazon.com",
                   for_agent="agent-x", session=session)
    # The same agent under a second role is the same identity, and it is the
    # identity this compares.
    with refuses(roster.SELF_GRANTED_PERMISSION):
        gate.grant(role_key="planner", program="amazonvrp", target="amazon.com",
                   for_agent="agent-x", session=session)
    permission = gate.grant(role_key="executor", program="amazonvrp", target="amazon.com",
                            for_agent="agent-y", session=session)
    assert permission.minted_by == "agent-x"
    assert permission.agent == "agent-y"
    assert permission.session == session.id


def test_a_grant_that_is_not_minted_by_a_session_is_refused() -> None:
    gate = roster.Gate()
    with refuses(roster.MINTING_IDENTITY_NOT_A_CAPABILITY):
        gate.grant(role_key="executor", program="amazonvrp", target="amazon.com",
                   for_agent="agent-y", session="owner")


def test_a_permission_for_another_agent_is_refused() -> None:
    gate = roster.Gate()
    session = a_session(gate)
    a_plan(gate)
    permission = a_grant(gate, agent="agent-y", session=session)
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.PERMISSION_NOT_FOR_THIS_AGENT):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)


def test_a_step_entered_before_the_plan_is_sealed_is_refused() -> None:
    gate = roster.Gate()
    session = a_session(gate)
    permission = a_grant(gate, session=session)
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.PLAN_NOT_SEALED):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)


def test_a_step_outside_the_sealed_plan_is_refused() -> None:
    gate = roster.Gate()
    session = a_session(gate)
    a_plan(gate, ["other_step"])
    permission = a_grant(gate, session=session)
    one = step_for()
    reading = reading_for(AMAZON, **one)
    with refuses(roster.STEP_NOT_IN_THE_SEALED_PLAN):
        gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
                   authorization=authorization_for(), reading=reading)


def test_a_step_with_no_entrance_is_named_against_the_sealed_plan() -> None:
    gate = roster.Gate()
    session = a_session(gate)
    plan = gate.seal_plan(["dns_enum", "http_probe"])
    permission = a_grant(gate, session=session)
    one = step_for()
    reading = reading_for(AMAZON, **one)
    gate.enter(role_key="executor", agent="agent-x", step=one, permission=permission,
               authorization=authorization_for(), reading=reading)
    with pytest.raises(roster.RosterRefusal) as caught:
        gate.verify_record()
    assert caught.value.code == roster.STEP_WITHOUT_ENTRANCE
    assert "http_probe" in str(caught.value)
    assert plan.id in str(caught.value)


def test_the_anchor_is_taken_on_the_sealed_plan_and_the_record_head() -> None:
    gate, stamp = gate_and_stamp()
    gate.leave(stamp, an_output("executor"))
    anchor = gate.anchor()
    assert anchor["plan"] == gate.plan().id
    entries = gate.record()[:-1]
    roster.verify_record(entries, plan=gate.plan())  # the shortened record is consistent
    with pytest.raises(roster.RosterRefusal) as caught:
        roster.verify_record(entries, plan=gate.plan(), anchor=anchor)
    assert caught.value.code == roster.RECORD_ANCHOR_MISMATCH
    other = roster.Plan(id="sha256:" + "2" * 64, steps=("dns_enum",), sealed_at="")
    with pytest.raises(roster.RosterRefusal) as elsewhere:
        roster.verify_record(gate.record(), plan=other, anchor=anchor)
    assert elsewhere.value.code == roster.RECORD_ANCHOR_MISMATCH


def test_a_judged_claim_needs_a_verification_by_another_agent() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    for state in (claims_mod.SUPPORTED, claims_mod.UNSUPPORTED):
        claim = roster.Claim(id="c1", text="the host is exposed", state=state,
                             evidence=("e1",))
        bare = an_output("claim_builder", claims=(claim,), evidence=(a_fact(),))
        with refuses(roster.CLAIM_WITHOUT_INDEPENDENT_VERIFICATION):
            gate.publish(gate.leave(stamp, bare), channel="report")
        same_agent = an_output(
            "claim_builder", claims=(claim,), evidence=(a_fact(),),
            verification=roster.Verification(claim_id="c1", verifier="agent-x",
                                             state=state,
                                             evidence_hash=bare.pack_hash()))
        with refuses(roster.CLAIM_WITHOUT_INDEPENDENT_VERIFICATION):
            gate.publish(gate.leave(stamp, same_agent), channel="report")
        other_state = an_output(
            "claim_builder", claims=(claim,), evidence=(a_fact(),),
            verification=roster.Verification(
                claim_id="c1", verifier="verifier-agent",
                state=(claims_mod.SUPPORTED if state == claims_mod.UNSUPPORTED
                       else claims_mod.UNSUPPORTED),
                evidence_hash=bare.pack_hash()))
        with refuses(roster.CLAIM_WITHOUT_INDEPENDENT_VERIFICATION):
            gate.publish(gate.leave(stamp, other_state), channel="report")
        wrong_pack = an_output(
            "claim_builder", claims=(claim,), evidence=(a_fact(),),
            verification=roster.Verification(claim_id="c1", verifier="verifier-agent",
                                             state=state,
                                             evidence_hash="sha256:" + "3" * 64))
        with refuses(roster.CLAIM_WITHOUT_INDEPENDENT_VERIFICATION):
            gate.publish(gate.leave(stamp, wrong_pack), channel="report")
        verified = an_output(
            "claim_builder", claims=(claim,), evidence=(a_fact(),),
            verification=roster.Verification(claim_id="c1", verifier="verifier-agent",
                                             state=state,
                                             evidence_hash=bare.pack_hash()))
        assert gate.publish(gate.leave(stamp, verified), channel="report")["kind"] == "publish"


def test_a_cannot_determine_claim_publishes_with_its_gap_named() -> None:
    gate, stamp = gate_and_stamp(role_key="claim_builder")
    silent = roster.Claim(id="c1", text="could not be determined",
                          state=claims_mod.CANNOT_DETERMINE)
    without = an_output("claim_builder", claims=(silent,), evidence=(a_fact(),))
    with refuses(roster.UNKNOWN_WITHOUT_A_NAMED_GAP):
        gate.publish(gate.leave(stamp, without), channel="report")
    with_gap = roster.Claim(id="c1", text="could not be determined",
                            state=claims_mod.CANNOT_DETERMINE,
                            gap="the control did not fire, so nothing separates a "
                                "missing effect from a missing check")
    named = an_output("claim_builder", claims=(with_gap,), evidence=(a_fact(),))
    assert gate.publish(gate.leave(stamp, named), channel="report")["kind"] == "publish"


def test_the_refusal_table_is_a_partition() -> None:
    text = DOCUMENT.read_text(encoding="utf-8")
    stated = dict(re.findall(
        r"^- (total|raised and fixtured here|shared applier codes not raised here|"
        r"waiting on an agent inventory|refused upstream by the policy reader): (\d+)$",
        text, re.M))
    applier = {"replacement_not_a_kind", "apply_without_bound_verification",
               "proposer_is_the_applier", "proposer_not_recorded"}
    inventory = {"status_unknown", "agent_duplicate", "stopped_agent_moved_silently"}
    upstream = {"policy_sentence_not_in_scope"}
    groups = {
        "raised and fixtured here": set(roster.REFUSALS),
        "shared applier codes not raised here": applier & set(roster.NOT_RAISED_HERE),
        "waiting on an agent inventory": inventory & set(roster.NOT_RAISED_HERE),
        "refused upstream by the policy reader": upstream & set(roster.NOT_RAISED_HERE),
    }
    names = list(groups)
    for position, left in enumerate(names):
        for right in names[position + 1:]:
            assert not (groups[left] & groups[right]), (left, right)
    assert (applier | inventory | upstream) == set(roster.NOT_RAISED_HERE)
    assert set().union(*groups.values()) == set(roster.REFUSALS) | set(roster.NOT_RAISED_HERE)
    assert set(stated) == {"total"} | set(names)
    assert int(stated["total"]) == sum(int(stated[name]) for name in names)
    for name in names:
        assert int(stated[name]) == len(groups[name]), name


# --------------------------------------------------------------------------
# Every refusal has a fixture, and every fixture raises the code it names
# --------------------------------------------------------------------------

FIXTURES = {
    roster.ROLE_UNKNOWN: test_a_role_outside_the_roster_is_refused,
    roster.ROLE_NOT_BOUND_IN_THIS_PRODUCT:
        test_the_applier_is_refused_by_name_because_this_product_has_nothing_to_apply,
    roster.PERMISSION_MISSING: test_no_permission_is_a_named_refusal,
    roster.PERMISSION_NOT_FOR_THIS_ROLE: test_a_permission_for_another_role_is_refused,
    roster.PERMISSION_SCOPE_MISMATCH: test_a_permission_for_another_scope_is_refused,
    roster.SCOPE_MISSING: test_no_authorization_is_a_named_refusal,
    roster.SCOPE_TARGET_MISMATCH: test_a_target_outside_the_authorised_entry_is_refused,
    roster.POLICY_SENTENCE_MISSING: test_a_step_without_a_policy_sentence_never_enters,
    roster.POLICY_SENTENCE_FORBIDS_THE_STEP:
        test_a_forbidden_program_refuses_the_step_with_its_own_sentence,
    roster.POLICY_SENTENCE_NOT_THE_USERS_DECISION: test_silence_is_not_permission,
    roster.POLICY_SENTENCE_FOR_ANOTHER_STEP: test_a_reading_taken_for_another_step_is_refused,
    roster.INPUT_IDENTITY_MISSING: test_an_input_without_an_identity_is_refused,
    roster.STAMP_NOT_ISSUED: test_a_hand_made_stamp_is_refused,
    roster.STAMP_NOT_THIS_AGENTS: test_a_stamp_issued_to_another_agent_is_refused,
    roster.OUTPUT_NOT_THIS_ROLES: test_an_agent_cannot_emit_another_roles_output,
    roster.NUMBER_NOT_FROM_THE_ENGINE:
        test_a_narrative_writer_emits_a_number_that_was_not_in_its_input,
    roster.CLAIM_WITHOUT_EVIDENCE: test_a_claim_published_without_evidence_is_refused,
    roster.VERDICT_UNKNOWN_STATE: test_a_verdict_outside_the_three_states_is_refused,
    roster.EVIDENCE_NOT_IN_PACK: test_a_claim_citing_evidence_outside_the_pack_is_refused,
    roster.MODEL_PROSE_IS_NOT_EVIDENCE: test_model_prose_is_never_evidence,
    roster.UNKNOWN_TURNED_INTO_SUCCESS: test_an_unknown_claim_counted_as_a_success_is_refused,
    roster.UNKNOWN_HIDDEN: test_an_unknown_claim_withheld_from_the_output_is_refused,
    roster.SENTENCE_WITHOUT_EVIDENCE: test_a_sentence_without_evidence_is_refused,
    roster.SECRET_IN_OUTPUT: test_a_secret_in_any_output_is_refused_without_repeating_it,
    roster.FINDING_CONTRACT_INCOMPLETE:
        test_a_finding_that_fails_the_seven_part_contract_is_refused,
    roster.EXTERNAL_OUTPUT_WITHOUT_STAMP: test_an_external_output_without_a_stamp_is_refused,
    roster.STAMP_DOES_NOT_MATCH_OUTPUT: test_a_stamp_does_not_cover_bytes_that_changed_after_it,
    roster.INTERNAL_OUTPUT_PUBLISHED: test_a_plan_is_never_published_externally,
    roster.RECORDER_IS_THE_EXECUTOR: test_the_recorder_cannot_be_the_executor,
    roster.SELF_GRANTED_PERMISSION: test_a_grant_minted_by_the_agent_it_grants_is_refused,
    roster.MINTING_IDENTITY_NOT_A_CAPABILITY:
        test_a_grant_that_is_not_minted_by_a_session_is_refused,
    roster.PERMISSION_NOT_FOR_THIS_AGENT: test_a_permission_for_another_agent_is_refused,
    roster.PLAN_NOT_SEALED: test_a_step_entered_before_the_plan_is_sealed_is_refused,
    roster.STEP_NOT_IN_THE_SEALED_PLAN: test_a_step_outside_the_sealed_plan_is_refused,
    roster.STEP_WITHOUT_ENTRANCE:
        test_a_step_with_no_entrance_is_named_against_the_sealed_plan,
    roster.RECORD_ANCHOR_MISMATCH:
        test_the_anchor_is_taken_on_the_sealed_plan_and_the_record_head,
    roster.CLAIM_WITHOUT_INDEPENDENT_VERIFICATION:
        test_a_judged_claim_needs_a_verification_by_another_agent,
    roster.UNKNOWN_WITHOUT_A_NAMED_GAP:
        test_a_cannot_determine_claim_publishes_with_its_gap_named,
    roster.RECORD_IS_APPEND_ONLY: test_the_record_cannot_be_rewritten,
    roster.RECORD_CHAIN_BROKEN: test_the_record_is_a_hash_chain_and_an_edit_breaks_it,
}


def test_every_refusal_in_the_closed_set_is_raised_by_a_fixture() -> None:
    assert set(FIXTURES) == set(roster.REFUSALS)
    for code, fixture in FIXTURES.items():
        fixture()


def test_a_secret_the_document_rules_catch_is_refused_too() -> None:
    """Two shapes, two of the product's own rules: a bare token and an assigned one."""

    gate, stamp = gate_and_stamp(role_key="narrative_writer")
    assigned = "password=hunter2hunter2"
    output = an_output("narrative_writer", text="the run used " + assigned,
                       sentences=(roster.Sentence(text="the run used " + assigned,
                                                  evidence=("e1",)),),
                       evidence=(a_fact(),))
    with pytest.raises(roster.RosterRefusal) as caught:
        gate.leave(stamp, output)
    assert caught.value.code == roster.SECRET_IN_OUTPUT
    assert "assigned_secret" in str(caught.value)
    assert "hunter2hunter2" not in str(caught.value)
