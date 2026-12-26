# -*- coding: utf-8 -*-
"""The roster: ten roles, one gate, and the boundary each role may not cross.

The owner's rule for this module: an army without a roster is a number, and a
roster without a gate is names. So the roster is data - what each role owns, what
it may not touch and what it emits - and the gate is checks that raise a named
refusal, so the contract can be tested before any agent exists to break it.

Three things are deliberately one-way:

* a stamp is minted by `Gate.enter` and accepted only by `Gate.leave`, so a step
  that never passed the entrance cannot produce a stamped output;
* an external output leaves only through `Gate.publish`, which accepts nothing
  but a stamped output whose hash still matches, so there is no second road;
* the record is append-only and hash-chained. `Gate.rewrite` exists only to
  raise, and `verify_record` walks the chain, so an entry edited in the store
  fails to verify rather than reading as history.

Nothing here calls a model, opens a socket or writes a file. The framework these
roles belong to sits above the engine, is optional, is off by default and is
outside the measurement path: its job is a natural-language query over the
evidence index and the narrative of a report, never a source of truth. The model
provider is the owner's decision and is still open; for the isolated government
build the rule is a local model or no model. This module therefore imports no
agent framework and no telemetry path, and `tests/test_roster.py` holds that as a
property of the source rather than as a sentence in a document.

The ten roles are the same ten the owner wrote for `Noursms1/Blackbox`, and
`ROLE_TABLE_SHA256` is the digest both repositories pin, so a role edited in one
of them fails here rather than drifting quietly. What differs between the two is
`enforced_by`: the symbols in *this* repository that make each "may not" a check
rather than an intention. One role has no such symbol here - the applier - and it
says so instead of borrowing one.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import evidence_contract, redact, scope as scope_mod, step_policy
from .observation import canonical, claims as claims_mod
from .refusal import APP_GUARD, PROGRAM_SCOPE, Refusal

SCHEMA = "arsenal-agent-roster/1"


# --------------------------------------------------------------------------
# The ten roles, in the owner's words
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Role:
    """One row of the roster: owns, may not touch, emits, and what checks it here."""

    key: str
    name: str
    name_ar: str
    owns: str
    may_not: Tuple[str, ...]
    emits: str
    output_kind: str
    enforced_by: Tuple[str, ...] = ()
    unbound_because: str = ""

    @property
    def bound(self) -> bool:
        return bool(self.enforced_by)

    def as_row(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "name_ar": self.name_ar,
            "owns": self.owns,
            "may_not": list(self.may_not),
            "emits": self.emits,
            "output_kind": self.output_kind,
        }


ROLES: Tuple[Role, ...] = (
    Role(
        key="scope_registrar",
        name="Scope registrar",
        name_ar="مسجل النطاق",
        owns="the program file, the authorised handles and the policy sentence for each step",
        may_not=("the user's account and session", "widening the scope"),
        emits="a site scope with its hashes",
        output_kind="scope",
        enforced_by=("engine.scope:extract_host", "engine.scope:first_match"),
    ),
    Role(
        key="planner",
        name="Planner",
        name_ar="المخطط",
        owns="splitting the task into steps, each step with its policy sentence",
        may_not=("any execution", "any network connection"),
        emits="a numbered step plan",
        output_kind="plan",
        enforced_by=("engine.step_policy:step",),
    ),
    Role(
        key="executor",
        name="Executor",
        name_ar="المنفذ",
        owns="executing one approved step in an isolated environment",
        may_not=(
            "a step without a policy sentence",
            "modifying code",
            "leaving the scope",
        ),
        emits="a trace and a result with an exit status",
        output_kind="trace",
        enforced_by=("engine.step_policy:may_run", "engine.scope:matches"),
    ),
    Role(
        key="evidence_collector",
        name="Evidence collector",
        name_ar="جامع الأدلة",
        owns="hashes, times, captures, and binding each piece of evidence to its step",
        may_not=("interpretation", "judgement"),
        emits="an evidence pack with its identities",
        output_kind="evidence_pack",
        enforced_by=("engine.evidence_contract:validate", "engine.verification:record"),
    ),
    Role(
        key="claim_builder",
        name="Claim builder",
        name_ar="باني الادعاء",
        owns="wording a claim and binding it to its evidence",
        may_not=("a claim without evidence", "turning UNKNOWN into a success"),
        emits="a claim with its three-state verdict",
        output_kind="claim",
        enforced_by=("engine.observation.claims:first", "engine.observation.claims:revise"),
    ),
    Role(
        key="independent_verifier",
        name="Independent verifier",
        name_ar="المتحقق المستقل",
        owns="reproducing the claim or refusing it",
        may_not=("modifying the claim so that it passes",),
        emits="an acceptance or a named refusal",
        output_kind="verification",
        enforced_by=("engine.observation.claims:verify", "engine.verification:capture_plan"),
    ),
    Role(
        key="narrative_writer",
        name="Narrative writer",
        name_ar="كاتب السرد",
        owns="Arabic and English narrative from structured facts",
        may_not=("a number of its own", "a verdict of its own", "secret bytes"),
        emits="text where every sentence is bound to evidence",
        output_kind="narrative",
        enforced_by=("engine.redact:redact_document", "engine.hackerone_submit:report_text"),
    ),
    Role(
        key="remediation_proposer",
        name="Remediation proposer",
        name_ar="مقترح الإصلاح",
        owns="a remediation intent only",
        may_not=("a literal replacement string", "applying anything"),
        emits="a proposal with its identity",
        output_kind="proposal",
        enforced_by=("engine.findings:make_finding",),
    ),
    Role(
        key="applier",
        name="Applier",
        name_ar="المطبق",
        owns="applying a verified proposal inside the sandbox",
        may_not=("applying without a verification bound to the identity",),
        emits="a result or a named refusal",
        output_kind="result",
        enforced_by=(),
        unbound_because=(
            "this product never modifies the target and never modifies the user's code: "
            "a finding is text, a remediation is advice, and there is nothing here for an "
            "applier to apply. The role is refused by name rather than faked with a "
            "surface it does not have"
        ),
    ),
    Role(
        key="incident_recorder",
        name="Incident recorder",
        name_ar="مسجل الحوادث",
        owns="failures, refusals and violations",
        may_not=("hiding the record", "rewriting the record"),
        emits="an append-only record",
        output_kind="record",
        enforced_by=("engine.roster:verify_record", "engine.refusal:require_party"),
    ),
)

ROLE_KEYS: Tuple[str, ...] = tuple(role.key for role in ROLES)
_BY_KEY: Dict[str, Role] = {role.key: role for role in ROLES}

# The digest of the ten rows above, in the canonical form both repositories hash:
# sorted keys, no insignificant whitespace, UTF-8. It is pinned in
# `Noursms1/Blackbox` as `blackbox/roster.py:ROLE_TABLE_SHA256` with the same
# value, so a role edited in either repository fails its own test instead of
# drifting into two contracts with one name.
ROLE_TABLE_SHA256 = "628f80e7a3bacf6d9aa75a9eabef1431b2e5115e899e322ecf0f00d783695f88"


def role_table_digest() -> str:
    """The one digest of the ten rows, computed from the data rather than typed."""

    payload = json.dumps([role.as_row() for role in ROLES], sort_keys=True,
                         separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def role(key: str) -> Role:
    """The role a key names, or a named refusal. There is no default role."""

    found = _BY_KEY.get(str(key))
    if found is None:
        raise RosterRefusal(ROLE_UNKNOWN, "no role %r in the roster" % (key,))
    return found


# --------------------------------------------------------------------------
# Refusals: a closed set, so a name cannot be invented and a rule cannot be silent
# --------------------------------------------------------------------------

ROLE_UNKNOWN = "role_unknown"
ROLE_NOT_BOUND_IN_THIS_PRODUCT = "role_not_bound_in_this_product"
PERMISSION_MISSING = "permission_missing"
PERMISSION_NOT_FOR_THIS_ROLE = "permission_not_for_this_role"
PERMISSION_SCOPE_MISMATCH = "permission_scope_mismatch"
SCOPE_MISSING = "scope_missing"
SCOPE_TARGET_MISMATCH = "scope_target_mismatch"
POLICY_SENTENCE_MISSING = "policy_sentence_missing"
POLICY_SENTENCE_FORBIDS_THE_STEP = "policy_sentence_forbids_the_step"
POLICY_SENTENCE_NOT_THE_USERS_DECISION = "policy_sentence_not_the_users_decision"
POLICY_SENTENCE_FOR_ANOTHER_STEP = "policy_sentence_for_another_step"
INPUT_IDENTITY_MISSING = "input_identity_missing"
STAMP_NOT_ISSUED = "stamp_not_issued"
STAMP_NOT_THIS_AGENTS = "stamp_not_this_agents"
OUTPUT_NOT_THIS_ROLES = "output_not_this_roles"
NUMBER_NOT_FROM_THE_ENGINE = "number_not_from_the_engine"
CLAIM_WITHOUT_EVIDENCE = "claim_without_evidence"
VERDICT_UNKNOWN_STATE = "verdict_unknown_state"
EVIDENCE_NOT_IN_PACK = "evidence_not_in_pack"
MODEL_PROSE_IS_NOT_EVIDENCE = "model_prose_is_not_evidence"
UNKNOWN_TURNED_INTO_SUCCESS = "unknown_turned_into_success"
UNKNOWN_HIDDEN = "unknown_hidden"
SENTENCE_WITHOUT_EVIDENCE = "sentence_without_evidence"
SECRET_IN_OUTPUT = "secret_in_output"
FINDING_CONTRACT_INCOMPLETE = "finding_contract_incomplete"
EXTERNAL_OUTPUT_WITHOUT_STAMP = "external_output_without_stamp"
STAMP_DOES_NOT_MATCH_OUTPUT = "stamp_does_not_match_output"
INTERNAL_OUTPUT_PUBLISHED = "internal_output_published"
SELF_GRANTED_PERMISSION = "self_granted_permission"
STEP_WITHOUT_ENTRANCE = "step_without_entrance"
RECORD_ANCHOR_MISMATCH = "record_anchor_mismatch"
CLAIM_WITHOUT_INDEPENDENT_VERIFICATION = "claim_without_independent_verification"
PERMISSION_NOT_FOR_THIS_AGENT = "permission_not_for_this_agent"
MINTING_IDENTITY_NOT_A_CAPABILITY = "minting_identity_not_a_capability"
PLAN_NOT_SEALED = "plan_not_sealed"
STEP_NOT_IN_THE_SEALED_PLAN = "step_not_in_the_sealed_plan"
UNKNOWN_WITHOUT_A_NAMED_GAP = "unknown_without_a_named_gap"
RECORDER_IS_THE_EXECUTOR = "recorder_is_the_executor"
RECORD_IS_APPEND_ONLY = "record_is_append_only"
RECORD_CHAIN_BROKEN = "record_chain_broken"

# The vocabulary the two repositories share, pinned rather than imported: a
# repository cannot import the other one's module, so the list is written here
# and the test fails if this file starts using a name that is in neither list.
SHARED_VOCABULARY: frozenset = frozenset({
    "role_unknown",
    "permission_missing",
    "permission_not_for_this_role",
    "permission_scope_mismatch",
    "scope_missing",
    "policy_sentence_missing",
    "policy_sentence_not_in_scope",
    "input_identity_missing",
    "stamp_not_issued",
    "stamp_not_this_agents",
    "output_not_this_roles",
    "number_not_from_the_engine",
    "claim_without_evidence",
    "verdict_unknown_state",
    "evidence_not_in_pack",
    "model_prose_is_not_evidence",
    "unknown_turned_into_success",
    "unknown_hidden",
    "sentence_without_evidence",
    "secret_in_output",
    "replacement_not_a_kind",
    "apply_without_bound_verification",
    "external_output_without_stamp",
    "stamp_does_not_match_output",
    "record_is_append_only",
    "status_unknown",
    "agent_duplicate",
    "stopped_agent_moved_silently",
    "proposer_is_the_applier",
    "proposer_not_recorded",
    "record_chain_broken",
    "recorder_is_the_executor",
    "self_granted_permission",
    "step_without_entrance",
    "record_anchor_mismatch",
    "claim_without_independent_verification",
    "permission_not_for_this_agent",
    "minting_identity_not_a_capability",
    "plan_not_sealed",
    "step_not_in_the_sealed_plan",
    "unknown_without_a_named_gap",
})

# Names this product needs and Blackbox does not: the policy reading it has, the
# scope it matches, and the seven-part finding contract it enforces.
ARSENAL_ONLY: frozenset = frozenset({
    ROLE_NOT_BOUND_IN_THIS_PRODUCT,
    SCOPE_TARGET_MISMATCH,
    POLICY_SENTENCE_FORBIDS_THE_STEP,
    POLICY_SENTENCE_NOT_THE_USERS_DECISION,
    POLICY_SENTENCE_FOR_ANOTHER_STEP,
    FINDING_CONTRACT_INCOMPLETE,
    INTERNAL_OUTPUT_PUBLISHED,
})

REFUSALS: frozenset = frozenset({
    ROLE_UNKNOWN,
    ROLE_NOT_BOUND_IN_THIS_PRODUCT,
    PERMISSION_MISSING,
    PERMISSION_NOT_FOR_THIS_ROLE,
    PERMISSION_SCOPE_MISMATCH,
    SCOPE_MISSING,
    SCOPE_TARGET_MISMATCH,
    POLICY_SENTENCE_MISSING,
    POLICY_SENTENCE_FORBIDS_THE_STEP,
    POLICY_SENTENCE_NOT_THE_USERS_DECISION,
    POLICY_SENTENCE_FOR_ANOTHER_STEP,
    INPUT_IDENTITY_MISSING,
    STAMP_NOT_ISSUED,
    STAMP_NOT_THIS_AGENTS,
    OUTPUT_NOT_THIS_ROLES,
    NUMBER_NOT_FROM_THE_ENGINE,
    CLAIM_WITHOUT_EVIDENCE,
    VERDICT_UNKNOWN_STATE,
    EVIDENCE_NOT_IN_PACK,
    MODEL_PROSE_IS_NOT_EVIDENCE,
    UNKNOWN_TURNED_INTO_SUCCESS,
    UNKNOWN_HIDDEN,
    SENTENCE_WITHOUT_EVIDENCE,
    SECRET_IN_OUTPUT,
    FINDING_CONTRACT_INCOMPLETE,
    EXTERNAL_OUTPUT_WITHOUT_STAMP,
    STAMP_DOES_NOT_MATCH_OUTPUT,
    INTERNAL_OUTPUT_PUBLISHED,
    SELF_GRANTED_PERMISSION,
    STEP_WITHOUT_ENTRANCE,
    RECORD_ANCHOR_MISMATCH,
    CLAIM_WITHOUT_INDEPENDENT_VERIFICATION,
    PERMISSION_NOT_FOR_THIS_AGENT,
    MINTING_IDENTITY_NOT_A_CAPABILITY,
    PLAN_NOT_SEALED,
    STEP_NOT_IN_THE_SEALED_PLAN,
    UNKNOWN_WITHOUT_A_NAMED_GAP,
    RECORDER_IS_THE_EXECUTOR,
    RECORD_IS_APPEND_ONLY,
    RECORD_CHAIN_BROKEN,
})

# The shared names this repository does not raise, each with the reason. The
# reason is not an excuse: it is the boundary of what this roster can check
# today, written where a reader will find it instead of in a footnote.
NOT_RAISED_HERE: Dict[str, str] = {
    "replacement_not_a_kind":
        "the applier is unbound in this product, so a replacement kind has no reader",
    "apply_without_bound_verification":
        "the applier is unbound in this product, so there is no apply to bind a "
        "verification to",
    "proposer_is_the_applier":
        "the applier is unbound in this product, so the two identities never meet",
    "proposer_not_recorded":
        "the applier is unbound in this product, so the proposal identity is never "
        "needed to show a difference",
    "status_unknown":
        "this repository holds no agent inventory yet, so no agent has a status to be "
        "unknown",
    "agent_duplicate":
        "this repository holds no agent inventory yet, so no identity can be duplicated",
    "stopped_agent_moved_silently":
        "this repository holds no agent inventory yet, so no stopped agent can be moved",
    "policy_sentence_not_in_scope":
        "engine.step_policy.read refuses a reading taken for another program or another "
        "policy version before a reading exists, so this roster never sees one",
}

_PARTY_BY_CODE: Dict[str, str] = {
    SCOPE_MISSING: PROGRAM_SCOPE,
    SCOPE_TARGET_MISMATCH: PROGRAM_SCOPE,
    POLICY_SENTENCE_FORBIDS_THE_STEP: PROGRAM_SCOPE,
    POLICY_SENTENCE_NOT_THE_USERS_DECISION: PROGRAM_SCOPE,
}


class RosterRefusal(Refusal):
    """A named refusal. The code is the name; the detail says what was missing.

    It is the application's own `Refusal`, so a roster refusal carries the party
    that refused like every other refusal in the product: the program when the
    program's scope or its own sentence is what stopped the step, this
    application's guard for everything the roster itself checks.
    """

    def __init__(self, code: str, why: str = "", *, role_key: Optional[str] = None) -> None:
        if code not in REFUSALS:
            raise ValueError("%r is not a refusal this roster may emit" % (code,))
        self.why = why
        self.role_key = role_key
        message = "%s: %s" % (code, why) if why else code
        super().__init__(code, message, party=_PARTY_BY_CODE.get(code, APP_GUARD),
                         detail={"why": why, "role": role_key} if (why or role_key) else None)


# --------------------------------------------------------------------------
# What an agent stands on, what it hands back, and what it may publish
# --------------------------------------------------------------------------

EVIDENCE_KINDS: Tuple[str, ...] = ("engine_fact", "capture", "hash", "time", "exit_status")
# A model's own words are never evidence. The names are here so a producer that
# cites them gets a refusal that says which rule it broke, rather than a pack
# that quietly accepts prose as a fact.
PROSE_KINDS: Tuple[str, ...] = ("model_prose", "narrative", "model_text")
# What may leave the application. A plan, a trace, an evidence pack, a
# verification, a proposal and the record are internal artefacts: they are the
# working, not the report.
PUBLISHABLE_KINDS: Tuple[str, ...] = ("narrative", "claim")

# A standalone number in prose: not part of a word, not part of a dotted path or
# a version. Decimals and thousands separators are one number.
_NUMBER = re.compile(r"(?<![\w.])(\d+(?:[.,]\d+)*)(?![\w.])")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def numbers_in(text: str) -> List[str]:
    """Every standalone number in a piece of prose, in the order it appears."""

    return [match.group(1) for match in _NUMBER.finditer(text or "")]


@dataclass(frozen=True)
class Permission:
    """One grant: this role, this program, this target, and who minted it.

    `minted_by` is the party that stands behind the grant, and it is checked:
    a grant whose minting party is the role it grants is refused. It is a name,
    not a process boundary - see the page for what that does and does not stop.
    """

    id: str
    role: str
    program: str
    target: str
    agent: str = ""
    minted_by: str = ""
    session: str = ""


@dataclass(frozen=True)
class Session:
    """A capability the gate issued to one agent. Only a session mints a grant."""

    id: str
    agent: str


@dataclass(frozen=True)
class Plan:
    """The steps, sealed with their hash before the first one runs."""

    id: str
    steps: Tuple[str, ...]
    sealed_at: str


@dataclass(frozen=True)
class Evidence:
    """One item an agent may cite: an identity, a kind, the step it belongs to."""

    id: str
    kind: str
    step: str
    value: str = ""


@dataclass(frozen=True)
class Claim:
    """One claim and its state. `cannot_determine` is a state, not a failure."""

    id: str
    text: str
    state: str
    evidence: Tuple[str, ...] = ()
    counted_as_success: bool = False
    gap: str = ""


@dataclass(frozen=True)
class Sentence:
    """One sentence of narrative and the evidence it stands on."""

    text: str
    evidence: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Verification:
    """A verifier's output: the claim it judged, who judged it, the state and the pack.

    `verifier` is an agent identity, not a role: the same agent may wear two roles,
    and a verifier that is the builder under another role has verified nothing.
    """

    claim_id: str
    verifier: str
    state: str
    evidence_hash: str


@dataclass(frozen=True)
class Output:
    """What a role hands back, before the gate decides whether it is admissible."""

    role: str
    agent: str
    kind: str
    text: str = ""
    sentences: Tuple[Sentence, ...] = ()
    claims: Tuple[Claim, ...] = ()
    evidence: Tuple[Evidence, ...] = ()
    finding: Optional[Dict[str, Any]] = None
    verification: Optional[Verification] = None
    # Claim ids the caller does not intend to show. Withholding a
    # cannot_determine claim is the one omission this roster refuses by name.
    withheld: Tuple[str, ...] = ()

    def evidence_ids(self) -> Tuple[str, ...]:
        return tuple(item.id for item in self.evidence)

    def pack_hash(self) -> str:
        """The hash a verification covers: the pack's items, in their one canonical shape."""

        return canonical.digest([{"id": item.id, "kind": item.kind, "step": item.step,
                                  "value": item.value} for item in self.evidence])


@dataclass(frozen=True)
class Stamp:
    """The gate's receipt for an entrance. Only the gate can mint one."""

    id: str
    role: str
    agent: str
    step_id: str
    program: str
    target: str
    scope_digest: str
    policy_sha256: str
    policy_quote: str
    input_hash: str
    at: str


@dataclass(frozen=True)
class Stamped:
    """An output the gate accepted, with the hash the stamp covers."""

    stamp: Stamp
    output: Output
    output_hash: str


def _output_payload(output: Output) -> Dict[str, Any]:
    """The bytes a stamp covers: the output, in its one canonical shape."""

    return {
        "role": output.role,
        "agent": output.agent,
        "kind": output.kind,
        "text": output.text,
        "sentences": [{"text": item.text, "evidence": list(item.evidence)}
                      for item in output.sentences],
        "claims": [{"id": item.id, "text": item.text, "state": item.state,
                    "evidence": list(item.evidence),
                    "counted_as_success": item.counted_as_success,
                    "gap": item.gap}
                   for item in output.claims],
        "evidence": [{"id": item.id, "kind": item.kind, "step": item.step,
                      "value": item.value} for item in output.evidence],
        "finding": output.finding,
        "verification": (None if output.verification is None else
                         {"claim_id": output.verification.claim_id,
                          "verifier": output.verification.verifier,
                          "state": output.verification.state,
                          "evidence_hash": output.verification.evidence_hash}),
        "withheld": list(output.withheld),
    }


def state_summary(output: Output) -> str:
    """Every claim with its state, cannot_determine included. The writer prints this."""

    return "\n".join("%s: %s" % (claim.id, claim.state) for claim in output.claims)


def _authorization_fields(authorization: Any) -> Optional[Dict[str, Any]]:
    if authorization is None:
        return None
    if hasattr(authorization, "as_dict"):
        return dict(authorization.as_dict())
    if isinstance(authorization, dict):
        return dict(authorization)
    return None


# --------------------------------------------------------------------------
# The gate
# --------------------------------------------------------------------------


class Gate:
    """The one way in and the one way out.

    An agent holds no publish, no send and no write. It stands on a grant, it
    passes a stamp, and the gate publishes. Nothing here stops an agent that can
    write code from going around it; what it does is make the ordinary path the
    safe one and the bypass visible in an append-only, hash-chained record.
    """

    def __init__(self) -> None:
        self._granted: Dict[str, Permission] = {}
        self._sessions: Dict[str, Session] = {}
        self._plan: Optional[Plan] = None
        self._minted: set = set()
        self._record: List[Dict[str, Any]] = []
        self._owners: Dict[str, str] = {}

    # -- what the owner grants ---------------------------------------------

    def open_session(self, agent: str) -> Session:
        """Issue one agent a capability. A grant is minted by a session, not a string."""

        session = Session(
            id=canonical.digest({"agent": str(agent), "n": len(self._sessions) + 1}),
            agent=str(agent))
        self._sessions[session.id] = session
        return session

    def seal_plan(self, steps: Sequence[str]) -> Plan:
        """Seal the plan's steps before the first one runs, so a missing entrance shows."""

        ordered = [str(step) for step in steps]
        if not ordered:
            raise ValueError("a plan with no steps cannot be sealed")
        if len(set(ordered)) != len(ordered):
            raise ValueError("a step appears twice in the plan: %r" % (ordered,))
        plan = Plan(id=canonical.digest({"steps": ordered}), steps=tuple(ordered),
                    sealed_at=_now())
        self._plan = plan
        self._record_entry("plan_sealed", plan=plan.id, steps=ordered)
        return plan

    def plan(self) -> Optional[Plan]:
        return self._plan

    def grant(self, *, role_key: str, program: str, target: str, for_agent: str,
              session: Session) -> Permission:
        """Mint one grant, naming the party that stands behind it.

        An agent that builds its own `Permission` has none. A grant whose minting
        party is the role it grants is refused: that is the self-grant this
        function can see. What it cannot see is a role that calls this function
        directly, because it is a callable in the same process; the page says so
        and names the coordinator outside the process as the requirement.
        """

        found = role(role_key)
        issued = self._sessions.get(getattr(session, "id", "") or "")
        if issued is None:
            raise RosterRefusal(
                MINTING_IDENTITY_NOT_A_CAPABILITY,
                "the grant names %r as its minting party, and that is a string rather "
                "than a session this gate issued: a declared identity is not a capability"
                % (getattr(session, "agent", None) or session,), role_key=found.key)
        if issued.agent == str(for_agent):
            raise RosterRefusal(
                SELF_GRANTED_PERMISSION,
                "agent %r minted the grant it is itself given for %r: the same agent may "
                "wear two roles, and the identity is what this compares"
                % (issued.agent, found.key), role_key=found.key)
        permission = Permission(
            id=canonical.digest({"role": found.key, "program": program, "target": target,
                                 "agent": str(for_agent), "minted_by": issued.agent,
                                 "n": len(self._granted) + 1}),
            role=found.key,
            program=str(program or ""),
            target=str(target or ""),
            agent=str(for_agent),
            minted_by=issued.agent,
            session=issued.id,
        )
        self._granted[permission.id] = permission
        return permission

    def assign(self, role_key: str, agent: str) -> Dict[str, Any]:
        """Give a role to an agent, or refuse by name. Ownership is not implied."""

        found = role(role_key)
        if not found.bound:
            raise RosterRefusal(ROLE_NOT_BOUND_IN_THIS_PRODUCT, found.unbound_because,
                                role_key=found.key)
        if found.key == "incident_recorder" and self._owners.get("executor") == agent:
            raise RosterRefusal(
                RECORDER_IS_THE_EXECUTOR,
                "the agent whose step caused an incident cannot be the one who decides "
                "it is closed", role_key=found.key)
        if found.key == "executor" and self._owners.get("incident_recorder") == agent:
            raise RosterRefusal(
                RECORDER_IS_THE_EXECUTOR,
                "the agent who keeps the record cannot also be the one whose steps it "
                "records", role_key=found.key)
        self._owners[found.key] = str(agent)
        self._record_entry("assign", role=found.key, agent=str(agent))
        return {"role": found.key, "agent": str(agent), "owners": dict(self._owners)}

    def owners(self) -> Dict[str, str]:
        return dict(self._owners)

    def ready_for_live(self) -> List[str]:
        """What still blocks a live run, named rather than left to a reader."""

        reasons: List[str] = []
        if "incident_recorder" not in self._owners:
            reasons.append("incident_recorder_unowned")
        if "narrative_writer" not in self._owners:
            reasons.append("narrative_writer_unowned_provider_decision")
        for found in ROLES:
            if not found.bound:
                reasons.append("role_unbound:%s" % found.key)
        # The named requirement for wiring the framework to a provider: the mint
        # has to live in a coordinator outside the agent's process, because a
        # callable in the same process cannot refuse the caller.
        reasons.append("grant_mint_outside_the_agent_process")
        return reasons

    # -- entering ----------------------------------------------------------

    def enter(self, *, role_key: str, agent: str, step: Dict[str, Any],
              permission: Optional[Permission], authorization: Any,
              reading: Optional[Dict[str, Any]],
              inputs: Optional[Dict[str, Any]] = None) -> Stamp:
        """Pass the entrance, or be refused by name before anything moves."""

        found = role(role_key)
        if not found.bound:
            raise RosterRefusal(ROLE_NOT_BOUND_IN_THIS_PRODUCT, found.unbound_because,
                                role_key=found.key)

        granted = self._granted.get(getattr(permission, "id", "") or "")
        if granted is None:
            raise RosterRefusal(
                PERMISSION_MISSING,
                "no grant this gate minted for %r: an agent does not write its own "
                "permission" % (found.key,), role_key=found.key)
        if granted.role != found.key:
            raise RosterRefusal(
                PERMISSION_NOT_FOR_THIS_ROLE,
                "the grant is for %r and the step is %r" % (granted.role, found.key),
                role_key=found.key)
        if granted.agent != str(agent):
            raise RosterRefusal(
                PERMISSION_NOT_FOR_THIS_AGENT,
                "the grant is for agent %r and this agent is %r" % (granted.agent, agent),
                role_key=found.key)

        one_step = dict(step or {})
        program = str(one_step.get("program") or "").strip()
        target = str(one_step.get("target") or "").strip()
        if granted.program != program or granted.target != target:
            raise RosterRefusal(
                PERMISSION_SCOPE_MISMATCH,
                "the grant is for %s on %s and the step is %s on %s"
                % (granted.program, granted.target, program, target), role_key=found.key)

        missing = [name for name, value in (
            ("id", one_step.get("id")),
            ("tool", one_step.get("tool")),
            ("target", target),
            ("program", program),
        ) if not str(value or "").strip()]
        if missing:
            raise RosterRefusal(INPUT_IDENTITY_MISSING,
                                "the step has no %s" % ", ".join(missing),
                                role_key=found.key)

        fields = _authorization_fields(authorization)
        if fields is None:
            raise RosterRefusal(SCOPE_MISSING, "the step stands on no authorization",
                                role_key=found.key)
        if str(fields.get("verification") or "") not in ("verified", "attested"):
            raise RosterRefusal(
                SCOPE_MISSING,
                "the authorization does not say how the target was checked (%r)"
                % (fields.get("verification"),), role_key=found.key)
        if str(fields.get("program") or "") != program:
            raise RosterRefusal(
                SCOPE_TARGET_MISMATCH,
                "the authorization is for %r and the step is on %r"
                % (fields.get("program"), program), role_key=found.key)
        try:
            host = scope_mod.extract_host(target)
            asset = scope_mod.parse_asset({"type": fields.get("scope_entry_type"),
                                           "value": fields.get("scope_entry")})
            covered = scope_mod.matches(asset, host)
        except Exception:
            covered = False
        if not covered:
            raise RosterRefusal(
                SCOPE_TARGET_MISMATCH,
                "%r does not match the authorised entry %r"
                % (target, fields.get("scope_entry")), role_key=found.key)

        if not isinstance(reading, dict) or not reading.get("verdict"):
            raise RosterRefusal(
                POLICY_SENTENCE_MISSING,
                "the step carries no reading of the program's policy: a step without a "
                "sentence is the failure this roster exists for", role_key=found.key)
        reading_step = dict(reading.get("step") or {})
        if str(reading_step.get("id") or "") != str(one_step.get("id")):
            raise RosterRefusal(
                POLICY_SENTENCE_FOR_ANOTHER_STEP,
                "the reading is for step %r and the step is %r: a verdict is never "
                "inherited" % (reading_step.get("id"), one_step.get("id")),
                role_key=found.key)
        allowed = step_policy.may_run(reading)
        if not allowed.get("run"):
            if allowed.get("verdict") == step_policy.VERDICT_FORBIDDEN:
                raise RosterRefusal(POLICY_SENTENCE_FORBIDS_THE_STEP,
                                    str(allowed.get("reason") or "forbidden"),
                                    role_key=found.key)
            raise RosterRefusal(POLICY_SENTENCE_NOT_THE_USERS_DECISION,
                                str(allowed.get("reason") or "not stated"),
                                role_key=found.key)
        if not str(reading.get("quote") or "").strip():
            # A permitted step cites the sentence that permits it. A verdict with
            # nothing to cite is a reading a report cannot stand on.
            raise RosterRefusal(POLICY_SENTENCE_MISSING,
                                "the reading permits the step and carries no sentence "
                                "to cite", role_key=found.key)

        if self._plan is None:
            raise RosterRefusal(
                PLAN_NOT_SEALED,
                "no plan is sealed, so a missing entrance could not be shown against it",
                role_key=found.key)
        if str(one_step.get("id")) not in self._plan.steps:
            raise RosterRefusal(
                STEP_NOT_IN_THE_SEALED_PLAN,
                "step %r is not in the sealed plan %r"
                % (one_step.get("id"), list(self._plan.steps)), role_key=found.key)

        body = {
            "role": found.key,
            "agent": str(agent),
            "step_id": str(one_step.get("id")),
            "program": program,
            "target": target,
            "scope_digest": canonical.digest(fields),
            "policy_sha256": str((reading.get("policy") or {}).get("policy_sha256") or ""),
            "policy_quote": str(reading.get("quote") or ""),
            "input_hash": canonical.digest({"step": one_step, "inputs": dict(inputs or {})}),
            "at": _now(),
        }
        stamp = Stamp(id=canonical.digest(body), **body)
        self._minted.add(stamp.id)
        self._record_entry("enter", role=found.key, agent=str(agent),
                           step=stamp.step_id, input_hash=stamp.input_hash,
                           stamp=stamp.id, minted_by=granted.minted_by)
        return stamp

    # -- leaving -----------------------------------------------------------

    def leave(self, stamp: Stamp, output: Output) -> Stamped:
        """Accept an output, or refuse it by the check it failed."""

        if not isinstance(stamp, Stamp) or stamp.id not in self._minted:
            raise RosterRefusal(
                STAMP_NOT_ISSUED,
                "this stamp was not minted by the gate: an entrance that did not happen "
                "cannot produce an output that did")
        if output.agent != stamp.agent:
            raise RosterRefusal(
                STAMP_NOT_THIS_AGENTS,
                "the stamp is %r's and the output is %r's" % (stamp.agent, output.agent))
        found = role(stamp.role)
        if output.kind != found.output_kind:
            raise RosterRefusal(
                OUTPUT_NOT_THIS_ROLES,
                "%r emits %r, and this output is %r"
                % (found.key, found.output_kind, output.kind), role_key=found.key)

        self._check_secrets(output)
        self._check_prose(output)
        self._check_sentences(output)
        self._check_numbers(output)
        self._check_claims(output)
        self._check_finding(output)

        stamped = Stamped(stamp=stamp, output=output,
                          output_hash=canonical.digest(_output_payload(output)))
        self._record_entry("leave", role=stamp.role, agent=stamp.agent,
                           step=stamp.step_id, output_hash=stamped.output_hash)
        return stamped

    def _prose_of(self, output: Output) -> str:
        parts = [output.text]
        parts.extend(item.text for item in output.sentences)
        parts.extend(item.text for item in output.claims)
        return "\n".join(part for part in parts if part)

    def _check_secrets(self, output: Output) -> None:
        # Two of the product's own rules, because they catch different shapes: the
        # document rules catch an assigned secret and a bearer value, and the key
        # prefix catches a bare token pasted into prose. Neither returns the value,
        # so the refusal says a secret was there without repeating it.
        prose = self._prose_of(output)
        found = redact.redact_document(prose)
        removals = found.get("removals") or []
        shaped = redact.KEY_PREFIX_RE.search(prose)
        if not removals and not shaped:
            return
        rules = sorted({item.get("rule") for item in removals})
        if shaped:
            rules.append("key_prefix")
        raise RosterRefusal(
            SECRET_IN_OUTPUT,
            "the output carries %d value(s) the redactor removes (%s); the value is "
            "not repeated here" % (max(len(removals), 1), ", ".join(rules)))

    def _check_prose(self, output: Output) -> None:
        for item in output.evidence:
            if item.kind in PROSE_KINDS:
                raise RosterRefusal(
                    MODEL_PROSE_IS_NOT_EVIDENCE,
                    "evidence %r is %r: a model's own words are never evidence"
                    % (item.id, item.kind))

    def _check_sentences(self, output: Output) -> None:
        known = set(output.evidence_ids())
        for sentence in output.sentences:
            if not sentence.evidence:
                raise RosterRefusal(
                    SENTENCE_WITHOUT_EVIDENCE,
                    "a sentence cites nothing: %r" % (sentence.text[:120],))
            for cited in sentence.evidence:
                if cited not in known:
                    raise RosterRefusal(
                        EVIDENCE_NOT_IN_PACK,
                        "the sentence cites %r, which is not in the pack" % (cited,))

    def _check_numbers(self, output: Output) -> None:
        measured = set()
        for item in output.evidence:
            measured.update(numbers_in(item.value))
        for text in [output.text] + [item.text for item in output.sentences] + \
                [item.text for item in output.claims]:
            for number in numbers_in(text):
                if number not in measured:
                    raise RosterRefusal(
                        NUMBER_NOT_FROM_THE_ENGINE,
                        "%r appears in the prose and in no engine fact: a number a "
                        "reader takes as measured must have been measured" % (number,))

    def _check_claims(self, output: Output) -> None:
        known = set(output.evidence_ids())
        states = set(claims_mod.STATES)
        for claim in output.claims:
            if claim.state not in states:
                raise RosterRefusal(
                    VERDICT_UNKNOWN_STATE,
                    "%r has state %r: the three states are %s"
                    % (claim.id, claim.state, ", ".join(claims_mod.STATES)))
            if claim.state in (claims_mod.SUPPORTED, claims_mod.UNSUPPORTED) \
                    and not claim.evidence:
                raise RosterRefusal(
                    CLAIM_WITHOUT_EVIDENCE,
                    "%r says %r and cites nothing" % (claim.id, claim.state))
            for cited in claim.evidence:
                if cited not in known:
                    raise RosterRefusal(
                        EVIDENCE_NOT_IN_PACK,
                        "%r cites %r, which is not in the pack" % (claim.id, cited))
            if claim.state == claims_mod.CANNOT_DETERMINE and claim.counted_as_success:
                raise RosterRefusal(
                    UNKNOWN_TURNED_INTO_SUCCESS,
                    "%r is cannot_determine and is counted as a success" % (claim.id,))
        withheld = set(output.withheld)
        for claim in output.claims:
            if claim.id in withheld and claim.state == claims_mod.CANNOT_DETERMINE:
                raise RosterRefusal(
                    UNKNOWN_HIDDEN,
                    "%r is cannot_determine and the output withholds it" % (claim.id,))

    def _check_finding(self, output: Output) -> None:
        if output.finding is None:
            return
        verdict = evidence_contract.validate(output.finding, external=True)
        if not verdict.get("ok"):
            raise RosterRefusal(
                FINDING_CONTRACT_INCOMPLETE,
                "%s: %s" % (", ".join(verdict.get("missing") or []),
                            verdict.get("refused_because") or ""))

    # -- out ---------------------------------------------------------------

    def _check_independent_verification(self, output: Output) -> None:
        """A judged claim leaves only with a verification by another agent.

        Both directions need it: a wrong claim can be a false positive as much as a
        false negative, so `unsupported` is verified like `supported`. A
        cannot_determine claim is not a judgement, so it leaves without a verification
        and with its gap named instead.
        """

        pack = output.pack_hash()
        for claim in output.claims:
            if claim.state == claims_mod.CANNOT_DETERMINE:
                if not str(claim.gap or "").strip():
                    raise RosterRefusal(
                        UNKNOWN_WITHOUT_A_NAMED_GAP,
                        "%r is cannot_determine and names no gap: what could not be "
                        "determined is the record, not a silence" % (claim.id,))
                continue
            verification = output.verification
            if verification is None or verification.claim_id != claim.id:
                raise RosterRefusal(
                    CLAIM_WITHOUT_INDEPENDENT_VERIFICATION,
                    "%r is %s and no verification names it" % (claim.id, claim.state))
            if verification.state != claim.state:
                raise RosterRefusal(
                    CLAIM_WITHOUT_INDEPENDENT_VERIFICATION,
                    "%r is %s and its verification says %r"
                    % (claim.id, claim.state, verification.state))
            if verification.evidence_hash != pack:
                raise RosterRefusal(
                    CLAIM_WITHOUT_INDEPENDENT_VERIFICATION,
                    "%r was verified against another evidence pack: the verification "
                    "covers the pack's hash, not the pack's name" % (claim.id,))
            if verification.verifier == output.agent:
                raise RosterRefusal(
                    CLAIM_WITHOUT_INDEPENDENT_VERIFICATION,
                    "%r was verified by %r, which is the agent that built it: another "
                    "role is not another agent" % (claim.id, verification.verifier))

    def publish(self, stamped: Stamped, *, channel: str) -> Dict[str, Any]:
        """The only road out. Nothing but a stamped, matching output leaves."""

        if not isinstance(stamped, Stamped):
            raise RosterRefusal(
                EXTERNAL_OUTPUT_WITHOUT_STAMP,
                "an external output leaves only through a stamped output; this is not one")
        if stamped.stamp.id not in self._minted:
            raise RosterRefusal(STAMP_NOT_ISSUED,
                                "the stamp on this output was not minted by the gate")
        if canonical.digest(_output_payload(stamped.output)) != stamped.output_hash:
            raise RosterRefusal(
                STAMP_DOES_NOT_MATCH_OUTPUT,
                "the bytes changed after the stamp: the stamp covers what the gate saw")
        if stamped.output.kind not in PUBLISHABLE_KINDS:
            raise RosterRefusal(
                INTERNAL_OUTPUT_PUBLISHED,
                "a %r is the working, not the report: what leaves is a narrative or a "
                "claim" % (stamped.output.kind,))
        self._check_independent_verification(stamped.output)
        return self._record_entry(
            "publish", role=stamped.stamp.role, agent=stamped.stamp.agent,
            step=stamped.stamp.step_id, channel=str(channel or ""),
            output_hash=stamped.output_hash)

    # -- the record --------------------------------------------------------

    def _record_entry(self, kind: str, **fields: Any) -> Dict[str, Any]:
        body = {
            "seq": len(self._record) + 1,
            "kind": kind,
            "at": _now(),
            "prev": self._record[-1]["hash"] if self._record else "",
        }
        body.update(fields)
        body["hash"] = canonical.digest(body)
        self._record.append(body)
        return dict(body)

    def refuse(self, refusal: RosterRefusal, *, agent: Optional[str] = None,
               step: Optional[str] = None) -> Dict[str, Any]:
        """A refusal is recorded too: a record of the passes is not a record."""

        return self._record_entry("refusal", role=refusal.role_key, agent=agent,
                                  step=step, code=refusal.code, party=refusal.party)

    def record(self) -> List[Dict[str, Any]]:
        return [dict(entry) for entry in self._record]

    def verify_record(self, *, anchor: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        return verify_record(self._record, plan=self._plan, anchor=anchor)

    def anchor(self) -> Dict[str, Any]:
        """What is published outside this process: the sealed plan and the record head.

        Taken on both, because a head alone proves the final chain and says nothing
        about what was removed before it was written. The plan was sealed before the
        first step ran, so a step deleted from the record is still named by it.
        """

        return {"plan": self._plan.id if self._plan is not None else "",
                "entries": len(self._record),
                "head": self._record[-1]["hash"] if self._record else ""}

    def rewrite(self, *args: Any, **kwargs: Any) -> None:
        raise RosterRefusal(
            RECORD_IS_APPEND_ONLY,
            "there is no rewrite: a correction is a new entry that cites the one it "
            "corrects")


def verify_record(entries: Sequence[Dict[str, Any]], *,
                  plan: Optional[Plan] = None,
                  anchor: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Walk the chain, then check what the chain cannot see by itself.

    The chain proves that no entry was edited. It does not prove that no entry
    was left out: an agent that never entered leaves absence, and absence is not
    a line. Two things close that, and both are optional because both need
    something from outside the record - the plan's steps, and a head digest
    published where the process cannot rewrite it.
    """

    previous = ""
    for position, entry in enumerate(entries, start=1):
        body = {key: value for key, value in entry.items() if key != "hash"}
        if body.get("prev") != previous:
            raise RosterRefusal(
                RECORD_CHAIN_BROKEN,
                "entry %d links to %r and the entry before it ends at %r"
                % (position, body.get("prev"), previous))
        if canonical.digest(body) != entry.get("hash"):
            raise RosterRefusal(
                RECORD_CHAIN_BROKEN,
                "entry %d no longer hashes to its own record: it was edited in the store"
                % (position,))
        previous = str(entry.get("hash") or "")
    if anchor is not None:
        if str(anchor.get("plan") or "") != (plan.id if plan is not None else ""):
            raise RosterRefusal(
                RECORD_ANCHOR_MISMATCH,
                "the anchor was taken on plan %r and this record is judged against %r"
                % (anchor.get("plan"), plan.id if plan is not None else None))
        if str(anchor.get("head") or "") != previous:
            raise RosterRefusal(
                RECORD_ANCHOR_MISMATCH,
                "the record ends at %r and the anchor published outside this process says "
                "%r: entries were removed from the end" % (previous, anchor.get("head")))
        if int(anchor.get("entries") or 0) != len(entries):
            raise RosterRefusal(
                RECORD_ANCHOR_MISMATCH,
                "the record holds %d entries and the anchor says %r"
                % (len(entries), anchor.get("entries")))
    if plan is not None:
        entered = {str(entry.get("step") or "") for entry in entries
                   if entry.get("kind") == "enter"}
        for step in plan.steps:
            if step not in entered:
                raise RosterRefusal(
                    STEP_WITHOUT_ENTRANCE,
                    "step %r is in the sealed plan %r and has no entrance in the record: "
                    "a step that never passed the gate leaves absence, and the plan is "
                    "what makes it visible" % (step, plan.id))
        for step in sorted(entered - set(plan.steps)):
            raise RosterRefusal(
                STEP_NOT_IN_THE_SEALED_PLAN,
                "the record holds an entrance for %r, which the sealed plan does not "
                "contain" % (step,))
    return {"entries": len(entries), "head": previous}
