# -*- coding: utf-8 -*-
"""The route through the Android chain: every gate in order, and the first one that closes.

The branch points of the chain were found one at a time, by building the thing
and then hitting the gate it died at: a program closed to submissions, a stage
its policy never addresses, an app that refuses the emulator, a result class the
program closes, a means of proof it forbids, a build shape it forbids, an account
below the Signal the program requires. Each of those ends the path, and each of
them is knowable before any work starts.

So the path is a list of gates. Each gate asks one question, rests on a record
that already exists rather than on a copy of its knowledge here, and carries the
state that record gives it:

 1 accepting_submissions  config/mobile_stages.json, the field the tool's own gate asks first
 2 stage                  config/mobile_stages.json, the state of the stage the lead needs
 3 basis                  config/mobile_stages.json, how directly the policy states that state
 4 environment            config/mobile_environments.json, the launch a probe observed and where it came from
 5 evidence_class         config/mobile_stages.json, the result class the produce record closes or admits
 6 instrumentation        config/mobile_stages.json, the runtime clause the record quotes
 7 repackaging            config/mobile_stages.json, the distribution clause and the record's own constraint
 8 signal                 engine/program_intel.py's record of the program's submission requirements

Three rules decide the verdict, and they are the reason the module exists:

* **An unknown gate is not a pass.** A gate whose record is missing, or whose
  question no record answers, blocks the path and names the test that settles it.
  Gate 4 is the clear case: an entry in config/mobile_environments.json counts only
  when it carries the run, the commit and the probe that observed the launch, so an
  app nobody has launched is unknown, and so is one whose launch was merely
  asserted.
* **No state is upgraded on inference.** A stage state this module does not know
  is unknown, not open; a policy that never addresses runtime hooking does not
  permit it; an absence of a prohibition is not a permission. The only states that
  open a gate are the ones a record states, in the words this module reads.
* **A refusal carries the condition that opens it.** Every closed and unknown gate
  returns `opens`, so the record says what would have to change rather than only
  that the path stopped.

One gate does not stop the path at all. A Signal below a program's requirement does
not prevent a report being submitted: it makes the report a trial rather than one
that counts on the researcher's record. So the Signal gate stays open and the
result carries `outcome: trial` with the requirement, the account's current value
and what moves it. A gate with no way past is a wall, and a wall that is not really
a wall teaches the operator to ignore the route.

The refusal classes the stage gate uses are the ones data/scripts/apk_provenance.py
already refuses with (`program_not_accepting_submissions`,
`stage_forbidden_by_policy`, `stage_silent_in_policy`), because the two must not
drift into two vocabularies for one decision. The classes the other gates add
follow the same shape.

Nothing here sends a request, reads a package or runs a device. The route is a
reading of records, and the environment gate reads a record a probe wrote rather
than a claim about an app.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_FILE = os.path.join(BASE_DIR, "config", "mobile_stages.json")
PROFILES_FILE = os.path.join(BASE_DIR, "config", "program_profiles.json")
ENVIRONMENTS_FILE = os.path.join(BASE_DIR, "config", "mobile_environments.json")

STAGES = ("discover", "unpack", "analyse", "produce")

OPEN = "open"
BOUNDED = "bounded"
CLOSED = "closed"
UNKNOWN = "unknown"
STATES = (OPEN, BOUNDED, CLOSED, UNKNOWN)

# A stage state that lets the stage run. `bounded` is not in this list because it
# is not the same answer: it runs, and the ceiling travels with it.
# `offline_no_service_contact` says the stage reads a package already in hand and
# sends no request to anyone, so a clause about scanners against a service neither
# authorises it nor forbids it; it opens the stage the way `offline` does, and the
# name keeps it from reading as a permission the policy never gave.
STAGE_OPEN_STATES = ("permitted", "not_governed", "offline", "offline_no_service_contact")

# The classes this module can name. The first three are the tool's own; the rest
# are the gates the tool never had, and they follow its naming.
PROGRAM_CLOSED = "program_not_accepting_submissions"
STAGE_FORBIDDEN = "stage_forbidden_by_policy"
STAGE_SILENT = "stage_silent_in_policy"
BASIS_UNSTATED = "produce_basis_unstated"
APP_REFUSED = "app_refused_in_environment"
EVIDENCE_CLASS_CLOSED = "evidence_class_closed"
INSTRUMENTATION_CLOSED = "instrumentation_closed"
REPACK_FORBIDDEN = "repack_forbidden"
# Not a refusal: a report below the requirement is submitted, as a trial. The
# marker travels in the result's outcome, not in the list of things that stop a path.
SIGNAL_TRIAL = "signal_trial"

REFUSALS = (
    PROGRAM_CLOSED,
    STAGE_FORBIDDEN,
    STAGE_SILENT,
    BASIS_UNSTATED,
    APP_REFUSED,
    EVIDENCE_CLASS_CLOSED,
    INSTRUMENTATION_CLOSED,
    REPACK_FORBIDDEN,
)

# The lead's own declarations. A value outside these is not read as a default:
# it is unknown, and the gate says which declaration it needs.
EVIDENCE_CLASSES = ("sensitive_data_leak", "crash", "hardening")
METHODS = ("harness", "instrumentation")

GATE_ORDER = (
    "accepting_submissions",
    "stage",
    "basis",
    "environment",
    "evidence_class",
    "instrumentation",
    "repackaging",
    "signal",
)

QUESTIONS = {
    "accepting_submissions": "is the program taking reports at all",
    "stage": "does the program's policy let the stage this lead needs run",
    "basis": "how directly does the policy state the basis for its produce decision",
    "environment": "does the app stay alive in the environment we have",
    "evidence_class": "does the class of evidence this lead produces pay here",
    "instrumentation": "does the proof need runtime instrumentation, and is that permitted",
    "repackaging": "does the proof need a modified build, and is that permitted",
    "signal": "does the account meet the program's Signal requirement",
}


# ---------------------------------------------------------------------------
# The records
# ---------------------------------------------------------------------------
def load_policy(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The stage record, or None when the repository does not carry one.

    The same file data/scripts/apk_provenance.py reads, so a stage state is one
    answer for the tool and for the route.
    """
    try:
        with open(path or POLICY_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def load_profiles(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The per-program profiles, or None. Used to resolve an alias to a handle."""
    try:
        with open(path or PROFILES_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def load_environments(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """What a probe observed of a launch, per program, with where it came from."""
    try:
        with open(path or ENVIRONMENTS_FILE, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _source_of(observation: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Where an observation came from, or None when it does not say.

    An entry counts only when it names its origin: a run, a commit, a probe, a
    path to the log. An observation that carries none of those is an assertion.
    """
    source = (observation or {}).get("source")
    if isinstance(source, dict):
        named = {key: value for key, value in source.items() if value}
        return named or None
    if isinstance(source, str) and source.strip():
        return {"source": source.strip()}
    return None


def _handle_of(program: Any, profiles: Optional[Dict[str, Any]]) -> Optional[str]:
    """The handle the stage record is keyed by, resolving an alias when a profile knows it."""
    if not program:
        return None
    name = str(program).strip().lower()
    for handle, profile in ((profiles or {}).get("programs") or {}).items():
        if handle == name:
            return handle
        aliases = [str(a).strip().lower() for a in (profile.get("aliases") or [])]
        if name in aliases:
            return handle
    return name


def _record(handle: Optional[str], policy: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not handle:
        return None
    return ((policy or {}).get("programs") or {}).get(handle)


def _produce(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    return (((record or {}).get("stages") or {}).get("produce") or {})


def _quotes_of_kind(record: Optional[Dict[str, Any]], kind: str) -> List[Dict[str, Any]]:
    """The produce constraints' policy quotes of one kind: result, runtime or distribution."""
    constraints = _produce(record).get("constraints") or {}
    return [q for q in (constraints.get("policy_quotes") or []) if q.get("kind") == kind]


def _record_constraint(record: Optional[Dict[str, Any]], needle: str) -> Optional[Dict[str, Any]]:
    constraints = _produce(record).get("constraints") or {}
    for entry in constraints.get("record_constraints") or []:
        if needle in str(entry.get("constraint") or ""):
            return entry
    return None


# ---------------------------------------------------------------------------
# The gates
# ---------------------------------------------------------------------------
def _gate(gid, state, *, source, source_kind, evidence=None, quote=None,
          opens=None, settles=None, constraints=None, note=None, outcome=None):
    return {
        "id": gid,
        "question": QUESTIONS[gid],
        "state": state,
        "source": source,
        "source_kind": source_kind,
        "evidence": evidence,
        "quote": quote,
        "opens": opens,
        "settles": settles,
        "constraints": constraints,
        "note": note,
        "refusal": None,
        "outcome": outcome,
    }


def _closed(gid, refusal, *, source, source_kind, quote=None, evidence=None,
            opens=None, note=None, constraints=None):
    gate = _gate(gid, CLOSED, source=source, source_kind=source_kind, quote=quote,
                 evidence=evidence, opens=opens, constraints=constraints, note=note)
    gate["refusal"] = refusal
    return gate


def _unknown(gid, *, source, source_kind, settles, opens=None, evidence=None, note=None):
    return _gate(gid, UNKNOWN, source=source, source_kind=source_kind, evidence=evidence,
                 settles=settles, opens=opens, note=note)


def gate_accepting_submissions(handle: Optional[str], record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Gate 1: the program's page says it is taking reports.

    Asked before any stage, because a program that is not accepting reports
    cannot be hunted whatever its stages say: Gojek's produce stage is permitted
    and that permission is not an open door.
    """
    source = "config/mobile_stages.json programs.%s.accepting_submissions" % (handle or "<none>")
    if not record:
        return _unknown(
            "accepting_submissions", source=source, source_kind="record",
            settles="read the program's page for a closed-submissions notice and record accepting_submissions",
            opens="a stage record for this program carrying accepting_submissions and the notice or sentence it rests on",
            note="no record for this program, so the gate is unknown rather than open",
        )
    if record.get("accepting_submissions") is False:
        return _closed(
            "accepting_submissions", PROGRAM_CLOSED, source=source, source_kind="record",
            quote=record.get("accepting_evidence"),
            evidence={"accepting_submissions": False},
            opens="the program's page stops carrying a closed-submissions notice, recorded with its date",
        )
    if record.get("accepting_submissions") is True:
        return _gate("accepting_submissions", OPEN, source=source, source_kind="record",
                     evidence={"accepting_submissions": True, "checked": record.get("checked")})
    return _unknown(
        "accepting_submissions", source=source, source_kind="record",
        settles="read the program's page and record whether it is accepting submissions",
        opens="a recorded accepting_submissions value",
        note="the record carries no accepting_submissions value",
    )


def gate_stage(handle: Optional[str], record: Optional[Dict[str, Any]], lead: Dict[str, Any]) -> Dict[str, Any]:
    """Gate 2: the stage the lead needs, in the state the program's record gives it."""
    stage = lead.get("stage") or "produce"
    source = "config/mobile_stages.json programs.%s.stages.%s" % (handle or "<none>", stage)
    if stage not in STAGES:
        return _unknown(
            "stage", source=source, source_kind="record",
            settles="name the stage the lead needs: %s" % ", ".join(STAGES),
            opens="a stage this chain has: %s" % ", ".join(STAGES),
            note="%r is not a stage of this chain" % (stage,),
        )
    if not record:
        return _unknown(
            "stage", source=source, source_kind="record",
            settles="read the program's policy for the stage and record its state with the sentence it rests on",
            opens="a stage record for this program",
            note="no record for this program, so the stage has no state to read",
        )
    entry = (record.get("stages") or {}).get(stage)
    if not entry:
        return _unknown(
            "stage", source=source, source_kind="record",
            settles="read the program's policy for %s and record its state" % stage,
            opens="a recorded state for %s" % stage,
            note="the record carries no %s stage" % stage,
        )
    state = entry.get("state")
    if state in STAGE_OPEN_STATES:
        return _gate("stage", OPEN, source=source, source_kind="record",
                     evidence={"stage": stage, "state": state},
                     quote=entry.get("quote"))
    if state == BOUNDED:
        return _gate("stage", BOUNDED, source=source, source_kind="record",
                     evidence={"stage": stage, "state": state},
                     quote=entry.get("quote"),
                     constraints=entry.get("constraints"),
                     note=entry.get("note"))
    if state == "forbidden":
        return _closed(
            "stage", STAGE_FORBIDDEN, source=source, source_kind="record",
            quote=entry.get("quote"), evidence={"stage": stage, "state": state},
            opens="a sentence in the program's policy that admits %s, recorded with its quote" % stage,
        )
    if state == "silent":
        return _closed(
            "stage", STAGE_SILENT, source=source, source_kind="record",
            quote=entry.get("quote"), evidence={"stage": stage, "state": state},
            opens="the program's policy addressing %s at all: silence is not permission" % stage,
            note=entry.get("note"),
        )
    return _unknown(
        "stage", source=source, source_kind="record",
        settles="re-read the program's policy for %s and record its state" % stage,
        opens="a stage state this module reads: %s" % ", ".join(STAGE_OPEN_STATES + ("bounded", "forbidden", "silent")),
        note="a stage state this module does not know is not evidence that the stage may run",
    )


def gate_basis(handle: Optional[str], record: Optional[Dict[str, Any]], lead: Dict[str, Any]) -> Dict[str, Any]:
    """Gate 3: how directly the policy states the basis behind its produce decision."""
    stage = lead.get("stage") or "produce"
    source = "config/mobile_stages.json programs.%s.basis_strength" % (handle or "<none>")
    if stage != "produce":
        return _gate(
            "basis", OPEN, source=source, source_kind="record",
            evidence={"stage": stage},
            note="the lead stops at %s, so the basis of the produce decision is not asked" % stage,
        )
    if not record:
        return _unknown(
            "basis", source=source, source_kind="record",
            settles="record how directly the policy states its produce decision: explicit, implied or none",
            opens="a recorded basis_strength",
        )
    basis = record.get("basis_strength")
    if basis == "explicit":
        return _gate("basis", OPEN, source=source, source_kind="record",
                     evidence={"basis_strength": "explicit"})
    if basis == "implied":
        return _gate("basis", OPEN, source=source, source_kind="record",
                     evidence={"basis_strength": "implied"},
                     note="the produce state rests on an implication, not on the program's own words")
    if basis == "none":
        return _closed(
            "basis", BASIS_UNSTATED, source=source, source_kind="record",
            evidence={"basis_strength": "none"},
            opens="a sentence in the program's policy stating the basis for its produce decision, recorded as explicit or implied",
        )
    return _unknown(
        "basis", source=source, source_kind="record",
        settles="record the basis for the produce decision: explicit, implied or none",
        opens="a recorded basis_strength",
    )


def gate_environment(handle: Optional[str], observations: Optional[Dict[str, Any]],
                     environments: Optional[Dict[str, Any]], lead: Dict[str, Any]) -> Dict[str, Any]:
    """Gate 4: does the app stay alive in the environment we have.

    A launch is an observation, not an inference, and an observation without its
    source is an assertion. So an entry counts only when it names the run, the
    commit and the probe that produced it - the same standard the rest of this
    repository holds a finding to - and an app nobody has launched is unknown
    rather than assumed to run.
    """
    source = "config/mobile_environments.json environments.%s" % (handle or "<none>")
    observed = (observations or {}).get("environment")
    if observed is None:
        observed = (((environments or {}).get("environments") or {}).get(handle or "")) or None
    if not observed:
        return _unknown(
            "environment", source=source, source_kind="none",
            settles="install the store build on the emulator, launch it, and read logcat for a Play Integrity or root-detection refusal; record the run, the commit and the probe beside the result",
            opens="a recorded launch that stays alive, with the source that observed it",
            note="an untested app is not an app that runs",
        )

    package = lead.get("package")
    recorded_package = observed.get("package")
    if package and recorded_package and package != recorded_package:
        return _unknown(
            "environment", source=source, source_kind="record",
            settles="run the launch probe for %s; the recorded launch covers %s" % (package, recorded_package),
            opens="a recorded launch of this package",
            evidence={"package": package, "recorded_package": recorded_package},
            note="a recorded launch covers the package it names and no other",
        )

    origin = _source_of(observed)
    state = observed.get("state")
    if state not in ("stays_alive", "refused"):
        return _unknown(
            "environment", source=source, source_kind="record",
            settles="record what the launch did: stays_alive or refused",
            opens="a recorded launch state",
            evidence=observed,
        )
    if not origin:
        return _unknown(
            "environment", source=source, source_kind="record",
            settles="record where the launch was observed: the run, the commit and the probe that produced it",
            opens="the same observation carrying its source",
            evidence=observed,
            note="an observation with no source is an assertion, and a gate that passes on an assertion is the failure this gate exists to prevent",
        )

    if state == "stays_alive":
        return _gate("environment", OPEN, source=source, source_kind="record",
                     evidence=observed, note=observed.get("note"))
    return _closed(
        "environment", APP_REFUSED, source=source, source_kind="record",
        evidence=observed, quote=observed.get("reason"),
        opens="a build that launches and keeps running on the emulator in use, or a device the app accepts",
    )


def gate_evidence_class(handle: Optional[str], record: Optional[Dict[str, Any]], lead: Dict[str, Any]) -> Dict[str, Any]:
    """Gate 5: does the class of evidence this lead produces pay here.

    Grab and Gojek close the crash alone and admit the leak: the same sentence
    that closes "crashes due to malformed Intents" puts "exploiting these for
    sensitive data leakage" in scope. The class is the lead's declaration, and a
    lead that has not declared one is unknown rather than assumed to be the
    admitted class.
    """
    source = "config/mobile_stages.json programs.%s.stages.produce" % (handle or "<none>")
    evidence_class = lead.get("evidence_class")
    if evidence_class not in EVIDENCE_CLASSES:
        return _unknown(
            "evidence_class", source=source, source_kind="policy",
            settles="state the class of evidence the lead will produce: %s" % ", ".join(EVIDENCE_CLASSES),
            opens="a declared evidence class",
            note="a lead with no declared class is not read as the admitted one",
        )
    produce = _produce(record)
    produce_state = produce.get("state")

    if evidence_class == "crash":
        quotes = _quotes_of_kind(record, "result")
        if quotes:
            quote = quotes[0]
            return _closed(
                "evidence_class", EVIDENCE_CLASS_CLOSED, source=source, source_kind="policy",
                quote=quote.get("quote"), evidence={"evidence_class": "crash", "covers": quote.get("covers")},
                opens="a lead whose evidence is the leak the same sentence admits, not the crash it closes",
            )
        return _unknown(
            "evidence_class", source=source, source_kind="policy",
            settles="read the program's Android out-of-scope list for a result-class clause and record it",
            opens="a recorded result-class clause, or a policy that pays the crash",
            note="no recorded result-class closure, so the crash is not cleared and not refused",
        )

    if evidence_class == "sensitive_data_leak":
        if produce_state == "permitted":
            constraints = produce.get("constraints") or {}
            return _gate(
                "evidence_class", OPEN, source=source, source_kind="policy",
                quote=produce.get("quote"),
                evidence={"evidence_class": "sensitive_data_leak", "admitted_class": constraints.get("purpose")},
            )
        if produce_state == BOUNDED:
            return _gate(
                "evidence_class", BOUNDED, source=source, source_kind="policy",
                quote=produce.get("quote"),
                evidence={"evidence_class": "sensitive_data_leak"},
                constraints=produce.get("constraints"),
                note="the policy names no admitted class; the ceiling on a proof applies to this one",
            )
        return _unknown(
            "evidence_class", source=source, source_kind="policy",
            settles="read the program's policy for the class it admits and record it",
            opens="a produce record whose state permits or bounds the stage",
            note="the produce stage is %r, so nothing here admits this class" % (produce_state,),
        )

    # hardening: the class a mobile policy usually closes, and the one that pays
    # only with a working proof where it pays at all.
    classes = (record or {}).get("mobile_classes") or {}
    class_state = classes.get("state")
    if class_state == "restricted":
        return _closed(
            "evidence_class", EVIDENCE_CLASS_CLOSED, source=source, source_kind="policy",
            quote=classes.get("quote"),
            evidence={"evidence_class": "hardening", "mobile_classes": class_state},
            opens="a lead whose evidence is a demonstrated exploit rather than a hardening gap",
        )
    if class_state == "conditional":
        return _gate(
            "evidence_class", BOUNDED, source=source, source_kind="policy",
            quote=classes.get("quote"),
            evidence={"evidence_class": "hardening", "mobile_classes": class_state},
            constraints={"purpose": "the class pays only with a working proof of concept"},
            note=classes.get("note"),
        )
    return _unknown(
        "evidence_class", source=source, source_kind="policy",
        settles="read the program's mobile classes and record whether a hardening finding pays",
        opens="a recorded mobile_classes state",
        note="nothing recorded says a hardening finding pays here",
    )


def gate_instrumentation(handle: Optional[str], record: Optional[Dict[str, Any]], lead: Dict[str, Any]) -> Dict[str, Any]:
    """Gate 6: does the proof need runtime instrumentation, and is that permitted.

    Grab and Gojek close Frida and Appmon, so a proof that needs a runtime hook
    is closed on both even on a device the operator controls.
    """
    source = "config/mobile_stages.json programs.%s.stages.produce.constraints.policy_quotes[runtime]" % (handle or "<none>")
    method = lead.get("method")
    if method not in METHODS:
        return _unknown(
            "instrumentation", source=source, source_kind="policy",
            settles="state how the proof reaches the component: %s" % " or ".join(METHODS),
            opens="a declared method of proof",
        )
    quotes = _quotes_of_kind(record, "runtime")
    if method == "harness":
        return _gate(
            "instrumentation", OPEN, source=source, source_kind="policy",
            evidence={"method": "harness"},
            note=("the record closes runtime work (%s), and this proof uses none" % quotes[0].get("quote")) if quotes else None,
        )
    if quotes:
        quote = quotes[0]
        return _closed(
            "instrumentation", INSTRUMENTATION_CLOSED, source=source, source_kind="policy",
            quote=quote.get("quote"),
            evidence={"method": "instrumentation", "covers": quote.get("covers")},
            opens="a proof that reaches the component without a runtime hook: a separate harness app",
        )
    return _unknown(
        "instrumentation", source=source, source_kind="policy",
        settles="read the program's policy for a clause on runtime hooking (Frida, Appmon) and record it",
        opens="a recorded runtime clause, or a policy that addresses runtime hooking at all",
        note="the policy does not address runtime hooking here, and silence is not permission",
    )


def gate_repackaging(handle: Optional[str], record: Optional[Dict[str, Any]], lead: Dict[str, Any]) -> Dict[str, Any]:
    """Gate 7: does the proof need a modified build, and is that permitted.

    Gojek closes a modified APK or IPA through an unofficial system. Grab's list
    names no such clause, so there the closure is the record's own constraint,
    written as ours rather than quoted as the program's.
    """
    source = "config/mobile_stages.json programs.%s.stages.produce.constraints" % (handle or "<none>")
    repack = lead.get("repack")
    if repack is None:
        return _unknown(
            "repackaging", source=source, source_kind="policy",
            settles="state whether the proof needs a modified build of the target package",
            opens="a declared build shape",
        )
    if repack is False:
        return _gate("repackaging", OPEN, source=source, source_kind="record",
                     evidence={"repack": False},
                     note="a separate harness app against the store build")
    quotes = _quotes_of_kind(record, "distribution")
    if quotes:
        quote = quotes[0]
        return _closed(
            "repackaging", REPACK_FORBIDDEN, source=source, source_kind="policy",
            quote=quote.get("quote"),
            evidence={"repack": True, "covers": quote.get("covers")},
            opens="a proof built as a separate app against the store build, with no modification of the target",
        )
    constraint = _record_constraint(record, "no repack")
    if constraint:
        return _closed(
            "repackaging", REPACK_FORBIDDEN, source=source, source_kind="record",
            quote=constraint.get("constraint"),
            evidence={"repack": True, "not_a_policy_quote": True},
            opens="a proof built as a separate app against the store build",
            note="the policy names no modified-build clause; this closure is the record's own constraint",
        )
    return _unknown(
        "repackaging", source=source, source_kind="policy",
        settles="read the program's policy for a modified-build or unofficial-system clause and record it",
        opens="a recorded distribution clause, or a build shape the record does not constrain",
        note="no recorded clause either way, so a modified build is not cleared and not refused",
    )


def gate_signal(lead: Dict[str, Any], intel: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Gate 8: does the account meet the program's Signal requirement.

    The requirement is not in the repository: it is a field of the program's
    submission requirements, which engine/program_intel.py reads from the API.
    Below it a report still lands - as a trial, not on the researcher's record -
    so the gate stays open and the result carries the outcome. A gate with no way
    past is a wall, and a wall that is not really a wall teaches the operator to
    ignore the route.
    """
    source = "engine/program_intel.py: subject_to_signal_requirement, signal_requirement"
    if not intel:
        return _unknown(
            "signal", source=source, source_kind="api",
            settles="read the program's submission requirements from the HackerOne API and the account's Signal from its HackerOne profile",
            opens="a recorded requirement, and the account's Signal beside it",
            note="no program intelligence record was supplied",
        )
    subject = intel.get("subject_to_signal_requirement")
    if subject is False:
        return _gate("signal", OPEN, source=source, source_kind="api",
                     evidence={"subject_to_signal_requirement": False},
                     outcome={"state": "counted", "why": "the program has no Signal requirement in front of a submission"})
    if subject is not True:
        return _unknown(
            "signal", source=source, source_kind="api",
            settles="read whether the program is subject to a Signal requirement",
            opens="a recorded subject_to_signal_requirement",
        )
    requirement = intel.get("signal_requirement")
    have = lead.get("reporter_signal")
    if not isinstance(requirement, (int, float)) or not isinstance(have, (int, float)):
        return _unknown(
            "signal", source=source, source_kind="api",
            settles="read the program's Signal requirement and the account's Signal, then compare them",
            opens="both numbers recorded",
            evidence={"signal_requirement": requirement, "reporter_signal": have},
        )
    if have >= requirement:
        return _gate("signal", OPEN, source=source, source_kind="api",
                     evidence={"signal_requirement": requirement, "reporter_signal": have},
                     outcome={"state": "counted", "signal_requirement": requirement,
                              "reporter_signal": have,
                              "why": "the account is at or above the program's Signal requirement"})
    return _gate(
        "signal", OPEN, source=source, source_kind="api",
        evidence={"signal_requirement": requirement, "reporter_signal": have, "trial": True},
        outcome={
            "state": "trial",
            "marker": SIGNAL_TRIAL,
            "signal_requirement": requirement,
            "reporter_signal": have,
            "moves": "a Signal at or above %s on the HackerOne profile, or an accepted trial report" % requirement,
            "why": "a report below the requirement is submitted, as a trial rather than on the researcher's record",
        },
        note="the path stays open: a trial is a condition on the outcome, not a stop",
    )


# ---------------------------------------------------------------------------
# The route
# ---------------------------------------------------------------------------
def resolve(program: Any, lead: Optional[Dict[str, Any]] = None, *,
            policy: Optional[Dict[str, Any]] = None,
            profiles: Optional[Dict[str, Any]] = None,
            intel: Optional[Dict[str, Any]] = None,
            observations: Optional[Dict[str, Any]] = None,
            environments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Every gate for one program and one lead, in order, with the first stop named.

    `lead` declares what the work is: its `stage`, the `evidence_class` it will
    produce, its `method` of proof, whether it needs a `repack`, the `package` it
    is about, and the `reporter_signal` of the account. `intel` is
    engine/program_intel.py's record of the program, `observations` is what a test
    already found - today only `environment`, the result of launching the app -
    and `environments` is the record of past launches, read from
    config/mobile_environments.json when it is not supplied.

    The gates after the first stop are returned with `state: None` and
    `reached: False`: the route says the path never gets there rather than
    pretending to have judged it.
    """
    lead = dict(lead or {})
    handle = _handle_of(program, profiles if profiles is not None else load_profiles())
    record = _record(handle, policy if policy is not None else load_policy())
    launch_records = environments if environments is not None else load_environments()

    builders = {
        "accepting_submissions": lambda: gate_accepting_submissions(handle, record),
        "stage": lambda: gate_stage(handle, record, lead),
        "basis": lambda: gate_basis(handle, record, lead),
        "environment": lambda: gate_environment(handle, observations, launch_records, lead),
        "evidence_class": lambda: gate_evidence_class(handle, record, lead),
        "instrumentation": lambda: gate_instrumentation(handle, record, lead),
        "repackaging": lambda: gate_repackaging(handle, record, lead),
        "signal": lambda: gate_signal(lead, intel),
    }

    gates: List[Dict[str, Any]] = []
    closed_at: Optional[Dict[str, Any]] = None
    blocked_at: Optional[Dict[str, Any]] = None

    for index, gid in enumerate(GATE_ORDER, start=1):
        if closed_at or blocked_at:
            gates.append({
                "gate": index,
                "id": gid,
                "question": QUESTIONS[gid],
                "state": None,
                "reached": False,
                "source": None,
                "source_kind": None,
                "evidence": None,
                "quote": None,
                "opens": None,
                "settles": None,
                "constraints": None,
                "note": None,
                "refusal": None,
                "outcome": None,
            })
            continue
        gate = builders[gid]()
        gate["gate"] = index
        gate["reached"] = True
        gates.append(gate)
        if gate["state"] == CLOSED:
            closed_at = {
                "gate": index,
                "id": gid,
                "refusal": gate["refusal"],
                "why": gate.get("note") or gate.get("quote") or QUESTIONS[gid],
                "opens": gate.get("opens"),
            }
        elif gate["state"] == UNKNOWN:
            blocked_at = {
                "gate": index,
                "id": gid,
                "refusal": None,
                "why": gate.get("note") or QUESTIONS[gid],
                "settles": gate.get("settles"),
                "opens": gate.get("opens"),
            }

    constraints = [
        {"gate": gate["gate"], "id": gate["id"], "constraints": gate["constraints"]}
        for gate in gates
        if gate["reached"] and gate["state"] == BOUNDED and gate["constraints"]
    ]

    outcome = None
    if not closed_at and not blocked_at:
        signal_gate = next((g for g in gates if g["id"] == "signal" and g["reached"]), None)
        if signal_gate is not None:
            outcome = signal_gate.get("outcome")

    if closed_at:
        verdict = "closes"
        stop = closed_at
        why = "%s: the path closes at gate %d (%s) - %s" % (
            handle or program, closed_at["gate"], closed_at["id"], closed_at["why"])
    elif blocked_at:
        verdict = "blocked"
        stop = blocked_at
        why = "%s: the path is blocked at gate %d (%s) pending a test - %s" % (
            handle or program, blocked_at["gate"], blocked_at["id"], blocked_at["settles"])
    else:
        verdict = "open"
        stop = None
        why = "%s: every gate is open%s%s" % (
            handle or program,
            "; %d gate(s) bound the proof" % len(constraints) if constraints else "",
            "; the report lands as a trial, not on the record" if (outcome or {}).get("state") == "trial" else "")

    return {
        "program": handle,
        "lead": lead,
        "gates": gates,
        "verdict": verdict,
        "stop": stop,
        "constraints": constraints,
        "outcome": outcome,
        "why": why,
    }
