# -*- coding: utf-8 -*-
"""The bounds of the Android proof stage, as refusals.

The program this stage was built against excludes "Reports generated solely by
automated vulnerability scanners or tools without manual validation, clear
reproduction steps, and demonstrated security impact". The word that decides the
design is *solely*. A harness that executed is not by itself a report, and a
separate harness does not become manual validation by being separate: it becomes
manual validation when the record shows that a human chose the path, reviewed the
hypothesis, ran the proof, reproduced it and explained the impact. So the thing
this module asks for is that record, and it refuses in four named classes when the
record is absent or when the proof needed something the program excludes:

  environment_modified      the proof needs root, a repackaged or modified build,
                            Frida-class instrumentation inside the app, or any
                            runtime modification of the target
  requires_victim_install   the impact exists only if the victim installs the
                            harness or another app they would not realistically
                            have
  access_without_boundary   the exported component or deep link is reachable but
                            crosses no trust boundary: no sensitive data, no
                            privileged action, no authentication bypass, no
                            meaningful state change
  human_decision_missing    the run carries no recorded human chain: who chose
                            the path, the hypothesis reviewed, the proof run, the
                            reproduction, the impact explained

Three rules decide the shape of the module, and each one is a failure seen in a
run rather than a preference:

* **A refusal rests on a record, and says which record.** Where the policy is the
  source, the refusal carries the program's own sentence and the section it sits
  under, read from config/mobile_stages.json the same way engine/mobile_route.py
  reads it. Where the step from that sentence to this run is ours - the sentence
  closes installing a malicious application, and whether a harness that asks for
  no permission is that class is our reading - the refusal carries it as an
  interpretation, marked `not_a_policy_quote`, so nobody can quote us back as the
  program.
* **A declaration that is missing is not a bound that passed.** A finding that
  does not say what it ran in, what the victim must install, which boundary it
  crossed, or who did the work is `cannot_determine` with the missing declaration
  named, never admitted on the benefit of the doubt. The one thing an absent
  declaration may never mean is "nothing to declare".
* **Silence is not permission, and it is not a refusal either.** The program's
  page says nothing about emulators, so an emulator is recorded as an unmodified
  runtime environment for the app - the shape a safe proof runs in - and not as
  something the program permitted. The same rule keeps a program with no record
  from reading as a program that allows anything: its bounds stay unquoted, and
  its findings stay undetermined.

The verdict is the repository's, not a second one. `engine/verdict.py` decides
whether what came out may be counted, and this module only decides which of its
answers applies: `found` when every bound is open and the proof carries its pair
and its impact, and `not-checked` with a named reason when the proof was refused,
when the run broke before it could look, or when something was never declared.
`not-checked` is never billable and never reads as clean, which is the property
the module exists to keep.

Nothing here sends an intent, reads a package or touches a device. It is a
reading of records, in the shape the rest of the chain already uses.

A finding record, with every field the four bounds read:

    {
      "component": "com.example.target/.Export",
      "evidence_class": "sensitive_data_leak",
      "method": "harness",                     # harness or instrumentation
      "environment": {"root": false, "build": "store", "instrumentation": "none",
                      "runtime_modification": false, "device": "emulator"},
      "victim_install": "none",                # none, harness, third_party_app
      "boundary": {"kind": "sensitive_data", "evidence": "..."},
      "human": {"chose_path": "...", "hypothesis": "...", "ran_proof": "...",
                "reproduced": "...", "impact": "..."},
      "proof": {"pair": {"intent": "...", "response": "..."},
                "impact": "...", "rendered": "..."}
    }
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, List, Optional

from engine import mobile_route, verdict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGES_FILE = os.path.join(BASE_DIR, "config", "mobile_stages.json")

# The four classes. Each is a refusal, so each ends a finding rather than
# annotating one, and the code is what a record, a test and a report all name.
ENVIRONMENT_MODIFIED = "environment_modified"
REQUIRES_VICTIM_INSTALL = "requires_victim_install"
ACCESS_WITHOUT_BOUNDARY = "access_without_boundary"
HUMAN_DECISION_MISSING = "human_decision_missing"

REFUSALS = (
    ENVIRONMENT_MODIFIED,
    REQUIRES_VICTIM_INSTALL,
    ACCESS_WITHOUT_BOUNDARY,
    HUMAN_DECISION_MISSING,
)

# The order the bounds are asked in, which is the order a proof reaches them: the
# environment it runs in, what the victim has to do for the impact to exist, the
# boundary it crosses, and only then whether a human stands behind it. The first
# closed bound is the one the verdict's reason names; every closed bound is kept,
# because a hunter who fixes one should not meet the next one later.
BOUND_ORDER = ("environment", "victim_install", "boundary", "human_chain")

BOUNDARIES = ("sensitive_data", "privileged_action", "auth_bypass", "state_change")

BUILDS = ("store", "repackaged", "modified")
INSTRUMENTATION = ("none", "frida", "appmon", "other")
DEVICES = ("emulator", "physical")
INSTALLS = ("none", "harness", "third_party_app")

HUMAN_CHAIN = ("chose_path", "hypothesis", "ran_proof", "reproduced", "impact")

HUMAN_CHAIN_QUESTIONS = {
    "chose_path": "who chose this path",
    "hypothesis": "the hypothesis that was reviewed",
    "ran_proof": "the proof that was run",
    "reproduced": "how it was reproduced",
    "impact": "the impact, explained",
}

# The verdict layer's reasons this module adds. Each one is a sentence a reader
# can look up in engine/verdict.py, which is the rule that module holds itself to.
REFUSAL_REASONS = REFUSALS
UNDECLARED = "proof_bounds_undeclared"
INCOMPLETE = "proof_incomplete"
UNRECORDED = "policy_unrecorded"
CHECK_BROKEN = "check_broken"

# What the run state is, in the three words the verdict layer can carry. A
# refusal is `cannot_determine` here with its own code as the reason: the finding
# cannot be determined to be reportable, and the refusal says why.
PROVEN = "proven"
CANNOT_DETERMINE = "cannot_determine"
BROKEN = "check_broken"
STATES = (PROVEN, CANNOT_DETERMINE, BROKEN)


# ---------------------------------------------------------------------------
# The records
# ---------------------------------------------------------------------------
def load_stages(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The stage record, read by the route's own loader so there is one reader."""
    return mobile_route.load_policy(path or STAGES_FILE)


def _clean(value: Any) -> str:
    return str(value or "").strip()


def _handle_of(program: Any, profiles: Optional[Dict[str, Any]]) -> Optional[str]:
    return mobile_route._handle_of(program, profiles)


def _record(handle: Optional[str], policy: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    return mobile_route._record(handle, policy)


def _produce(record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    return mobile_route._produce(record)


def _quotes(record: Optional[Dict[str, Any]], kind: str) -> List[Dict[str, Any]]:
    """The produce record's policy quotes of one kind, in the order it holds them."""
    return mobile_route._quotes_of_kind(record, kind)


def _first_quote(record: Optional[Dict[str, Any]], *kinds: str) -> Optional[Dict[str, Any]]:
    for kind in kinds:
        quotes = _quotes(record, kind)
        if quotes:
            return quotes[0]
    return None


def _covering(quotes: List[Dict[str, Any]], *needles: str) -> Optional[Dict[str, Any]]:
    """The quote that actually covers the thing being refused.

    A record holds several sentences of one kind - two environment clauses, a
    lead-in and an item under it - and quoting the first one because it is first
    would put a sentence beside a refusal it does not cover. The needle is the
    word the refusal is about, so the quote a reader checks is the one that
    decides it.
    """
    for needle in needles:
        for quote in quotes or []:
            if needle.lower() in str(quote.get("quote") or "").lower():
                return quote
    return quotes[0] if quotes else None


def _quote_view(quote: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A quote as a finding carries it: the words, the section, and what it covers."""
    if not quote:
        return None
    return {
        "quote": quote.get("quote"),
        "section": quote.get("section"),
        "kind": quote.get("kind"),
        "covers": quote.get("covers"),
    }


def policy_context(handle: Optional[str],
                   record: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """What the program's policy says, quoted, for every finding to carry.

    The quotes are the produce record's own, so a finding that travels without
    this context is a finding whose policy basis nobody can check. What the record
    does not carry is listed as silence rather than left out: a policy that never
    addresses emulators, instrumentation or repackaging has not permitted them,
    and a context that simply omitted the gap would read as if it had.
    """
    produce = _produce(record)
    constraints = produce.get("constraints") or {}
    classes = (record or {}).get("mobile_classes") or {}
    quotes = [_quote_view(q) for q in (constraints.get("policy_quotes") or [])]
    class_quote = _quote_view({
        "quote": classes.get("quote"), "section": classes.get("section"),
        "kind": "mobile_class", "covers": classes.get("note"),
    }) if classes.get("quote") else None
    if class_quote and not any(q.get("kind") == "mobile_class" for q in quotes):
        quotes.append(class_quote)

    silence: List[str] = []
    if record is None:
        silence.append("no stage record for this program: nothing is quoted, and "
                       "nothing is assumed either")
    else:
        for gap in constraints.get("absent_clauses") or []:
            silence.append(str(gap))
        for stage in ("produce",):
            entry = (record.get("stages") or {}).get(stage) or {}
            if entry.get("state") == "silent":
                silence.append("the policy does not address %s: %s"
                               % (stage, entry.get("note") or "silence is not permission"))
    return {
        "program": handle,
        "checked": (record or {}).get("checked"),
        "source": (record or {}).get("source"),
        "policy_copy": (record or {}).get("policy_copy"),
        "produce": {
            "state": produce.get("state"),
            "quote": produce.get("quote"),
            "section": produce.get("section"),
            "note": produce.get("note"),
        },
        "mobile_classes": {
            "state": classes.get("state"),
            "quote": classes.get("quote"),
            "section": classes.get("section"),
        },
        "quotes": [q for q in quotes if q],
        "record_constraints": constraints.get("record_constraints") or [],
        "silence": silence,
    }


# ---------------------------------------------------------------------------
# The bounds
# ---------------------------------------------------------------------------
def _bound(bid, state, *, source, source_kind, quote=None, evidence=None,
           opens=None, settles=None, note=None, interpretation=None, sentence=None):
    return {
        "id": bid,
        "state": state,
        "source": source,
        "source_kind": source_kind,
        "quote": (quote or {}).get("quote"),
        "section": (quote or {}).get("section"),
        "evidence": evidence,
        "opens": opens,
        "settles": settles,
        "note": note,
        "interpretation": interpretation,
        "refusal": None,
        "sentence": sentence,
    }


def _closed(bid, code, sentence, *, source, source_kind, quote=None, evidence=None,
            opens=None, note=None, interpretation=None):
    bound = _bound(bid, mobile_route.CLOSED, source=source, source_kind=source_kind,
                   quote=quote, evidence=evidence, opens=opens, note=note,
                   interpretation=interpretation, sentence=sentence)
    bound["refusal"] = {
        "code": code,
        "sentence": sentence,
        "quote": (quote or {}).get("quote"),
        "section": (quote or {}).get("section"),
        "source": source,
        "source_kind": source_kind,
        "opens": opens,
        "evidence": evidence,
        "interpretation": interpretation,
    }
    return bound


def _open(bid, *, source, source_kind, quote=None, evidence=None, note=None,
          interpretation=None):
    return _bound(bid, mobile_route.OPEN, source=source, source_kind=source_kind,
                  quote=quote, evidence=evidence, note=note,
                  interpretation=interpretation)


def _unknown(bid, *, source, source_kind, settles, evidence=None, note=None):
    return _bound(bid, mobile_route.UNKNOWN, source=source, source_kind=source_kind,
                  settles=settles, evidence=evidence, note=note)


def _source(handle: Optional[str], field: str) -> str:
    return "config/mobile_stages.json programs.%s.stages.produce.constraints.%s" % (
        handle or "<none>", field)


# The word that finds the sentence covering each way of modifying the run.
_ENVIRONMENT_NEEDLES = {
    "root": "rooted",
    "build": "modified environments",
    "instrumentation": "Runtime manipulation",
    "runtime modification": "Runtime manipulation",
}


def bound_environment(handle: Optional[str], record: Optional[Dict[str, Any]],
                      finding: Dict[str, Any]) -> Dict[str, Any]:
    """Bound 1: is the proof run in the environment the program leaves open.

    The safe shape is the unmodified store build on an unmodified runtime. Root,
    a repackaged or modified build, Frida-class instrumentation inside the app and
    any runtime modification of the target each put the proof in a class the
    program excludes, and the refusal names which one the run needed rather than
    saying "modified" and leaving the operator to guess.
    """
    source = _source(handle, "policy_quotes[environment]")
    env = finding.get("environment")
    if not isinstance(env, dict):
        return _unknown(
            "environment", source=source, source_kind="record",
            settles="record the environment the proof ran in: root, build, "
                    "instrumentation, runtime_modification and device",
            note="an unrecorded environment is not the store build",
        )
    unknown = []
    if not isinstance(env.get("root"), bool):
        unknown.append("root")
    build = env.get("build")
    if build not in BUILDS:
        unknown.append("build (one of %s)" % ", ".join(BUILDS))
    instrumentation = env.get("instrumentation")
    if instrumentation not in INSTRUMENTATION:
        unknown.append("instrumentation (one of %s)" % ", ".join(INSTRUMENTATION))
    if not isinstance(env.get("runtime_modification"), bool):
        unknown.append("runtime_modification")
    device = env.get("device")
    if device is not None and device not in DEVICES:
        unknown.append("device (one of %s)" % ", ".join(DEVICES))
    if unknown:
        return _unknown(
            "environment", source=source, source_kind="record",
            settles="record the environment the proof ran in: %s" % ", ".join(unknown),
            evidence={"undeclared": unknown},
            note="an environment recorded in part is not an environment recorded",
        )

    needs = []
    if env.get("root"):
        needs.append(("root", "root"))
    if build != "store":
        needs.append(("build", "a %s build of the target" % build))
    if instrumentation != "none":
        needs.append(("instrumentation", "%s instrumentation inside the app" % instrumentation))
    if env.get("runtime_modification"):
        needs.append(("runtime modification", "a runtime modification of the target"))
    needed = [text for _key, text in needs]

    quotes = _quotes(record, "environment")
    quote = _covering(quotes, *[_ENVIRONMENT_NEEDLES[key] for key, _text in needs]) if quotes else None
    if needed:
        evidence = {"needed": needed, "device": device}
        if any("build" in need for need in needed):
            constraint = mobile_route._record_constraint(record, "no repack")
            if constraint:
                evidence["record_constraint"] = constraint
        return _closed(
            "environment", ENVIRONMENT_MODIFIED,
            "Refused: this proof needed %s, so it works only in an environment the "
            "program excludes. The same lead has to be shown on the unmodified store "
            "build to be a proof at all." % _list(needed),
            source=source, source_kind="policy" if quote else "record",
            quote=quote, evidence=evidence,
            opens="the same lead shown on the store build, in an unmodified runtime, "
                  "with no instrumentation inside the app",
            note=((_produce(record).get("note") or None) if record else None),
        )

    note = None
    if device == "emulator":
        # The program's page names no emulator clause. That silence is recorded as
        # silence: an emulator is the unmodified runtime the proof runs in, not a
        # permission the program gave.
        note = ("an emulator is recorded as an unmodified runtime environment for the "
                "app; the program's page names no emulator clause, and that silence is "
                "not a permission")
    return _open(
        "environment", source=source, source_kind="policy" if quote else "record",
        quote=quote,
        evidence={
            "root": False, "build": build, "instrumentation": instrumentation,
            "runtime_modification": False, "device": device or "unrecorded",
            "recorded_as": ("an unmodified runtime environment for the app"
                            if device == "emulator" else None),
            "not_a_permission": bool(device == "emulator"),
        },
        note=note,
    )


def bound_victim_install(handle: Optional[str], record: Optional[Dict[str, Any]],
                         finding: Dict[str, Any]) -> Dict[str, Any]:
    """Bound 2: does the impact need the victim to install something.

    The policy treats installing an application as an unrealistic user
    interaction. A harness that asks for no permission and stands in for an
    ordinary app already on the device is a stronger argument than a malicious
    app, but the step from the program's sentence to that harness is our reading,
    so it travels as an interpretation and never as a quote.
    """
    source = _source(handle, "policy_quotes[interaction]")
    value = finding.get("victim_install")
    if value not in INSTALLS:
        return _unknown(
            "victim_install", source=source, source_kind="record",
            settles="record what the victim must install for the impact to exist: %s"
                    % ", ".join(INSTALLS),
            note="an unrecorded interaction is not an interaction that needs nothing",
        )
    quotes = _quotes(record, "interaction")
    quote = _covering(quotes, "Installing")
    if value != "none":
        what = ("the harness" if value == "harness"
                else "another app they would not realistically have")
        return _closed(
            "victim_install", REQUIRES_VICTIM_INSTALL,
            "Refused: the impact exists only if the victim installs %s, and the program "
            "treats installing an application as an unrealistic user interaction." % what,
            source=source, source_kind="policy" if quote else "record",
            quote=quote,
            evidence={"victim_install": value},
            opens="an impact that does not depend on the victim installing anything",
        )

    method = finding.get("method")
    if method not in ("harness", "instrumentation"):
        return _unknown(
            "victim_install", source=source, source_kind="record",
            settles="record how the proof reaches the component: harness or instrumentation",
            note="whether a harness app is on the path decides whether the "
                 "interpretation applies at all",
        )
    interpretation = None
    if method == "harness":
        interpretation = {
            "what": "a zero-permission harness that stands in for an ordinary app "
                    "already present on a device",
            "why": "the program's sentence closes installing a malicious application; "
                   "whether a harness that asks for nothing is that class is our "
                   "reading of the sentence, not the sentence itself",
            "not_a_policy_quote": True,
        }
    return _open(
        "victim_install", source=source, source_kind="policy" if quote else "record",
        quote=quote,
        evidence={"victim_install": value, "method": method},
        note=(None if interpretation is None else
              "the harness path rests on an interpretation, recorded as one"),
        interpretation=interpretation,
    )


def bound_boundary(handle: Optional[str], record: Optional[Dict[str, Any]],
                   finding: Dict[str, Any]) -> Dict[str, Any]:
    """Bound 3: does the reachability cross a trust boundary.

    Every Android app has components that answer. The program's mobile exclusions
    name exactly the classes that answering alone produces - clipboard and
    pasteboard leakage, URIs viewable by other apps, snapshot and background
    leakage, crashes from malformed URL schemes, path disclosure - so a component
    that answers and does nothing else is refused here rather than dressed as a
    finding.
    """
    source = _source(handle, "policy_quotes[mobile_class]")
    classes = (record or {}).get("mobile_classes") or {}
    quote = _first_quote(record, "mobile_class") or (
        {"quote": classes.get("quote"), "section": classes.get("section")}
        if classes.get("quote") else None)
    value = finding.get("boundary")
    component = finding.get("component") or "the component"

    if isinstance(value, dict):
        kind = value.get("kind")
        evidence = _clean(value.get("evidence"))
        if kind not in BOUNDARIES:
            return _unknown(
                "boundary", source=source, source_kind="record",
                settles="name the boundary crossed: %s" % ", ".join(BOUNDARIES),
                note="a boundary this module does not know is not a boundary crossed",
            )
        if not evidence:
            return _unknown(
                "boundary", source=source, source_kind="record",
                settles="record the evidence that the %s boundary was crossed" % kind,
                evidence={"kind": kind},
                note="a boundary named without its evidence is a claim about one",
            )
        return _open(
            "boundary", source=source, source_kind="policy" if quote else "record",
            quote=quote,
            evidence={"kind": kind, "evidence": evidence},
        )
    if value == "none" or value is False:
        return _closed(
            "boundary", ACCESS_WITHOUT_BOUNDARY,
            "Refused: %s answers an unprivileged caller but crosses no trust boundary, "
            "so nothing beyond reachability was shown, and reachability alone is not a "
            "finding." % component,
            source=source, source_kind="policy" if quote else "record",
            quote=quote,
            evidence={"component": component, "boundary": "none"},
            opens="evidence of a boundary crossed: sensitive data returned, a privileged "
                  "action performed, an authentication bypassed, or a meaningful state "
                  "change",
        )
    return _unknown(
        "boundary", source=source, source_kind="record",
        settles="record the boundary the proof crossed, or that it crossed none",
        note="an unrecorded boundary is not a boundary crossed",
    )


def bound_human_chain(handle: Optional[str], record: Optional[Dict[str, Any]],
                      finding: Dict[str, Any]) -> Dict[str, Any]:
    """Bound 4: does the run carry the human chain that makes "solely" survivable.

    This is the bound the word *solely* rests on, so it is not paperwork: a run
    with no record of who chose the path, what was hypothesised, what was run, how
    it was reproduced and what the impact was is a tool's output, which is the
    class the program excludes. The sentence it quotes is the exclusion itself.
    """
    source = _source(handle, "policy_quotes[result]")
    quote = _first_quote(record, "result")
    human = finding.get("human")
    if not isinstance(human, dict):
        missing = list(HUMAN_CHAIN)
    else:
        missing = [field for field in HUMAN_CHAIN if not _clean(human.get(field))]
    if missing:
        return _closed(
            "human_chain", HUMAN_DECISION_MISSING,
            "Refused: the run records no human chain (%s), so what is left is a tool's "
            "output, and the program excludes reports generated solely by a tool."
            % _list([HUMAN_CHAIN_QUESTIONS[field] for field in missing]),
            source=source, source_kind="policy" if quote else "record",
            quote=quote,
            evidence={"missing": missing, "human": human if isinstance(human, dict) else None},
            opens="the five fields recorded: %s"
                  % ", ".join(HUMAN_CHAIN_QUESTIONS[field] for field in HUMAN_CHAIN),
        )
    return _open(
        "human_chain", source=source, source_kind="policy" if quote else "record",
        quote=quote,
        evidence={field: _clean(human.get(field)) for field in HUMAN_CHAIN},
    )


def _list(items: List[str]) -> str:
    items = [str(item) for item in items if str(item).strip()]
    if not items:
        return "nothing recorded"
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


# ---------------------------------------------------------------------------
# The decision
# ---------------------------------------------------------------------------
BUILDERS = {
    "environment": bound_environment,
    "victim_install": bound_victim_install,
    "boundary": bound_boundary,
    "human_chain": bound_human_chain,
}


def _broken(run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Whether the run itself failed, and the class it failed with.

    A run that broke did not look at the target, so its silence says nothing. The
    survey's own refusal classes are carried through rather than renamed: one
    vocabulary for one decision.
    """
    if not isinstance(run, dict):
        return None
    refusal = run.get("refusal")
    if isinstance(refusal, dict) and refusal.get("class"):
        return {"class": refusal["class"], "detail": refusal.get("detail")}
    if run.get("stopped_on_crash"):
        return {"class": "crash_only", "detail": run.get("stopped_on_crash")}
    if run.get("class_closed"):
        return {"class": str(run.get("class_closed")), "detail": run.get("stopped_on")}
    return None


def _half(value: Any, **extra: Any) -> Dict[str, Any]:
    """One half of a pair as engine/container.py reads it: the exchange, as bytes.

    An intent and the response it drew are strings in a finding record, and the
    container's rule is that both halves are present as bytes. This is the one
    place an intent becomes those bytes; a half already carrying `raw` is passed
    through, so a record written by a tool that already keeps the container's
    shape is not re-encoded.
    """
    if isinstance(value, dict) and value.get("raw"):
        return value
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    out = {"raw": base64.b64encode(text.encode("utf-8")).decode("ascii")}
    out.update({key: val for key, val in extra.items() if val is not None})
    return out


def _proof_row(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The finding as the verdict layer's container reads it, or None when incomplete."""
    proof = finding.get("proof")
    if not isinstance(proof, dict):
        return None
    pair = proof.get("pair")
    impact = proof.get("impact")
    if not pair or not impact:
        return None
    if isinstance(pair, dict):
        request = pair.get("request")
        response = pair.get("response")
    else:
        request, response = None, None
    if not request or not response:
        return None
    return {
        "kind": "finding",
        "pair": {
            "request": _half(request),
            "response": _half(response, status=(pair.get("status")
                                                 if isinstance(pair, dict) else None)),
        },
        "evidence": impact,
        "component": finding.get("component"),
        "evidence_class": finding.get("evidence_class"),
        "confidence": finding.get("confidence") or "confirmed",
    }


def judge(program: Any, finding: Optional[Dict[str, Any]] = None, *,
          policy: Optional[Dict[str, Any]] = None,
          profiles: Optional[Dict[str, Any]] = None,
          run: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The four bounds for one finding, the policy it rests on, and its verdict.

    `program` is a handle or an alias, resolved the way the route resolves it.
    `finding` declares what the proof is (see the module docstring for the record
    shape). `run` is the survey or probe record the finding came out of, read only
    to notice a run that broke before it could look.

    The first closed bound is the verdict's reason, and every closed bound is
    returned, because a refusal a hunter meets one at a time is a refusal that
    teaches them to stop asking.
    """
    finding = dict(finding or {})
    handle = _handle_of(program, profiles if profiles is not None else mobile_route.load_profiles())
    record = _record(handle, policy if policy is not None else load_stages())

    bounds = [BUILDERS[bid](handle, record, finding) for bid in BOUND_ORDER]
    refusals = [bound["refusal"] for bound in bounds if bound["state"] == mobile_route.CLOSED]
    unknown = [
        {"bound": bound["id"], "settles": bound.get("settles")}
        for bound in bounds if bound["state"] == mobile_route.UNKNOWN
    ]
    interpretations = [
        bound["interpretation"] for bound in bounds if bound.get("interpretation")
    ]

    broken = _broken(run)
    row = _proof_row(finding)

    if broken:
        state = BROKEN
        sentence = ("Not checked: the run was refused (%s) before it could look, so "
                    "nothing is concluded about the target." % broken["class"])
        decision = verdict.not_checked(CHECK_BROKEN, sentence)
        decision["evidence"] = dict(decision.get("evidence") or {}, run=broken)
    elif refusals:
        state = CANNOT_DETERMINE
        first = refusals[0]
        sentence = first["sentence"]
        decision = verdict.not_checked(first["code"], sentence)
        decision["evidence"] = {"refusals": [r["code"] for r in refusals]}
    elif record is None:
        # A finding has to carry the program's policy quoted, and there is nothing
        # here to quote. That is not a pass: it is the one state in which no bound
        # can be rested on the program's own words at all.
        state = CANNOT_DETERMINE
        sentence = ("Cannot determine: this repository carries no stage record for %s, "
                    "so there is no policy to quote and no bound to rest on it. Silence "
                    "is not permission." % (handle or program))
        decision = verdict.not_checked(UNRECORDED, sentence)
    elif unknown:
        state = CANNOT_DETERMINE
        sentence = ("Cannot determine: the finding does not declare %s, and an "
                    "undeclared bound is not a bound that passed."
                    % _list([item["bound"] for item in unknown]))
        decision = verdict.not_checked(UNDECLARED, sentence)
        decision["evidence"] = {"missing": unknown}
    elif row is None:
        state = CANNOT_DETERMINE
        sentence = ("Cannot determine: the finding carries no pair and no impact, so "
                    "there is nothing for the bounds to admit.")
        decision = verdict.not_checked(INCOMPLETE, sentence)
    else:
        decision = verdict.decide({"findings": [row]})
        state = PROVEN if decision["verdict"] == verdict.FOUND else CANNOT_DETERMINE
        sentence = decision["sentence"]

    return {
        "program": handle,
        "component": finding.get("component"),
        "bounds": bounds,
        "refusals": refusals,
        "missing": unknown,
        "interpretations": interpretations,
        "policy_context": policy_context(handle, record),
        "state": state,
        "sentence": sentence,
        "verdict": decision,
    }


def refused(result: Dict[str, Any]) -> List[str]:
    """The refusal codes a decision carries, in the order they were asked."""
    return [refusal["code"] for refusal in (result or {}).get("refusals") or []]


# ---------------------------------------------------------------------------
# The reading
# ---------------------------------------------------------------------------
def render(result: Dict[str, Any]) -> str:
    """A decision as markdown: the sentence first, then each refusal and its quote."""
    lines = []
    component = (result or {}).get("component")
    lines.append("### Proof bounds: %s" % ("`%s`" % component if component else "the finding"))
    lines.append("")
    lines.append("**%s**" % (result.get("state") or "unknown"))
    lines.append("")
    lines.append(str(result.get("sentence") or ""))
    lines.append("")
    refusals = result.get("refusals") or []
    if refusals:
        lines.append("| code | what it refuses | the sentence it rests on |")
        lines.append("| --- | --- | --- |")
        for refusal in refusals:
            quote = refusal.get("quote")
            where = refusal.get("section")
            if quote:
                basis = "> %s%s" % (quote, " (%s)" % where if where else "")
            elif refusal.get("interpretation"):
                basis = "our interpretation, not the program's words: %s" % (
                    refusal["interpretation"].get("why"))
            else:
                basis = "no recorded clause: the record is silent, and silence is not permission"
            lines.append("| `%s` | %s | %s |" % (
                refusal["code"], str(refusal["sentence"]).replace("|", "\\|"), basis))
        lines.append("")
    missing = result.get("missing") or []
    if missing:
        lines.append("Undeclared, so undetermined:")
        lines.append("")
        for item in missing:
            lines.append("- `%s`: %s" % (item["bound"], item.get("settles")))
        lines.append("")
    for interpretation in result.get("interpretations") or []:
        lines.append("Recorded as an interpretation, not a permission: %s"
                     % interpretation.get("what"))
        lines.append("")
    context = result.get("policy_context") or {}
    quotes = context.get("quotes") or []
    if quotes:
        lines.append("#### The program's policy, quoted")
        lines.append("")
        for quote in quotes:
            lines.append("- \"%s\" - %s" % (quote.get("quote"), quote.get("section") or "no section"))
        lines.append("")
    for silence in context.get("silence") or []:
        lines.append("Silence recorded: %s" % silence)
        lines.append("")
    decision = result.get("verdict") or {}
    lines.append("Verdict: `%s` (%s), billable: %s" % (
        decision.get("verdict"), decision.get("reason"),
        "yes" if decision.get("billable") else "no"))
    return "\n".join(lines)
