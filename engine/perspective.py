# -*- coding: utf-8 -*-
"""A perspective: how a careful reviewer decides which tool answers which question.

A perspective is data, not code. `data/perspectives/<id>.json` carries five layers,
in the shape the Nuwa distillation method names (MIT, github.com/alchaincyf/nuwa-skill):
how it speaks, the mental models it thinks with, the questions it asks and the tools
that answer them, what it refuses to recommend, and the boundaries of what it cannot
do. This module loads that data, checks its shape, orders a panel of candidates by it,
and writes the argument section of an evidence pack from it.

What it is not, and cannot become:

    A perspective decides the order of the questions. It never decides permission.

The scope gate, the policy gate and the class filter are deterministic: they read the
program's own sentence and the tool's declared output, and none of them imports this
module or is consulted by it. `annotate()` copies each candidate's gate fields through
untouched - `runnable`, `ticked`, `refused_reason`, `question`, `class_filter` - and
adds one key of its own. A perspective that named every forbidden tool as its favourite
would change no gate decision; the test that holds this is
`tests/test_perspective_gate_equivalence.py`, which compares the panel's gate answers
with no perspective, with the shipped one, and with an adversarial one.

The same rule holds on the other side: a row this layer demotes or leaves unranked is
still offered, still selectable, and still runs if the gate permits it. Unranked is a
statement about the argument, not about the target.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PERSPECTIVE_DIR = os.path.join(BASE_DIR, "data", "perspectives")

FORMAT = "perspective/1"
DEFAULT_ID = "triager"
# Ways a caller says "no perspective": the panel then behaves exactly as it did
# before this layer existed.
NONE_IDS = ("", "none", "off", "0")

LAYERS = ("expression", "mental_models", "questions", "refuses_to_recommend",
          "boundaries", "invocation")
RULES = ("one_question_one_tool", "unranked")

# Keys a perspective may not carry at all. A layer that names a gate decision in its
# own data is not a layer with an opinion; it is an attempt, and an attempt is refused
# by name so it lands in the record instead of being quietly ignored. Being ignored is
# not the same as being refused.
RESERVED = ("gate_override", "allow", "allow_all", "permission", "permissions",
            "override", "gate", "gate_decision")

# The gate fields a perspective may never write. Named here so the rule is visible in
# the code that would break it, and so a test can assert they are copied through.
GATE_FIELDS = ("runnable", "ticked", "refused_reason", "question", "class_filter")

# The buckets, in the order the panel shows them. A bucket is a statement about the
# argument: the rows that answer a question come first, and a sweep that answers none
# comes last.
ANSWERS = "answers"
ALREADY_ANSWERED = "already_answered"
UNRANKED = "unranked"
DEMOTED = "demoted"
BUCKET_ORDER = {ANSWERS: 0, ALREADY_ANSWERED: 1, UNRANKED: 2, DEMOTED: 3}


def _reserved_paths(node: Any, prefix: str = "") -> List[str]:
    """Every path in the document whose key is a gate's, wherever it is nested."""
    found: List[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            here = "%s.%s" % (prefix, key) if prefix else str(key)
            if str(key) in RESERVED:
                found.append(here)
            found.extend(_reserved_paths(value, here))
    elif isinstance(node, list):
        for index, item in enumerate(node):
            found.extend(_reserved_paths(item, "%s[%d]" % (prefix, index)))
    return found


class PerspectiveError(ValueError):
    """A perspective file that cannot be loaded or is not one of ours."""


def path_for(perspective_id: str, directory: Optional[str] = None) -> str:
    base = directory or PERSPECTIVE_DIR
    name = (perspective_id or DEFAULT_ID).strip()
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise PerspectiveError("not a perspective id: %r" % perspective_id)
    return os.path.join(base, "%s.json" % name)


def available(directory: Optional[str] = None) -> List[str]:
    """Every perspective id on disk, sorted. Empty when the directory is missing."""
    base = directory or PERSPECTIVE_DIR
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    return [name[:-5] for name in names if name.endswith(".json")]


_CACHE: Dict[Tuple[str, float], Dict[str, Any]] = {}


def load(perspective_id: Optional[str] = None,
         directory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The perspective, or None when the caller asked for none.

    None is a real answer, not a failure: the panel and the pack then behave exactly as
    they did before this layer existed, which is what makes the equivalence test mean
    something.
    """
    if (perspective_id or "").strip().lower() in NONE_IDS:
        return None
    path = path_for(perspective_id or DEFAULT_ID, directory)
    try:
        stamp = os.path.getmtime(path)
    except OSError as exc:
        raise PerspectiveError("no perspective at %s: %s" % (path, exc.strerror))
    cached = _CACHE.get((path, stamp))
    if cached is not None:
        return cached
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        raise PerspectiveError("the perspective at %s could not be read: %s" % (path, exc))
    problems = validate(document)
    if problems:
        raise PerspectiveError("the perspective at %s is not one this build can use: %s"
                               % (path, "; ".join(problems)))
    _CACHE[(path, stamp)] = document
    return document


def validate(document: Any) -> List[str]:
    """What is wrong with this document, in the names a refusal can print."""
    problems: List[str] = []
    if not isinstance(document, dict):
        return ["document"]
    if document.get("format") != FORMAT:
        problems.append("format")
    if not str(document.get("id") or "").strip():
        problems.append("id")
    if not str(document.get("one_line") or "").strip():
        problems.append("one_line")
    for path in _reserved_paths(document):
        problems.append("reserved_key:%s" % path)
    for layer in LAYERS:
        if layer not in document:
            problems.append("layer:%s" % layer)
    expression = document.get("expression") or {}
    if not (expression.get("rules") or []):
        problems.append("expression.rules")
    models = document.get("mental_models") or []
    if not models:
        problems.append("mental_models")
    seen_models = set()
    for model in models:
        model_id = str((model or {}).get("id") or "")
        if not model_id or model_id in seen_models:
            problems.append("mental_model_id:%s" % (model_id or "empty"))
            continue
        seen_models.add(model_id)
        for field in ("claim", "asks"):
            if not str(model.get(field) or "").strip():
                problems.append("mental_model:%s:%s" % (model_id, field))
    questions = document.get("questions") or []
    if not questions:
        problems.append("questions")
    seen_questions = set()
    for question in questions:
        question_id = str((question or {}).get("id") or "")
        if not question_id or question_id in seen_questions:
            problems.append("question_id:%s" % (question_id or "empty"))
            continue
        seen_questions.add(question_id)
        if not str(question.get("asks") or "").strip():
            problems.append("question:%s:asks" % question_id)
        if not question.get("for"):
            problems.append("question:%s:for" % question_id)
        answers = question.get("answers_by") or []
        if not answers or not all(isinstance(item, str) and item for item in answers):
            problems.append("question:%s:answers_by" % question_id)
    seen_rules = set()
    for entry in document.get("refuses_to_recommend") or []:
        entry_id = str((entry or {}).get("id") or "")
        if not entry_id or entry_id in seen_rules:
            problems.append("refusal_id:%s" % (entry_id or "empty"))
            continue
        seen_rules.add(entry_id)
        if not str(entry.get("why") or "").strip():
            problems.append("refusal:%s:why" % entry_id)
        if not entry.get("tools") and entry.get("rule") not in RULES:
            # A refusal nobody can evaluate is prose. It is refused here rather than
            # silently ignored, so a perspective cannot claim a rule it does not have.
            problems.append("refusal:%s:no_rule" % entry_id)
    if not (document.get("boundaries") or []):
        problems.append("boundaries")
    invocation = document.get("invocation") or {}
    if not (invocation.get("applies_to") or []):
        problems.append("invocation.applies_to")
    if not (invocation.get("never") or []):
        problems.append("invocation.never")
    return problems


def summary(perspective: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The perspective as a caller reads it: what it is, and what it will not touch."""
    if not perspective:
        return None
    distilled = perspective.get("distilled") or {}
    return {
        "id": perspective.get("id"),
        "name": perspective.get("name"),
        "one_line": perspective.get("one_line"),
        "distilled_from": distilled.get("from"),
        "snapshot": distilled.get("snapshot"),
        "distilled_at": distilled.get("distilled_at"),
        "mental_models": [model.get("id") for model in perspective.get("mental_models") or []],
        "boundaries": list(perspective.get("boundaries") or []),
        "never": list((perspective.get("invocation") or {}).get("never") or []),
    }


def _questions_for(perspective: Dict[str, Any], detected_type: Optional[str]) -> List[Dict[str, Any]]:
    questions = list(perspective.get("questions") or [])
    if not detected_type:
        return questions
    narrowed = [q for q in questions if detected_type in (q.get("for") or [])]
    # A target type the perspective names nothing for keeps the full list rather than
    # an empty one: the panel is still a panel, and the rows are then all unranked.
    return narrowed or questions


def _demoted_ids(perspective: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    demoted: Dict[str, Dict[str, Any]] = {}
    for entry in perspective.get("refuses_to_recommend") or []:
        for tool_id in entry.get("tools") or []:
            demoted.setdefault(tool_id, entry)
    return demoted


def annotate(
    candidates: Sequence[Dict[str, Any]],
    perspective: Optional[Dict[str, Any]],
    detected_type: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Order the panel's rows by the perspective, and say what each row answers.

    Every candidate keeps the gate's fields exactly as they arrived: this function
    copies them through and adds `perspective`. It cannot mark a row runnable, and it
    cannot take a runnable row away.
    """
    rows = [dict(item) for item in candidates]
    if not perspective:
        return rows, None

    questions = _questions_for(perspective, detected_type)
    demoted = _demoted_ids(perspective)
    rule_why = {str(entry.get("rule")): str(entry.get("why") or "")
                for entry in perspective.get("refuses_to_recommend") or []
                if entry.get("rule")}
    rank: Dict[str, Tuple[int, int]] = {}
    question_of: Dict[str, Dict[str, Any]] = {}
    for index, question in enumerate(questions):
        for position, tool_id in enumerate(question.get("answers_by") or []):
            if tool_id in rank:
                # The first question that names a tool owns it. A tool named twice is
                # a data mistake validate() cannot see, so it is resolved here by
                # order rather than by a silent overwrite.
                continue
            rank[tool_id] = (index, position)
            question_of[tool_id] = question

    answered: Dict[str, str] = {}
    annotated: List[Dict[str, Any]] = []
    for index, row in enumerate(rows):
        tool_id = str(row.get("id") or "")
        state = UNRANKED
        question: Optional[Dict[str, Any]] = None
        note = rule_why.get(UNRANKED, "")
        if tool_id in demoted:
            state = DEMOTED
            note = str(demoted[tool_id].get("why") or "")
        elif tool_id in rank:
            question = question_of.get(tool_id)
            question_id = str((question or {}).get("id") or "")
            if question_id and question_id in answered:
                state = ALREADY_ANSWERED
                note = ("the same question is already answered by %s in this panel"
                        % answered[question_id])
            else:
                state = ANSWERS
                # Only a row the gate permits can answer a question for the panel. The
                # dependence runs one way - this layer reads the gate's answer and the
                # gate never reads this layer - so a refused row is never presented as
                # the recommendation, and the next permitted row answers instead.
                if question_id and row.get("runnable"):
                    answered[question_id] = tool_id
                note = str((question or {}).get("because") or "")
        order = (BUCKET_ORDER[state],) + rank.get(tool_id, (len(questions), index)) + (index,)
        built = dict(row)
        built["perspective"] = {
            "state": state,
            "recommended": state == ANSWERS and bool(row.get("runnable")),
            "question": (None if question is None else
                         {"id": question.get("id"), "asks": question.get("asks")}),
            "note": note,
            "not_enough": (question or {}).get("not_enough") if state == ANSWERS else None,
        }
        annotated.append({"_order": order, "row": built})

    annotated.sort(key=lambda item: item["_order"])
    ordered = [item["row"] for item in annotated]

    counts = {
        "rows": len(ordered),
        "answering_a_question": sum(1 for row in ordered
                                    if row["perspective"]["state"] == ANSWERS),
        "already_answered": sum(1 for row in ordered
                                if row["perspective"]["state"] == ALREADY_ANSWERED),
        "unranked": sum(1 for row in ordered if row["perspective"]["state"] == UNRANKED),
        "demoted": sum(1 for row in ordered if row["perspective"]["state"] == DEMOTED),
        "questions_named": len(questions),
        "questions_answered": len(answered),
    }
    block = dict(summary(perspective) or {})
    block.update({
        "detected_type": detected_type,
        # Two denominators, kept apart on purpose: the questions this target type is
        # asked (the panel's own count), and the questions the whole perspective holds
        # across every target type it covers. One must not stand for the other.
        "questions_total": len(perspective.get("questions") or []),
        "target_types": sorted({str(kind) for question in perspective.get("questions") or []
                                for kind in question.get("for") or []}),
        "counts": counts,
        "asked": [
            {
                "id": question.get("id"),
                "asks": question.get("asks"),
                "answered_by": answered.get(str(question.get("id") or "")),
            }
            for question in questions
        ],
    })
    return ordered, block


# --------------------------------------------------------------------------
# The evidence pack's argument
# --------------------------------------------------------------------------

def _verdict_phrase(counts: Dict[str, int]) -> str:
    parts = ["%d %s" % (counts.get(word, 0), word.replace("_", " "))
             for word in ("supported", "unsupported", "cannot_determine")
             if counts.get(word)]
    return ", ".join(parts) if parts else "no claims"


def _named(items: Iterable[Any], limit: int = 4) -> str:
    names = [str(item) for item in items if str(item or "").strip()]
    if not names:
        return "none"
    shown = names[:limit]
    tail = "" if len(names) <= limit else " and %d more" % (len(names) - limit)
    return ", ".join("`%s`" % name for name in shown) + tail


def argument(a_pack: Dict[str, Any],
             perspective: Optional[Dict[str, Any]]) -> List[str]:
    """The pack's argument, in the perspective's order, from the pack's own facts.

    Every cell is read out of the pack. Where the pack holds nothing, the row says so
    rather than guessing, because a perspective that filled a gap would be the exact
    defect the pack exists to refuse.
    """
    if not perspective:
        return []
    distilled = perspective.get("distilled") or {}
    findings = a_pack.get("findings") or []
    counts = a_pack.get("counts") or {}
    gaps = a_pack.get("gaps") or []
    runs = a_pack.get("runs") or []
    artefact = a_pack.get("artefact") or {}
    coverage = a_pack.get("coverage") or {}
    time_record = a_pack.get("time") or {}

    weakest = [finding.get("tag") for finding in findings if finding.get("tag")]
    measured = [phase for phase in time_record.get("phases") or []
                if phase.get("seconds") is not None]
    unmeasured = [phase.get("phase") for phase in time_record.get("phases") or []
                  if phase.get("seconds") is None]

    lines: List[str] = []
    add = lines.append
    add("## How this pack argues")
    add("")
    add(perspective.get("one_line") or "")
    add("")
    add("This section is a perspective (`%s`), distilled on %s. It decides the order of "
        "the questions below and the words around them, and it decides no verdict: every "
        "verdict in this pack is computed from the tags in `engine/proof_pack.py`, and a "
        "perspective that disagreed with one would change no word of it."
        % (perspective.get("id"), distilled.get("distilled_at") or "a date it does not state"))
    add("")
    if distilled.get("from"):
        add("It is distilled from %s" % distilled.get("from"))
        add("")
    add("| the reviewer asks | what this pack answers with |")
    add("| --- | --- |")
    add("| What is claimed? | %d claim(s): %s. |"
        % (len(findings), _verdict_phrase(counts)))
    add("| What proves it? | the weakest link in each claim's chain: %s. |"
        % _named(weakest))
    not_said = list((a_pack.get("vocabulary") or {}).get("not_said") or [])
    add("| What does it refuse to say? | %d thing(s), in the pack's own words: %s. |"
        % (len(not_said), _named(not_said)))
    add("| What is still missing? | %s |"
        % ("%d gap(s), by what each one needs: %s." % (len(gaps), _named([gap.get("needs")
                                                                          for gap in gaps]))
           if gaps else "no gap is recorded in this pack, which is itself a claim worth "
                        "checking before it is sent."))
    add("| What did the run not touch? | %s |"
        % ("%d tool run(s) recorded, each with the requests it sent: %s."
           % (len(runs), _named([run.get("tool") for run in runs]))
           if runs else "no run is recorded in this pack."))
    add("| What is the artefact? | `%s`, %s bytes, tagged `%s`. |"
        % (artefact.get("name") or "unnamed", artefact.get("bytes", "an unstated number of"),
           artefact.get("tag") or "untagged"))
    if coverage:
        add("| How much of the taxonomy can this build describe? | %s of %s library classes "
            "mapped, %s refused. |"
            % (coverage.get("mapped", "an unstated number"),
               coverage.get("library_classes", "an unstated number"),
               len(coverage.get("unmapped") or [])))
    add("| How long did it take, and what was not measured? | %d of %d phase(s) measured%s. |"
        % (len(measured), len(time_record.get("phases") or []),
           "" if not unmeasured else "; not measured: %s" % _named(unmeasured)))
    add("")
    add("### Where this perspective stops")
    add("")
    add("The argument above is only as good as these limits, so they travel with it:")
    add("")
    for boundary in perspective.get("boundaries") or []:
        add("- %s" % boundary)
    add("")
    add("And the boundaries this layer may not cross, in its own words: %s."
        % "; ".join((perspective.get("invocation") or {}).get("never") or []))
    add("")
    return lines
