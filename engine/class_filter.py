# -*- coding: utf-8 -*-
"""Whether a tool's output may be reported against a program, by class.

A program lists classes it will not pay for: missing headers, TLS weaknesses,
open redirects on their own, and so on. Running a tool that only produces one of
those is a run whose result cannot become a report, so it is filtered before the
tool is offered rather than after the work is done.

Five cases, and the last two are not about output at all:

  1. every output class the tool produces is rejected  -> filtered, with the
     quote that names the class;
  2. some rejected, some not                          -> passes, the rejected
     classes are recorded as program-excluded, and the findings are kept;
  3. a class nobody has mapped to a profile row       -> a decision is required
     and the run waits, because a missing mapping is a hole and silence in its
     place would read as permission;
  4. the tool's own action is prohibited even where its output would be valid
     -> filtered, because the policy rejects the act. A brute-forcer or an
     account-creator can produce a clean-looking finding; the action is the
     thing the program refused.
  5. the tool declares that it emits no finding at all -> passes, and says so.
     An inventory of a program's assets and a report composed from a finding are
     not findings: there is nothing for an out-of-scope list to reject, and
     treating them as an unmapped class refused the two tools whose whole job is
     to make the rules readable. The declaration has to be explicit
     (`emits_no_findings`) and cannot also name classes, because a tool that says
     both has not decided what it produces.

A list the filter cannot read is not a clear list. Every row of a program's
ineligible list carries a class id, or is marked UNMAPPED with the reason no
library class stands for it; a row with neither makes `decide` refuse to pass,
because silence about a row is the hole.

An empty list is only an answer when there was a list. A program the deployment
has no profile for has no ineligible list to read, and the filter used to take
the missing list as an empty one: airtable's policy parsed 40 ineligible lines,
none carrying a class id, and the run record said "this program's list excludes
no class" while four findings the program explicitly refuses were reported. A
list nobody read is now `exclusions_determined: False`, the findings from that
run are not marked admissible, and the submission gate refuses them. What it
does not do is decide the product question underneath - whether a run should be
refused outright when its exclusions cannot be determined, and whether the
parsed policy lines should be fed in and mapped - so it reports the gap and
leaves the run itself where it was.

Case 3 is load-bearing rather than an edge: the catalogue declares no output
classes for any tool (no tool declares such a field), so every tool starts
there until a declaration is written. See config/tool_output_classes.json.

The override is the other half. An impact hypothesis as free text would pass
anything, so it carries fields: the class, the presumed impact, the asset, the
evidence that would be required, and a scope of one run, one tool, one asset
that expires with the run. It is never a permanent whitelist, and it is recorded
against the class row and its quote so it points at what it overrode.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Sequence

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DECLARATIONS_PATH = os.path.join(BASE_DIR, "config", "tool_output_classes.json")

FILTERED = "filtered"
PASSES = "passes"
PARTIAL = "partial"
NEEDS_DECISION = "needs_decision"

# A row the program's list carries, with no library class standing for it. It is
# accounted for and it matches nothing; a row with no class key at all is a
# different thing, and it is a defect rather than a decision.
UNMAPPED = "unmapped"

# The fields an override carries. One missing field is a refusal, because a
# hypothesis that does not name what it presumes, where, and what would prove it
# is a sentence, not an override.
OVERRIDE_FIELDS = ("class", "presumed_impact", "asset", "evidence_required", "scope")

# The scope an override may have: one run, one tool, one asset. Anything wider is
# a whitelist wearing an override's clothes.
OVERRIDE_SCOPE_FIELDS = ("run_id", "tool_id", "asset")


def load_declarations(path: Optional[str] = None) -> Dict[str, Any]:
    """The tool declarations: output classes, and prohibited actions."""
    target = path or DECLARATIONS_PATH
    try:
        with open(target, "r", encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return {"tools": {}, "prohibited_actions": []}
    if not isinstance(document, dict):
        return {"tools": {}, "prohibited_actions": []}
    document.setdefault("tools", {})
    document.setdefault("prohibited_actions", [])
    return document


def _row_class(row: Any) -> str:
    """The class id a row carries, or an empty string when it carries none."""
    if not isinstance(row, dict):
        return ""
    return str(row.get("class") or row.get("id") or "").strip().lower()


def _rejected_rows(ineligible: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """The program's rejected classes, keyed by class id, with their quotes.

    A row marked UNMAPPED is accounted for and matches nothing: a person decided
    that no library class stands for it. A row with no class key at all is not
    accounted for, and `coverage` counts it so `decide` can refuse to pass.
    """
    rows = {}
    for row in ineligible or []:
        if not isinstance(row, dict):
            continue
        key = _row_class(row)
        if key and key != UNMAPPED:
            rows[key] = row
    return rows


def coverage(ineligible: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """How much of the program's list the filter can actually use.

    `unindexed` is the number that matters: rows the filter cannot read, and
    therefore rows that could hide the very class a tool produces.

    `read` is the other number that matters, and it is the one that was missing. A
    caller with no list at all passes None, and that is not the same claim as a list
    that was read and is empty: the first says nothing is known about what the program
    excludes, the second says it excludes nothing.
    """
    if ineligible is None:
        return {"rows": 0, "mapped": 0, "unmapped": 0, "unindexed": 0, "read": False}
    rows = [row for row in (ineligible or []) if isinstance(row, dict)]
    mapped = [row for row in rows if _row_class(row) not in ("", UNMAPPED)]
    unmapped = [row for row in rows if _row_class(row) == UNMAPPED]
    unindexed = [row for row in rows if not _row_class(row)]
    return {"rows": len(rows), "mapped": len(mapped),
            "unmapped": len(unmapped), "unindexed": len(unindexed), "read": True}


# What a decision says when no list was read for the program. One sentence, used by the
# decision, the finding marks and the submission gate, so the three cannot describe the
# same gap three ways.
UNREAD_LIST = (
    "no out-of-scope list was read for this program, so what it excludes is not known: "
    "an unread list is not an empty one")


def decide(tool_id: str, ineligible: Optional[Sequence[Dict[str, Any]]] = None,
           declarations: Optional[Dict[str, Any]] = None,
           override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """What to do with this tool against this program, and why.

    Returns a decision with its reason, the quote that decided it when one did,
    the override it honoured when one did, and the coverage of the list it was
    decided against.

    A pass is only a pass when the list could be read. If any row of the
    program's list carries no class id, the filter cannot tell whether one of
    those rows is the class this tool produces, so the answer is a question for
    a person rather than a pass. Filtering and partial decisions stand as they
    are: they do not depend on the missing rows.

    `ineligible` is the program's list, or None when no list was read for this
    program. None is not an empty list: the decision then carries
    `exclusions_determined: False` and says in words that the exclusions are not
    known, so the run record cannot read as a clean result. The decision itself
    stays what the classes say - refusing the run is a separate product question,
    recorded in the module docstring - but nothing downstream may call that run
    clean, and `mark_findings` and `submission_gate` both read the flag.
    """
    decision = _decide(tool_id, ineligible, declarations, override)
    cov = coverage(ineligible)
    decision["coverage"] = cov
    decision["exclusions_determined"] = bool(cov["read"])
    if not cov["read"]:
        decision["exclusions_reason"] = UNREAD_LIST
    # A tool that names no class has no class to match an unindexed row against,
    # so a pass stands. The row is still reported in the coverage, where it
    # belongs: it is the program's list that is incomplete, not the tool.
    if decision["decision"] == PASSES and cov["unindexed"] and not decision.get("emits_no_findings"):
        return {
            "decision": NEEDS_DECISION,
            "tool": tool_id,
            "reason": ("%d of the %d row(s) in this program's list carry no class id, so "
                       "%r cannot be cleared against it: an unindexed row is a question for "
                       "a person, not a pass" % (cov["unindexed"], cov["rows"], tool_id)),
            "classes": decision.get("classes") or [],
            "program_excluded_classes": [],
            "quote": None,
            "override": None,
            "coverage": cov,
            "exclusions_determined": True,
        }
    if decision["decision"] == PASSES and not cov["read"]:
        # The classes clear the tool against a list nobody read. The run is not refused
        # here - refusing it would refuse nearly every program without a profile, which
        # is a product decision this module does not make - and it stops claiming there
        # is nothing to be excluded from. The record says both halves: the run went
        # ahead with its exclusions undetermined, and the submission is refused for
        # that reason.
        decision = dict(
            decision,
            reason=("%s, so %r is not cleared by it. This run proceeded with its "
                    "exclusions undetermined, and the submission gate refuses findings "
                    "from it until they are determined" % (UNREAD_LIST, tool_id)))
    return decision


def _decide(tool_id: str, ineligible: Sequence[Dict[str, Any]],
            declarations: Optional[Dict[str, Any]] = None,
            override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The decision before the coverage guard: what the classes say, and nothing else."""
    declared = (declarations or load_declarations()).get("tools") or {}
    prohibited = [str(item).strip().lower()
                  for item in (declarations or load_declarations()).get("prohibited_actions") or []]
    row = declared.get(tool_id)
    rejected = _rejected_rows(ineligible)

    if not isinstance(row, dict):
        return {
            "decision": NEEDS_DECISION,
            "tool": tool_id,
            "reason": ("no output classes are declared for %r, so whether its result can "
                       "be reported against this program is not known" % tool_id),
            "classes": [],
            "program_excluded_classes": [],
            "quote": None,
            "override": None,
        }

    action = str(row.get("action") or "").strip().lower()
    if action and action in prohibited:
        return {
            "decision": FILTERED,
            "tool": tool_id,
            "reason": ("the action %r is prohibited by this program, whatever its output "
                       "class looks like" % action),
            "classes": sorted(row.get("output_classes") or []),
            "program_excluded_classes": [],
            "quote": None,
            "override": None,
        }

    classes = [str(item).strip().lower() for item in row.get("output_classes") or []]
    if row.get("emits_no_findings") is True:
        if classes:
            return {
                "decision": NEEDS_DECISION,
                "tool": tool_id,
                "reason": ("the declaration for %r both names output classes (%s) and says it "
                           "emits no findings, so what it produces is not decided"
                           % (tool_id, ", ".join(sorted(classes)))),
                "classes": classes,
                "program_excluded_classes": [],
                "quote": None,
                "override": None,
            }
        return {
            "decision": PASSES,
            "tool": tool_id,
            "reason": ("it declares no finding class: what it produces is an inventory or a "
                       "record, so there is nothing here for this program's list to reject"),
            "classes": [],
            "program_excluded_classes": [],
            "quote": None,
            "override": None,
            "emits_no_findings": True,
        }
    if not classes:
        return {
            "decision": NEEDS_DECISION,
            "tool": tool_id,
            "reason": "the declaration for %r names no output classes" % tool_id,
            "classes": [],
            "program_excluded_classes": [],
            "quote": None,
            "override": None,
        }

    unknown = [name for name in classes if name not in rejected and name not in declared_classes()]
    if unknown:
        return {
            "decision": NEEDS_DECISION,
            "tool": tool_id,
            "reason": ("these classes map to no profile row: %s" % ", ".join(sorted(unknown))),
            "classes": classes,
            "program_excluded_classes": [],
            "quote": None,
            "override": None,
        }

    rejected_here = [name for name in classes if name in rejected]
    kept = [name for name in classes if name not in rejected]
    if not rejected_here:
        return {"decision": PASSES, "tool": tool_id, "reason": "no rejected class",
                "classes": classes, "program_excluded_classes": [], "quote": None, "override": None}

    honoured = check_override(override, tool_id, rejected_here[0]) if override else None
    if honoured and honoured["ok"]:
        return {
            "decision": PASSES,
            "tool": tool_id,
            "reason": "an override names the impact this run is looking for",
            "classes": classes,
            "program_excluded_classes": [],
            "quote": rejected[rejected_here[0]].get("quote"),
            "override": honoured,
        }
    if kept:
        # `program_excluded_classes`, not "unpayable": a program may accept the
        # class without paying a bounty, or reject the submission outright, so a
        # word about payment would claim more than the row says. This name states
        # what happened and nothing else.
        return {
            "decision": PARTIAL,
            "tool": tool_id,
            "reason": ("the run proceeded and the findings were stored in full; they were "
                       "not filtered by class because a finding carries no class id; "
                       "findings from these classes must not be submitted to this "
                       "program: %s" % ", ".join(sorted(rejected_here))),
            "classes": classes,
            "program_excluded_classes": rejected_here,
            "quote": rejected[rejected_here[0]].get("quote"),
            "override": honoured,
        }
    return {
        "decision": FILTERED,
        "tool": tool_id,
        "reason": ("every class this tool produces is one this program rejects: %s"
                   % ", ".join(sorted(rejected_here))),
        "classes": classes,
        "program_excluded_classes": rejected_here,
        "quote": rejected[rejected_here[0]].get("quote"),
        "override": honoured,
    }


def declared_classes() -> List[str]:
    """Every class the class library knows, so an unknown name is not a match."""
    try:
        from . import class_library
    except ImportError:  # pragma: no cover - the library is always here
        return []
    entries = class_library.CLASSES
    if isinstance(entries, dict):
        return sorted(str(key).lower() for key in entries)
    return sorted(str(entry.get("id")).lower() for entry in entries if isinstance(entry, dict))


def check_override(override: Optional[Dict[str, Any]], tool_id: str,
                   class_name: str) -> Dict[str, Any]:
    """Whether an override is one, or a sentence that would pass anything."""
    problems: List[str] = []
    if not isinstance(override, dict):
        return {"ok": False, "problems": ["no override"], "scope": None}
    for field in OVERRIDE_FIELDS:
        if not str(override.get(field) or "").strip():
            problems.append("the override does not say %s" % field)
    if str(override.get("class") or "").strip().lower() != class_name:
        problems.append("the override names %r, and the class it has to answer for is %r"
                        % (override.get("class"), class_name))
    scope = override.get("scope") if isinstance(override.get("scope"), dict) else {}
    for field in OVERRIDE_SCOPE_FIELDS:
        if not str(scope.get(field) or "").strip():
            problems.append("the override's scope does not name the %s it applies to" % field)
    if str(scope.get("tool_id") or "").strip() not in ("", tool_id):
        problems.append("the override is for another tool")
    if not override.get("expires_with_run"):
        problems.append("the override does not expire with the run, so it is a whitelist")
    if not str(override.get("class_row") or "").strip():
        problems.append("the override does not point at the class row it overrode (class_row)")
    return {"ok": not problems, "problems": problems,
            "scope": scope or None, "class_row": override.get("class_row")}

def present(decision: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The decision as a reader should see it, whoever wrote the record.

    Records written before 2026-12-23 carry `suppressed`, and that key made a
    claim this pipeline never kept: nothing filtered a finding by class. Reading
    one back as a suppression that took place would keep the lie alive in every
    display that trusts the record, so the key is mapped here, at read time,
    and the record says it was written by an older build. History is not
    rewritten: the stored record is evidence of what that build said.
    """
    if not isinstance(decision, dict):
        return decision
    shown = dict(decision)
    legacy = shown.pop("suppressed", None)
    if legacy is not None and "program_excluded_classes" not in shown:
        shown["program_excluded_classes"] = list(legacy or [])
        shown["legacy_record"] = True
        shown["legacy_warning"] = (
            "this record was written before the pipeline stopped claiming suppression: "
            "the classes below were recorded as excluded, and no finding was ever "
            "filtered by class, so the findings in this record include them")
    return shown


def mark_findings(decision: Optional[Dict[str, Any]],
                  findings: Optional[Sequence[Dict[str, Any]]] = None
                  ) -> Optional[Sequence[Dict[str, Any]]]:
    """Mark every finding with whether this program's list admits it.

    A decision that names the classes a program excludes is a fact about the
    program. A finding that carries one of those classes is a fact about the run.
    Until the two meet, a partial decision changes what may be submitted and
    nothing about what the run reports it found: the findings go back to the
    reader looking identical, and the only place the exclusion bites is the
    submission gate, which a reader who never submits never reaches.

    This is the meeting, on the run path itself. Each finding carries:

    - `admissible`: whether this program's list admits it;
    - `admissible_reason`: the sentence a reader checks it against;
    - `blocked_classes`: the classes this program excludes, so the mark says what
      it was measured against and not only what it concluded.

    A finding with no class id is not admissible under an excluding program: it
    cannot be shown to be outside a class nobody has assigned it to. That is the
    same rule `submission_gate` applies, applied where the run can see it.

    A program whose list was never read marks every finding not admissible, with the
    reason saying so. That is the other half of the same rule: "no class is excluded"
    is a fact about a list, and a run with no list has no such fact to report.
    """
    rows = [row for row in (findings or []) if isinstance(row, dict)]
    if not isinstance(decision, dict):
        return findings
    shown = present(decision) or {}
    if shown.get("exclusions_determined") is False:
        # No list was read for this program. That is not a program that excludes
        # nothing: it is a program whose exclusions nobody determined, and a finding
        # cannot be shown to be outside a list that does not exist in this record.
        reason = str(shown.get("exclusions_reason") or UNREAD_LIST)
        for row in rows:
            row["blocked_classes"] = []
            row["admissible"] = False
            row["admissible_reason"] = (
                "%s, so this finding is not shown to be admissible: the program may "
                "exclude its class and nothing in this run checked" % reason)
        return findings
    excluded = [str(name).strip() for name in (shown.get("program_excluded_classes") or [])
                if str(name).strip()]
    excluded_lower = {name.lower() for name in excluded}
    for row in rows:
        klass = str(row.get("class") or "").strip()
        row["blocked_classes"] = sorted(excluded)
        if not excluded:
            row["admissible"] = True
            row["admissible_reason"] = (
                "this program's list excludes no class, so no finding here is excluded by it")
        elif not klass:
            row["admissible"] = False
            row["admissible_reason"] = (
                "this finding carries no class id, so it cannot be shown to be outside the "
                "classes this program excludes (%s)" % ", ".join(sorted(excluded)))
        elif klass.lower() in excluded_lower:
            row["admissible"] = False
            row["admissible_reason"] = (
                "this finding is classed %r, which this program excludes" % klass)
        else:
            row["admissible"] = True
            row["admissible_reason"] = (
                "this finding is classed %r, which this program does not exclude" % klass)
    return findings


def submission_gate(decision: Optional[Dict[str, Any]],
                    findings: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Whether findings from this run may be submitted to this program as they are.

    A warning is not a gate. Where a program excludes a class, findings that do
    not carry a class id cannot be shown to be outside it, so they stop here
    until the class is assigned by hand or comes from the tool. Keeping them in
    the record is right; sending them to the program is the danger.
    """
    if not isinstance(decision, dict):
        return {"allowed": True, "blocked": [], "reason": None}
    if decision.get("exclusions_determined") is False:
        # A submission is the one place an exclusion bites, so a run whose exclusions
        # were never determined cannot be submitted as it stands. The findings stay in
        # the record; what stops is sending them to the program.
        return {
            "allowed": False,
            "blocked": [],
            "reason": ("%s: determine this program's exclusions, or record them in "
                       "config/program_profiles.json, before submitting findings from "
                       "this run" % str(decision.get("exclusions_reason") or UNREAD_LIST)),
        }
    excluded = [str(name) for name in (decision.get("program_excluded_classes")
                                       or decision.get("suppressed") or [])]
    if not excluded:
        return {"allowed": True, "blocked": [], "reason": None}
    rows = [row for row in (findings or []) if isinstance(row, dict)]
    if not rows:
        return {"allowed": True, "blocked": [], "reason": None}
    unclassed = [row for row in rows if not str(row.get("class") or "").strip()]
    if unclassed:
        return {
            "allowed": False,
            "blocked": excluded,
            "reason": ("%d finding(s) from this run carry no class id, and this program "
                       "excludes %s: assign the class to each finding, or run a tool whose "
                       "output is not partly excluded, before submitting"
                       % (len(unclassed), ", ".join(sorted(excluded)))),
        }
    offending = [row for row in rows
                 if str(row.get("class") or "").strip().lower() in
                 {name.lower() for name in excluded}]
    if offending:
        return {
            "allowed": False,
            "blocked": excluded,
            "reason": ("%d finding(s) are classed as %s, which this program excludes: "
                       "remove them from the submission and keep them in the record"
                       % (len(offending), ", ".join(sorted(excluded)))),
        }
    return {"allowed": True, "blocked": [], "reason": None}
