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
     part is suppressed from the report, and the suppression is recorded;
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


def coverage(ineligible: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    """How much of the program's list the filter can actually use.

    `unindexed` is the number that matters: rows the filter cannot read, and
    therefore rows that could hide the very class a tool produces.
    """
    rows = [row for row in (ineligible or []) if isinstance(row, dict)]
    mapped = [row for row in rows if _row_class(row) not in ("", UNMAPPED)]
    unmapped = [row for row in rows if _row_class(row) == UNMAPPED]
    unindexed = [row for row in rows if not _row_class(row)]
    return {"rows": len(rows), "mapped": len(mapped),
            "unmapped": len(unmapped), "unindexed": len(unindexed)}


def decide(tool_id: str, ineligible: Sequence[Dict[str, Any]],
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
    """
    decision = _decide(tool_id, ineligible, declarations, override)
    cov = coverage(ineligible)
    decision["coverage"] = cov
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
            "suppressed": [],
            "quote": None,
            "override": None,
            "coverage": cov,
        }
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
            "suppressed": [],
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
            "suppressed": [],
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
                "suppressed": [],
                "quote": None,
                "override": None,
            }
        return {
            "decision": PASSES,
            "tool": tool_id,
            "reason": ("it declares no finding class: what it produces is an inventory or a "
                       "record, so there is nothing here for this program's list to reject"),
            "classes": [],
            "suppressed": [],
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
            "suppressed": [],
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
            "suppressed": [],
            "quote": None,
            "override": None,
        }

    rejected_here = [name for name in classes if name in rejected]
    kept = [name for name in classes if name not in rejected]
    if not rejected_here:
        return {"decision": PASSES, "tool": tool_id, "reason": "no rejected class",
                "classes": classes, "suppressed": [], "quote": None, "override": None}

    honoured = check_override(override, tool_id, rejected_here[0]) if override else None
    if honoured and honoured["ok"]:
        return {
            "decision": PASSES,
            "tool": tool_id,
            "reason": "an override names the impact this run is looking for",
            "classes": classes,
            "suppressed": [],
            "quote": rejected[rejected_here[0]].get("quote"),
            "override": honoured,
        }
    if kept:
        return {
            "decision": PARTIAL,
            "tool": tool_id,
            "reason": ("part of this tool's output is a class this program rejects, so "
                       "that part is suppressed and the rest is reported"),
            "classes": classes,
            "suppressed": rejected_here,
            "quote": rejected[rejected_here[0]].get("quote"),
            "override": honoured,
        }
    return {
        "decision": FILTERED,
        "tool": tool_id,
        "reason": ("every class this tool produces is one this program rejects: %s"
                   % ", ".join(sorted(rejected_here))),
        "classes": classes,
        "suppressed": rejected_here,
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
