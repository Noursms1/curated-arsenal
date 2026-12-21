# -*- coding: utf-8 -*-
"""The hunt as a loop, not a list.

A run asks a question about a target ("is the stored-input path writing back what
it is given?"), and keeps asking it from a different angle until it gets a verdict
or runs out of angles. Three-valued, always:

  vulnerable         an attempt produced a finding with a wire pair
  clean              an attempt produced a finding-free answer from a check that
                     was proven capable, and nothing is left unknown. An attempt
                     that sent no request is not unknown about the target - it
                     never asked it anything - so it is listed as superseded
                     rather than keeping the question open
  cannot_determine   everything else - including a refusal, a block, a check with
                     no control, and running out of angles

"cannot determine" is never rounded to clean. That rounding is the defect that
produced the worst bugs in this catalogue: a bare `except: pass` returning an
empty list reads as "nothing found", and a check with no control reads as "the
target is clean".

The loop cannot manufacture a finding on a clean target: a question closes as
clean on the first proven, finding-free answer, and the tool list is finite. The
failure mode it is built against is a loop that keeps going because a finding
would be nice.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Callable, Dict, List, Optional

from engine import proof as proof_stage

VULNERABLE = "vulnerable"
CLEAN = "clean"
CANNOT_DETERMINE = "cannot_determine"

CASE_VERSION = 1

# What kind of surface an attempt asked. A parameter the application itself
# publishes is one claim; a parameter (or a path) we assembled to have something
# to send is another, and a clean on the second must never read as a clean on the
# first. `None` marks an attempt recorded before the field existed.
APPLICATION = "application"
MANUFACTURED = "manufactured"
SURFACES = (APPLICATION, MANUFACTURED)


class CaseFile:
    """What was tried against one target, what it said, and what is still unknown.

    This is a case file, not a run log: it is loaded before a pass and saved
    after it, so a second pass starts from what the first one established
    instead of repeating it.
    """

    def __init__(self, path: str, target: str, program: Optional[str] = None) -> None:
        self.path = path
        self.data = self._load()
        self.data.setdefault("version", CASE_VERSION)
        self.data.setdefault("target", target)
        if program:
            self.data.setdefault("program", program)
        self.data.setdefault("questions", {})

    def _load(self) -> Dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            return loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            return {}

    def save(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    # -- questions ---------------------------------------------------------
    def question(self, name: str) -> Dict[str, Any]:
        return self.data["questions"].setdefault(
            name, {"name": name, "attempts": [], "verdict": CANNOT_DETERMINE,
                   "unknown": ["nothing has been tried yet"]})

    def tried(self, name: str) -> List[Dict[str, str]]:
        """What was already attempted, as (tool, angle, target) triples.

        Keyed on all three, not on the tool alone: the same tool asked a different
        question - a parameterised URL after a bare one had nothing to test - is a
        new attempt, and skipping it would leave the question closed on a failure.
        The target is part of the key for the same reason: the first pass against a
        bare host recorded `no query parameters to test`, and that refusal says
        nothing about the same tool asked a URL that carries one.
        """
        return [{"tool": a.get("tool"), "angle": a.get("angle"),
                 "target": a.get("target") or self.data.get("target")}
                for a in self.question(name).get("attempts") or []
                if not a.get("superseded")]

    def record(self, name: str, *, tool: str, angle: str, outcome: str,
               pair: bool, detail: str, target: Optional[str] = None,
               requests_sent: Optional[int] = None, proof: Optional[str] = None,
               kind: Optional[str] = None, surface: Optional[str] = None) -> None:
        entry = self.question(name)
        entry["attempts"].append({
            "tool": tool,
            "angle": angle,
            "outcome": outcome,
            "pair": bool(pair),
            "requests_sent": requests_sent,
            "kind": kind or None,
            # application parameter or a probe we manufactured: a clean on one is
            # not a clean on the other.
            "surface": surface if surface in SURFACES else None,
            # A vulnerable attempt is a *candidate*: detection is proven, the
            # effect is not. `proof` says which of the two the finding stands on.
            "proof": proof,
            "detail": detail,
            "target": target or self.data.get("target"),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
        self._settle(name)

    def supersede(self, name: str, *, tool: str, angle: str, target: str,
                  reason: str) -> int:
        """Correct an attempt whose verdict the evidence underneath it does not support.

        A tool can be wrong in a way that only shows up after the fact: the open-redirect
        tool called a same-host locale redirect a finding because the payload appeared in
        the Location's query string. The attempt is not deleted - the log has to show that
        it happened - it is marked superseded with the reason, its outcome drops to
        cannot_determine, and the same (tool, angle, target) becomes askable again so the
        fixed tool can answer it.
        """
        entry = self.question(name)
        changed = 0
        for attempt in entry.get("attempts") or []:
            same = (attempt.get("tool") == tool and attempt.get("angle") == angle
                    and (attempt.get("target") or self.data.get("target")) == target)
            if same and not attempt.get("superseded"):
                attempt["superseded"] = reason
                attempt["outcome"] = CANNOT_DETERMINE
                attempt["pair"] = False
                attempt["detail"] = "%s (superseded: %s)" % (attempt.get("detail"), reason)
                changed += 1
        self._settle(name)
        self.save()
        return changed

    def _settle(self, name: str) -> None:
        """Decide the verdict from the attempts, by the three-valued rule."""
        entry = self.question(name)
        # A superseded attempt is history, not evidence: it stays in the file so the log
        # can show it happened, and it plays no part in the verdict.
        attempts = [a for a in (entry.get("attempts") or []) if not a.get("superseded")]
        if any(a["outcome"] == VULNERABLE and a["pair"] for a in attempts):
            entry["verdict"] = VULNERABLE
            entry["unknown"] = []
            entry["surface"] = next(a.get("surface") for a in attempts
                                    if a["outcome"] == VULNERABLE and a["pair"])
            return
        unresolved = [a for a in attempts if a["outcome"] == CANNOT_DETERMINE]
        # A clean attempt has to have asked something. `record` trusts its caller,
        # so the gate is repeated here: a payload that made no request cannot settle
        # a question clean no matter what outcome it was filed under.
        proven_clean = [a for a in attempts
                        if a["outcome"] == CLEAN and a["pair"] and a.get("requests_sent")]
        # An attempt that made no request learned nothing about the target: the tool
        # refused the URL it was given ("no query parameters to test"), or was never
        # started. That is a fact about the angle, not an open question about the
        # target, so a proven answer from another angle closes the question - and the
        # superseded attempt is listed, not deleted, so the count cannot hide it.
        informative = [a for a in unresolved if a.get("requests_sent")]
        if proven_clean and not informative:
            entry["verdict"] = CLEAN
            entry["unknown"] = []
            entry["surface"] = proven_clean[0].get("surface")
            entry["superseded"] = ["%s (%s): %s" % (a["tool"], a["angle"], a["detail"])
                                   for a in unresolved]
            return
        entry["verdict"] = CANNOT_DETERMINE
        entry["superseded"] = []
        unknown = []
        for a in unresolved:
            unknown.append("%s (%s): %s" % (a["tool"], a["angle"], a["detail"]))
        if attempts and not proven_clean:
            unknown.append("no attempt produced a finding-free answer from a proven check")
        entry["unknown"] = unknown or ["nothing has been tried yet"]

    def verdict(self, name: str) -> str:
        return self.question(name)["verdict"]

    def report(self) -> Dict[str, Any]:
        return {
            "target": self.data.get("target"),
            "program": self.data.get("program"),
            "questions": [
                {"name": q["name"], "verdict": q["verdict"],
                 "attempts": len(q.get("attempts") or []),
                 "unknown": q.get("unknown") or [],
                 "superseded": q.get("superseded") or [],
                 "surface": q.get("surface")}
                for q in self.data["questions"].values()
            ],
        }


def _outcome_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """What one tool's answer means, in the three-valued terms."""
    findings = payload.get("findings") or []
    # A tool can say its own detection is tentative - the SQL-injection check labels a
    # boolean inference that way, and it was wrong twice in one night on pages that ignore
    # the parameter. A tentative detection is a lead: it does not close the question, and
    # the attempt is recorded as cannot_determine with the lead kept in the detail so the
    # next angle can answer it.
    tentative = [f for f in findings if str(f.get("confidence") or "").lower() == "tentative"]
    if tentative and not [f for f in findings
                          if str(f.get("confidence") or "").lower() != "tentative"]:
        first = tentative[0]
        return {"outcome": CANNOT_DETERMINE, "pair": False,
                "requests_sent": payload.get("requests_sent"),
                "kind": str(first.get("kind") or ""),
                "detail": "a tentative detection, which is a lead and not a verdict: %s"
                          % str(first.get("title") or "a tentative finding")}
    with_pair = [f for f in findings if f.get("pair")]
    sent = payload.get("requests_sent")
    if with_pair:
        first = with_pair[0]
        return {"outcome": VULNERABLE, "pair": True, "requests_sent": sent,
                "kind": str(first.get("kind") or ""),
                "detail": str(first.get("title") or "a finding with a pair")}
    status = str(payload.get("status") or "")
    diagnostics = payload.get("diagnostics") or []
    if status in ("not_checked", "error") or payload.get("error"):
        reason = payload.get("error") or (diagnostics[0].get("message")
                                          if diagnostics else "the check did not run")
        return {"outcome": CANNOT_DETERMINE, "pair": False, "requests_sent": sent,
                "detail": "the check did not run: %s" % reason}
    # A finding-free answer is only clean when the check was proven able to fire
    # and it actually made its request. Otherwise it is unknown, not clean.
    if findings and not with_pair:
        return {"outcome": CANNOT_DETERMINE, "pair": False, "requests_sent": sent,
                "detail": "%d finding(s) without a pair: nothing can be re-issued"
                          % len(findings)}
    if not payload.get("requests_sent"):
        return {"outcome": CANNOT_DETERMINE, "pair": False, "requests_sent": sent,
                "detail": "no request was recorded, so the silence proves nothing"}
    return {"outcome": CLEAN, "pair": True, "requests_sent": sent,
            "detail": "no finding, and the check ran"}


def investigate(
    *,
    target: str,
    question: str,
    angles: List[Dict[str, str]],
    case: CaseFile,
    run_one: Callable[[str, str], Dict[str, Any]],
    max_attempts: Optional[int] = None,
    surface: Optional[str] = None,
) -> Dict[str, Any]:
    """Ask one question until a verdict, or until the angles run out.

    `angles` is the ordered list of genuinely different ways to ask it:
    {"tool": <id>, "angle": <what is different about this request>}. A tool
    already tried for this question is skipped, which is what makes a second
    pass cheap and a repeat impossible.
    """
    already = {(a.get("tool"), a.get("angle"), a.get("target"))
               for a in case.tried(question)}
    tried = 0
    for item in angles:
        tool, angle = item["tool"], item.get("angle") or ""
        if (tool, angle, target) in already:
            continue
        if max_attempts is not None and tried >= max_attempts:
            break
        tried += 1
        try:
            payload = run_one(tool, angle)
        except Exception as exc:  # a tool that cannot be run is an unknown, not a clean
            case.record(question, tool=tool, angle=angle, outcome=CANNOT_DETERMINE,
                        pair=False, detail="the run raised: %s" % exc, target=target,
                        surface=surface)
        else:
            meaning = _outcome_from_payload(payload)
            if meaning.get("outcome") == VULNERABLE:
                judged = proof_stage.judge(kind=meaning.get("kind") or "", pair=meaning.get("pair"))
                meaning["proof"] = judged["state"]
            case.record(question, tool=tool, angle=angle, target=target,
                        surface=surface, **meaning)
        case.save()
        if case.verdict(question) in (VULNERABLE, CLEAN):
            break
    case.save()
    return case.report()
