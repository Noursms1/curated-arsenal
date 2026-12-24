# -*- coding: utf-8 -*-
"""One vocabulary of named reasons, shared by the run, the verdict and admissibility.

A refusal is a recorded outcome, not an absence. An absence cannot be checked,
counted, or argued with; a reason can. So every place this model says "no" it
says which no, from this table, and the table is closed: a record that carries a
reason this file does not name is a bug, not a new kind of refusal.

The sentences are written for the researcher who reads them. Each one names the
fact, not the feeling: the policy says nothing, the target is not in scope, the
class is excluded. None of them says the finding is false, because a refusal is
never evidence about the target.
"""

from __future__ import annotations

from typing import Optional

REASONS = {
    # scope
    "out_of_scope": "the target is not an entry in the program's scope",
    "scope_unverified": "the scope entry came from the caller, not from the program's own list",
    "scope_unknown": "no scope is stored for this program, so nothing could be matched",
    # the class of finding
    "class_ineligible": "the program's policy excludes this class of finding",
    "class_unknown": "the class is not in the library, so its acceptance cannot be read",
    # automation and the method
    "automation_not_stated": "the policy says nothing about automated testing, and silence is not a permission",
    "automation_forbidden": "the policy forbids automated testing",
    "automation_needs_validation": "the policy allows automated testing only after the program validates it",
    "effect_not_read_only": "the reproduction would change the target, and this loop only reads",
    "request_not_single": "the reproduction asks for more than one request",
    # identification
    "identification_unmet": "the program requires an identification header this run could not send",
    # rate
    "rate_ceiling_unknown": "no rate ceiling is recorded for this program",
    # the run itself
    "target_not_declared": "the reproduction names no target",
    "request_failed": "the request did not complete",
    "no_run": "no run has been recorded for this claim",
    "run_refused": "the run was refused before it sent anything",
    "run_failed": "the run did not finish",
    "observation_absent": "the run completed and the effect was not observed",
    "control_absent": "this class cannot be supported without a control, and none was run",
    "control_matched": "the control matched too, so the observation does not distinguish the finding",
    "control_refused": "the control run was refused, so there is nothing to compare against",
    "observation_not_of_this_class": "the matcher cannot evidence the class it is claimed under",
    "policy_changed": "the policy moved between the draft pin and the submission pin",
    "evidence_missing": "the evidence set this verdict judged is not the one it was given",
}

NAMES = tuple(sorted(REASONS))


def known(reason: Optional[str]) -> bool:
    return reason in REASONS


def sentence(reason: Optional[str]) -> str:
    if not known(reason):
        return "no named reason"
    return REASONS[reason]


def named(reason: Optional[str]) -> str:
    """``reason`` and its sentence, in one line a record can carry."""
    if not known(reason):
        return "no named reason"
    return "%s: %s" % (reason, REASONS[reason])
