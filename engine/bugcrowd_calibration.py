# -*- coding: utf-8 -*-
"""The calibration counter: three invalid submissions on a program, and then a review.

The published number is ten consecutive invalid reports before an account is reviewed,
and that number is a penalty threshold, not a budget to spend. So the limit this module
enforces is three, and the three are not three per run: the count belongs to the program
and it does not reset when a new run starts. A cap that resets is a formal cap.

What enters the counter is the submission that was not confirmed and the one returned
invalid. A correct finding does not enter it, and neither does an accepted one: the
counter counts the researcher's calibration being wrong, not the researcher's work. An
accepted outcome is recorded anyway, because a reader of the ledger should be able to see
that a report was submitted and came back clean, and because a count that only ever grows
with no visible reason is a count nobody can check.

What clears it is a documented review: a named person, a note that says what changed, and
the submission ids that were reviewed. The review is appended rather than the ledger being
emptied, so "the count went back to zero" is a fact with a name and a date against it, not
a deletion. Anything before the last review stops counting; anything after it counts.

Nothing here submits anything and nothing here decides whether a report is valid. It
records an outcome a person reported, and it refuses the next run that would cross the
limit - naming the review it needs, because a refusal that does not say what to do next is
an outage with a policy's name on it.
"""
from __future__ import annotations

import datetime
import json
import os
import tempfile
from typing import Any, Dict, Iterable, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The limit is the number from the chat, and it is deliberately below the published
# threshold: ten invalid reports is where the platform starts reviewing an account, so
# three is where the researcher stops and looks at their own calibration instead.
LIMIT = 3
LIMIT_NOTE = ("the published threshold is ten consecutive invalid reports, which is a penalty "
              "threshold and not a budget; three is where this build stops the work and asks "
              "for a review, because the first invalid is information, the second is a pattern, "
              "and the third is a signal that the calibration is wrong")

COUNTED = ("unconfirmed", "invalid")
NOT_COUNTED = ("accepted", "valid")

REASON_REVIEW_REQUIRED = "bugcrowd_calibration_review_required"
REASON_OUTCOME_UNKNOWN = "bugcrowd_calibration_outcome_unknown"
REASON_REVIEW_UNREADABLE = "bugcrowd_calibration_review_unreadable"
REASON_PROGRAM_REQUIRED = "bugcrowd_calibration_program_required"

STATE_DIR_ENV = "ARSENAL_CALIBRATION_DIR"
DEFAULT_STATE_DIR = os.path.join(BASE_DIR, "data", "calibration")


def state_dir(directory: Optional[str] = None) -> str:
    if directory:
        return os.path.abspath(directory)
    configured = os.environ.get(STATE_DIR_ENV)
    if configured:
        return os.path.abspath(configured)
    return DEFAULT_STATE_DIR


def ledger_path(program: str, directory: Optional[str] = None) -> str:
    name = str(program or "").strip()
    if not name or "/" in name or ".." in name.split("/"):
        raise ValueError("%r is not a program handle" % (program,))
    return os.path.join(state_dir(directory), "%s.json" % name)


def load(program: str, directory: Optional[str] = None) -> Dict[str, Any]:
    """The ledger for one program: entries and reviews, oldest first."""
    path = ledger_path(program, directory)
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError:
        document = {}
    except (OSError, ValueError) as exc:
        raise ValueError("the calibration ledger for %s could not be read: %s" % (program, exc))
    if not isinstance(document, dict):
        raise ValueError("the calibration ledger for %s is not an object" % program)
    entries = document.get("entries")
    reviews = document.get("reviews")
    return {
        "version": 1,
        "program": str(program),
        "entries": [item for item in (entries or []) if isinstance(item, dict)],
        "reviews": [item for item in (reviews or []) if isinstance(item, dict)],
    }


def _write(ledger: Dict[str, Any], directory: Optional[str] = None) -> str:
    path = ledger_path(ledger["program"], directory)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False,
                                         dir=os.path.dirname(path), prefix=".calibration-",
                                         suffix=".json")
    try:
        json.dump(ledger, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.close()
        os.replace(handle.name, path)
    except BaseException:
        handle.close()
        if os.path.exists(handle.name):
            os.remove(handle.name)
        raise
    return path


def _stamp(at: Optional[str] = None) -> str:
    if at:
        return str(at)
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _counted_after_review(ledger: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The entries that still count: everything recorded after the most recent review."""
    reviews = ledger.get("reviews") or []
    cutoff = str((reviews[-1] or {}).get("reviewed_at") or "") if reviews else ""
    counted = []
    for entry in ledger.get("entries") or []:
        if entry.get("outcome") not in COUNTED:
            continue
        if cutoff and str(entry.get("recorded_at") or "") <= cutoff:
            continue
        counted.append(entry)
    return counted


def counter(program: str, directory: Optional[str] = None) -> Dict[str, Any]:
    """The count against the limit, with the rows that make it up.

    Every field a reader needs to check the number is here: the entries that count, the
    entries that do not and why, the last review, and the limit with the note that says
    where it comes from. A number without its rows is the defect this record exists to
    avoid.
    """
    ledger = load(program, directory)
    counted = _counted_after_review(ledger)
    not_counted = [entry for entry in ledger["entries"] if entry.get("outcome") not in COUNTED]
    reviews = ledger.get("reviews") or []
    return {
        "program": ledger["program"],
        "limit": LIMIT,
        "limit_note": LIMIT_NOTE,
        "count": len(counted),
        "remaining": max(0, LIMIT - len(counted)),
        "entries": counted,
        "not_counted": not_counted,
        "counts_by_outcome": {
            outcome: sum(1 for entry in counted if entry.get("outcome") == outcome)
            for outcome in COUNTED
        },
        "reviews": reviews,
        "last_review": reviews[-1] if reviews else None,
        "resets_per_run": False,
        "state": ("review_required" if len(counted) >= LIMIT else "open"),
    }


def record_outcome(program: str, outcome: str, submission_id: str, *,
                   finding_id: Optional[str] = None, run_id: Optional[str] = None,
                   note: Optional[str] = None, at: Optional[str] = None,
                   directory: Optional[str] = None) -> Dict[str, Any]:
    """Record what happened to one submission, and return the counter after it.

    `unconfirmed` and `invalid` enter the counter. `accepted` and `valid` are recorded and
    do not enter it, because a correct finding is not evidence that the calibration is
    wrong. Any other word is refused rather than guessed at: an outcome the ledger cannot
    classify would be a count that silently grows or silently does not.
    """
    outcome = str(outcome or "").strip().lower()
    if outcome not in COUNTED and outcome not in NOT_COUNTED:
        raise ValueError("%s: %s is not one of %s. A correct finding does not enter the counter, "
                         "and a word this build cannot classify would make the count unreadable"
                         % (REASON_OUTCOME_UNKNOWN, outcome or "(empty)",
                            ", ".join(COUNTED + NOT_COUNTED)))
    if not str(submission_id or "").strip():
        raise ValueError("a submission id is required: an entry that cannot name the submission "
                         "it is about is a number with no row behind it")
    ledger = load(program, directory)
    ledger["entries"].append({
        "submission_id": str(submission_id).strip(),
        "finding_id": (str(finding_id).strip() if finding_id else None),
        "run_id": (str(run_id).strip() if run_id else None),
        "outcome": outcome,
        "counts": outcome in COUNTED,
        "note": (str(note).strip() if note else None),
        "recorded_at": _stamp(at),
    })
    _write(ledger, directory)
    return counter(program, directory)


def record_review(program: str, reviewer: str, note: str, evidence: Iterable[str], *,
                  at: Optional[str] = None, directory: Optional[str] = None) -> Dict[str, Any]:
    """Record the documented review that clears the count.

    A review is a person, what they concluded, and which submissions they looked at. The
    three are required because a reset with no name against it is indistinguishable from
    the counter being edited, and the point of the counter is that it cannot be.
    """
    problems = []
    if not str(reviewer or "").strip():
        problems.append("no reviewer: a review is signed by the person who did it")
    if not str(note or "").strip():
        problems.append("no note: the review has to say what it concluded about the calibration")
    reviewed = [str(item).strip() for item in (evidence or []) if str(item or "").strip()]
    if not reviewed:
        problems.append("no submission ids: the review has to name what it looked at")
    if problems:
        raise ValueError("%s: %s" % (REASON_REVIEW_UNREADABLE, "; ".join(problems)))
    ledger = load(program, directory)
    ledger["reviews"].append({
        "reviewed_by": str(reviewer).strip(),
        "note": str(note).strip(),
        "submissions": reviewed,
        "reviewed_at": _stamp(at),
        "count_before": len(_counted_after_review(ledger)),
    })
    _write(ledger, directory)
    return counter(program, directory)


def run_verdict(submissions: Any, attestation: Optional[Dict[str, Any]] = None, *,
                program: Optional[str] = None, directory: Optional[str] = None,
                config: Optional[Dict[str, Any]] = None,
                conduct: Any = None) -> Dict[str, Any]:
    """Whether this run may carry these submissions, per-run shape and program count together.

    The per-run check comes first, because a batch with no attestation is refused whatever
    the counter says. The counter check comes second, and it is the one that does not reset:
    a run that would take the program past the limit stops and names the review it needs.
    """
    from engine import bugcrowd_conduct

    volume = bugcrowd_conduct.volume_verdict(submissions, attestation, config=config)
    result = dict(volume)
    result["run_cap"] = volume.get("cap")
    if volume.get("status") != bugcrowd_conduct.ALLOWED:
        result["calibration"] = (counter(program, directory) if program else None)
        return result
    if not program:
        # Without a program there is no counter to consult, and a per-run cap that resets
        # is the formal cap this record exists to replace. Say so rather than allow.
        result.update(
            status=bugcrowd_conduct.BLOCKED,
            reason=REASON_PROGRAM_REQUIRED,
            message=("this batch is within the per-run cap, but no program was named, so the "
                     "count that does not reset cannot be read. The cap is on the program, not "
                     "on the run: name the program handle and the check runs against its ledger"),
            calibration=None,
        )
        return result
    state = counter(program, directory)
    result["calibration"] = state
    pending = len([item for item in (submissions or []) if isinstance(item, dict)])
    if state["count"] + pending > state["limit"]:
        result.update(
            status=bugcrowd_conduct.BLOCKED,
            reason=REASON_REVIEW_REQUIRED,
            message=("this run would take program %s from %d to %d against a limit of %d. The "
                     "limit is on the program and it does not reset when a run starts, so the "
                     "work stops here and needs a documented review before the next submission: "
                     "a named person, a note saying what the calibration got wrong, and the "
                     "submission ids that were reviewed, recorded with record_review(). The "
                     "limit is %d because %s"
                     % (program, state["count"], state["count"] + pending, state["limit"],
                        state["limit"], LIMIT_NOTE)),
        )
        return result
    result["message"] = ("%d report(s) within the per-run cap of %d, and program %s stands at "
                         "%d of %d after this run"
                         % (pending, volume.get("cap"), program, state["count"] + pending,
                            state["limit"]))
    return result
