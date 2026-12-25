# -*- coding: utf-8 -*-
"""The other two records: the approval, and what actually happened.

`engine.run_plan` holds the plan. This module holds the two records that make it
evidence, and keeps them apart from it:

* **the approval** names the plan's hash, who approved it, when, the words they used,
  and whether it is good for one run or is a template. It is a separate file, so
  approving a plan cannot change the plan: an approval stored inside the hash it
  approves would change the thing approved every time someone approved it.
* **the actual** is the execution record: what ran, what stopped, what was written, the
  hash of each output, and every place the run departed from the plan.

Nothing here rewrites a record. A plan directory holds `plan.json`, `approval.json` and
one `actual.json` per run; the only record that is written after the run is the actual,
and it is written once, before anything is published. A publication that has no actual
record cannot happen, because the record is written first and the file is moved into
place after.

**The guard runs twice.** `authorise()` runs before any work: it recomputes the plan's
hash, compares it with the approval, checks the approval has not been used and has not
expired, and refuses on any of those. `compare()` runs after the work and before the
write: code hashes, fixture hashes, the commit, the sample accounting, the request
count, the network attempts, the secret scan. A deviation is not a warning; it decides
which of the three states the run ends in, and a state that is not `completed` never
publishes.

**The three states carry transitions, not just names.** He was specific about this, and
it is the part that is easy to get wrong:

* `blocked_missing_input` - the input has not arrived. It resumes when it arrives. If
  its arrival changes any hash the plan carries, it is a new plan and a new approval,
  not a resume of this one.
* `paused_needs_decision` - a person has to decide something (a scope or request-count
  deviation, a fixture nobody scheduled). The decision is recorded against this run,
  and it never becomes implicit approval of a different plan.
* `failed_guard` - terminal for this run. The fix is a new run, never a resume that
  erases the failure.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import uuid
from typing import Any, Callable, Dict, List, Optional, Sequence

from engine import run_plan

COMPLETED = "completed"
PAUSED_NEEDS_DECISION = "paused_needs_decision"
BLOCKED_MISSING_INPUT = "blocked_missing_input"
FAILED_GUARD = "failed_guard"

STATES = (COMPLETED, PAUSED_NEEDS_DECISION, BLOCKED_MISSING_INPUT, FAILED_GUARD)

# The states a resumed run continues on the same attempt. Every other state that is not
# `completed` ends the attempt, and the rule is written that way round on purpose: a state
# added later closes its attempt by default, instead of leaving it `measuring` because
# nobody remembered to add it to a list of terminals.
RESUMABLE = (BLOCKED_MISSING_INPUT, PAUSED_NEEDS_DECISION)

# The sample state that means "measured nothing": the tool crashed, timed out, could not be
# started, or produced no report. It is the benchmark's own name for it, repeated here
# because this module decides what it costs a run, and it decides it on the state the record
# carries rather than on a sentence about the failure.
INCOMPLETE_STATE = "test run failure"

# What a reader does next, per state. A state without a resume step is a run that has
# quietly stopped being anyone's responsibility.
RESUME = {
    COMPLETED: "nothing: the run finished and published",
    BLOCKED_MISSING_INPUT: "supply the missing input and resume this run. If its arrival "
                           "changes any hash the plan carries, this is a new plan and a new "
                           "approval, not a resume",
    PAUSED_NEEDS_DECISION: "a person records the decision against this run; the decision is "
                           "never approval of a different plan",
    FAILED_GUARD: "terminal for this run: the fix is a new run with a new plan, never a resume "
                  "that erases the failure",
}

APPROVAL_SCOPES = ("one_run", "template")


class EvidenceError(run_plan.PlanError):
    """A run that may not proceed, or may not publish, and why."""


def _stamp(now: Optional[str] = None) -> str:
    return now or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id() -> str:
    """A name for one execution. Two runs of one plan are two records, never one."""
    return "run-%s" % uuid.uuid4().hex[:12]

def scan_for_secrets(text: str) -> List[str]:
    """Credential-shaped strings in output that is about to be published.

    The prefixes are returned, never the values: a finding that quotes the secret is the
    secret, published. Nothing here redacts either - a redaction that runs after
    publication is the same leak with a cleaner log.
    """
    return [prefix for prefix in run_plan.SECRET_PREFIXES if prefix in (text or "")]


def _refusals(sample: Dict[str, Any], cause: Optional[str] = None) -> List[Dict[str, Any]]:
    """The connections this sample's own guard refused, optionally of one cause.

    Read from the guard's record of the attempt - its verdict, its cause and its words -
    and never from the sample's own reason or from a flag a writer could set. A sample
    whose tool says "refused" is a tool making a claim; this is the party that decided.
    """
    entries = sample.get("refusals")
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries
            if isinstance(entry, dict) and (cause is None or entry.get("cause") == cause)]


def network_attempts(samples: Sequence[Dict[str, Any]]) -> int:
    """Refused connections where something tried to reach a host the plan never named.

    Counted from the guard's own entries, per attempt. This is the stop: the attempt left the
    scope it was given, and a decision taken afterwards does not make it authorised.
    """
    from . import net_guard

    return sum(len(_refusals(sample, net_guard.OUTSIDE_APPROVED_SCOPE)) for sample in samples)


def undeclared_targets(samples: Sequence[Dict[str, Any]]) -> int:
    """Refused connections where the plan's own declared target was not in its own scope.

    The plan contradicts itself here, and a person can say which side is right: this is the
    pause. Counted from the same guard entries, by the cause the guard wrote.
    """
    from . import net_guard

    return sum(len(_refusals(sample, net_guard.UNDECLARED_TARGET)) for sample in samples)


def records_dir(plan_sha256: str, directory: Optional[str] = None,
                root: Optional[str] = None) -> str:
    """Where this plan's records live: in the tree beside the report, or where asked.

    A run whose root is the repository writes its record into `docs/runs/<plan>/`, which is
    the path the plan permits, so the permission and the write are the same string. A run
    staged elsewhere keeps its records there instead, which is what a test does.
    """
    if directory:
        return run_plan.directory_for(plan_sha256, directory)
    return os.path.join(os.path.abspath(root or run_plan.ROOT), "docs", "runs", plan_sha256)


def _hash(document: Dict[str, Any], field: str) -> str:
    body = {key: value for key, value in document.items() if key != field}
    return hashlib.sha256(run_plan.canonical(body).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# The approval
# --------------------------------------------------------------------------
def approve(plan: Dict[str, Any], approved_by: str, words: str = "",
            scope: str = "one_run", expires_at: Optional[str] = None,
            at: Optional[str] = None, directory: Optional[str] = None,
            root: Optional[str] = None) -> Dict[str, Any]:
    """Record a decision a person made. This records one; it never makes one.

    Called after someone said yes, with their words, so a later reader can see who
    decided and what they were told. The record points at the plan's hash and nothing
    else about the plan, so the two cannot disagree about what was approved.
    """
    run_plan.validate(plan)
    if not str(approved_by or "").strip():
        raise EvidenceError("approver_required",
                            "an approval names the person who gave it; an anonymous approval is "
                            "an inference, and an inference is not evidence")
    if scope not in APPROVAL_SCOPES:
        raise EvidenceError("approval_scope", "an approval is good for one run or is a "
                                              "template; %r is neither" % (scope,))
    if scope == "template" and not expires_at:
        raise EvidenceError("template_expiry", "a template approval has to say when it stops "
                                               "being an approval; give it an expires_at")
    # The manifest the plan binds is stored beside it before anything is approved: an approval
    # that names a plan whose subject cannot be found is an approval of a hash and not of a
    # measurement. This refuses when the tree no longer hashes to what the plan bound.
    run_plan.ensure_instrument(plan, directory=directory, root=root)
    target = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory, root),
                          "approval.json")
    if os.path.isfile(target):
        raise EvidenceError("approval_not_immutable",
                            "%s already holds an approval for this plan. An approval is a record "
                            "of a decision; a second one is a new decision and needs its own "
                            "plan" % target)
    record = {
        "plan_sha256": plan["plan_sha256"],
        "approved_by": str(approved_by).strip(),
        "approved_at": _stamp(at),
        "words": str(words or "").strip(),
        "scope": scope,
        "expires_at": expires_at,
    }
    record["approval_sha256"] = _hash(record, "approval_sha256")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return record


def load_approval(plan_sha256: str, directory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    path = os.path.join(run_plan.directory_for(plan_sha256, directory), "approval.json")
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def actuals(plan_sha256: str, directory: Optional[str] = None,
            root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every execution record for a plan, oldest first. A re-run is a new record.

    Read from the tree by default: the record is published evidence, and a reader gets it
    from the commit rather than from the machine that ran it.
    """
    root = records_dir(plan_sha256, directory, root)
    found = []
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        if not name.startswith("actual-") or not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(root, name), encoding="utf-8") as handle:
                found.append(json.load(handle))
        except (OSError, ValueError):
            continue
    return found


def _reserve(plan: Dict[str, Any], approval: Dict[str, Any],
             directory: Optional[str] = None) -> Optional[str]:
    """Claim a one-run approval before the run, atomically.

    Two processes that both read "no execution record yet" would both pass, and the
    approval would be spent twice. The claim is a file created with O_EXCL, so exactly one
    of them creates it; the other is refused. The claim is removed when the execution
    record is written, and the record is what shows the approval was spent. A process that
    dies between the two leaves the claim behind, and the next attempt says so instead of
    reusing the approval: a stale claim is a human's to remove, not a race to win.
    """
    target = claim_path(plan, approval, directory)
    if target is None:
        return None
    os.makedirs(os.path.dirname(target), exist_ok=True)
    try:
        handle = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise EvidenceError(
            "approval_in_use",
            "the one-run approval %s is claimed by a run that has not written its record yet "
            "(%s). One approval is one run: wait for that run, or remove the claim if its "
            "process is gone" % (str(approval.get("approval_sha256"))[:12], target))
    with os.fdopen(handle, "w", encoding="utf-8") as writer:
        writer.write(_stamp() + "\n")
    return target


# --------------------------------------------------------------------------
# The attempts ledger: an approval is spent when a measurement starts
# --------------------------------------------------------------------------
# An approval is good for one measurement, and it is spent at the start of that measurement
# rather than at the publication. The reason is the one the owner gave: if a claim could be
# handed back and the approval used again, a measurement could be repeated until a result
# looked good and only the last one published. So every attempt leaves a record - its start,
# its end, and why it ended - and an approval that has an attempt against it is spent,
# whether that attempt published, refused or was cancelled.
# The transition from approved to measuring is the moment the approval is spent: it is atomic,
# it happens once, and it happens before the first sample or tool invocation. From `measuring`
# an attempt ends `published`, `refused`, `blocked` or `cancelled`. Consumption and publication
# are two different permissions: an attempt that measured can be published again after a
# publication failure, and cannot be measured again at all.
ATTEMPT_STATES = ("measuring", "published", "refused", "blocked", "cancelled")

# The refusals that belong to the publication step rather than to the measurement. A run that
# measured correctly and could not publish has an attempt that is still measured, so the
# publication can be retried without measuring again.
PUBLICATION_ONLY_CODES = frozenset({
    "plan_copy_changed", "fixture_files_left", "nothing_to_publish", "not_published",
    "approval_released", "approval_used", "approval_scope", "approval_expired",
    "mandate_edited", "attempt_unrecorded", "attempt_state", "actual_not_immutable",
})


def attempts_dir(plan_sha256: str, directory: Optional[str] = None) -> str:
    return os.path.join(run_plan.directory_for(plan_sha256, directory), "attempts")


def attempts(plan_sha256: str, directory: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every attempt this plan has made, oldest first, from the records themselves."""
    folder = attempts_dir(plan_sha256, directory)
    found: List[Dict[str, Any]] = []
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                entry = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(entry, dict):
            found.append(entry)
    return found


def attempt_for(approval_sha256: Optional[str], plan_sha256: str,
                directory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The attempt that spent this approval, or None when it is unspent."""
    for entry in attempts(plan_sha256, directory):
        if str(entry.get("approval_sha256") or "") == str(approval_sha256 or ""):
            return entry
    return None


def _write_attempt(attempt: Dict[str, Any], directory: Optional[str] = None) -> str:
    folder = attempts_dir(attempt["plan_sha256"], directory)
    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, "%s.json" % attempt["attempt_id"])
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(attempt, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return target


def begin_attempt(plan: Dict[str, Any], mandate: Dict[str, Any],
                  directory: Optional[str] = None) -> Dict[str, Any]:
    """Record the start of a measurement. This is where the approval is spent.

    Called by `authorise()` once everything the plan claims has been checked, so a run
    refused before the measurement consumes nothing and a run that starts consumes the
    approval whatever happens next.
    """
    approval = (mandate or {}).get("approval") or {}
    approval_sha256 = approval.get("approval_sha256")
    spent = attempt_for(approval_sha256, plan["plan_sha256"], directory)
    if spent and approval.get("scope") == "one_run":
        raise EvidenceError(
            "approval_used",
            "this approval was good for one measurement and attempt %s started at %s and ended "
            "%s%s. A second measurement is a second decision: approve again, against the same "
            "plan" % (spent.get("attempt_id"), spent.get("started_at"),
                      spent.get("state"),
                      (" (%s)" % spent["reason"]) if spent.get("reason") else ""))
    attempt = {
        "attempt_id": "attempt-" + uuid.uuid4().hex[:16],
        "plan_sha256": plan["plan_sha256"],
        "approval_sha256": approval_sha256,
        "approval_scope": approval.get("scope"),
        "started_at": _stamp(),
        "finished_at": None,
        "pid": os.getpid(),
        "state": "measuring",
        "reason": None,
        "publication_failures": [],
        "claim": (mandate or {}).get("reservation"),
        "released_by": None,
        "released_at": None,
    }
    _write_attempt(attempt, directory)
    return attempt


def finish_attempt(attempt: Optional[Dict[str, Any]], outcome: str, reason: Optional[str] = None,
                   directory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Record how an attempt ended, published or not. Idempotent on the published state."""
    if not attempt:
        return None
    if outcome not in ATTEMPT_STATES:
        raise EvidenceError("attempt_state",
                            "%r is not one of %s" % (outcome, ", ".join(ATTEMPT_STATES)))
    updated = dict(attempt)
    updated["state"] = outcome
    updated["finished_at"] = _stamp()
    updated["reason"] = reason
    _write_attempt(updated, directory)
    return updated


def record_publication_failure(attempt, code, detail, directory=None, run_state=None):
    """Record a publication that did not happen, and leave the attempt measured.

    Publication is a separate permission from measurement. A run that measured and could not
    publish may publish again on the same attempt; it may not measure again. The failure is
    kept, so a second attempt to publish is a reader's fact and not a silence.

    `run_state` is the state of the run that could not publish, kept on the failure so a
    reader can tell a blocked run waiting for an input from a run that failed a guard
    without looking up a code table: both can carry `not_published` here, and they are not
    the same fact.
    """
    if not attempt:
        return None
    # Two cases, and they are different facts. An attempt that is still open measured and
    # could not publish: the failure goes on it and its state does not change, because
    # publishing again is allowed and measuring again is not. An attempt that has already
    # ended cannot fail to publish at all - a run that stopped cannot retry its publication,
    # and the stop condition is already the record of why nothing was published - so writing
    # anything back onto it would either erase the ending or claim a failure that never
    # happened. The record on disk decides which case this is, not the copy the caller holds,
    # which may predate the attempt being finished.
    current = attempt_for(attempt.get("approval_sha256"), attempt.get("plan_sha256"), directory)
    if current is None:
        current = attempt
    if current.get("state") != "measuring":
        return current
    updated = dict(current)
    failures = list(updated.get("publication_failures") or [])
    failures.append({"code": code, "detail": detail, "at": _stamp(),
                     "run_state": run_state})
    updated["publication_failures"] = failures
    _write_attempt(updated, directory)
    return updated


def mandate_sha256(approval_sha256: Optional[str], plan_sha256: Optional[str],
                   reservation: Optional[str], attempt_id: Optional[str]) -> str:
    """The mandate as one hash: the approval, the plan, the claim and the attempt.

    A mandate is not an object passed between two functions that happen to trust each other.
    It is these four facts, and the hash is what a later step checks, so a mandate that was
    edited, or belongs to another plan, or names a claim that was given back, is refused
    rather than believed.
    """
    return hashlib.sha256(run_plan.canonical({
        "approval_sha256": str(approval_sha256 or ""),
        "plan_sha256": str(plan_sha256 or ""),
        "reservation": str(reservation or ""),
        "attempt_id": str(attempt_id or ""),
    }).encode("utf-8")).hexdigest()


def verify_mandate(plan: Dict[str, Any], mandate: Dict[str, Any],
                   directory: Optional[str] = None,
                   now: Optional[str] = None) -> Dict[str, Any]:
    """Check that a mandate is still the authorisation it claims to be.

    Four refusals, each its own code: a mandate edited after it was issued, a mandate taken
    for another plan, a claim that was given back, and an attempt that is not the one this
    mandate names or that has already ended. Publication happens only on the claim that was
    taken at the start of this measurement.
    """
    mandate = mandate or {}
    approval = mandate.get("approval") or {}
    expected = mandate_sha256(approval.get("approval_sha256"), mandate.get("plan_sha256"),
                              mandate.get("reservation"), mandate.get("attempt_id"))
    if str(mandate.get("mandate_sha256") or "") != expected:
        raise EvidenceError(
            "mandate_edited",
            "the mandate does not hash to its own approval, plan, claim and attempt, so it is "
            "not the authorisation that was taken")
    if str(mandate.get("plan_sha256") or "") != str(plan.get("plan_sha256") or ""):
        raise EvidenceError(
            "approval_scope",
            "the mandate this run holds was taken for plan %s and this is plan %s"
            % (str(mandate.get("plan_sha256"))[:12], str(plan.get("plan_sha256"))[:12]))
    if approval.get("scope") == "template" and approval.get("expires_at"):
        if str(approval["expires_at"]) < _stamp(now):
            raise EvidenceError(
                "approval_expired",
                "the template approval expired at %s and it is %s"
                % (approval["expires_at"], _stamp(now)))
    attempt = attempt_for(approval.get("approval_sha256"), plan["plan_sha256"], directory)
    if attempt is None:
        raise EvidenceError(
            "attempt_unrecorded",
            "no attempt is recorded against this approval, so this mandate names a measurement "
            "the ledger never saw")
    if attempt.get("attempt_id") != mandate.get("attempt_id"):
        raise EvidenceError(
            "approval_used",
            "this approval was spent by attempt %s and this mandate names %s"
            % (attempt.get("attempt_id"), mandate.get("attempt_id")))
    if attempt.get("released_at") or attempt.get("state") == "cancelled":
        raise EvidenceError(
            "approval_released",
            "attempt %s was given back at %s (%s), so this approval is spent and the run it "
            "belonged to cannot publish. A released claim is an audited act, not a reusable "
            "approval" % (attempt.get("attempt_id"), attempt.get("released_at") or
                          attempt.get("finished_at"), attempt.get("reason")))
    if attempt.get("state") != "measuring":
        raise EvidenceError(
            "approval_used",
            "attempt %s already ended %s%s, so its claim cannot publish twice"
            % (attempt.get("attempt_id"), attempt.get("state"),
               (" (%s)" % attempt["reason"]) if attempt.get("reason") else ""))
    return attempt


OPERATOR_ENV = "ARSENAL_OPERATOR"


def operator_identity(environ: Optional[Dict[str, str]] = None) -> str:
    """The verified operator identity the release is made under.

    Read from the environment the run is started in, not from an argument: an argument is
    something anyone can write, and a release recorded against a name that was typed is not
    an audit. Empty when the deployment sets none, and then the release is refused.
    """
    source = environ if environ is not None else os.environ
    return str(source.get(OPERATOR_ENV) or "").strip()


def release(mandate: Dict[str, Any], reason: Optional[str] = None,
            directory: Optional[str] = None,
            environ: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Release the claim and the run lock for cleanup. It does not return the approval.

    The claim file is removed so a dead run does not block the directory forever, and the
    attempt record keeps who released it, when, and why. The approval stays spent and the
    attempt stays recorded: a release is cleanup, never a reset. A release without a person
    and a reason is refused, because a silent release is the back door this ledger closes.
    """
    actor = operator_identity(environ)
    if not actor:
        raise EvidenceError(
            "release_without_actor_or_reason",
            "no verified operator identity is set (%s), and a release is recorded against the "
            "identity the run is under, not against a name someone typed" % OPERATOR_ENV)
    if not str(reason or "").strip():
        raise EvidenceError(
            "release_without_actor_or_reason",
            "a release carries the reason it was made for, and the record keeps it")
    by = actor
    mandate = mandate or {}
    path = mandate.get("reservation")
    removed = []
    if path and os.path.isfile(path):
        os.remove(path)
        removed.append(path)
    attempt = (mandate.get("attempt") or None)
    if attempt is None:
        attempt = attempt_for((mandate.get("approval") or {}).get("approval_sha256"),
                              str(mandate.get("plan_sha256") or ""), directory)
    recorded = finish_attempt(attempt, "cancelled",
                              "released by %s: %s" % (str(by).strip(), str(reason).strip()),
                              directory) if attempt else None
    if recorded:
        recorded["released_by"] = str(by).strip()
        recorded["released_at"] = _stamp()
        _write_attempt(recorded, directory)
    return {"released": removed, "attempt": recorded}


LOCK_NAME = "benchmark.lock"


def lock_path(directory: Optional[str] = None) -> str:
    """Where one measurement at a time is enforced, for every plan in this directory.

    A second measurement while one is live is not a slower run, it is an uninterpretable one:
    two processes against the same fixture server, the same temp directory and the same
    machine produce failures that belong to neither. So the lock is per plan directory and
    not per plan, and a live holder refuses the second run before it measures anything.
    """
    return os.path.join(run_plan.plan_directory(directory), LOCK_NAME)


def _pid_alive(pid) -> bool:
    try:
        number = int(pid)
    except (TypeError, ValueError):
        return False
    if number <= 0:
        return False
    try:
        os.kill(number, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def acquire_run_lock(directory=None, attempt_id=None) -> str:
    """Take the measurement lock, or refuse because another measurement holds it."""
    target = lock_path(directory)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    try:
        handle = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        holder = {}
        try:
            with open(target, encoding="utf-8") as reader:
                holder = json.load(reader)
        except (OSError, ValueError):
            holder = {}
        alive = _pid_alive(holder.get("pid"))
        raise EvidenceError(
            "run_in_progress",
            "another measurement holds this directory: pid %s, attempt %s, started %s, and its "
            "process is %s. Two measurements at once produce failures that belong to neither, "
            "so this one does not start%s"
            % (holder.get("pid"), holder.get("attempt_id"), holder.get("started_at"),
               "still running" if alive else "gone",
               "" if alive else ". Release the lock with scripts/run_plan.py release, which "
                                 "records who released it and why"))
    with os.fdopen(handle, "w", encoding="utf-8") as writer:
        json.dump({"pid": os.getpid(), "attempt_id": attempt_id,
                   "started_at": _stamp()}, writer, sort_keys=True)
        writer.write("\n")
    return target


def release_run_lock(path=None, directory=None):
    """Give the measurement lock back. Called by the run that took it, in a finally."""
    target = path or lock_path(directory)
    if target and os.path.isfile(target):
        os.remove(target)
        return [target]
    return []


def claim_path(plan: Dict[str, Any], approval: Dict[str, Any],
               directory: Optional[str] = None) -> Optional[str]:
    """Where a one-run approval is claimed, or None when the approval is a template."""
    if (approval or {}).get("scope") != "one_run":
        return None
    return os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
                        "claimed-%s" % str(approval.get("approval_sha256"))[:16])


def release_claim(plan: Dict[str, Any], directory: Optional[str] = None) -> List[str]:
    """Remove a claim whose process is gone, and say which claim was removed.

    This is the recovery for a run that died between the claim and its record. It is a
    person's action, named, rather than a timeout: an approval that a dead process still
    holds is not a race to win, it is a decision to take.
    """
    approval = load_approval(plan["plan_sha256"], directory) or {}
    path = claim_path(plan, approval, directory)
    if path and os.path.isfile(path):
        os.remove(path)
        return [path]
    return []


def chain(plan: Dict[str, Any], directory: Optional[str] = None,
          root: Optional[str] = None) -> List[Dict[str, str]]:
    """Every publication this plan claims, and whether its receipt matches what is on disk.

    A process that dies between the move and the receipt leaves a report published and a
    record that says `pending`. Nothing about that state is visible from the report alone,
    so this is the check that names it: a published report with no receipt, or a receipt
    whose hash is not the file, is a finding.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    found: List[Dict[str, str]] = []
    permitted = run_plan.permitted_paths(plan)
    report = permitted[0] if permitted else ""
    for record_ in actuals(plan["plan_sha256"], directory):
        if record_.get("state") != COMPLETED:
            continue
        run_id = record_.get("run_id")
        receipt_path = os.path.join(records_dir(plan["plan_sha256"], directory, base),
                                    "receipt-%s.json" % run_id)
        if not os.path.isfile(receipt_path):
            found.append({"code": "publication_unreceipted",
                          "detail": "run %s ended completed and has no receipt: either it never "
                                    "published, or it published and the process died before the "
                                    "receipt was written" % run_id})
            continue
        try:
            with open(receipt_path, encoding="utf-8") as handle:
                receipt = json.load(handle)
        except (OSError, ValueError):
            found.append({"code": "receipt_unreadable", "detail": "%s" % receipt_path})
            continue
        if receipt.get("receipt_sha256") != _hash(receipt, "receipt_sha256"):
            found.append({"code": "receipt_edited",
                          "detail": "the receipt for run %s was edited after it was written"
                                    % run_id})
        published = str(receipt.get("destination") or os.path.join(base, str(
            receipt.get("path") or report)))
        if not os.path.isfile(published):
            found.append({"code": "published_missing",
                          "detail": "run %s has a receipt for %s and the file is not there"
                                    % (run_id, receipt.get("path"))})
        elif run_plan.file_hash(published) != receipt.get("published_sha256"):
            found.append({"code": "published_changed",
                          "detail": "%s is not the file run %s published: its hash moved after "
                                    "the receipt" % (receipt.get("path"), run_id)})
    return found


def _environment_problems(plan: Dict[str, Any]) -> List[Dict[str, str]]:
    approved = plan.get("environment") or {}
    now = run_plan.environment()
    found = []
    for key in ("python", "implementation", "platform"):
        if approved.get(key) != now.get(key):
            found.append({"code": "environment_changed",
                          "detail": "%s was %r when the plan was made and is %r now"
                                    % (key, approved.get(key), now.get(key))})
    for name, version in sorted((approved.get("packages") or {}).items()):
        if (now.get("packages") or {}).get(name) != version:
            found.append({"code": "environment_changed",
                          "detail": "package %s was %r when the plan was made and is %r now"
                                    % (name, version, (now.get("packages") or {}).get(name))})
    return found


def authorise(plan: Dict[str, Any], directory: Optional[str] = None,
              at: Optional[str] = None, root: Optional[str] = None,
              environ: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """The guard before any work: everything the plan claims, checked against now.

    The approval is the first check and not the only one. A run whose code, fixtures,
    commit, environment, network mode, write paths or secrets are not the approved ones is
    a different run, and finding that out after the work is the same mistake as finding out
    after the requests that nobody approved the plan.

    Returns a mandate: the approval, the claim that reserves it, and what it checked. The
    caller passes the mandate to `record()`, and calls `release()` if the run never started.
    """
    run_plan.validate(plan)
    base = os.path.abspath(root or run_plan.ROOT)
    digest = run_plan.plan_hash(plan)
    if digest != plan.get("plan_sha256"):
        raise EvidenceError("plan_hash_stale",
                            "the plan was edited after it was hashed: %s is not %s"
                            % (digest[:12], str(plan.get("plan_sha256"))[:12]))
    approval = load_approval(digest, directory)
    if approval is None:
        raise EvidenceError(
            "approval_missing",
            "no approval names the plan %s. A plan nobody approved is a plan, not a mandate: "
            "record the decision with `scripts/run_plan.py approve` first" % digest[:12])
    if approval.get("plan_sha256") != digest:
        raise EvidenceError(
            "approval_not_bound",
            "the approval names plan %s and this is plan %s. Changing anything in a plan - one "
            "denominator, one fixture, one write path - changes its hash, and an approval of the "
            "old plan does not approve the new one"
            % (str(approval.get("plan_sha256"))[:12], digest[:12]))
    if approval.get("approval_sha256") != _hash(approval, "approval_sha256"):
        raise EvidenceError("approval_edited",
                            "the approval record was edited after it was written")
    scope = approval.get("scope")
    now = _stamp(at)
    if scope == "template":
        if not approval.get("expires_at"):
            raise EvidenceError("template_expiry", "a template approval with no expiry is a "
                                                   "standing permission; this one has none")
        if now > str(approval["expires_at"]):
            raise EvidenceError("approval_expired",
                                "the template approval expired at %s and it is %s"
                                % (approval["expires_at"], now))
    elif scope == "one_run":
        used = actuals(digest, directory)
        if used:
            raise EvidenceError(
                "approval_used",
                "this approval was good for one run and run %s already used it. A second run is "
                "a second decision: approve again, against the same plan" % used[0].get("run_id"))
        spent = attempt_for(approval.get("approval_sha256"), digest, directory)
        if spent:
            raise EvidenceError(
                "approval_used",
                "this approval was spent when attempt %s started at %s and ended %s%s. An "
                "approval is spent at the start of a measurement, not at its publication, so a "
                "cancelled attempt still costs a decision"
                % (spent.get("attempt_id"), spent.get("started_at"), spent.get("state"),
                   (" (%s)" % spent["reason"]) if spent.get("reason") else ""))

    # The plan against the tree, before anything runs. `compare()` repeats these after the
    # work, because a change during the run is a different fact from a change before it.
    for entry in verify_code(plan, base):
        if not entry["matches"]:
            raise EvidenceError("code_changed",
                                "%s hashes to %s and the plan approved %s"
                                % (entry["path"], (entry["now"] or "nothing")[:12],
                                   str(entry["approved"])[:12]))
    for entry in verify_fixtures(plan, base):
        if entry["now"] is None:
            raise EvidenceError("input_missing",
                                "%s is not there, so the sample it belongs to cannot run"
                                % entry["path"])
        if not entry["matches"]:
            raise EvidenceError("fixture_changed",
                                "%s hashes to %s and the plan approved %s"
                                % (entry["path"], entry["now"][:12], str(entry["approved"])[:12]))
    if not run_plan.is_ancestor(base, str(plan.get("code_commit") or "")):
        raise EvidenceError("code_commit_not_in_history",
                            "the plan's code commit %s is not an ancestor of HEAD, so this tree "
                            "is not that code plus commits on top of it"
                            % str(plan.get("code_commit"))[:12])
    environment = _environment_problems(plan)
    if environment:
        raise EvidenceError("environment_changed", "; ".join(item["detail"]
                                                              for item in environment))
    network = plan.get("network") or {}
    if network.get("mode") not in run_plan.NETWORK_MODES:
        raise EvidenceError("network_mode", "the plan's network mode %r is not one of %s"
                            % (network.get("mode"), ", ".join(run_plan.NETWORK_MODES)))
    if network.get("mode") == "scoped" and not network.get("scope"):
        raise EvidenceError("scope", "a scoped run with no scope is a run with no limit")
    for path in run_plan.permitted_paths(plan):
        if not path or os.path.isabs(path) or ".." in path.split("/"):
            raise EvidenceError("write_path", "%r is not a path inside this repository"
                                % (path,))
    missing = [str(entry.get("name")) for entry in plan.get("secrets") or []
               if entry.get("required")
               and not (environ if environ is not None else os.environ).get(str(entry.get("name")))]
    if missing:
        raise EvidenceError("secret_missing",
                            "the plan names these secrets as required and they are not in the "
                            "environment: %s. The names are the plan's; the values are never in "
                            "it" % ", ".join(missing))
    instrument = verify_instrument(plan, directory=directory, root=base)
    if instrument:
        raise EvidenceError("instrument_changed",
                            "; ".join(item["detail"] for item in instrument))
    reservation = _reserve(plan, approval, directory)
    mandate = {"approval": approval, "reservation": reservation, "plan_sha256": digest,
               "checked_at": now}
    attempt = begin_attempt(plan, mandate, directory)
    mandate["attempt_id"] = attempt["attempt_id"]
    mandate["attempt"] = attempt
    mandate["mandate_sha256"] = mandate_sha256(approval.get("approval_sha256"), digest,
                                               reservation, attempt["attempt_id"])
    return mandate


# --------------------------------------------------------------------------
# The actual
# --------------------------------------------------------------------------
def verify_code(plan: Dict[str, Any], root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Each code path, its hash now, and whether it is the one that was approved."""
    base = os.path.abspath(root or run_plan.ROOT)
    checked = []
    for entry in plan.get("code") or []:
        path = os.path.join(base, str(entry.get("path")))
        now = run_plan.file_hash(path) if os.path.isfile(path) else None
        checked.append({"path": entry.get("path"), "approved": entry.get("sha256"),
                        "now": now, "matches": now == entry.get("sha256")})
    return checked


def verify_fixtures(plan: Dict[str, Any], root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Each fixture that is a file in the tree, hashed again at execution time."""
    base = os.path.abspath(root or run_plan.ROOT)
    checked = []
    for step in plan.get("steps") or []:
        identity = step.get("input") or {}
        if "inline" in identity:
            # A fixture that is the value itself, written into a temp file by the runner.
            # There is no file in the tree to hash, so it is recomputed from the control
            # the plan names, the same way the file case is re-read from the tree.
            from engine import controls

            spec = controls.CONTROLS.get(step.get("tool")) or {}
            if step.get("side") == "negative":
                # A twin can be a second inline fixture, and it is a different value from
                # the positive one by design. Recomputing the positive's content for a
                # negative sample compares the twin against the wrong string and reports a
                # changed fixture that never changed.
                twin = controls.NEGATIVE_TWINS.get(step.get("tool"))
                if isinstance(twin, dict) and "fixture" in twin:
                    spec = twin
            content = spec.get("fixture")
            now = (hashlib.sha256(content.encode("utf-8")).hexdigest()
                   if isinstance(content, str) else None)
            checked.append({"path": "inline fixture for %s" % step.get("tool"),
                            "approved": identity.get("inline"), "now": now,
                            "matches": now == identity.get("inline")})
            continue
        if "path" not in identity:
            continue
        path = os.path.join(base, str(identity["path"]))
        now = run_plan.file_hash(path) if os.path.isfile(path) else None
        checked.append({"path": identity["path"], "approved": identity.get("sha256"),
                        "now": now, "matches": now == identity.get("sha256")})
    return checked


def verify_instrument(plan: Dict[str, Any], directory: Optional[str] = None,
                      root: Optional[str] = None) -> List[Dict[str, str]]:
    """The manifest beside the plan, and the tree it describes, against the plan's hash.

    Four facts, each with its own sentence because each is a different mistake: the manifest
    is there, it is the one the plan bound, the files it names still hash to what it says,
    and every tool the plan measures with is in it. The refusal names the tool, the path and
    both hashes, so a reader does not have to recompute anything to see which one moved.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    found: List[Dict[str, str]] = []

    def deviate(detail: str) -> None:
        found.append({"code": "instrument_changed", "detail": detail})

    expected = str(plan.get("instrument_sha256") or "")
    if not expected:
        deviate("the plan carries no instrument_sha256, so it binds no subject: a tool it "
                "measures with could change and no condition would name it")
        return found
    path = os.path.join(records_dir(str(plan.get("plan_sha256") or ""), directory, base),
                        run_plan.INSTRUMENT_NAME)
    if not os.path.isfile(path):
        deviate("the manifest the plan binds is not beside it: %s is not there, so the subject "
                "cannot be checked before the work" % path)
        return found
    try:
        with open(path, encoding="utf-8") as handle:
            manifest = json.load(handle, object_pairs_hook=run_plan._no_duplicate_keys)
    except (OSError, ValueError, run_plan.PlanError) as exc:
        deviate("%s could not be read as the manifest: %s" % (path, exc))
        return found
    actual = run_plan.instrument_hash(manifest)
    if actual != expected:
        deviate("the manifest beside the plan hashes to %s and the plan binds %s: it was edited "
                "or replaced after the plan was sealed" % (actual[:12], expected[:12]))
        return found
    shape = run_plan.instrument_problems(manifest)
    if shape:
        deviate("; ".join(item["detail"] for item in shape))
        return found
    for entry in manifest["entries"]:
        full = os.path.join(base, entry["path"])
        now = run_plan.file_hash(full) if os.path.isfile(full) else None
        if now != entry["code_sha256"]:
            deviate("%s (%s) hashes to %s now and the plan bound %s: the tool's own bytes are "
                    "not the ones that were approved"
                    % (entry["id"], entry["path"], (now or "nothing")[:12],
                       entry["code_sha256"][:12]))
    for entry in manifest["dependencies"]:
        full = os.path.join(base, entry["path"])
        now = run_plan.file_hash(full) if os.path.isfile(full) else None
        if now != entry["sha256"]:
            deviate("%s is a local dependency of a measured tool and hashes to %s now and %s in "
                    "the manifest" % (entry["path"], (now or "nothing")[:12],
                                      entry["sha256"][:12]))
    registry = os.path.join(base, "data", "tools.json")
    now = run_plan.file_hash(registry) if os.path.isfile(registry) else None
    if now != manifest["registry_sha256"]:
        deviate("data/tools.json hashes to %s now and %s in the manifest: the registry's own "
                "bytes - a config, an argv, a path - changed"
                % ((now or "nothing")[:12], manifest["registry_sha256"][:12]))
    bound = {entry["id"] for entry in manifest["entries"]}
    unknown = sorted({str(step.get("tool")) for step in plan.get("steps") or []} - bound)
    if unknown:
        deviate("these tools the plan measures with are not in the manifest: %s, so the plan "
                "binds an instrument that does not cover them" % ", ".join(unknown))
    return found


def _now_stamp(now: Optional[str]) -> str:
    return _stamp(now)


def preflight(plan: Dict[str, Any], root: Optional[str] = None,
              directory: Optional[str] = None) -> List[Dict[str, str]]:
    """The plan against the tree as it is now, before a single sample runs.

    This is what a blocked run is blocked by. A fixture that is not there is not a
    sample that came back empty: it is work that cannot start, and a run that measures
    the other samples anyway has spent them on a table it cannot publish.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    deviations: List[Dict[str, str]] = []

    def deviate(code: str, action: str, detail: str) -> None:
        deviations.append({"code": code, "action": action, "detail": detail})

    for entry in verify_code(plan, base):
        if not entry["matches"]:
            deviate("code_changed", "stop",
                    "%s hashes to %s at execution and the plan approved %s"
                    % (entry["path"], (entry["now"] or "nothing")[:12],
                       str(entry["approved"])[:12]))
    for entry in verify_fixtures(plan, base):
        if entry["now"] is None:
            deviate("input_missing", "blocked",
                    "%s is not there, so the sample it belongs to could not run"
                    % entry["path"])
        elif not entry["matches"]:
            deviate("fixture_changed", "stop",
                    "%s hashes to %s at execution and the plan approved %s"
                    % (entry["path"], entry["now"][:12], str(entry["approved"])[:12]))

    if not run_plan.is_ancestor(base, str(plan.get("code_commit") or "")):
        deviate("code_commit_not_in_history", "stop",
                "the plan's code commit %s is not an ancestor of HEAD, so this tree is not "
                "that code plus commits on top of it" % str(plan.get("code_commit"))[:12])
    for entry in verify_instrument(plan, directory=directory, root=base):
        deviate(entry["code"], "stop", entry["detail"])
    return deviations


def compare(plan: Dict[str, Any], actual: Dict[str, Any],
            root: Optional[str] = None, now: Optional[str] = None,
            directory: Optional[str] = None) -> List[Dict[str, str]]:
    """Every place the run departed from the plan, each with the action it forces.

    This runs after the work and repeats the pre-work checks, because a code path or a
    fixture that changed during the run is a fact the pre-work check could not have seen.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    deviations = preflight(plan, base, directory)

    def deviate(code: str, action: str, detail: str) -> None:
        deviations.append({"code": code, "action": action, "detail": detail})

    for entry in _environment_problems(plan):
        deviate(entry["code"], "stop", entry["detail"])

    counts = actual.get("counts") or {}
    denominators = plan.get("denominators") or {}
    # A run that never started has no samples by definition. Counting them as missing would
    # turn a blocked run into a failed guard for a fact the block itself explains.
    never_started = str((actual.get("stopped") or {}).get("code") or "") in (
        "input_missing", "secret_missing")
    for name in () if never_started else ("positives", "negatives", "samples"):
        if counts.get(name) != denominators.get(name):
            deviate("sample_missing", "refuse_write",
                    "the plan names %s %s and the run accounted for %s. A missing sample is "
                    "not a zero, and a report written over a denominator that does not close is "
                    "the defect this plan exists to prevent"
                    % (denominators.get(name), name, counts.get(name)))

    network = plan.get("network") or {}
    attempts = (actual.get("network") or {}).get("attempts") or 0
    undeclared = (actual.get("network") or {}).get("undeclared_target") or 0
    if attempts:
        # An attempt to leave the scope that was given. It happened, and no decision taken
        # afterwards makes it authorised, so this stops the run in either mode: a disabled
        # network and a local_only one are both a statement about where this run may go.
        deviate("network_attempted", "stop",
                "the run attempted %s connection(s) outside the scope the plan named (%s) and "
                "the guard blocked %s; the attempt is recorded rather than authorised after "
                "the fact" % (attempts, ", ".join(network.get("scope") or []) or "none",
                               "it" if attempts == 1 else "them"))
    if undeclared:
        # A different fact: the host the plan declares for its own fixture is not in the
        # scope the same plan declares. Nothing left the scope, the plan disagrees with
        # itself, and a person can settle which side is right.
        deviate("scope_drift", "pause",
                "%s connection(s) were refused because the plan's own declared target (%s) is "
                "not in the plan's own scope (%s): the plan disagrees with itself, no "
                "connection was made, and the decision is which of the two to correct"
                % (undeclared, ", ".join(network.get("expected_hosts") or []) or "none",
                   ", ".join(network.get("scope") or []) or "none"))

    if network.get("mode") != "disabled" and network.get("expected_requests") != (
            actual.get("requests") or 0):
        deviate("request_count_drift", "pause",
                "the plan expected %s %s and the run made %s"
                % (network.get("expected_requests"), network.get("request_unit"),
                   actual.get("requests")))

    # Per sample, not a total. A total can pass while one sample the plan says must reach the
    # fixture server judged nothing and another made an extra attempt: the broken sample hides
    # behind the spare one. So each sample is checked against what the plan said about it, and
    # the total is derived afterwards for a reader, never used as the test.
    expected = {(str(step.get("tool")), str(step.get("side"))): bool(step.get("expects_connection"))
                for step in plan.get("steps") or []}
    expected_incomplete = {(str(step.get("tool")), str(step.get("side")))
                           for step in plan.get("steps") or []
                           if step.get("expects_incomplete")}
    for sample in actual.get("samples") or []:
        key = (str(sample.get("tool")), str(sample.get("side")))
        if key not in expected:
            continue
        # Three different facts, three codes, and none inferred from another. A refusal is the
        # guard's own record of why this sample did not do its work, so it is read first: the
        # failure a refusal causes is the refusal, not an independent crash. Its cause is named
        # above - the pause for a plan that contradicts itself, the stop for an attempt outside
        # the scope - and the sample is not asked about a connection until that is settled.
        if _refusals(sample):
            continue
        # An incomplete sample measured nothing: a crash, a timeout or a missing report is not
        # a negative and not a confirmed zero, so it is not asked for a connection either. The
        # stop says it was incomplete, which is what it was.
        if sample.get("state") == INCOMPLETE_STATE and key not in expected_incomplete:
            deviate("sample_incomplete", "stop",
                    "%s %s crashed, timed out or produced no report (%s), so it measured "
                    "nothing: it is not a negative and not a confirmed zero, and a decision "
                    "does not complete it after the run"
                    % (key[0], key[1], str(sample.get("detail") or "no reason recorded")[:200]))
            continue
        judged = sample.get("connections")
        if expected[key] and not judged:
            deviate("sample_no_connection", "stop",
                    "%s %s is a sample the plan says reaches the fixture server and its guard "
                    "judged %s connection(s), so it did not do the work it is reported as having "
                    "done" % (key[0], key[1],
                              "no" if judged is None else judged))
        elif not expected[key] and judged:
            deviate("unexpected_connection", "refuse_write",
                    "%s %s is a sample the plan says does not reach the fixture server and its "
                    "guard judged %d connection(s)" % (key[0], key[1], judged))

    stopped = actual.get("stopped") or {}
    if stopped.get("code"):
        # A run that stopped because an input had not arrived is blocked, not failed: the
        # difference is whether there is something a person can supply. A stop by the
        # executor is a different fact from a drift compare() finds after a completed
        # measurement, so it carries its own name: the samples did not complete, and a
        # decision cannot complete them afterwards.
        code = str(stopped["code"])
        if code == "request_count_drift":
            code = "request_count_stop"
        action = ("blocked" if code in ("input_missing", "secret_missing") else "stop")
        deviate(code, action, str(stopped.get("detail") or "the run stopped"))

    # What the tree says changed, against what the plan permits. A declared write list
    # cannot catch a write nobody declared; the snapshot can, and this is the check the
    # document used to describe without naming a mechanism.
    tree = actual.get("tree") or {}
    for entry in tree.get("changed_outside_permitted") or []:
        deviate("write_outside_permitted", "stop",
                "%s changed during the run and the plan permits only %s"
                % (entry.get("path"), ", ".join(str(item.get("path"))
                                                for item in plan.get("writes") or [])))
    permitted = set(run_plan.permitted_paths(plan))
    for entry in actual.get("writes") or []:
        if str(entry.get("path")) not in permitted:
            deviate("write_outside_permitted", "stop",
                    "%s was written and the plan permits %s"
                    % (entry.get("path"), ", ".join(sorted(permitted)) or "nothing"))

    temp = actual.get("temp_files") or {}
    if temp:
        written = list(temp.get("written") or [])
        removed = list(temp.get("removed") or [])
        failed = list(temp.get("failed") or [])
        left = [path for path in written if path not in removed]
        if failed or left:
            # Cleanup that did not happen is a fact about the run, not housekeeping. A run
            # that left files in the temp directory has written outside the tree and cannot
            # show it removed them, so it does not publish.
            deviate("fixture_files_left", "refuse_write",
                    "%d fixture file(s) were written outside the tree and %d were not removed%s"
                    % (len(written), len(left),
                       (": " + ", ".join(str(item.get("path")) for item in failed))[:200]
                       if failed else ""))

    scan = actual.get("secrets") or {}
    if scan.get("findings"):
        deviate("secret_value_found", "refuse_write",
                "a value shaped like a credential appears in the run's own output (%s). The run "
                "is refused, and nothing is redacted: a silent redaction after publication is "
                "the same secret published" % ", ".join(scan["findings"])[:200])

    for sample in actual.get("samples") or []:
        if sample.get("state") in (None, "", "unstated"):
            deviate("sample_unstated", "refuse_write",
                    "%s %s produced no state, and a sample without an explicit state is a "
                    "sample that vanishes from the accounting"
                    % (sample.get("tool"), sample.get("side")))
    return deviations


def reason_for(deviations: Sequence[Dict[str, str]]) -> Dict[str, str]:
    """The deviation that decided the state, not the first one written down.

    compare() records what it found in the order it checks, which is not an order of
    severity: a request-count drift is found before a stopped run or a sample with no state.
    Naming the first would tell a reader the run paused when it failed, so the reason is
    chosen by the same precedence that chooses the state, and within a rank by the order the
    checks ran.
    """
    for action in ("stop", "refuse_write", "blocked", "pause"):
        for item in deviations:
            if str(item.get("action")) == action:
                return item
    return {"code": "none", "detail": "the run matched the plan"}


def state_for(deviations: Sequence[Dict[str, str]]) -> str:
    """Which state a set of deviations puts the run in, or completed.

    A failed guard comes first, and a write refusal is one: a run that cannot publish has
    not succeeded, whatever else it also has to say. A paused run is the narrower claim -
    every deviation it carries is one a decision and a resumption can resolve - so a pause
    alongside a refusal is a refusal, and the drift that would have paused it stays in the
    deviations without naming the state. Blocked sits between them because a missing input
    is supplyable and a stopped guard is not.
    """
    actions = {str(item.get("action")) for item in deviations}
    if actions & {"stop", "refuse_write"}:
        return FAILED_GUARD
    if "blocked" in actions:
        return BLOCKED_MISSING_INPUT
    if "pause" in actions:
        return PAUSED_NEEDS_DECISION
    return COMPLETED


def find_actual(plan_sha256: str, run_id: str,
                directory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """One execution record, by its run id. Records are written once and read by name."""
    for record_ in actuals(plan_sha256, directory):
        if record_.get("run_id") == run_id:
            return record_
    return None


def resume(plan: Dict[str, Any], previous: Dict[str, Any], *, samples: Sequence[Dict[str, Any]],
           requests: int, decision_record: Optional[Dict[str, Any]] = None,
           network_attempts: int = 0,
           writes: Optional[Sequence[Dict[str, str]]] = None,
           secrets_findings: Optional[Sequence[str]] = None, root: Optional[str] = None,
           directory: Optional[str] = None, run_id: Optional[str] = None) -> Dict[str, Any]:
    """Continue a paused run, as a new record, on the transition its state allows.

    A resume never edits the run it continues: it writes another execution record that
    names the one it came from. `failed_guard` is refused here, because the fix for a
    guard that failed is a new run, not a continuation that makes the failure disappear.
    A `blocked_missing_input` run resumes only when the input that was missing is now
    there and unchanged; an input that arrived with a different hash is a new plan.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    if previous.get("plan_sha256") != plan.get("plan_sha256"):
        raise EvidenceError("cannot_resume",
                            "run %s belongs to plan %s, and this is plan %s"
                            % (previous.get("run_id"), str(previous.get("plan_sha256"))[:12],
                               str(plan.get("plan_sha256"))[:12]))
    verdict = can_resume(previous, inputs_changed=bool(preflight(plan, base, directory)))
    if not verdict["allowed"]:
        raise EvidenceError("cannot_resume", verdict["why"])
    if previous.get("state") == PAUSED_NEEDS_DECISION:
        if not decision_record:
            raise EvidenceError(
                "decision_required",
                "run %s is paused for a decision, and a resume carries the decision record that "
                "was written against it. The decision is recorded against this run; it is not an "
                "approval of a different plan" % previous.get("run_id"))
        if decision_record.get("decision_sha256") != _hash(decision_record, "decision_sha256"):
            raise EvidenceError("decision_edited",
                                "the decision record was edited after it was written")
        if decision_record.get("run_id") != previous.get("run_id"):
            raise EvidenceError("decision_not_bound",
                                "the decision was taken on run %s and this resume continues %s"
                                % (decision_record.get("run_id"), previous.get("run_id")))
    approval = {"approval_sha256": previous.get("approval_sha256"),
                "approved_by": previous.get("approved_by")}
    return record(plan, approval, samples=samples, requests=requests,
                  network_attempts=network_attempts, writes=writes,
                  secrets_findings=secrets_findings, root=base, directory=directory,
                  run_id=run_id, resumed_from=previous.get("run_id"),
                  decision=(decision_record or {}).get("decision"),
                  decision_sha256=(decision_record or {}).get("decision_sha256"))


def can_resume(actual: Dict[str, Any], inputs_changed: bool = False) -> Dict[str, Any]:
    """Whether this run can carry on, and what a resume would need.

    The transitions are the point of the states: an input that arrives is a resume, and
    the same input arriving with a different hash is a different run.
    """
    state = actual.get("state")
    if state == COMPLETED:
        return {"allowed": False, "why": "the run finished; there is nothing to resume"}
    if state == FAILED_GUARD:
        return {"allowed": False, "why": RESUME[FAILED_GUARD]}
    if state == PAUSED_NEEDS_DECISION:
        return {"allowed": True, "needs": "a recorded decision against this run",
                "why": RESUME[PAUSED_NEEDS_DECISION]}
    if state == BLOCKED_MISSING_INPUT:
        if inputs_changed:
            return {"allowed": False,
                    "needs": "a new plan and a new approval",
                    "why": "the input arrived and its hash is not the one the plan names, so the "
                           "approved plan no longer describes what would run"}
        return {"allowed": True, "needs": "the input the plan names, unchanged",
                "why": RESUME[BLOCKED_MISSING_INPUT]}
    return {"allowed": False, "why": "unknown state %r" % (state,)}


def decide(plan: Dict[str, Any], actual: Dict[str, Any], decision: str, decided_by: str,
           at: Optional[str] = None, directory: Optional[str] = None) -> Dict[str, Any]:
    """The decision a paused run resumes on, as its own record.

    The approval and the execution record are each written once, so the decision cannot be
    a field added to either. It is a record of its own that names the run it belongs to and
    the plan it was taken under, and the run that resumes carries its hash.
    """
    if not str(decided_by or "").strip():
        raise EvidenceError("decider_required", "a decision names the person who took it")
    if not str(decision or "").strip():
        raise EvidenceError("decision_required", "a decision record carries the decision")
    if actual.get("state") != PAUSED_NEEDS_DECISION:
        raise EvidenceError("not_paused",
                            "run %s is %s, and a decision is recorded against a run that is "
                            "paused for one" % (actual.get("run_id"), actual.get("state")))
    record_ = {
        "plan_sha256": plan["plan_sha256"],
        "run_id": actual.get("run_id"),
        "decision": str(decision).strip(),
        "decided_by": str(decided_by).strip(),
        "decided_at": _stamp(at),
    }
    record_["decision_sha256"] = _hash(record_, "decision_sha256")
    target = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
                          "decision-%s-%s.json" % (actual.get("run_id"),
                                                   record_["decision_sha256"][:12]))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(record_, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return record_


def record(plan: Dict[str, Any], mandate: Dict[str, Any], *, samples: Sequence[Dict[str, Any]],
           requests: int, connections: Optional[int] = None, network_attempts: int = 0,
           network_undeclared: int = 0,
           writes: Optional[Sequence[Dict[str, str]]] = None,
           secrets_findings: Optional[Sequence[str]] = None,
           tree: Optional[Dict[str, Any]] = None,
           stopped: Optional[Dict[str, str]] = None,
           temp_files: Optional[Dict[str, Any]] = None,
           started_at: Optional[str] = None, finished_at: Optional[str] = None,
           root: Optional[str] = None, directory: Optional[str] = None,
           run_id: Optional[str] = None, resumed_from: Optional[str] = None,
           decision: Optional[str] = None,
           decision_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Write the execution record. Once, before anything is published.

    `mandate` is what `authorise()` returned, or the approval fields a resumed run carries
    forward. The record states the publication as `pending`: before the move, what was
    written is not yet a fact, and the receipt is what makes it one.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    approval = (mandate or {}).get("approval") or (mandate or {})
    counts = {
        "positives": sum(1 for sample in samples if sample.get("side") == "positive"),
        "negatives": sum(1 for sample in samples if sample.get("side") == "negative"),
    }
    counts["samples"] = counts["positives"] + counts["negatives"]
    actual = {
        "run_id": run_id or new_run_id(),
        "plan_sha256": plan["plan_sha256"],
        "approval_sha256": approval.get("approval_sha256"),
        "approved_by": approval.get("approved_by"),
        "started_at": _now_stamp(started_at),
        "finished_at": _now_stamp(finished_at),
        # The fixture files this run wrote outside the tree, and what became of them. A
        # temp file nobody accounts for is the same defect as a write nobody declared.
        "temp_files": (dict(temp_files) if isinstance(temp_files, dict)
                       else {"written": list(temp_files or [])}),
        # The approval is published beside this record, and that is a publication decision:
        # a person's name, their words and the time become part of the public evidence. The
        # file carries the plan hash, the approver, the words, the scope and the expiry, and
        # no secret of any kind.
        "approval_publication": {
            "path": os.path.join("docs", "runs", str(plan["plan_sha256"]), "approval.json"),
            "approved_by": approval.get("approved_by"),
            "approved_at": approval.get("approved_at"),
            "words": approval.get("words"),
            "scope": approval.get("scope"),
            "expires_at": approval.get("expires_at"),
            "carries": "plan hash, approver, the words of the decision, scope and expiry; "
                       "no secret",
        },
        "code_commit": plan.get("code_commit"),
        "head_at_run": run_plan._git(base, "rev-parse", "HEAD"),
        "code": verify_code(plan, base),
        "fixtures": verify_fixtures(plan, base),
        "environment": run_plan.environment(),
        "fixture_set_hash": run_plan.fixture_set_hash(plan.get("steps") or []),
        "samples": list(samples),
        "counts": counts,
        "requests": requests,
        # What the children's guards judged, or None when a child wrote no log. None is
        # stated rather than read as zero, because zero is a claim about the run.
        "connections": connections,
        "network": {"mode": (plan.get("network") or {}).get("mode"),
                    "attempts": network_attempts,
                    # Refusals that were the plan's own declared target missing from its own
                    # scope. A different fact from an attempt outside the scope, and the
                    # record keeps them apart so neither is inferred from the other.
                    "undeclared_target": network_undeclared},
        "tree": tree or {},
        "writes": list(writes or []),
        "publication": {"status": "pending"},
        "secrets": {"clean": not secrets_findings, "findings": list(secrets_findings or [])},
        "resumed_from": resumed_from,
        "decision": decision,
        "decision_sha256": decision_sha256,
    }
    if stopped:
        actual["stopped"] = dict(stopped)
    deviations = compare(plan, actual, root=base, directory=directory)
    actual["deviations"] = deviations
    actual["state"] = state_for(deviations)
    actual["reason"] = reason_for(deviations)
    actual["resume"] = RESUME[actual["state"]]
    target = os.path.join(records_dir(plan["plan_sha256"], directory, root),
                          "actual-%s.json" % actual["run_id"])
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.isfile(target):
        raise EvidenceError("actual_not_immutable",
                            "%s already exists: an execution record is written once" % target)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(actual, handle, indent=2, sort_keys=True)
        handle.write("\n")
    # The claim is spent now that the record that spends it exists.
    reservation = (mandate or {}).get("reservation")
    if reservation and os.path.isfile(reservation):
        os.remove(reservation)
    return actual


def publish(plan: Dict[str, Any], actual: Dict[str, Any], prepared: str,
            path: str, destination: Optional[str] = None, root: Optional[str] = None,
            directory: Optional[str] = None,
            mandate: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Move the rendered output into place, then write the receipt that says it happened.

    The execution record says the publication is `pending`, because before the move that
    is what it is. This is the second half: after the atomic move, a receipt carries the
    hash of the file a reader will open and the hash of the record that describes it. A
    move that fails leaves the record honest, and a receipt is only ever written for a move
    that returned.

    `path` is the write the plan permits, named the way the plan names it. `destination`
    is where the bytes go, which is the same place in a real run and a temporary one when
    a test renders the report somewhere else.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    # The claim this run took at the start is checked again here, at the last moment before
    # anything moves: a claim given back, an approval that expired, or a mandate naming an
    # attempt that already ended does not publish.
    attempt = verify_mandate(plan, mandate, directory) if mandate is not None else None
    if actual.get("state") != COMPLETED:
        # A run that stops leaves the ledger saying it stopped. Every state but `completed`
        # ends this attempt, with the condition and its detail, because the attempt is what a
        # reader opens to see whether anything is still running: an attempt left `measuring`
        # after a run that cannot be resumed is the state being illegible, which is the one
        # thing this contract exists to prevent. The resumable states are the exception, named
        # in RESUMABLE, because a resume continues that attempt rather than starting another.
        if attempt is not None and actual.get("state") not in RESUMABLE:
            reason = actual.get("reason") or {}
            finish_attempt(attempt, "refused",
                           "%s (%s): %s" % (actual.get("state"), reason.get("code"),
                                            reason.get("detail")),
                           directory=directory)
        raise EvidenceError(
            "not_published",
            "this run ended %s (%s), so nothing is published. %s"
            % (actual.get("state"), (actual.get("reason") or {}).get("code"),
               RESUME.get(actual.get("state"), "")))
    staging = prepared
    if not os.path.isfile(staging):
        raise EvidenceError("nothing_to_publish", "%s was not rendered" % staging)
    digest = run_plan.file_hash(staging)
    final = destination or os.path.join(base, path)
    os.makedirs(os.path.dirname(final) or ".", exist_ok=True)
    os.replace(staging, final)
    record_path = os.path.join(records_dir(plan["plan_sha256"], directory, base),
                               "actual-%s.json" % actual["run_id"])
    receipt = {
        "plan_sha256": plan["plan_sha256"],
        "run_id": actual["run_id"],
        "path": path,
        "destination": final,
        "published_sha256": digest,
        "actual_sha256": (run_plan.file_hash(record_path)
                          if os.path.isfile(record_path) else None),
        "published_at": _stamp(),
    }
    receipt["receipt_sha256"] = _hash(receipt, "receipt_sha256")
    target = os.path.join(records_dir(plan["plan_sha256"], directory, base),
                          "receipt-%s.json" % actual["run_id"])
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True)
        handle.write("\n")
    # The attempt ends here, and only a publication ends it this way: everything else that
    # reaches the ledger says refused, blocked or cancelled, with its reason.
    finish_attempt(attempt, "published", "receipt %s" % receipt["receipt_sha256"][:12],
                   directory)
    return receipt
