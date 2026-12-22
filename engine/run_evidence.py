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


# What the scope guard says when it refuses a connection. A sample that carries this in
# its reason is a recorded network attempt, not a tool that found nothing.
GUARD_MARKERS = ("is not in this run scope", "has no scope", "OutOfScope")


def scan_for_secrets(text: str) -> List[str]:
    """Credential-shaped strings in output that is about to be published.

    The prefixes are returned, never the values: a finding that quotes the secret is the
    secret, published. Nothing here redacts either - a redaction that runs after
    publication is the same leak with a cleaner log.
    """
    return [prefix for prefix in run_plan.SECRET_PREFIXES if prefix in (text or "")]


def network_attempts(samples: Sequence[Dict[str, Any]]) -> int:
    """Samples whose reason is the scope guard refusing a connection."""
    return sum(1 for sample in samples
               if any(marker in str(sample.get("detail") or "") for marker in GUARD_MARKERS))


def _hash(document: Dict[str, Any], field: str) -> str:
    body = {key: value for key, value in document.items() if key != field}
    return hashlib.sha256(run_plan.canonical(body).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# The approval
# --------------------------------------------------------------------------
def approve(plan: Dict[str, Any], approved_by: str, words: str = "",
            scope: str = "one_run", expires_at: Optional[str] = None,
            at: Optional[str] = None, directory: Optional[str] = None) -> Dict[str, Any]:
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
    target = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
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


def actuals(plan_sha256: str, directory: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every execution record for a plan, oldest first. A re-run is a new record."""
    root = run_plan.directory_for(plan_sha256, directory)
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


def authorise(plan: Dict[str, Any], directory: Optional[str] = None,
              at: Optional[str] = None) -> Dict[str, Any]:
    """The guard before any work: the plan is the approved one, and the approval holds.

    Runs before a single request or a single byte is written, because a run that starts
    and then finds out it was never approved has already made the requests.
    """
    run_plan.validate(plan)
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
    return approval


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
        if "path" not in identity:
            continue
        path = os.path.join(base, str(identity["path"]))
        now = run_plan.file_hash(path) if os.path.isfile(path) else None
        checked.append({"path": identity["path"], "approved": identity.get("sha256"),
                        "now": now, "matches": now == identity.get("sha256")})
    return checked


def _now_stamp(now: Optional[str]) -> str:
    return _stamp(now)


def preflight(plan: Dict[str, Any], root: Optional[str] = None) -> List[Dict[str, str]]:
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
    return deviations


def compare(plan: Dict[str, Any], actual: Dict[str, Any],
            root: Optional[str] = None, now: Optional[str] = None) -> List[Dict[str, str]]:
    """Every place the run departed from the plan, each with the action it forces."""
    base = os.path.abspath(root or run_plan.ROOT)
    deviations = preflight(plan, base)

    def deviate(code: str, action: str, detail: str) -> None:
        deviations.append({"code": code, "action": action, "detail": detail})

    counts = actual.get("counts") or {}
    denominators = plan.get("denominators") or {}
    for name in ("positives", "negatives", "samples"):
        if counts.get(name) != denominators.get(name):
            deviate("sample_missing", "refuse_write",
                    "the plan names %s %s and the run accounted for %s. A missing sample is "
                    "not a zero, and a report written over a denominator that does not close is "
                    "the defect this plan exists to prevent"
                    % (denominators.get(name), name, counts.get(name)))

    network = plan.get("network") or {}
    attempts = (actual.get("network") or {}).get("attempts")
    if network.get("mode") == "disabled" and attempts:
        deviate("network_attempted", "stop",
                "the plan's network mode is disabled and the run attempted %s connection(s); "
                "each attempt is recorded, not ignored" % attempts)
    elif attempts:
        # A connection the scope guard refused is a request the run was not authorised to
        # make. That is a deviation in scope, and it pauses rather than stopping, because
        # the decision (was the target in scope, or is the scope wrong) is a person's.
        deviate("scope_drift", "pause",
                "the run attempted %s connection(s) outside the scope the plan named (%s); "
                "the guard refused them, and the record keeps the attempts"
                % (attempts, ", ".join(network.get("scope") or []) or "none"))
    elif network.get("expected_requests") != (actual.get("requests") or 0):
        deviate("request_count_drift", "pause",
                "the plan expected %s %s and the run made %s"
                % (network.get("expected_requests"), network.get("request_unit"),
                   actual.get("requests")))

    permitted = {str(entry.get("path")) for entry in plan.get("writes") or []}
    for entry in actual.get("writes") or []:
        if str(entry.get("path")) not in permitted:
            deviate("write_outside_permitted", "stop",
                    "%s was written and the plan permits %s"
                    % (entry.get("path"), ", ".join(sorted(permitted)) or "nothing"))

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


def state_for(deviations: Sequence[Dict[str, str]]) -> str:
    """Which of the three states a set of deviations puts the run in, or completed.

    Ordered by what a reader has to do: a missing input can be supplied, a decision can
    be taken, and a guard that failed is finished.
    """
    if any(item.get("action") == "blocked" for item in deviations):
        return BLOCKED_MISSING_INPUT
    if any(item.get("action") == "stop" for item in deviations):
        return FAILED_GUARD
    if any(item.get("action") == "pause" for item in deviations):
        return PAUSED_NEEDS_DECISION
    if any(item.get("action") == "refuse_write" for item in deviations):
        return FAILED_GUARD
    return COMPLETED


def find_actual(plan_sha256: str, run_id: str,
                directory: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """One execution record, by its run id. Records are written once and read by name."""
    for record_ in actuals(plan_sha256, directory):
        if record_.get("run_id") == run_id:
            return record_
    return None


def resume(plan: Dict[str, Any], previous: Dict[str, Any], *, samples: Sequence[Dict[str, Any]],
           requests: int, decision: Optional[str] = None, network_attempts: int = 0,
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
    verdict = can_resume(previous, inputs_changed=bool(preflight(plan, base)))
    if not verdict["allowed"]:
        raise EvidenceError("cannot_resume", verdict["why"])
    if previous.get("state") == PAUSED_NEEDS_DECISION and not str(decision or "").strip():
        raise EvidenceError(
            "decision_required",
            "run %s is paused for a decision, and a resume records the decision that was "
            "taken. The decision is recorded against this run; it is not an approval of a "
            "different plan" % previous.get("run_id"))
    approval = {"approval_sha256": previous.get("approval_sha256"),
                "approved_by": previous.get("approved_by")}
    return record(plan, approval, samples=samples, requests=requests,
                  network_attempts=network_attempts, writes=writes,
                  secrets_findings=secrets_findings, root=base, directory=directory,
                  run_id=run_id, resumed_from=previous.get("run_id"), decision=decision)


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


def record(plan: Dict[str, Any], approval: Dict[str, Any], *, samples: Sequence[Dict[str, Any]],
           requests: int, network_attempts: int = 0,
           writes: Optional[Sequence[Dict[str, str]]] = None,
           secrets_findings: Optional[Sequence[str]] = None,
           started_at: Optional[str] = None, finished_at: Optional[str] = None,
           root: Optional[str] = None, directory: Optional[str] = None,
           run_id: Optional[str] = None, resumed_from: Optional[str] = None,
           decision: Optional[str] = None) -> Dict[str, Any]:
    """Write the execution record. Once, before anything is published."""
    base = os.path.abspath(root or run_plan.ROOT)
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
        "code_commit": plan.get("code_commit"),
        "head_at_run": run_plan._git(base, "rev-parse", "HEAD"),
        "code": verify_code(plan, base),
        "fixtures": verify_fixtures(plan, base),
        "fixture_set_hash": run_plan.fixture_set_hash(plan.get("steps") or []),
        "samples": list(samples),
        "counts": counts,
        "requests": requests,
        "network": {"mode": (plan.get("network") or {}).get("mode"),
                    "attempts": network_attempts},
        "writes": list(writes or []),
        "secrets": {"clean": not secrets_findings, "findings": list(secrets_findings or [])},
        "resumed_from": resumed_from,
        "decision": decision,
    }
    deviations = compare(plan, actual, root=base)
    actual["deviations"] = deviations
    actual["state"] = state_for(deviations)
    actual["reason"] = (deviations[0] if deviations
                        else {"code": "none", "detail": "the run matched the plan"})
    actual["resume"] = RESUME[actual["state"]]
    target = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
                          "actual-%s.json" % actual["run_id"])
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.isfile(target):
        raise EvidenceError("actual_not_immutable",
                            "%s already exists: an execution record is written once" % target)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(actual, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return actual


def publish(plan: Dict[str, Any], actual: Dict[str, Any], prepared: str,
            path: str, destination: Optional[str] = None, root: Optional[str] = None,
            directory: Optional[str] = None) -> Dict[str, Any]:
    """Publish the output of a run that ended `completed`, and record its hash.

    The output is rendered into the run's own directory, hashed, and only then moved
    into place, so the hash in the record is the hash of the file a reader opens. A run
    that is not `completed` never reaches the move.

    `path` is the write the plan permits, named the way the plan names it. `destination`
    is where the bytes go, which is the same place in a real run and a temporary one when
    a test renders the report somewhere else.
    """
    base = os.path.abspath(root or run_plan.ROOT)
    if actual.get("state") != COMPLETED:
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
    written = {"path": path, "sha256": digest, "run_id": actual["run_id"]}
    ledger = os.path.join(run_plan.directory_for(plan["plan_sha256"], directory),
                          "written-%s.json" % actual["run_id"])
    with open(ledger, "w", encoding="utf-8") as handle:
        json.dump(written, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return written
