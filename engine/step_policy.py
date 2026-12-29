# -*- coding: utf-8 -*-
"""Every step of a hunt, with the sentence of the program's policy that governs it.

A hunt is a sequence of steps, and a policy is a document. The failure this module
exists for: a hunt agent ran four programs before reading their automation sentences,
and one of them says "DO NOT use automated tools or scanners. Reports as such will be
closed as N/A." Ten requests went out before anyone read it. A scan-level reading does
not prevent that, because the scan is the thing that had already started. The reading
has to sit on the step, before the step, every time.

## What a step is

A step is the smallest unit the app itself starts or the user records, and it is one
unit of work against one program:

* `tool_run` - one invocation of one registered tool, with one argument set, against
  one target. It may put hundreds of requests on the wire; it is still one step,
  because it is the one thing the app decided to start.
* `recon_phase` - one phase of the Auto Recon chain (the enumeration, then the scan of
  each host it found alive). Each phase is one tool's work against one host.
* `request` - one request the user makes by hand through the app, with no tool.
* `manual` - one action the user takes outside the app and records: opening a browser,
  creating a test account, sending a message. One row per action.

Not one step per HTTP request: a tool run issues hundreds, and a record of every request
is a log rather than a record - unreadable, and nothing a person would consult before
acting. Not one step per scan or per program either: that is exactly the granularity that
failed, because four programs and ten requests fit inside one reading that nobody took.

## What every step carries

1. What the step is: its kind, its id, the tool, the target.
2. The sentence from the program's own policy that governs it, quoted verbatim - the
   sentence the reader matched, never a summary of it.
3. A verdict: `permitted`, `forbidden` or `not_stated`.

Each step asks exactly one policy question, and the question is what decides which
sentence governs it:

| question | steps that ask it | answered from |
| --- | --- | --- |
| `automated_testing` | tool_run, recon_phase, request, manual | the automation sentence |
| `request_rate` | a step that changes how much traffic goes out | the rate sentence |
| `testing_window` | a step taken at a time the policy restricts | the window sentence |
| `required_identification` | a step that identifies itself to the program | the identification sentence |

A traffic step also carries `conditions`: the rate, window and identification sentences
that bind it, quoted, when the policy states them. They do not change its verdict - the
automation question governs - but a permitted step that is capped at 5 requests per
second has to say so on the step, not only on the card.

## The three verdicts, and why `not_stated` is not a permission

* `permitted` - the policy was read, it addresses the question, and it states no
  prohibition. The quoted sentence is the one that permits.
* `forbidden` - the policy was read and forbids it. The step stops here, before the
  first request, and the sentence that refused it is on the refusal.
* `not_stated` - the policy was read and does not say, or it could not be read at all.
  Silence is a fact about the text, not a permission, so the step does not proceed on
  its own authority: the decision is the user's, made at that moment, and the record
  says the user made it (`decision.made_by == "user"`).

## What is kept

`ledger_entry()` is the compact record of one step: the step, the verdict, the quote,
the section it came from, and the policy version it stood on. The policy text itself is
not kept (the run history prunes it), so the quote and the hash are what a later report
cites: "this action, under this sentence, in this version of the policy".

Nothing in this module fetches, parses or decides anything on its own. The text and its
parse arrive in a `engine.policy_read.PolicyRead`, which is the same parse the pre-scan
card and the run gate use, so a step can never cite a reading the rest of the app
disagrees with.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional, Sequence

from . import contract

READER = "step_policy/1"

# The policy questions a step can ask. One question per step, and the question is what
# picks the sentence that governs it.
QUESTION_AUTOMATION = "automated_testing"
QUESTION_RATE = "request_rate"
QUESTION_WINDOW = "testing_window"
QUESTION_IDENTIFICATION = "required_identification"
# Sending a report is a step like any other: it puts something on the program's desk, and
# the program's own words about what a report must contain govern it.
QUESTION_SUBMISSION = "submission"

QUESTIONS = (QUESTION_AUTOMATION, QUESTION_RATE, QUESTION_WINDOW, QUESTION_IDENTIFICATION,
             QUESTION_SUBMISSION)

# The kinds of step. The list is closed on purpose: a new kind is a new granularity,
# and the point of this module is that the granularity is one decision, made once.
STEP_TOOL_RUN = "tool_run"
STEP_RECON_PHASE = "recon_phase"
STEP_REQUEST = "request"
STEP_MANUAL = "manual"
STEP_SUBMIT_REPORT = "submit_report"

STEP_KINDS = (STEP_TOOL_RUN, STEP_RECON_PHASE, STEP_REQUEST, STEP_MANUAL,
              STEP_SUBMIT_REPORT)

# Which question a kind asks unless the caller says otherwise. Every kind that starts a
# tool or puts traffic out asks the automation question, because that is the sentence
# that stops it.
DEFAULT_QUESTION = {
    STEP_TOOL_RUN: QUESTION_AUTOMATION,
    STEP_RECON_PHASE: QUESTION_AUTOMATION,
    STEP_REQUEST: QUESTION_AUTOMATION,
    STEP_MANUAL: QUESTION_AUTOMATION,
    STEP_SUBMIT_REPORT: QUESTION_SUBMISSION,
}

VERDICT_PERMITTED = "permitted"
VERDICT_FORBIDDEN = "forbidden"
VERDICT_NOT_STATED = "not_stated"
# A fourth verdict, for the case the policy settles and the report cannot answer: a condition
# was found and quoted, and nothing in the evidence says whether this report meets it. It is
# not `permitted` - the condition was never answered - and it is not `forbidden` - the report
# does not fail it. The person is asked once, and an unanswered condition is never a send:
# there is no timeout that turns it into one, because silence on our side is not permission
# any more than silence in a policy is.
VERDICT_UNSETTLED = "unsettled"

VERDICTS = (VERDICT_PERMITTED, VERDICT_FORBIDDEN, VERDICT_NOT_STATED, VERDICT_UNSETTLED)

# The pre-scan card's own states, mapped to the step verdict. `needs_validation` is a
# permission to run with a condition on the output, and `refusal` is a policy that
# refuses something automated output produces without saying a scan may not run: both
# are "the policy was read", and neither is a prohibition of the step.
_CARD_STATE = {
    "forbidden": VERDICT_FORBIDDEN,
    "allowed": VERDICT_PERMITTED,
    "needs_validation": VERDICT_PERMITTED,
    "stated": VERDICT_PERMITTED,
    "refusal": VERDICT_NOT_STATED,
    "not_stated": VERDICT_NOT_STATED,
}

# The automation reading's four values, mapped to the step verdict. `manual` is a policy
# that restricts something without addressing automation: a question for a person, which
# is what `not_stated` says.
_READING_VALUE = {
    "restricted": VERDICT_FORBIDDEN,
    "allowed": VERDICT_PERMITTED,
    "unstated": VERDICT_NOT_STATED,
    "manual": VERDICT_NOT_STATED,
}

REASONS = {
    VERDICT_PERMITTED: "the policy was read and states no prohibition for this step",
    VERDICT_FORBIDDEN: "the policy forbids this step",
    VERDICT_NOT_STATED: "the policy does not say, so the decision is the user's",
    VERDICT_UNSETTLED: ("the policy states a condition this report cannot answer, so the "
                        "send waits for the user and does not expire"),
}

# Why a `not_stated` step is not a permission, in the words the surfaces show.
NOT_STATED_NOTE = (
    "The policy was read and does not say. Silence is not permission: running this step "
    "is your decision, made now, and it is recorded as yours."
)

UNSETTLED_NOTE = (
    "The policy states a condition on this report that the evidence cannot answer. Nothing "
    "here says the report fails it and nothing says it meets it. The send waits for your "
    "answer: with no answer there is no send, and waiting does not turn into one."
)

UNREAD_NOTE = (
    "This program's policy could not be read, so nothing here says what it allows. "
    "Running this step is your decision, made now, and it is recorded as yours."
)


class StepError(ValueError):
    """A step that cannot be read: an unknown kind, or a reading for another program."""


def step(
    *,
    kind: str,
    id: Optional[str] = None,
    label: Optional[str] = None,
    tool: Optional[str] = None,
    target: Optional[str] = None,
    question: Optional[str] = None,
    program: Optional[str] = None,
    phase: Optional[str] = None,
    report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One step, normalised: what it is, and which policy question it asks."""
    kind = str(kind or "").strip()
    if kind not in STEP_KINDS:
        raise StepError("unknown step kind %r: one of %s" % (kind, ", ".join(STEP_KINDS)))
    question = str(question or DEFAULT_QUESTION[kind]).strip()
    if question not in QUESTIONS:
        raise StepError("unknown policy question %r: one of %s"
                        % (question, ", ".join(QUESTIONS)))
    return {
        "kind": kind,
        "id": str(id or "").strip() or None,
        "label": str(label or "").strip() or None,
        "tool": str(tool or "").strip() or None,
        "target": str(target or "").strip() or None,
        "question": question,
        "program": str(program or "").strip() or None,
        "phase": str(phase or "").strip() or None,
        # What the report carries, for a submission step: the fields a condition can be
        # checked against. Absent fields are absent, never assumed present.
        "report": dict(report or {}) if kind == STEP_SUBMIT_REPORT else None,
    }


def read(policy_read: Any, one_step: Dict[str, Any],
         inputs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The citation for one step: the step, the sentence, the verdict.

    The reading comes from the `PolicyRead` the caller holds - the same object the
    pre-scan card and the run gate read - and a reading built for another program is
    refused rather than used. That refusal is the whole point of passing the program
    with the step: the same step is permitted under one program and forbidden under
    another, and a verdict that travelled between them would be a wrong answer with a
    real sentence attached to it.
    """
    one_step = dict(one_step or {})
    if one_step.get("kind") not in STEP_KINDS:
        raise StepError("unknown step kind %r" % (one_step.get("kind"),))
    program = one_step.get("program") or getattr(policy_read, "program", None)
    if str(program or "") != str(getattr(policy_read, "program", "") or ""):
        raise StepError(
            "this reading is for %r, and the step is on %r: a verdict is never inherited "
            "from another program" % (getattr(policy_read, "program", None), program))
    question = str(one_step.get("question") or DEFAULT_QUESTION[one_step["kind"]])

    from . import step_state

    card = policy_read.card()
    snapshot = policy_read.snapshot()
    item = policy_read.item(question)
    reading = policy_read.reading(_tool_class(one_step))
    reason_code = None
    quote = None
    section = None
    source = None
    state = None

    if question == QUESTION_SUBMISSION and card.get("status") != "unavailable":
        condition_rows, verdict, quote, reason, reason_code = _submission(policy_read, one_step)
        panel = step_state.panel(**(inputs or {}))
        record = {
            "step": one_step,
            "program": policy_read.program,
            "question": question,
            "verdict": verdict,
            "quote": quote,
            "state": "stated" if condition_rows else None,
            "section": "Submission conditions",
            "source": (condition_rows[0].get("source") if condition_rows else None),
            "reason": reason,
            "reason_code": reason_code,
            "policy": snapshot,
            "reader": READER,
            "conditions": condition_rows,
            "decision": None,
            "at": contract.isoformat(contract.utc_now()),
            "inputs": panel["inputs"],
            "unestablished": panel["unestablished"],
            "inputs_note": step_state.note(panel),
        }
        if verdict == VERDICT_FORBIDDEN:
            record["refusal"] = (
                'The report is not sent: this program\'s policy requires "%s"' % (quote or ""))
        elif verdict == VERDICT_UNSETTLED:
            record["note"] = UNSETTLED_NOTE
        elif verdict == VERDICT_NOT_STATED:
            record["note"] = (
                "The policy does not state what a report must contain. Silence is not a "
                "permission to send a report that would otherwise be refused.")
        return record

    if card.get("status") == "unavailable":
        # No policy text this app could read. The card's own reason is carried, and the
        # verdict is `not_stated` rather than a permission: an unread policy is not a
        # permissive one.
        reason_code = str(card.get("reason") or "policy_unavailable")
        verdict = VERDICT_NOT_STATED
        reason = UNREAD_NOTE
    elif question == QUESTION_AUTOMATION:
        value = str((reading or {}).get("value") or "unstated")
        if (reading or {}).get("silent_policy"):
            # Two rules meet here and they are different rules. The badge may call a program
            # whose policy never mentions automation `permitted`: the text was read and it
            # forbids nothing. The gate does not. A policy that does not address this step is
            # not permission for it, and the decision is the person's. Separating the two is
            # a decision, so it is written here rather than left to whichever surface asks
            # first; if the gate should take the badge's rule too, it is one line and it
            # changes what a silent policy permits.
            value = "unstated"
        verdict = _READING_VALUE.get(value, VERDICT_NOT_STATED)
        quote = (reading or {}).get("quote") or (item or {}).get("quote")
        section = ((item or {}).get("quotes") or [{}])[0].get("section")
        source = ((item or {}).get("quotes") or [{}])[0].get("source") or (item or {}).get("source")
        state = (item or {}).get("state")
        reason = (reading or {}).get("reason") or REASONS[verdict]
        if verdict == VERDICT_NOT_STATED and value == "manual":
            reason_code = "clause_does_not_address_automation"
        elif verdict == VERDICT_NOT_STATED:
            reason_code = "policy_silent"
    else:
        # A rate, a window or an identification requirement: the policy either states
        # the condition or it does not. A stated condition is quoted and the step is
        # permitted under it; an unstated one is not a permission.
        state = (item or {}).get("state")
        quote = (item or {}).get("quote")
        first = ((item or {}).get("quotes") or [{}])[0]
        section = first.get("section")
        source = first.get("source") or (item or {}).get("source")
        if state == "stated":
            verdict = VERDICT_PERMITTED
            reason = "the policy states the %s this step must meet" % question.replace("_", " ")
        else:
            verdict = VERDICT_NOT_STATED
            reason_code = "policy_silent"
            reason = "the policy does not state a %s" % question.replace("_", " ")

    # The six inputs the step stands on, each with its value, its source and its
    # state. A step whose inputs could not all be established says which ones it
    # could not, in the verdict's own line: a verdict is never wider than them.
    from . import step_state

    if inputs is None:
        # A surface that gathered nothing has not established that these inputs do
        # not apply: it has established nothing. Saying "not applicable" here would
        # be a claim about the step, so every input is unknown with its reason.
        inputs = {name: step_state.unknown("this surface gathered no inputs for this step")
                  for name in step_state.INPUTS}
    panel = step_state.panel(**inputs)
    record = {
        "step": one_step,
        "inputs": panel["inputs"],
        "unestablished": panel["unestablished"],
        "inputs_reader": panel["reader"],
        "inputs_note": step_state.note(panel),
        "program": policy_read.program,
        "question": question,
        "verdict": verdict,
        "quote": quote,
        "state": state,
        "section": section,
        "source": source,
        "reason": reason,
        "reason_code": reason_code,
        "policy": snapshot,
        "reader": READER,
        "conditions": conditions(policy_read, one_step, verdict),
        # Silence is the user's to decide, so a `not_stated` reading starts with no
        # decision and the surfaces ask for one before the step runs.
        "decision": None,
        "at": contract.isoformat(contract.utc_now()),
    }
    if verdict == VERDICT_FORBIDDEN:
        record["refusal"] = (
            "Stopped before the first request. This program's policy forbids it: \"%s\""
            % (quote or "the policy states a prohibition"))
    elif verdict == VERDICT_NOT_STATED:
        record["note"] = UNREAD_NOTE if reason_code and reason_code != "policy_silent" \
            else NOT_STATED_NOTE
    return record


# Which fields of a report a condition can be checked against. A condition the report
# cannot answer is `None`, not `False`: an unanswerable condition does not block, and it
# does not read as met either.
_REPORT_FIELD = {
    "proof_of_concept": ("poc",),
    "reproducibility": ("reproduction_steps", "reproduction"),
    "evidence_format": ("evidence", "attachments"),
}


def _satisfied(condition_id: Optional[str], report: Dict[str, Any]) -> Optional[bool]:
    """Whether this report meets one condition, or None when the report cannot say."""
    if condition_id == "ai_authorship":
        value = report.get("ai_assisted")
        return None if value is None else not bool(value)
    fields = _REPORT_FIELD.get(str(condition_id or ""))
    if not fields:
        return None
    for name in fields:
        if name in report:
            return bool(report.get(name))
    return False


def _submission(policy_read: Any, one_step: Dict[str, Any]):
    """The submission conditions, each quoted, and the verdict they produce."""
    card = policy_read.card()
    report = (one_step or {}).get("report") or {}
    rows: List[Dict[str, Any]] = []
    for entry in card.get("submission_conditions") or ():
        if entry.get("class_scoped"):
            # The sentence conditions a class of report, and the class is not in the
            # sentence: this report cannot answer it, so it is not checkable rather than
            # failed. Same shape as duplicate status or the triager's view of severity.
            satisfied: Optional[bool] = None
        else:
            satisfied = _satisfied(entry.get("id"), report)
        rows.append({
            "question": QUESTION_SUBMISSION,
            "id": entry.get("id"),
            "label": entry.get("label"),
            "quote": entry.get("quote"),
            "state": "stated",
            "class_scoped": bool(entry.get("class_scoped")),
            "satisfied": satisfied,
        })
    blocking = [row for row in rows if row.get("satisfied") is False]
    if blocking:
        first = blocking[0]
        return (rows, VERDICT_FORBIDDEN, first.get("quote"),
                "the report does not meet: %s" % (first.get("label") or first.get("id")),
                "condition_unmet")
    if card.get("truncated"):
        # The text was cut at the reader's character cap, so the conditions found are
        # what the reader saw, not what the policy says. An unread set is not a complete
        # one: the verdict is silence, and the person decides, rather than a pass on a
        # policy half of which was never read.
        return (rows, VERDICT_NOT_STATED, None,
                "the policy was cut at the reader's character cap, so the conditions it "
                "states cannot be read as the whole set: what is quoted here is what was "
                "read, and what was cut was not", "policy_truncated")
    unanswered = [row for row in rows if row.get("satisfied") is None]
    if unanswered:
        # The policy settles this and the report cannot answer it. Not a pass: a condition
        # nobody answered is not a condition the report meets. Not a refusal either: the
        # report does not fail it. The person answers once, and until they do the send waits.
        first = unanswered[0]
        return (rows, VERDICT_UNSETTLED, first.get("quote"),
                "the policy states a condition this report cannot answer: %s"
                % (first.get("label") or first.get("id")),
                "condition_not_checkable")
    if rows:
        # Quote a condition this report actually meets. Quoting the first condition in the
        # list would put a prohibition on disclosure at the top of a permitted send, which
        # reads as the thing that allowed it.
        met = [row for row in rows if row.get("satisfied") is True]
        quote = (met[0].get("quote") if met else None)
        reason = ("the policy states what a report must contain, and this report meets the "
                  "conditions it can answer" if met else
                  "the policy states conditions on a report that this report cannot answer; "
                  "none of them is a requirement it fails")
        return (rows, VERDICT_PERMITTED, quote, reason, None)
    return (rows, VERDICT_NOT_STATED, None,
            "the policy does not state what a report must contain", "policy_silent")


def _tool_class(one_step: Dict[str, Any]) -> str:
    """Which class of tool the step is, for the reading that answers its question."""
    from . import program_rules

    tool = one_step.get("tool")
    if not tool:
        return program_rules.CLASS_AUTOMATED
    try:
        return program_rules.tool_class(tool)
    except Exception:  # noqa: BLE001 - an unreadable rule table is not a permission
        return program_rules.CLASS_AUTOMATED


def conditions(policy_read: Any, one_step: Dict[str, Any], verdict: str
               ) -> List[Dict[str, Any]]:
    """The other sentences that bind this step, quoted, without changing its verdict.

    A traffic step is governed by the automation sentence, and it is also capped by the
    rate the policy states and required to identify itself if the policy says so. Those
    are conditions on a permitted step, not separate verdicts: folding them into the
    verdict would let a missing rate sentence read as "forbidden", which is the mirror
    of the trap this module avoids.
    """
    if one_step.get("question") != QUESTION_AUTOMATION:
        return []
    from . import program_rules

    tool_class = _tool_class(one_step)
    if tool_class == program_rules.CLASS_OFFLINE:
        # A local file reaches no host of the program's, so the rate and window
        # sentences do not bind it. The identification sentence can still apply.
        wanted = (QUESTION_IDENTIFICATION,)
    else:
        wanted = (QUESTION_RATE, QUESTION_WINDOW, QUESTION_IDENTIFICATION)
    found: List[Dict[str, Any]] = []
    for question in wanted:
        item = policy_read.item(question) or {}
        if item.get("state") != "stated" or not item.get("quote"):
            continue
        first = (item.get("quotes") or [{}])[0]
        found.append({
            "question": question,
            "quote": item.get("quote"),
            "section": first.get("section"),
            "source": first.get("source") or item.get("source"),
            "state": item.get("state"),
        })
    return found


def decide(reading: Dict[str, Any], *, choice: str, made_by: str = "user",
           note: Optional[str] = None, at: Any = None) -> Dict[str, Any]:
    """Record who decided a step the policy does not settle, and what they chose.

    Only a `not_stated` step takes a decision: a forbidden step has nothing to decide,
    and a permitted one has nothing to ask. The decision names the person, so a later
    reader can tell a step this app took on a policy's authority from a step the user
    chose to take in the policy's silence.
    """
    if not isinstance(reading, dict):
        raise StepError("a decision needs the reading it decides")
    verdict = reading.get("verdict")
    if verdict == VERDICT_FORBIDDEN:
        raise StepError("a forbidden step is not a decision: the policy refuses it")
    if verdict == VERDICT_PERMITTED:
        raise StepError("a permitted step needs no decision: the policy allows it")
    choice = str(choice or "").strip().lower()
    if choice not in ("proceed", "skip"):
        raise StepError("a decision is 'proceed' or 'skip', not %r" % (choice,))
    decided = dict(reading)
    decided["decision"] = {
        "made_by": str(made_by or "user"),
        "choice": choice,
        "at": contract.isoformat(at or contract.utc_now()),
        "note": str(note or "").strip() or None,
        "quote": reading.get("quote"),
        "policy_sha256": (reading.get("policy") or {}).get("policy_sha256"),
        "policy_version": (reading.get("policy") or {}).get("policy_version"),
    }
    return decided


# Who may take the decision a policy's silence leaves open. It is the person whose
# work this is, pressing a control in the app - not the agent building the step, and
# not an automated path that found a way to say "proceed".
HUMAN_APPROVERS = ("user",)

NOT_HUMAN = ("agent", "automated", "system", "machine")


def approve(reading: Dict[str, Any], *, approver: str = "user",
            at: Any = None, note: Optional[str] = None) -> Dict[str, Any]:
    """The human approval a `not_stated` or `unsettled` step needs, and only that.

    Five things are true of this approval, and each one is a way the feature could
    turn silence into permission if it were missing:

    * It exists only for `not_stated`. A stated prohibition is never approvable, so
      a forbidden step cannot carry one at all.
    * It is bound to the person. An approval attributed to the agent or to an
      automated path is refused here, not merely discouraged in a screen.
    * It carries who approved, when, which program, which step, and the version of
      the policy that was read at that moment.
    * It is not a standing grant: `approval_carries` refuses it for another step, and
      for the same step under a different policy version.
    * The step's record says it ran with a human approval, so it is never the same
      row as a step nobody decided.
    """
    if not isinstance(reading, dict):
        raise StepError("an approval needs the reading it approves")
    if reading.get("verdict") == VERDICT_FORBIDDEN:
        raise StepError("a forbidden step is not approvable: the policy states it")
    if reading.get("verdict") not in (VERDICT_NOT_STATED, VERDICT_UNSETTLED):
        raise StepError("only a step the policy does not settle needs an approval")
    who = str(approver or "").strip().lower()
    if not who or who in NOT_HUMAN:
        raise StepError("an approval is the person's, not %r" % (approver,))
    approved = decide(reading, choice="proceed", made_by=who, note=note, at=at)
    step_row = reading.get("step") or {}
    policy = reading.get("policy") or {}
    approved["decision"].update({
        "approval": "human",
        "program": reading.get("program"),
        "step": {
            "kind": step_row.get("kind"),
            "id": step_row.get("id"),
            "tool": step_row.get("tool"),
            "target": step_row.get("target"),
            # Which policy question the person was answering. The step id names the
            # tool, not the question, so without this a policy silent about three
            # things is one approval for all three. Kept beside the step rather than
            # only inside the claim hash, because the hash of a silent question is the
            # same hash whichever question was asked.
            "question": step_row.get("question"),
        },
        "policy_version": policy.get("policy_version"),
        # The claim the person answered, so a later reading of the same step under the same
        # version can tell whether it is still the same question. An approval that cannot
        # name its claim cannot cover one.
        "claim": claim_of(reading),
    })
    return approved


def claim_of(reading: Dict[str, Any]) -> Dict[str, Any]:
    """What exactly the person was asked about, in a form a later reading can be compared to.

    An approval answers one question. For an `unsettled` step the question is the set of
    conditions the policy states and the evidence could not answer, each with its sentence:
    if a different condition is unanswered, or the sentence has changed, the person was asked
    something else and their answer does not cover it.
    """
    reading = reading or {}
    unanswered = [
        {"id": row.get("id"), "quote": row.get("quote")}
        for row in (reading.get("conditions") or [])
        if isinstance(row, dict) and row.get("satisfied") is None
    ]
    unanswered.sort(key=lambda row: str(row.get("id") or ""))
    claim = {
        "verdict": reading.get("verdict"),
        "program": reading.get("program"),
        # The question itself. A step whose policy is silent about three things has one
        # verdict and one (absent) quote for all three, so without this the claim of a
        # silent question is the same claim whichever question was asked, and comparing
        # claims could not tell an answer to one from an answer to another.
        "question": reading.get("question"),
        "conditions": unanswered,
        "quote": reading.get("quote"),
    }
    claim["sha256"] = hashlib.sha256(
        json.dumps(claim, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    return claim


def _version_matches(decision: Dict[str, Any], reading: Dict[str, Any]) -> bool:
    mine = (reading.get("policy") or {}).get("policy_version") or {}
    theirs = decision.get("policy_version") or {}
    if not mine.get("kind") or not theirs.get("kind"):
        return False
    if mine.get("kind") == "hackerone_policy_version":
        return str(mine.get("id") or "") == str(theirs.get("id") or "")
    return (mine.get("sha256") or "") == (theirs.get("sha256") or "")


def approval_expiry(decision: Optional[Dict[str, Any]], reading: Dict[str, Any]) -> Optional[str]:
    """Why a recorded approval no longer covers this reading, or None when it still does.

    Named rather than silent: an answer that has expired is shown as expired, so a surface
    cannot present a stale approval as a missing one, and cannot present either as consent.
    """
    if not isinstance(decision, dict) or decision.get("approval") != "human":
        return "no_approval"
    step_row = reading.get("step") or {}
    approved_step = decision.get("step") or {}
    if str(decision.get("program") or "") != str(reading.get("program") or ""):
        return "program_changed"
    if str(approved_step.get("kind") or "") != str(step_row.get("kind") or ""):
        return "step_changed"
    if str(approved_step.get("id") or "") != str(step_row.get("id") or ""):
        return "step_changed"
    if str(approved_step.get("target") or "") != str(step_row.get("target") or ""):
        return "step_changed"
    approved_question = str(approved_step.get("question") or "")
    if not approved_question:
        # A row written before the question was kept records none, and a row that cannot
        # say which question it answered covers none. It is named for what it is rather
        # than for a change it cannot show: `question_changed` means the stored question
        # is there and differs, which is a different fact about a different row.
        return "approval_question_missing"
    if approved_question != str(step_row.get("question") or ""):
        # A different question is a different act, even on the same step: an answer to
        # "the policy says nothing about automated testing" is not an answer to "the
        # policy states no request rate".
        return "question_changed"
    if not _version_matches(decision, reading):
        return "policy_version_changed"
    if reading.get("verdict") == VERDICT_UNSETTLED:
        stored = decision.get("claim") or {}
        if not stored.get("sha256"):
            return "claim_not_recorded"
        if str(stored.get("sha256")) != str(claim_of(reading).get("sha256")):
            return "claim_changed"
    return None


def approval_carries(decision: Optional[Dict[str, Any]], reading: Dict[str, Any]) -> bool:
    """Whether an approval still covers this step, at this policy version.

    One approval covers one step at one time. The same step under a policy that has
    moved is a different question, so the approval does not travel to the new
    version and the control has to be pressed again.
    """
    return approval_expiry(decision, reading) is None


def may_run(reading: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Whether this reading lets the step run, and why not when it does not.

    One function for every surface that asks the question, so the panel and the route
    cannot answer it differently: a forbidden step never runs, and a `not_stated` one
    runs only when the user's decision to proceed is on the reading.
    """
    if not isinstance(reading, dict) or not reading.get("verdict"):
        return {"run": False, "reason": "no reading", "verdict": None}
    verdict = reading.get("verdict")
    if verdict == VERDICT_FORBIDDEN:
        return {"run": False, "reason": reading.get("refusal"), "verdict": verdict}
    if verdict == VERDICT_PERMITTED:
        return {"run": True, "reason": None, "verdict": verdict}
    decision = reading.get("decision") or {}
    if str(decision.get("choice") or "") == "proceed":
        if decision.get("approval") != "human":
            # A decision that is not the person's approval is not a decision this
            # app accepts for silence: it is the automated path approving itself.
            return {"run": False, "verdict": verdict, "needs_approval": True,
                    "reason": ("this step stands on a decision that is not the user's "
                               "approval, and silence is not permission")}
        expired = approval_expiry(decision, reading)
        if expired:
            # An answer given to another claim, another step or another policy version is not
            # consent for this one, and the record names which changed rather than saying
            # only that the approval is missing.
            return {"run": False, "verdict": verdict, "needs_approval": True,
                    "approval_expired": expired,
                    "reason": ("the approval on this step no longer covers it (%s): an answer "
                               "given to another claim, another step or another policy "
                               "version is not consent for this one" % expired)}
        return {"run": True, "reason": None, "verdict": verdict,
                "decided_by": decision.get("made_by"), "approved": True}
    return {"run": False, "reason": reading.get("note") or NOT_STATED_NOTE,
            "verdict": verdict, "needs_approval": True}


def ledger_entry(reading: Dict[str, Any]) -> Dict[str, Any]:
    """The compact record of one step, with the citation a later report needs.

    The policy text is not copied here. The quote, the section it came from, the hash
    and the version are: enough for a report to show, for every action taken, what the
    policy said at the time, without keeping a document that may have changed.
    """
    step_row = dict(reading.get("step") or {})
    policy = dict(reading.get("policy") or {})
    decision = reading.get("decision") or None
    return {
        "kind": step_row.get("kind"),
        "step_id": step_row.get("id"),
        "label": step_row.get("label"),
        "tool": step_row.get("tool"),
        "target": step_row.get("target"),
        "phase": step_row.get("phase"),
        "program": reading.get("program"),
        "question": reading.get("question"),
        "verdict": reading.get("verdict"),
        "quote": reading.get("quote"),
        "state": reading.get("state"),
        "section": reading.get("section"),
        "source": reading.get("source"),
        "reason_code": reading.get("reason_code"),
        "conditions": list(reading.get("conditions") or []),
        "inputs": reading.get("inputs") or {},
        "unestablished": list(reading.get("unestablished") or []),
        "inputs_note": reading.get("inputs_note"),
        "decision": decision,
        "at": reading.get("at"),
        "policy": {
            "policy_sha256": policy.get("policy_sha256"),
            "policy_version": policy.get("policy_version"),
            "read_at": policy.get("read_at"),
            "source": policy.get("source"),
            "reader": policy.get("reader"),
        },
    }


def summary(entries: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Counts over a ledger, and the line a report opens with."""
    rows = [row for row in (entries or ()) if isinstance(row, dict)]
    counts = {verdict: 0 for verdict in VERDICTS}
    decided = 0
    for row in rows:
        verdict = str(row.get("verdict") or "")
        if verdict in counts:
            counts[verdict] += 1
        if (row.get("decision") or {}).get("choice"):
            decided += 1
    return {
        "steps": len(rows),
        "permitted": counts[VERDICT_PERMITTED],
        "forbidden": counts[VERDICT_FORBIDDEN],
        "not_stated": counts[VERDICT_NOT_STATED],
        "unsettled": counts[VERDICT_UNSETTLED],
        "decided_by_user": decided,
        "programs": sorted({str(row.get("program") or "") for row in rows if row.get("program")}),
    }


def report(entries: Sequence[Dict[str, Any]], program: Optional[str] = None) -> str:
    """The citation list a later report carries: one line per step, with its sentence."""
    rows = [row for row in (entries or ()) if isinstance(row, dict)]
    if program:
        rows = [row for row in rows if str(row.get("program") or "") == str(program)]
    lines = ["# Every step, and the policy sentence that governed it", ""]
    counts = summary(rows)
    lines.append(
        "%d step(s): %d permitted, %d forbidden, %d not stated, %d unsettled (%d decided by "
        "the user)."
        % (counts["steps"], counts["permitted"], counts["forbidden"],
           counts["not_stated"], counts["unsettled"], counts["decided_by_user"]))
    lines.append("")
    for row in rows:
        policy = row.get("policy") or {}
        version = policy.get("policy_version") or {}
        named = version.get("created_at") or version.get("sha256") or "unversioned"
        lines.append("## %s %s - %s" % (
            row.get("at") or "", row.get("label") or row.get("step_id") or row.get("kind") or "",
            str(row.get("verdict") or "").replace("_", " ")))
        lines.append("- program: %s" % (row.get("program") or "unknown"))
        if row.get("tool"):
            lines.append("- tool: %s" % row["tool"])
        if row.get("target"):
            lines.append("- target: %s" % row["target"])
        lines.append("- question: %s" % (row.get("question") or ""))
        lines.append("- policy said: \"%s\"" % (row.get("quote") or "nothing this step read"))
        if row.get("section"):
            lines.append("- section: %s" % row["section"])
        decision = row.get("decision") or {}
        if decision.get("choice"):
            lines.append("- decided by %s: %s (%s)" % (
                decision.get("made_by"), decision.get("choice"), decision.get("at")))
        lines.append("- policy version: %s, read %s" % (named, policy.get("read_at") or "unknown"))
        inputs = row.get("inputs") or {}
        if inputs:
            lines.append("- inputs: " + ", ".join(
                "%s %s" % (name, (inputs.get(name) or {}).get("state"))
                for name in inputs))
        if row.get("inputs_note"):
            lines.append("- %s" % row["inputs_note"])
        lines.append("")
    return "\n".join(lines)
