# -*- coding: utf-8 -*-
"""The cadence a program's own policy allows, and nothing faster.

A scheduled pass is a standing claim: this program may receive work every so often,
unattended, over the assets it lists. Three things can make that claim false, and each
one is answered from the policy text rather than from this app's habits:

* **the policy forbids automation** - the program is refused by name, with the sentence
  that refuses it. A refused program is not "unscheduled": it is a prohibition, and a
  prohibition is never a scheduling question.
* **the policy states no rate** - the program is not scheduled. There is no default
  interval in this module and there is no global one: an interval this app picked would
  be this app's pace sent under a program's name, which is the failure `engine.estate`
  already refuses for a single run.
* **the reading cannot carry a standing decision** - no policy text, no profile, a stale
  or changed reading, an automation posture the policy does not state. A schedule
  outlives the request that made it, so it needs a reading that is current and a person's
  parse of it; a keyword match alone is enough to refuse and not enough to schedule.

The pace is not invented either. `engine.estate` already computes the one number a run
paces itself by - the smaller of the policy's own cap and one new host every
`ESTATE_MIN_SECONDS_PER_HOST` seconds - and a pass's own paced window is what this module
uses as the gap before the next pass. Two passes therefore never overlap, and the
policy's rate is not exceeded across the boundary between them. The window is a lower
bound whenever the asset list carries a wildcard, because a wildcard stands for hosts
nobody has enumerated; a lower bound is not an interval, and such a plan does not fire.

Nothing here sends a request, starts a process, or reads a policy: the caller hands in
the `engine.policy_read.PolicyRead` it already holds, so this module cannot cost a second
read and cannot disagree with the gate that let the step through.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import contract, counts, estate, program_profiles

READER = "cadence/1"

# A plan's state, and the three claims it keeps apart. `refused` is a prohibition the
# policy states; `unscheduled` is a silence in the policy or a reading that cannot carry
# a standing decision; `scheduled` is the only state that carries a pace.
SCHEDULED = "scheduled"
UNSCHEDULED = "unscheduled"
REFUSED = "refused"
STATES = (SCHEDULED, UNSCHEDULED, REFUSED)

REFUSAL = "refusal"
SILENCE = "silence"

# The reasons a program is not scheduled. Each one is a different claim, and none of
# them is a default: a program with no reason code would be a program this module
# scheduled without saying why, which is the one outcome it must not produce.
POLICY_NOT_HELD = "policy_not_held"
POLICY_STALE = "policy_stale"
POLICY_CHANGED = "policy_changed"
POLICY_UNDATED = "policy_undated"
NO_PROFILE = "no_profile"
AUTOMATION_FORBIDDEN = "automation_forbidden"
AUTOMATION_NOT_STATED = "automation_not_stated"
AUTOMATION_NEEDS_DECISION = "automation_needs_decision"
RATE_NOT_STATED = "rate_not_stated"
RATE_DISPUTED = "rate_disputed"
ASSETS_UNKNOWN = "assets_unknown"
NO_ASSETS = "no_assets"
TOOL_VERSION_UNKNOWN = "tool_version_unknown"

KINDS = {
    POLICY_NOT_HELD: SILENCE,
    POLICY_STALE: REFUSAL,
    POLICY_CHANGED: REFUSAL,
    POLICY_UNDATED: REFUSAL,
    NO_PROFILE: SILENCE,
    AUTOMATION_FORBIDDEN: REFUSAL,
    AUTOMATION_NOT_STATED: SILENCE,
    AUTOMATION_NEEDS_DECISION: SILENCE,
    RATE_NOT_STATED: SILENCE,
    RATE_DISPUTED: SILENCE,
    ASSETS_UNKNOWN: SILENCE,
    NO_ASSETS: SILENCE,
    TOOL_VERSION_UNKNOWN: SILENCE,
}

# The freshness states a standing schedule may stand on. `expired`, `changed` and an
# undated profile with no re-read are the states that stop a step today; a schedule
# stops on them too, and it stops harder, because nobody is watching it fire.
FRESH_STATES = ("fresh", "reread", "current_by_construction")

# The asset row keys HackerOne and the local engagement files use for one asset. Read in
# this order, because the first two are the endpoint and the third is only a label.
ENDPOINT_KEYS = ("endpoint", "value", "identifier", "asset_identifier", "target")
TYPE_KEYS = ("type", "asset_type", "asset_type_name")

# An asset row may say it is out of scope or not eligible for a report. Both are
# exclusions the program states, so both are recorded rather than dropped.
EXCLUDED_OUT_OF_SCOPE = "out_of_scope"
EXCLUDED_NOT_SUBMITTABLE = "not_eligible_for_submission"
EXCLUDED_NO_ENDPOINT = "no_endpoint"

WILDCARD_TYPES = ("wildcard", "wild_card", "url_wildcard")

# How many asset rows a run record keeps beside the hash of the whole list. The history
# document is capped in bytes and one program's list can run to hundreds of rows, so a
# long list is named by its hash and its count and not copied into every pass.
KEPT_ASSET_ROWS = 50


def _now(now: Any = None) -> str:
    """The instant a plan or a due check stands on, as the record writes instants.

    A caller may hand in a moment or a stamp it already holds; both are written the same
    way, because two spellings of one instant compare unequal as strings and every
    "is it due yet" question in this module is a string comparison.
    """
    if isinstance(now, str) and now.strip():
        return now.strip()
    return contract.isoformat(now or contract.utc_now())


def _sentence(text: str) -> str:
    return " ".join(str(text or "").split())


def _asset_endpoint(row: Mapping[str, Any]) -> Optional[str]:
    for key in ENDPOINT_KEYS:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _asset_type(row: Mapping[str, Any]) -> str:
    for key in TYPE_KEYS:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return "unknown"


def scope_of(assets: Optional[Iterable[Any]]) -> Dict[str, Any]:
    """The assets a pass may touch, the ones it may not, and why.

    An asset the program lists as out of scope, or as not eligible for a submission, is
    excluded here and named with the reason. An asset with no endpoint is excluded as
    `no_endpoint` rather than guessed at. The hash is taken over the included assets
    only, in a fixed order, so two passes are the same scope exactly when they would
    touch the same list.
    """
    included: List[Dict[str, Any]] = []
    excluded: List[Dict[str, Any]] = []
    wildcards = 0
    for row in assets or ():
        if not isinstance(row, Mapping):
            excluded.append({"asset": str(row), "why": EXCLUDED_NO_ENDPOINT})
            continue
        endpoint = _asset_endpoint(row)
        kind = _asset_type(row)
        if row.get("in_scope") is False:
            excluded.append({"asset": endpoint or kind, "why": EXCLUDED_OUT_OF_SCOPE})
            continue
        if row.get("eligible_for_submission") is False:
            excluded.append({"asset": endpoint or kind,
                             "why": EXCLUDED_NOT_SUBMITTABLE})
            continue
        if not endpoint:
            excluded.append({"asset": kind, "why": EXCLUDED_NO_ENDPOINT})
            continue
        if kind in WILDCARD_TYPES or "*" in endpoint:
            wildcards += 1
        included.append({"type": kind, "endpoint": endpoint})
    included.sort(key=lambda item: (item["type"], item["endpoint"]))
    return {
        "assets": len(included),
        "included": included,
        "excluded": excluded,
        "wildcards": wildcards,
        "sha256": _scope_sha(included),
        # A wildcard stands for hosts nobody has enumerated, so a count of asset rows is
        # a lower bound on the requests a pass will send.
        "count_is_lower_bound": bool(wildcards),
    }


def _scope_sha(included: Sequence[Mapping[str, Any]]) -> Optional[str]:
    if not included:
        return None
    material = "\n".join("%s|%s" % (item.get("type"), item.get("endpoint"))
                         for item in included)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def tools_of(tools: Optional[Iterable[Any]]) -> Dict[str, Any]:
    """The tools a pass would run, with a version each, and the hash that names them.

    A tool without a version is not a defect to fix later: two runs of the same tool at
    two versions are two measurements, and a run whose tool version nobody recorded
    cannot be compared with anything. So an unversioned tool is a reason not to
    schedule, not a tool that runs anyway.
    """
    kept: List[Dict[str, str]] = []
    problems: List[Dict[str, str]] = []
    for tool in tools or ():
        if isinstance(tool, str):
            tool = {"id": tool}
        if not isinstance(tool, Mapping):
            continue
        tool_id = str(tool.get("id") or tool.get("tool_id") or "").strip()
        version = str(tool.get("version") or tool.get("tool_version") or "").strip()
        if not tool_id:
            continue
        if not version:
            problems.append({"tool": tool_id, "why": TOOL_VERSION_UNKNOWN})
            continue
        kept.append({"id": tool_id, "version": version})
    kept.sort(key=lambda item: (item["id"], item["version"]))
    material = "\n".join("%s@%s" % (item["id"], item["version"]) for item in kept)
    return {
        "tools": kept,
        "sha256": (hashlib.sha256(material.encode("utf-8")).hexdigest() if kept else None),
        "problems": problems,
    }


def stated_rate(read: Any) -> Dict[str, Any]:
    """The rate the policy text states, the sentence it is in, and any dispute.

    The number is read from the policy's own words with the reader `engine.estate`
    already paces runs by, so one sentence cannot be read two ways in two places. It is
    then checked against the card's own `request_rate` line, which is a second parse of
    the same bytes: when one says a number and the other says the policy states none,
    the two readings disagree and neither is promoted over the other. A disagreement is
    a person's re-read, not a number this module chooses between.
    """
    text = str(getattr(read, "text", None) or "")
    item = {}
    try:
        item = read.item("request_rate") or {}
    except Exception:  # noqa: BLE001 - a card that cannot be built is no reading
        item = {}
    found = estate.RATE_RE.search(text)
    cap = None
    quote = None
    if found:
        try:
            count = float(found.group(1))
        except (TypeError, ValueError):
            count = 0.0
        if count > 0:
            cap = round(count / estate.WINDOW_SECONDS[found.group(2).lower()], 6)
            quote = _sentence(_sentence_of(text, found.start()))
    state = str(item.get("state") or "")
    card_says_stated = state == "stated"
    if cap is None and card_says_stated:
        # The card found a rate and this reader found no number in the same text. The
        # card may be quoting a requirement ("throttle all testing") rather than a
        # number, so this is not evidence the number is there.
        return {
            "stated": False,
            "per_second": None,
            "quote": item.get("quote"),
            "section": item.get("section"),
            "disputed": True,
            "reason": RATE_DISPUTED,
            "sentence": (
                "The card reads this policy as stating a rate and no number is in the text "
                "for this reader: the two readings of the same bytes disagree, so no pace "
                "is taken from either."),
        }
    if cap is not None and state and state != "stated":
        return {
            "stated": False,
            "per_second": None,
            "quote": quote,
            "section": None,
            "disputed": True,
            "reason": RATE_DISPUTED,
            "sentence": (
                "The policy text carries %r and the card reads this policy as stating no "
                "rate: the two readings of the same bytes disagree, so no pace is taken "
                "from either." % (quote or "")),
        }
    if cap is None:
        return {
            "stated": False,
            "per_second": None,
            "quote": item.get("quote"),
            "section": item.get("section"),
            "disputed": False,
            "reason": RATE_NOT_STATED,
            "sentence": (
                "The policy states no request rate, and this module has no default: a pace "
                "this app picked would be this app's rate sent under the program's name."),
        }
    return {
        "stated": True,
        "per_second": cap,
        "quote": quote,
        "section": item.get("section"),
        "disputed": False,
        "reason": None,
        "sentence": "The policy states %s." % (quote or ""),
    }


def _sentence_of(text: str, at: int) -> str:
    """The sentence a match sits in, from the text, for the record to quote."""
    start = max(text.rfind(". ", 0, at), text.rfind("\n", 0, at), text.rfind("• ", 0, at))
    end = len(text)
    for stop in (". ", "\n", "! "):
        found = text.find(stop, at)
        if found != -1:
            end = min(end, found + len(stop))
    return text[start + 1:end].strip()


def plan(
    read: Any,
    *,
    assets: Optional[Iterable[Any]] = None,
    tools: Optional[Iterable[Any]] = None,
    planned_requests: Optional[int] = None,
    now: Any = None,
) -> Dict[str, Any]:
    """One program's cadence: scheduled with a pace, unscheduled, or refused.

    `read` is the one `PolicyRead` this program was read as. `assets` is the program's
    own asset list as the scope lookup returned it; `tools` is what a pass would run.
    `planned_requests` overrides the request count when the caller has enumerated the
    hosts a wildcard stands for, which is the only way a plan with a wildcard in it can
    carry a number instead of a lower bound.
    """
    handle = str(getattr(read, "program", None) or "").strip() or None
    blockers: List[Dict[str, Any]] = []
    version = read.version() if hasattr(read, "version") else {}
    freshness = read.profile_freshness() if hasattr(read, "profile_freshness") else {}
    profile = getattr(read, "profile", None)
    text = str(getattr(read, "text", None) or "")

    if not text.strip():
        blockers.append(_blocker(POLICY_NOT_HELD,
                                 "No policy text was read for this program, so no sentence "
                                 "of its policy can be quoted as allowing a schedule."))

    state = str((freshness or {}).get("state") or "")
    # The age of a reading is a question about a profile. With no profile there is nothing
    # to age, and calling that "undated" would report a stale reading where the truth is
    # that nobody read the policy at all - a different claim with a different fix.
    if text.strip() and profile is not None:
        if state == "changed":
            blockers.append(_blocker(POLICY_CHANGED,
                                     str((freshness or {}).get("note") or
                                         "The policy changed since the profile was read.")))
        elif state == "expired":
            blockers.append(_blocker(POLICY_STALE,
                                     str((freshness or {}).get("note") or
                                         "The profile is too old to stand on and the policy "
                                         "was not re-read.")))
        elif state not in FRESH_STATES:
            blockers.append(_blocker(POLICY_UNDATED,
                                     str((freshness or {}).get("note") or
                                         "The reading carries no date it was read and was "
                                         "not re-read for this plan.")))

    if profile is None:
        blockers.append(_blocker(NO_PROFILE,
                                 "Nobody has profiled this program. A schedule is a standing "
                                 "decision, so it stands on a person's reading of the policy "
                                 "and not on a keyword match."))

    automation = _automation(read, profile)
    if automation["status"] == "blocked":
        blockers.append(_blocker(AUTOMATION_FORBIDDEN,
                                 str(automation.get("message") or
                                     "The policy forbids automated testing."),
                                 quote=automation.get("quote")))
    elif automation["status"] != "allowed":
        blockers.append(_blocker(
            AUTOMATION_NOT_STATED if automation["status"] == "unknown"
            else AUTOMATION_NEEDS_DECISION,
            str(automation.get("message") or
                "The policy does not state that automated testing may run, and a schedule "
                "is not a decision this module may make."),
            quote=automation.get("quote")))

    rate = stated_rate(read)
    scope = scope_of(assets)
    tool_block = tools_of(tools)
    # A refusal is the answer to "why is this program not scheduled", and asking the
    # scheduling questions of a program the policy forbids would report a silence beside a
    # prohibition - the two look alike in a list, and only one of them is a thing to fix.
    # So the pace, the scope and the tools are asked only once nothing has refused it.
    if not any(item.get("kind") == REFUSAL for item in blockers):
        if rate.get("disputed"):
            blockers.append(_blocker(RATE_DISPUTED, rate["sentence"], quote=rate.get("quote")))
        elif not rate.get("stated"):
            blockers.append(_blocker(RATE_NOT_STATED, rate["sentence"], quote=rate.get("quote")))
        if assets is None:
            blockers.append(_blocker(ASSETS_UNKNOWN,
                                     "No asset list was supplied, so there is no scope to run "
                                     "against and nothing for a schedule to cover."))
        elif scope["assets"] == 0:
            blockers.append(_blocker(NO_ASSETS,
                                     "The asset list carries nothing this pass may touch: every "
                                     "row is out of scope, not submittable, or has no endpoint."))
        for problem in tool_block["problems"]:
            blockers.append(_blocker(TOOL_VERSION_UNKNOWN,
                                     "The tool %r carries no version, and a run whose tool "
                                     "version nobody recorded cannot be compared with anything."
                                     % problem["tool"]))

    pace = _pace(rate, scope, planned_requests)
    state_out = _state_of(blockers)
    document = {
        "reader": READER,
        "plan_id": None,
        "program": handle,
        "state": state_out,
        "blockers": blockers,
        "reasons": [item["code"] for item in blockers],
        "sentence": _plan_sentence(handle, state_out, blockers, pace),
        "policy": {
            "sha256": (version or {}).get("sha256"),
            "version": version or {},
            "source": getattr(read, "source", None),
            "read_at": getattr(read, "read_at", None),
            "chars": len(text),
            "freshness": freshness or {},
        },
        "automation": automation,
        "rate": rate,
        # What binds a pass besides its verdict: the window it may run in and the way it
        # must identify itself. They travel with the plan as conditions, quoted, because a
        # step permitted at 5 requests per second has to say so on the step.
        "conditions": _conditions(read),
        "scope": {key: value for key, value in scope.items() if key != "included"},
        "assets": scope["included"],
        "tools": tool_block["tools"],
        "tools_sha256": tool_block["sha256"],
        "pace": pace,
        "generated_at": _now(now),
    }
    document["plan_id"] = plan_id(document)
    return document


def _automation(read: Any, profile: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """What the policy says about automated testing, in the gate's own vocabulary."""
    verdict: Dict[str, Any] = {}
    try:
        verdict = read.verdict() or {}
    except Exception:  # noqa: BLE001 - a gate that cannot answer is no answer
        verdict = {}
    status = str(verdict.get("status") or "unknown")
    item = {}
    try:
        item = read.item("automated_testing") or {}
    except Exception:  # noqa: BLE001
        item = {}
    return {
        "status": status,
        "state": item.get("state"),
        "quote": verdict.get("quote") or item.get("quote"),
        "section": item.get("section"),
        "message": verdict.get("message") or item.get("note"),
        "decided_by": verdict.get("decided_by") or ("profile" if profile else "policy_text"),
        "needs_validation": bool(verdict.get("needs_validation")),
    }


def _conditions(read: Any) -> Dict[str, Any]:
    """The policy's own sentences that bind a pass: its window, and its identification.

    Read from the one parse this plan stands on, so the plan cannot quote a sentence the
    gate did not see. A question the card does not answer is `None` here rather than an
    empty condition that reads as satisfied.
    """
    out: Dict[str, Any] = {}
    for name in ("testing_window", "required_identification"):
        try:
            item = read.item(name) or {}
        except Exception:  # noqa: BLE001 - a card that cannot be built answers nothing
            item = {}
        if item:
            out[name] = {key: item.get(key) for key in ("state", "quote", "section")}
    return out


def _pace(rate: Mapping[str, Any], scope: Mapping[str, Any],
          planned_requests: Optional[int]) -> Dict[str, Any]:
    """The pace a pass runs at, and the gap before the next one.

    The gap is the pass's own paced window: the time its requests take at the rate
    `engine.estate` computed. A caller that enumerated the hosts behind a wildcard
    passes `planned_requests`; without it the count is the asset rows, which is a lower
    bound whenever a wildcard is in the list.
    """
    cap = rate.get("per_second")
    if not cap:
        return {
            "known": False,
            "per_second": None,
            "interval_seconds": None,
            "reason": rate.get("reason") or RATE_NOT_STATED,
            "sentence": "No pace: the policy states no rate this plan can stand on.",
        }
    requests = planned_requests
    basis = "the requests the caller enumerated"
    if requests is None:
        requests = scope.get("assets") or 0
        basis = "one root request per asset row"
        if scope.get("count_is_lower_bound"):
            basis = ("one root request per asset row, and a wildcard stands for hosts "
                     "nobody enumerated")
    if not requests:
        # No requests is not a window of zero seconds: zero is a measurement, and a plan
        # that has not counted what it will send has no number to pace by.
        return {
            "known": False,
            "per_second": None,
            "interval_seconds": None,
            "reason": ASSETS_UNKNOWN if not scope.get("assets") else NO_ASSETS,
            "sentence": ("No pace: the plan has counted no requests to pace, so there is no "
                         "window and no gap before the next pass."),
        }
    paced = estate.rate_for({"request_rate": {"state": "stated",
                                              "quote": rate.get("quote")}},
                            int(requests))
    if paced.get("problems"):
        return {
            "known": False,
            "per_second": None,
            "interval_seconds": None,
            "reason": RATE_NOT_STATED,
            "sentence": paced["problems"][0],
        }
    return {
        "known": True,
        "planned_requests": int(requests),
        "planned_requests_basis": basis,
        "count_is_lower_bound": bool(scope.get("count_is_lower_bound")
                                     and planned_requests is None),
        "cap_per_second": paced.get("cap_per_second"),
        "per_second": paced.get("per_second"),
        "interval_seconds": paced.get("window_seconds"),
        "interval_basis": paced.get("basis"),
        "quote": rate.get("quote"),
        "sentence": (
            "%d request(s) at %.3g per second is a window of %.1f s, and that window is the "
            "gap before the next pass: two passes never overlap and the policy's rate is "
            "not exceeded across the boundary."
            % (int(requests), paced.get("per_second") or 0.0,
               paced.get("window_seconds") or 0.0)),
    }


def _blocker(code: str, sentence: str, *, quote: Optional[str] = None) -> Dict[str, Any]:
    return {
        "code": code,
        "kind": KINDS.get(code, SILENCE),
        "sentence": _sentence(sentence),
        "quote": quote or None,
    }


def _state_of(blockers: Sequence[Mapping[str, Any]]) -> str:
    if any(item.get("kind") == REFUSAL for item in blockers):
        return REFUSED
    if blockers:
        return UNSCHEDULED
    return SCHEDULED


def _plan_sentence(handle: Optional[str], state: str,
                   blockers: Sequence[Mapping[str, Any]],
                   pace: Mapping[str, Any]) -> str:
    name = handle or "this program"
    if state == SCHEDULED:
        return "%s is scheduled: %s" % (name, pace.get("sentence") or "")
    first = blockers[0] if blockers else {}
    verb = "is refused" if state == REFUSED else "is not scheduled"
    return "%s %s: %s" % (name, verb, first.get("sentence") or "")


def plan_id(document: Mapping[str, Any]) -> str:
    """A plan's identity: the program, the policy version, the scope and the tools.

    Two plans with one id would authorise the same work on the same bytes, so a schedule
    that changes any of the four is a different plan and its id says so. A component
    that is unknown is written as unknown rather than left out, because a hash over a
    missing field and a hash over an empty one are the same bytes.
    """
    policy = (document.get("policy") or {}).get("sha256") or "unknown"
    scope = (document.get("scope") or {}).get("sha256") or "unknown"
    tools = document.get("tools_sha256") or "unknown"
    material = "|".join([str(document.get("program") or ""), str(policy), str(scope),
                         str(tools)])
    return "c_" + hashlib.sha1(material.encode("utf-8")).hexdigest()[:14]


def due(plan: Mapping[str, Any], *, last_finished_at: Optional[str] = None,
        now: Any = None, window_allowed: bool = False) -> Dict[str, Any]:
    """Whether this plan's next pass is due, and the reason when it is not.

    A plan that is not scheduled is never due: a refusal is not a slow schedule. A plan
    whose window is a lower bound is never due either, because a lower bound is not an
    interval and firing on one would overlap the pass before it. A policy that states a
    testing window is not encoded into an automatic fire: the window travels with the
    plan as a condition and a person schedules inside it.
    """
    state = str(plan.get("state") or "")
    if state != SCHEDULED:
        return {"due": False, "state": state, "reason": state,
                "sentence": str(plan.get("sentence") or "")}
    pace = plan.get("pace") or {}
    if pace.get("count_is_lower_bound"):
        return {"due": False, "state": state, "reason": "interval_is_a_lower_bound",
                "sentence": ("The pass's window is a lower bound: the asset list carries a "
                             "wildcard nobody enumerated, so no gap is established and "
                             "nothing fires on a guess.")}
    interval = pace.get("interval_seconds")
    if not interval:
        return {"due": False, "state": state, "reason": "no_interval",
                "sentence": "The plan carries no interval, so nothing can be due."}
    window = _window(plan)
    if window.get("state") == "stated" and not window_allowed:
        return {"due": False, "state": state, "reason": "testing_window_not_encoded",
                "sentence": ("The policy states a testing window (%r) and this plan does "
                             "not encode it, so no pass fires automatically."
                             % (window.get("quote") or "")),
                "window": window}
    if not last_finished_at:
        return {"due": True, "state": state, "reason": "first_pass",
                "next_fire_at": _now(now), "interval_seconds": interval,
                "sentence": "No pass has run under this plan, so the first one is due now."}
    next_fire = _plus_seconds(last_finished_at, float(interval))
    moment = _now(now)
    # Two stamps of one instant are not one string: one may carry milliseconds and the
    # other not, and "2026-12-31T00:00:00Z" sorts after "2026-12-31T00:00:00.000Z" as
    # text. A due check that compared them as text would fire a pass early or hold it
    # for good, so the two are parsed and compared as instants.
    reached = _at_or_after(moment, next_fire)
    return {
        "due": reached,
        "state": state,
        "reason": None if reached else "not_yet",
        "next_fire_at": next_fire,
        "interval_seconds": interval,
        "sentence": ("The last pass finished at %s and the plan's own window is %.1f s, so "
                     "the next one is due at %s."
                     % (last_finished_at, float(interval), next_fire)),
    }


def _window(plan: Mapping[str, Any]) -> Dict[str, Any]:
    """The testing window the policy states, when it states one."""
    conditions = plan.get("conditions") or {}
    item = conditions.get("testing_window") or {}
    if not isinstance(item, Mapping):
        return {"state": None}
    return dict(item)


def _at_or_after(moment: str, reference: str) -> bool:
    """Whether one stamp is at or after another, as instants and not as text."""
    import datetime

    def parse(value: str) -> Optional[datetime.datetime]:
        text = str(value or "").strip().replace("Z", "+00:00")
        try:
            parsed = datetime.datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.timezone.utc)

    left, right = parse(moment), parse(reference)
    if left is None or right is None:
        # An instant this module cannot read is not evidence that time has passed.
        return False
    return left >= right


def _plus_seconds(stamp: str, seconds: float) -> str:
    import datetime

    text = str(stamp or "").strip().replace("Z", "+00:00")
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        return str(stamp)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return contract.isoformat(moment + datetime.timedelta(seconds=seconds))


def population(plans: Sequence[Mapping[str, Any]],
               total: Optional[int] = None) -> Dict[str, Any]:
    """How many programs are scheduled, and how many are not, with their denominators.

    Two counts, both kept, because they answer different questions and neither is the
    other. `by_state` partitions the programs a plan was asked for. `by_reason` counts
    every silence and every refusal, and a program may carry more than one, so it can sum
    past the unscheduled count: it is a count of reasons, not of programs, and it says so.
    """
    planned = list(plans or ())
    by_state = {state: 0 for state in STATES}
    by_reason: Dict[str, int] = {}
    for plan_doc in planned:
        state = str(plan_doc.get("state") or "")
        if state in by_state:
            by_state[state] += 1
        for code in plan_doc.get("reasons") or ():
            by_reason[str(code)] = by_reason.get(str(code), 0) + 1
    out = {
        "population": "programs a cadence plan was asked for",
        "planned": counts.counter("programs_planned", len(planned),
                                  population="programs a cadence plan was asked for"),
        "by_state": {state: counts.counter(
            "programs_%s" % state, value,
            population="programs a cadence plan was asked for") for state, value in
            by_state.items()},
        "by_reason": {code: counts.counter(
            "programs_%s" % code, value,
            population="reasons a program is not scheduled (a program may carry more than one)")
            for code, value in sorted(by_reason.items())},
        "note": ("by_state partitions the programs a plan was asked for; by_reason counts "
                 "reasons, and one program can carry more than one."),
    }
    if total is not None:
        listed = int(total)
        out["listed"] = counts.counter(
            "programs_listed", listed,
            population="programs in the deployment's own list")
        out["not_planned"] = counts.counter(
            "programs_not_planned", max(0, listed - len(planned)),
            population="programs in the deployment's own list with no plan asked for",
            note=("no policy text is held for these here, so nothing about them is decided "
                  "and nothing is assumed: they are neither scheduled nor refused"))
    return out


def record(book: Any, plan: Mapping[str, Any], *, target: str, at: str,
           policy_text: str,
           findings: Optional[Iterable[Dict[str, Any]]] = None,
           tools_run: Optional[Iterable[Dict[str, Any]]] = None,
           route: str = "cadence", **kwargs: Any) -> Optional[Dict[str, Any]]:
    """Keep one asset's pass in the run history, under the plan that authorised it.

    The run carries the plan's identity - its policy hash, its scope hash and its tool
    hash - so a later comparison can refuse two passes that were not made on the same
    three things. A plan that is not scheduled records nothing: a refusal is not a run.
    """
    if str(plan.get("state") or "") != SCHEDULED:
        return None
    entry = book.record(
        policy={"text": policy_text,
                "source": (plan.get("policy") or {}).get("source"),
                "read_at": (plan.get("policy") or {}).get("read_at")},
        program=plan.get("program"),
        target=target,
        route=route,
        findings=list(findings or ()),
        tools=list(tools_run or ()),
        at=at,
        # The hash always; the list itself only when it is short enough that reading it
        # back is worth the bytes the history is capped in.
        scope_sha256=(plan.get("scope") or {}).get("sha256"),
        scope_assets=(list(plan.get("assets") or ())
                      if len(plan.get("assets") or ()) <= KEPT_ASSET_ROWS else None),
        schedule={
            "plan_id": plan.get("plan_id"),
            "interval_seconds": (plan.get("pace") or {}).get("interval_seconds"),
            "per_second": (plan.get("pace") or {}).get("per_second"),
            "policy_sha256": (plan.get("policy") or {}).get("sha256"),
            "scope_sha256": (plan.get("scope") or {}).get("sha256"),
        },
        **kwargs,
    )
    if entry is None:
        return None
    from . import history as history_module

    # The record keeps no copy of its identity, so the caller that just wrote it is handed
    # the derived one: a caller that had to re-derive it could get a different answer from
    # a different set of fields.
    return dict(entry, identity=history_module.identity_of(entry))
