# -*- coding: utf-8 -*-
"""What a confirmed finding settles for, and what refuses it.

Three questions, asked in the order that keeps the answer honest.

**Is it billable?** Not because someone says so. A finding is billable when the
run's verdict is `found` - the verdict engine's word for a finding that carries
what produced it - and the finding carries the Evidence-First Finding Contract:
the exact input stored with its hash, a control that fired, the scope the run
stood inside, the build that produced it. Both are read from the run and from
the finding, and `confirm` answers this question and nothing else. A run whose
verdict is `no_finding_in_checked_scope` is work the subscription already paid
for; it is not a finding, so there is nothing here to settle.

**What is being settled?** Two routes, and both stay inside the platform's
rules rather than around them:

  service_invoice   a fee for work, invoiced on a confirmed finding. It is not a
                    share of a reward: the reward is between the program and the
                    member who reported it, and the invoice is between the member
                    and whoever did the work.
  bounty_split      the customer invites the account as a collaborator on their
                    own report, on a program that enables collaboration, at an
                    agreed percentage. The platform pays the split; the reporter
                    adds the collaborator; nothing is split retroactively.

**Which platform's rule applies?** The split route is the platform's own, so the
rule for it comes from that platform's profile (`engine.platform_profile`) and
not from this module. HackerOne splits a reward by a whole percentage of it;
Intigriti splits by weights, which may be fractional, with a floor of one
percent, a ceiling of nine collaborators and a requirement that every
collaborator already holds access to the program. A settlement on a platform
this build holds no profile for is refused rather than handed whichever rule
was documented first.

**What does the record say?** Who ran the scan, who submits, whether the tool is
disclosed, whether the program enables collaboration, which route, which
platform, what the AI record says where the platform makes it a condition, and
the share where one applies. A settlement missing a field its route requires is
refused, never defaulted, because every one of those fields is a fact somebody
would otherwise assume in the direction that suits them.

What this module does not do: it does not send anything. There is no submit step
here, and `engine.hackerone_submit` is not imported, because the member who ran
the scan is the member who submits. A product that filed on a customer's behalf
would be submitting one person's work under another's name, which is the line
the platform's own conduct rules draw. This module also does not price anything
and does not touch a payment processor: it records which route was agreed and on
what terms.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from engine import container
from engine import evidence_contract
from engine import platform_profile
from engine import verdict as verdict_model

SERVICE_INVOICE = "service_invoice"
BOUNTY_SPLIT = "bounty_split"

MODES = (SERVICE_INVOICE, BOUNTY_SPLIT)

COLLABORATION_ENABLED = "enabled"
COLLABORATION_DISABLED = "disabled"
COLLABORATION_UNKNOWN = "unknown"

COLLABORATION_STATES = (
    COLLABORATION_ENABLED,
    COLLABORATION_DISABLED,
    COLLABORATION_UNKNOWN,
)

# The fields every settlement record carries. `ran_by` and `submits` are two
# fields on purpose: they have to agree, and a record that cannot show them
# agreeing is a record of the thing the conduct rules forbid.
FIELDS = ("ran_by", "submits", "tool_disclosed", "program_collaboration", "mode")

# What each route needs on top of those.
ROUTE_FIELDS = {
    SERVICE_INVOICE: (),
    BOUNTY_SPLIT: ("ratio", "report"),
}

# Why a finding was confirmed, or not. A closed set: a reason a reader cannot
# look up is a sentence nobody can act on.
CONFIRM_REASONS = (
    "reproducible_evidence",
    "not_found",
    "no_finding",
    "finding_not_named",
    "no_contract",
    "contract_incomplete",
)

# Why a settlement was refused. Each one is a fact the record was missing, or a
# combination the platform's rules do not allow.
REASONS = (
    "settled",
    "finding_not_confirmed",
    "unknown_mode",
    "platform_unknown",
    "missing_field",
    "submitter_is_not_runner",
    "tool_not_disclosed",
    "collaboration_unknown",
    "collaboration_disabled",
    "ratio_missing",
    "ratio_invalid",
    "report_missing",
    "share_on_service_invoice",
    "split_unavailable_on_platform",
    "too_many_collaborators",
    "collaborator_access_unverified",
    "ai_record_missing",
    "ai_record_incomplete",
)


class SettlementError(ValueError):
    """A settlement this build cannot record, with the reason it names."""


# --------------------------------------------------------------------------
# Is the finding billable?
# --------------------------------------------------------------------------
def _verdict_block(run: Dict[str, Any]) -> Dict[str, Any]:
    """The verdict as the verdict engine left it, when the run carries the block."""
    block = run.get("verdict")
    if isinstance(block, dict):
        return block
    # A run recorded with the bare word still has to reach a sentence, and the
    # bare word is all it has: `quote()` is what refuses to print the middle
    # verdict without the scope it is about.
    return {"verdict": block} if block else {}


def _findings(run: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The rows in this run that the record would call findings.

    Read through the container gate, the same one the verdict uses, so a row
    with nothing behind it is not a finding here either.
    """
    rows = run.get("findings")
    if not isinstance(rows, list):
        single = run.get("finding")
        rows = [single] if isinstance(single, dict) else []
    return [row for row in rows or [] if isinstance(row, dict)
            and container.is_promotable(row)]


def _contract_of(run: Dict[str, Any], finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The evidence contract for this finding, from the finding or from the run."""
    for source in (finding.get("contract"), run.get("contract")):
        if isinstance(source, dict) and source:
            return source
    return None


def _confirmation(confirmed: bool, verdict: str, reason: str, sentence: str,
                  *, finding: Optional[Dict[str, Any]] = None,
                  contract: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "confirmed": confirmed,
        "verdict": verdict,
        "reason": reason,
        "sentence": sentence,
        "finding": (finding or {}).get("id") or (finding or {}).get("fingerprint"),
        "missing": list((contract or {}).get("missing") or []),
        "confidence": (contract or {}).get("confidence"),
    }


def confirm(run: Any, finding: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Whether this finding may be billed, decided from the run.

    Two gates and no third opinion. The verdict has to be `found`, which is the
    verdict engine's answer to "did this run produce a finding that carries what
    produced it". Then the finding's contract has to pass, which is the same
    evidence contract `engine.acceptance` promotes on: stored input with a hash,
    a control that fired, the scope, the provenance, confidence derived from the
    control rather than claimed.

    A run with no verdict, or with a word this build does not know, raises
    `verdict.VerdictMissing`: that is a caller that never recorded what the run
    was worth, not a run that examined nothing.
    """
    if not isinstance(run, dict):
        return _confirmation(
            False, "", "no_finding",
            "Not confirmed: there is no run record, so there is no finding to settle.")

    word = verdict_model.require(run.get("verdict"))
    block = _verdict_block(run)

    if word != verdict_model.FOUND:
        carried = str(block.get("sentence") or "").strip()
        # The middle verdict is about a scope, so the sentence carries the scope
        # with the word rather than repeating a word that reads as a property of
        # the target.
        sentence = ("Not confirmed: the run's verdict is %s, and only a run that found "
                    "something has a finding to settle." % verdict_model.quote(block))
        if carried:
            sentence = "%s %s" % (sentence, carried)
        return _confirmation(False, word, "not_found", sentence)

    rows = _findings(run)
    chosen: Optional[Dict[str, Any]] = None
    if isinstance(finding, dict) or isinstance(run.get("finding"), dict):
        named = finding if isinstance(finding, dict) else run["finding"]
        if not container.is_promotable(named):
            return _confirmation(
                False, word, "no_finding",
                "Not confirmed: the row named is not a finding the record would keep, "
                "so there is nothing to settle.")
        chosen = named
    elif len(rows) == 1:
        chosen = rows[0]
    elif not rows:
        return _confirmation(
            False, word, "no_finding",
            "Not confirmed: the verdict is found and no finding carries it, so there "
            "is nothing to settle.")
    else:
        return _confirmation(
            False, word, "finding_not_named",
            "Not confirmed: this run holds %d findings and none was named, so the "
            "settlement would not say which one it bills." % len(rows))

    contract = _contract_of(run, chosen)
    if contract is None:
        return _confirmation(
            False, word, "no_contract",
            "Not confirmed: the finding carries no evidence contract, so there is no "
            "stored input to re-issue and nothing to check it against.",
            finding=chosen)

    checked = evidence_contract.validate(contract, external=True)
    if not checked["ok"]:
        return _confirmation(
            False, word, "contract_incomplete",
            "Not confirmed: the evidence contract is missing %s, and a finding that "
            "cannot be re-issued is not billable."
            % ", ".join(checked["missing"]),
            finding=chosen, contract=checked)

    return _confirmation(
        True, word, "reproducible_evidence",
        "Confirmed: the verdict is found, and the finding carries the stored input "
        "with its hash, the control that fired, its scope and its provenance, so it "
        "can be re-issued from the record.",
        finding=chosen, contract=checked)


# --------------------------------------------------------------------------
# What is being settled?
# --------------------------------------------------------------------------
def _share(value: Any, rule: Dict[str, Any]) -> tuple:
    """The agreed share, read under this platform's own rule.

    A fraction and a percentage are not the same number, and guessing which one
    a caller meant would change what the customer pays. So the rule decides:
    HackerOne's share is a whole percentage of the reward and a fraction is
    refused; Intigriti's is a weight, which may be fractional. Neither platform
    takes a share outside its own floor and ceiling, and a value that is not a
    number at all is refused on both.
    """
    if isinstance(value, bool) or value is None:
        return None, "ratio_invalid"
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None, "ratio_invalid"
        try:
            value = float(text) if "." in text else int(text)
        except ValueError:
            return None, "ratio_invalid"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, "ratio_invalid"
    if isinstance(value, float) and value == int(value):
        value = int(value)
    if isinstance(value, float) and not rule.get("fractional_allowed"):
        return None, "ratio_invalid"
    low = rule.get("minimum_percent")
    high = rule.get("maximum_percent")
    low = 1 if low is None else low
    high = 100 if high is None else high
    if not (low <= value <= high):
        return None, "ratio_invalid"
    return value, None


def _collaborators(value: Any) -> List[str]:
    """The collaborators named on the report, in order, without blanks."""
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def _platform_id(platform: Any) -> Optional[str]:
    """The platform's own id, or None when this build holds no profile for it."""
    record = platform_profile.default_catalogue().record_for(platform)
    return record["id"] if record else None


def _collaboration(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if text in COLLABORATION_STATES else COLLABORATION_UNKNOWN


def _text(value: Any) -> str:
    return str(value or "").strip()


def _refused(reason: str, sentence: str, confirmation: Dict[str, Any],
             **extra: Any) -> Dict[str, Any]:
    out = {
        "ok": False,
        "reason": reason,
        "sentence": sentence,
        "record": None,
        "confirmation": confirmation,
    }
    out.update(extra)
    return out


def routes() -> List[Dict[str, Any]]:
    """The two routes, in the words a page would show before a customer picks one."""
    return [
        {
            "mode": SERVICE_INVOICE,
            "label": "Invoice for the work",
            "requires": list(FIELDS),
            "what_it_is": ("a fee for work done on a confirmed finding, invoiced by "
                           "whoever did it"),
            "not_a_share": ("the reward stays between the program and the member who "
                            "reported it; this route never takes a part of it"),
            "unavailable_when": "never; it does not depend on the program's collaboration setting",
        },
        {
            "mode": BOUNTY_SPLIT,
            "label": "Share the reward through the platform",
            "requires": list(FIELDS) + list(ROUTE_FIELDS[BOUNTY_SPLIT]),
            "what_it_is": ("the customer adds the account as a collaborator on their own "
                           "report, at an agreed percentage, on a program that enables "
                           "collaboration"),
            "not_a_share": ("the split is the platform's own, added by the reporter to "
                            "their report, and never split retroactively"),
            "unavailable_when": ("the program's collaboration setting is not enabled, or "
                                 "is not known"),
        },
    ]


def available(program_collaboration: Any, platform: Any = None) -> Dict[str, Any]:
    """Which routes this program's own setting leaves open, and why.

    A program whose collaboration setting is unknown is not treated as though it
    enabled one: the split route is unavailable, and the invoice route stays
    available because it never depended on the setting. The platform's own rule
    is applied on top: a platform with no split mechanism this product can use
    leaves the split route closed however the program is set.
    """
    state = _collaboration(program_collaboration)
    rule = platform_profile.split(platform)
    out: List[Dict[str, Any]] = []
    for route in routes():
        if route["mode"] == BOUNTY_SPLIT:
            if not rule["available"]:
                out.append({
                    "mode": route["mode"],
                    "label": route["label"],
                    "available": False,
                    "reason": rule["reason"] or "split_unavailable_on_platform",
                    "sentence": rule["sentence"],
                })
                continue
            if state != COLLABORATION_ENABLED:
                out.append({
                    "mode": route["mode"],
                    "label": route["label"],
                    "available": False,
                    "reason": ("collaboration_unknown" if state == COLLABORATION_UNKNOWN
                               else "collaboration_disabled"),
                    "sentence": ("Unavailable: this program's collaboration setting is %s, "
                                 "and the split route is only open on a program that "
                                 "enables it." % state),
                })
                continue
        out.append({
            "mode": route["mode"],
            "label": route["label"],
            "available": True,
            "reason": None,
            "sentence": "Available: %s." % route["what_it_is"],
        })
    open_modes = [item["mode"] for item in out if item["available"]]
    return {
        "platform": rule["platform"],
        "program_collaboration": state,
        "ratio_rule": rule if rule["available"] else None,
        "routes": out,
        "available": open_modes,
        "sentence": ("%d of %d routes are open on this program: %s."
                     % (len(open_modes), len(out), ", ".join(open_modes) or "none")),
    }


# --------------------------------------------------------------------------
# The record
# --------------------------------------------------------------------------
def settle(run: Any, finding: Optional[Dict[str, Any]] = None, *,
           platform: Any = None,
           ran_by: Any = None, submits: Any = None, tool_disclosed: Any = None,
           program_collaboration: Any = None, mode: Any = None,
           ratio: Any = None, report: Any = None,
           collaborators: Any = None,
           collaborators_have_program_access: Any = None,
           at: Any = "") -> Dict[str, Any]:
    """Record what a confirmed finding settles for, or refuse and say why.

    Never both. The confirmation is asked here rather than accepted from the
    caller: a settlement that took someone's word for a finding being billable
    would be the same defect as a run that took a tool's word for a number.

    The platform is asked before the route is, because the platform decides what
    the route may be: which mechanism exists, what a share is measured in, and
    what the record has to say about AI assistance before a settlement on that
    platform can be written at all.
    """
    confirmed = confirm(run, finding)
    if not confirmed["confirmed"]:
        return _refused(
            "finding_not_confirmed",
            "Refused: the finding is not confirmed. %s" % confirmed["sentence"],
            confirmed)

    wanted = _text(mode)
    if wanted not in MODES:
        return _refused(
            "unknown_mode",
            "Refused: %r is not a settlement route this build knows; the two are %s."
            % (mode, " and ".join(MODES)),
            confirmed)

    platform_id = _platform_id(platform)
    if platform_id is None:
        return _refused(
            "platform_unknown",
            "Refused: %r is not a platform this build holds a profile for, and the "
            "platform decides which mechanism exists and what a share is measured in, "
            "so a settlement that does not name one is a guess." % (platform,),
            confirmed, field="platform")

    runner = _text(ran_by)
    submitter = _text(submits)
    if not runner:
        return _refused(
            "missing_field",
            "Refused: the record does not say who ran the scan, and the member who ran "
            "it is the one who submits it.",
            confirmed, field="ran_by")
    if not submitter:
        return _refused(
            "missing_field",
            "Refused: the record does not say who submits, and a settlement that leaves "
            "it open is the one thing the conduct rules ask it to answer.",
            confirmed, field="submits")
    if not isinstance(tool_disclosed, bool):
        return _refused(
            "missing_field",
            "Refused: the record does not say whether the tool was disclosed in the "
            "report.",
            confirmed, field="tool_disclosed")

    state = _collaboration(program_collaboration)

    if runner.lower() != submitter.lower():
        return _refused(
            "submitter_is_not_runner",
            "Refused: %s ran the scan and %s submits it. Work submitted under someone "
            "else's name is reputation farming, and this record will not carry it."
            % (runner, submitter),
            confirmed)

    if tool_disclosed is not True:
        return _refused(
            "tool_not_disclosed",
            "Refused: the tool was not disclosed in the report, and a report built on a "
            "tool that is not named is a report about a person.",
            confirmed)

    # What the platform makes a condition of the AI record, answered by the run
    # itself. A run that says nothing about AI has not answered it: on a platform
    # whose terms attach a condition, silence is not the same statement as "no AI
    # was used", and the record is the only defence the member has.
    ai_rule = platform_profile.allowance("ai_assistance_record", platform_id)
    if ai_rule["state"] == "conditional":
        if not isinstance((run or {}).get("ai"), dict):
            return _refused(
                "ai_record_missing",
                "Refused: %s makes this capability conditional on %s, and the run record "
                "says nothing about AI at all. A record that states no AI was used answers "
                "it; a record that is silent does not. %s"
                % (ai_rule["platform"], ", ".join(ai_rule["conditions"]),
                   (ai_rule["basis"] or {}).get("document") or ""),
                confirmed, field="ai")
        missing = platform_profile.missing_conditions(ai_rule["conditions"], run)
        if missing:
            return _refused(
                "ai_record_incomplete",
                "Refused: %s requires %s before a finding from this run can be settled, "
                "and the record does not carry %s. %s"
                % (ai_rule["platform"], ", ".join(ai_rule["conditions"]),
                   ", ".join(missing),
                   ai_rule.get("obligation") or (ai_rule["basis"] or {}).get("quote") or ""),
                confirmed, field="ai", missing=missing)

    rule = platform_profile.split(platform_id)
    terms = platform_profile.third_party_payment(platform_id)
    named = _collaborators(collaborators)

    if wanted == SERVICE_INVOICE:
        if ratio is not None:
            return _refused(
                "share_on_service_invoice",
                "Refused: an invoice is a fee for work, not a share of a reward, so this "
                "record will not carry a percentage on it.",
                confirmed)
        percent: Optional[float] = None
    else:
        if not rule["available"]:
            return _refused(
                rule["reason"] or "split_unavailable_on_platform",
                "Refused: %s" % rule["sentence"],
                confirmed)
        if state != COLLABORATION_ENABLED:
            if state == COLLABORATION_UNKNOWN:
                return _refused(
                    "collaboration_unknown",
                    "Refused: this program's collaboration setting is not known, so the "
                    "split route is unavailable rather than assumed available.",
                    confirmed)
            return _refused(
                "collaboration_disabled",
                "Refused: this program does not enable collaboration, so there is no "
                "split for the platform to pay.",
                confirmed)
        if ratio is None:
            return _refused(
                "ratio_missing",
                "Refused: the split route needs the agreed share, and an unstated share "
                "is not an agreed one.",
                confirmed, field="ratio")
        percent, why = _share(ratio, rule)
        if percent is None:
            return _refused(
                why,
                "Refused: %r is not a share this platform's rule allows. On %s the share "
                "is a %s from %s to %s, %s. A fraction and a percentage are different "
                "numbers, so this record will not guess which one was meant."
                % (ratio, platform_id,
                   "percentage of the reward" if rule["unit"] == "whole_percent"
                   else "weight in the split",
                   rule["minimum_percent"], rule["maximum_percent"],
                   "fractions allowed" if rule["fractional_allowed"]
                   else "whole numbers only"),
                confirmed, field="ratio")
        if not _text(report):
            return _refused(
                "report_missing",
                "Refused: the split route needs the customer's own report, because the "
                "reporter is the one who adds the collaborator.",
                confirmed, field="report")
        ceiling = rule.get("maximum_collaborators")
        if ceiling is not None and len(named) > ceiling:
            return _refused(
                "too_many_collaborators",
                "Refused: %d collaborators are named and %s allows at most %d."
                % (len(named), platform_id, ceiling),
                confirmed, field="collaborators")
        if rule.get("requires_program_access") and collaborators_have_program_access is not True:
            return _refused(
                "collaborator_access_unverified",
                "Refused: %s only allows a collaborator who already holds access to the "
                "program, and the record does not say that every collaborator does."
                % platform_id,
                confirmed, field="collaborators_have_program_access")

    row = confirmed.get("finding")
    record = {
        "mode": wanted,
        "platform": platform_id,
        "ran_by": runner,
        "submits": submitter,
        "tool_disclosed": True,
        "program_collaboration": state,
        "ratio_percent": percent,
        "ratio_rule": (
            {"unit": rule["unit"],
             "minimum_percent": rule["minimum_percent"],
             "maximum_percent": rule["maximum_percent"],
             "fractional_allowed": rule["fractional_allowed"],
             "maximum_collaborators": rule["maximum_collaborators"]}
            if wanted == BOUNTY_SPLIT else None),
        "collaborators": named or None,
        "report": _text(report) or None,
        "third_party_payment": {"state": terms["state"], "sentence": terms["sentence"]},
        "ai": dict(run["ai"]) if isinstance((run or {}).get("ai"), dict) else None,
        "program": _text((run or {}).get("program")) or None,
        "scan_id": _text((run or {}).get("scan_id")) or None,
        "tool_id": _text((run or {}).get("tool_id")) or None,
        "tool_version": _text((run or {}).get("tool_version")) or None,
        "target": _text((run or {}).get("target")) or None,
        "finding": row,
        "verdict": confirmed["verdict"],
        "confidence": confirmed.get("confidence"),
        "at": _text(at),
    }

    if wanted == SERVICE_INVOICE:
        sentence = ("Settled as an invoice on %s: %s ran the scan on %s and submits it, the "
                    "tool is disclosed, and the fee is for the work rather than a share of "
                    "the reward. Nothing about the report travels with the invoice. %s"
                    % (platform_id, runner, record["target"] or "the target",
                       terms["sentence"]))
    else:
        sentence = ("Settled through %s's own split: %s ran the scan and submits the "
                    "report, the tool is disclosed, and %s's report names %s at %s %s."
                    % (platform_id, runner, submitter,
                       ", ".join(named) if named else "the collaborator",
                       percent,
                       "percent of the reward" if rule["unit"] == "whole_percent"
                       else "in weight"))

    return {
        "ok": True,
        "reason": "settled",
        "sentence": sentence,
        "record": record,
        "confirmation": confirmed,
    }
