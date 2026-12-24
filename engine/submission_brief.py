# -*- coding: utf-8 -*-
"""What a report must contain, quoted, from the program's own policy, before it is sent.

Scope answers "may this target be tested". config/program_rules.json answers "may
this kind of tool be used at all". engine/program_brief.py reads the same policy
for the step before a scan. This module reads it for the step after the work: a
report can satisfy scope and still fail the program's own submission terms, and
until this module existed nothing in the app read what a report has to contain.

Four rules hold everywhere here, and they are the point of the module:

* Every condition quotes the program's own sentence, with the section it came
  from. Nothing is summarised, inferred or defaulted.
* A condition the policy does not state is `not_stated`. Silence is not
  permission and not a requirement, and a silent policy never clears a send.
* `met` is only ever reached from evidence that answers the condition. A policy
  sentence says what the program wants; it never says the report did it, so no
  sentence alone can make a row met. Where nothing available can settle a
  condition, the state is `not_checkable`, which is its own state and never a
  quiet pass.
* Hard or preference is read from the wording of the quoted sentence, not from
  this module's opinion. A list introduced by "you must:" carries that modal onto
  its items, which is how Dyson's "Have a working POC ..." bullet is a
  requirement rather than a suggestion.

What it deliberately does not do: it does not write the report, it does not
decide severity, it does not send, and it keeps no standing permission. The send
stays per report, as engine/hackerone_submit.py already works.

The seven decisions the design left open are named constants in DEFAULTS below,
each one line to flip.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import program_brief, program_rules

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATTERNS_FILE = os.path.join(BASE_DIR, "config", "submission_brief.json")

DISCLAIMER = (
    "Quoted from the policy as published. This gate repeats what the program "
    "wrote and reports what the evidence in hand answers: it is not permission "
    "from this app, and \"not stated\" means the policy text did not say, not "
    "that anything is allowed."
)

# The four states a condition can be in. `not_checkable` and `not_stated` are
# kept apart on purpose: one is a policy that says something nothing can settle,
# the other is a policy that says nothing at all.
MET = "met"
UNMET = "unmet"
NOT_CHECKABLE = "not_checkable"
NOT_STATED = "not_stated"
STATES = (MET, UNMET, NOT_CHECKABLE, NOT_STATED)

BLOCK = "block"
WARN = "warn"
CLEAR = "clear"
VERDICTS = (BLOCK, WARN, CLEAR)

# The seven decisions the design left open, each one line to change.
DEFAULTS = {
    # 1. An unmet hard requirement blocks the send rather than asking once more.
    "block_on_unmet_hard_requirement": True,
    # 2. This is its own module beside program_brief, not a section inside it, so
    #    each card answers exactly one question.
    "separate_module": True,
    # 3. Program profiles do not carry a submission section yet: the keyword
    #    patterns answer for every program until one is written by hand.
    "profile_submission_section": False,
    # 4. A working PoC is checked against the run record (a reproduction that was
    #    actually run), never against an attestation alone.
    "poc_evidence_source": "run_record",
    # 5. The verdict is stored beside the policy hash a run already keeps, so a
    #    later reader can see what the send stood on.
    "store_verdict_in_history": True,
    # 6. Hard-versus-preference is edited in config/submission_brief.json, the
    #    same way the two existing pattern files are edited.
    "severity_from_wording": True,
    # 7. The automation clause gets a per-report answer, not a standing line: an
    #    app that always claims human authorship is the claim this module refuses.
    "authorship_answer": "per_report",
    # A policy read older than the app's own cache window may already be stale.
    "stale_after_seconds": 300,
    # A confirmation answers one claim about one policy version, and expires when
    # either changes. It is the person's own answer, kept inside the app.
    "confirmation_scope": "claim_and_policy_version",
    # An owner decision releases a block only with a recorded decision reference.
    # Without one it is a backdoor, so the gate refuses it.
    "owner_decision_requires_reference": True,
}

HEADLINES = {
    MET: "met by the evidence in hand",
    UNMET: "not met by the report as it stands",
    NOT_CHECKABLE: "stated, and not checkable from here",
    NOT_STATED: "not stated in this program's policy",
}

UNAVAILABLE_MESSAGES = {
    "policy_unavailable": (
        "This program's policy could not be read, so nothing here says what a "
        "report has to contain. Read the policy on HackerOne before sending."
    ),
    "no_policy_text": (
        "This program published no policy text this app could read, so nothing "
        "here says what a report has to contain. Read the policy on HackerOne "
        "before sending."
    ),
}

# The artefact words a policy uses when it names an evidence format, and the
# keys an evidence bundle uses for them. Both sides are needed: the gate can
# only check a format the policy named.
FORMAT_WORDS = {
    "screenshot": "screenshots",
    "screenshots": "screenshots",
    "video": "video",
    "plaintext": "plain_text",
    "plain text": "plain_text",
    "steps to reproduce": "steps",
    "reproducible steps": "steps",
    "request and response": "http_exchange",
    "proof of concept code": "poc_code",
}

BULLET = "\u2022-*"


def load_patterns(path: Optional[str] = None) -> Dict[str, Any]:
    with open(path or PATTERNS_FILE, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    payload.setdefault("sections", [])
    payload.setdefault("hard_markers", [])
    payload.setdefault("preference_markers", [])
    payload.setdefault("lead_in_lines", 6)
    return payload


def policy_sha256(text: Optional[str]) -> Optional[str]:
    """The hash a verdict stands on, so a changed policy is visible.

    Taken over the text exactly as the gate reads it, stripped, so the card and
    the record it writes hash the same bytes: a hash that depends on whether a
    caller trimmed a trailing newline binds nothing.
    """
    stripped = (text or "").strip()
    if not stripped:
        return None
    return hashlib.sha256(stripped.encode("utf-8", "replace")).hexdigest()


def _section(patterns: Dict[str, Any], section_id: str) -> Dict[str, Any]:
    for section in patterns.get("sections") or []:
        if section.get("id") == section_id:
            return section
    return {}


def _limit(section: Dict[str, Any], default: int = 3) -> int:
    try:
        return int(section.get("limit") or default)
    except (TypeError, ValueError):
        return default


EMPHASIS = str.maketrans({"*": " ", "_": " ", "`": " ", ">": " "})


def _matching_view(text: str) -> str:
    """The text with formatting characters blanked, at the same length.

    One character for one character, so a match found here points at the same
    span of the real policy and the quote stays the program's own words.
    """
    return text.translate(EMPHASIS)


def _line_start(text: str, position: int) -> int:
    return text.rfind("\n", 0, position) + 1


def _line_text(text: str, position: int) -> str:
    start = _line_start(text, position)
    end = text.find("\n", start)
    return text[start:] if end == -1 else text[start:end]


def _is_bullet(line: str) -> bool:
    stripped = line.lstrip()
    return bool(stripped) and stripped[0] in BULLET


def _lead_in(text: str, position: int, window: int) -> Optional[str]:
    """The sentence that introduces a bullet list, when the bullet sits in one.

    "To qualify for a reward ... you must:" followed by bullets is how a program
    puts a requirement on each item without repeating the modal. Reading the
    bullet alone would call Dyson's working-PoC requirement a suggestion, which
    is the reading the gate must not make.
    """
    line = _line_start(text, position)
    if not _is_bullet(_line_text(text, position)):
        return None
    seen = 0
    cursor = line
    while seen < window and cursor > 0:
        previous_end = cursor - 1
        previous_start = text.rfind("\n", 0, previous_end) + 1
        previous = text[previous_start:previous_end].strip()
        cursor = previous_start
        if not previous:
            continue
        seen += 1
        if _is_bullet(previous):
            continue
        if previous.endswith("#") or previous.startswith("#"):
            return None
        if previous[-1:] in (":", ".") or ":" in previous[-40:]:
            return previous
        # A heading line ends the list: the bullet belongs to no lead-in above it.
        if len(previous) < 60 and not previous.endswith((".", ":")):
            return None
    return None


def _hard_or_preference(
    sentence: str,
    lead_in: Optional[str],
    patterns: Dict[str, Any],
) -> str:
    """Whether the policy words this as a requirement or a preference.

    The sentence first, then the list lead-in it sits under. A sentence carrying
    neither is a preference at most: treating an unmarked sentence as a hard
    requirement is how a conditional ("unless you have a working proof of
    concept") becomes a rule the program never wrote.
    """
    if not DEFAULTS["severity_from_wording"]:
        return "preference"
    probe = _matching_view(sentence).lower()
    lead = _matching_view(lead_in or "").lower()
    for marker in patterns.get("hard_markers") or []:
        word = str(marker).lower()
        if word in probe or (lead and word in lead):
            return "hard"
    for marker in patterns.get("preference_markers") or []:
        word = str(marker).lower()
        if word in probe:
            return "preference"
    return "preference"


def _tidy(quote: str) -> str:
    """Drop a heading that the sentence extractor carried in after the sentence.

    program_rules.sentence_around appends the next sentence when the first is
    short, and a program's plain heading ("Reporting guidelines & tips") is not a
    sentence: it has no full stop and reads as the end of the quote.
    """
    if not quote:
        return quote
    cut = quote.rfind(". ")
    if cut == -1:
        return quote
    tail = quote[cut + 2:].strip()
    if tail and len(tail) <= 60 and not any(mark in tail for mark in (".", "!", "?")):
        return quote[: cut + 1].strip()
    return quote


class _Used:
    """Quotes already shown, so one sentence never fills two rows."""

    def __init__(self) -> None:
        self.spans: List[Tuple[int, int]] = []
        self.sentences: set = set()

    def claim(self, start: int, end: int, sentence: str) -> None:
        self.spans.append((start, end))
        self.sentences.add(sentence.strip().lower())

    def taken(self, start: int, sentence: str) -> bool:
        if sentence.strip().lower() in self.sentences:
            return True
        return any(begin <= start < stop for begin, stop in self.spans)


def _collect(
    section: Dict[str, Any],
    text: str,
    used: _Used,
    patterns: Dict[str, Any],
    source: str,
    limit: int,
    avoid: Optional[List[Tuple[int, int]]] = None,
) -> List[Dict[str, Any]]:
    """Every quote this section's phrases find, in the order the policy writes them.

    Document order rather than phrase order, because the earliest statement of a
    requirement is the one a reader looks for, and the hard-marker pass below
    then promotes a later, more explicit sentence over it.
    """
    found: List[Dict[str, Any]] = []
    if not text:
        return found
    probe = _matching_view(text)
    window = int(patterns.get("lead_in_lines") or 6)
    for phrase in section.get("phrases") or []:
        expression = program_rules.compile_phrase(phrase)
        for match in expression.finditer(probe):
            if avoid and any(begin <= match.start() < stop for begin, stop in avoid):
                continue
            # A markdown table cell is not a sentence. "Severity rating | $200 | $500"
            # is a row of the bounty table, and quoting it back as a requirement
            # would be the plausible-but-wrong line this repository refuses.
            if "|" in _line_text(text, match.start()):
                continue
            # A heading is not a sentence either. "Guidance on AI-Generated
            # Reports" and "Disclosure Guidelines Press" are titles, and a title
            # quoted as a requirement is a claim the policy never made.
            line = _line_text(text, match.start()).strip()
            if (not _is_bullet(line) and not any(mark in line for mark in (".", "!", "?"))
                    and len(line.split()) < 8):
                continue
            bullet = _is_bullet(_line_text(text, match.start()))
            lead_in = _lead_in(text, match.start(), window) if bullet else None
            if bullet:
                quote = _line_text(text, match.start()).lstrip(BULLET + " ").strip()
            else:
                quote = program_rules.sentence_around(text, match.start(), match.end())
            quote = _tidy(quote.replace("**", "").strip())
            if not quote or len(quote) < 8:
                continue
            if used.taken(match.start(), quote):
                continue
            used.claim(match.start(), match.end(), quote)
            found.append(
                {
                    "phrase": match.group(0).strip(),
                    "quote": quote,
                    "source": source,
                    "lead_in": lead_in.replace("**", "").strip() if lead_in else None,
                    "start": match.start(),
                    "severity": _hard_or_preference(quote, lead_in, patterns),
                }
            )
    found.sort(key=lambda row: row["start"])
    if len(found) > limit:
        # Keep the first `limit` by document order, but never drop every quote
        # that carries a hard marker: the requirement is the row's reason to exist.
        hard = [row for row in found if row["severity"] == "hard"]
        keep = {id(row) for row in found[:limit]}
        keep.update(id(row) for row in hard[:limit])
        found = [row for row in found if id(row) in keep][:limit]
    return found


def _section_of(policy: str, position: int) -> Optional[str]:
    """The nearest heading above a match, so a quote can say where it lives."""
    if not policy:
        return None
    heading = None
    for name, start, _stop in program_brief.sections_of(policy):
        if start <= position:
            heading = name
        else:
            break
    return heading


def _stated_conditions(
    policy: str,
    instructions: List[str],
    patterns: Dict[str, Any],
    used: _Used,
) -> Dict[str, List[Dict[str, Any]]]:
    """Every section's quotes, from the policy and the per-asset instructions.

    The legal headings program_brief already skips are skipped here too: "you
    must comply with all applicable laws" is a term of participation, and put
    beside a PoC requirement it buries the sentence that matters.
    """
    brief_patterns = program_brief.load_patterns()
    avoid = program_brief.legal_spans(brief_patterns, policy)
    avoid.extend(_scale_spans(patterns, policy))
    out: Dict[str, List[Dict[str, Any]]] = {}
    for section in patterns.get("sections") or []:
        section_id = str(section.get("id") or "")
        if not section_id:
            continue
        rows = _collect(section, policy, used, patterns, "policy", _limit(section), avoid)
        for index, instruction in enumerate(instructions):
            if not instruction:
                continue
            rows.extend(
                _collect(
                    section,
                    instruction,
                    used,
                    patterns,
                    "asset instruction %d" % (index + 1),
                    _limit(section),
                )
            )
        for row in rows:
            row["section"] = (
                _section_of(policy, row["start"]) if row["source"] == "policy" else None
            )
        out[section_id] = rows
    return out


def _scale_spans(patterns: Dict[str, Any], text: str) -> List[Tuple[int, int]]:
    """The stretches under a severity or reward heading.

    A severity rubric says what a High finding looks like, and one of its lines
    can mention a proof-of-concept exploit without the program asking any report
    for one. Read beside a PoC requirement it buries the requirement, and read on
    its own it invents one.
    """
    words = [str(word).lower() for word in (patterns.get("avoid_headings") or [])]
    spans: List[Tuple[int, int]] = []
    if not words:
        return spans
    for heading, start, stop in program_brief.sections_of(text):
        lowered = heading.lower()
        if any(word == lowered or word in lowered.split() for word in words):
            spans.append((start, stop))
    return spans


def _named_formats(quotes: List[Dict[str, Any]]) -> List[str]:
    """The evidence formats the quoted sentences name, if any."""
    named: List[str] = []
    for row in quotes:
        text = (row.get("quote") or "").lower()
        for word, key in FORMAT_WORDS.items():
            if word in text and key not in named:
                named.append(key)
    return named


def _state_for(
    section_id: str,
    quotes: List[Dict[str, Any]],
    evidence: Optional[Dict[str, Any]],
) -> Tuple[str, str]:
    """The condition's state, and the sentence that says what answered it.

    A condition the policy states can only be met from the evidence bundle. The
    bundle describes what the report contains; a field it does not carry means
    the report does not carry it, which is `unmet` for an artefact and
    `not_checkable` for a fact the report cannot establish at all.
    """
    if not quotes:
        return NOT_STATED, "the policy did not state this, and silence is not permission"
    if not isinstance(evidence, dict) or not evidence.get("bundle_read"):
        return NOT_CHECKABLE, "no evidence bundle was read, so nothing here answers it"

    if section_id == "working_poc":
        if DEFAULTS["poc_evidence_source"] != "run_record":
            return NOT_CHECKABLE, "this deployment checks a PoC against an attestation"
        reproduction = evidence.get("reproduction")
        if isinstance(reproduction, dict) and reproduction.get("ran"):
            steps = reproduction.get("steps")
            detail = "a reproduction that was run"
            if steps:
                detail = "a reproduction that was run, in %s step(s)" % steps
            return MET, detail
        if isinstance(reproduction, dict):
            return UNMET, "a reproduction is present but was not run"
        return UNMET, "the report carries no reproduction"

    if section_id == "evidence_format":
        if "artifacts" not in evidence:
            return NOT_CHECKABLE, "the report's contents were not listed in the evidence"
        named = _named_formats(quotes)
        if not named:
            return NOT_CHECKABLE, "the policy asks for detail but names no format to check"
        have = [str(item) for item in evidence.get("artifacts") or []]
        # A policy names formats a report may use, not every one it must use:
        # Cloudflare accepts curl commands, scripts, a browser walk-through or a
        # video. A report carrying one of them is in the shape the policy asks
        # for, and demanding all of them would be the gate inventing a rule.
        present = [key for key in named if key in have]
        if not present:
            return UNMET, "the report carries none of the formats the policy names: %s" % ", ".join(named)
        return MET, "the report carries: %s" % ", ".join(present)

    if section_id == "automation_authorship":
        authorship = str(evidence.get("authorship") or "")
        if authorship == "human_attested":
            return MET, "the author attests to their own analysis; this app cannot verify authorship"
        if authorship == "automated":
            return UNMET, "the report was produced automatically"
        if authorship == "mixed":
            return NOT_CHECKABLE, "partly automated; the human-contribution clause is the program's to judge"
        return NOT_CHECKABLE, "authorship is not something the evidence can establish"

    if section_id == "disclosure_terms":
        forbidden = any(
            word in (row.get("quote") or "").lower()
            for row in quotes
            for word in ("not permitting public disclosure", "without prior written approval",
                         "without our consent", "explicit written consent")
        )
        planned = evidence.get("disclosure_planned")
        if planned is True and forbidden:
            return UNMET, "the report plans a disclosure this policy does not allow"
        if planned is False:
            return MET, "the report does not disclose"
        return NOT_CHECKABLE, "what the report will disclose is not in the evidence"

    if section_id == "first_reporter":
        return NOT_CHECKABLE, (
            "whether this is the first report is not exposed by the API; the gate "
            "can quote the rule and cannot settle it"
        )

    if section_id == "severity_expectations":
        wants_cvss = any("cvss" in (row.get("quote") or "").lower() for row in quotes)
        if not wants_cvss:
            return NOT_CHECKABLE, "the program's severity view is the triager's, not the report's"
        shape = str(evidence.get("severity_format") or "")
        if shape == "cvss":
            return MET, "the report carries a CVSS vector"
        if shape:
            return UNMET, "the policy asks for a CVSS vector and the report carries %s" % shape
        return UNMET, "the policy asks for a CVSS vector and the report carries none"

    if section_id == "eligibility_disqualifiers":
        finding = str(evidence.get("finding_class") or "")
        excluded = [str(name).lower() for name in evidence.get("excluded_classes") or []]
        if finding and excluded:
            if finding.lower() in excluded:
                return UNMET, "%s is a class this program excludes" % finding
            return MET, "%s is not in the excluded list this program publishes" % finding
        return NOT_CHECKABLE, "no finding class and excluded list were given to compare"

    if section_id == "identification":
        identity = evidence.get("identification")
        if identity:
            return MET, "the report carries %s" % identity
        return NOT_CHECKABLE, (
            "the policy asks for this on traffic; the report's own identification is "
            "not in the evidence"
        )

    return NOT_CHECKABLE, "no check is written for this condition yet"


def _condition(
    section: Dict[str, Any],
    quotes: List[Dict[str, Any]],
    evidence: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    section_id = str(section.get("id") or "")
    state, note = _state_for(section_id, quotes, evidence)
    severity = "preference"
    if quotes:
        severity = "hard" if any(row.get("severity") == "hard" for row in quotes) else "preference"
    first = quotes[0] if quotes else None
    primary = next((row for row in quotes if row.get("severity") == "hard"), first)
    return {
        "id": section_id,
        "label": section.get("label") or section_id,
        "state": state,
        "severity": severity,
        "headline": HEADLINES[state],
        "note": note,
        "quote": primary.get("quote") if primary else None,
        "section": primary.get("section") if primary else None,
        "lead_in": primary.get("lead_in") if primary else None,
        "source": primary.get("source") if primary else None,
        "quotes": [
            {
                "quote": row.get("quote"),
                "phrase": row.get("phrase"),
                "source": row.get("source"),
                "section": row.get("section"),
                "lead_in": row.get("lead_in"),
                "severity": row.get("severity"),
            }
            for row in quotes
        ],
    }


def build(
    policy: Optional[str],
    evidence: Optional[Dict[str, Any]] = None,
    *,
    instructions: Optional[List[str]] = None,
    read_ok: bool = True,
    truncated: bool = False,
    patterns: Optional[Dict[str, Any]] = None,
    handle: Optional[str] = None,
    read_at: Optional[str] = None,
    now_seconds: Optional[float] = None,
    policy_sha256_at_scan: Optional[str] = None,
    read_age_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """The submission gate for one program, from that program's own policy text.

    `read_ok` says whether the program record was read at all. With no policy
    text the gate is unavailable either way: "the call failed" and "the program
    published none" are different reasons and both mean nothing here says what a
    report has to contain.

    `evidence` describes the report as it stands. It is the only route to `met`:
    a policy sentence is a statement about what the program wants, never about
    what the report did.
    """
    patterns = patterns if patterns is not None else load_patterns()
    text = (policy or "").strip()
    instruction_list = [str(item) for item in (instructions or []) if str(item or "").strip()]

    result: Dict[str, Any] = {
        "handle": handle,
        "status": "ok",
        "reason": None,
        "message": None,
        "truncated": bool(truncated),
        "policy_sha256": policy_sha256(text),
        "read_at": read_at,
        "read_age_seconds": read_age_seconds,
        "stale": bool(
            read_age_seconds is not None
            and read_age_seconds > float(DEFAULTS["stale_after_seconds"])
        ),
        "changed_since_scan": None,
        "evidence_read": bool(isinstance(evidence, dict) and evidence.get("bundle_read")),
        "conditions": [],
        "verdict": CLEAR,
        "blocked_by": [],
        "warned_by": [],
        "unresolved": [],
        "not_stated": [],
        "disclaimer": DISCLAIMER,
        "defaults": dict(DEFAULTS),
        "policy_read": bool(text),
        "instruction_count": len(instruction_list),
    }

    if policy_sha256_at_scan and result["policy_sha256"]:
        result["changed_since_scan"] = policy_sha256_at_scan != result["policy_sha256"]

    if not text:
        result.update(
            status="no_policy_text" if read_ok else "policy_unavailable",
            reason="no_policy_text" if read_ok else "policy_unavailable",
            message=UNAVAILABLE_MESSAGES[
                "no_policy_text" if read_ok else "policy_unavailable"
            ],
            verdict=BLOCK,
        )
        result["blocked_by"] = ["policy"]
        return result

    used = _Used()
    stated = _stated_conditions(text, instruction_list, patterns, used)
    conditions = [
        _condition(section, stated.get(str(section.get("id") or ""), []), evidence)
        for section in patterns.get("sections") or []
    ]
    result["conditions"] = conditions

    blocked: List[str] = []
    warned: List[str] = []
    unresolved: List[str] = []
    silent: List[str] = []
    for condition in conditions:
        state = condition["state"]
        if state == NOT_STATED:
            silent.append(condition["id"])
            warned.append(condition["id"])
            continue
        if state == UNMET and condition["severity"] == "hard":
            if DEFAULTS["block_on_unmet_hard_requirement"]:
                blocked.append(condition["id"])
            else:
                warned.append(condition["id"])
            continue
        if state == UNMET:
            warned.append(condition["id"])
            continue
        if state == NOT_CHECKABLE:
            warned.append(condition["id"])
            unresolved.append(condition["id"])

    result["blocked_by"] = blocked
    result["warned_by"] = warned
    result["unresolved"] = unresolved
    result["not_stated"] = silent
    if blocked:
        result["verdict"] = BLOCK
    elif warned or result["truncated"] or result["stale"] or result["changed_since_scan"]:
        result["verdict"] = WARN
    else:
        result["verdict"] = CLEAR
    return result


class OwnerDecisionRefused(Exception):
    """An owner decision that cannot be recorded, with the reason it cannot."""


def claim_sha256(claim: str) -> str:
    return hashlib.sha256(str(claim or "").strip().encode("utf-8", "replace")).hexdigest()


def confirmation(
    condition_id: str,
    claim: str,
    policy_sha256: Optional[str],
    *,
    answer: str = "acknowledged",
    asked_at: Optional[str] = None,
    answered_at: Optional[str] = None,
) -> Dict[str, Any]:
    """One answer from the person who owns the send decision, about one claim.

    This is an internal record. It is a question the app asks the person sending
    the report, never a question to the program: nothing here is ever part of a
    submission, and a program is never told that a condition was confirmed.

    Its answer covers the claim it was asked about and the policy version that
    was read at the time. `confirmation_valid` expires it when either has moved,
    because an answer to a question about a different claim, or about a policy
    that has since been rewritten, is not an answer to this one.
    """
    return {
        "condition_id": str(condition_id or ""),
        "claim": str(claim or "").strip(),
        "claim_sha256": claim_sha256(claim),
        "policy_sha256": policy_sha256,
        "answer": str(answer or "").strip().lower(),
        "asked_at": asked_at,
        "answered_at": answered_at,
        "internal": True,
    }


def confirmation_valid(
    record: Optional[Dict[str, Any]],
    *,
    claim: Optional[str] = None,
    policy_sha256: Optional[str] = None,
) -> Tuple[bool, str]:
    """Whether this answer still answers this question. False carries the reason."""
    if not isinstance(record, dict):
        return False, "there is no confirmation"
    answer = str(record.get("answer") or "").lower()
    if answer == "denied":
        return False, "the person answered no"
    if answer not in ("acknowledged", "confirmed", "yes"):
        return False, "the answer is not a confirmation"
    if claim is not None and record.get("claim_sha256") != claim_sha256(claim):
        return False, "the claim changed while the question was open, so the answer expired"
    if policy_sha256 is not None and record.get("policy_sha256") != policy_sha256:
        return False, "the policy changed while the question was open, so the answer expired"
    return True, ""


def owner_decision(
    reference: str,
    *,
    report_reference: str,
    decided_at: Optional[str] = None,
    decided_by: Optional[str] = None,
    note: Optional[str] = None,
) -> Dict[str, Any]:
    """A recorded decision to send anyway, and the record that makes it one.

    The reference is the point. A release with no recorded decision is not an
    owner decision, it is a way around the gate, so this refuses to build one and
    `send_decision` refuses to honour one. A decision also names the report it
    covers: an approval for one send is not an approval for the next.
    """
    if not str(reference or "").strip():
        raise OwnerDecisionRefused(
            "an owner decision needs a recorded decision reference; without one it "
            "is a way around the gate, not a decision")
    if not str(report_reference or "").strip():
        raise OwnerDecisionRefused(
            "an owner decision has to name the report it covers; one approval is not "
            "a standing permission")
    return {
        "reference": str(reference).strip(),
        "report_reference": str(report_reference).strip(),
        "decided_at": decided_at,
        "decided_by": decided_by,
        "note": note,
        "internal": True,
    }


def send_decision(
    result: Dict[str, Any],
    *,
    confirmation_record: Optional[Dict[str, Any]] = None,
    claim: Optional[str] = None,
    owner_decision_record: Optional[Dict[str, Any]] = None,
    report_reference: Optional[str] = None,
) -> Dict[str, Any]:
    """Whether this report may be sent, and on whose authority.

    "clear" is the policy's own answer. "confirmed" is the person's answer to the
    claims the evidence could not settle, still within the policy version it was
    asked about. "owner_override" is a recorded decision to send despite an unmet
    requirement, and it keeps the requirement unmet in the record. "blocked" is
    everything else, including an owner decision that carries no reference.
    """
    verdict = result.get("verdict")
    out: Dict[str, Any] = {
        "send": "blocked",
        "authority": None,
        "covered": [],
        "blocked_by": list(result.get("blocked_by") or []),
        "reasons": [],
        "refused": None,
        "confirmation": None,
        "owner_decision": None,
        "internal": True,
    }
    if verdict == CLEAR:
        out.update(send="clear", authority="policy")
        return out

    covered: List[str] = []
    if isinstance(confirmation_record, dict):
        valid, reason = confirmation_valid(
            confirmation_record,
            claim=claim,
            policy_sha256=result.get("policy_sha256"),
        )
        out["confirmation"] = {
            "condition_id": confirmation_record.get("condition_id"),
            "valid": valid,
            "reason": reason or None,
        }
        if valid:
            covered = [
                condition_id
                for condition_id in (result.get("warned_by") or [])
                if condition_id not in (result.get("blocked_by") or [])
            ]
            out["covered"] = covered
        else:
            out["reasons"].append(reason)

    blocked = list(result.get("blocked_by") or [])
    if not blocked:
        if covered:
            out.update(send="confirmed", authority="person")
        else:
            out["send"] = "blocked"
            out["reasons"].append("no confirmation covers what the evidence could not settle")
        return out

    # A hard requirement the evidence failed is never covered by an answer: the
    # person can decide to send anyway, and that decision has to be recorded.
    if isinstance(owner_decision_record, dict):
        reference = str(owner_decision_record.get("reference") or "").strip()
        decision_report = str(owner_decision_record.get("report_reference") or "").strip()
        if not reference:
            out["refused"] = (
                "an owner decision without a recorded decision reference is not a "
                "decision, and the send stays blocked")
            out["reasons"].append(out["refused"])
            return out
        if report_reference and decision_report and decision_report != str(report_reference):
            out["refused"] = (
                "this decision names a different report, so it does not cover this send")
            out["reasons"].append(out["refused"])
            return out
        out.update(send="owner_override", authority="owner")
        out["owner_decision"] = dict(owner_decision_record)
        return out

    out["reasons"].append(
        "%s unmet and no recorded owner decision: %s"
        % (", ".join(blocked), "; ".join(
            row.get("note") or "" for row in result.get("conditions") or []
            if row.get("id") in blocked)))
    return out


def verdict_record(result: Dict[str, Any]) -> Dict[str, Any]:
    """The verdict as a run record keeps it, beside the policy hash it stood on.

    Written for engine/history.py to store next to a run's policy_ref: the same
    shape, so a later reader can say what a send stood on without re-reading a
    policy that may have changed since.
    """
    return {
        "verdict": result.get("verdict"),
        "policy_sha256": result.get("policy_sha256"),
        "read_at": result.get("read_at"),
        "blocked_by": list(result.get("blocked_by") or []),
        "warned_by": list(result.get("warned_by") or []),
        "unresolved": list(result.get("unresolved") or []),
        "conditions": [
            {
                "id": row.get("id"),
                "state": row.get("state"),
                "severity": row.get("severity"),
                "quote": row.get("quote"),
            }
            for row in result.get("conditions") or []
        ],
    }
