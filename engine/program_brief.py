# -*- coding: utf-8 -*-
"""What a program's own policy says, quoted, before a scan starts.

Scope answers "may this target be tested" and config/program_rules.json answers
"may this kind of tool be used at all". This is the reading aid that comes
before both: the same policy text, turned into a few short lines about
automation, request rate, testing window, required identification and the
classes of report the program closes.

Two things are kept apart on purpose, because merging them is how a card starts
lying:

* The lines in `items` are what the policy text says, matched against
  config/program_brief.json. A policy that is silent gives "not stated", which
  is a statement about the text and never a permission.
* `gate` is what this app will do with a run under that program, from the same
  check the run gate uses (engine.engagements -> program_rules.check). It is
  reported as the app's own verdict, never as the program's rule.

Three rules hold everywhere in this module:

* Every line quotes the program's own words: the matched phrase and the sentence
  around it. Nothing is summarised, inferred or defaulted.
* Nothing here decides anything. A run is refused or allowed by the gate, and
  this card cannot allow a scan, does not try, and says so on the card.
* If the policy could not be read, the card says that and carries no lines at
  all. An unread policy is never rendered as a clean one.

A program that has a profile (config/program_profiles.json, engine/program_profiles)
is read from that profile field by field, because one set of keyword patterns
cannot know that SpaceXSI pays a flat $500 for four named categories, that its
"Eligible Issues" section resolves three grey areas in the researcher's favour,
or that the Cursor Family of assets has its own rules. The profile wins wherever
it speaks; the patterns still answer for every field it does not cover.

Patterns live in config/program_brief.json, next to config/program_rules.json,
so a wrong match is a one-line edit. A phrase is literal words (any run of
spaces matches any run of whitespace) unless it starts with "re:", in which case
it is a regular expression.

The card reads the program's policy. Per-asset instructions are per-asset: the
run gate checks them and they are shown beside their asset in the scope table,
so the one place an instruction reaches this card is a gate line that quotes it.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import program_matrix, program_profiles, program_rules

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATTERNS_FILE = os.path.join(BASE_DIR, "config", "program_brief.json")

DISCLAIMER = (
    "Quoted from the policy as published. This card only repeats what the "
    "program wrote: it is not permission from this app, and \"not stated\" "
    "means the policy text did not say, not that anything is allowed."
)

LABELS = {
    "automated_scanning": "Automated scanning",
    "automated_findings": "Automated findings",
    "request_rate": "Request rate",
    "testing_window": "Testing window",
    "required_identification": "Required identification",
}

HEADLINES = {
    "forbidden": "forbidden by this program's policy",
    "allowed": "allowed by this program's policy",
    # Running is not forbidden, and the policy says what unvalidated output is
    # worth. Both halves are quoted, so the line cannot be read as permission.
    "needs_validation": (
        "not forbidden to run, but unvalidated automated findings are ineligible "
        "under this program's policy"
    ),
    "not_stated": "not stated in this program's policy",
    # The policy names automation and refuses something around it - a report, a
    # submission - without saying whether a scan may run.
    "refusal": (
        "not stated for scanning: the policy refuses something automated output "
        "produces, which is not the same as forbidding the scan"
    ),
    "stated": "the policy states it",
}

UNAVAILABLE_MESSAGES = {
    "policy_unavailable": (
        "This program's policy could not be read, so nothing here says what it "
        "allows. Read the policy on HackerOne before running anything."
    ),
    "no_policy_text": (
        "This program published no policy text this app could read, so nothing "
        "here says what it allows. Read the policy on HackerOne before running "
        "anything."
    ),
}


def load_patterns(path: Optional[str] = None) -> Dict[str, Any]:
    with open(path or PATTERNS_FILE, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    payload.setdefault("sections", [])
    return payload


def _section(patterns: Dict[str, Any], section_id: str) -> Dict[str, Any]:
    for section in patterns.get("sections") or []:
        if section.get("id") == section_id:
            return section
    return {}


def _limit(section: Dict[str, Any], default: int) -> int:
    try:
        return int(section.get("limit") or default)
    except (TypeError, ValueError):
        return default


class _Used:
    """Quotes already shown, so one rule never appears twice on the card."""

    def __init__(self) -> None:
        self.spans: List[Tuple[int, int]] = []
        self.sentences: set = set()

    def claim(self, start: int, end: int, sentence: str) -> None:
        self.spans.append((start, end))
        self.sentences.add(sentence.lower())

    def taken(self, start: int, sentence: str) -> bool:
        """True when this exact quote is already on the card.

        Only an identical quote is dropped. A narrower rule would be tempting
        and wrong: a quote carries the sentence it matched plus the one after
        it, so the sentence stating a request rate also sits inside the sentence
        about automation, and skipping it there would report a stated rate as
        "not stated".
        """
        if sentence.lower() in self.sentences:
            return True
        return any(begin <= start < stop for begin, stop in self.spans)


HEADING_RE = re.compile(r"^#{1,6}\s*(.+?)\s*$", re.MULTILINE)


def sections_of(text: str) -> List[Tuple[str, int, int]]:
    """(heading, start, end) for every markdown heading and the text under it."""
    if not text:
        return []
    marks = [(m.group(1).strip(), m.start(), m.end()) for m in HEADING_RE.finditer(text)]
    out: List[Tuple[str, int, int]] = []
    for index, (heading, start, _end) in enumerate(marks):
        stop = marks[index + 1][1] if index + 1 < len(marks) else len(text)
        out.append((heading, start, stop))
    return out


def legal_spans(patterns: Dict[str, Any], text: str) -> List[Tuple[int, int]]:
    """The stretches of text under a legal or commercial heading.

    "You must comply with all applicable laws" is a term of participation, not a
    requirement on a scan. Listed beside "must be reproducible on the latest
    version" it buries the requirements that matter.
    """
    words = [str(word).lower() for word in (_section(patterns, "legal").get("headings") or [])]
    spans: List[Tuple[int, int]] = []
    for heading, start, stop in sections_of(text):
        lowered = heading.lower()
        if any(word in lowered for word in words):
            spans.append((start, stop))
    return spans


def _collect(
    section: Dict[str, Any],
    text: str,
    used: _Used,
    limit: int,
    avoid: Optional[List[Tuple[int, int]]] = None,
    avoid_phrases: Optional[List[str]] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """Up to `limit` quoted matches for this section, and how many were left over.

    One match per phrase at most, so a phrase repeated through a long policy
    cannot fill the card on its own. The leftover count is what lets the card
    say there is more in the full policy instead of pretending it showed
    everything.
    """
    found: List[Dict[str, Any]] = []
    extra = 0
    if not text:
        return found, extra
    # Matching happens on a copy where markdown emphasis and quote markers are
    # blanked to spaces. Same length, so every offset still points into the real
    # policy and a quote stays the program's own words: "do *not* use automatic
    # scanners" is a prohibition, and the asterisks are the policy's formatting,
    # not part of the sentence.
    probe = _matching_view(text)
    for phrase in section.get("phrases") or []:
        expression = program_rules.compile_phrase(phrase)
        for match in expression.finditer(probe):
            if avoid and any(begin <= match.start() < stop for begin, stop in avoid):
                continue
            sentence = program_rules.sentence_around(text, match.start(), match.end())
            # Shown as plain text on the card, so markdown emphasis is noise.
            sentence = sentence.replace("**", "")
            if not sentence or used.taken(match.start(), sentence):
                continue
            if avoid_phrases and any(
                phrase in sentence.lower() for phrase in avoid_phrases
            ):
                continue
            used.claim(match.start(), match.end(), sentence)
            if len(found) >= limit:
                extra += 1
            else:
                found.append(
                    {
                        "phrase": match.group(0).strip(),
                        "quote": sentence,
                        "source": "policy",
                    }
                )
            break
    return found, extra


EMPHASIS = str.maketrans({"*": " ", "_": " ", ">": " ", "`": " "})


def _matching_view(text: str) -> str:
    """The policy with formatting characters blanked, at the same length.

    Every replacement is one character for one character, so a match found here
    maps to the same span in the original and the quote a reader sees is the
    program's own sentence.
    """
    return text.translate(EMPHASIS)


def _in_refusal(patterns: Dict[str, Any], quote: Optional[str]) -> bool:
    """Whether a quoted sentence sits in a refusal, rather than a permission.

    The sibling of the rate-field trap: a policy can name automated tools and
    still refuse what they produce. Dropbox writes "sending reports from
    automated tools without verifying them will immediately disqualify the
    report" - the words read like a statement about automated tools, and the
    sentence disqualifies them. A permission is never taken from a sentence that
    refuses something.
    """
    if not quote:
        return False
    probe = _matching_view(quote)
    for phrase in _section(patterns, "refusal_context").get("phrases") or []:
        if program_rules.compile_phrase(phrase).search(probe):
            return True
    return False


INELIGIBLE_HEADING = re.compile(
    r"ineligible|known issues|out of scope|non-?qualifying", re.I
)
BULLET_RE = re.compile(r"^\s*[-*\u2022]\s+(.+?)\s*$", re.MULTILINE)


def ineligible_classes(text: str, used: _Used, limit: int = 60) -> List[Dict[str, Any]]:
    """Every bullet under a heading that names the ineligible classes.

    Keyword matching found five of about thirty: the list is one heading followed
    by bullets that rarely repeat the word "ineligible". It is the part of the
    policy a researcher needs most, so it is read as a list.
    """
    found: List[Dict[str, Any]] = []
    if not text:
        return found
    for heading, start, stop in sections_of(text):
        if not INELIGIBLE_HEADING.search(heading):
            continue
        body = text[start:stop]
        for match in BULLET_RE.finditer(body):
            line_start = body.rfind("\n", 0, match.start()) + 1
            if body[line_start:match.start()].strip().startswith("#"):
                continue
            quote = match.group(1).replace("**", "").strip()
            if not quote or len(quote) < 8:
                continue
            if used.taken(start + match.start(), quote):
                continue
            used.claim(start + match.start(), start + match.end(), quote)
            if len(found) >= limit:
                return found
            found.append({"phrase": "-", "quote": quote, "source": "policy"})
    return found


def submission_conditions(patterns: Dict[str, Any], text: str,
                          limit: int = 8) -> List[Dict[str, Any]]:
    """What the program requires of a report, one quoted sentence per condition.

    The same reader and the same quoting as the rest of the card, with a `_Used` of its
    own: a sentence already on the card as "other requirements" is still the sentence that
    governs a submission, and dropping it here because the card showed it would leave the
    submit step silent about the requirement it is meant to enforce.
    """
    section = _section(patterns, "submission_conditions")
    found: List[Dict[str, Any]] = []
    used = _Used()
    for condition in section.get("conditions") or ():
        entries, _extra = _collect(
            {"id": condition.get("id"), "phrases": condition.get("phrases") or []},
            text, used, 1)
        class_scoped = False
        if not entries and condition.get("class_scoped_phrases"):
            # A sentence that conditions a class of report ("unless you have a working
            # proof of concept") is a condition, and it is not a mandate for every report.
            # It is matched and quoted, and marked so the reading can say "not checkable"
            # instead of failing a report the program never ruled out.
            entries, _extra = _collect(
                {"id": condition.get("id"),
                 "phrases": condition.get("class_scoped_phrases") or []},
                text, used, 1)
            class_scoped = bool(entries)
        if not entries:
            continue
        first = entries[0]
        found.append({
            "id": condition.get("id"),
            "label": condition.get("label"),
            "phrase": first.get("phrase"),
            "quote": first.get("quote"),
            "source": first.get("source"),
            "class_scoped": class_scoped,
        })
        if len(found) >= limit:
            break
    return found


def _item(section_id: str, entries: List[Dict[str, Any]], prominent: bool = False) -> Dict[str, Any]:
    """One card line: the first quote, and every quote behind it."""
    item: Dict[str, Any] = {
        "id": section_id,
        "label": LABELS.get(section_id, section_id),
        "prominent": prominent,
        "state": "not_stated",
        "headline": HEADLINES["not_stated"],
        "phrase": None,
        "quote": None,
        "source": None,
        "quotes": [],
        "open": False,
    }
    if entries:
        first = entries[0]
        # When the phrase that matched is the label itself ("Testing window"),
        # quoting it back says nothing, so the line just says the policy states it.
        headline = 'the policy states: "%s"' % first["phrase"]
        if first["phrase"].strip().lower() == item["label"].strip().lower():
            headline = HEADLINES["stated"]
        item.update(
            state="stated",
            headline=headline,
            phrase=first["phrase"],
            quote=first["quote"],
            source=first["source"],
            quotes=list(entries),
            # A short quote is shown open: it is one line on a phone, and hiding
            # it behind a tap would hide the thing the line is about. A required
            # identification is always open, however long.
            open=prominent or (len(entries) == 1 and len(first["quote"]) <= 180),
        )
    return item


def _automated_item(
    forbidden: List[Dict[str, Any]],
    allowed: List[Dict[str, Any]],
    requirement: Optional[List[Dict[str, Any]]] = None,
    patterns: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The automation line, from the policy text and nothing else.

    A policy can allow running automated tools and still close what they produce
    unvalidated. Saying "not stated" about that policy is wrong, and saying
    "allowed" alone would be worse: it reads as permission for the reports too.
    """
    if forbidden:
        item = _item("automated_scanning", forbidden)
        # A stated prohibition is never collapsed: it is the line that changes
        # whether a run happens.
        item.update(state="forbidden", headline=HEADLINES["forbidden"], open=True)
        return item
    if patterns is not None:
        refused = [entry for entry in (requirement or []) + (allowed or [])
                   if _in_refusal(patterns, entry.get("quote"))]
        if refused:
            # A permission quoted out of a sentence that refuses something is not a
            # permission, and it is not a prohibition on scanning either. Dropbox
            # writes "sending reports from automated tools without verifying them
            # will immediately disqualify the report": the sentence refuses the
            # submission, says nothing about whether a scan may run, and sets a
            # 5 requests/sec limit. Reading that as "scanning is forbidden" is the
            # mirror of the rate-field trap, and the honest answer is that this
            # policy does not say. The sentence is kept as the quote so the card
            # shows what it does say.
            item = _item("automated_scanning", refused)
            item.update(state="not_stated", headline=HEADLINES["refusal"], open=True,
                        refusal=True)
            return item
    if requirement:
        item = _item("automated_scanning", requirement)
        item.update(
            state="needs_validation",
            headline=HEADLINES["needs_validation"],
            open=True,
            requirement=list(requirement),
        )
        return item
    if allowed:
        item = _item("automated_scanning", allowed)
        item.update(state="allowed", headline=HEADLINES["allowed"])
        return item
    return _item("automated_scanning", [])


# The run gate's status, as the card says it. One table, because two tables is how the
# card and the gate came to disagree: for airtable the card said "not stated in this
# program's policy" while the run path's reader had found a permission and quoted it.
# The card is not a second reading of the policy any more; it is this reading, shown.
STATE_FOR_STATUS = {
    "blocked": "forbidden",
    "allowed": "allowed",
    # Everything else is a question for a person - a policy that does not say, a text
    # that could not be read, a rule the reader could not resolve - and the card says
    # so rather than borrowing either neighbouring word.
    "unknown": "not_stated",
    "unstated": "not_stated",
}

# A block that came from one asset's instruction, not from the program's policy. The
# card's automation line answers the program-level question, so this block belongs on
# the gate line - where it is shown, quoting the instruction - and not on the policy
# line, which would then say the program forbids what its own policy permits.
ASSET_INSTRUCTION = "asset instruction"


def _speaks_without_permitting(reading: Dict[str, Any]) -> bool:
    """Whether the policy addresses automation without saying a scan may run.

    These are the readings where the card must not print a bare "not stated": the
    program did write something about automated tools, and what it wrote refuses
    something the output produces, or asks for something in the report. The
    headline then says that, so a reader is not told the policy is silent when it
    is not.
    """
    return bool(
        reading.get("report_rule_mention")
        or reading.get("requirement_only")
        or reading.get("no_permission_stated")
        or reading.get("permission_excludes_automated")
    )


def automation_answer(
    policy: Optional[str],
    verdict: Optional[Dict[str, Any]],
    handle: Optional[str] = None,
    shown_state: Optional[str] = None,
) -> Dict[str, Any]:
    """The automation line, from the verdict the run gate acts on and its own reader.

    The run path asks two things of one policy: `program_rules.check` decides whether a
    run may start, and `program_matrix.automation_reading` says what the text actually
    says - permitted, forbidden, or not resolved. The card used to answer the same
    question a third way, from the keyword sections in config/program_brief.json, and
    the three could disagree about one sentence: for airtable the card said the policy
    was silent while the run path had found a permission and quoted it.

    The precedence below is the rule that keeps the two surfaces from disagreeing:

    * a permission comes from the gate, and only from it. A policy the gate permits is
      shown as permitted, with the reader's own sentence. The card cannot invent a
      permission, and it cannot withhold one the run path would act on;
    * a refusal comes from either surface. A prohibition the gate found is shown as
      forbidden, and so is one the brief's own reading found and the owner decided on -
      a card that reads stricter than the gate never lets a run start, and dropping that
      reading would quietly lose the decision;
    * a block that belongs to one asset's instruction stays on the gate line, because
      this line is about the program's policy.

    `shown_state` is the state the keyword sections or the profile had already reached,
    which is what lets the third rule keep a stated prohibition the gate's keyword
    rules did not match.
    """
    reading = program_matrix.automation_reading(policy, verdict or {}, handle=handle)
    verdict = verdict or {}
    status = str(verdict.get("status") or "")
    blocked = status == "blocked"
    instruction_block = blocked and any(
        str((match or {}).get("source") or "") == ASSET_INSTRUCTION
        for match in verdict.get("matches") or ())
    if instruction_block:
        # The verdict this caller handed in was decided by one asset's instruction, so
        # its sentence and its reading are about that asset and not about the program's
        # policy. The line falls back to the reading the brief already made of the
        # policy, and the instruction stays on the gate line where it is quoted.
        reading = {}
    program_block = blocked and not instruction_block
    permitted = status == "allowed"
    reader_allowed = reading.get("value") == "allowed"

    if permitted:
        if verdict.get("needs_validation"):
            # Permitted, and the policy says what unvalidated output is worth. Still a
            # permission - which is why it is not "not stated" - and not a bare one.
            state, headline = "needs_validation", HEADLINES["needs_validation"]
        else:
            state, headline = "allowed", HEADLINES["allowed"]
    elif instruction_block and shown_state in ("allowed", "needs_validation"):
        state = shown_state
        headline = HEADLINES[state]
    elif reader_allowed and not program_block:
        # The reader found a permission and the gate does not refuse the program's
        # policy: either the gate agrees, or it could not resolve the sentence and this
        # is the reading that did. Either way the card says what the run path found.
        state, headline = "allowed", HEADLINES["allowed"]
    elif program_block:
        state, headline = "forbidden", HEADLINES["forbidden"]
    elif shown_state == "forbidden" or reading.get("value") == "restricted":
        state, headline = "forbidden", HEADLINES["forbidden"]
    else:
        state = "not_stated"
        headline = (HEADLINES["refusal"] if _speaks_without_permitting(reading)
                    else HEADLINES["not_stated"])
    return {"state": state, "headline": headline, "quote": reading.get("quote"),
            "reading": reading}


def _apply_automation_answer(item: Dict[str, Any], answer: Dict[str, Any]) -> Dict[str, Any]:
    """Put the run gate's answer on the card line, keeping the quotes it already had.

    The keyword sections and the profile still contribute quotes, sections and notes -
    the things a reader needs beside the verdict - but they no longer decide the
    verdict. When the reader's own sentence is not already among the quotes it is
    added first, so the line always carries the sentence the verdict was read from.
    """
    item["state"] = answer["state"]
    item["headline"] = answer["headline"]
    # The reader's own five-state answer travels beside the verdict, so a record can
    # show what the policy said without a second parse: permits, forbids, limits,
    # says_nothing or could_not_tell.
    item["reading"] = {
        "reader": answer["reading"].get("reader"),
        "state": answer["reading"].get("state"),
        "quote": answer["reading"].get("quote"),
        "reason": answer["reading"].get("reason"),
    }
    quote = answer.get("quote")
    if quote:
        flat = " ".join(str(quote).split())
        known = [" ".join(str(entry.get("quote") or "").split())
                 for entry in item.get("quotes") or ()]
        if item.get("quote"):
            known.append(" ".join(str(item["quote"]).split()))
        if not any(flat and flat in other for other in known):
            item["quotes"] = [{
                "phrase": None,
                "quote": quote,
                "source": answer["reading"].get("source") or "policy",
                "section": None,
            }] + list(item.get("quotes") or [])
            item["quote"] = quote
            item["source"] = item["source"] or "policy"
    if answer["state"] in ("forbidden", "allowed", "needs_validation"):
        # The line that changes whether a run happens is never behind a tap.
        item["open"] = True
    return item


def _gate(verdict: Dict[str, Any]) -> Dict[str, Any]:
    """This app's own verdict, quoted, so the card can show it as ours."""
    first = (verdict.get("matches") or [{}])[0]
    return {
        "status": verdict.get("status"),
        "reason": first.get("category"),
        "rule_id": first.get("id"),
        "phrase": first.get("phrase"),
        "quote": first.get("sentence"),
        "source": first.get("source"),
        "section": first.get("section"),
        # Which reading decided it: this program's profile, or the generic
        # keyword rules. The card says so, because they are different claims.
        "decided_by": verdict.get("decided_by") or "rules",
        "profile": verdict.get("profile"),
        "profile_state": verdict.get("profile_state"),
        "needs_validation": bool(verdict.get("needs_validation")),
        "overridden": list(verdict.get("overridden") or []),
        # Whether the posture is a reading of the live policy or the last one read,
        # and the sentence that says so when it is the last one.
        "posture_current": verdict.get("posture_current", True),
        "posture_note": verdict.get("posture_note"),
        "profile_stale": verdict.get("profile_stale"),
        # A last-known permission: the sentence the caller has to accept, and
        # whether this verdict is standing on it.
        "attestation_note": verdict.get("attestation_note"),
        "attested": bool(verdict.get("attested")),
    }


PROFILE_SOURCE = "the program profile"


def _plain(text: Optional[str]) -> Optional[str]:
    """A profile quote as the card shows it: markdown emphasis removed.

    The quote is still the policy's own words; only the asterisks that mark
    emphasis in the published text go, because the card prints it as plain text.
    """
    if text is None:
        return None
    return text.replace("**", "")


def _profile_item(
    section_id: str,
    entry: Optional[Dict[str, Any]],
    *,
    prominent: bool = False,
    label: Optional[str] = None,
    quotes: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """One card line built from a profile field instead of a keyword match.

    The quote and the section travel with the field, so the card shows the
    program's own words and where in the policy they are. A field the policy does
    not state keeps its note, which says what the policy does say instead.
    """
    if entry is None and not quotes:
        return None
    item: Dict[str, Any] = {
        "id": section_id,
        "label": label or LABELS.get(section_id, section_id),
        "prominent": prominent,
        "state": "not_stated",
        "headline": HEADLINES["not_stated"],
        "phrase": None,
        "quote": None,
        "source": PROFILE_SOURCE,
        "section": None,
        "quotes": [],
        "open": False,
        "from_profile": True,
    }
    if quotes:
        item.update(
            state="stated",
            headline=HEADLINES["stated"],
            quote=_plain(quotes[0].get("quote")),
            section=quotes[0].get("section"),
            quotes=[
                {
                    "phrase": None,
                    "quote": _plain(quote.get("quote")),
                    "source": PROFILE_SOURCE,
                    "section": quote.get("section"),
                }
                for quote in quotes
            ],
            open=True,
        )
        return item
    entry = entry or {}
    state = str(entry.get("state") or "").strip().lower()
    if state == "not_stated" or not entry.get("quote"):
        item["note"] = entry.get("note")
        return item
    quote = _plain(entry.get("quote"))
    item.update(
        state=state if state in ("allowed", "forbidden", "needs_validation") else "stated",
        headline=HEADLINES.get(state if state in HEADLINES else "stated"),
        quote=quote,
        section=entry.get("section"),
        quotes=[
            {
                "phrase": None,
                "quote": quote,
                "source": PROFILE_SOURCE,
                "section": entry.get("section"),
            }
        ],
        open=prominent or state in ("allowed", "forbidden", "needs_validation")
        or len(quote) <= 180,
    )
    if entry.get("note"):
        item["note"] = entry.get("note")
    if entry.get("value"):
        item["value"] = entry.get("value")
    for extra in entry.get("extra_quotes") or []:
        item["quotes"].append(
            {
                "phrase": None,
                "quote": _plain(extra.get("quote")),
                "source": PROFILE_SOURCE,
                "section": extra.get("section"),
            }
        )
    return item


def _profile_sections(profile: Dict[str, Any]) -> Dict[str, Any]:
    """The parts of a profile the generic rules have no place for."""
    return {
        "fixed_payouts": [
            {
                "category": entry.get("category"),
                "amount_usd": entry.get("amount_usd"),
                "cap": bool(entry.get("cap")),
                "conditions": list(entry.get("conditions") or []),
                "quote": _plain(entry.get("quote")),
                "section": entry.get("section"),
            }
            for entry in profile.get("fixed_payouts") or []
        ],
        "eligibility_exceptions": [
            {
                "case": entry.get("case"),
                "quote": _plain(entry.get("quote")),
                "section": entry.get("section"),
            }
            for entry in profile.get("eligibility_exceptions") or []
        ],
        "asset_families": [
            {
                "name": entry.get("name"),
                "assets": list(entry.get("assets") or []),
                "quote": _plain(entry.get("quote")),
                "section": entry.get("section"),
            }
            for entry in profile.get("asset_families") or []
        ],
        "cross_asset_rules": [
            {
                "rule": entry.get("rule"),
                "quote": _plain(entry.get("quote")),
                "section": entry.get("section"),
            }
            for entry in profile.get("cross_asset_rules") or []
        ],
        "payout_model": dict(profile.get("payout_model") or {}),
    }


def build(
    policy: Optional[str],
    instructions: Optional[List[str]] = None,
    *,
    read_ok: bool = True,
    truncated: bool = False,
    patterns: Optional[Dict[str, Any]] = None,
    rules: Optional[Dict[str, Any]] = None,
    handle: Optional[str] = None,
    profile: Optional[Dict[str, Any]] = None,
    profiles: Optional[Dict[str, Any]] = None,
    verdict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The pre-scan brief for one program, from that program's own policy text.

    `read_ok` says whether the program record was read at all. With no policy
    text the card is unavailable either way; the reason differs between "the
    call failed" and "the program published none", and both say nothing about
    what is allowed.

    When a program profile exists, it decides each field it covers: the profile
    is one program read properly, with a quote per field, and the keyword
    patterns are the reading for every program at once. The generic reading is
    still computed and returned under `generic`, so a field the profile does not
    cover keeps its keyword line and an override can be seen. A profile whose
    automation line says "allowed but validate first" reaches the card as
    exactly that, not as a bare permission.
    """
    patterns = patterns if patterns is not None else load_patterns()
    if profile is None and handle:
        profile = program_profiles.get_profile(handle, profiles)
    text = (policy or "").strip()
    # A profile read on an earlier date is not a reading of the live policy. Its
    # automation posture still stands, marked as the last one read: the posture is
    # what the run gate refuses on, and dropping it would let a program rewrite
    # one paragraph and silently re-permit the runs it prohibits. The rest of the
    # profile is a reading of a policy that has changed, so those fields stop
    # applying and the generic reading covers them again.
    stale = program_profiles.drift(profile, text)
    fresh = program_profiles.freshness(profile, text)
    profile_header = program_profiles.describe(profile)
    posture_note = None
    if profile is not None:
        if stale:
            posture_note = program_profiles.last_known_note(
                profile, "The live policy has changed since this profile was read."
            )
        elif fresh.get("state") in (program_profiles.FRESHNESS_EXPIRED,
                                    program_profiles.FRESHNESS_UNDATED,
                                    program_profiles.FRESHNESS_CHANGED):
            # The reading is older than the freshness limit and this run did not
            # confirm it against the policy. The card says so where it shows the
            # posture, so an old reading is never presented as today's policy.
            posture_note = fresh.get("note")
        elif not text:
            posture_note = program_profiles.last_known_note(
                profile, "The live policy could not be read."
            )
    profile_fields = None if stale else profile
    instruction_count = len([entry for entry in (instructions or []) if str(entry or "").strip()])

    brief: Dict[str, Any] = {
        "status": "ok",
        "reason": None,
        "message": None,
        "truncated": bool(truncated),
        "items": [],
        "finding_classes": [],
        "other_requirements": [],
        "requirement_overflow": 0,
        "asset_instruction_count": instruction_count,
        "gate": None,
        "disclaimer": DISCLAIMER,
        "profile": profile_header,
        "profile_stale": stale,
        "profile_freshness": fresh,
        "posture_current": posture_note is None,
        "posture_note": posture_note,
        "fixed_payouts": [],
        "eligibility_exceptions": [],
        "asset_families": [],
        "cross_asset_rules": [],
        "payout_model": {},
        "generic": None,
        "submission_conditions": [],
    }

    unreadable = program_profiles.unreadable_reason(profile)
    if unreadable:
        # The policy could not be fetched when the profile was made. Saying so is
        # the whole answer: nothing here knows what the program allows.
        brief.update(status="unavailable", reason="profile_unreadable", message=unreadable)
        return brief

    if not text and profile is None:
        reason = "no_policy_text" if read_ok else "policy_unavailable"
        brief.update(status="unavailable", reason=reason, message=UNAVAILABLE_MESSAGES[reason])
        return brief

    # A caller that already holds this program's verdict for automated tools hands
    # it in, so the card and the run gate stand on one reading of the text instead
    # of two that can drift. engine.policy_read is that caller.
    if verdict is None:
        verdict = program_rules.check(
            text or None,
            instructions,
            program_rules.CLASS_AUTOMATED,
            rules=rules,
            profile=profile,
            # The handle travels with the check so this is the same call the run gate
            # makes: a card built from a different call is a second reading of the
            # same text, and two readings are what this module exists to prevent.
            handle=handle,
        )
    used = _Used()
    items: Dict[str, Dict[str, Any]] = {}

    if text:
        # The automation line reads the policy for both directions: a stated
        # prohibition first, then a stated permission. A policy that states
        # neither is "not stated", which is not the same as allowed.
        forbidden, _ = _collect(_section(patterns, "automated_scanning_forbidden"), text, used, 1)
        allowed: List[Dict[str, Any]] = []
        requirement, _ = _collect(
            _section(patterns, "automated_reporting_requirement"), text, used, 1
        )
        if not forbidden and not requirement:
            allowed, _ = _collect(_section(patterns, "automated_scanning_allowed"), text, used, 1)
        items["automated_scanning"] = _automated_item(forbidden, allowed, requirement, patterns=patterns)

        identification_section = _section(patterns, "required_identification")
        identification, _ = _collect(
            identification_section, text, used, _limit(identification_section, 4)
        )
        rate_section = _section(patterns, "request_rate")
        rate, _ = _collect(rate_section, text, used, 1)
        window_section = _section(patterns, "testing_window")
        window, _ = _collect(window_section, text, used, 1)
        items["request_rate"] = _item("request_rate", rate)
        items["testing_window"] = _item("testing_window", window)
        items["required_identification"] = _item(
            "required_identification", identification, prominent=True
        )

        # The policy's own ineligible list first: it is the complete list, and
        # keyword matching over the same text only ever finds fragments of it.
        classes = ineligible_classes(text, used)
        classes_section = _section(patterns, "finding_classes")
        keyword_classes, _ = _collect(classes_section, text, used, _limit(classes_section, 6))
        for entry in keyword_classes:
            quote = " ".join(entry["quote"].lower().split())
            if any(
                quote in " ".join(existing["quote"].lower().split())
                or " ".join(existing["quote"].lower().split()) in quote
                for existing in classes
            ):
                continue
            classes.append(entry)
        brief["finding_classes"] = classes

        others_section = _section(patterns, "other_requirements")
        legal_section = _section(patterns, "legal")
        others, overflow = _collect(
            others_section,
            text,
            used,
            _limit(others_section, 6),
            avoid=legal_spans(patterns, text),
            avoid_phrases=[str(p).lower() for p in (legal_section.get("phrases") or [])],
        )
        brief["other_requirements"] = others
        brief["requirement_overflow"] = overflow
        # The submission conditions, quoted for the submit_report step. A policy that
        # states none of them gives an empty list, which the step reports as the policy
        # being silent about what a report must contain.
        brief["submission_conditions"] = submission_conditions(patterns, text)
    else:
        # No live text this time, but a profile exists: the fields below are the
        # policy as it was published when the profile was made.
        for section_id in ("automated_scanning", "request_rate", "testing_window"):
            items[section_id] = _item(section_id, [])
        items["required_identification"] = _item("required_identification", [], prominent=True)
        source = (profile.get("source") or {}) if profile else {}
        brief.update(
            status="profile_only",
            reason="policy_unavailable",
            message=(
                "This program's live policy could not be read. The fields below come from the "
                "profile of the policy as published on %s, not from a fresh read."
                % (source.get("fetched_at") or "an earlier date")
            ),
        )

    if profile is not None:
        # The automation line travels even when the profile is stale: it is the
        # run gate's floor, and it says on the card that it is the last one read.
        automation = program_profiles.field_of(profile, "automation")
        automation_item = _profile_item("automated_scanning", automation)
        if automation_item is not None:
            items["automated_scanning"] = automation_item

    if profile_fields is not None:
        profile = profile_fields
        for section_id, field_name in (
            ("request_rate", "request_rate"),
            ("testing_window", "testing_window"),
        ):
            entry = program_profiles.field_of(profile, field_name)
            item = _profile_item(section_id, entry)
            if item is not None:
                items[section_id] = item

        identification_entries = program_profiles.identification_entries(profile)
        stated = [entry for entry in identification_entries if program_profiles.is_stated(entry)]
        if stated:
            items["required_identification"] = _profile_item(
                "required_identification", None, prominent=True, quotes=stated
            )
        elif identification_entries:
            items["required_identification"] = _profile_item(
                "required_identification", identification_entries[0], prominent=True
            )

        ineligible = [
            {
                "phrase": None,
                "quote": _plain(entry.get("quote")),
                "source": PROFILE_SOURCE,
                "section": entry.get("section"),
            }
            for entry in profile.get("ineligible") or []
            if entry.get("quote")
        ]
        if ineligible:
            brief["finding_classes"] = ineligible

        brief.update(_profile_sections(profile))

    # The automation line last, because everything above contributes to it: the keyword
    # sections and the profile bring the quotes, and the run gate's own reading decides
    # the verdict. A card that decided this line itself is how one sentence came to be
    # "allowed" on the run path and "not stated" on the card.
    items["automated_scanning"] = _apply_automation_answer(
        items["automated_scanning"],
        automation_answer(text or None, verdict, handle,
                          shown_state=items["automated_scanning"].get("state")))

    brief["items"] = [
        items["automated_scanning"],
        items["request_rate"],
        items["testing_window"],
        items["required_identification"],
    ]
    brief["gate"] = _gate(verdict)
    if text:
        brief["generic"] = {
            "decided_by": verdict.get("decided_by"),
            "status": verdict.get("generic_status"),
            "matches": verdict.get("generic_matches") or [],
        }
    return brief
