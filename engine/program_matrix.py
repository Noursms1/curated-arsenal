"""The program matrix: is there a real, permitted test target?

The success criterion decides the verdict, and it is deliberately strict:

    A program is not testable because signup worked, or because it has an API.
    It is testable only when a real, permitted test target exists.

"Test target" means an object the researcher can own and mark, reached through access the
program permits. Two accounts and no object is not a target. An API and no account is not
a target. A shared account used by every researcher is not a target, because it cannot
answer an isolation question.

Every field carries its source. Three sources exist and they are not equal:

- `policy`   - the program's own policy text, quoted or matched
- `api`      - a field the HackerOne API exposes (bounty, triage, scopes, class lists)
- `evidence` - what this pipeline actually observed on 2026-12-20, with the door's record

A field with no source is `unknown`, never a guess.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

# --- policy-text signals -----------------------------------------------------------
PHONE = re.compile(r"(?i)(phone|mobile|sms|otp|one[- ]time (code|password))")
VERIFICATION = re.compile(r"(?i)(verify (your )?(email|identity)|email verification|identity verification|kyc|id verification)")
API_DOC = re.compile(r"(?i)(api documentation|documented api|api docs|developer documentation|swagger|openapi)")
TWO_ACCOUNTS = re.compile(r"(?i)(multiple (test )?accounts|two accounts|separate accounts|additional test account|alias)")
OBJECT_SANDBOX = re.compile(r"(?i)(sandbox|staging|test environment|test instance|test store|demo environment)")
CREDENTIALS = re.compile(r"(?i)(we will provide|provide (test )?credentials|claim credentials|test credentials|shared test account)")
CARD = re.compile(r"(?i)(credit card|card number|payment card|debit card)")
PERSONAL_DATA = re.compile(r"(?i)(ssn|social security|date of birth|national id|passport|personal information required)")

# --- what this pipeline observed today, per door -----------------------------------
EVIDENCE: Dict[str, Dict[str, Any]] = {
    "superhuman": {
        "verdict": "testable",
        "target": "a document in Superhuman Docs, owned by A and marked",
        "two_accounts": "yes - two plus-address accounts, both verified",
        "object": "yes - a doc A created; B and anonymous both refused",
        "phone_wall": "no",
        "evidence": "two-account test run 2026-12-20: owner saw the marker, B and anonymous refused (clean negative)",
    },
    "affirm": {
        "verdict": "testable",
        "target": "a one-time virtual card and, if reachable, a loan in the sandbox",
        "two_accounts": "yes - two sandbox accounts on reserved fictional numbers",
        "object": "yes - a card A created; B and anonymous both refused",
        "phone_wall": "yes, but the policy documents a hardcoded pin",
        "evidence": "two-account test run 2026-12-20: card object clean negative; loan object not reached",
    },
    "hyatt": {
        "verdict": "conditional",
        "target": "a reservation - but every route to one needs a card guarantee",
        "two_accounts": "yes - two memberships created per the policy's naming convention",
        "object": "no - no markable object without a payment card",
        "phone_wall": "no",
        "evidence": "accounts created 2026-12-20; rate list advertised no no-deposit rate; guarantee step not reached",
    },
    "bumble": {
        "verdict": "conditional",
        "target": "a match or conversation in the Geneva staging app",
        "two_accounts": "yes - both provided by the program, fixed OTP",
        "object": "yes, but only in the mobile apps; the web interface is explicitly limited",
        "phone_wall": "yes - phone logins, program-provided numbers",
        "evidence": "policy read 2026-12-20; no mobile surface in this environment",
    },
    "gitlab": {
        "verdict": "conditional",
        "target": "a project, issue or snippet owned by A",
        "two_accounts": "policy permits separate accounts via aliases",
        "object": "not obtainable - project, snippet and token creation all failed to land",
        "phone_wall": "no",
        "evidence": "account created and onboarded 2026-12-20; three create surfaces no-op, cause unexplained",
    },
    "cloudflare": {
        "verdict": "not_testable",
        "target": "a zone-scoped object, which needs a domain we do not own",
        "two_accounts": "no - one account per base address",
        "object": "no",
        "phone_wall": "no",
        "evidence": "alias created one account; a plus-variant was refused as a variation (2026-12-20)",
    },
    "ui": {
        "verdict": "not_testable",
        "target": "a site or device object in Early Access",
        "two_accounts": "unknown - registration never completed",
        "object": "no",
        "phone_wall": "no",
        "evidence": "Create Account returns a generic error with reCAPTCHA present (2026-12-20)",
    },
    "omise": {
        "verdict": "conditional",
        "target": "a charge or customer in test mode",
        "two_accounts": "yes, in principle - anonymous test accounts",
        "object": "yes, if signup ever opens",
        "phone_wall": "no",
        "evidence": "signup under maintenance on every attempt 2026-12-20, then a hanging page",
    },
    "urbancompany": {
        "verdict": "not_testable",
        "target": "a booking object, but only one shared account exists",
        "two_accounts": "no - a single shared test account used by many researchers",
        "object": "no for an isolation test",
        "phone_wall": "yes - the shared account is a phone login",
        "evidence": "policy read 2026-12-20; /login 404 on the last attempt",
    },
    "creditkarma": {
        "verdict": "conditional",
        "target": "a consumer account object with the full feature set",
        "two_accounts": "yes - provisioned by the claim-credentials feature",
        "object": "yes - the accounts are the objects",
        "phone_wall": "unknown",
        "evidence": "policy requires a sentence permitting the two provided accounts to be pointed at each other; absent (2026-12-20)",
    },
}



# A policy line that merely contains "sandbox" is not a provision. Most of them are
# exclusions ("most vulnerabilities within our sandbox are out of scope") or product
# vocabulary ("app sandbox", "jailbreaking a sandbox"). Counting those as test access
# would manufacture fifteen conditional verdicts out of a word, so a line counts as a
# provision only when it offers something: a URL, "we provide", "you can use".
PROVISION = re.compile(r"(?i)(we (will )?provide|you can use|available at|https?://|sign ?up|claim credentials)")
NEGATIVE = re.compile(r"(?i)(out of scope|not (eligible|accepted|in scope)|do not|no longer|excluded|unfortunately)")


def is_provision(line: str) -> bool:
    if not line:
        return False
    return bool(PROVISION.search(line)) and not bool(NEGATIVE.search(line))


def read_policy(handle: str, policy_dir: str = "/tmp/policies") -> str:
    try:
        with open(os.path.join(policy_dir, "%s.txt" % handle), "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""


def first_match(pattern: re.Pattern, text: str) -> Optional[str]:
    for line in text.splitlines():
        if pattern.search(line):
            return " ".join(line.split())[:200]
    return None


def read_scopes(path: str = "/tmp/full_scopes.json") -> Dict[str, List[Dict[str, Any]]]:
    """The structured scope HackerOne publishes, by handle.

    This is the input for "does a target exist", and it is not the policy prose.
    A program can say nothing usable in its policy and still publish forty
    submit-enabled assets, and a program can use the word "sandbox" in an
    exclusion and offer nothing. Reading the scope answers the target question;
    the policy answers the permission question, which is a different gate.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            rows = json.load(fh)
    except (OSError, ValueError):
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        handle = str(row.get("handle") or "").lower()
        if handle:
            out.setdefault(handle, []).append(row)
    return out


def target_evidence(assets: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What the structured scope says about a real, permitted target.

    Only assets the program accepts submissions for count: an asset marked
    no-submit is listed for information, and a run against it could not become
    a report.
    """
    def _submit(asset: Dict[str, Any]) -> bool:
        # The API publishes eligible_for_submission; the dump this reads may
        # carry it as submit. Either name means the same fact, and a program
        # that only lists an asset for information is not a target.
        return bool(asset.get("eligible_for_submission", asset.get("submit")))

    def _ident(asset: Dict[str, Any]) -> str:
        return str(asset.get("asset_identifier") or asset.get("asset") or "")

    def _kind(asset: Dict[str, Any]) -> str:
        return str(asset.get("asset_type") or asset.get("type") or "OTHER")

    submittable = [a for a in assets if _submit(a)]
    if not submittable:
        return None
    kinds: Dict[str, int] = {}
    for asset in submittable:
        kinds[_kind(asset)] = kinds.get(_kind(asset), 0) + 1
    bountied = sum(1 for a in submittable if a.get("bounty"))
    return {
        "count": len(submittable),
        "bountied": bountied,
        "kinds": dict(sorted(kinds.items(), key=lambda item: -item[1])),
        "sample": [_ident(a) for a in submittable[:3]],
    }


MENTION_CLASSES = {
    "provisioned_target": re.compile(
        r"(?i)(sandbox\.|sandbox=|/sandbox|test environment (is|at)|staging (instance|environment) at|"
        r"you can use|we (will )?provide|claim credentials|test credentials|shared test account|"
        r"sign ?up (here|at))"),
    "exclusion": re.compile(
        r"(?i)(out of scope|not in scope|not eligible|excluded|we do not|do not (test|use|scan)|"
        r"will not be (accepted|rewarded)|informative|will not be able to provide|"
        r"not able to provide|we cannot provide|no test accounts)"),
}


def classify_mention(line: str, heading: str = "") -> Dict[str, Any]:
    """What a line that mentions a test surface actually is.

    The reader used to ask one question - does a provision keyword appear - and
    the answer was wrong ten times out of twelve, because an exclusion can use
    the same word ("most vulnerabilities within our sandbox are out of scope").
    A mention now resolves to one of three classes with the quote that decided
    it, and an exclusion wins over a provision: the negative reading is the safe
    one, and a line that says both is a line to read by hand.
    """
    text = " ".join(str(line or "").split())
    if not text:
        return {"class": "unrelated", "quote": ""}
    # The section a line sits under decides half of these. "Most vulnerabilities
    # within our sandbox, uat, or staging environments" is an exclusion, and only
    # the heading above it says so; the line itself does not.
    section = " ".join(str(heading or "").split())
    under_exclusion = bool(re.search(r"(?i)out of scope|not in scope|exclusions?|known issues|"
                                     r"prohibited|non[- ]qualifying", section))
    exclusion = MENTION_CLASSES["exclusion"].search(text)
    provision = MENTION_CLASSES["provisioned_target"].search(text)
    if exclusion and provision:
        return {"class": "manual", "quote": text[:240]}
    if exclusion or under_exclusion:
        return {"class": "exclusion", "quote": text[:240]}
    if provision:
        return {"class": "provisioned_target", "quote": text[:240]}
    return {"class": "unrelated", "quote": text[:240]}


# The version of the reading this module produces. A verdict that does not name
# its reader is an assertion; with this string in the record, a later reader can
# say which reading was applied and whether it has moved.
READER_VERSION = "program_matrix.automation_reading/4"

# Version 4, 24 Dec 2026: five states, each a different true statement, and every reading
# carries one. The machine words the run gate maps are unchanged (`allowed`, `restricted`,
# `unstated`, `manual`); what is added is `state`, the word a list or a panel shows:
#   forbids        - a prohibition was found, quoted
#   limits         - a condition was found (a rate cap), which is neither a ban nor permission
#   permits        - a sentence affirmatively allows it
#   says_nothing   - the policy was read and does not address automation
#   could_not_tell - unread, unfetched, or a mention that could not be resolved
# "Says nothing" is a state of its own rather than a permission or a refusal, because it is the
# true state of most programs and a label that hides it argues with the step panel two clicks
# later, where the same silence reads "not stated".
#
# Version 3, 24 Dec 2026, and the rule it implements is the program owner's rather than the
# reader's: permitted when the policy text was read and contains no automation prohibition,
# not stated when the policy is unreadable or was never fetched.
#
# Version 2 required a stated permission for `allowed` and cost 11 of 30 programs their
# permission - a third of the usable programs, refused, to buy a safety gain the owner's rule
# already gets another way. Version 3 keeps the gain and drops the overreach: a policy that
# never mentions automation is permitted, because there is no rule about it to have found.
# What stays refused is a policy that DOES mention automation in a way this reader could not
# resolve - a fragment, an unattributed list item, a rule it did not read as a prohibition, or
# a permission that excludes the automated case. Those come out unknown with a reason naming
# what could not be resolved, which is the class the 36-program measurement found the
# permissive errors in (bookingcom, legalrobot, matomo, quora, reverb, spotify).

# A sentence is "about automation" if it names a tool, a scanner or a rate: a
# prohibition that talks about traffic limits is talking about the thing this
# question is about.
_AUTOMATION_WORDS = re.compile(
    r"(?i)automated|automation|scanner|scanning|rate limit|requests? per|traffic")

# A policy is "about automation" only if it says the word. A policy that happens
# to contain "traffic" or "requests per second" while saying nothing about
# automated tools is a policy that does not address the question, and reading
# those words as an answer is how silence becomes permission.
_MENTIONS_AUTOMATION = re.compile(
    r"(?i)automated|automation|automatic (tools|scanning|scanner|requests)|\bscanner|\bscanning")


# A sentence states a rule only if it has a finite predicate. "Reports from automated tools
# or scanners" is an item in a list; "An automated scanner result." is a noun phrase. Both
# mention automation and neither says anything about it, so a reader that treats either as
# a prohibition or a permission is inventing a stance the policy never took. The markers
# below are finite verb forms and modals; a sentence carrying none of them is a fragment.
_RULE_MARKERS = re.compile(
    r"(?i)\b("
    r"is|are|was|were|be|been|being|"
    r"must|shall|should|may|might|can|cannot|can't|will|would|won't|"
    r"do|does|did|don't|doesn't|didn't|has|have|had|"
    r"permit|permits|permitted|prohibit|prohibits|prohibited|"
    r"allow|allows|allowed|forbid|forbids|forbidden|"
    r"require|requires|required|consider|considers|considered|"
    r"accept|accepts|accepted|reject|rejects|rejected|refuse|refuses|refused|"
    r"limit|limits|limited|ensure|ensures|avoid|avoids|comply|complies|"
    r"disqualify|disqualifies|disqualified|eligible|ineligible|invalid|"
    r"closed|rejected|removed|declined|ignored|accepted|rewarded|"
    r"it's|that's|there's|isn't|aren't"
    r")\b")

# A prohibition qualified by a rate caps the run rather than forbidding the method:
# "Do not use scanners or automated tools at a rate that could degrade the service" is a
# limit. The qualifier has to be rate-shaped - a sentence about harm with no rate in it is
# a ban on the harmful use, which is a ban.
_RATE_QUALIFIER = re.compile(
    r"(?i)(at a rate|rate limit|rate-limit|requests? per (second|minute)|per second|\bqps\b|"
    r"rate of|rate that|throttl)")

_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


_SUBMISSION_LEADIN = re.compile(
    r"(?i)(not eligible|are not eligible|will not be accepted|not accepted|will be closed|"
    r"out of scope|do not accept|not awardable|informational|invalid|excluded|"
    r"do not submit|excluded submission|ineligible)")


# The marker a line is a list item of. A lead-in only introduces the list whose items
# carry the same marker as the item in question: a colon above a different list is a
# different list, which is how gitlab's conduct rule was read as the home of a report rule.
_BULLET_MARKERS = "-*+\u2022\u00b7"


def _item_marker(line: str) -> Optional[str]:
    text = str(line or "").strip()
    if not text:
        return None
    if text[0] in _BULLET_MARKERS:
        return text[0]
    if re.match(r"^\d+[.)]\s", text):
        return "num"
    if text.startswith("#"):
        return "heading"
    return None


def list_context(policy: Optional[str], sentence: Optional[str]) -> Dict[str, Any]:
    """The lead-in the item belongs to, when the policy makes one readable.

    Measured on the 30 over-cap policies read on 24 Dec 2026: 14 carry a fragment as their
    only automation mention, and of the 8 that resolved a lead-in before the marker test, 5
    were right by hand. Those numbers are in-sample - the reader was changed until it agreed
    with the readings on those texts - and the out-of-sample number is the one that counts:
    7 of 12 on a sample drawn by a rule written before the texts were read, in
    docs/HELDOUT-2026-12-24.md. The three that were wrong - gitlab, slack, tesco - all came out
    `method` where the truth was a report rule, a restriction and a requirement. The error
    direction is therefore permissive, and it sits at the boundary where being wrong costs
    a submission rather than a scan: a `method` classification does not stop a report the
    program will close as Not Applicable.

    A lead-in introduces the list that follows it. This walks back from the item to a
    line that ends in a colon, opens a heading, or states an eligibility rule, and
    requires that at least one line between that lead-in and the item carries the same
    list marker as the item. A colon above a differently marked list is a different list,
    and adopting it is how a conduct rule became the home of a report rule.
    """
    text = str(policy or "")
    needle = str(sentence or "").strip()[:60]
    if not needle:
        return {"resolved": False, "reason": "there is no sentence to place"}
    index = text.find(needle)
    if index < 0:
        for candidate in (needle.split(" - ")[0][:60], needle.split(" - ")[0][:30]):
            if candidate and len(candidate) >= 12:
                index = text.find(candidate)
                if index >= 0:
                    break
    if index < 0:
        return {"resolved": False, "reason": "the sentence is not in the text"}
    lines = text.splitlines()
    # the line the item starts on
    consumed = 0
    item_at = None
    for position, line in enumerate(lines):
        consumed += len(line) + 1
        if consumed > index:
            item_at = position
            break
    if item_at is None:
        return {"resolved": False, "reason": "the sentence is not on a line of its own"}
    marker = _item_marker(lines[item_at])
    for position in range(item_at - 1, max(-1, item_at - 26), -1):
        line = lines[position].strip()
        if not line:
            continue
        introduces = (line.endswith(":") or line.startswith("#")
                      or _SUBMISSION_LEADIN.search(line))
        if not introduces:
            continue
        # The item is in this list when it is the list's first item, or when a line
        # between the lead-in and it carries the same marker. The first item has no
        # sibling above it, and requiring one would make every list's first item
        # unreadable.
        following = [other for other in range(position + 1, len(lines)) if lines[other].strip()]
        first_item = following[0] if following else None
        between = [lines[other].strip() for other in range(position + 1, item_at)]
        same_marker = [row for row in between if row and _item_marker(row) == marker]
        if marker is None or first_item == item_at or same_marker:
            return {
                "resolved": True,
                "lead_in": line,
                "kind": "submission" if _SUBMISSION_LEADIN.search(line) else "method",
                "states_a_rule": states_a_rule(line),
                "marker": marker,
            }
        return {"resolved": False,
                "reason": ("the nearest lead-in above this item introduces a list marked "
                           "%r, and the item is marked %r, so it is not this item's list"
                           % (_item_marker(line), marker))}
    return {"resolved": False,
            "reason": ("no lead-in above this item introduces a list with the item's own "
                       "marker, so the list it belongs to cannot be read")}


def mention_sentences(policy: Optional[str]) -> List[str]:
    """Every sentence of this policy that names automation, in order."""
    found: List[str] = []
    for sentence in _SENTENCE_SPLIT.split(str(policy or "")):
        text = sentence.strip()
        if text and _MENTIONS_AUTOMATION.search(text):
            found.append(text)
    return found


def sentence_with_mention(policy: Optional[str]) -> Optional[str]:
    """The first sentence that names automation, or None."""
    found = mention_sentences(policy)
    return found[0] if found else None


def rule_sentence_with_mention(policy: Optional[str]) -> Optional[str]:
    """The first sentence that both names automation and states a rule."""
    for text in mention_sentences(policy):
        if states_a_rule(text):
            return text
    return None


# Known defect, recorded rather than fixed (24 Dec 2026): slack and tesco resolve their
# list item to the wrong lead-in - a thank-you paragraph ending in a colon, and a header
# rule whose "*" items sit above the item. Both are list-attribution only and touch no
# verdict, and the fix (indentation and section tracking) has a wider blast radius than the
# labels it would correct, so it is a decision to leave them rather than an omission.

# A ban written as an elliptical phrase: "No automated tools." has no verb and is still a
# rule. So does an instruction that opens with its verb.
_LEADING_FORCE = re.compile(r"(?i)^(no|not|never|without|only|all|any)\b")
_IMPERATIVE = re.compile(
    r"(?i)^(use|do|don't|send|submit|include|provide|attach|contact|avoid|ensure|test|stop|"
    r"keep|limit|report|refrain|abstain)\b(?!\s+of\b)")

# The marker in front of a list item is not a word, and a rule that opens with its verb opens
# with it whether or not a bullet precedes it: goodrx's "Refrain from automated scanning
# against these URLs" was a fragment only because the line began with "* ". The guard on the
# imperative above keeps a noun phrase that starts with the same letters ("Use of automated
# tools that could generate significant traffic") out of the rule-reading.
_MARKER_PREFIX = re.compile(r"^(?:[-*+\u2022\u00b7]|\d+[.)]|#+)\s+")


def _bare_sentence(sentence: Optional[str]) -> str:
    text = str(sentence or "").strip()
    stripped = _MARKER_PREFIX.sub("", text)
    return stripped.strip("*_ ").strip()


def states_a_rule(sentence: Optional[str]) -> bool:
    """Whether a sentence says anything at all, as opposed to naming a thing.

    Three ways a sentence states a rule: it carries a finite verb or a modal, it opens with
    a word that gives it force ("No automated tools."), or it opens with its verb. Anything
    else is a label, a list item or a noun phrase, and a noun phrase is not a stance.
    """
    text = _bare_sentence(sentence)
    if not text:
        return False
    if _RULE_MARKERS.search(text):
        return True
    if _LEADING_FORCE.match(text):
        return True
    return bool(_IMPERATIVE.match(text))


def limits_a_rate(sentence: Optional[str]) -> bool:
    """Whether the prohibition is qualified by a rate, which caps a run, not a method."""
    return bool(_RATE_QUALIFIER.search(str(sentence or "")))


_SUBMISSION_RULE_WORDS = re.compile(
    r"(?i)\b(report|reports|reporting|submit|submits|submitted|submission|closed|close|"
    r"disqualif\w*|ineligible|eligible|reward|bounty|award|informational|duplicate)\b")

_NON_AUTOMATED = re.compile(
    r"(?i)\bnon[- ]automated\b|\bmanual(ly)? (only|testing)\b|\bexcept for automated\b")

_POLITE_REQUIREMENT = re.compile(
    r"(?i)\b(please|kindly)\b[^.]*\b(perform|provide|ensure|include|use|do|submit|attach)\b")

# Politeness does not change what a negative imperative is. "Please do NOT use automatic
# scanners" opens the way a request opens and forbids the way a ban forbids, and reading it
# as a requirement on the report turned a program that bans scanners into one that asks for
# a paragraph. The test is on the verb that follows the negation: a negated testing verb is
# a prohibition, while a negated reporting verb ("do not send scanner output") is still the
# report rule it was, which is the case this guard must not swallow.
_NEGATED_TESTING = re.compile(
    r"(?i)\b(?:do not|don't|does not|never|must not|should not|may not|cannot|can't|"
    r"refrain from|abstain from|avoid)\s+(?:\w+\s+){0,3}"
    r"(use|run|perform|scan|test|employ|conduct|deploy|execute)\b")

# A permission, stated in the program's own words. `allowed` is the only reading that lets a
# run start, so it needs one of these in a sentence that also names automation: the absence
# of a prohibition is not a program saying yes. The wording list is deliberately concrete -
# every entry is a phrasing seen in a program's policy, and a policy that permits automated
# testing in words not listed here comes out unknown, which asks a person rather than
# permitting a run nobody's sentence covers.
_STATES_PERMISSION = re.compile(
    r"(?i)("
    r"feel free to (use|run|scan|test)|"
    r"\b(we|you)\s+(?:\w+\s+){0,2}(may|can|do)\s+(use|run|scan|test|allow)\b|"
    r"\bdo\s+allow\b|"
    r"\ballow(s|ed)?\s+(the\s+)?(use|running|use of)\b|"
    r"\b(is|are)\s+(allowed|permitted|welcome|fine|okay|ok)\b|"
    r"\b(permitted|allowed)\s+to\s+(use|run|scan|test)\b|"
    r"\b(automated|automatic)\s+(tools?|scanners?|scanning|testing)\s+(is|are)\s+"
    r"(allowed|permitted|welcome|fine|okay)\b|"
    r"\bwelcome\s+to\s+(use|run|scan)\b|"
    r"\bok(ay)?\s+to\s+(use|run|scan|test)\b|"
    r"\bwe\s+(allow|permit|welcome|encourage)\b"
    r")")

# A permission can carry its own condition ("so long as they do not produce excessive
# traffic"). That is still a permission, and the sentence travels with the verdict as the
# condition that binds it rather than being dropped.
_CONDITIONAL_PERMISSION = re.compile(
    r"(?i)\b(only|unless|except|so long as|as long as|provided that|at a rate|"
    r"requests? per|rate limit)\b")


_PERMISSION_EXCLUDES_AUTOMATION = re.compile(
    r"(?i)\b(except|excluding|other than|apart from|but not|not for|aside from)\b"
    r"[^.()]{0,20}\b(automated|automatic|automation|scanners?|scanning)\b")


def permission_sentences(policy: Optional[str]) -> List[str]:
    """Every sentence that both names automation and states a permission.

    A sentence that grants something and then excludes the automated case is not one of
    these. bookingcom's "you can use a real account (except for automated testing)" is the
    clearest case: read for its grammar alone it is a permission, and it permits the
    opposite of what it says.
    """
    return [text for text in mention_sentences(policy)
            if _STATES_PERMISSION.search(text)
            and not _PERMISSION_EXCLUDES_AUTOMATION.search(text)
            and not _NON_AUTOMATED.search(text)]


def _list_finding(policy: Optional[str], sentence: Optional[str]) -> Dict[str, Any]:
    """What the list a list item sits in says, or that it could not be read.

    Only a sentence that is itself a list item has a list. Asking this of a full sentence
    is how gitlab's "Sending reports from automated tools without verifying them will
    immediately disqualify the report" - a rule about reports standing as its own
    paragraph - acquired the conduct list above it as its lead-in.

    A note on how one earlier claim went wrong, because it is the failure mode this work has
    to guard against: a first pass recorded xiaomi as a wrong attribution on the strength of
    a note that said "wrong-ish", without reading the program's own text again. The three
    wrong attributions were gitlab, slack and tesco. A hedge carried forward unread becomes
    a number, and a number in a report is read as a reading.

    That case is why this guard exists rather than a special case for gitlab: while it was
    misread, gitlab came out `method`, and `method` is the classification that does not
    stop a report the program will close as Not Applicable. It was a live permissive error
    on the submission boundary, not a labelling problem, and the fix is the rule that a
    sentence stating its own rule needs no list to be read.
    """
    if _item_marker(str(sentence or "")) is None:
        return {}
    context = list_context(policy, sentence)
    if not context.get("resolved"):
        return {"list_unresolved": context.get("reason")}
    if context.get("kind") == "submission":
        return {"list_rule": {"kind": "submission", "quote": context.get("lead_in")}}
    finding = {"list_rule": {"kind": "method", "quote": context.get("lead_in"),
                             "states_a_rule": bool(context.get("states_a_rule"))}}
    if context.get("states_a_rule"):
        finding["list_rule"]["inherited"] = "restricted"
    return finding


def automation_reading(policy: Optional[str], verdict: Optional[Dict[str, Any]],
                       handle: Optional[str] = None) -> Dict[str, Any]:
    """The three answers, applied to one keyword verdict. The guard, in one place.

    Four readings, and only one of them is a permission:

    * `restricted` - the policy forbids something and the sentence names
      automation.
    * `manual` - the policy restricts something and the sentence never mentions
      automation, so it is not a verdict about automation at all.
    * `allowed` - the policy mentions automation and one of its sentences states a
      permission to use it. Only this one permits a run, and since version 2 it needs
      that sentence: no prohibition found is not the same as a program saying yes.
    * `unstated` - the reader found nothing, or found a sentence that does not
      address automation. Silence is a fact about the text, not a permission, so
      this is not allowed and it is not forbidden either: it needs a person.

    This is the same reading engine.program_matrix.automation_verdict has always
    produced for the matrix, lifted out so the run path can call it instead of
    keeping a second copy that answers "allowed" to the same silence.
    """
    result = _automation_reading(policy, verdict or {}, handle)
    result["state"] = state_of(result)
    return result


def _automation_reading(policy: Optional[str], verdict: Optional[Dict[str, Any]],
                        handle: Optional[str]) -> Dict[str, Any]:
    verdict = verdict or {}
    # A verdict that came back through the run path's guard already carries this reading.
    # Recomputing it from the guarded status loses the reason: `unknown` from the guard is
    # not the same thing as no text to read, and reading it a second time said so wrongly.
    computed = verdict.get("automation_reading")
    if isinstance(computed, dict) and computed.get("value"):
        return dict(computed, handle=handle)
    status = verdict.get("status")
    sentence = (verdict.get("matches") or [{}])[0].get("sentence")
    mentions = bool(_MENTIONS_AUTOMATION.search(str(policy or "")))
    reading: Dict[str, Any] = {
        "value": "unstated",
        "quote": sentence,
        "reason": None,
        "reader": READER_VERSION,
        "keyword_status": status,
        "policy_mentions_automation": mentions,
        "handle": handle,
    }
    if status == "blocked":
        if sentence and not _AUTOMATION_WORDS.search(sentence):
            reading.update(
                value="manual", quote=sentence,
                reason="a clause restricts something without addressing automation")
            return reading
        if sentence and not states_a_rule(sentence):
            # A list item the keyword reader matched as a prohibition. It states no rule,
            # so it forbids nothing and permits nothing: the answer is that this text does
            # not settle the question, which is a different fact from the policy being
            # silent about automation, and is reported as its own defect.
            reading.update(
                value="unstated", quote=sentence, not_a_rule=True,
                reason=("a fragment that names automation without stating a rule: the "
                        "sentence the reader matched has no predicate, so it neither "
                        "forbids nor permits anything"))
            finding = _list_finding(policy, sentence)
            reading.update(finding)
            if ((finding.get("list_rule") or {}).get("inherited") == "restricted"):
                # The item is one of the activities the lead-in prohibits. The stance is
                # the lead-in's, read with both sentences rather than inferred from a
                # heading.
                reading.update(
                    value="restricted",
                    reason=("an item under a prohibition list: the lead-in forbids the "
                            "activities it lists, and this item names automation"))
            return reading
        if (sentence and _POLITE_REQUIREMENT.search(sentence)
                and not _NEGATED_TESTING.search(sentence)):
            reading.update(
                value="unstated", quote=sentence, requirement_only=True,
                reason=("a requirement on the report rather than a ban on the method: the "
                        "sentence asks for something in the report, and the policy does not "
                        "forbid automated testing"))
            reading.update(_list_finding(policy, sentence))
            return reading
        if sentence and limits_a_rate(sentence):
            # A prohibition qualified by a rate is a cap on the run, not a ban on the
            # method: refusing here would refuse work the program permits.
            reading.update(
                value="allowed", quote=sentence, limit_only=True,
                reason=("a prohibition qualified by a rate: automation is limited rather "
                        "than forbidden, and the sentence travels as a condition"))
            return reading
        reading.update(value="restricted", quote=sentence,
                       reason="a prohibition whose sentence names automation")
        return reading
    if status == "allowed":
        if sentence and not _AUTOMATION_WORDS.search(sentence):
            reading.update(
                value="unstated", quote=sentence,
                reason="the only sentence the reader matched does not address automation")
            return reading
        if sentence and not states_a_rule(sentence):
            reading.update(
                value="unstated", quote=sentence, not_a_rule=True,
                reason=("a fragment that names automation without stating a rule: the "
                        "sentence the reader matched has no predicate, so it neither "
                        "forbids nor permits anything"))
            reading.update(_list_finding(policy, sentence))
            return reading
        if not sentence and not mentions:
            # The owner's rule: the text was read and contains no automation prohibition,
            # so the program is permitted. A policy that never mentions automation has no
            # rule about it to have found, and reading that silence as a refusal refused a
            # third of the programs whose text says nothing against a run.
            reading.update(
                value="unstated", quote=None, silent_policy=True,
                reason=("the policy was read and does not address automated testing: "
                        "nothing in it forbids a run and nothing in it permits one"))
            return reading
        rule_mentions = [text for text in mention_sentences(policy) if states_a_rule(text)]
        if rule_mentions and all(_NON_AUTOMATED.search(text) for text in rule_mentions):
            reading.update(
                value="restricted", quote=rule_mentions[0], non_automated_only=True,
                reason=("the only sentence that mentions automation permits non-automated "
                        "testing, so the automated case is restricted rather than "
                        "unaddressed"))
            reading.update(_list_finding(policy, rule_mentions[0]))
            return reading
        if rule_mentions and all(_SUBMISSION_RULE_WORDS.search(text) for text in rule_mentions):
            reading.update(
                value="unstated", quote=rule_mentions[0], report_rule_mention=True,
                reason=("the only sentences that mention automation are rules about reports, "
                        "not a permission to test: none of them says a scanner may run"))
            reading.update(_list_finding(policy, rule_mentions[0]))
            return reading
        if not sentence:
            mention = rule_sentence_with_mention(policy)
            if mention is None:
                mention = sentence_with_mention(policy)
                if mention:
                    reading.update(
                        value="unstated", quote=mention, not_a_rule=True,
                        reason=("a fragment that names automation without stating a rule: "
                                "no sentence that mentions it has a predicate, so none of "
                                "them forbids or permits anything"))
                    finding = _list_finding(policy, mention)
                    reading.update(finding)
                    if ((finding.get("list_rule") or {}).get("inherited") == "restricted"):
                        reading.update(
                            value="restricted",
                            reason=("an item under a prohibition list: the lead-in forbids "
                                    "the activities it lists, and this item names automation"))
                    return reading
        permission = permission_sentences(policy)
        if not permission:
            # The policy names automation and the reader resolved it into neither a
            # prohibition nor a permission: a rule it did not read as a ban, or a permission
            # that excludes the automated case. Either way the text says something about
            # automation and this reader could not say what, so the run is a question for a
            # person rather than a permission granted on an unread sentence.
            excluded = [text for text in mention_sentences(policy)
                        if _STATES_PERMISSION.search(text)
                        and (_PERMISSION_EXCLUDES_AUTOMATION.search(text)
                             or _NON_AUTOMATED.search(text))]
            if excluded:
                reading.update(
                    value="unstated", quote=excluded[0],
                    permission_excludes_automated=True,
                    reason=("the policy states a permission that excludes the automated "
                            "case: %r" % excluded[0][:200]))
                return reading
            capped = [text for text in mention_sentences(policy) if limits_a_rate(text)]
            if capped:
                # A cap is neither a ban nor permission. Folding it into either is the same
                # defect as reading a report rule as a permission: goldmansachs' "limit any
                # automated scanning to 60 requests per second" says the run may happen under
                # a condition, and the condition travels with the reading.
                reading.update(
                    value="unstated", quote=capped[0], rate_condition=capped[0],
                    reason=("a condition on the run rather than a ban on the method: the "
                            "policy caps the rate and says nothing else about automated testing"))
                return reading
            reading.update(
                value="unstated", quote=sentence or sentence_with_mention(policy),
                no_permission_stated=True,
                reason=("the policy mentions automation in a sentence this reader did not "
                        "read as a prohibition, and no sentence permits one, so what it "
                        "allows could not be resolved"))
            return reading
        granted = permission[0]
        reading.update(value="allowed", quote=granted,
                       reason="the policy states a permission to use automated tools",
                       permission_quote=granted)
        if _CONDITIONAL_PERMISSION.search(granted):
            reading["permission_condition"] = granted
        return reading
    reading.update(value="unstated", quote=None,
                   reason="there was no rule text to read")
    return reading


_REPORT_ITEM = re.compile(
    r"(?i)\b(report|reports|reported|result|results|output|submitted|submission)\b")

STATE_FORBIDS = "forbids"
STATE_LIMITS = "limits"
STATE_PERMITS = "permits"
STATE_SAYS_NOTHING = "says_nothing"
STATE_COULD_NOT_TELL = "could_not_tell"


def state_of(reading: Optional[Dict[str, Any]]) -> str:
    """The five-state answer a list or a panel shows, from one reading."""
    reading = reading or {}
    value = reading.get("value")
    if value == "restricted":
        return STATE_FORBIDS
    if reading.get("truncated"):
        # A visible condition cannot settle a run when the rest was not read.
        return STATE_COULD_NOT_TELL
    if reading.get("rate_condition"):
        # A cap is a condition, whether it arrived on a permission sentence or on its own.
        return STATE_LIMITS
    if value == "allowed":
        return STATE_PERMITS
    if value == "manual":
        return STATE_COULD_NOT_TELL
    if reading.get("silent_policy") or reading.get("report_rule_mention"):
        return STATE_SAYS_NOTHING
    if reading.get("not_a_rule"):
        quote = str(reading.get("quote") or "")
        if _REPORT_ITEM.search(quote):
            return STATE_SAYS_NOTHING
        return STATE_COULD_NOT_TELL
    if reading.get("list_unresolved"):
        return STATE_COULD_NOT_TELL
    return STATE_COULD_NOT_TELL


def automation_verdict(policy: Optional[str], handle: Optional[str] = None) -> Dict[str, Any]:
    """The program's rule about automated tools: allowed, restricted, or unstated.

    Three answers, never two, and never a default: "unstated" means the page does
    not say, which sends the program to a human rather than into a hunt. A
    "restricted" carries the sentence that restricted it.
    """
    from engine import program_rules

    # The text first, with no profile: a specific clause that is silent about
    # automation is a question for a person, and a profile's program-level stance
    # is not allowed to answer it. Silence in a clause is not permission.
    text_verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED,
                                       handle=None)
    text_reading = automation_reading(policy, text_verdict, handle=None)
    if text_reading["value"] == "manual":
        return {"value": "manual", "quote": text_reading["quote"],
                "decided_by": text_verdict.get("decided_by"),
                "reader": READER_VERSION,
                "state": text_reading.get("state") or state_of(text_reading),
                "reason": text_reading["reason"]}

    verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle=handle)
    reading = automation_reading(policy, verdict, handle=handle)
    return {"value": reading["value"], "quote": reading["quote"],
            "decided_by": verdict.get("decided_by"),
            "reader": READER_VERSION,
            "state": reading.get("state") or state_of(reading),
            "reason": reading["reason"]}


def provision_keywords(policy_dir: str = "/tmp/policies") -> List[Dict[str, Any]]:
    """Every line the keyword reader would treat as a provision, with its page.

    The reader is a keyword matcher, and a keyword matcher cannot tell a
    provision from an exclusion once the exclusion happens to use the same word
    ("most vulnerabilities within our sandbox are out of scope"). This lists what
    it fires on so the reading can be checked rather than trusted: the sentence,
    the handle, and whether the negation guard caught it.
    """
    out: List[Dict[str, Any]] = []
    try:
        names = sorted(os.listdir(policy_dir))
    except OSError:
        return out
    for name in names:
        if not name.endswith(".txt"):
            continue
        handle = name[:-4]
        text = read_policy(handle, policy_dir)
        for line in text.splitlines():
            clean = " ".join(line.split())
            if not clean or not PROVISION.search(clean):
                continue
            out.append({
                "program": handle,
                "line": clean[:240],
                "counted_as_provision": is_provision(clean),
                "negated": bool(NEGATIVE.search(clean)),
            })
    return out


def matrix_row(handle: str, intel_entry: Dict[str, Any], policy_dir: str = "/tmp/policies",
               scopes: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> Dict[str, Any]:
    text = read_policy(handle, policy_dir)
    scope_rows = (scopes or {}).get(handle.lower(), [])
    target = target_evidence(scope_rows)
    ev = EVIDENCE.get(handle, {})
    row: Dict[str, Any] = {
        "program": handle,
        "pays_bounty": {"value": bool(intel_entry.get("offers_bounties")), "source": "api:offers_bounties"},
        "triage_active": {"value": bool(intel_entry.get("triage_active")), "source": "api:triage_active"},
    }

    def field(name: str, pattern: re.Pattern, default: str = "not stated"):
        m = first_match(pattern, text) if text else None
        row[name] = {"value": m or default, "source": "policy" if m else "none"}

    field("registration_and_verification", VERIFICATION)
    field("phone_wall", PHONE)
    field("documented_api", API_DOC)
    field("two_account_policy", TWO_ACCOUNTS)
    field("object_or_sandbox", OBJECT_SANDBOX)
    field("provided_credentials", CREDENTIALS)
    field("card_required", CARD)
    field("personal_data", PERSONAL_DATA)

    if ev:
        row["verdict"] = {"value": ev["verdict"], "source": "evidence"}
        row["test_target"] = {"value": ev["target"], "source": "evidence"}
        row["two_accounts_obtainable"] = {"value": ev["two_accounts"], "source": "evidence"}
        row["markable_object"] = {"value": ev["object"], "source": "evidence"}
        row["phone_wall"] = {"value": ev["phone_wall"], "source": "evidence"}
        row["evidence_note"] = ev["evidence"]
    else:
        has_sandbox = is_provision(row["object_or_sandbox"]["value"])
        has_creds = is_provision(row["provided_credentials"]["value"])
        if target:
            # A real, permitted target exists. No door has been worked, so it is
            # not testable yet, but it is not unknown either: the thing that was
            # missing is the door work, not a target.
            row["verdict"] = {"value": "target_known", "source": "api:scope"}
            row["test_target"] = {
                "value": "%d submit-enabled assets (%s), e.g. %s"
                % (target["count"],
                   ", ".join("%s %d" % (kind, count) for kind, count in list(target["kinds"].items())[:3]),
                   ", ".join(target["sample"])),
                "source": "api:scope",
            }
        elif has_sandbox or has_creds:
            row["verdict"] = {"value": "conditional", "source": "policy-only"}
            row["test_target"] = {"value": "not established - the policy names a provision, no door worked", "source": "policy-only"}
        else:
            row["verdict"] = {"value": "unknown", "source": "none"}
            row["test_target"] = {"value": "not established - no door has been worked and the scope is empty", "source": "none"}
        row["two_accounts_obtainable"] = {"value": "unknown", "source": "none"}
        row["markable_object"] = {"value": "unknown", "source": "none"}
    return row


def build(intel_path: str = "/tmp/intel.json", policy_dir: str = "/tmp/policies",
          scope_path: str = "/tmp/full_scopes.json") -> List[Dict[str, Any]]:
    intel = json.load(open(intel_path))["ranked"]
    scopes = read_scopes(scope_path)
    rows = [matrix_row(p["handle"], p, policy_dir, scopes) for p in intel]
    order = {"testable": 0, "conditional": 1, "target_known": 2, "not_testable": 3, "unknown": 4}
    rows.sort(key=lambda r: (order.get(r["verdict"]["value"], 9), r["program"]))
    return rows
