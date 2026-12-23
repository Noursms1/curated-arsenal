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
READER_VERSION = "program_matrix.automation_reading/1"

# A sentence is "about automation" if it names a tool, a scanner or a rate: a
# prohibition that talks about traffic limits is talking about the thing this
# question is about.
_AUTOMATION_WORDS = re.compile(
    r"(?i)automated|automation|scanner|scanning|rate limit|requests? per|traffic")

# A policy is "about automation" only if it says the word. A policy that happens
# to contain "traffic" or "requests per second" while saying nothing about
# automated tools is a policy that does not address the question, and reading
# those words as an answer is how silence becomes permission.
_MENTIONS_AUTOMATION = re.compile(r"(?i)automat|scanner|scanning")


def automation_reading(policy: Optional[str], verdict: Optional[Dict[str, Any]],
                       handle: Optional[str] = None) -> Dict[str, Any]:
    """The three answers, applied to one keyword verdict. The guard, in one place.

    Four readings, and only one of them is a permission:

    * `restricted` - the policy forbids something and the sentence names
      automation.
    * `manual` - the policy restricts something and the sentence never mentions
      automation, so it is not a verdict about automation at all.
    * `allowed` - the reader found no prohibition and the policy does mention
      automation. Only this one permits a run.
    * `unstated` - the reader found nothing, or found a sentence that does not
      address automation. Silence is a fact about the text, not a permission, so
      this is not allowed and it is not forbidden either: it needs a person.

    This is the same reading engine.program_matrix.automation_verdict has always
    produced for the matrix, lifted out so the run path can call it instead of
    keeping a second copy that answers "allowed" to the same silence.
    """
    verdict = verdict or {}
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
        reading.update(value="restricted", quote=sentence,
                       reason="a prohibition whose sentence names automation")
        return reading
    if status == "allowed":
        if sentence and not _AUTOMATION_WORDS.search(sentence):
            reading.update(
                value="unstated", quote=sentence,
                reason="the only sentence the reader matched does not address automation")
            return reading
        if not sentence and not mentions:
            reading.update(
                value="unstated", quote=None,
                reason="no prohibition was found and the policy never mentions automation")
            return reading
        reading.update(value="allowed", quote=sentence,
                       reason="the policy mentions automation and states no prohibition")
        return reading
    reading.update(value="unstated", quote=None,
                   reason="there was no rule text to read")
    return reading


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
                "reason": text_reading["reason"]}

    verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED, handle=handle)
    reading = automation_reading(policy, verdict, handle=handle)
    return {"value": reading["value"], "quote": reading["quote"],
            "decided_by": verdict.get("decided_by"),
            "reader": READER_VERSION,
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
