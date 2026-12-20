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


def matrix_row(handle: str, intel_entry: Dict[str, Any], policy_dir: str = "/tmp/policies") -> Dict[str, Any]:
    text = read_policy(handle, policy_dir)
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
        if has_sandbox or has_creds:
            row["verdict"] = {"value": "conditional", "source": "policy-only"}
        else:
            row["verdict"] = {"value": "unknown", "source": "none"}
        row["test_target"] = {"value": "not established - no door has been worked on this program", "source": "none"}
        row["two_accounts_obtainable"] = {"value": "unknown", "source": "none"}
        row["markable_object"] = {"value": "unknown", "source": "none"}
    return row


def build(intel_path: str = "/tmp/intel.json", policy_dir: str = "/tmp/policies") -> List[Dict[str, Any]]:
    intel = json.load(open(intel_path))["ranked"]
    rows = [matrix_row(p["handle"], p, policy_dir) for p in intel]
    order = {"testable": 0, "conditional": 1, "not_testable": 2, "unknown": 3}
    rows.sort(key=lambda r: (order.get(r["verdict"]["value"], 9), r["program"]))
    return rows
