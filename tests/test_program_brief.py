# -*- coding: utf-8 -*-
"""The pre-scan brief: what the program wrote, quoted, before anything runs."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from engine import hackerone_api, program_brief, program_rules

H1 = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}

# Vimeo's own wording, as the program published it.
VIMEO_POLICY = """Vimeo's Bug Bounty Program Policy

# Dont's
- DO NOT use automated tools or scanners. Reports as such will be closed as N/A.
- DO NOT DDoS or otherwise attack us in a way that would disrupt service for our customers.
"""

# Amazon's VRP wording for the same two questions.
AMAZON_POLICY = """Amazon Vulnerability Research Program (VRP)

1. Accounts. Use the User-Agent string `amazonvrpresearcher_yourh1username` while testing.
3. Scanning. Limited usage of automated scanners/tools is allowed with above User-Agent applied. Scanners/tools must be configured to not send more than 5 requests per second to a single service.
"""

SILENT_POLICY = """Acme program rules

- Test only assets listed in the scope table.
- Reports are reviewed within two business days.
"""

WINDOW_POLICY = """HackerOne program

| Requirement | Policy |
| --- | --- |
| Automation | Automated tools, scripts, bots, and high-volume attacks are prohibited |
| Testing window | Monday-Thursday, 9:00 PM UTC-6:00 AM UTC |
"""


def _flat(text):
    """The policy as one line: the extractor flattens line breaks inside a quote."""
    return " ".join(str(text).split())


def _item(brief, item_id):
    for item in brief["items"]:
        if item["id"] == item_id:
            return item
    raise AssertionError("no item %r in %r" % (item_id, [i["id"] for i in brief["items"]]))


# ------------------------------------------------------------------ automation
def test_a_stated_prohibition_is_quoted():
    brief = program_brief.build(VIMEO_POLICY)
    item = _item(brief, "automated_scanning")
    assert item["state"] == "forbidden"
    assert "automated tools" in item["phrase"].lower()
    assert "DO NOT use automated tools or scanners" in item["quote"]
    assert "closed as N/A" in item["quote"]
    assert _flat(item["quote"]) in _flat(VIMEO_POLICY)


def test_a_stated_permission_is_quoted_and_not_summarised():
    brief = program_brief.build(AMAZON_POLICY)
    item = _item(brief, "automated_scanning")
    assert item["state"] == "allowed"
    assert "automated scanners/tools is allowed" in item["quote"]
    assert _flat(item["quote"]) in _flat(AMAZON_POLICY)


def test_a_silent_policy_says_not_stated_and_never_allowed():
    brief = program_brief.build(SILENT_POLICY)
    item = _item(brief, "automated_scanning")
    assert item["state"] == "not_stated"
    assert item["quote"] is None
    assert item["quotes"] == []
    assert "not stated" in item["headline"]
    # nothing anywhere on the card reads as a permission
    assert "allowed" not in json.dumps(brief["items"]).lower()


def test_a_permission_phrase_that_is_not_a_permission_does_not_count():
    """'automated scanners/tools' alone appears in policies that permit them."""
    brief = program_brief.build("Limited usage of automated scanners/tools is allowed.")
    assert _item(brief, "automated_scanning")["state"] == "allowed"
    brief = program_brief.build("Scanners/tools must be configured to not send more than 5 requests per second.")
    assert _item(brief, "automated_scanning")["state"] == "not_stated"


# ----------------------------------------------------------------- rate, window
def test_the_stated_rate_is_quoted_with_its_number():
    brief = program_brief.build(AMAZON_POLICY)
    item = _item(brief, "request_rate")
    assert item["state"] == "stated"
    assert item["phrase"] == "5 requests per second"
    assert "not send more than 5 requests per second" in item["quote"]


def test_a_policy_with_no_rate_says_not_stated():
    item = _item(program_brief.build(VIMEO_POLICY), "request_rate")
    assert item["state"] == "not_stated"
    assert item["quote"] is None


def test_a_stated_testing_window_is_quoted():
    item = _item(program_brief.build(WINDOW_POLICY), "testing_window")
    assert item["state"] == "stated"
    assert "Monday-Thursday, 9:00 PM UTC-6:00 AM UTC" in item["quote"]
    # the phrase that matched is the table's own label, so the line does not
    # quote the label back at the reader
    assert item["phrase"] == "Testing window"
    assert item["headline"] == "the policy states it"


def test_a_policy_with_no_window_says_not_stated():
    item = _item(program_brief.build(AMAZON_POLICY), "testing_window")
    assert item["state"] == "not_stated"


def test_support_hours_are_not_read_as_a_testing_window():
    item = _item(program_brief.build("Our team answers during business hours."), "testing_window")
    assert item["state"] == "not_stated"


# ------------------------------------------------------------- identification
def test_a_required_user_agent_is_captured_and_prominent():
    item = _item(program_brief.build(AMAZON_POLICY), "required_identification")
    assert item["state"] == "stated"
    assert item["prominent"] is True
    assert any("amazonvrpresearcher_yourh1username" in entry["quote"] for entry in item["quotes"])
    assert "User-Agent" in item["phrase"]


def test_the_lines_that_matter_are_open_and_the_rest_stay_collapsed():
    vimeo = _item(program_brief.build(VIMEO_POLICY), "automated_scanning")
    assert vimeo["open"] is True, "a stated prohibition is never behind a tap"
    assert _item(program_brief.build(AMAZON_POLICY), "required_identification")["open"] is True
    # a long quote stays collapsed: the headline carries the matched phrase
    long_policy = (
        "We ask that you keep your testing to a polite level and that you never send "
        "more than 5 requests per second to a single service under any circumstances, "
        "because our platform is shared with customers who notice."
    )
    long_rate = _item(program_brief.build(long_policy), "request_rate")
    assert len(long_rate["quote"]) > 180
    assert long_rate["open"] is False


def test_a_stated_rate_survives_the_automation_sentence_that_contains_it():
    """The automation sentence also carries the rate sentence; both are shown."""
    brief = program_brief.build(AMAZON_POLICY)
    assert "5 requests per second" in _item(brief, "request_rate")["quote"]
    assert "5 requests per second" in _item(brief, "automated_scanning")["quote"]


def test_a_policy_without_identification_says_not_stated():
    item = _item(program_brief.build(VIMEO_POLICY), "required_identification")
    assert item["state"] == "not_stated"


def test_every_identification_quote_is_from_the_policy():
    item = _item(program_brief.build(AMAZON_POLICY), "required_identification")
    for entry in item["quotes"]:
        assert _flat(entry["quote"]) in _flat(AMAZON_POLICY)
        assert entry["phrase"] in entry["quote"]


# --------------------------------------------------------------- other sections
def test_a_class_of_report_the_program_closes_is_quoted():
    brief = program_brief.build(VIMEO_POLICY)
    quotes = [entry["quote"] for entry in brief["finding_classes"]]
    assert any("closed as" in quote for quote in quotes)
    for entry in brief["finding_classes"]:
        assert _flat(entry["quote"]) in _flat(VIMEO_POLICY)


def test_other_hard_requirements_are_quoted_and_counted():
    policy = "\n".join(
        [
            "You must use your own accounts.",
            "The User-Agent must be set on every request.",
            "A signature is required.",
            "Two headers are required.",
            "You must not test payment flows.",
            "Load testing is prohibited.",
            "Pivoting is not permitted.",
            "Do not disclose before resolution.",
            # one more than the card shows, so the overflow count is exercised
            "Stop at once if you reach another customer's data.",
        ]
    )
    brief = program_brief.build(policy)
    assert 1 <= len(brief["other_requirements"]) <= 6
    for entry in brief["other_requirements"]:
        assert _flat(entry["quote"]) in _flat(policy)
    assert brief["requirement_overflow"] > 0


def test_one_sentence_is_never_quoted_twice():
    brief = program_brief.build(VIMEO_POLICY)
    quotes = [entry["quote"] for entry in brief["finding_classes"]]
    quotes += [entry["quote"] for entry in brief["other_requirements"]]
    for item in brief["items"]:
        quotes += [entry["quote"] for entry in item["quotes"]]
    assert len(quotes) == len(set(quotes))


# ---------------------------------------------------------------- unavailable
def test_a_policy_that_could_not_be_read_says_so_and_carries_nothing():
    brief = program_brief.build(None, read_ok=False)
    assert brief["status"] == "unavailable"
    assert brief["reason"] == "policy_unavailable"
    assert brief["items"] == []
    assert "could not be read" in brief["message"]
    assert "nothing here says what it allows" in brief["message"]


def test_a_program_that_published_no_policy_is_not_a_clean_policy():
    brief = program_brief.build("", read_ok=True)
    assert brief["status"] == "unavailable"
    assert brief["reason"] == "no_policy_text"
    assert brief["items"] == []
    assert "nothing here says what it allows" in brief["message"]


def test_a_failed_lookup_is_never_rendered_as_a_clean_card():
    detail = _detail_with(policy=None, details_available=False)
    brief = detail["brief"]
    assert brief["status"] == "unavailable"
    assert brief["reason"] == "policy_unavailable"


# ------------------------------------------------------- the card and the gate
def test_the_gate_verdict_is_reported_as_the_apps_verdict_not_the_programs():
    """A scope sentence is not a policy about automation, and is not shown as one."""
    policy = "If an asset is not in scope, do not test it as part of this program."
    brief = program_brief.build(policy)
    assert _item(brief, "automated_scanning")["state"] == "not_stated"
    # The sentence scopes an asset, so it does not refuse the whole program - and
    # the card says the policy is silent about automation, so the gate now says
    # the same thing instead of "allowed". The card and the gate agreeing is the
    # point: one said "not stated" while the other said "allowed".
    assert brief["gate"]["status"] == "unknown"
    assert brief["gate"]["phrase"] is None


def test_the_card_and_the_run_gate_read_the_same_policy():
    for policy, expected in (
        (VIMEO_POLICY, "blocked"),
        (AMAZON_POLICY, "allowed"),
    ):
        brief = program_brief.build(policy)
        assert brief["gate"]["status"] == program_rules.check(policy, [], program_rules.CLASS_AUTOMATED)["status"]
        assert brief["gate"]["status"] == expected


def test_an_asset_instruction_reaches_the_card_only_through_the_gate():
    brief = program_brief.build("Automated scanning is welcome.", ["No automated scanners on this asset."])
    assert brief["asset_instruction_count"] == 1
    assert _item(brief, "automated_scanning")["state"] == "allowed"
    assert brief["gate"]["status"] == "blocked"
    assert brief["gate"]["source"] == "asset instruction"


# --------------------------------------------------------------- the pattern file
def test_the_patterns_live_in_one_editable_file_next_to_the_rules():
    # Compared as paths: on Windows the separator is a backslash, and an
    # endswith("config/...") check fails there for a correct file.
    assert os.path.normpath(program_brief.PATTERNS_FILE) == os.path.normpath(
        os.path.join(program_brief.BASE_DIR, "config", "program_brief.json")
    )
    assert Path(program_brief.PATTERNS_FILE).parent == Path(program_rules.RULES_FILE).parent
    payload = json.loads(Path(program_brief.PATTERNS_FILE).read_text(encoding="utf-8"))
    ids = [section["id"] for section in payload["sections"]]
    assert "required_identification" in ids
    assert "automated_scanning_forbidden" in ids
    assert "automated_scanning_allowed" in ids
    assert all(section.get("phrases") for section in payload["sections"])


def test_a_phrase_can_be_a_regular_expression_in_either_file():
    assert program_rules.compile_phrase("re:no\\s+automated").search("no   automated")
    assert program_rules.compile_phrase("no automated").search("no   automated")
    assert program_rules.compile_phrase("no automated").search("no automated")


# ------------------------------------------------------------------ the API
def _detail_with(policy, details_available=True, assets=None):
    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    attributes = {"handle": "acme", "name": "Acme"}
    if policy is not None:
        attributes["policy"] = policy

    def fake_get(url, *args, **kwargs):
        if url.endswith("/structured_scopes"):
            return Response(200, {"data": [{"attributes": {"asset_type": "DOMAIN",
                                                           "asset_identifier": "api.acme.test",
                                                           "eligible_for_submission": True}}]})
        if url.endswith("/scope_exclusions"):
            return Response(200, {"data": []})
        if details_available:
            return Response(200, {"data": {"attributes": attributes}})
        return Response(503, {"errors": []})

    import requests

    original = requests.get
    requests.get = fake_get
    try:
        hackerone_api.CACHE.clear()
        return hackerone_api.fetch_program_detail("acme", "user", "token")
    finally:
        requests.get = original
        hackerone_api.CACHE.clear()


def test_the_program_scope_response_carries_the_brief():
    detail = _detail_with(VIMEO_POLICY)
    assert detail["brief"]["status"] == "ok"
    assert detail["brief"]["gate"]["status"] == detail["rules"]["status"] == "blocked"
    assert _item(detail["brief"], "automated_scanning")["state"] == "forbidden"


def test_the_program_scope_response_says_when_the_policy_was_not_read():
    detail = _detail_with(None, details_available=False)
    assert detail["policy"] is None
    assert detail["brief"]["status"] == "unavailable"
    assert detail["brief"]["reason"] == "policy_unavailable"


def test_a_truncated_policy_is_flagged_on_the_card():
    brief = program_brief.build(AMAZON_POLICY, truncated=True)
    assert brief["truncated"] is True


# -------------------------------------------------------------------- the panel
def test_the_panel_shows_the_card_before_the_run_controls():
    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert "detail.brief" in js
    assert "briefCard(detail)" in js
    assert "Before you run anything" in js
    assert "Required before you test" in js
    assert 'Matched: "' in js
    assert "This app will refuse a run under this program" in js
    assert "That is the app's check, not the" in js
    assert "More in the full policy below." in js
    assert "(item.open ? \" open\" : \"\")" in js
    assert "The policy was longer than this app fetched" in js
    assert "asset instruction(s) also apply" in js
    # the card is built before the asset summary, so it sits above the controls
    assert js.index("briefCard(detail)") < js.index("const detailStatus = Number(")
    # and the older verdict line survives as the fallback when no card is sent
    assert "if (rules && !briefHtml)" in js
    assert "This program forbids automated scanning" in js
    css = Path("static/css/style.css").read_text(encoding="utf-8")
    assert ".h1-brief-must" in css
    assert ".h1-brief-out" in css


# ------------------------------------------- the spacexsi policy, as published
SPACEXSI_POLICY = """This program is for security vulnerability reports only. Billing disputes, unauthorized charges, account issues, and general product questions should be sent to SpaceXSI Support. Non-security support requests will be closed without review.

# Legal Fine Print

- You must comply with all applicable laws in connection with your participation in this program. You are also responsible for any applicable taxes associated with any reward you receive.
- We may modify the terms of this program or terminate this program at any time. We won't apply any changes we make to these program terms retroactively.

# Rules of Engagement

When researching security issues, especially those which may compromise the privacy of others, you must use test accounts in order to respect our users' privacy. Accessing private information of other users, performing actions that may negatively affect SpaceXSI users (e.g., spam, denial of service), or sending reports from automated tools without verifying them will immediately disqualify the report and may result in additional steps being taken.

# Report Eligibility

## General

- You must be the first reporter of the vulnerability.
- We must not be legally prohibited from rewarding you.

# Ineligible/Known Issues

- Attacks requiring physical access to a user's device.
- Vulnerabilities as reported by automated tools that have not been validated.
- SSL/TLS scan reports (ie: output from sites such as SSL Labs).
- Banner grabbing issues (figuring out what web server we use, etc.)
- Volumetric Denial of Service (DoS) attacks.
- Logout CSRF.
- Password and account recovery policies, such as reset link expiration or password complexity.
- Open redirects unless they can demonstrate a higher security risk than phishing.
- System prompt extraction.
- Malicious MCP servers the user chose to install.
- Public information disclosure.

## X

- Documents in the Ads Transparency Center do not disclose private account information. We intentionally disclose the advertising status of accounts to better inform our users of ads being run our platform.

# Test Plan

- Users can sign up for a free account through our websites
- Please use your **hacker email alias** when testing (h1username@wearehackerone.com)
"""


def test_automated_tools_are_not_reported_as_unmentioned_when_they_are_required_to_be_validated():
    """The policy refuses the report, not the scan, and the card says which.

    This sentence was read as `needs_validation` (permitted, with a caveat) until
    2026-12-23. The owner's decision: a disqualifier aimed at what automated output
    produces says nothing about whether a scan may run, so the answer for scanning
    is `not stated` - and it is not silent, because the refusing sentence is quoted
    and the headline says what it refuses.
    """
    item = _item(program_brief.build(SPACEXSI_POLICY), "automated_scanning")
    assert item["state"] == "not_stated", item
    assert "refuses something automated output produces" in item["headline"]
    assert "without verifying" in item["quote"]


def test_the_test_plan_alias_is_a_required_identification():
    item = _item(program_brief.build(SPACEXSI_POLICY), "required_identification")
    assert item["state"] == "stated", item
    assert "hacker email alias" in item["phrase"].lower()


def test_legal_terms_are_not_hard_requirements():
    brief = program_brief.build(SPACEXSI_POLICY)
    quotes = " ".join(entry["quote"] for entry in brief["other_requirements"]).lower()
    assert "applicable laws" not in quotes
    assert "legally prohibited" not in quotes
    assert "retroactively" not in quotes


def test_a_sentence_about_the_program_is_not_an_instruction_to_the_reader():
    brief = program_brief.build(SPACEXSI_POLICY)
    quotes = " ".join(entry["quote"] for entry in brief["other_requirements"]).lower()
    assert "ads transparency center" not in quotes


def test_the_ineligible_list_is_read_as_a_list():
    brief = program_brief.build(SPACEXSI_POLICY)
    quotes = [entry["quote"].lower() for entry in brief["finding_classes"]]
    assert len(quotes) >= 11, quotes
    for expected in (
        "ssl/tls scan reports",
        "banner grabbing",
        "volumetric denial of service",
        "logout csrf",
        "system prompt extraction",
        "malicious mcp servers",
        "public information disclosure",
    ):
        assert any(expected in quote for quote in quotes), expected
