# -*- coding: utf-8 -*-
"""The automation badge says permitted only when the policy was read and allowed it.

The badge exists so a person does not have to open every program to learn whether
it forbids automated testing. The failure that matters is the other direction: a
row badged `permitted` that turns out to forbid automation sends a run where it is
banned. These tests hold the safe direction.
"""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import program_automation as automation  # noqa: E402


def brief_with(state, status="ok"):
    return {"status": status, "items": [{"id": "automated_scanning", "state": state}]}


@pytest.mark.parametrize("state,expected", [
    ("forbidden", automation.FORBIDDEN),
    ("allowed", automation.PERMITTED),
    ("needs_validation", automation.PERMITTED),
    ("not_stated", automation.NOT_STATED),
    ("", automation.NOT_STATED),
    ("something_new", automation.NOT_STATED),
])
def test_the_badge_follows_the_card_s_own_parse(state, expected):
    assert automation.badge(brief_with(state)) == expected


def test_a_brief_that_could_not_be_read_is_never_permitted():
    unavailable = {"status": "unavailable", "reason": "policy_unavailable",
                   "items": [{"id": "automated_scanning", "state": "not_stated"}]}
    assert automation.badge(unavailable) == automation.READ_FAILED


def test_no_brief_and_no_automation_line_are_not_read():
    """`not_stated` is a measurement - the policy was read and is silent. No brief is not that."""
    assert automation.badge(None) == automation.NOT_READ
    assert automation.badge({}) == automation.NOT_READ
    assert automation.badge({"items": []}) == automation.NOT_READ
    assert automation.badge({"items": [{"id": "request_rate", "state": "stated"}]}) == automation.NOT_READ


def test_a_platform_that_publishes_no_policy_is_not_published():
    assert automation.badge({"status": "unavailable", "reason": "no_policy_text"}) == \
        automation.NOT_PUBLISHED


def test_a_read_that_failed_is_read_failed():
    assert automation.badge({"status": "unavailable", "reason": "policy_unavailable"}) == \
        automation.READ_FAILED
    assert automation.badge({"status": "unavailable", "reason": "profile_unreadable"}) == \
        automation.READ_FAILED


def test_a_policy_read_and_silent_is_not_stated():
    assert automation.badge({"items": [{"id": "automated_scanning", "state": "not_stated"}]}) == \
        automation.NOT_STATED


class Store:
    def __init__(self):
        self.doc = None

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = doc


def test_a_badge_is_cached_against_the_policy_it_was_read_from():
    store = Store()
    digest = automation.policy_hash("Automated scanning is not permitted.")
    assert automation.remember(store, "capital-com", automation.FORBIDDEN,
                               source=automation.SOURCE_PROGRAM_SCOPE,
                               policy_text_sha256=digest, scope_text_sha256="scope-digest")
    entry = automation.recall(store, "capital-com")
    assert entry["badge"] == automation.FORBIDDEN
    assert entry["policy_text_sha256"] == digest
    assert entry["scope_text_sha256"] == "scope-digest"
    assert entry["source"] == automation.SOURCE_PROGRAM_SCOPE


def test_the_cache_key_ignores_case_and_whitespace():
    store = Store()
    automation.remember(store, "  Capital-Com ", automation.FORBIDDEN,
                        source=automation.SOURCE_PROGRAM_LIST, policy_text_sha256="x")
    assert automation.recall(store, "capital-com")["badge"] == automation.FORBIDDEN


def test_a_cache_that_cannot_be_written_is_a_miss_not_an_error():
    class Broken:
        def load_doc(self):
            raise RuntimeError("no store")

        def save_doc(self, doc):
            raise RuntimeError("no store")

    assert automation.recall(Broken(), "capital-com") is None
    assert automation.remember(Broken(), "capital-com", automation.FORBIDDEN,
                               source=automation.SOURCE_PROGRAM_LIST) is False


def test_an_unknown_badge_value_is_never_returned_from_the_cache():
    store = Store()
    store.save_doc({automation.cache_key("acme"): {"badge": "permitted_maybe"}})
    assert automation.recall(store, "acme") is None


def test_the_three_labels_are_the_three_states():
    assert set(automation.LABELS) == set(automation.BADGES)
    assert automation.LABELS[automation.PERMITTED] == "automation: permitted"
    assert automation.LABELS[automation.FORBIDDEN] == "automation: forbidden"
    assert automation.LABELS[automation.NOT_STATED] == "automation: not stated"


# ── The cases the 115-program check found ────────────────────────────────────
# Each of these is a real policy sentence from the Intigriti screening pass. The
# parse found none of them before the matching view and the phrase families, and
# one per case is the test that keeps it that way.

from engine import program_brief  # noqa: E402


def badge_of(text):
    return automation.badge(program_brief.build(text, read_ok=True))


def test_markdown_emphasis_does_not_hide_a_prohibition():
    """`Please do *not* use automatic scanners` is a prohibition; the asterisks are formatting."""
    assert badge_of("Please do *not* use automatic scanners -be creative and do it yourself!") == \
        automation.FORBIDDEN


def test_a_hyphenated_tool_word_is_still_a_prohibition():
    assert badge_of("Do not use automated test-tools on our domains, IP will be blocked") == \
        automation.FORBIDDEN


def test_a_word_between_automated_and_scanners_is_still_a_prohibition():
    assert badge_of("Do not use automated vulnerability scanners**-we only accept manually "
                    "verified findings.") == automation.FORBIDDEN


def test_a_bare_scanning_prohibition_is_forbidden():
    """PDQ: "Scanning is strictly prohibited." The owner decided this forbids automated scanning.

    The history matters and is recorded: this text was `not_stated` until the
    decision, because every prohibition phrase named automation, a tool or a
    scanner and this sentence names none. The classification changes because the
    rule changed, not because the text did.

    Narrow on purpose: it says nothing about rate and nothing about manual
    testing, and neither is inferred from it. The quote, the source, the date it
    was read, the phrase that now matches and the not_stated history sit under
    `decided` on the automated_scanning_forbidden section of
    config/program_brief.json.
    """
    assert badge_of("Scanning is strictly prohibited.") == automation.FORBIDDEN


def test_a_rate_field_is_not_a_permission():
    assert badge_of("Keep automated requests under 45 requests per minute.") == automation.NOT_STATED


def test_a_stated_permission_is_permitted():
    assert badge_of("Automated scanning is allowed if you stay under 5 requests per second.") == \
        automation.PERMITTED


def test_a_disqualifier_sentence_is_not_a_permission_and_not_a_prohibition():
    """Dropbox: automated tools are named, and the sentence disqualifies a report.

    "sending reports from automated tools without verifying them will immediately
    disqualify the report" reads like a statement about automated tools. It refuses
    the submission and says nothing about whether a scan may run - Dropbox sets a
    5 requests/sec limit - so the answer is not stated. Reading it as forbidden is
    the mirror of the rate-field trap: the words are there, and the policy neither
    permits nor forbids.
    """
    dropbox = (
        "Keep automated tooling to max. Accessing private information of other users, "
        "performing actions that may negatively affect Dropbox users (e.g., spam, denial "
        "of service), or sending reports from automated tools without verifying them will "
        "immediately disqualify the report, and may result in additional steps being taken. "
        "Human review and verification of automated-tool results are required before "
        "submission. Follow the program's automation limit and all testing restrictions."
    )
    assert badge_of(dropbox) == automation.NOT_STATED


def test_a_validation_requirement_without_a_refusal_stays_permitted():
    """The refusal rule must not swallow a plain "validate before you submit"."""
    assert badge_of("Automated scanning is allowed. Human review and verification of "
                    "automated-tool results are required before submission.") == \
        automation.PERMITTED


# --------------------------------------------------------------------------
# One assembly, so two readers of a program hash the same bytes
# --------------------------------------------------------------------------
def test_the_policy_assembly_has_one_order():
    text = automation.policy_text(policy="P", in_scope=["a.com"], out_of_scope=["b.com"],
                                  rules="R", faq=[("Q", "A")])
    assert text == "P\n\na.com\n\nb.com\n\nR\n\nQ\n\nA"


def test_a_part_the_platform_does_not_publish_is_omitted_not_blank():
    """HackerOne has no rules-of-engagement field and no FAQ: no empty lines appear."""
    text = automation.policy_text(policy="P", in_scope=["a.com"], out_of_scope=[], rules=None, faq=[])
    assert text == "P\n\na.com"
    assert "\n\n\n" not in text


def test_a_program_that_gains_a_faq_changes_its_hash():
    before = automation.policy_hash(automation.policy_text(policy="P", in_scope=["a.com"]))
    after = automation.policy_hash(automation.policy_text(policy="P", in_scope=["a.com"],
                                                          faq=[("Q", "A")]))
    assert before and after and before != after


def test_a_stated_prohibition_is_still_forbidden_in_both_forms():
    """The positive cases beside Dropbox, so binding the negation cannot go blind.

    A fix that stops reading "automated tools" as the subject of a prohibition must
    keep reading the act of scanning as one.
    """
    assert badge_of("Scanning is prohibited on this program.") == automation.FORBIDDEN
    assert badge_of("Automated scanning is forbidden.") == automation.FORBIDDEN
    assert badge_of("Do not use automated scanners on our domains.") == automation.FORBIDDEN
