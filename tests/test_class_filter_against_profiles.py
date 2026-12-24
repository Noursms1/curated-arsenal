# -*- coding: utf-8 -*-
"""The filter against the profiles as they are written, not as a fixture wishes they were.

The defect this file exists for: `_rejected_rows` indexed the program's rows by
`row["class"]`, the profile carried no such key, and the fixture supplied one.
The engine passed every tool against every program while the suite stayed green.
So the rows used here are taken from the profile itself and are never hand-made.
"""
from __future__ import annotations

import json
import os

from engine import class_filter, class_library

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with open(os.path.join(BASE_DIR, "config", "program_profiles.json"), "r", encoding="utf-8") as _stream:
    PROFILES = json.load(_stream)

with open(os.path.join(BASE_DIR, "config", "ineligible_class_map.json"), "r", encoding="utf-8") as _stream:
    CLASS_MAP = json.load(_stream)

GRAB = PROFILES["programs"]["grab"]
ROWS = GRAB["ineligible"]
CLASS_IDS = {entry["id"] for entry in class_library.CLASSES}

DECLARED = {
    "tools": {
        "header_scanner": {"action": "read", "output_classes": ["missing_security_header"]},
        "redirect_scanner": {"action": "read", "output_classes": ["open_redirect"]},
        "env_scanner": {"action": "read", "output_classes": ["exposed_file"]},
        "manual_get_under_guard": {"action": "manual_read", "output_classes": ["authorization_two_account"]},
        "brute_forcer": {"action": "brute_force", "output_classes": ["exposed_file"]},
    },
    "prohibited_actions": ["brute_force", "account_creation", "credential_stuffing"],
}


def _keyless(rows):
    """The same rows as a profile before the mapping pass: the shape that was live."""
    return [{k: v for k, v in row.items() if k not in ("class", "unmapped_reason")} for row in rows]


def test_the_rows_come_from_the_profile_and_carry_what_the_filter_reads():
    """A fixture that supplies a key production lacks is a fixture that tests itself."""
    assert ROWS, "the Grab profile carries no ineligible rows"
    for row in ROWS:
        assert "quote" in row and "applies_to" in row
        assert "class" in row, "row carries no class id, so the filter cannot read it: %r" % row["quote"][:60]
        if row["class"] == "unmapped":
            assert str(row.get("unmapped_reason") or "").strip(), (
                "an unmapped row must say why: %r" % row["quote"][:60])


def test_every_class_a_row_names_is_a_library_class_or_the_word_unmapped():
    for row in ROWS:
        assert row["class"] == "unmapped" or row["class"] in CLASS_IDS, row["class"]


def test_a_class_the_policy_excludes_is_filtered_with_the_quote_that_names_it():
    decision = class_filter.decide("header_scanner", ROWS, DECLARED)
    assert decision["decision"] == class_filter.FILTERED
    assert "Missing HTTP security headers" in decision["quote"]
    assert "missing_security_header" in decision["program_excluded_classes"]


def test_a_class_excluded_with_an_exception_still_filters():
    """The open-redirect row keeps its exception for demonstrated impact, and that
    exception is the override's job, not a reason to pass."""
    decision = class_filter.decide("redirect_scanner", ROWS, DECLARED)
    assert decision["decision"] == class_filter.FILTERED
    assert decision["quote"].startswith("Open redirects.")


def test_an_unmapped_row_does_not_suppress_a_real_finding():
    """The policy excludes disclosure of files that are already public. The library's
    exposed_file is a file that is not. Mapping one onto the other would suppress it."""
    decision = class_filter.decide("env_scanner", ROWS, DECLARED)
    assert decision["decision"] == class_filter.PASSES
    assert decision["program_excluded_classes"] == []


def test_the_wave_row_passes_and_carries_its_coverage():
    decision = class_filter.decide("manual_get_under_guard", ROWS, DECLARED)
    assert decision["decision"] == class_filter.PASSES
    # `read` says a list was read at all. It is the number that keeps an unread list
    # from being counted as a list that excludes nothing.
    assert decision["coverage"] == {"rows": len(ROWS), "mapped": 2,
                                    "unmapped": len(ROWS) - 2, "unindexed": 0,
                                    "read": True}
    assert decision["exclusions_determined"] is True


def test_a_profile_whose_rows_cannot_be_indexed_cannot_pass():
    decision = class_filter.decide("header_scanner", _keyless(ROWS), DECLARED)
    assert decision["decision"] == class_filter.NEEDS_DECISION
    assert decision["coverage"]["unindexed"] == len(ROWS)


def test_a_prohibited_action_is_still_filtered_when_the_profile_cannot_be_indexed():
    """The prohibition does not depend on the class index, so it must survive a broken one."""
    decision = class_filter.decide("brute_forcer", _keyless(ROWS), DECLARED)
    assert decision["decision"] == class_filter.FILTERED


def test_the_map_covers_every_row_of_the_profile():
    """A policy revision that adds a line fails here until someone maps it or marks it
    unmapped, which is what makes coverage a number rather than an impression."""
    keyed = {(entry["applies_to"], entry["quote"]) for entry in CLASS_MAP["entries"]}
    missing = [row["quote"][:70] for row in ROWS if (row.get("applies_to"), row.get("quote")) not in keyed]
    assert not missing, "rows with no map entry: %r" % missing[:3]


def test_coverage_is_countable_for_every_program():
    for handle, profile in PROFILES["programs"].items():
        cov = class_filter.coverage(profile.get("ineligible") or [])
        assert cov["rows"] == cov["mapped"] + cov["unmapped"] + cov["unindexed"], handle
