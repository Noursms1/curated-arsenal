# -*- coding: utf-8 -*-
"""The line-by-line guard over a policy's out-of-scope section.

A guard built with the same eye that wrote the list cannot see a line neither of them
understood. These tests use a synthetic policy to prove the guard fails on a line it does
not know, and to prove it stops at the end marker instead of reading the file's own notes
as exclusions.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import policy_out_of_scope as pos  # noqa: E402

SYNTHETIC = """# A policy page

Intro text that is not the section.

Out-of-Scope Vulnerabilities

This section contains issues that are not accepted under this program, because they are malicious and/or because they have a low-security impact and will be immediately marked as invalid.

The following findings are specifically excluded from the bounty:

Self-XSS.

Issues only reproducible on:

- a rooted device
- a device we do not own

Out of Scope bugs for Android apps

Crashes due to malformed URL Schemes.

<!-- policy text ends -->

## Notes on this copy, which are not part of the policy

- a note that is not an exclusion
"""


def test_every_line_comes_back_classified_and_nothing_is_dropped():
    parsed = pos.classify(SYNTHETIC)
    assert parsed["problems"] == [], parsed["problems"]
    section = pos.section_text(SYNTHETIC)
    assert len(parsed["rows"]) == len([line for line in section.split("\n") if line.strip()])


def test_the_file_s_own_notes_after_the_end_marker_are_not_exclusions():
    parsed = pos.classify(SYNTHETIC)
    quotes = [row["text"] for row in pos.classes(parsed)]
    assert "## Notes on this copy, which are not part of the policy" not in quotes
    assert "- a note that is not an exclusion" not in quotes
    kinds = {row["text"]: row["kind"] for row in parsed["rows"]}
    assert kinds["<!-- policy text ends -->"] == "outside_policy"


def test_a_line_that_fits_no_category_is_a_problem_not_a_silence():
    policy = SYNTHETIC.replace("Self-XSS.", "Self-XSS.\n1. a numbered line nobody classified")
    parsed = pos.classify(policy)
    assert parsed["problems"], "a line that fits no category was accepted silently"
    assert any(row["kind"] == "unclassified" for row in parsed["rows"])


def test_a_parent_class_passes_its_section_to_its_children():
    parsed = pos.classify(SYNTHETIC)
    children = [row for row in pos.classes(parsed) if row.get("parent")]
    assert children, "the synthetic policy has a parent class with children"
    for child in children:
        assert child["applies_to"] == "web"
    android = [row for row in pos.classes(parsed) if row["section"] == "Out of Scope bugs for Android apps"]
    assert android and all(row["applies_to"] == "android" for row in android)


def test_a_policy_with_no_such_section_raises_rather_than_returning_nothing():
    try:
        pos.classify("# a page with no section\n")
    except ValueError as error:
        assert "Out-of-Scope Vulnerabilities" in str(error)
    else:
        raise AssertionError("a policy with no section returned an empty parse instead of raising")
