# -*- coding: utf-8 -*-
"""The grab inventory's counts come from its rows, and the counter is not one of them.

The owner's order: the cumulative counter stops being a source of truth - the count is
derived from the rows, or a reconciliation test fails when the two disagree. This is
that test. It also holds the naming fix: what the file proves is a floor on attempts,
not a number of HTTP requests, because the rows that failed either side of the request
line do not say which side they failed on.
"""

import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROWS = json.load(open(os.path.join(ROOT, "cases", "grab-inventory-rows.json")))
CASE = json.load(open(os.path.join(ROOT, "cases", "grab-inventory.json")))


def _bucket(row):
    """The bucket a row belongs to, decided by its own status and failure text."""
    why = (row.get("why") or "").lower()
    if row.get("status") is not None:
        return "answered"
    for token in ("handshake operation timed out", "tlsv1_alert_internal_error",
                  "sslv3_alert_handshake_failure", "connection refused"):
        if token in why:
            return "pre_http"
    if "remotedisconnected" in why:
        return "sent_no_response"
    for token in ("urlopen error timed out", "unexpected_eof_while_reading", "connection reset by peer"):
        if token in why:
            return "unknown"
    return "unclassified"


def test_every_row_falls_into_exactly_one_bucket():
    counts = {}
    for row in ROWS["rows"]:
        counts[_bucket(row)] = counts.get(_bucket(row), 0) + 1
    assert counts.get("unclassified", 0) == 0, "a row the categories do not explain: %s" % counts
    assert sum(counts.values()) == len(ROWS["rows"])


def test_the_stored_buckets_match_a_fresh_count_of_the_rows():
    fresh = {}
    for row in ROWS["rows"]:
        fresh[_bucket(row)] = fresh.get(_bucket(row), 0) + 1
    assert ROWS["buckets"]["counts"] == fresh, "the stored buckets have drifted from the rows"
    assert ROWS["buckets"]["sums_to"] == len(ROWS["rows"])


def test_the_derived_numbers_match_the_rows():
    derived = ROWS["derived"]
    answered = sum(1 for row in ROWS["rows"] if row.get("status") is not None)
    second = sum(1 for row in ROWS["rows"] if row.get("note"))
    assert derived["rows"] == len(ROWS["rows"])
    assert derived["http_responses"] == answered
    assert derived["documented_second_attempts"] == second
    assert derived["floor_on_documented_request_lines"] == answered + second
    assert derived["floor_on_attempts"] == len(ROWS["rows"]) + second, (
        "the floor on attempts is one per row plus the documented second attempt; it is not the same quantity "
        "as the floor on documented request lines")


def test_the_counter_is_marked_as_not_evidence():
    counter = ROWS["requests_sent"]
    assert isinstance(counter, dict), "the counter is a bare number again, which reads as evidence"
    assert counter["is_evidence"] is False
    assert counter["why"]


def test_no_current_field_quotes_the_counter_as_a_count():
    """The old number may survive only inside the correction row and the counter's own record."""
    text = json.dumps({k: v for k, v in CASE.items()
                       if k not in ("correction", "request_accounting", "rate", "orders")})
    assert '"requests_sent"' not in text, "a current field still carries the counter"
    assert "262" not in text, "a current field still quotes the old count"


def test_the_request_line_count_is_stated_as_unknown():
    assert CASE["request_accounting"]["request_lines"] == "unknown"
    assert ROWS["derived"]["request_lines_actually_sent"] == "unknown"
    assert "floor on attempts" in CASE["request_accounting"]["the_naming_fix"]


def test_both_floors_are_carried_and_labelled():
    """Two quantities, neither replacing the other: what we tried to reach, and what we can prove was asked."""
    pair = CASE["request_accounting"]["two_floors_two_quantities"]
    counts = ROWS["buckets"]["counts"]
    second = ROWS["derived"]["documented_second_attempts"]
    assert pair["floor_on_attempts"] == counts["answered"] + counts["pre_http"] + counts["sent_no_response"] + counts["unknown"] + second
    assert pair["floor_on_documented_request_lines"] == counts["answered"] + second
    assert pair["floor_on_attempts"] != pair["floor_on_documented_request_lines"]
    assert pair["request_lines_actually_sent"] == "unknown"


def test_the_redo_set_is_the_rows_that_may_have_sent_a_request():
    counts = ROWS["buckets"]["counts"]
    expected = counts["answered"] + counts["sent_no_response"] + counts["unknown"]
    assert CASE["redo_set"]["hosts"] == expected
    assert CASE["redo_set"]["not_in_the_redo"] == counts["pre_http"]
    assert CASE["pre_http_marking"]["rows"] == counts["pre_http"]
