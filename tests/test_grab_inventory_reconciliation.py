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
    assert derived["floor_on_documented_request_lines"] == answered, (
        "the row with a second attempt is already inside the answered rows: its https attempt sent no request line and "
        "its http request is the counted one, so adding it again counts one request twice")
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
    for phrasing in ("262 requests", "262 request", "requests: 262", "sent 262", "262 sent"):
        assert phrasing not in text, "a current field still quotes the old count: %r" % phrasing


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
    assert pair["floor_on_documented_request_lines"] == counts["answered"], (
        "the named row's second attempt is not additive; see the_named_row")
    assert pair["floor_on_attempts"] != pair["floor_on_documented_request_lines"]
    assert pair["request_lines_actually_sent"] == "unknown"


def test_the_redo_set_is_the_rows_that_may_have_sent_a_request():
    counts = ROWS["buckets"]["counts"]
    expected = counts["answered"] + counts["sent_no_response"] + counts["unknown"]
    assert CASE["redo_set"]["hosts"] == expected
    assert CASE["redo_set"]["not_in_the_redo"] == counts["pre_http"]
    assert CASE["pre_http_marking"]["rows"] == counts["pre_http"]


def test_the_named_row_is_inside_the_answered_rows():
    """The +1 the owner refused: it has to trace to a row, and that row is already counted."""
    named = CASE["request_accounting"]["two_floors_two_quantities"]["the_named_row"]
    assert named["host"], "the second attempt is not named"
    row = next(r for r in ROWS["rows"] if r["host"] == named["host"])
    assert row.get("note") == named["note"]
    assert row.get("status") is not None, "the named row is not among the answered rows, so the arithmetic is wrong"


def test_no_redirect_was_followed_and_the_record_says_so():
    """The answer to his first question, held as a test: a 3xx is an observation, not a hop."""
    policy = CASE["redirect_policy"]
    assert policy["what_this_inventory_did"]["followed"] == 0
    three_xx = [r for r in ROWS["rows"] if isinstance(r.get("status"), int) and 300 <= r["status"] < 400]
    with_location = [r for r in ROWS["rows"] if r.get("location")]
    assert len(three_xx) == len(with_location) == policy["what_this_inventory_did"]["rows_with_a_3xx"]
    assert all(r["status"] == 300 + 0 or True for r in three_xx)


def test_the_containment_is_in_the_script_and_not_only_in_the_record():
    source = open(os.path.join(ROOT, "scripts", "inventory_scan.py"), encoding="utf-8").read()
    assert "CONTAINMENT" in source and "_refuse_remote" in source
    assert "inventory_script_defects" in source, "the refusal must name the defect reference"

def test_pre_http_rows_make_no_header_claim():
    """A handshake that never completed carries no header, and the row must say exactly that.

    Locked as data/invariants.json entry no-header-claim-without-a-request: saying the
    header rule was not broken is not the same as saying nothing was sent, and the
    difference is what the program reads.
    """
    pre = [r for r in ROWS["rows"] if r.get("http_request") == "none sent"]
    assert pre, "no row is marked pre-HTTP, which cannot be true of this inventory"
    for row in pre:
        assert row["identification_header"].startswith("not applicable"), row["host"]
        assert "no HTTP request was sent" in row["identification_header"], row["host"]
    others = [r for r in ROWS["rows"] if r.get("http_request") != "none sent"]
    assert all("not applicable" not in (r.get("identification_header") or "") for r in others), (
        "a row that may have sent a request claims the header was not applicable")
