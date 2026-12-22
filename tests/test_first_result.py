# -*- coding: utf-8 -*-
"""The threshold a paywall could read: a caller's first verified result."""
from __future__ import annotations

import json

import pytest

from engine import access, first_result


class _Store:
    """A store that keeps the document in memory, so a test writes nothing."""

    kind = "memory"

    def __init__(self):
        self.doc = None

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


class _Broken:
    kind = "memory"

    def load_doc(self):
        raise access.StateUnavailable("the store is unreachable")

    def save_doc(self, doc):
        raise access.StateUnavailable("the store is unreachable")


def _book(store=None):
    return first_result.FirstResult(store or _Store())


def test_a_verified_result_is_recorded_with_the_run_that_took_the_caller_over():
    book = _book()
    entry = book.record(caller_id="key:a", label="a", run_id="r_1",
                        verdict="found", at="2026-12-22T10:00:00Z")
    assert entry == {"label": "a", "caller_id": "key:a", "run_id": "r_1",
                     "verdict": "found", "at": "2026-12-22T10:00:00Z"}
    assert book.has_verified("a") is True


def test_a_clean_checked_run_is_a_verified_result_because_the_work_was_done():
    book = _book()
    book.record(caller_id="key:a", label="a", run_id="r_1",
                verdict="no_finding_in_checked_scope", at="2026-12-22T10:00:00Z")
    assert book.for_label("a")["verdict"] == "no_finding_in_checked_scope"


def test_a_not_checked_run_never_moves_the_threshold():
    book = _book()
    with pytest.raises(first_result.NotAVerifiedResult):
        book.record(caller_id="key:a", label="a", run_id="r_1",
                    verdict="not-checked", at="2026-12-22T10:00:00Z")
    assert book.has_verified("a") is False


def test_the_first_one_stays_first():
    book = _book()
    book.record(caller_id="key:a", label="a", run_id="r_1",
                verdict="found", at="2026-12-22T10:00:00Z")
    again = book.record(caller_id="key:a", label="a", run_id="r_2",
                        verdict="no_finding_in_checked_scope", at="2026-12-23T10:00:00Z")
    assert again["run_id"] == "r_1"
    assert again["at"] == "2026-12-22T10:00:00Z"


def test_two_callers_are_two_thresholds():
    book = _book()
    book.record(caller_id="key:a", label="a", run_id="r_1",
                verdict="found", at="2026-12-22T10:00:00Z")
    assert book.has_verified("a") is True
    assert book.has_verified("b") is False


def test_a_threshold_needs_a_label():
    with pytest.raises(first_result.FirstResultError):
        _book().record(caller_id="key:a", label="", run_id="r_1",
                       verdict="found", at="2026-12-22T10:00:00Z")


def test_a_verdict_this_build_cannot_read_is_refused():
    from engine.verdict import VerdictMissing

    with pytest.raises(VerdictMissing):
        _book().record(caller_id="key:a", label="a", run_id="r_1",
                       verdict="probably-fine", at="2026-12-22T10:00:00Z")


def test_an_unreadable_store_is_an_error_and_not_a_silent_threshold():
    with pytest.raises(first_result.FirstResultError):
        _book(_Broken()).record(caller_id="key:a", label="a", run_id="r_1",
                                verdict="found", at="2026-12-22T10:00:00Z")


def test_the_summary_lists_who_crossed_it_and_when():
    book = _book()
    book.record(caller_id="key:b", label="b", run_id="r_2",
                verdict="found", at="2026-12-22T12:00:00Z")
    book.record(caller_id="key:a", label="a", run_id="r_1",
                verdict="found", at="2026-12-22T10:00:00Z")
    summary = book.summary()
    assert summary["callers_with_a_verified_result"] == 2
    assert [row["label"] for row in summary["first"]] == ["a", "b"]
