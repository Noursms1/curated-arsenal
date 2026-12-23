# -*- coding: utf-8 -*-
"""The run record: the exchange, its hashes, and the reason when there was none.

The product is observation, so the record of one exchange is the unit everything
else rests on. These tests are about the two ways that record can lie: claiming a
run that never happened, and claiming a hash over bytes other than the ones it
stored.
"""
from __future__ import annotations

import copy
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import canonical, reasons, runs  # noqa: E402

TOOL = {"id": "observation-loop", "version": "1", "script_sha256": "sha256:" + "a" * 64}


def completed(**overrides):
    fields = dict(
        submission_id="sub-1", tool=TOOL,
        checks={"scope": {"entry": "in-scope.test"}},
        request={"method": "GET", "url": "https://in-scope.test/?q=1",
                 "headers": {"accept": "*/*"}, "body": None},
        response={"status": 200, "headers": {"Content-Type": "text/html",
                                             "Set-Cookie": "session=abc"},
                  "body": b"hello", "body_excerpt": "hello"},
        timing={"started_at": "2026-12-23T18:00:00Z", "finished_at": "2026-12-23T18:00:01Z",
                "duration_ms": 1000},
        request_count=1,
    )
    fields.update(overrides)
    return runs.build(**fields)


def test_a_completed_run_carries_both_hashes():
    record = completed()
    assert canonical.is_digest(record["request"]["hash"])
    assert canonical.is_digest(record["response"]["hash"])
    assert canonical.is_digest(record["response"]["body_sha256"])
    assert record["request_count"] == 1
    assert runs.verify(record) == []


def test_the_run_id_is_the_hash_of_the_record():
    record = completed()
    body = {key: value for key, value in record.items() if key != "run_id"}
    assert record["run_id"] == "run_" + canonical.short(canonical.digest(body), 24)


def test_a_refused_run_carries_a_named_reason_and_sends_nothing():
    record = runs.build(submission_id="sub-1", tool=TOOL, checks={}, status=runs.REFUSED,
                        refusal=runs.refusal("automation_not_stated"), request_count=0)
    assert record["refusal"]["reason"] == "automation_not_stated"
    assert record["request_count"] == 0
    assert record["response"] is None
    assert runs.verify(record) == []


def test_a_refusal_without_a_reason_cannot_be_built():
    """An absence cannot be counted or argued with; a reason can."""
    with pytest.raises(runs.RunRecordInvalid):
        runs.build(submission_id="sub-1", tool=TOOL, checks={}, status=runs.REFUSED,
                   request_count=0)


def test_an_unknown_reason_is_refused_rather_than_written():
    with pytest.raises(runs.RunRecordInvalid):
        runs.refusal("because_i_said_so")


def test_a_completed_run_with_no_response_is_refused():
    with pytest.raises(runs.RunRecordInvalid):
        runs.build(submission_id="sub-1", tool=TOOL, checks={}, status=runs.COMPLETED,
                   request={"method": "GET", "url": "https://in-scope.test/",
                            "headers": {}, "body": None},
                   request_count=1)


def test_a_response_changed_after_the_fact_breaks_its_hash():
    record = completed()
    tampered = copy.deepcopy(record)
    tampered["response"]["body_sha256"] = canonical.hash_bytes(b"something else")
    assert any("response hash" in problem for problem in runs.verify(tampered))


def test_a_redacted_request_lists_what_was_masked():
    record = completed(
        request={"method": "GET", "url": "https://in-scope.test/", "headers": {},
                 "body": None, "redacted": True},
        redactions=[{"where": "request.headers.authorization", "masker": "header"}])
    assert runs.verify(record) == []
    without = completed()
    without["request"]["redacted"] = True
    assert any("masked" in problem for problem in runs.verify(without))


def test_the_kept_response_headers_never_include_a_cookie():
    record = completed()
    assert "set-cookie" not in record["response"]["headers"]
    assert record["response"]["headers"]["content-type"] == "text/html"


def test_every_refusal_reason_has_a_sentence_for_the_researcher():
    for name in reasons.NAMES:
        assert reasons.sentence(name) != "no named reason"
