# -*- coding: utf-8 -*-
"""The five principles in the README, as tests that can fail.

A contract that cannot fail is decoration. Each test here is named after the line it
protects and asserts the enforcement that makes the line true; if the enforcement is
removed, the test breaks. Where the code already enforces a principle the test says
so in its docstring, because "it passes today" and "it is protected" are different
claims.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import investigation, proof, runtrace  # noqa: E402


def _payload(**kwargs):
    base = {"status": "completed", "findings": [], "diagnostics": [],
            "requests_sent": 1, "error": None}
    base.update(kwargs)
    return base


def test_execution_is_not_correctness():
    """A tool that returned without a request count is not a correct answer.

    Enforced today by `_outcome_from_payload`: a finding-free payload with no
    `requests_sent` is `cannot_determine`, never `clean`. The test asserts that, so
    deleting the check breaks it.
    """
    meaning = investigation._outcome_from_payload(_payload(requests_sent=None))
    assert meaning["outcome"] == investigation.CANNOT_DETERMINE
    assert "no request was recorded" in meaning["detail"]

    zero = investigation._outcome_from_payload(_payload(requests_sent=0))
    assert zero["outcome"] == investigation.CANNOT_DETERMINE


def test_detection_is_not_proof():
    """A candidate with no exploitation exchange never reaches `proven`.

    Enforced by `engine/proof.py::judge`: a detection pair alone returns
    `cannot_prove` with "detection only". A future change that lets detection set
    the proven state breaks this.
    """
    pair = {"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK"}
    verdict = proof.judge(kind="xss", pair=pair, impact=None)
    assert verdict["state"] == proof.CANNOT_PROVE, verdict
    assert "detection only" in verdict["reason"]

    no_pair = proof.judge(kind="xss", pair=None, impact={"request": "x", "response": "y"})
    assert no_pair["state"] == proof.CANNOT_PROVE


def test_confidence_is_not_evidence():
    """A finding that carries no pair is not counted as anything.

    Enforced by `_outcome_from_payload`: findings without a pair are
    `cannot_determine`, and the case file never records them as `vulnerable`.
    """
    meaning = investigation._outcome_from_payload(
        _payload(findings=[{"title": "a claim with no wire", "pair": None}]))
    assert meaning["outcome"] == investigation.CANNOT_DETERMINE
    assert "without a pair" in meaning["detail"]


def test_absence_of_evidence_is_not_evidence_of_absence():
    """`cannot_determine` is never folded into a clean count, anywhere.

    Enforced in two places: `_settle` refuses to close a question clean while an
    informative attempt is unresolved, and the trace line counts the verdicts
    separately so a reader cannot add them up.
    """
    case = investigation.CaseFile("/tmp/never-written.json", "http://target.example/")
    case.record("q", tool="t", angle="a", outcome=investigation.CANNOT_DETERMINE,
                pair=False, detail="the target refused the check", requests_sent=1)
    assert case.verdict("q") == investigation.CANNOT_DETERMINE

    line = runtrace.run_line({"target": "t", "questions": case.data["questions"]},
                             at="2026-12-20T00:00:00Z")
    assert "clean=0" in line and "cannot_determine=1" in line
    assert "clean_on_application=0" in line


def test_a_silent_tool_does_not_mean_a_clean_target():
    """A run that sent nothing cannot produce a clean verdict.

    Enforced by the same `requests_sent` gate as the first principle, and asserted
    here from the other direction: a case with one silent attempt settles at
    `cannot_determine`, not at `clean`.
    """
    case = investigation.CaseFile("/tmp/never-written-2.json", "http://target.example/")
    case.record("q", tool="t", angle="a", outcome=investigation.CLEAN,
                pair=True, detail="no finding, and the check ran", requests_sent=0)
    # A clean attempt that made no request cannot settle the question clean, even
    # when the caller filed it as clean: `_settle` re-checks the request count.
    assert case.verdict("q") == investigation.CANNOT_DETERMINE
    meaning = investigation._outcome_from_payload(_payload(requests_sent=0))
    assert meaning["outcome"] == investigation.CANNOT_DETERMINE
