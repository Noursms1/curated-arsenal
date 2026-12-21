"""A tentative detection is a lead, not a verdict.

The SQL-injection tool labels a boolean inference `tentative`, and it was wrong twice in one
night on pages that ignore the parameter - both times caught by a manual four-probe check.
A tool that says its own detection is tentative has not answered the question, so the loop
must not close it: the attempt is cannot_determine with the lead kept in the detail.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine import investigation  # noqa: E402


def test_a_tentative_finding_does_not_close_the_question():
    meaning = investigation._outcome_from_payload({
        "status": "completed",
        "requests_sent": 13,
        "findings": [{"kind": "sql_injection", "pair": True, "confidence": "tentative",
                      "title": "SQL injection (boolean-based) in parameter 'q'"}],
    })
    assert meaning["outcome"] == investigation.CANNOT_DETERMINE
    assert "lead and not a verdict" in meaning["detail"]
    assert "boolean-based" in meaning["detail"]


def test_a_firm_finding_still_closes_the_question():
    meaning = investigation._outcome_from_payload({
        "status": "completed",
        "requests_sent": 4,
        "findings": [{"kind": "reflected_xss", "pair": True, "confidence": "firm",
                      "title": "reflected input in q"}],
    })
    assert meaning["outcome"] == investigation.VULNERABLE


def test_a_firm_finding_beside_a_tentative_one_still_counts():
    meaning = investigation._outcome_from_payload({
        "status": "completed",
        "requests_sent": 4,
        "findings": [
            {"kind": "sql_injection", "pair": True, "confidence": "tentative", "title": "t"},
            {"kind": "reflected_xss", "pair": True, "confidence": "firm", "title": "f"},
        ],
    })
    assert meaning["outcome"] == investigation.VULNERABLE
