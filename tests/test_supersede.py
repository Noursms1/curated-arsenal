"""A wrong verdict gets a correction row, never a quiet edit."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine import investigation  # noqa: E402


def _case(tmp_path):
    return investigation.CaseFile(str(tmp_path / "case.json"), target="https://a.example/")


def test_a_superseded_attempt_stops_deciding_the_verdict(tmp_path):
    case = _case(tmp_path)
    case.record("open_redirect", tool="t", angle="a", outcome=investigation.VULNERABLE,
                pair=True, detail="a finding", target="https://a.example/", requests_sent=46)
    assert case.verdict("open_redirect") == investigation.VULNERABLE

    changed = case.supersede("open_redirect", tool="t", angle="a", target="https://a.example/",
                             reason="the Location was on the same host")
    assert changed == 1
    assert case.verdict("open_redirect") == investigation.CANNOT_DETERMINE
    attempts = case.question("open_redirect")["attempts"]
    assert attempts[0]["superseded"] == "the Location was on the same host"
    assert attempts[0]["outcome"] == investigation.CANNOT_DETERMINE


def test_a_superseded_triple_can_be_asked_again(tmp_path):
    case = _case(tmp_path)
    case.record("open_redirect", tool="t", angle="a", outcome=investigation.VULNERABLE,
                pair=True, detail="a finding", target="https://a.example/", requests_sent=46)
    case.supersede("open_redirect", tool="t", angle="a", target="https://a.example/",
                   reason="wrong")
    assert case.tried("open_redirect") == []

    ran = []

    def run_one(tool_id, angle):
        ran.append(tool_id)
        return {"findings": [], "requests_sent": 46}

    investigation.investigate(
        target="https://a.example/", question="open_redirect",
        angles=[{"tool": "t", "angle": "a"}], case=case, run_one=run_one)
    assert ran == ["t"]
    assert case.verdict("open_redirect") == investigation.CLEAN
