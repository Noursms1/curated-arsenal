# -*- coding: utf-8 -*-
"""The loop: three-valued verdicts, a case file that survives, and no rounding."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import controls, investigation  # noqa: E402


def _case(tmp_path, name="case.json"):
    return investigation.CaseFile(str(tmp_path / name), "http://target.example/")


def _payload(**kwargs):
    base = {"status": "completed", "findings": [], "diagnostics": [],
            "requests_sent": 1, "error": None}
    base.update(kwargs)
    return base


def test_a_finding_with_a_pair_is_vulnerable_and_stops_the_loop(tmp_path):
    case = _case(tmp_path)
    calls = []

    def run_one(tool, angle):
        calls.append(tool)
        return _payload(findings=[{"title": "stored XSS", "pair": {"request": {}, "response": {}}}])

    angles = [{"tool": "a", "angle": "one"}, {"tool": "b", "angle": "two"}]
    investigation.investigate(target="http://t/", question="q", angles=angles,
                              case=case, run_one=run_one)
    assert case.verdict("q") == investigation.VULNERABLE
    assert calls == ["a"], calls


def test_a_refusal_is_cannot_determine_and_is_never_clean(tmp_path):
    case = _case(tmp_path)

    def run_one(tool, angle):
        return {"status": "not_checked", "findings": [], "requests_sent": 0,
                "error": "HTTP 403 from the target"}

    investigation.investigate(target="http://t/", question="q",
                              angles=[{"tool": "a", "angle": "one"}],
                              case=case, run_one=run_one)
    assert case.verdict("q") == investigation.CANNOT_DETERMINE
    assert any("403" in item for item in case.question("q")["unknown"])


def test_silence_without_a_request_is_not_clean(tmp_path):
    case = _case(tmp_path)

    def run_one(tool, angle):
        return _payload(requests_sent=0)

    investigation.investigate(target="http://t/", question="q",
                              angles=[{"tool": "a", "angle": "one"}],
                              case=case, run_one=run_one)
    assert case.verdict("q") == investigation.CANNOT_DETERMINE


def test_a_proven_finding_free_answer_is_clean_and_stops(tmp_path):
    case = _case(tmp_path)
    calls = []

    def run_one(tool, angle):
        calls.append(tool)
        return _payload()

    angles = [{"tool": "a", "angle": "one"}, {"tool": "b", "angle": "two"}]
    investigation.investigate(target="http://t/", question="q", angles=angles,
                              case=case, run_one=run_one)
    assert case.verdict("q") == investigation.CLEAN
    assert calls == ["a"], "a clean answer closes the question instead of trying more tools"


def test_the_case_file_survives_and_skips_what_was_tried(tmp_path):
    path = str(tmp_path / "case.json")
    first = investigation.CaseFile(path, "http://t/")
    calls = []

    def run_one(tool, angle):
        calls.append(tool)
        return {"status": "not_checked", "error": "blocked", "findings": []}

    investigation.investigate(target="http://t/", question="q",
                              angles=[{"tool": "a", "angle": "one"}],
                              case=first, run_one=run_one)

    second = investigation.CaseFile(path, "http://t/")
    investigation.investigate(target="http://t/", question="q",
                              angles=[{"tool": "a", "angle": "one"},
                                      {"tool": "b", "angle": "two"}],
                              case=second, run_one=run_one)
    assert calls == ["a", "b"], calls


def test_findings_without_a_pair_are_cannot_determine(tmp_path):
    case = _case(tmp_path)

    def run_one(tool, angle):
        return _payload(findings=[{"title": "a claim", "pair": None}])

    investigation.investigate(target="http://t/", question="q",
                              angles=[{"tool": "a", "angle": "one"}],
                              case=case, run_one=run_one)
    assert case.verdict("q") == investigation.CANNOT_DETERMINE


def test_end_to_end_against_the_control_the_loop_says_vulnerable(tmp_path):
    """The loop's own control: the stored-XSS control must close as vulnerable."""
    import subprocess
    import app as A

    url = controls.url_for("xss_stored")
    assert url

    def run_one(tool_id, angle):
        with A.app.app_context():
            tool = {t.get("id"): t for t in A.registry().public_tools()}[tool_id]
        done = subprocess.run([sys.executable, tool["file_path"], url],
                              capture_output=True, text=True, timeout=90, cwd=ROOT)
        result = {"status": "ok" if done.returncode == 0 else "error",
                  "stdout": done.stdout, "stderr": done.stderr,
                  "exit_code": done.returncode, "timed_out": False}
        with A.app.app_context():
            return A._tool_payload(tool, result, target=url, scan_id="loop-test")

    case = investigation.CaseFile(str(tmp_path / "control.json"), url)
    report = investigation.investigate(target=url, question="stored_input",
                                       angles=[{"tool": "xss_stored",
                                                "angle": "submit and re-read"}],
                                       case=case, run_one=run_one)
    assert report["questions"][0]["verdict"] == investigation.VULNERABLE, report
