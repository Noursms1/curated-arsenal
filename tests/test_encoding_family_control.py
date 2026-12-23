# -*- coding: utf-8 -*-
"""The encoding family's control: an offline tool gets a fixture, not a server."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls  # noqa: E402

FAMILY = ("multi_decoder_v2", "url_extractor")


def _run(tool_id):
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[tool_id]
    target = controls.url_for(tool_id)
    done = subprocess.run([sys.executable, tool["file_path"], target],
                          capture_output=True, text=True, timeout=60, cwd=ROOT)
    return target, done


def test_every_encoding_tool_has_a_control():
    for tool_id in FAMILY:
        assert controls.url_for(tool_id), tool_id


def test_the_decoder_recognises_its_fixture():
    target, done = _run("multi_decoder_v2")
    assert done.returncode == 0, done.stderr[-300:]
    # Judged by the control's own function, not by a marker looked up here: this test
    # asked marker_for for a marker and then did `marker in stdout`, which is a
    # TypeError the moment a control stops having one, and it judged the whole output
    # rather than the field the decoder fills.
    verdict = controls.judge("multi_decoder_v2", done.stdout)
    assert verdict["found"] is True, (verdict, done.stdout[-300:])
    # The structural half: the decoded text is inside the field the decoder fills.
    # The tool also reports it as a finding, so `judged_by` is the stronger evidence
    # and not "marker"; what matters here is that the marker is in `decoded`.
    marker = controls.marker_for("multi_decoder_v2")
    payload = json.loads(done.stdout)
    assert marker in json.dumps(payload.get("decoded")), payload.get("decoded")


def test_the_url_extractor_lists_every_url_in_its_fixture():
    target, done = _run("url_extractor")
    assert done.returncode == 0, done.stderr[-300:]
    # The list it returns is the evidence, compared with the set the control declares.
    verdict = controls.judge("url_extractor", done.stdout)
    assert verdict["found"] is True, (verdict, done.stdout[-300:])
    assert verdict["judged_by"] == "extract", verdict
    for url in controls.extract_for("url_extractor"):
        assert url in done.stdout, url


def test_the_redirect_lesson_is_a_budget_not_a_memory():
    """138 requests in one probe is what broke the smoke suite; the budget says so."""
    budget = controls.budget_for("open_redirect_advanced_30_bypass_payload", "redirect")
    assert budget == 40
    assert controls.within_budget(138, budget) is False
    assert controls.within_budget(28, budget) is True
    assert controls.within_budget(None, budget) is False, "an unknown count is not within budget"
