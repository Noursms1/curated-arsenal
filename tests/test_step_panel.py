# -*- coding: utf-8 -*-
"""The panel: the sentence before the step, the approval only where it belongs, the doors.

The requirement, 10:50 and 10:51: the browser panel shows the six inputs, the verdict,
the sentence, an approval control that exists only for a `not_stated` step, and the
door count including the in-process one. These tests are that claim made executable.
"""
from __future__ import annotations

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLIENT = os.path.join(ROOT, "static", "js", "arsenal-client.js")


def _client():
    with open(CLIENT, encoding="utf-8") as handle:
        return handle.read()


def test_the_panel_is_reachable_from_the_page():
    text = _client()
    assert "function renderStep(" in text
    assert "window.arsenal.renderStep = renderStep;" in text


def test_the_panel_shows_all_six_inputs_in_one_place():
    text = _client()
    assert ('const order = ["policy", "scope", "identification", "limits", '
            '"class", "automation"]') in text


def test_the_approval_control_exists_only_where_the_policy_is_silent():
    text = _client()
    block = text.split("function stepApproval(")[1].split("function doorsBlock(")[0]
    assert "if (!allowed.needs_decision) { return null; }" in block
    assert "/api/step/approve" in block


def test_the_panel_shows_the_door_count_with_what_it_counted():
    text = _client()
    block = text.split("function doorsBlock(")[1]
    assert "doors shut in the paths this app enumerates" in block
    assert "doors.in_process" in block
    assert "in_process_open" in block


def test_the_panel_quotes_the_sentence_and_names_where_it_came_from():
    text = _client()
    block = text.split("function renderStep(")[1].split("window.arsenal = window.arsenal")[0]
    assert "step-quote" in block
    assert "from the program's policy" in block


def test_the_doors_route_answers_with_the_count_and_the_untraced_list(client, auth):
    response = client.get("/api/steps/doors", headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    doors = result["doors"]
    assert doors["doors"] >= 7, doors
    assert doors["shut"] <= doors["doors"], doors
    assert result["network"]["untraced"] == [], result["network"]
    assert result["network"]["count"] >= 1


def test_the_panel_says_whether_the_verdict_came_from_the_text_or_the_profile():
    """A stored profile's sentence was read months ago; the surface has to say so."""
    text = _client()
    block = text.split("function renderStep(")[1].split("window.arsenal = window.arsenal")[0]
    assert "step-source is-profile" in block
    assert "not the policy text read now" in block
    assert "posture_current === false" in block
    assert "step-source is-text" in block
