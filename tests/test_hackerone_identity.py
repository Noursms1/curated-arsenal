# -*- coding: utf-8 -*-
"""One researcher, two sources: the API username and the outbound handle must agree.

The HackerOne API username arrives with the request (typed per browser tab) or from
the deployment, and the ``HackerOne:`` header is built from a handle that arrives
from a different place. They can drift, and the header is what the program reads, so
a stale handle identifies the run as someone else. The gate is one function, called
where the handle is resolved, so every route that sends the header asks the same
question.
"""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from conftest import PROGRAM, SCOPE_HOST  # noqa: E402
from engine import hackerone_api, hackerone_header  # noqa: E402

import app as A  # noqa: E402


# --------------------------------------------------------------------------
# The comparison itself
# --------------------------------------------------------------------------
def test_the_two_sources_naming_the_same_researcher_agree():
    state = hackerone_header.identity_state("nour", "nour")
    assert state["state"] == hackerone_header.AGREES


def test_two_different_names_disagree_and_both_are_named():
    state = hackerone_header.identity_state("nsmso", "nour")
    assert state["state"] == hackerone_header.DISAGREES
    assert "'nsmso'" in state["detail"] and "'nour'" in state["detail"]
    assert "ARSENAL_HACKERONE_HANDLE" in state["detail"]


def test_a_difference_of_case_is_not_a_difference_of_person():
    assert hackerone_header.identity_state("Nour", "nour")["state"] == \
        hackerone_header.AGREES


def test_one_source_has_nothing_to_disagree_with():
    assert hackerone_header.identity_state("nour", None)["state"] == \
        hackerone_header.SINGLE_SOURCE
    assert hackerone_header.identity_state("", "nour")["state"] == \
        hackerone_header.SINGLE_SOURCE


def test_neither_source_is_absent_rather_than_unknown():
    state = hackerone_header.identity_state(None, None)
    assert state["state"] == hackerone_header.ABSENT
    assert "no header is sent" in state["detail"]


# --------------------------------------------------------------------------
# The gate where the handle is resolved
# --------------------------------------------------------------------------
def _handle(headers=None, env=None, body=None):
    """Run the app's handle resolver with these headers and this environment."""
    saved = {name: os.environ.get(name)
             for name in (hackerone_api.USERNAME_ENV, hackerone_header.HANDLE_ENV)}
    try:
        for name in saved:
            os.environ.pop(name, None)
        for name, value in (env or {}).items():
            os.environ[name] = value
        with A.app.test_request_context("/api/recon", headers=headers or {}):
            return A._hackerone_handle(body or {})
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def test_a_tab_username_that_disagrees_with_the_handle_is_refused():
    with pytest.raises(A.ApiDenied) as caught:
        _handle(headers={hackerone_api.USERNAME_HEADER: "nsmso"},
                body={"hackerone_handle": "nour"})
    assert caught.value.code == "invalid_request"
    assert caught.value.detail["reason"] == "hackerone_identity_disagrees"
    assert caught.value.detail["username"] == "nsmso"
    assert caught.value.detail["handle"] == "nour"


def test_the_deployments_username_and_the_requests_handle_are_compared():
    with pytest.raises(A.ApiDenied) as caught:
        _handle(env={hackerone_api.USERNAME_ENV: "nour"},
                body={"hackerone_handle": "someone-else"})
    assert caught.value.detail["reason"] == "hackerone_identity_disagrees"


def test_the_same_name_in_both_sources_passes_and_returns_the_handle():
    assert _handle(headers={hackerone_api.USERNAME_HEADER: "nour"},
                   body={"hackerone_handle": "nour"}) == "nour"


def test_a_request_with_no_username_is_not_refused():
    """An attested run carries no HackerOne credential; there is nothing to compare."""
    assert _handle(body={"hackerone_handle": "nour"}) == "nour"
    assert _handle(body={}) is None


# --------------------------------------------------------------------------
# On the route, before the tool starts
# --------------------------------------------------------------------------
def test_the_run_route_refuses_before_the_tool_runs(profile, client, auth, monkeypatch,
                                                    declare_tools):
    declare_tools('crtsh')
    from app import runner

    # The route reads the program's scope live with the credentials it was sent, and
    # the pair here is a fixture. Stub the lookup so this test asks one question: does
    # a disagreeing handle stop the run before the tool starts.
    monkeypatch.setattr(A, "_hackerone_lookup", lambda: None)

    ran = {"called": False}

    def fake_run(script_path, args=None, **kwargs):
        ran["called"] = True
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": PROGRAM, "allow_attested": True, "scope_entry": SCOPE_HOST,
              "args": [SCOPE_HOST], "hackerone_handle": "nour"},
        headers=dict(auth, **{hackerone_api.USERNAME_HEADER: "nsmso",
                              hackerone_api.TOKEN_HEADER: "a-token-nobody-sends"}),
    )
    assert response.status_code == 400, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "hackerone_identity_disagrees"
    assert ran["called"] is False
