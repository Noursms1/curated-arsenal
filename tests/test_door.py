# -*- coding: utf-8 -*-
"""The door is the pack, and the tool API behind it stays closed to a stranger.

Removing a panel from a page is not closing a route. These tests request the routes
themselves - no key, no session, no referer - and hold that each one refuses, because a page
that stops linking to a scanner is not a scanner that stopped answering.
"""
from __future__ import annotations

import pytest

TOOL_ROUTES = (
    ("post", "/api/run_tool/crtsh", {"program": "test-program", "args": ["in-scope.test"]}),
    ("post", "/api/smart_scan", {"target": "in-scope.test", "program": "test-program"}),
    ("post", "/api/workflow/recon", {"target": "in-scope.test", "program": "test-program"}),
    ("post", "/api/recon", {"target": "in-scope.test", "program": "test-program"}),
    ("post", "/api/simulate/crtsh", {"args": ["in-scope.test"]}),
    ("get", "/download/crtsh", None),
    ("get", "/api/engagements", None),
    ("get", "/api/history", None),
)


@pytest.mark.parametrize("method,path,body", TOOL_ROUTES)
def test_a_route_that_runs_a_tool_refuses_a_stranger(client, method, path, body):
    response = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
    assert response.status_code in (401, 403), (path, response.status_code, response.get_data()[:200])
    payload = response.get_json()
    assert payload and payload["error"]["code"] in ("unauthorized", "not_configured"), payload


@pytest.mark.parametrize("method,path,body", TOOL_ROUTES)
def test_a_wrong_key_is_refused_the_same_way(client, method, path, body):
    headers = {"X-Arsenal-Key": "not-a-key-0123456789abcdefghijkl"}
    response = (getattr(client, method)(path, json=body, headers=headers) if body is not None
                else getattr(client, method)(path, headers=headers))
    assert response.status_code in (401, 403), (path, response.status_code)
    assert response.get_json()["error"]["code"] in ("unauthorized", "not_configured")


def test_the_home_page_is_the_door_and_nothing_else(client):
    page = client.get("/").get_data(as_text=True)
    assert "A proof pack for one Android build" in page
    assert "Request a proof review" in page
    # The operations panels are gone, not relocated.
    for gone in ("Auto Recon Workflow", "Smart Target Scanner", "Run History",
                 "toolsGrid", "runWorkflow", "runSmartScan", 'id="wfTarget"'):
        assert gone not in page, gone
    # The panel links that led into the tool product are gone with them, but the
    # door carries one way in to the tool API: on 24 Dec 2026 Nour's direction was
    # that /request-access is live and orphaned and costing him customers, so the
    # landing page names it in the applicant's language.
    assert 'href="/request-access"' in page
    assert "Request access to the tools" in page
    assert 'href="/refusals"' not in page
    # One line stands where they were, and it says what the pack does not do.
    assert "documented in the" in page and "repository" in page
    assert "runs no scan against a customer's target" in page


def test_the_tool_pages_and_the_request_form_still_answer(client):
    """Removing the links is not closing the pages: a key holder still has the API."""
    assert client.get("/refusals").status_code == 200
    assert client.get("/request-access").status_code == 200
    assert client.get("/tool/crtsh").status_code in (200, 404)


def test_the_door_tells_a_phone_how_wide_it_is(client):
    """Without a viewport meta a phone lays the page out at 980 px and shrinks it, which is
    how the door read as a site nobody finished."""
    page = client.get("/").get_data(as_text=True)
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
