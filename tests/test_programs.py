# -*- coding: utf-8 -*-
"""The program list and scope are mapped from what HackerOne really returns."""
from __future__ import annotations

from engine import hackerone_api

H1 = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}

PROGRAMS = {
    "programs": [
        {"handle": "acme", "name": "Acme", "state": "public_mode", "offers_bounties": True},
        {"handle": "beta", "name": "Beta"},
    ],
    "count": 2,
    "response_keys": ["data", "links"],
    "attribute_keys": ["handle", "name", "offers_bounties", "state"],
    "fetched_at": "2026-12-16T00:00:00.000Z",
}

DETAIL = {
    "handle": "acme",
    "name": "Acme",
    "state": "public_mode",
    "policy": "Only test on weekdays.",
    "assets": [
        {
            "asset_identifier": "*.acme.test",
            "asset_type": "WILDCARD",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "max_severity": "critical",
        }
    ],
    "exclusions": [{"asset_identifier": "internal.acme.test"}],
    "asset_keys": ["asset_identifier", "asset_type"],
    "exclusion_keys": ["asset_identifier"],
    "response_keys": ["handle", "name", "policy"],
    "fetched_at": "2026-12-16T00:00:00.000Z",
}


def _patch(monkeypatch, name, value):
    monkeypatch.setattr(hackerone_api, name, value)


def test_program_list_is_passed_through_as_returned(client, auth, monkeypatch):
    _patch(monkeypatch, "fetch_programs", lambda u, t, **k: PROGRAMS)
    response = client.get("/api/hackerone/programs", headers=dict(auth, **H1))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert [p["handle"] for p in result["programs"]] == ["acme", "beta"]
    # The row is passed through as returned, plus the automation badge the list
    # adds from what has already been read. Nothing else is invented.
    row = dict(result["programs"][1])
    # Four ways of not knowing are kept apart, so a row nothing has read is
    # `not_read`, never `not_stated`: that would claim the policy was silent.
    assert row.pop("automation") in ("permitted", "forbidden", "not_stated",
                                     "not_published", "not_read", "read_failed")
    assert row.pop("automation_label", "").startswith("automation: ")
    assert row.pop("automation_source") in ("cached", "not_read")
    assert row == {"handle": "beta", "name": "Beta"}
    assert result["response_keys"] == ["data", "links"]
    assert H1["X-HackerOne-Token"] not in response.get_data(as_text=True)


def test_program_list_needs_credentials(client, auth):
    response = client.get("/api/hackerone/programs", headers=auth)
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "hackerone_credentials_required"


def test_program_list_reports_a_rejected_token(client, auth, monkeypatch):
    def refuse(u, t, **k):
        raise hackerone_api.HackerOneCredentialsRejected("HackerOne rejected the API credentials.")

    _patch(monkeypatch, "fetch_programs", refuse)
    response = client.get("/api/hackerone/programs", headers=dict(auth, **H1))
    assert response.status_code == 502
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "hackerone_credentials_rejected"
    assert H1["X-HackerOne-Token"] not in response.get_data(as_text=True)


def test_program_scope_returns_assets_policy_and_exclusions(client, auth, monkeypatch):
    _patch(monkeypatch, "fetch_program_detail", lambda h, u, t, **k: DETAIL)
    response = client.get("/api/hackerone/programs/acme/scope", headers=dict(auth, **H1))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["policy"] == "Only test on weekdays."
    assert result["assets"][0]["eligible_for_bounty"] is True
    assert result["exclusions"][0]["asset_identifier"] == "internal.acme.test"


def test_program_scope_reports_an_unavailable_program(client, auth, monkeypatch):
    def gone(h, u, t, **k):
        raise hackerone_api.HackerOneUnavailable("HackerOne answered 404.")

    _patch(monkeypatch, "fetch_program_detail", gone)
    response = client.get("/api/hackerone/programs/nope/scope", headers=dict(auth, **H1))
    assert response.status_code == 502
    assert response.get_json()["error"]["detail"]["reason"] == "hackerone_unavailable"


def test_mapping_keeps_only_fields_that_were_present():
    attributes = {"handle": "acme", "name": "Acme", "state": None, "offers_bounties": False}
    summary = hackerone_api._present(attributes, hackerone_api.PROGRAM_FIELDS)
    assert summary == {"handle": "acme", "name": "Acme", "offers_bounties": False}


def test_panel_renders_only_present_fields_and_says_where_findings_come_from():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert "/api/hackerone/programs" in js
    assert "/scope" in js
    assert "HackerOne returned no programs for this account" in js
    assert "Asset field names it sent" in js
    assert "Findings come from the tool you run, not from HackerOne" in js
    assert "Prose, not parsed" in js
    # collapsed by default, bounty-eligible only, and no banner beside content
    assert 'class=\"h1-scope-block\"><summary>' in js
    assert 'id=\"h1-bounty-only\" checked' in js
    assert "This program did not publish a policy." in js
    assert "programDetail.innerHTML = \"\";" in js
    assert "Pick one of your programs from the list" in js


def test_a_program_record_that_fails_does_not_hide_a_scope_that_loaded(monkeypatch):
    """The program resource is a convenience; the scope is what a scan is checked against."""
    from engine import hackerone_api

    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(url, *args, **kwargs):
        if url.endswith("/structured_scopes"):
            return Response(
                200,
                {
                    "data": [
                        {
                            "attributes": {
                                "asset_type": "DOMAIN",
                                "asset_identifier": "api.acme.test",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                                "max_severity": "critical",
                            }
                        }
                    ]
                },
            )
        if url.endswith("/scope_exclusions"):
            return Response(200, {"data": []})
        return Response(404, {"errors": [{"status": 404}]})

    import requests

    monkeypatch.setattr(requests, "get", fake_get)
    hackerone_api.CACHE.clear()
    detail = hackerone_api.fetch_program_detail("acme", "user", "token")
    assert detail["details_available"] is False
    assert detail["details_error"] == "hackerone_unavailable"
    assert [asset["asset_identifier"] for asset in detail["assets"]] == ["api.acme.test"]
    assert detail["policy"] is None


def test_a_refused_token_still_fails_the_whole_lookup(monkeypatch):
    from engine import hackerone_api

    class Response:
        status_code = 401

        def json(self):
            return {}

    import requests

    monkeypatch.setattr(requests, "get", lambda *a, **k: Response())
    hackerone_api.CACHE.clear()
    try:
        hackerone_api.fetch_program_detail("acme", "user", "token")
    except hackerone_api.HackerOneCredentialsRejected:
        pass
    else:  # pragma: no cover
        raise AssertionError("a refused token must not be treated as a missing record")


def test_a_failed_program_record_falls_back_to_the_list(monkeypatch):
    """The list already carries name, state and policy; a 404 must not blank them."""
    from engine import hackerone_api

    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    attributes = {
        "handle": "security",
        "name": "Security",
        "state": "public_mode",
        "policy": "Only test accounts you own.",
    }

    def fake_get(url, *args, **kwargs):
        if url.endswith("/structured_scopes"):
            return Response(200, {"data": [{"attributes": {"asset_type": "DOMAIN",
                                                           "asset_identifier": "app.security.test",
                                                           "eligible_for_bounty": True,
                                                           "eligible_for_submission": True}}]})
        if url.endswith("/scope_exclusions"):
            return Response(200, {"data": []})
        if url.endswith("/hackers/programs"):
            return Response(200, {"data": [{"attributes": attributes}]})
        return Response(404, {"errors": [{"status": 404}]})

    import requests

    monkeypatch.setattr(requests, "get", fake_get)
    hackerone_api.CACHE.clear()
    listed = hackerone_api.fetch_programs("user", "token")
    assert listed["programs"][0]["handle"] == "security"

    detail = hackerone_api.fetch_program_detail("security", "user", "token")
    assert detail["details_available"] is False
    assert detail["details_status"] == 404
    assert detail["details_source"] == "list"
    assert detail["name"] == "Security"
    assert detail["policy"] == "Only test accounts you own."
    assert detail["policy_source"] == "list"
    assert detail["assets"][0]["asset_identifier"] == "app.security.test"


def test_a_program_that_really_has_no_policy_says_so(monkeypatch):
    from engine import hackerone_api

    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(url, *args, **kwargs):
        if url.endswith("/structured_scopes"):
            return Response(200, {"data": [{"attributes": {"asset_type": "DOMAIN",
                                                           "asset_identifier": "app.security.test",
                                                           "eligible_for_submission": True}}]})
        if url.endswith("/scope_exclusions"):
            return Response(200, {"data": []})
        return Response(200, {"data": {"attributes": {"handle": "security", "name": "Security"}}})

    import requests

    monkeypatch.setattr(requests, "get", fake_get)
    hackerone_api.CACHE.clear()
    detail = hackerone_api.fetch_program_detail("security", "user", "token")
    assert detail["details_available"] is True
    assert detail["details_source"] == "program"
    assert detail["policy"] is None
    assert detail["policy_source"] is None


def test_the_report_carries_the_program_the_asset_and_the_evidence():
    from pathlib import Path

    page = Path("templates/tool_detail.html").read_text(encoding="utf-8")
    assert "## Scope" in page
    assert "Matched asset:" in page
    assert "Bounty eligible:" in page
    assert "Submission eligible:" in page
    assert "Scan id: " in page
    assert "## Findings" in page
    assert "no severity or score is added here" in page


def test_the_page_can_opt_in_to_an_attested_scan_without_a_program():
    """The API offered it and the page never did, so a scan with no credentials
    was refused with a switch the UI did not have."""
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert 'id="h1-allow-attested"' in js
    assert "applyAttested" in js
    assert 'body.allow_attested = true' in js
    # never when a program is selected: that path is strict. The guard reads the
    # one helper that answers "which program", not a second copy of the check.
    assert "if (programHandle()) {" in js


def test_the_panel_cannot_claim_a_key_it_no_longer_holds():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    # a 401 keeps the key and repaints the panel; it does not delete the key
    start = js.index('if (response.status === 401) {')
    block = js[start : start + 900]
    assert "clearKey()" not in block
    assert "repaintKeyState()" in block
    assert "refused this key" in block
    # saving or clearing the key repaints immediately
    assert "repaintKeyState = showKeyState" in js


def test_the_list_fallback_only_speaks_when_the_call_did_not_work():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert "detailStatus >= 200 && detailStatus < 300" in js
    assert "carried no program record this page could read" in js
    assert "single-program call failed" in js


def test_a_200_with_no_program_record_names_the_response_keys(monkeypatch):
    from engine import hackerone_api

    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(url, *args, **kwargs):
        if url.endswith("/structured_scopes"):
            return Response(200, {"data": [{"attributes": {"asset_type": "DOMAIN",
                                                           "asset_identifier": "app.vimeo.test",
                                                           "eligible_for_submission": True}}]})
        if url.endswith("/scope_exclusions"):
            return Response(200, {"data": []})
        return Response(200, {"data": {"id": "42", "type": "program"}})

    import requests

    monkeypatch.setattr(requests, "get", fake_get)
    hackerone_api.CACHE.clear()
    detail = hackerone_api.fetch_program_detail("vimeo", "user", "token")
    assert detail["details_status"] == 200
    assert detail["details_available"] is False
    assert detail["details_error"] == "empty_record"
    assert "data.id" in detail["details_response_keys"]


def test_the_program_list_says_when_it_stopped_early(monkeypatch):
    """A list that stops at the page cap is not the account's whole list.

    Three pages of a hundred used to be the end of the list with nothing said,
    so an account with more programs was shown three hundred and told that was
    all of them. The cap is higher now and, more importantly, the result says
    when it was the cap that ended the list rather than the last page.
    """
    from engine import hackerone_api

    calls = []

    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(url, *args, **kwargs):
        page = kwargs.get("params", {}).get("page[number]", 1)
        calls.append(page)
        return Response(
            200,
            {
                "data": [{"attributes": {"handle": "program-%d" % page, "name": "P%d" % page}}],
                "links": {"next": "https://api.hackerone.com/v1/hackers/programs?page[number]=%d" % (page + 1)},
            },
        )

    import requests

    monkeypatch.setattr(requests, "get", fake_get)
    hackerone_api.CACHE.clear()
    listed = hackerone_api.fetch_programs("user", "token")
    assert listed["truncated"] is True
    assert listed["pages_read"] == hackerone_api.MAX_PROGRAM_PAGES
    assert listed["count"] == hackerone_api.MAX_PROGRAM_PAGES
    assert len(calls) == hackerone_api.MAX_PROGRAM_PAGES
