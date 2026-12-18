# -*- coding: utf-8 -*-
"""A test-account session: usable only where it is allowed, and never readable."""
from __future__ import annotations

import base64
import json
import os

import pytest

from engine import sessions

KEY = base64.urlsafe_b64encode(b"k" * 32).decode("ascii")
COOKIE_VALUE = "session=ZZTOPSECRET-9f3c1d7a44b8-never-leak"


class _Store:
    kind = "memory"

    def __init__(self):
        self.doc = None
        self.path = ":memory:"

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


def _store():
    return sessions.SessionStore(store=_Store(), key=b"k" * 32)


def _payload(**over):
    body = {
        "label": "acme test account",
        "program": "acme-test",
        "host": "in-scope.test",
        "cookies": {"session": "ZZTOPSECRET-9f3c1d7a44b8-never-leak"},
        "headers": {"Authorization": "Bearer ZZTOPSECRET-bearer-4d2e"},
        "account_owned": True,
    }
    body.update(over)
    return body


# ------------------------------------------------------------------ storage
def test_a_session_is_stored_sealed_and_opens_again():
    store = _store()
    saved = store.save(_payload())
    assert saved["label"] == "acme test account"
    assert saved["program"] == "acme-test"
    assert saved["host"] == "in-scope.test"
    assert saved["account_owned"] is True

    # nothing readable in the stored document
    raw = json.dumps(store.store.doc)
    assert "ZZTOPSECRET-9f3c1d7a44b8" not in raw
    assert "ZZTOPSECRET-bearer" not in raw

    opened = store.open("acme test account")
    assert opened["cookies"]["session"] == "ZZTOPSECRET-9f3c1d7a44b8-never-leak"
    assert opened["headers"]["Authorization"] == "Bearer ZZTOPSECRET-bearer-4d2e"


def test_the_listing_carries_labels_and_no_material():
    store = _store()
    store.save(_payload())
    listed = store.list()
    assert [row["label"] for row in listed] == ["acme test account"]
    assert "ZZTOPSECRET" not in json.dumps(listed)
    assert store.list(program="another-program") == []


def test_a_deployment_without_a_key_stores_nothing():
    with pytest.raises(sessions.SessionError) as caught:
        sessions.key_from_env({})
    assert "ARSENAL_SESSION_KEY" in str(caught.value)


def test_the_key_must_be_thirty_two_bytes():
    short = base64.urlsafe_b64encode(b"k" * 16).decode("ascii")
    with pytest.raises(sessions.SessionError) as caught:
        sessions.key_from_env({"ARSENAL_SESSION_KEY": short})
    assert "32 bytes" in str(caught.value)


def test_a_session_needs_an_account_the_user_owns():
    with pytest.raises(sessions.SessionError) as caught:
        sessions.normalise(_payload(account_owned=False))
    assert "account the user owns" in str(caught.value)


def test_a_session_needs_something_to_authenticate_with():
    with pytest.raises(sessions.SessionError):
        sessions.normalise(_payload(cookies={}, headers={}))


def test_a_header_that_reframes_the_request_is_not_session_material():
    with pytest.raises(sessions.SessionError) as caught:
        sessions.normalise(_payload(headers={"Host": "elsewhere.test"}))
    assert "changes the request" in str(caught.value)


def test_a_line_break_in_a_value_is_refused():
    with pytest.raises(sessions.SessionError):
        sessions.normalise(_payload(cookies={"session": "a\r\nX-Injected: 1"}))


def test_one_label_cannot_move_between_programs():
    store = _store()
    store.save(_payload())
    with pytest.raises(sessions.SessionError) as caught:
        store.save(_payload(program="other-program"))
    assert "already exists" in str(caught.value)


def test_a_session_sealed_with_another_key_says_so():
    first = _store()
    first.save(_payload())
    other = sessions.SessionStore(store=first.store, key=b"z" * 32)
    with pytest.raises(sessions.SessionError) as caught:
        other.open("acme test account")
    assert "different one" in str(caught.value)


# ----------------------------------------------------------------- refusals
def test_a_session_for_one_program_is_refused_on_another():
    session = sessions.normalise(_payload())
    with pytest.raises(sessions.SessionRefused) as caught:
        sessions.check_use(session, program="other-program", host="in-scope.test",
                           policy="We welcome reports.")
    assert caught.value.reason == "program_mismatch"


def test_a_session_for_one_host_is_refused_on_another_host_of_the_same_program():
    session = sessions.normalise(_payload())
    with pytest.raises(sessions.SessionRefused) as caught:
        sessions.check_use(session, program="acme-test", host="api.in-scope.test",
                           policy="We welcome reports.")
    assert caught.value.reason == "host_mismatch"
    assert "no nearest match" not in caught.value.message  # a plain refusal


def test_a_program_that_forbids_automated_testing_cannot_use_a_session():
    session = sessions.normalise(_payload())
    with pytest.raises(sessions.SessionRefused) as caught:
        sessions.check_use(
            session, program="acme-test", host="in-scope.test",
            policy="Do not use automated tools or scanners. Reports produced that way "
                   "will be closed as N/A.",
        )
    assert caught.value.reason == "program_prohibits"


def test_a_policy_that_forbids_authenticated_testing_cannot_use_a_session():
    session = sessions.normalise(_payload())
    with pytest.raises(sessions.SessionRefused) as caught:
        sessions.check_use(
            session, program="acme-test", host="in-scope.test",
            policy="Testing with a logged-in session on a customer account is not "
                   "permitted on this program.",
        )
    assert caught.value.reason == "authenticated_prohibited"
    assert "logged-in session" in caught.value.message


def test_an_allowed_program_uses_the_session_and_says_what_it_checked():
    session = sessions.normalise(_payload())
    verdict = sessions.check_use(session, program="acme-test", host="in-scope.test",
                                 policy="We welcome reports from researchers.")
    assert verdict["label"] == "acme test account"
    assert verdict["account_owned"] is True
    assert verdict["automation_posture"] in ("allowed", "unknown")


# ---------------------------------------------------------------- redaction
def test_the_material_is_scrubbed_from_any_text_it_reaches():
    session = sessions.normalise(_payload())
    secrets = sessions.secrets_of(session)
    text = (
        "GET /admin HTTP/1.1\nCookie: session=ZZTOPSECRET-9f3c1d7a44b8-never-leak\n"
        "Authorization: Bearer ZZTOPSECRET-bearer-4d2e\n200 OK"
    )
    scrubbed = sessions.scrub(text, secrets)
    assert "ZZTOPSECRET" not in scrubbed
    assert sessions.REDACTED in scrubbed


def test_the_material_is_scrubbed_through_a_whole_result():
    session = sessions.normalise(_payload())
    secrets = sessions.secrets_of(session)
    result = {
        "stdout": "cookie: session=ZZTOPSECRET-9f3c1d7a44b8-never-leak",
        "stderr": "sent Bearer ZZTOPSECRET-bearer-4d2e",
        "findings": [{"evidence": [{"excerpt": "Cookie: session=ZZTOPSECRET-9f3c1d7a44b8-never-leak"}]}],
        "report_block": "request used ZZTOPSECRET-bearer-4d2e",
    }
    clean = sessions.scrub_document(result, secrets)
    assert "ZZTOPSECRET" not in json.dumps(clean)


def test_a_run_records_the_label_and_never_the_material():
    session = sessions.normalise(_payload())
    note = sessions.run_note(session, used=True)
    assert note["label"] == "acme test account"
    assert note["account_owned"] is True
    assert note["used"] is True
    assert "ZZTOPSECRET" not in json.dumps(note)


def test_a_tool_that_does_not_declare_session_support_is_marked_unable():
    assert sessions.tool_accepts({"id": "http_security_header_scanner"}) is False
    assert sessions.tool_accepts({"id": "x", "session_headers": True}) is True


# ------------------------------------------------------------------- routes
def _planted(monkeypatch):
    """A session in the deployment's store, and a tool that echoes it."""
    import json

    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import PROGRAM, SCOPE_HOST

    sessions.SessionStore().save(_payload(program=PROGRAM, host=SCOPE_HOST))

    from app import runner

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "sent Bearer ZZTOPSECRET-bearer-4d2e",
                "duration_ms": 1,
                "stdout": json.dumps({
                    "cookie_seen": "session=ZZTOPSECRET-9f3c1d7a44b8-never-leak",
                    "findings": [{
                        "title": "Missing Content-Security-Policy header",
                        "severity": "medium", "kind": "missing-header",
                        "detail": "content-security-policy",
                        "evidence": [{"kind": "request", "label": "GET /",
                                      "excerpt": "GET / HTTP/1.1\\nCookie: session=ZZTOPSECRET-9f3c1d7a44b8-never-leak"}]}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    return PROGRAM, SCOPE_HOST


def test_a_planted_cookie_appears_nowhere_a_reader_can_reach(client, auth, monkeypatch):
    program, host = _planted(monkeypatch)
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"args": [host], "program": program,
                                 "session": "acme test account"},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_data(as_text=True)
    assert "ZZTOPSECRET" not in body
    payload = response.get_json()["result"]
    assert payload["session"]["label"] == "acme test account"
    assert payload["session"]["used"] is False
    assert payload["session"]["reason"] == "tool_cannot_use_session"
    assert "does not declare" in payload["session_note"]

    detail = client.get("/api/history/target",
                        query_string={"program": program, "target": host},
                        headers=auth)
    assert "ZZTOPSECRET" not in detail.get_data(as_text=True)
    run = detail.get_json()["result"]["run"]
    assert run["session"]["label"] == "acme test account"
    assert run["session"]["account_owned"] is True

    export = client.get("/api/history/run/%s/export" % run["run_id"], headers=auth)
    assert export.status_code == 200
    assert "ZZTOPSECRET" not in export.get_data(as_text=True)


def test_a_session_for_one_program_is_refused_by_the_route(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import SCOPE_HOST

    sessions.SessionStore().save(_payload(program="another-program", host=SCOPE_HOST))
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"args": [SCOPE_HOST], "program": "test-program",
                                 "session": "acme test account"},
                           headers=auth)
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "session_refused"
    assert "another-program" in error["message"]


def test_a_session_for_one_host_is_refused_by_the_route(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import PROGRAM

    sessions.SessionStore().save(_payload(program=PROGRAM, host="elsewhere.test"))
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"args": ["in-scope.test"], "program": PROGRAM,
                                 "session": "acme test account"},
                           headers=auth)
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "session_refused"
