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


VERIFIED = {"authenticated": True, "url": "https://in-scope.test/account",
            "status": 200, "marker": "My account"}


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
        "verified": dict(VERIFIED),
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
def _planted(monkeypatch, seen=None):
    """A session in the deployment's store, and a tool that echoes it."""
    import json

    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import PROGRAM, SCOPE_HOST

    # Stored as the caller that will use it: a session with no owner is refused by
    # any caller now, which is the property the ownership fix brought with it.
    sessions.SessionStore().save(_payload(program=PROGRAM, host=SCOPE_HOST),
                                 owner={"id": "key:test-caller", "label": "test-caller"})

    from app import runner

    def fake_run(script_path, args=None, **kwargs):
        if seen is not None:
            seen.append(kwargs.get("extra_env") or {})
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


def test_a_planted_cookie_appears_nowhere_a_reader_can_reach(profile, client, auth, monkeypatch, declare_tools):
    declare_tools("crtsh")
    program, host = _planted(monkeypatch)
    # crtsh does not declare session support, so this run goes without it.
    response = client.post("/api/run_tool/crtsh",
                           json={"allow_attested": True, "args": [host], "program": program,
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


def test_a_session_for_one_program_is_refused_by_the_route(profile, client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import SCOPE_HOST

    sessions.SessionStore().save(_payload(program="another-program", host=SCOPE_HOST),
                                 owner={"id": "key:test-caller", "label": "test-caller"})
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"allow_attested": True, "args": [SCOPE_HOST], "program": "test-program",
                                 "session": "acme test account"},
                           headers=auth)
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "session_refused"
    assert "another-program" in error["message"]


def test_a_session_for_one_host_is_refused_by_the_route(profile, client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import PROGRAM

    sessions.SessionStore().save(_payload(program=PROGRAM, host="elsewhere.test"),
                                 owner={"id": "key:test-caller", "label": "test-caller"})
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"allow_attested": True, "args": ["in-scope.test"], "program": PROGRAM,
                                 "session": "acme test account"},
                           headers=auth)
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "session_refused"


def test_a_tool_that_declares_session_support_gets_the_material_and_still_hides_it(profile, 
        client, auth, monkeypatch):
    seen = []
    program, host = _planted(monkeypatch, seen)
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"allow_attested": True, "args": [host], "program": program,
                                 "session": "acme test account"},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = response.get_json()["result"]
    assert payload["session"]["used"] is True
    assert seen and seen[0].get("ARSENAL_SESSION_COOKIE", "").startswith("session=ZZTOPSECRET")
    assert "ZZTOPSECRET" not in response.get_data(as_text=True)


def test_a_smart_scan_marks_each_tool_separately(client, auth, monkeypatch):
    seen = []
    program, host = _planted(monkeypatch, seen)
    response = client.post("/api/smart_scan",
                           json={"target": host, "program": program,
                                 "session": "acme test account",
                                 "allow_attested": True},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    marked = {item["tool_id"]: (item.get("session") or {}) for item in result["results"]
              if item.get("session")}
    assert marked, result["results"]
    # A run holds tools that take a session and tools that cannot: the result
    # says which is which rather than one verdict for the whole run.
    assert any(note.get("used") for note in marked.values()) or all(
        note.get("reason") == "tool_cannot_use_session" for note in marked.values())
    assert "ZZTOPSECRET" not in response.get_data(as_text=True)


# -------------------------------------------------------------------- routes
def _auth(auth):
    return auth


def _stub_proof(monkeypatch):
    """Stand in for the server-side fetch: the proof itself is tested separately.

    The route performs the proof before it stores anything, so an API test that
    wants a saved session has to supply one. What is exercised here is saving,
    listing and deleting, not the fetch - tests/test_session_verification.py
    owns that, against a real page that answers differently to a visitor.
    """
    def _proof(payload, verify, timeout=None):
        if not (isinstance(verify, dict) and str(verify.get("url") or "").strip()):
            raise sessions.SessionError(
                "unverified_session",
                "A session is stored only once a request proved it is authenticated.",
            )
        return {"authenticated": True, "url": verify["url"], "status": 200,
                "anonymous_status": 401}
    monkeypatch.setattr(sessions, "prove_material", _proof)


def test_the_api_refuses_a_caller_that_asserts_its_own_authentication(client, auth, monkeypatch):
    """The proof is observed by the server, so a claimed one saves nothing."""
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import PROGRAM, SCOPE_HOST

    response = client.post("/api/sessions", json={
        "label": "asserted", "program": PROGRAM, "host": SCOPE_HOST,
        "cookies": {"session": "abc"}, "account_owned": True,
        "verified": {"authenticated": True, "url": "https://in-scope.test/account", "status": 200},
    }, headers=auth)
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "unverified_session"
    assert client.get("/api/sessions", headers=auth).get_json()["result"]["sessions"] == []


def test_a_session_can_be_saved_listed_and_deleted_from_the_api(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    _stub_proof(monkeypatch)
    from conftest import PROGRAM, SCOPE_HOST

    saved = client.post("/api/sessions", json={
        "label": "acme test account", "program": PROGRAM, "host": SCOPE_HOST,
        "cookies": {"session": "ZZTOPSECRET-9f3c1d7a44b8-never-leak"},
        "headers": {"Authorization": "Bearer ZZTOPSECRET-bearer-4d2e"},
        "account_owned": True,
        "verify": {"url": "https://in-scope.test/account"},
    }, headers=auth)
    assert saved.status_code == 200, saved.get_data(as_text=True)
    assert "ZZTOPSECRET" not in saved.get_data(as_text=True)
    assert saved.get_json()["result"]["session"]["label"] == "acme test account"

    listed = client.get("/api/sessions", query_string={"program": PROGRAM}, headers=auth)
    assert listed.status_code == 200
    body = listed.get_data(as_text=True)
    assert "ZZTOPSECRET" not in body
    rows = listed.get_json()["result"]["sessions"]
    assert [row["label"] for row in rows] == ["acme test account"]
    assert rows[0]["host"] == SCOPE_HOST
    assert "cookies" not in rows[0] and "headers" not in rows[0]

    removed = client.delete("/api/sessions/acme test account", headers=auth)
    assert removed.status_code == 200
    assert client.get("/api/sessions", headers=auth).get_json()["result"]["sessions"] == []


def test_saving_without_a_key_says_so_at_the_point_of_saving(client, auth, monkeypatch):
    monkeypatch.delenv("ARSENAL_SESSION_KEY", raising=False)
    from conftest import PROGRAM, SCOPE_HOST

    response = client.post("/api/sessions", json={
        "label": "acme test account", "program": PROGRAM, "host": SCOPE_HOST,
        "cookies": {"session": "abc"}, "account_owned": True,
        "verified": {"authenticated": True, "url": "https://in-scope.test/account", "status": 200},
    }, headers=auth)
    assert response.status_code == 503
    error = response.get_json()["error"]
    assert error["code"] == "session_unavailable"
    assert "ARSENAL_SESSION_KEY" in error["message"]
    assert error["detail"]["reason"] == "no_session_key"


def test_a_session_without_an_owned_account_is_refused_at_saving(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from conftest import PROGRAM, SCOPE_HOST

    response = client.post("/api/sessions", json={
        "label": "someone else", "program": PROGRAM, "host": SCOPE_HOST,
        "cookies": {"session": "abc"}, "account_owned": False,
    }, headers=auth)
    assert response.status_code == 400
    assert "account the user owns" in response.get_json()["error"]["message"]


def test_the_session_box_went_with_the_console_and_the_routes_still_refuse(client):
    """The box was on the door's console. The console is off the door; the routes behind it
    are still there and still refuse a caller with no key."""
    from pathlib import Path

    page = (Path(__file__).resolve().parents[1] / "templates" / "index.html").read_text(
        encoding="utf-8")
    assert 'id="sessionLabel"' not in page
    assert 'id="sessionCookies"' not in page
    assert '"/api/sessions"' not in page
    assert client.get("/api/sessions").status_code in (401, 403)
    assert client.post("/api/sessions", json={}).status_code in (401, 403)


# ------------------------------------------- the claim matches the behaviour
def _declared_tools():
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    doc = json.loads((root / "data" / "tools.json").read_text(encoding="utf-8"))
    tools = doc.get("tools") if isinstance(doc, dict) else doc
    return root, [tool for tool in tools if tool.get("session_headers")]


def test_every_declared_tool_actually_reads_the_session():
    """A manifest claim with no read behind it is a lie the run would repeat.

    This is the guard that keeps the list honest: declare a tool, and its script
    has to read the variable, or this fails.
    """
    root, declared = _declared_tools()
    assert declared, "no tool declares session support"
    offenders = []
    for tool in declared:
        path = root / str(tool.get("file_path") or "")
        try:
            body = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            offenders.append("%s: script missing" % tool["id"])
            continue
        if "ARSENAL_SESSION_COOKIE" not in body and "ARSENAL_SESSION_HEADERS" not in body:
            offenders.append("%s: %s never reads the session" % (tool["id"], path.name))
    assert not offenders, offenders


def test_a_declared_tool_whose_script_ignores_the_session_is_not_used(tmp_path):
    """The runtime gate, not only the test: the claim alone never marks a run."""
    script = tmp_path / "tool.py"
    script.write_text("print('I make a request and ignore the environment')\n",
                      encoding="utf-8")
    tool = {"id": "pretender", "session_headers": True}
    assert sessions.tool_accepts(tool) is True          # the claim
    assert sessions.tool_accepts(tool, str(script)) is False   # the behaviour
    assert sessions.script_reads_session(str(script)) is False

    real = tmp_path / "real.py"
    real.write_text("import os\nCOOKIE = os.environ.get('ARSENAL_SESSION_COOKIE')\n",
                    encoding="utf-8")
    assert sessions.tool_accepts(tool, str(real)) is True


def test_the_helper_in_a_wired_tool_reads_the_session_from_the_environment(monkeypatch):
    """Each wired script carries the helper, and it returns what it was given."""
    import importlib.util
    import sys

    root, declared = _declared_tools()
    monkeypatch.setenv("ARSENAL_SESSION_COOKIE", "session=ZZTOPSECRET-abc; b=2")
    monkeypatch.setenv("ARSENAL_SESSION_HEADERS", "Authorization: Bearer ZZTOPSECRET-tok")
    checked = []
    for tool in declared:
        path = root / str(tool.get("file_path") or "")
        spec = importlib.util.spec_from_file_location("wired_%s" % tool["id"], path)
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except SystemExit:  # a script that exits on import still has the helper
            pass
        helper = getattr(module, "_session_headers", None)
        assert helper is not None, "%s has no _session_headers" % tool["id"]
        got = helper()
        assert got.get("Cookie") == "session=ZZTOPSECRET-abc; b=2", tool["id"]
        assert got.get("Authorization") == "Bearer ZZTOPSECRET-tok", tool["id"]
        checked.append(tool["id"])
    assert len(checked) == len(declared)


def test_the_headers_reach_the_wire_for_a_tool_that_declares_them():
    """End to end: the script sends the session header on the request it makes."""
    import subprocess
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from pathlib import Path

    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        root = Path(__file__).resolve().parents[1]
        script = root / "data" / "scripts" / "http_security_header_scanner.py"
        env = {"PATH": "/usr/bin:/bin", "ARSENAL_SESSION_COOKIE": "session=ZZTOPSECRET-wire",
               "ARSENAL_SESSION_HEADERS": "Authorization: Bearer ZZTOPSECRET-wire-token"}
        subprocess.run([sys.executable, str(script), "http://127.0.0.1:%d/" % port],
                       env=env, capture_output=True, timeout=60)
    finally:
        server.shutdown()
    assert seen, "the tool made no request"
    headers = {name.lower(): value for name, value in seen[0].items()}
    assert headers.get("cookie") == "session=ZZTOPSECRET-wire"
    assert headers.get("authorization") == "Bearer ZZTOPSECRET-wire-token"


# ------------------------------------- the label is not the secret
def test_a_label_that_shares_a_word_with_a_header_value_survives_redaction():
    """The recon agent's case: label "acme test account", header value "acme".

    The label is what identifies the session in the record and has to read back.
    The header value is material and is redacted everywhere else.
    """
    session = sessions.normalise({
        "label": "acme test account",
        "program": "acme-test",
        "host": "in-scope.test",
        "cookies": {"session": "ZZTOPSECRET-9f3c1d7a44b8-never-leak"},
        "headers": {"X-Tenant": "acme"},
        "account_owned": True,
        "verified": {"authenticated": True, "url": "https://in-scope.test/account", "status": 200},
    })
    secrets = sessions.secrets_of(session)
    keep = sessions.keep_fields(session)
    assert "acme test account" in keep

    sentence = ("Saved \"acme test account\" for acme-test on in-scope.test. "
                "The tenant header was acme and the cookie was "
                "ZZTOPSECRET-9f3c1d7a44b8-never-leak.")
    scrubbed = sessions.scrub(sentence, secrets, keep)
    assert '"acme test account"' in scrubbed          # the label reads back
    assert "for acme-test on in-scope.test" in scrubbed
    assert "tenant header was [redacted]" in scrubbed  # the value does not
    assert "ZZTOPSECRET" not in scrubbed


def test_the_same_case_through_a_whole_result():
    session = sessions.normalise({
        "label": "acme test account", "program": "acme-test", "host": "in-scope.test",
        "cookies": {}, "headers": {"X-Tenant": "acme"}, "account_owned": True,
        "verified": {"authenticated": True, "url": "https://in-scope.test/account", "status": 200},
    })
    result = {
        "session": {"label": "acme test account"},
        "stdout": "tenant acme on acme test account",
        "findings": [{"evidence": [{"excerpt": "X-Tenant: acme"}]}],
    }
    clean = sessions.scrub_document(result, sessions.secrets_of(session),
                                    sessions.keep_fields(session))
    assert clean["session"]["label"] == "acme test account"
    assert "tenant [redacted] on acme test account" == clean["stdout"]
    # the whole header line is material, so it goes; the label does not
    assert clean["findings"][0]["evidence"][0]["excerpt"] == "[redacted]"


def _save_one(client, auth, label="session key check"):
    from conftest import PROGRAM, SCOPE_HOST

    saved = client.post("/api/sessions", json={
        "label": label, "program": PROGRAM, "host": SCOPE_HOST,
        "cookies": {"session": "abc123"}, "account_owned": True,
        "verify": {"url": "https://in-scope.test/account"},
    }, headers=auth)
    assert saved.status_code == 200, saved.get_data(as_text=True)
    return label


def test_a_session_with_spaces_in_its_label_is_deleted_by_query(client, auth, monkeypatch):
    """The label as the page sends it now: a query parameter, not a path segment."""
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    _stub_proof(monkeypatch)
    label = _save_one(client, auth)
    removed = client.delete("/api/sessions", query_string={"label": label}, headers=auth)
    assert removed.status_code == 200, removed.get_data(as_text=True)
    assert removed.get_json()["result"]["label"] == label
    assert client.get("/api/sessions", headers=auth).get_json()["result"]["sessions"] == []


def test_a_percent_encoded_path_label_still_deletes(client, auth, monkeypatch):
    """A proxy that does not decode a path segment must not make a row undeletable."""
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    _stub_proof(monkeypatch)
    label = _save_one(client, auth)
    removed = client.delete("/api/sessions/session%20key%20check", headers=auth)
    assert removed.status_code == 200, removed.get_data(as_text=True)
    assert client.get("/api/sessions", headers=auth).get_json()["result"]["sessions"] == []


def test_deleting_without_a_label_says_what_is_missing(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    response = client.delete("/api/sessions", headers=auth)
    assert response.status_code == 400
    assert "label" in response.get_json()["error"]["message"]


def test_deleting_a_label_that_is_not_there_quotes_it(client, auth, monkeypatch):
    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    response = client.delete("/api/sessions", query_string={"label": "ghost session"}, headers=auth)
    assert response.status_code == 404
    body = response.get_json()["error"]
    assert "ghost session" in body["message"]
    assert body["detail"]["label"] == "ghost session"


def test_releasing_a_lease_without_a_sealed_session_is_refused(tmp_path, monkeypatch):
    """The expensive mistake: signed in, lease released, nothing sealed."""
    from engine import sessions

    store = sessions.SessionStore(store=_MemoryStore(), key=b"0" * 32)
    with pytest.raises(sessions.SessionRefused) as refused:
        sessions.require_sealed(store, "agoda-test", program="agoda", host="agoda.com")
    assert "before releasing the browser lease" in str(refused.value)


def test_a_sealed_session_satisfies_the_guard():
    from engine import sessions

    store = sessions.SessionStore(store=_MemoryStore(), key=b"0" * 32)
    store.save({"label": "agoda-test", "program": "agoda", "host": "agoda.com",
                "cookies": {"agoda.user.03": "UserId=1"}, "headers": {},
                "account_owned": True,
                "verified": {"authenticated": True, "url": "https://in-scope.test/account", "status": 200}})
    row = sessions.require_sealed(store, "agoda-test", program="agoda", host="agoda.com")
    assert row["label"] == "agoda-test"


def test_the_guard_refuses_a_session_for_another_program():
    from engine import sessions

    store = sessions.SessionStore(store=_MemoryStore(), key=b"0" * 32)
    store.save({"label": "agoda-test", "program": "agoda", "host": "agoda.com",
                "cookies": {"a": "b"}, "headers": {}, "account_owned": True,
                "verified": {"authenticated": True, "url": "https://in-scope.test/account", "status": 200}})
    with pytest.raises(sessions.SessionRefused):
        sessions.require_sealed(store, "agoda-test", program="robinhood")


class _MemoryStore:
    def __init__(self):
        self.doc = {}

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = doc


def test_a_session_without_verification_is_refused_at_saving():
    """Cookies coming back is not proof: a site hands them to an anonymous visitor."""
    store = _store()
    with pytest.raises(sessions.SessionError) as refused:
        store.save(_payload(verified=None))
    assert "proved it is authenticated" in str(refused.value)


def test_a_verification_must_name_the_url_that_proved_it():
    store = _store()
    with pytest.raises(sessions.SessionError) as refused:
        store.save(_payload(verified={"authenticated": True}))
    assert "name the URL" in str(refused.value)


def test_the_guard_refuses_a_row_stored_before_verification_existed():
    """An older row, or one written around the gate, is still refused at use."""
    store = _store()
    store.save(_payload())
    doc = store.store.doc
    doc["sessions"]["acme test account"].pop("verified", None)
    store.store.save_doc(doc)
    with pytest.raises(sessions.SessionRefused) as refused:
        sessions.require_sealed(store, "acme test account", program="acme-test",
                                host="in-scope.test")
    assert "unverified" in str(refused.value)


def test_a_second_key_cannot_run_with_another_callers_session(profile, client, tmp_path,
                                                             monkeypatch):
    """A run that names another caller's session runs on that caller's account.

    `_attach_session` opened the session by label alone, so the cookies and headers
    a sign-in was sealed from went to whoever knew the label, the program and the
    host - all three public. What the victim's account does then is recorded as the
    attacker's run.
    """
    import json as _json

    monkeypatch.setenv("ARSENAL_SESSION_KEY", KEY)
    from app import app, runner
    from engine import sessions
    from engine.keys import KeyStore, hash_key
    from conftest import PROGRAM, SCOPE_HOST

    key_a = "key-a-0123456789abcdefghijklmn"
    key_b = "key-b-0123456789abcdefghijklmn"
    store_path = tmp_path / "two_keys.json"
    store_path.write_text(_json.dumps({"version": 1, "keys": [
        {"label": "caller-a", "sha256": hash_key(key_a),
         "created_at": "2026-12-22T08:00:00.000Z", "revoked": False},
        {"label": "caller-b", "sha256": hash_key(key_b),
         "created_at": "2026-12-22T08:00:00.000Z", "revoked": False},
    ]}), encoding="utf-8")
    app.config["ARSENAL_KEY_STORE"] = KeyStore(str(store_path))

    sessions.SessionStore().save(_payload(program=PROGRAM, host=SCOPE_HOST),
                                 owner={"id": "key:caller-a", "label": "caller-a"})

    ran = []

    def fake_run(script_path, args=None, **kwargs):
        ran.append(args)
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": _json.dumps({"findings": []})}

    monkeypatch.setattr(runner, "run_tool", fake_run)

    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"allow_attested": True, "args": [SCOPE_HOST],
                                 "program": PROGRAM, "session": "acme test account"},
                           headers={"X-Arsenal-Key": key_b})
    assert response.status_code == 403, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "session_refused"
    assert not ran, "the scan ran on another caller's session"

    # The row is untouched, and its owner still opens it.
    mine = sessions.SessionStore().open("acme test account",
                                       owner={"id": "key:caller-a", "label": "caller-a"})
    assert mine["cookies"]["session"] == "ZZTOPSECRET-9f3c1d7a44b8-never-leak"
