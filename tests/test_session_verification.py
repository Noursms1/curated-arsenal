"""Controls for the session proof: the page has to tell the account apart from a visitor.

The failure this guards is the one the store's own docstring names - cookies coming
back is not proof, a site hands cookies to an anonymous visitor - so a page that
answers the same to both is refused rather than recorded as authentication.
"""

import http.server
import json
import threading

import pytest

from engine import sessions

PAYLOAD = {
    "label": "owned host check",
    "program": "self-owned",
    "host": "127.0.0.1",
    "headers": {"X-Test-Auth": "yes"},
    "account_owned": True,
}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - the base class names it
        if self.path == "/private":
            if self.headers.get("X-Test-Auth") == "yes":
                self._answer(200, "signed in as nour")
            else:
                self._answer(401, "login required")
        elif self.path == "/public":
            self._answer(200, "signed in as nour")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/public")
            self.end_headers()
        else:
            self._answer(404, "not found")

    def _answer(self, status, body):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):  # keep the test output clean
        return


@pytest.fixture(scope="module")
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()


def _url(port, path):
    return "http://127.0.0.1:%d%s" % (port, path)


def test_a_page_that_refuses_a_visitor_proves_the_account(server):
    proof = sessions.prove_material(PAYLOAD, {"url": _url(server, "/private"), "marker": "signed in as"})
    assert proof["authenticated"] is True
    assert proof["status"] == 200
    assert proof["anonymous_status"] == 401
    assert proof["url"] == _url(server, "/private")


def test_a_page_that_answers_a_visitor_the_same_way_proves_nothing(server):
    with pytest.raises(sessions.SessionError) as refused:
        sessions.prove_material(PAYLOAD, {"url": _url(server, "/public"), "marker": "signed in as"})
    assert refused.value.code == "unverified_session"
    assert "anonymous" in refused.value.message


def test_a_page_with_no_marker_must_still_refuse_a_visitor(server):
    with pytest.raises(sessions.SessionError):
        sessions.prove_material(PAYLOAD, {"url": _url(server, "/public")})


def test_a_redirect_is_not_an_answer(server):
    with pytest.raises(sessions.SessionError) as refused:
        sessions.prove_material(PAYLOAD, {"url": _url(server, "/redirect")})
    assert "redirect" in refused.value.message.lower()


def test_the_proof_may_not_reach_another_host(server):
    payload = dict(PAYLOAD, host="example.test")
    with pytest.raises(sessions.SessionError) as refused:
        sessions.prove_material(payload, {"url": _url(server, "/private")})
    assert "host this session belongs to" in refused.value.message


def test_a_caller_asserting_its_own_authentication_stores_nothing(server):
    asserted = dict(PAYLOAD, verified={"authenticated": True, "url": _url(server, "/private"), "status": 200})
    with pytest.raises(sessions.SessionError) as refused:
        sessions.prove_material(asserted, None)
    assert refused.value.code == "unverified_session"


def test_the_saved_session_carries_the_observed_proof(server, tmp_path):
    store = sessions.SessionStore.__new__(sessions.SessionStore)
    store.key = b"k" * 32
    store.store = _MemoryStore()
    proof = sessions.prove_material(PAYLOAD, {"url": _url(server, "/private"), "marker": "signed in as"})
    saved = store.save(PAYLOAD, verified=proof)
    assert saved["verified"]["anonymous_status"] == 401
    assert saved["verified"]["url"] == _url(server, "/private")
    assert "cookies" not in saved and "headers" not in saved


class _MemoryStore:
    def __init__(self):
        self.doc = {"version": sessions.DOC_VERSION, "sessions": {}}

    def load_doc(self):
        return json.loads(json.dumps(self.doc))

    def save_doc(self, doc):
        self.doc = doc


def test_a_session_is_matched_to_a_run_that_names_a_url():
    """A tool takes a URL; the session holds a host. The two have to meet."""
    session = {"label": "owned host check", "program": "self-owned",
               "host": "pct-nsm.vercel.app", "account_owned": True,
               "cookies": {"a": "b"}, "headers": {}}
    verdict = sessions.check_use(session, program="self-owned",
                                 host="https://pct-nsm.vercel.app/api/whoami", policy=None)
    assert verdict["host"] == "pct-nsm.vercel.app"
    with pytest.raises(sessions.SessionRefused) as refused:
        sessions.check_use(session, program="self-owned", host="https://other.test/", policy=None)
    assert refused.value.reason == "host_mismatch"
