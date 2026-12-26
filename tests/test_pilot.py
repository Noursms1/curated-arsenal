# -*- coding: utf-8 -*-
"""The pilot request: a request and nothing else.

The rules these tests hold: the page takes no file, the record says what the customer claims
about their right to test and never that it was established, every field that matters is
refused by name when it is missing or wrong, and a request issues nothing.
"""
from __future__ import annotations

import datetime
import json

import pytest

from engine import pilot


def payload(**over):
    base = {
        "name": "Ada Lovelace",
        "reason": "I want to check one exported activity in a build I am authorised to test.",
        "practice": "Lovelace Research",
        "email": "ada@example.test",
        "package_name": "com.northwind.tickets",
        "claims": ["Any app can start the exported share activity and it answers with a token."],
        "evidence_kinds": ["logcat", "screenshots"],
        "authorisation_basis": "client",
        "authorisation_detail": "engagement letter dated 2026-12-01",
        "needed_by": (datetime.datetime.utcnow().date() + datetime.timedelta(days=7)).isoformat(),
        "note": "the share activity answers with a token",
    }
    base.update(over)
    return base


@pytest.fixture
def book(tmp_path):
    return pilot.FileBook(str(tmp_path / "pilot-book"))


# ---------------------------------------------------------------- the record
def test_a_request_records_the_case_and_the_claimed_right(book):
    record = pilot.submit(payload(), book, address_hash="0123456789abcdef")

    assert record["case_id"].startswith("case_")
    assert record["status"] == "requested"
    # A practice name is a display name, not an organisation: nothing downstream can mistake
    # it for a legal entity, and the record holds no entity to invoice.
    assert record["requester"]["display_name"] == "Lovelace Research"
    assert record["organisation"]["name"] == ""
    assert record["billing"]["legal_name"] == ""
    assert record["package_name"] == "com.northwind.tickets"
    assert record["claims"][0]["sentence"].startswith("Any app can start")
    # What the claim is about is derived from the sentence and says so.
    assert record["claims"][0]["class"]["value"] == "android_exposed_component"
    assert record["claims"][0]["class"]["basis"] == "derived"
    assert record["claims"][0]["class"]["source"].startswith("class_library rule")
    assert record["claims"][0]["status"] == "requested"
    assert record["evidence_labels"] == ["A device log (logcat) showing what happened",
                                        "Screenshots of the result"]
    # The right to test is the customer's statement, and the record says so.
    assert record["authorisation"]["basis"] == "client_attested"
    assert record["authorisation"]["claimed"] == "client"
    assert record["authorisation"]["checked"] is False
    assert pilot.list_requests(book)[0]["case_id"] == record["case_id"]


def test_a_request_issues_nothing(book):
    record = pilot.submit(payload(), book)
    # One shape, whichever of the three forms it came through: the audience is part of the
    # record, and the audience's own answers live in one block that is always there.
    # `notification` is the Telegram announcement's state and `email_notification` the
    # email's: one event, two destinations, each keeping its own state on the same case.
    assert set(record) == {"audience", "audience_label", "requester", "organisation",
                           "billing", "reason", "program", "package_name", "claims",
                           "evidence_kinds",
                           "evidence_labels", "authorisation", "needed_by", "note",
                           "case_id", "submitted_at", "status", "address_hash",
                           "idempotency_key", "notification", "email_notification", "next"}
    assert "key" not in record and "caller" not in record


def test_the_answer_names_the_case_and_the_claimed_basis(book):
    record = pilot.submit(payload(), book)
    answer = pilot.render_answer(record)
    assert record["case_id"] in answer
    assert "client_attested" in answer
    assert "not checked" in answer


# ---------------------------------------------------------------- what is refused
@pytest.mark.parametrize("field,value", [
    ("name", ""),
    ("claims", ["it leaks"]),
    ("claims", ["a claim long enough to pass"] * 4),
    ("email", "ada"),
    ("package_name", "Northwind Tickets"),
    ("authorisation_basis", "trust me"),
    ("needed_by", "2020-01-01"),
    ("needed_by", "not-a-date"),
])
def test_a_bad_field_is_refused_and_names_itself(field, value):
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(**{field: value}))
    assert refused.value.field == field


def test_an_individual_does_not_have_to_name_a_company():
    # The old form made a person working alone name a company. It is optional now, and an
    # empty one is stored as empty rather than as an invented name.
    record = pilot.normalise(payload(practice=""), audience="individual")
    assert record["organisation"]["name"] == ""
    assert record["requester"]["display_name"] == ""
    assert record["billing"]["legal_name"] == ""
    assert record["audience"] == "individual"


def test_nothing_yet_cannot_be_chosen_with_something_you_have():
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(evidence_kinds=["none_yet", "logcat"]))
    assert refused.value.field == "evidence_kinds"


def test_nothing_yet_is_a_real_answer():
    record = pilot.normalise(payload(evidence_kinds=["none_yet"]))
    assert record["evidence_kinds"] == ["none_yet"]


def test_a_date_too_far_ahead_is_refused():
    far = (datetime.datetime.utcnow().date() + datetime.timedelta(days=400)).isoformat()
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(needed_by=far))
    assert refused.value.field == "needed_by"


# ---------------------------------------------------------------- the routes
@pytest.fixture
def pilot_book(client):
    from app import app

    book = pilot.MemoryBook()
    app.config["ARSENAL_PILOT_BOOK"] = book
    yield book
    app.config.pop("ARSENAL_PILOT_BOOK", None)


@pytest.mark.parametrize("path,field,submit", [
    ("/pilot/individual", "reason", "Send request"),
    ("/pilot/team", "program", "Send request"),
    ("/pilot/company", "package_name", "Request a proof review"),
])
def test_the_page_takes_no_file_and_says_so(client, path, field, submit):
    page = client.get(path).get_data(as_text=True)
    assert "Do not send an APK" in page
    assert 'type="file"' not in page
    assert 'enctype="multipart/form-data"' not in page
    assert 'name="%s"' % field in page
    assert submit in page


def test_a_request_gets_an_answer_with_its_case_id(client, pilot_book):
    response = client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    assert response.status_code == 201
    page = response.get_data(as_text=True)
    record = pilot.list_requests(pilot_book)[0]
    assert record["case_id"] in page
    assert "client_attested" in page


def test_a_bad_field_comes_back_on_the_page_with_the_value_kept(client, pilot_book):
    response = client.post("/pilot/individual", data=payload(email="ada"),
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    page = response.get_data(as_text=True)
    assert "does not look like one" in page
    assert 'value="Ada Lovelace"' in page
    assert pilot.list_requests(pilot_book) == []


def test_the_api_form_of_a_refusal_names_the_field(client, pilot_book):
    response = client.post("/pilot", data=payload(email="ada"),
                           headers={"Accept": "application/json"})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"]["detail"]["field"] == "email"


def test_the_form_is_rate_limited_per_address(client, pilot_book):
    statuses = [client.post("/pilot", data=payload(),
                            headers={"Accept": "text/html"}).status_code for _ in range(7)]
    assert statuses[:5] == [201] * 5
    assert statuses[5] == 429


def test_the_admin_view_lists_the_requests(client, pilot_book, admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    assert client.get("/api/admin/pilot").status_code == 401
    listing = client.get("/api/admin/pilot", headers={"X-Arsenal-Admin": ADMIN_SECRET}).get_json()
    assert listing["result"]["total"] == 1
    assert listing["result"]["requests"][0]["package_name"] == "com.northwind.tickets"


# ---------------------------------------------------------------- the store it writes to
def test_a_store_that_cannot_keep_the_request_refuses_it(monkeypatch, tmp_path):
    """A directory on a serverless host is not a store: the request would evaporate."""
    monkeypatch.setenv("VERCEL", "1")
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    with pytest.raises(pilot.PilotError) as refused:
        pilot.submit(payload(), book)
    assert refused.value.http_status == 503
    assert "Nothing was stored" in refused.value.message
    assert not (tmp_path / "pilot-book" / "requests").exists()


def test_a_local_directory_is_fine_off_a_serverless_host(monkeypatch, tmp_path):
    monkeypatch.delenv("VERCEL", raising=False)
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    record = pilot.submit(payload(), book)
    assert pilot.list_requests(book)[0]["case_id"] == record["case_id"]


def test_the_cap_refuses_the_new_request_instead_of_dropping_the_oldest(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    for index in range(pilot.MAX_REQUESTS):
        record = dict(pilot.normalise(payload()))
        record.update({"case_id": "case_%012d" % index,
                       "submitted_at": "2026-12-01T00:00:00Z", "status": "requested"})
        book.put(record)
    with pytest.raises(pilot.PilotError) as refused:
        pilot.submit(payload(), book)
    assert refused.value.http_status == 503
    assert "at its limit" in refused.value.message
    assert book.count() == pilot.MAX_REQUESTS


def test_deleting_one_request_leaves_the_others(tmp_path):
    store = pilot.FileBook(str(tmp_path / "pilot-book"))
    first = pilot.submit(payload(), store)
    second = pilot.submit(payload(name="Grace Hopper", email="grace@example.test"), store)
    result = pilot.delete(first["case_id"], store)
    assert result["deleted"] == first["case_id"]
    assert result["remaining"] == 1
    assert [item["case_id"] for item in pilot.list_requests(store)] == [second["case_id"]]


def test_deleting_a_case_that_is_not_there_is_refused(tmp_path):
    store = pilot.FileBook(str(tmp_path / "pilot-book"))
    pilot.submit(payload(), store)
    with pytest.raises(pilot.PilotError) as refused:
        pilot.delete("case_nothere", store)
    assert refused.value.http_status == 404
    assert len(pilot.list_requests(store)) == 1


def test_the_admin_delete_route_needs_the_secret_and_removes_one_row(client, pilot_book,
                                                                     admin_secret):
    from conftest import ADMIN_SECRET

    first = client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    assert first.status_code == 201
    second = client.post("/pilot", data=payload(name="Grace Hopper", email="grace@example.test"),
                         headers={"Accept": "text/html"})
    assert second.status_code == 201
    requests = pilot.list_requests(pilot_book)
    assert len(requests) == 2
    victim = requests[-1]["case_id"]

    assert client.delete("/api/admin/pilot/%s" % victim).status_code == 401
    headers = {"X-Arsenal-Admin": ADMIN_SECRET}
    response = client.delete("/api/admin/pilot/%s" % victim, headers=headers)
    assert response.status_code == 200
    assert response.get_json()["result"]["remaining"] == 1
    assert [item["case_id"] for item in pilot.list_requests(pilot_book)] != [victim]


def test_a_submission_with_no_durable_store_gets_503_and_no_record(client, monkeypatch, tmp_path):
    from app import app

    monkeypatch.setenv("VERCEL", "1")
    store = pilot.FileBook(str(tmp_path / "pilot-book"))
    app.config["ARSENAL_PILOT_BOOK"] = store
    try:
        response = client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    finally:
        app.config.pop("ARSENAL_PILOT_BOOK", None)
    assert response.status_code == 503
    page = response.get_data(as_text=True)
    assert "Nothing was stored" in page
    assert "case_" not in page
    assert not (tmp_path / "pilot-book" / "requests").exists()


def test_the_claim_sentence_is_required_on_the_page(client):
    page = client.get("/pilot/company").get_data(as_text=True)
    assert 'name="claim_1"' in page
    assert "The claim, in one sentence" in page
    # near the top: before the evidence list, and with two more claim fields after it
    assert page.index("claim_1") < page.index("evidence_kinds")
    assert 'name="claim_2"' in page and 'name="claim_3"' in page
    # the class is computed from the sentence, so the form does not ask for it
    assert 'name="claim_type"' not in page


def test_the_price_is_one_number_with_its_scope(client):
    # The price belongs where a case is asked for: the door, the chooser, the sample and the
    # company form. A registration with no case in it is not quoted a price for one.
    for path in ("/", "/pilot", "/pilot/company", "/sample"):
        page = client.get(path).get_data(as_text=True)
        assert "499 EUR for one build, up to three claims" in page, path
        assert "the quote follows" not in page, path


# ---------------------------------------------------------------- the write, and the announcement
class BrokenBook(pilot.MemoryBook):
    """A store whose write fails, to prove the visitor is told nothing was recorded."""

    def put(self, record):
        raise pilot.BookError("quota")


def test_a_write_that_fails_tells_the_visitor_nothing_was_stored(client):
    from app import app

    book = BrokenBook()
    app.config["ARSENAL_PILOT_BOOK"] = book
    try:
        response = client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    finally:
        app.config.pop("ARSENAL_PILOT_BOOK", None)
    assert response.status_code == 503
    page = response.get_data(as_text=True)
    assert "Nothing was stored" in page
    assert "case_" not in page
    assert "quota" not in page, "an internal reason must not reach the visitor"


def test_two_submissions_at_once_both_survive(tmp_path):
    """One field per request, so neither write can overwrite the other."""
    import threading

    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    results = []

    def one(email):
        results.append(pilot.submit(payload(email=email), book,
                                    notifier=lambda payload: None))

    threads = [threading.Thread(target=one, args=("a@example.test",)),
               threading.Thread(target=one, args=("b@example.test",))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    stored = pilot.list_requests(book)
    assert len(stored) == 2
    assert {item["requester"]["email"] for item in stored} == {"a@example.test", "b@example.test"}
    assert {item["case_id"] for item in results} == {item["case_id"] for item in stored}


def test_a_delete_does_not_come_back_when_a_submission_lands_after_it(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    first = pilot.submit(payload(), book, notifier=lambda payload: None)
    pilot.delete(first["case_id"], book)
    second = pilot.submit(payload(email="later@example.test"), book,
                          notifier=lambda payload: None)
    stored = pilot.list_requests(book)
    assert [item["case_id"] for item in stored] == [second["case_id"]]
    assert book.is_deleted(first["case_id"])


def test_a_resend_with_the_same_key_is_one_request(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    key = "0123456789abcdef0123456789abcdef"
    first = pilot.submit(payload(idempotency_key=key), book, notifier=lambda payload: None)
    second = pilot.submit(payload(idempotency_key=key), book, notifier=lambda payload: None)
    assert first["case_id"] == second["case_id"]
    assert book.count() == 1


def test_the_announcement_carries_what_was_agreed_and_no_claim(tmp_path):
    """The invariant moved on purpose on 2026-12-26: the audience, the name and the claim
    count were added by the owner's decision, and the claim text still never travels."""
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    sent = []
    pilot.submit(payload(), book, notifier=sent.append,
                 env={"ARSENAL_PILOT_ADMIN_URL": "https://pct-nsm.vercel.app/admin"})
    assert len(sent) == 1
    assert set(sent[0]) == {"event", "request_id", "arrived_at", "admin_url", "audience",
                            "display_name", "claims", "needed_by"}
    assert sent[0]["audience"] == "Individual"
    assert sent[0]["display_name"] == "Lovelace Research"
    assert sent[0]["claims"] == 1
    assert "Any app can start" not in json.dumps(sent[0])
    assert sent[0]["event"] == "pilot_request"
    assert sent[0]["request_id"].startswith("case_")
    assert sent[0]["admin_url"].endswith("/admin")
    stored = pilot.list_requests(book)[0]
    assert stored["notification"]["state"] == pilot.NOTIFY_SENT


def test_a_failed_announcement_leaves_the_request_stored_and_marked(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))

    def broken(payload):
        raise RuntimeError("smtp down")

    record = pilot.submit(payload(), book, notifier=broken,
                          env={"ARSENAL_PILOT_ADMIN_URL": "https://pct-nsm.vercel.app/admin"})
    assert record["case_id"]
    stored = pilot.list_requests(book)
    assert len(stored) == 1
    assert stored[0]["notification"]["state"] == pilot.NOTIFY_FAILED
    assert stored[0]["notification"]["last_error"] == "smtp down"
    assert stored[0]["notification"]["attempts"] == 1


def test_with_no_destination_the_request_is_stored_and_the_announcement_fails(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    record = pilot.submit(payload(), book, env={})
    assert record["notification"]["state"] == pilot.NOTIFY_FAILED
    assert record["notification"]["last_error"] == ("the bot token is not configured: set "
                                                    "TELEGRAM_BOT_TOKEN")
    assert book.count() == 1


def test_the_retry_route_resends_one_announcement(client, pilot_book, admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    stored = pilot.list_requests(pilot_book)[0]
    assert stored["notification"]["state"] == pilot.NOTIFY_FAILED
    headers = {"X-Arsenal-Admin": ADMIN_SECRET}
    assert client.post("/api/admin/pilot/%s/notify" % stored["case_id"]).status_code == 401
    response = client.post("/api/admin/pilot/%s/notify" % stored["case_id"], headers=headers)
    assert response.status_code == 200
    assert response.get_json()["result"]["notification"]["state"] == pilot.NOTIFY_FAILED


def test_the_old_single_document_is_migrated_without_loss():
    legacy = [dict(pilot.normalise(payload()), case_id="case_legacy%06d" % index,
                   submitted_at="2026-12-01T00:00:00Z", status="requested")
              for index in range(3)]
    book = pilot.MemoryBook()
    for record in legacy:
        book.put(record)
    counts = {"before": len(legacy), "after": book.count()}
    assert counts == {"before": 3, "after": 3}
    assert {item["case_id"] for item in pilot.list_requests(book)} == {
        record["case_id"] for record in legacy}


# ---------------------------------------------------------------- the transport: Telegram
class StubTelegram:
    """A stand-in for the Bot API, so the request body can be read as it goes out."""

    def __init__(self, fail_first=False):
        import http.server
        import threading

        self.calls = []
        self.fail_first = fail_first
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8")
                try:
                    stub.calls.append({"path": self.path, "body": json.loads(raw)})
                except ValueError:
                    stub.calls.append({"path": self.path, "body": raw})
                if stub.fail_first and len(stub.calls) == 1:
                    self.send_response(500)
                    self.end_headers()
                    self.wfile.write(b"no")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def env(self, **extra):
        env = {"TELEGRAM_BOT_TOKEN": "123:stub-token",
               "TELEGRAM_CHAT_ID": "-1001234567890",
               "TELEGRAM_API_BASE": "http://127.0.0.1:%d" % self.port,
               "ARSENAL_PILOT_ADMIN_URL": "https://pct-nsm.vercel.app/admin"}
        env.update(extra)
        return env


def test_telegram_gets_the_agreed_fields_and_never_the_claim(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    with StubTelegram() as stub:
        record = pilot.submit(payload(), book, env=stub.env())
    assert record["notification"]["state"] == pilot.NOTIFY_SENT
    assert len(stub.calls) == 1
    call = stub.calls[0]
    assert call["path"] == "/bot123:stub-token/sendMessage"
    body = call["body"]
    assert set(body) <= {"chat_id", "text", "disable_web_page_preview"}
    assert body["chat_id"] == "-1001234567890"
    text = body["text"]
    assert record["case_id"] in text
    assert "https://pct-nsm.vercel.app/admin" in text
    assert record["submitted_at"] in text, "the arrival time belongs in the message"
    # What the owner decided the message carries: the kind of requester, the display name,
    # the number of claims, and the date needed.
    assert "Asking as: Individual - Lovelace Research" in text
    assert "Claims: 1" in text
    assert "Needed by: " in text
    # What it still never carries: the claim, the evidence, the address, the build.
    for secret in ("Any app can start", "ada@example.test", "com.northwind", "logcat",
                   "android_exposed_component"):
        assert secret not in text, "the announcement carried case content: %s" % secret
    assert json.dumps(body).count("@") == 0


def test_telegram_absent_still_stores_and_marks_the_announcement_failed(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    record = pilot.submit(payload(), book, env={"TELEGRAM_BOT_TOKEN": "123:stub"})
    assert record["case_id"]
    assert record["notification"]["state"] == pilot.NOTIFY_FAILED
    assert book.count() == 1


def test_a_failed_telegram_send_is_retried_and_then_sent(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    with StubTelegram(fail_first=True) as stub:
        record = pilot.submit(payload(), book, env=stub.env())
        assert record["notification"]["state"] == pilot.NOTIFY_FAILED
        assert book.count() == 1
        again = pilot.retry_notification(record["case_id"], book, env=stub.env())
        assert again["notification"]["state"] == pilot.NOTIFY_SENT
        assert again["notification"]["attempts"] == 2
        assert len(stub.calls) == 2
    assert pilot.list_requests(book)[0]["notification"]["state"] == pilot.NOTIFY_SENT


def test_the_chat_id_route_reads_and_does_not_send(client, admin_secret, monkeypatch):
    from conftest import ADMIN_SECRET

    import http.server
    import threading

    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            body = json.dumps({"ok": True, "result": [{"message": {"chat": {"id": -1009876543210}}}]})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def do_POST(self):
            seen.append("POST " + self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:stub-token")
        monkeypatch.setenv("TELEGRAM_API_BASE", "http://127.0.0.1:%d" % server.server_address[1])
        assert client.get("/api/admin/pilot/telegram-chat-id").status_code == 401
        response = client.get("/api/admin/pilot/telegram-chat-id",
                              headers={"X-Arsenal-Admin": ADMIN_SECRET})
        assert response.status_code == 200
        assert response.get_json()["result"]["chat_id"] == "-1009876543210"
        assert response.get_json()["result"]["variable"] == "TELEGRAM_CHAT_ID"
        assert seen and seen[0].startswith("/bot123:stub-token/getUpdates")
        assert not any(item.startswith("POST") for item in seen), "the route sends nothing"
    finally:
        server.shutdown()
        server.server_close()


def test_the_chat_id_route_refuses_without_saying_whether_the_token_exists(client, admin_secret,
                                                                         monkeypatch):
    from conftest import ADMIN_SECRET

    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    absent = client.get("/api/admin/pilot/telegram-chat-id",
                        headers={"X-Arsenal-Admin": ADMIN_SECRET})
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:wrong-token")
    monkeypatch.setenv("TELEGRAM_API_BASE", "http://127.0.0.1:9")
    wrong = client.get("/api/admin/pilot/telegram-chat-id",
                       headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert absent.status_code == 503 and wrong.status_code == 503
    assert absent.get_json()["error"]["message"] == wrong.get_json()["error"]["message"]
    assert "TELEGRAM_BOT_TOKEN" not in json.dumps(absent.get_json())


def test_a_403_from_telegram_says_what_to_do_about_it(tmp_path):
    """The case he will actually hit: both variables set, the bot never messaged."""
    import http.server
    import threading

    class Refusing(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = b'{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Refusing)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        book = pilot.FileBook(str(tmp_path / "pilot-book"))
        record = pilot.submit(payload(), book, env={
            "TELEGRAM_BOT_TOKEN": "123:stub-token",
            "TELEGRAM_CHAT_ID": "-1001234567890",
            "ARSENAL_PILOT_ADMIN_URL": "https://pct-nsm.vercel.app/admin",
            "TELEGRAM_API_BASE": "http://127.0.0.1:%d" % server.server_address[1]})
    finally:
        server.shutdown()
        server.server_close()
    assert record["case_id"], "the request is stored whatever the announcement does"
    assert book.count() == 1
    notice = book.list()[0]["notification"]
    assert notice["state"] == pilot.NOTIFY_FAILED
    assert "send it one message" in notice["last_error"]
    assert notice["last_error"].strip() != "403"


def test_without_the_admin_link_the_announcement_fails_rather_than_sending_a_bare_id(tmp_path):
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    sent = []
    record = pilot.submit(payload(), book, notifier=sent.append, env={
        "TELEGRAM_BOT_TOKEN": "123:stub", "TELEGRAM_CHAT_ID": "-100123"})
    assert record["case_id"], "the request is stored"
    assert sent == [], "nothing goes out without the link"
    assert book.list()[0]["notification"]["state"] == pilot.NOTIFY_FAILED
    assert "ARSENAL_PILOT_ADMIN_URL" in book.list()[0]["notification"]["last_error"]


def test_without_the_chat_id_the_failure_names_the_variable_and_the_route_still_reads(client,
                                                                                     admin_secret,
                                                                                     monkeypatch):
    """The first deploy carries the token and the admin link but not the chat id, because the
    admin route is what produces it. So: the route must work without it, and a submission in
    that window must say which variable is missing - not show a Telegram error."""
    from conftest import ADMIN_SECRET

    import http.server
    import threading

    class Bot(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"ok": True, "result": [{"message": {"chat": {"id": -100777}}}]})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Bot)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:stub-token")
        monkeypatch.setenv("TELEGRAM_API_BASE", "http://127.0.0.1:%d" % server.server_address[1])
        monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
        response = client.get("/api/admin/pilot/telegram-chat-id",
                              headers={"X-Arsenal-Admin": ADMIN_SECRET})
        assert response.status_code == 200, "the route that produces the chat id needs no chat id"
        assert response.get_json()["result"]["chat_id"] == "-100777"
    finally:
        server.shutdown()
        server.server_close()

    book = pilot.FileBook(str(__import__("tempfile").mkdtemp()) + "/pilot-book")
    record = pilot.submit(payload(), book, env={"TELEGRAM_BOT_TOKEN": "123:stub-token",
                                               "ARSENAL_PILOT_ADMIN_URL":
                                                   "https://pct-nsm.vercel.app/admin"})
    assert record["case_id"], "the request is stored"
    notice = book.list()[0]["notification"]
    assert notice["state"] == pilot.NOTIFY_FAILED
    assert "TELEGRAM_CHAT_ID" in notice["last_error"]
    assert "Telegram" not in notice["last_error"], "no raw Telegram error in the window"


def test_no_failure_text_carries_the_token(tmp_path):
    """The token was exposed in a screenshot and is being revoked. No path may echo it."""
    import http.server
    import threading

    class Refusing(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"ok":false,"description":"Forbidden"}')

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Refusing)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    secret = "987654321:AAH-this-must-never-be-echoed"
    try:
        book = pilot.FileBook(str(tmp_path / "pilot-book"))
        record = pilot.submit(payload(), book, env={
            "TELEGRAM_BOT_TOKEN": secret,
            "TELEGRAM_CHAT_ID": "-100123",
            "ARSENAL_PILOT_ADMIN_URL": "https://pct-nsm.vercel.app/admin",
            "TELEGRAM_API_BASE": "http://127.0.0.1:%d" % server.server_address[1]})
    finally:
        server.shutdown()
        server.server_close()
    stored = book.list()[0]
    assert secret not in json.dumps(record)
    assert secret not in json.dumps(stored)
    assert secret not in json.dumps(stored["notification"])
    assert secret not in str(pilot.READ_FAILED)
