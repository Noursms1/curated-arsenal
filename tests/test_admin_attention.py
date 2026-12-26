# -*- coding: utf-8 -*-
"""The admin page as one surface: what needs attention, and a decision that lands.

Three numbers at the top are the reason this page has a top: an access request waiting
for a decision, a pilot request whose announcement never went out, and an announcement
that failed. Each of them can sit unseen otherwise, and a request nobody hears about is
the failure these tests are against.

The other half is the decision: approving issues the key once, creates the caller in the
same action, and a rejection keeps the reason it was given.
"""
from __future__ import annotations

import datetime

import pytest

from conftest import ADMIN_SECRET
from engine import pilot

ADMIN_HEADERS = {"X-Arsenal-Admin": ADMIN_SECRET}
NOTIFY_ENV = {
    "TELEGRAM_BOT_TOKEN": "test-token",
    "TELEGRAM_CHAT_ID": "4242",
    "ARSENAL_PILOT_ADMIN_URL": "https://example.test/admin",
}


def pilot_payload(**over):
    base = {
        "name": "Pilot Applicant",
        "company": "Example Mobile",
        "reason": "I want to check one exported activity in a build I am authorised to test.",
        "email": "pilot-applicant@example.test",
        "package_name": "com.example.pilot",
        "claim_sentence": "Any app can start the exported share activity and it answers with a token.",
        "claim_type": "exported_component",
        "evidence_kinds": ["none_yet"],
        "authorisation_basis": "client",
        "needed_by": (datetime.datetime.utcnow().date() + datetime.timedelta(days=7)).isoformat(),
        "note": "",
    }
    base.update(over)
    return base


def access_body(**over):
    base = {
        "name": "Ada Lovelace",
        "email": "ada@example.test",
        "use_case": "Recon on domains I own.",
    }
    base.update(over)
    return base


@pytest.fixture
def pilot_book(client):
    """A pilot book the routes read, so a test can seed the store the page reports on."""
    from app import app

    book = pilot.MemoryBook()
    app.config["ARSENAL_PILOT_BOOK"] = book
    yield book
    app.config.pop("ARSENAL_PILOT_BOOK", None)


@pytest.fixture
def no_announcement_env(monkeypatch):
    """Nothing configured to receive an announcement: the state the live deployment is in."""
    for name in NOTIFY_ENV:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


@pytest.fixture
def announcement_env(monkeypatch):
    for name, value in NOTIFY_ENV.items():
        monkeypatch.setenv(name, value)
    return monkeypatch


# ---------------------------------------------------------------- the three numbers
def test_the_pilot_payload_counts_the_announcements_that_did_not_go_out(
        client, pilot_book, admin_secret, no_announcement_env):
    pilot.submit(pilot_payload(), pilot_book,
                 notifier=lambda payload: None, env=NOTIFY_ENV)
    pilot.submit(pilot_payload(email="second@example.test"), pilot_book, env={})

    payload = client.get("/api/admin/pilot", headers=ADMIN_HEADERS).get_json()["result"]

    assert payload["total"] == 2
    assert payload["announcements"] == {"sent": 1, "failed": 1, "pending": 0}


def test_the_pilot_payload_says_which_variable_stops_the_announcement(
        client, pilot_book, admin_secret, no_announcement_env):
    payload = client.get("/api/admin/pilot", headers=ADMIN_HEADERS).get_json()["result"]

    assert payload["notifier"]["configured"] is False
    assert set(payload["notifier"]["missing"]) == set(NOTIFY_ENV)


def test_a_configured_notifier_is_reported_as_configured(
        client, pilot_book, admin_secret, announcement_env):
    payload = client.get("/api/admin/pilot", headers=ADMIN_HEADERS).get_json()["result"]

    assert payload["notifier"]["configured"] is True
    assert payload["notifier"]["missing"] == []
    assert payload["notifier"]["chat_source"] == pilot.CHAT_FROM_ENV


def test_the_requests_payload_counts_what_is_waiting_for_a_decision(
        access_client, admin_secret):
    for index in range(2):
        access_client.post("/api/access/request", json=access_body(email="ada%d@example.test" % index))

    payload = access_client.get("/api/admin/requests", headers=ADMIN_HEADERS).get_json()["result"]

    assert payload["pending"] == 2
    assert payload["total"] == 2


# ---------------------------------------------------------------- the decision
def test_approving_creates_the_caller_and_shows_the_key_once(access_client, access, admin_secret):
    access_client.post("/api/access/request", json=access_body())
    request_id = access.list_requests()[0]["id"]

    response = access_client.post("/api/admin/requests/%s/approve" % request_id,
                                  json={"label": "ada-test", "plan": "free"},
                                  headers=ADMIN_HEADERS)
    assert response.status_code == 200
    result = response.get_json()["result"]

    assert result["key_shown_once"] is True
    assert result["caller"]["label"] == "ada-test"
    assert result["caller"]["status"] == "active"
    assert result["key"] and result["key"] not in result["caller"].values()

    # One decision, not approve here and create there: the caller exists now.
    labels = [row["label"] for row in access.list_callers()]
    assert "ada-test" in labels
    assert access.list_requests()[0]["status"] == "approved"
    assert access.list_requests()[0]["decided_at"]

    # The key works, which is what "a working caller" means.
    caller = access.authenticate(result["key"])
    assert caller.label == "ada-test"

    # And it cannot be approved twice, so a second key cannot be issued by accident.
    again = access_client.post("/api/admin/requests/%s/approve" % request_id,
                               json={"label": "ada-test", "plan": "free"},
                               headers=ADMIN_HEADERS)
    assert again.status_code == 409


def test_a_rejection_keeps_the_reason_it_was_given(access_client, access, admin_secret):
    access_client.post("/api/access/request", json=access_body())
    request_id = access.list_requests()[0]["id"]

    response = access_client.post("/api/admin/requests/%s/reject" % request_id,
                                  json={"note": "outside the pilot scope"},
                                  headers=ADMIN_HEADERS)
    assert response.status_code == 200
    stored = access.list_requests()[0]
    assert stored["status"] == "rejected"
    assert stored["decided_note"] == "outside the pilot scope"


def test_the_page_carries_the_needs_attention_block(client, admin_secret):
    page = client.get("/admin").get_data(as_text=True)

    assert 'id="attention"' in page
    for marker in ("attentionPilot", "attentionPending", "attentionFailed"):
        assert 'id="%s"' % marker in page


def test_the_page_says_the_key_is_shown_once_before_the_click(client, admin_secret):
    page = client.get("/admin").get_data(as_text=True)
    script = client.get("/static/js/admin.js").get_data(as_text=True)

    assert "keyBox" in page
    assert "only the hash is stored" in script
    assert "A rejection needs a written reason" in script


# ---------------------------------------------------------------- the retry
def test_the_retry_route_sends_an_announcement_that_had_failed(
        client, pilot_book, admin_secret, no_announcement_env, monkeypatch):
    record = pilot.submit(pilot_payload(), pilot_book, env={})
    assert pilot.list_requests(pilot_book)[0]["notification"]["state"] == pilot.NOTIFY_FAILED

    sent = []
    monkeypatch.setattr(pilot, "_post_json", lambda url, payload: sent.append(url))
    for name, value in NOTIFY_ENV.items():
        monkeypatch.setenv(name, value)

    response = client.post("/api/admin/pilot/%s/notify" % record["case_id"],
                           headers=ADMIN_HEADERS)
    assert response.status_code == 200
    notification = response.get_json()["result"]["notification"]
    assert notification["state"] == pilot.NOTIFY_SENT
    assert notification["attempts"] == 1
    assert len(sent) == 1 and "/sendMessage" in sent[0]


def test_a_retry_with_no_notifier_configured_is_recorded_as_a_failure_not_a_send(
        client, pilot_book, admin_secret, no_announcement_env):
    record = pilot.submit(pilot_payload(), pilot_book, env={})

    response = client.post("/api/admin/pilot/%s/notify" % record["case_id"],
                           headers=ADMIN_HEADERS)
    assert response.status_code == 200
    notification = response.get_json()["result"]["notification"]
    assert notification["state"] == pilot.NOTIFY_FAILED
    assert "TELEGRAM_CHAT_ID" in notification["last_error"] or \
        "TELEGRAM_BOT_TOKEN" in notification["last_error"]


def test_the_answer_a_person_sends_is_built_from_the_stored_request(
        client, pilot_book, admin_secret, no_announcement_env):
    record = pilot.submit(pilot_payload(), pilot_book, env={})

    response = client.get("/api/admin/pilot/%s/answer" % record["case_id"],
                          headers=ADMIN_HEADERS)
    assert response.status_code == 200
    answer = response.get_json()["result"]["answer"]

    assert record["case_id"] in answer
    assert "Pilot request" in answer
    assert "com.example.pilot" in answer
    assert "not checked" in answer


def test_the_answer_route_is_admin_only_and_404s_on_an_unknown_case(client, admin_secret):
    assert client.get("/api/admin/pilot/case_nope/answer").status_code == 401
    assert client.get("/api/admin/pilot/case_nope/answer",
                      headers=ADMIN_HEADERS).status_code == 404


# ---------------------------------------------------------------- the page's own budget
def test_the_page_can_be_worked_without_hitting_the_attempt_ceiling(client, admin_secret):
    """One page load is four calls and one decision is five.

    A single ceiling of ten a minute refused the owner the moment he acted on a row: the
    retry button, the approve button and the reload after either one all spent from the
    same ten. A request that carries the secret must not be throttled at page size, and a
    request that does not must still be.
    """
    from engine import security

    security.LIMITER.reset()
    for _ in range(12):
        assert client.get("/api/admin/requests", headers=ADMIN_HEADERS).status_code == 200

    security.LIMITER.reset()
    statuses = [client.get("/api/admin/requests",
                           headers={"X-Arsenal-Admin": "wrong-secret"}).status_code
                for _ in range(12)]
    assert statuses[0] == 401
    assert 429 in statuses, "guessing the secret is still counted and still stopped"


# ---------------------------------------------------------------- the chat id, stored
def test_the_button_stores_the_chat_id_so_a_redeploy_is_not_needed(
        client, pilot_book, admin_secret, no_announcement_env, monkeypatch):
    monkeypatch.setattr(pilot, "latest_chat_id", lambda env=None: "6037615547")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-token")
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://example.test/admin")

    response = client.get("/api/admin/pilot/telegram-chat-id", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["chat_id"] == "6037615547"
    assert result["stored"] is True
    assert result["chat_source"] == pilot.CHAT_FROM_STORE

    # The announcement path now finds it without any environment variable.
    status = pilot.notifier_status(book=pilot_book)
    assert status["configured"] is True
    assert status["missing"] == []
    assert status["chat_source"] == pilot.CHAT_FROM_STORE


def test_the_environment_wins_over_a_stored_chat_id_and_says_so(pilot_book, monkeypatch):
    pilot_book.set_setting(pilot.CHAT_SETTING, "111")
    env = {"TELEGRAM_CHAT_ID": "222"}
    resolved = pilot.resolve_chat(env, pilot_book)
    assert resolved["id"] == "222"
    assert resolved["source"] == pilot.CHAT_FROM_ENV
    assert resolved["conflict"] is True

    same = pilot.resolve_chat({"TELEGRAM_CHAT_ID": "111"}, pilot_book)
    assert same["source"] == pilot.CHAT_FROM_ENV
    assert same["conflict"] is False


def test_a_stored_chat_id_is_used_and_recorded_as_the_source(pilot_book, monkeypatch):
    pilot_book.set_setting(pilot.CHAT_SETTING, "333")
    sent = []
    monkeypatch.setattr(pilot, "_post_json", lambda url, payload: sent.append(payload))
    record = pilot.submit(pilot_payload(), pilot_book, env={
        "TELEGRAM_BOT_TOKEN": "test-token",
        "ARSENAL_PILOT_ADMIN_URL": "https://example.test/admin",
    })
    stored = pilot.list_requests(pilot_book)[0]
    assert stored["notification"]["state"] == pilot.NOTIFY_SENT
    assert stored["notification"]["chat_source"] == pilot.CHAT_FROM_STORE
    assert sent and sent[0]["chat_id"] == "333"


def test_with_neither_source_the_announcement_still_fails_honestly(pilot_book):
    record = pilot.submit(pilot_payload(), pilot_book, env={})
    stored = pilot.list_requests(pilot_book)[0]
    assert stored["notification"]["state"] == pilot.NOTIFY_FAILED
    assert "TELEGRAM_BOT_TOKEN" in stored["notification"]["last_error"]
    assert pilot.notifier_status(book=pilot_book)["configured"] is False
