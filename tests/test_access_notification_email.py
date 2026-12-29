# -*- coding: utf-8 -*-
"""The access request's announcement: stored first, emailed after, never in the way.

Three things this holds, in the order they matter:

  * the request is saved before anything is attempted, and a send that fails - or a
    deployment with no credential at all - never changes the visitor's answer and
    never loses the request;
  * the state left behind says which of those happened, in a sentence naming the
    variable to set, so /admin can show it and offer a retry;
  * the destination is a setting or a deployment variable with no default behind them,
    and the message carries what was chosen deliberately rather than everything the
    request holds.
"""

import pytest

from conftest import ADMIN_SECRET

from engine import access_notifications as notify_module


def _post_request(client, **overrides):
    body = {"name": "Ada", "email": "ada@example.test", "use_case": "my own domains"}
    body.update(overrides)
    return client.post("/api/access/request", json=body)


@pytest.fixture
def admin_url(monkeypatch):
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")
    return "https://arsenal.test/admin"


@pytest.fixture
def no_credential(monkeypatch):
    monkeypatch.delenv("RESEND_API_KEY", raising=False)


@pytest.fixture
def notifier():
    """A recording transport in place of the HTTP one, and a list of what it was given."""
    calls = []

    def send(message, destination):
        calls.append({"message": message, "destination": destination})

    from app import app as flask_app

    previous = flask_app.config.get("ARSENAL_ACCESS_NOTIFIER")
    flask_app.config["ARSENAL_ACCESS_NOTIFIER"] = send
    try:
        yield calls
    finally:
        if previous is None:
            flask_app.config.pop("ARSENAL_ACCESS_NOTIFIER", None)
        else:
            flask_app.config["ARSENAL_ACCESS_NOTIFIER"] = previous


#: The address the tests save themselves. The module has no default behind it, so a
#: test that wants a send to happen has to say where it goes.
DESTINATION = "owner@example.test"


@pytest.fixture
def destination(access, monkeypatch):
    """An address saved on the page, one of the two ways a send is allowed to happen."""
    monkeypatch.delenv(notify_module.DESTINATION_ENV, raising=False)
    access.set_setting(notify_module.ACCESS_NOTIFICATION_SETTING, DESTINATION)
    return DESTINATION


def test_the_request_is_stored_before_the_email_is_attempted(access_client, access,
                                                             admin_url, notifier, destination):
    """The ordering is the requirement, so the transport checks the store, not the test."""
    seen = []

    def send(message, destination):
        seen.append([item["id"] for item in access.list_requests()])

    from app import app as flask_app

    flask_app.config["ARSENAL_ACCESS_NOTIFIER"] = send
    response = _post_request(access_client)

    assert response.status_code == 200
    assert response.get_json()["result"] == {"received": True}
    assert seen and seen[0], "the store held no request when the send was attempted"
    stored = access.list_requests()[0]
    assert stored["notification"]["state"] == notify_module.NOTIFY_SENT
    assert stored["notification"]["attempts"] == 1
    assert stored["notification"]["destination"] == destination


def test_the_email_carries_the_request_and_leaves_the_use_case_out(access_client, access,
                                                                   admin_url, notifier,
                                                                   destination):
    _post_request(access_client, use_case="password is hunter2, my own domains")

    assert len(notifier) == 1
    message = notifier[0]["message"]
    assert message["subject"] == "New access request: Ada"
    assert "Ada" in message["text"]
    assert "ada@example.test" in message["text"]
    assert admin_url in message["text"]
    # The visitor's free text can hold anything, including something pasted by
    # mistake, and an email is a second copy outside the product's boundary.
    assert "hunter2" not in message["text"]
    assert "my own domains" not in message["text"]


def test_a_failed_send_leaves_the_request_stored_and_retryable(access_client, access,
                                                               admin_url, destination):
    def send(message, destination):
        raise RuntimeError("Resend answered 500 and the message was not delivered.")

    from app import app as flask_app

    flask_app.config["ARSENAL_ACCESS_NOTIFIER"] = send
    try:
        response = _post_request(access_client)
    finally:
        flask_app.config.pop("ARSENAL_ACCESS_NOTIFIER", None)

    assert response.status_code == 200
    assert response.get_json()["result"] == {"received": True}
    stored = access.list_requests()[0]
    assert stored["notification"]["state"] == notify_module.NOTIFY_FAILED
    assert "Resend answered 500" in stored["notification"]["last_error"]
    assert stored["notification"]["attempts"] == 1


def test_without_a_credential_the_state_names_the_variable(access_client, access,
                                                           admin_url, no_credential):
    response = _post_request(access_client)

    assert response.status_code == 200
    stored = access.list_requests()[0]
    assert stored["notification"]["state"] == notify_module.NOTIFY_FAILED
    assert notify_module.API_KEY_ENV in stored["notification"]["last_error"]
    assert stored["notification"]["attempts"] == 0


def test_without_the_admin_link_the_state_names_that_variable(access_client, access,
                                                              notifier, destination,
                                                              monkeypatch):
    monkeypatch.delenv("ARSENAL_PILOT_ADMIN_URL", raising=False)
    _post_request(access_client)

    stored = access.list_requests()[0]
    assert stored["notification"]["state"] == notify_module.NOTIFY_FAILED
    assert notify_module.ADMIN_URL_ENV in stored["notification"]["last_error"]
    assert notifier == []


def test_without_a_setting_or_a_variable_there_is_no_destination(access, monkeypatch):
    """No saved setting and no variable: the answer is absent, not somebody's inbox."""
    monkeypatch.delenv(notify_module.DESTINATION_ENV, raising=False)

    unset = notify_module.resolve_destination(store=access)

    assert unset["address"] is None
    assert unset["source"] == "unset"
    assert unset["stored"] is None


def test_the_module_no_longer_carries_a_default_address():
    """The fallback is gone from the code, not merely unused by it."""
    import pathlib

    assert not hasattr(notify_module, "DEFAULT_DESTINATION")
    source = pathlib.Path(notify_module.__file__).read_text(encoding="utf-8")
    assert "@gmail.com" not in source


def test_without_a_destination_the_send_fails_closed_like_a_missing_credential(
        access_client, access, admin_url, notifier, monkeypatch):
    """No variable, nothing saved: nothing is sent, and the row names what to set."""
    monkeypatch.delenv(notify_module.DESTINATION_ENV, raising=False)

    response = _post_request(access_client)

    assert response.status_code == 200
    assert response.get_json()["result"] == {"received": True}
    stored = access.list_requests()[0]
    state = stored["notification"]
    assert state["state"] == notify_module.NOTIFY_FAILED
    assert notify_module.DESTINATION_ENV in state["last_error"]
    assert "save one" in state["last_error"]
    assert state["destination"] is None
    assert state["destination_source"] == "unset"
    assert state["attempts"] == 0
    assert notifier == [], "a send was attempted with no destination"


def test_announce_refuses_before_the_transport_when_no_destination_exists(monkeypatch):
    """The refusal happens whether or not a credential is configured."""
    monkeypatch.setenv("RESEND_API_KEY", "re_test")
    monkeypatch.delenv(notify_module.DESTINATION_ENV, raising=False)
    sent = []
    event = notify_module.event_for(notify_module.ACCESS_REQUEST, request_id="req_1",
                                    name="Ada", email="ada@example.test",
                                    arrived_at="2026-12-26T12:00:00.000Z")

    state = notify_module.announce(event, notifier=lambda message, address: sent.append(address))

    assert state["state"] == notify_module.NOTIFY_FAILED
    assert notify_module.DESTINATION_ENV in state["last_error"]
    assert state["attempts"] == 0
    assert sent == []


def test_a_saved_setting_is_used_and_the_variable_wins_over_it(access, monkeypatch):
    monkeypatch.delenv(notify_module.DESTINATION_ENV, raising=False)
    access.set_setting(notify_module.ACCESS_NOTIFICATION_SETTING, "saved@example.test")
    stored = notify_module.resolve_destination(store=access)
    assert stored["address"] == "saved@example.test"
    assert stored["source"] == "stored"

    both = notify_module.resolve_destination(env={"ARSENAL_ACCESS_NOTIFY_EMAIL": "env@example.test"},
                                             store=access)
    assert both["address"] == "env@example.test"
    assert both["source"] == "environment"
    assert both["conflict"] is True


def test_the_retry_route_resends_one_request(access_client, access, admin_url,
                                            admin_secret, destination):
    """A failed announcement is not a lost one: the request carries what to retry."""
    from app import app as flask_app

    def failing(message, destination):
        raise RuntimeError("the first attempt failed")

    sent = []

    def working(message, destination):
        sent.append({"message": message, "destination": destination})

    flask_app.config["ARSENAL_ACCESS_NOTIFIER"] = failing
    try:
        _post_request(access_client)
    finally:
        flask_app.config.pop("ARSENAL_ACCESS_NOTIFIER", None)
    request_id = access.list_requests()[0]["id"]
    assert access.list_requests()[0]["notification"]["state"] == notify_module.NOTIFY_FAILED

    flask_app.config["ARSENAL_ACCESS_NOTIFIER"] = working
    try:
        response = access_client.post("/api/admin/requests/%s/notify" % request_id,
                                      headers={"X-Arsenal-Admin": ADMIN_SECRET})
    finally:
        flask_app.config.pop("ARSENAL_ACCESS_NOTIFIER", None)

    assert response.status_code == 200
    body = response.get_json()["result"]
    assert body["notification"]["state"] == notify_module.NOTIFY_SENT
    assert body["notification"]["attempts"] == 2
    assert len(sent) == 1
    assert sent[0]["destination"] == destination


def test_the_public_answer_never_carries_the_notification(access_client, admin_url, notifier):
    response = _post_request(access_client)

    body = response.get_json()
    assert body["result"] == {"received": True}
    assert "notification" not in str(body["result"])


def test_the_setting_is_saved_from_the_admin_route_and_a_bad_address_is_refused(
        access_client, access, admin_url, admin_secret):
    headers = {"X-Arsenal-Admin": ADMIN_SECRET}

    saved = access_client.post("/api/admin/access-notification/save",
                               json={"email": "owner@example.test"}, headers=headers)
    assert saved.status_code == 200
    assert saved.get_json()["result"]["destination"] == "owner@example.test"
    assert access.setting(notify_module.ACCESS_NOTIFICATION_SETTING) == "owner@example.test"

    for bad in ("", "not an address", "two@at@example.test", "no-domain@localhost"):
        refused = access_client.post("/api/admin/access-notification/save",
                                     json={"email": bad}, headers=headers)
        assert refused.status_code == 400, bad
        assert refused.get_json()["error"]["detail"]["reason"] == "destination_invalid"
    assert access.setting(notify_module.ACCESS_NOTIFICATION_SETTING) == "owner@example.test"


def test_the_admin_view_says_whether_it_could_send(access_client, admin_url, no_credential,
                                                  admin_secret, destination):
    response = access_client.get("/api/admin/access-notification",
                                 headers={"X-Arsenal-Admin": ADMIN_SECRET})

    assert response.status_code == 200
    body = response.get_json()["result"]
    assert body["destination"] == destination
    assert body["source"] == "stored"
    assert "default" not in body
    assert body["credential_configured"] is False
    assert body["credential_variable"] == notify_module.API_KEY_ENV
    assert body["admin_url_configured"] is True


def test_a_subject_cannot_carry_a_newline_into_a_header():
    """The builder, given a name with a line break in it, emits one line and no header."""
    event = notify_module.event_for(
        notify_module.ACCESS_REQUEST, request_id="req_1",
        name="Ada\r\nBcc: someone@example.test", email="ada@example.test",
        arrived_at="2026-12-26T12:00:00.000Z")
    message = notify_module.message_for(event, "https://arsenal.test/admin")

    assert message["subject"] == "New access request: Ada"
    assert "\r" not in message["subject"] and "\n" not in message["subject"]


# ---------------------------------------------------------------- the shared trigger
def _pilot_payload():
    return {
        "name": "Ada Lovelace",
        "reason": "I want to check one exported activity in a build I am authorised to test.",
        "practice": "Lovelace Research",
        "email": "ada@example.test",
        "package_name": "com.northwind.tickets",
        "claims": ["Any app can start the exported share activity and it answers with a token."],
        "evidence_kinds": ["logcat"],
        "authorisation_basis": "client",
        "authorisation_detail": "engagement letter dated 2026-12-01",
        "note": "the share activity answers with a token",
    }


def test_a_pilot_case_reaches_both_destinations_from_one_trigger(tmp_path, admin_url,
                                                                 monkeypatch):
    """One event, two destinations: the Telegram message and the email read one case.

    The Telegram notifier here is a stub in place of the bot; the point is that a single
    `pilot.submit` call drives both, so a change to what counts as "a request arrived"
    cannot move one without the other.
    """
    from engine import pilot

    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345")
    monkeypatch.setenv(notify_module.DESTINATION_ENV, DESTINATION)
    book = pilot.FileBook(str(tmp_path / "pilot-book"))
    telegram, email = [], []

    record = pilot.submit(_pilot_payload(), book,
                          notifier=lambda message: telegram.append(message),
                          email_notifier=lambda message, destination: email.append(
                              {"message": message, "destination": destination}))

    assert len(telegram) == 1, "the Telegram announcement did not fire"
    assert len(email) == 1, "the email did not fire from the same submission"
    assert email[0]["destination"] == DESTINATION
    assert "ada@example.test" in email[0]["message"]["text"]
    # The Telegram invariant is unchanged: its message still carries no address.
    assert "ada@example.test" not in str(telegram[0])
    assert record["email_notification"]["state"] == notify_module.NOTIFY_SENT
    assert book.get(record["case_id"])["email_notification"]["state"] == notify_module.NOTIFY_SENT


def test_the_retry_for_a_pilot_case_resends_both(tmp_path, admin_url, monkeypatch):
    from engine import pilot

    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345")
    monkeypatch.setenv(notify_module.DESTINATION_ENV, DESTINATION)
    book = pilot.FileBook(str(tmp_path / "pilot-book"))

    def failing_email(message, destination):
        raise RuntimeError("the first attempt failed")

    record = pilot.submit(_pilot_payload(), book, notifier=lambda message: None,
                          email_notifier=failing_email)
    assert record["email_notification"]["state"] == notify_module.NOTIFY_FAILED

    telegram, email = [], []
    retried = pilot.retry_notification(
        record["case_id"], book,
        notifier=lambda message: telegram.append(message),
        email_notifier=lambda message, destination: email.append(message))

    assert len(telegram) == 1 and len(email) == 1
    assert retried["email_notification"]["state"] == notify_module.NOTIFY_SENT
    assert retried["email_notification"]["attempts"] == 2
