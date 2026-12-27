# -*- coding: utf-8 -*-
"""Which transport sends, and what a send does when it fails.

Two transports, one choice per deployment, made by what is configured rather than per
message: SMTP through the owner's own mailbox when SMTP_USER and SMTP_PASS are set,
Resend when only its key is, and an honest "not configured" state when neither is. The
tests here stub smtplib - nothing leaves the machine - and hold the four things that
matter about the SMTP path: the port decides the encryption, the From is the
authenticated account, the app password is accepted with the spaces Google prints it
with, and a refused password or a dead connection becomes a sentence on the row instead
of an exception in the visitor's response.
"""

import email.utils
import smtplib

import pytest

from conftest import ADMIN_SECRET

from engine import access_notifications as notify

PASSWORD = "abcd efgh ijkl mnop"
JOINED = "abcdefghijklmnop"
#: The address these tests send to. The module has no default destination, so every
#: test that announces something names one.
DESTINATION = "owner@example.test"


class FakeSMTP:
    """A server that records what it was told, and refuses only when a test says so."""

    instances = []
    fail_with = None

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.started_tls = False
        self.logged_in = None
        self.messages = []
        FakeSMTP.instances.append(self)
        if FakeSMTP.fail_with is not None:
            error = FakeSMTP.fail_with
            FakeSMTP.fail_with = None
            raise error

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def starttls(self):
        self.started_tls = True

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, letter):
        self.messages.append(letter)


class FakeSMTPAuthRefused(FakeSMTP):
    def login(self, user, password):
        raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")


@pytest.fixture
def stub_smtp(monkeypatch):
    FakeSMTP.instances = []
    FakeSMTP.fail_with = None
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    return FakeSMTP


@pytest.fixture
def smtp_env(monkeypatch):
    monkeypatch.setenv("SMTP_USER", "nsmsos30@gmail.com")
    monkeypatch.setenv("SMTP_PASS", PASSWORD)
    monkeypatch.delenv("SMTP_HOST", raising=False)
    monkeypatch.delenv("SMTP_PORT", raising=False)
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")
    monkeypatch.setenv("ARSENAL_PUBLIC_URL", "https://arsenal.test")
    monkeypatch.setenv("ARSENAL_ACCESS_NOTIFY_EMAIL", DESTINATION)
    return "nsmsos30@gmail.com"


def _event(**overrides):
    fields = {"request_id": "req_test", "name": "Ada", "email": "ada@example.test",
              "arrived_at": "2026-12-26T10:00:00Z"}
    fields.update(overrides)
    return notify.event_for(notify.ACCESS_REQUEST, **fields)


def test_smtp_wins_when_both_transports_are_configured(smtp_env, monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_test")

    assert notify.transport_name() == "smtp"
    assert notify.smtp_settings()["user"] == smtp_env


def test_resend_is_used_when_only_its_key_is_set(monkeypatch):
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASS", raising=False)
    monkeypatch.setenv("RESEND_API_KEY", "re_test")

    assert notify.transport_name() == "resend"
    assert notify.smtp_settings() is None


def test_nothing_configured_names_both_ways_out(monkeypatch):
    for name in ("SMTP_USER", "SMTP_PASS", "RESEND_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")

    state = notify.announce(_event())

    assert notify.transport_name() == "none"
    assert state["state"] == notify.NOTIFY_FAILED
    assert "SMTP_USER" in state["last_error"] and "RESEND_API_KEY" in state["last_error"]


def test_a_half_configured_transport_names_the_missing_variable(monkeypatch):
    monkeypatch.setenv("SMTP_USER", "nsmsos30@gmail.com")
    monkeypatch.delenv("SMTP_PASS", raising=False)

    assert notify.smtp_settings() is None
    assert "SMTP_PASS" in notify.credential_sentence()


def test_port_587_starts_tls_and_port_465_does_not(smtp_env, stub_smtp, monkeypatch):
    notify.announce(_event(), notifier=notify.notifier_from_env())
    assert stub_smtp.instances[0].port == 587
    assert stub_smtp.instances[0].started_tls is True

    stub_smtp.instances = []
    monkeypatch.setenv("SMTP_PORT", "465")
    notify.announce(_event(), notifier=notify.notifier_from_env())
    assert stub_smtp.instances[0].port == 465
    assert stub_smtp.instances[0].started_tls is False


def test_the_letter_is_from_the_account_with_reply_to_the_same(smtp_env, stub_smtp):
    notify.announce(_event(), notifier=notify.notifier_from_env())

    letter = stub_smtp.instances[0].messages[0]
    assert letter["From"] == "Curated Arsenal <%s>" % smtp_env
    assert letter["Reply-To"] == "Curated Arsenal <%s>" % smtp_env
    assert letter["To"] == DESTINATION
    assert "Ada" in letter["Subject"]
    assert "ada@example.test" in letter.get_content()


def test_the_from_is_the_product_name_over_the_account_and_nothing_else(smtp_env, stub_smtp):
    """Exactly the string a recipient reads, with the account taken from SMTP_USER."""
    notify.announce(_event(), notifier=notify.notifier_from_env())

    header = str(stub_smtp.instances[0].messages[0]["From"])
    assert header == "Curated Arsenal <nsmsos30@gmail.com>"
    assert header == notify.formatted_from(smtp_env)
    assert notify.SENDER_NAME in header
    assert smtp_env in header


def test_the_envelope_sender_is_still_the_account(smtp_env, stub_smtp):
    """smtplib takes the envelope from the address inside the From header."""
    notify.announce(_event(), notifier=notify.notifier_from_env())

    display, address = email.utils.parseaddr(str(stub_smtp.instances[0].messages[0]["From"]))
    assert display == "Curated Arsenal"
    assert address == smtp_env


def test_a_different_mailbox_keeps_its_own_address_in_the_from(stub_smtp, monkeypatch):
    monkeypatch.setenv("SMTP_USER", "someone-else@example.test")
    monkeypatch.setenv("SMTP_PASS", PASSWORD)
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")
    monkeypatch.setenv("ARSENAL_ACCESS_NOTIFY_EMAIL", DESTINATION)

    notify.announce(_event(), notifier=notify.notifier_from_env())

    assert str(stub_smtp.instances[0].messages[0]["From"]) == \
        "Curated Arsenal <someone-else@example.test>"


def test_a_display_name_that_needs_quoting_gets_it(monkeypatch):
    """The header is built by the header machinery, not by string concatenation."""
    assert notify.formatted_from("a@b.c", name="Omar, Nour") == '"Omar, Nour" <a@b.c>'
    assert notify.formatted_from("a@b.c", name="Curated Arsenal") == "Curated Arsenal <a@b.c>"


def test_the_app_password_is_accepted_with_the_spaces_google_prints(smtp_env, stub_smtp):
    notify.announce(_event(), notifier=notify.notifier_from_env())

    assert stub_smtp.instances[0].logged_in == (smtp_env, JOINED)


def test_the_send_is_given_fifteen_seconds_and_the_state_says_which_transport(
        smtp_env, stub_smtp):
    state = notify.announce(_event(), notifier=notify.notifier_from_env())

    assert stub_smtp.instances[0].timeout == notify.SMTP_TIMEOUT_SECONDS
    assert notify.SMTP_TIMEOUT_SECONDS < 60
    assert state["state"] == notify.NOTIFY_SENT
    assert state["transport"] == "smtp"
    assert state["notifier"] == "injected", "the test's double is named as one"


def test_a_refused_app_password_is_a_sentence_on_the_row_not_an_exception(
        smtp_env, monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTPAuthRefused)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTPAuthRefused)

    state = notify.announce(_event(), notifier=notify.notifier_from_env())

    assert state["state"] == notify.NOTIFY_FAILED
    assert "535" in state["last_error"]
    assert "SMTP_PASS" in state["last_error"]
    assert "app password" in state["last_error"]


def test_a_dead_connection_is_a_sentence_on_the_row(smtp_env, stub_smtp):
    stub_smtp.fail_with = OSError("network is unreachable")

    state = notify.announce(_event(), notifier=notify.notifier_from_env())

    assert state["state"] == notify.NOTIFY_FAILED
    assert "OSError" in state["last_error"]


def test_the_invitation_email_over_smtp_carries_no_admin_address(smtp_env, stub_smtp):
    event = notify.event_for(notify.INVITATION, request_id="inv_test", name="Layla",
                             email="layla@example.test",
                             arrived_at="2026-12-26T10:00:00Z")
    event["link"] = "https://arsenal.test/invite/token-here"
    event["reason"] = "met at the Cairo security meetup"
    event["postal_address"] = "Curated Arsenal, PO Box 1187, Cairo"
    event["unsubscribe"] = "https://arsenal.test/unsubscribe/token"

    state = notify.announce(event, notifier=notify.notifier_from_env(),
                            destination="layla@example.test")

    letter = stub_smtp.instances[0].messages[0]
    body = letter.get_content()
    assert letter["To"] == "layla@example.test"
    assert letter["From"] == "Curated Arsenal <%s>" % smtp_env
    assert "https://arsenal.test/invite/token-here" in body
    assert "https://arsenal.test/admin" not in body
    assert DESTINATION not in body
    assert "met at the Cairo security meetup" in body
    assert "https://arsenal.test/unsubscribe/token" in body
    assert "PO Box 1187" in body
    assert state["destination_source"] == "invitation"


def test_the_resend_from_carries_the_same_display_name(monkeypatch):
    sent = []
    monkeypatch.setenv("RESEND_API_KEY", "re_test")
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")
    monkeypatch.setenv("ARSENAL_ACCESS_NOTIFY_EMAIL", DESTINATION)
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASS", raising=False)
    monkeypatch.setattr(notify, "_post_json",
                        lambda url, payload, key: sent.append(payload))

    notify.announce(_event(), notifier=notify.notifier_from_env())

    assert sent[0]["from"] == "Curated Arsenal <onboarding@resend.dev>"
    assert sent[0]["to"] == [DESTINATION]


def test_the_panel_reports_the_transport_and_never_the_password(
        client, admin_secret, smtp_env):
    response = client.get("/api/admin/access-notification",
                          headers={"X-Arsenal-Admin": ADMIN_SECRET})

    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["transport"] == "smtp"
    assert result["credential_configured"] is True
    assert result["credential_variable"] == "SMTP_PASS"
    assert result["sender"] == smtp_env
    assert result["app_password_note"]
    assert "535" in result["app_password_note"]
    # The note is a standing caveat, not a report that a send just failed: it says "if".
    assert result["app_password_note"].startswith("If a send ever comes back")
    assert JOINED not in response.get_data(as_text=True)
    assert PASSWORD not in response.get_data(as_text=True)


def test_an_invitation_without_its_postal_address_is_not_sent(smtp_env, stub_smtp, monkeypatch):
    """The footer is required, not optional: its absence closes sending."""
    monkeypatch.delenv("ARSENAL_POSTAL_ADDRESS", raising=False)
    event = notify.event_for(notify.INVITATION, request_id="inv_test", name="Layla",
                             email="layla@example.test",
                             arrived_at="2026-12-26T10:00:00Z")
    event["link"] = "https://arsenal.test/invite/token-here"
    event["reason"] = "met at the Cairo security meetup"
    event["unsubscribe"] = "https://arsenal.test/unsubscribe/token"

    state = notify.announce(event, notifier=notify.notifier_from_env(),
                            destination="layla@example.test")

    assert state["state"] == notify.NOTIFY_FAILED
    assert "ARSENAL_POSTAL_ADDRESS" in state["last_error"]
    assert stub_smtp.instances == [] or stub_smtp.instances[0].messages == []
