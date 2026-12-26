# -*- coding: utf-8 -*-
"""The four things that make an invitation honest, and the one write that spends it.

An invitation is unsolicited mail the owner chooses to send, so the product owes four
things it did not have: a cap on how many can leave and how often one address can be
asked, a recorded reason carried in the email, a working way to say no, and a postal
address in the footer. Each has tests here that fail without it.

The last section holds the redemption as one write: a failure leaves the invitation
unused, a success moves the revision exactly once with all four states together, and two
attempts on one token produce exactly one key.
"""

import json
import threading

import pytest

from conftest import ADMIN_SECRET

from engine import access as access_module
from engine import access_notifications as notify
from engine import invitations
from engine.access import AccessControl, AccessError, FileStateStore
from engine.plans import PlanCatalogue


def _control(path):
    return AccessControl(plans=PlanCatalogue(base_dir="."),
                         store_factory=lambda: FileStateStore(str(path)), base_dir=".")


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("ARSENAL_PUBLIC_URL", "https://arsenal.test")
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")
    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", ADMIN_SECRET)
    monkeypatch.setenv("ARSENAL_POSTAL_ADDRESS", "Curated Arsenal, PO Box 1187, Cairo")
    return "https://arsenal.test"


@pytest.fixture
def sent():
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


REASON = "met at the Cairo security meetup"


def _send(client, email, reason=REASON, name="A Client"):
    return client.post("/api/admin/invitations/send",
                       json={"email": email, "name": name, "reason": reason},
                       headers={"X-Arsenal-Admin": ADMIN_SECRET})


def _token_from(calls):
    text = calls[-1]["message"]["text"]
    for line in text.splitlines():
        if "/invite/" in line:
            return line.split("/invite/", 1)[1].strip()
    raise AssertionError("no link in the message: %r" % text)


# ---------------------------------------------------------------- 1. the send caps
def test_the_twenty_first_invitation_in_a_day_is_refused(access_client, access, settings, sent):
    for index in range(access_module.MAX_INVITATION_SENDS_PER_DAY):
        assert _send(access_client, "person%d@example.test" % index).status_code == 200

    refused = _send(access_client, "one-too-many@example.test")

    assert refused.status_code == 429, refused.get_data(as_text=True)
    error = refused.get_json()["error"]
    assert error["detail"]["reason"] == "invitation_cap_daily"
    assert error["detail"]["retry_after_seconds"] > 0
    assert refused.headers.get("Retry-After")
    assert len(access.invitations()) == access_module.MAX_INVITATION_SENDS_PER_DAY


def test_the_cap_is_counted_from_the_document_so_a_restart_does_not_reset_it(tmp_path,
                                                                           settings, sent):
    path = tmp_path / "state.json"
    for index in range(access_module.MAX_INVITATION_SENDS_PER_DAY):
        invitations.mint(_control(path), "person%d@example.test" % index, reason=REASON)

    # A new control over the same file is what a new instance of the deployment is.
    with pytest.raises(AccessError) as refused:
        invitations.mint(_control(path), "one-too-many@example.test", reason=REASON)

    assert refused.value.http_status == 429
    assert refused.value.reason == "invitation_cap_daily"


def test_one_address_can_be_asked_twice_in_a_week_and_no_more(tmp_path, settings):
    path = tmp_path / "state.json"
    control = _control(path)
    invitations.mint(control, "person@example.test", reason=REASON)
    # The same address written differently is the same address.
    invitations.mint(control, "Person@Example.Test", reason=REASON)

    with pytest.raises(AccessError) as refused:
        invitations.mint(control, "person@example.test", reason=REASON)

    assert refused.value.http_status == 429
    assert refused.value.reason == "invitation_cap_recipient"
    assert refused.value.detail["retry_after_seconds"] > 0


def test_a_resend_counts_against_the_recipient_cap(access_client, access, settings, sent):
    assert _send(access_client, "person@example.test").status_code == 200
    first_id = access.invitations()[0]["id"]
    resent = access_client.post("/api/admin/invitations/%s/resend" % first_id,
                                headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert resent.status_code == 200, resent.get_data(as_text=True)

    again = access_client.post("/api/admin/invitations/%s/resend" % resent.get_json()["result"]["invitation"]["id"],
                               headers={"X-Arsenal-Admin": ADMIN_SECRET})

    assert again.status_code == 429, again.get_data(as_text=True)
    assert again.get_json()["error"]["detail"]["reason"] == "invitation_cap_recipient"


# ---------------------------------------------------------------- 2. the reason
def test_an_invitation_without_a_reason_is_refused_and_nothing_is_minted(access_client, access,
                                                                        settings, sent):
    refused = _send(access_client, "person@example.test", reason="")

    assert refused.status_code == 400
    assert refused.get_json()["error"]["detail"]["reason"] == "reason_required"
    assert access.invitations() == []
    assert sent == []


def test_the_reason_and_who_invited_whom_are_stored_and_emailed(access_client, access,
                                                               settings, sent):
    assert _send(access_client, "person@example.test").status_code == 200

    record = access.invitations()[0]
    assert record["reason"] == REASON
    assert record["invited_by"] == "admin"
    assert record["invited_at"]
    assert REASON in sent[-1]["message"]["text"]


# ---------------------------------------------------------------- 3. the unsubscribe
def test_the_email_carries_a_signed_unsubscribe_link(access_client, access, settings, sent):
    assert _send(access_client, "person@example.test").status_code == 200

    body = sent[-1]["message"]["text"]
    link = [line for line in body.splitlines() if line.startswith("Do not invite me again: ")][0]
    token = link.rsplit("/unsubscribe/", 1)[1].strip()
    assert invitations.unsubscribe_address(token) == "person@example.test"


def test_opening_the_link_changes_nothing_and_pressing_it_does(access_client, access, settings):
    token = invitations.unsubscribe_token("person@example.test")

    opened = access_client.get("/unsubscribe/%s" % token)
    assert opened.status_code == 200
    assert "Stop invitations to person@example.test" in opened.get_data(as_text=True)
    assert access.suppressions() == [], "a GET suppressed the address"

    pressed = access_client.post("/unsubscribe/%s" % token)
    assert pressed.status_code == 200
    assert [item["email"] for item in access.suppressions()] == ["person@example.test"]


def test_a_suppressed_address_cannot_be_invited_or_resent(access_client, access, settings,
                                                          sent):
    assert _send(access_client, "person@example.test").status_code == 200
    invitation_id = access.invitations()[0]["id"]
    access.suppress("person@example.test")

    refused = _send(access_client, "person@example.test")
    assert refused.status_code == 409
    assert refused.get_json()["error"]["detail"]["reason"] == "recipient_suppressed"

    resent = access_client.post("/api/admin/invitations/%s/resend" % invitation_id,
                                headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert resent.status_code == 409
    assert resent.get_json()["error"]["detail"]["reason"] == "recipient_suppressed"


def test_a_tampered_unsubscribe_link_is_refused_and_suppresses_nothing(access_client, access,
                                                                       settings):
    token = invitations.unsubscribe_token("person@example.test")
    tampered = token[:-1] + ("0" if token[-1] != "0" else "1")

    assert access_client.get("/unsubscribe/%s" % tampered).status_code == 404
    assert access_client.post("/unsubscribe/%s" % tampered).status_code == 404
    assert access.suppressions() == []


# ---------------------------------------------------------------- 4. the postal address
def test_without_a_postal_address_the_send_fails_closed_and_the_row_says_why(
        access_client, access, settings, sent, monkeypatch):
    monkeypatch.delenv("ARSENAL_POSTAL_ADDRESS", raising=False)

    response = _send(access_client, "person@example.test")

    assert response.status_code == 200
    body = response.get_json()["result"]
    assert body["email"]["state"] == "failed"
    assert "ARSENAL_POSTAL_ADDRESS" in body["email"]["last_error"]
    assert body["invitation"]["state"] == "failed"
    assert sent == []


def test_the_postal_address_saved_from_the_panel_is_carried_in_the_email(
        access_client, access, settings, sent, monkeypatch):
    monkeypatch.delenv("ARSENAL_POSTAL_ADDRESS", raising=False)
    saved = access_client.post(
        "/api/admin/access-notification/save",
        json={"email": "nsmsos30@gmail.com",
              "postal_address": "Curated Arsenal, PO Box 4471, Cairo"},
        headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert saved.status_code == 200, saved.get_data(as_text=True)

    assert _send(access_client, "person@example.test").status_code == 200
    assert "PO Box 4471" in sent[-1]["message"]["text"]


def test_a_postal_address_that_looks_like_an_email_is_refused(access_client, access, settings):
    refused = access_client.post(
        "/api/admin/access-notification/save",
        json={"email": "nsmsos30@gmail.com", "postal_address": "someone@example.test"},
        headers={"X-Arsenal-Admin": ADMIN_SECRET})

    assert refused.status_code == 400
    assert refused.get_json()["error"]["detail"]["reason"] == "postal_address_invalid"


# ---------------------------------------------------------------- the redemption, one write
class CountingFileStore(FileStateStore):
    def __init__(self, path):
        super().__init__(str(path))
        self.swaps = 0

    def compare_and_set(self, doc, expected):
        self.swaps += 1
        return super().compare_and_set(doc, expected)


class LosingFileStore(FileStateStore):
    def compare_and_set(self, doc, expected):
        return False


def _invitation_on(path, settings):
    control = _control(path)
    minted = invitations.mint(control, "person@example.test", reason=REASON)
    return control, minted


def test_a_failed_redemption_leaves_the_invitation_unused(tmp_path, settings):
    path = tmp_path / "state.json"
    _control, minted = _invitation_on(path, settings)
    before = json.loads(path.read_text(encoding="utf-8"))

    class Losing(AccessControl):
        pass

    losing = AccessControl(plans=PlanCatalogue(base_dir="."),
                           store_factory=lambda: LosingFileStore(str(path)), base_dir=".")
    with pytest.raises(AccessError) as refused:
        losing.redeem_invitation(minted["invitation"]["id"])

    assert refused.value.reason == "state_conflict"
    after = json.loads(path.read_text(encoding="utf-8"))
    assert after["invitations"][0]["status"] == "pending"
    assert after["requests"] == before["requests"]
    assert after["callers"] == before["callers"]


def test_a_redemption_moves_the_revision_once_and_all_four_states_appear(tmp_path, settings):
    path = tmp_path / "state.json"
    _control, minted = _invitation_on(path, settings)

    store = CountingFileStore(path)
    control = AccessControl(plans=PlanCatalogue(base_dir="."),
                            store_factory=lambda: store, base_dir=".")
    result = control.redeem_invitation(minted["invitation"]["id"])

    assert store.swaps == 1, "the redemption wrote the document more than once"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["invitations"][0]["status"] == "redeemed"
    assert document["invitations"][0]["caller_id"] == result["caller"]["id"]
    assert [item["status"] for item in document["requests"]] == ["approved"]
    assert [caller["label"] for caller in document["callers"] if caller["origin"] == "state"] \
        == [result["caller"]["label"]]
    assert control.resolve(__import__("engine.keys", fromlist=["hash_key"]).hash_key(result["key"]))


def test_two_redemptions_of_one_token_produce_exactly_one_key(tmp_path, settings):
    path = tmp_path / "state.json"
    control_before, minted = _invitation_on(path, settings)
    token = minted["token"]
    results = []
    errors = []

    def attempt():
        control = AccessControl(plans=PlanCatalogue(base_dir="."),
                                store_factory=lambda: FileStateStore(str(path)), base_dir=".")
        try:
            results.append(invitations.redeem(control, token))
        except AccessError as error:
            errors.append(error)

    threads = [threading.Thread(target=attempt), threading.Thread(target=attempt)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(results) == 1, (len(results), [error.reason for error in errors])
    assert len(errors) == 1
    assert errors[0].reason == "invitation_redeemed"
    after = _control(path)
    assert len([caller for caller in after.list_callers()
                if caller["origin"] == "state"]) == 1


def test_a_lost_response_is_recovered_by_re_issue_not_by_a_second_key(access_client, access,
                                                                     settings, sent):
    """The deliberate choice: a spent link is spent, and the panel says what happened.

    A recovery window would be a second way to get the key, which weakens single use. So
    the person is told to ask for a new invitation, and the panel records which caller the
    redemption produced so the owner can see it happened.
    """
    assert _send(access_client, "person@example.test").status_code == 200
    token = _token_from(sent)

    first = access_client.post("/invite/%s" % token)
    assert first.status_code == 200
    page = first.get_data(as_text=True)
    assert "ask for a new" in page and "this link is spent" in page

    again = access_client.post("/invite/%s" % token)
    assert again.status_code == 409
    assert "already been used" in again.get_data(as_text=True).lower()

    listed = access_client.get("/api/admin/invitations",
                               headers={"X-Arsenal-Admin": ADMIN_SECRET}).get_json()["result"]
    row = listed["invitations"][0]
    assert row["state"] == "redeemed"
    assert row["caller_id"]
