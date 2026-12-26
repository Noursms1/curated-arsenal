# -*- coding: utf-8 -*-
"""An invitation: one link, one address, one use.

The refusals carry the weight here. A person holding a dead link needs to know which kind
of dead it is - never issued, expired, withdrawn, already spent - so each has its own
status and its own sentence, and all four are driven through the page rather than read off
a constant. Single use is asserted by spending a link and then trying again, because
"single use" is a claim about the second attempt, not the first.

Two facts about the link itself are also held here: the token is stored as a digest and
never returned to the admin page, and opening the link issues nothing until the button is
pressed.
"""

import re

import pytest

from conftest import ADMIN_SECRET

from engine import invitations
from engine.access import hash_key


@pytest.fixture
def admin_url(monkeypatch):
    monkeypatch.setenv("ARSENAL_PUBLIC_URL", "https://arsenal.test")
    monkeypatch.setenv("ARSENAL_PILOT_ADMIN_URL", "https://arsenal.test/admin")
    # An invitation now carries a reason, a postal address and an unsubscribe link, and
    # the send is refused rather than sent half-formed without them.
    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", ADMIN_SECRET)
    monkeypatch.setenv("ARSENAL_POSTAL_ADDRESS", "Curated Arsenal, PO Box 1187, Cairo")
    return "https://arsenal.test"


@pytest.fixture
def sent():
    """What the transport was handed, so a test can read the link out of the message."""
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


def _send(client, email="client@example.test", name="A Client",
          reason="met at the Cairo security meetup"):
    return client.post("/api/admin/invitations/send",
                       json={"email": email, "name": name, "reason": reason},
                       headers={"X-Arsenal-Admin": ADMIN_SECRET})


def _issued(access):
    """The callers an invitation made. The baseline entries are fixtures, not invitations."""
    return [row for row in access.list_callers() if row.get("origin") == "state"]


def _token_from(calls):
    text = calls[-1]["message"]["text"]
    for line in text.splitlines():
        if "/invite/" in line:
            return line.split("/invite/", 1)[1].strip()
    raise AssertionError("no link in the message: %r" % text)


def test_an_invitation_is_minted_sent_and_stored_hashed(access_client, access, admin_secret,
                                                       admin_url, sent):
    response = _send(access_client)

    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]
    assert body["invitation"]["state"] == "sent"
    assert body["invitation"]["email"] == "client@example.test"
    assert body["invitation"]["expires_at"]
    assert len(sent) == 1 and sent[0]["destination"] == "client@example.test"
    text = sent[0]["message"]["text"]
    assert "https://arsenal.test/admin" not in text, "the owner's admin address was sent out"
    assert "nsmsos30@gmail.com" not in text
    assert "Hello A Client," in text
    token = _token_from(sent)
    assert len(token) >= 32
    assert access.invitations()[0]["digest"] == invitations.token_digest(token)
    assert token not in response.get_data(as_text=True), "the token came back to the page"


def test_an_unknown_token_is_refused_with_its_own_sentence(access_client, access, admin_url):
    response = access_client.get("/invite/not-a-real-token")

    assert response.status_code == 404
    assert "not an invitation" in response.get_data(as_text=True)


def test_an_expired_invitation_is_refused_and_issues_nothing(access_client, access,
                                                             admin_secret, admin_url, sent):
    _send(access_client)
    token = _token_from(sent)
    access.update_invitation(access.invitations()[0]["id"],
                             expires_at="2020-01-01T00:00:00Z")

    response = access_client.post("/invite/%s" % token)

    assert response.status_code == 410
    assert "expired" in response.get_data(as_text=True).lower()
    assert _issued(access) == []
    assert access.invitations()[0]["status"] != "redeemed"


def test_a_revoked_invitation_is_refused_and_issues_nothing(access_client, access,
                                                            admin_secret, admin_url, sent):
    _send(access_client)
    token = _token_from(sent)
    invitation_id = access.invitations()[0]["id"]

    revoked = access_client.post("/api/admin/invitations/%s/revoke" % invitation_id,
                                 headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert revoked.status_code == 200
    assert revoked.get_json()["result"]["invitation"]["state"] == "revoked"

    response = access_client.post("/invite/%s" % token)

    assert response.status_code == 410
    assert "withdrawn" in response.get_data(as_text=True).lower()
    assert _issued(access) == []


def test_redemption_works_once_and_the_second_attempt_is_refused(access_client, access,
                                                                 admin_secret, admin_url,
                                                                 sent):
    _send(access_client)
    token = _token_from(sent)

    live = access_client.get("/invite/%s" % token)
    assert live.status_code == 200
    live_page = live.get_data(as_text=True)
    assert "Create my key" in live_page
    assert "client@example.test" in live_page
    assert _issued(access) == [], "opening the link issued a caller"

    first = access_client.post("/invite/%s" % token)
    assert first.status_code == 200
    page = first.get_data(as_text=True)
    assert "This key is yours" in page
    callers = _issued(access)
    assert len(callers) == 1
    assert callers[0]["status"] == "active"
    assert callers[0]["label"] in page
    shown = re.search(r'id="key">([^<]+)</pre>', page)
    assert shown, "the key was not shown"
    assert access.resolve(hash_key(shown.group(1).strip())) is not None, \
        "the key on the page is not the key that was stored"
    assert hash_key(shown.group(1).strip()) not in page, "the stored hash was rendered"
    assert token not in page

    second = access_client.post("/invite/%s" % token)
    assert second.status_code == 409
    assert "already been used" in second.get_data(as_text=True).lower()
    assert len(_issued(access)) == 1, "the second attempt issued a second caller"


def test_a_redeemed_invitation_cannot_be_revoked_or_sent_again(access_client, access,
                                                                admin_secret, admin_url,
                                                                sent):
    _send(access_client)
    token = _token_from(sent)
    access_client.post("/invite/%s" % token)
    invitation_id = access.invitations()[0]["id"]

    revoked = access_client.post("/api/admin/invitations/%s/revoke" % invitation_id,
                                 headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert revoked.status_code == 409
    resent = access_client.post("/api/admin/invitations/%s/resend" % invitation_id,
                                headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert resent.status_code == 409


def test_a_resend_rotates_the_link_and_the_old_one_dies(access_client, access, admin_secret,
                                                        admin_url, sent):
    _send(access_client)
    first_token = _token_from(sent)
    first_id = access.invitations()[0]["id"]

    resent = access_client.post("/api/admin/invitations/%s/resend" % first_id,
                                headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert resent.status_code == 200, resent.get_data(as_text=True)
    rotated = resent.get_json()["result"]["invitation"]
    assert rotated["id"] != first_id
    second_token = _token_from(sent)
    assert second_token != first_token

    assert access_client.post("/invite/%s" % first_token).status_code == 410
    assert access_client.post("/invite/%s" % second_token).status_code == 200


def test_an_address_that_already_has_a_caller_is_refused(access_client, access, admin_secret,
                                                          admin_url, sent):
    seeded = access.request_from_invitation("A Client", "client@example.test", "inv_seed")
    access.approve(seeded["id"], account="client@example.test")

    again = _send(access_client)

    assert again.status_code == 409
    assert again.get_json()["error"]["detail"]["reason"] == "caller_exists"


def test_an_address_that_is_not_an_address_is_refused_before_anything_is_minted(
        access_client, access, admin_secret, admin_url, sent):
    response = _send(access_client, email="not an address")

    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "destination_invalid"
    assert access.invitations() == []
    assert sent == []


def test_redemption_is_rate_limited_from_one_address(access_client, access, admin_url):
    statuses = [access_client.post("/invite/unknown-token-%d" % attempt).status_code
                for attempt in range(invitations.REDEEM_PER_MINUTE + 1)]

    assert statuses[:-1] == [404] * invitations.REDEEM_PER_MINUTE, statuses
    assert statuses[-1] == 429, statuses


def test_the_admin_list_returns_neither_the_digest_nor_the_token(access_client, access,
                                                                 admin_secret, admin_url,
                                                                 sent):
    _send(access_client)
    token = _token_from(sent)

    listed = access_client.get("/api/admin/invitations",
                               headers={"X-Arsenal-Admin": ADMIN_SECRET})

    assert listed.status_code == 200
    body = listed.get_data(as_text=True)
    assert "digest" not in body
    assert token not in body
    assert invitations.token_digest(token) not in body
    result = listed.get_json()["result"]
    assert result["expiry_days"] == 7 and result["redeem_per_minute"] == 5
    assert result["invitations"][0]["state"] == "sent"


def test_the_admin_routes_are_refused_without_the_admin_header(access_client, access,
                                                               admin_secret):
    for method, path in (("GET", "/api/admin/invitations"),
                         ("POST", "/api/admin/invitations/send"),
                         ("POST", "/api/admin/invitations/inv_x/resend"),
                         ("POST", "/api/admin/invitations/inv_x/revoke")):
        response = access_client.open(path, method=method)
        assert response.status_code == 401, (method, path, response.status_code)
