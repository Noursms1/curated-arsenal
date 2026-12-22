# -*- coding: utf-8 -*-
"""The pilot request: a request and nothing else.

The rules these tests hold: the page takes no file, the record says what the customer claims
about their right to test and never that it was established, every field that matters is
refused by name when it is missing or wrong, and a request issues nothing.
"""
from __future__ import annotations

import datetime

import pytest

from engine import access, pilot


def payload(**over):
    base = {
        "name": "Ada Lovelace",
        "company": "Example Mobile",
        "email": "ada@example.test",
        "package_name": "com.northwind.tickets",
        "claim_type": "exported_component",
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
    return access.FileStateStore(str(tmp_path / "pilot.json"))


# ---------------------------------------------------------------- the record
def test_a_request_records_the_case_and_the_claimed_right(book):
    record = pilot.submit(payload(), book, address_hash="0123456789abcdef")

    assert record["case_id"].startswith("case_")
    assert record["status"] == "requested"
    assert record["requester"]["company"] == "Example Mobile"
    assert record["package_name"] == "com.northwind.tickets"
    assert record["claim_label"] == "An exported component another app can reach"
    assert record["evidence_labels"] == ["A device log (logcat) showing what happened",
                                        "Screenshots of the result"]
    # The right to test is the customer's statement, and the record says so.
    assert record["authorisation"]["basis"] == "client_attested"
    assert record["authorisation"]["claimed"] == "client"
    assert record["authorisation"]["checked"] is False
    assert pilot.list_requests(book)[0]["case_id"] == record["case_id"]


def test_a_request_issues_nothing(book):
    record = pilot.submit(payload(), book)
    assert set(record) == {"requester", "package_name", "claim_type", "claim_label",
                           "evidence_kinds", "evidence_labels", "authorisation", "needed_by",
                           "note", "case_id", "submitted_at", "status", "address_hash", "next"}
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
    ("company", ""),
    ("email", "ada"),
    ("package_name", "Northwind Tickets"),
    ("claim_type", "everything"),
    ("authorisation_basis", "trust me"),
    ("needed_by", ""),
    ("needed_by", "2020-01-01"),
    ("evidence_kinds", []),
])
def test_a_bad_field_is_refused_and_names_itself(field, value):
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(**{field: value}))
    assert refused.value.field == field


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
class MemoryDoc:
    """The two methods the pilot book needs, in memory, so a route test leaves no file."""

    kind = "memory"

    def __init__(self):
        self.doc = None

    def load_doc(self):
        return self.doc

    def save_doc(self, document):
        self.doc = document


@pytest.fixture
def pilot_book(client):
    from app import app

    store = MemoryDoc()
    app.config["ARSENAL_PILOT_BOOK"] = store
    yield store
    app.config.pop("ARSENAL_PILOT_BOOK", None)


def test_the_page_takes_no_file_and_says_so(client):
    page = client.get("/pilot").get_data(as_text=True)
    assert "Do not send an APK" in page
    assert 'type="file"' not in page
    assert 'enctype="multipart/form-data"' not in page
    for field in ("package_name", "claim_type", "authorisation_basis", "needed_by",
                  "evidence_kinds"):
        assert 'name="%s"' % field in page
    assert "Request a proof review" in page


def test_a_request_gets_an_answer_with_its_case_id(client, pilot_book):
    response = client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    assert response.status_code == 201
    page = response.get_data(as_text=True)
    record = pilot.list_requests(pilot_book)[0]
    assert record["case_id"] in page
    assert "client_attested" in page


def test_a_bad_field_comes_back_on_the_page_with_the_value_kept(client, pilot_book):
    response = client.post("/pilot", data=payload(package_name="Not A Package"),
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    page = response.get_data(as_text=True)
    assert "not an Android package name" in page
    assert 'value="Example Mobile"' in page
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
