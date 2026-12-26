# -*- coding: utf-8 -*-
"""The three forms: one per audience, and one shape in the record.

What these tests hold:

- the audience comes from the address the form was served at, never from a field a visitor
  can set, so a form cannot be filed as a different audience than the one it asked;
- each form asks its own questions and not the other two forms', and an answer to a question
  the serving form did not ask is not stored;
- the questions every form asks are the same questions, in the same order, in the same words,
  so a request keeps one shape whatever door it came through;
- the old address still files a request, because links to it were already shared.
"""
from __future__ import annotations

import datetime
import re

import pytest

from engine import pilot

FIELD = re.compile(r'name="([A-Za-z_]+)"')

# The questions every form asks, in the order they are asked. A change here is a change to
# every form and to every stored request, which is why it is written down once.
SHARED = ("package_name", "claim_sentence", "claim_type", "evidence_kinds",
          "authorisation_basis", "authorisation_detail", "needed_by", "note")

# Who the request is from, and what only one audience is asked.
OWN = ("name", "practice", "organisation", "role", "readers", "approver", "billing", "builds")
AUDIENCE_OWN = {
    "/pilot/individual": {"name", "practice"},
    "/pilot/team": {"organisation", "name", "role", "readers", "approver"},
    "/pilot/company": {"organisation", "name", "role", "billing", "builds"},
}


def payload(**over):
    base = {
        "name": "Ada Lovelace",
        "email": "ada@example.test",
        "package_name": "com.northwind.tickets",
        "claim_sentence": "Any app can start the exported share activity and it answers with a token.",
        "claim_type": "exported_component",
        "evidence_kinds": ["logcat"],
        "authorisation_basis": "client",
        "needed_by": (datetime.datetime.utcnow().date() + datetime.timedelta(days=7)).isoformat(),
        "note": "the share activity answers with a token",
    }
    base.update(over)
    return base


def fields(page: str):
    """The field names a form carries, once each, in the order they appear."""
    seen = []
    for name in FIELD.findall(page):
        if name not in seen:
            seen.append(name)
    return seen


@pytest.fixture
def pilot_book(client):
    from app import app

    book = pilot.MemoryBook()
    app.config["ARSENAL_PILOT_BOOK"] = book
    yield book
    app.config.pop("ARSENAL_PILOT_BOOK", None)


# ---------------------------------------------------------------- the three doors
def test_the_chooser_offers_one_form_per_audience(client):
    page = client.get("/pilot").get_data(as_text=True)
    for audience in ("individual", "team", "company"):
        assert 'href="/pilot/%s"' % audience in page
    assert "Who is asking?" in page
    assert "499 EUR for one build, up to three claims" in page
    # The chooser is not a form: nothing here can be submitted, so nothing is recorded twice.
    assert "<form" not in page
    assert 'type="file"' not in page


@pytest.mark.parametrize("path", sorted(AUDIENCE_OWN))
def test_each_form_is_served_at_its_own_address(client, path):
    page = client.get(path).get_data(as_text=True)
    assert 'action="%s"' % path in page
    assert 'name="idempotency_key"' in page


def test_the_shared_questions_are_identical_on_all_three_forms(client):
    rendered = {path: client.get(path).get_data(as_text=True) for path in AUDIENCE_OWN}
    for path, page in rendered.items():
        names = fields(page)
        assert [name for name in names if name in SHARED] == list(SHARED), path
    # ... and the words are the same words, not a second wording for the same question.
    for label in ("The app's package name", "The claim, in one sentence", "What the claim is about",
                  "Which evidence do you already have?",
                  "What does your right to test this build rest on?",
                  "If it rests on something else, say what", "When do you need the answer?",
                  "Anything else (optional)"):
        for path, page in rendered.items():
            assert label in page, (path, label)


@pytest.mark.parametrize("path,expected", sorted(AUDIENCE_OWN.items()))
def test_each_form_asks_its_own_questions_and_no_others(client, path, expected):
    names = set(fields(client.get(path).get_data(as_text=True)))
    assert {name for name in names if name in OWN} == expected


# ---------------------------------------------------------------- what each audience answers
def test_an_individual_files_a_request_with_no_company(client, pilot_book):
    response = client.post("/pilot/individual", data=payload(),
                           headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"
    assert record["organisation"]["name"] == ""
    assert record["requester"]["company"] == ""


def test_an_individual_may_give_a_practice_name(client, pilot_book):
    client.post("/pilot/individual", data=payload(practice="Lovelace Research"),
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["organisation"]["name"] == "Lovelace Research"
    assert record["requester"]["company"] == "Lovelace Research"


def test_a_team_has_to_name_the_team(client, pilot_book):
    response = client.post("/pilot/team", data=payload(organisation=""),
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "Tell us the team or department" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_a_company_has_to_say_how_many_builds(client, pilot_book):
    response = client.post("/pilot/company", data=payload(organisation="Northwind Ltd"),
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "Choose one of the builds options" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_a_company_answer_is_recorded_with_what_it_asked(client, pilot_book):
    client.post("/pilot/company", data=payload(
        organisation="Northwind Ltd", role="Security lead",
        billing="accounts@northwind.test, PO 4471 required", builds="two_or_three"),
        headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "company"
    assert record["organisation"] == {
        "kind": "company", "name": "Northwind Ltd", "role": "Security lead", "readers": "",
        "approver": "", "billing": "accounts@northwind.test, PO 4471 required",
        "builds": "two_or_three", "builds_label": "Two or three builds"}


def test_a_team_answer_is_recorded_with_what_it_asked(client, pilot_book):
    client.post("/pilot/team", data=payload(
        organisation="Mobile Security, Northwind", role="AppSec lead",
        readers="the Android team, and our CTO", approver="the CTO"),
        headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "team"
    assert record["organisation"]["readers"] == "the Android team, and our CTO"
    assert record["organisation"]["approver"] == "the CTO"
    assert record["organisation"]["billing"] == ""
    assert record["organisation"]["builds"] == ""


# ---------------------------------------------------------------- the audience is the address
def test_the_audience_comes_from_the_address_not_from_the_form(client, pilot_book):
    client.post("/pilot/individual",
                data=payload(audience="company", readers="everyone", builds="more"),
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"
    assert record["organisation"]["readers"] == ""
    assert record["organisation"]["builds"] == ""


def test_an_answer_to_a_question_this_form_did_not_ask_is_not_stored(client, pilot_book):
    client.post("/pilot/team", data=payload(organisation="Northwind", billing="PO 4471",
                                            builds="more"),
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["organisation"]["billing"] == ""
    assert record["organisation"]["builds"] == ""


def test_the_old_address_still_files_a_request(client, pilot_book):
    # A link to /pilot was shared before the split. It records the form it used to serve.
    response = client.post("/pilot", data=payload(company="Example Mobile"),
                           headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"
    assert record["organisation"]["name"] == "Example Mobile"


def test_an_address_that_is_not_a_form_goes_back_to_the_chooser(client, pilot_book):
    response = client.get("/pilot/consultant")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/pilot")
    refused = client.post("/pilot/consultant", data=payload(), headers={"Accept": "text/html"})
    assert refused.status_code == 404
    assert pilot.list_requests(pilot_book) == []


def test_no_query_parameter_changes_the_form_or_the_record(client, pilot_book):
    # The link he opened carried a campaign's tracking parameter. Nothing on this path reads
    # the query string: the audience is the path, and the rest of the URL is not an input.
    tracked = "/pilot/team?audience=company&fbclid=IWAR0abcdefghijklmnop"
    page = client.get(tracked).get_data(as_text=True)
    assert "Request a proof review for a team" in page
    assert 'action="/pilot/team"' in page
    assert "fbclid" not in page
    client.post(tracked, data=payload(organisation="Northwind"), headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "team"


# ---------------------------------------------------------------- what a person reads afterwards
def test_the_answer_names_the_audience_and_its_own_answers(client, pilot_book):
    client.post("/pilot/company", data=payload(organisation="Northwind Ltd", builds="more"),
                headers={"Accept": "text/html"})
    answer = pilot.render_answer(pilot.list_requests(pilot_book)[0])
    assert "Asking as: Company" in answer
    assert "Northwind Ltd" in answer
    assert "Scope asked for: More than three builds" in answer
    assert "client_attested" in answer and "not checked" in answer


def test_the_admin_listing_carries_the_audience_for_each_request(client, pilot_book,
                                                                admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot/individual", data=payload(), headers={"Accept": "text/html"})
    client.post("/pilot/team", data=payload(organisation="Northwind"),
                headers={"Accept": "text/html"})
    listing = client.get("/api/admin/pilot",
                         headers={"X-Arsenal-Admin": ADMIN_SECRET}).get_json()
    rows = listing["result"]["requests"]
    assert [row["audience"] for row in rows] == ["team", "individual"]
    assert rows[0]["audience_label"] == "Team"
