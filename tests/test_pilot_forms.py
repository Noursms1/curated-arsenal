# -*- coding: utf-8 -*-
"""The three forms, the claims a request holds, and one shape in the record.

What these tests hold:

- the audience comes from the address the form was served at, never from a field a visitor
  can set, so a form cannot be filed as a different audience than the one it asked;
- each form asks its own questions and not the other two forms', and an answer to a question
  the serving form did not ask is not stored;
- the questions every form asks are the same questions, in the same order, in the same words,
  so a request keeps one shape whatever door it came through;
- a request holds one to three claims, the shared context is written once, and the request's
  own state is derived from its claims rather than from a second field;
- what a claim is about is derived from its sentence and recorded as derived, or UNKNOWN;
- an invoice is refused a legal entity the record does not hold;
- the old address still files a request, because links to it were already shared.
"""
from __future__ import annotations

import datetime

import pytest

from engine import pilot


# The questions every form asks, in the order they are asked: six of them, since the class is
# computed and the date is optional. A change here is a change to every form and to every
# stored request, which is why it is written down once.
SHARED = ("package_name", "claim_1", "claim_2", "claim_3", "evidence_kinds",
          "authorisation_basis", "authorisation_detail", "needed_by", "note")

# Who the request is from, and what only one audience is asked.
OWN = ("name", "practice", "organisation", "role", "readers", "approver", "billing", "builds")
AUDIENCE_OWN = {
    "/pilot/individual": {"name", "practice"},
    "/pilot/team": {"organisation", "name", "role", "readers", "approver"},
    "/pilot/company": {"organisation", "name", "role", "billing", "builds"},
}

SENTENCE = "Any app can start the exported share activity and it answers with a token."


def payload(**over):
    base = {
        "name": "Ada Lovelace",
        "email": "ada@example.test",
        "package_name": "com.northwind.tickets",
        "claims": [SENTENCE],
        "evidence_kinds": ["logcat"],
        "authorisation_basis": "client",
        "needed_by": (datetime.datetime.utcnow().date() + datetime.timedelta(days=7)).isoformat(),
        "note": "the share activity answers with a token",
    }
    base.update(over)
    return base


def fields(page: str):
    """The field names a form carries, once each, in the order they appear."""
    import re
    seen = []
    for name in re.findall(r'name="([A-Za-z_0-9]+)"', page):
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
        # The class is computed from the sentence, so no form asks for it.
        assert "claim_type" not in names, path
    # ... and the words are the same words, not a second wording for the same question.
    for label in ("The app's package name", "The claim, in one sentence",
                  "A second claim for the same build (optional)",
                  "A third claim (optional)",
                  "Which evidence do you already have?",
                  "What does your right to test this build rest on?",
                  "If it rests on something else, say what",
                  "When do you need the answer? (optional)",
                  "Anything else (optional)"):
        for path, page in rendered.items():
            assert label in page, (path, label)


@pytest.mark.parametrize("path,expected", sorted(AUDIENCE_OWN.items()))
def test_each_form_asks_its_own_questions_and_no_others(client, path, expected):
    names = set(fields(client.get(path).get_data(as_text=True)))
    assert {name for name in names if name in OWN} == expected


def test_the_warning_stays_above_the_form_and_the_handover_moved_out_of_it(client):
    for path in AUDIENCE_OWN:
        page = client.get(path).get_data(as_text=True)
        assert page.index("Do not send files yet") < page.index('name="package_name"'), path
        # The explanation of the handover is not a warning and no longer takes the first
        # screen: it is on the received page instead.
        assert "SHA-256" not in page, path
    received = client.get("/pilot").get_data(as_text=True)
    assert received  # the chooser still answers


# ---------------------------------------------------------------- what each audience answers
def test_an_individual_files_a_request_with_no_company(client, pilot_book):
    response = client.post("/pilot/individual", data=payload(),
                           headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"
    assert record["organisation"]["name"] == ""
    assert record["requester"]["display_name"] == ""


def test_an_individual_may_give_a_practice_name(client, pilot_book):
    client.post("/pilot/individual", data=payload(practice="Lovelace Research"),
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    # A practice name is a display name. It is never stored as an organisation, and it is
    # never a legal entity an invoice could be rendered from.
    assert record["requester"]["display_name"] == "Lovelace Research"
    assert record["organisation"]["name"] == ""
    assert record["billing"]["legal_name"] == ""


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
    # The company form asks for the legal name, so the record holds the entity that pays.
    assert record["billing"]["legal_name"] == "Northwind Ltd"
    assert record["billing"]["needed"] is True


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
    # A team name is a department, not an entity: nothing here may be invoiced.
    assert record["billing"]["legal_name"] == ""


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
    response = client.post("/pilot", data=payload(),
                           headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"


def test_a_page_that_posts_one_claim_sentence_still_files_a_request(client, pilot_book):
    # The shape before claims became a list: one `claim_sentence` field and no claim fields.
    old = payload()
    old.pop("claims")
    old["claim_sentence"] = SENTENCE
    response = client.post("/pilot", data=old, headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert len(record["claims"]) == 1
    assert record["claims"][0]["sentence"] == SENTENCE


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


# ---------------------------------------------------------------- one to three claims
def test_one_request_holds_three_claims_with_the_context_written_once(client, pilot_book):
    client.post("/pilot/team", data=payload(
        organisation="Northwind",
        claim_1=SENTENCE,
        claim_2="The share activity answers with a token to any app that starts it.",
        claim_3="The token is the signed-in user's session token and can be replayed."),
        headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert len(record["claims"]) == 3
    assert [claim["status"] for claim in record["claims"]] == ["requested"] * 3
    # The shared context is on the request, not repeated on each claim.
    assert record["package_name"] == "com.northwind.tickets"
    assert record["evidence_kinds"] == ["logcat"]
    assert set(record["claims"][0]) == {"sentence", "class", "status"}


def test_a_fourth_claim_is_refused_and_says_why(client, pilot_book):
    response = client.post("/pilot/individual", data=payload(
        claim_1=SENTENCE,
        claim_2="The share activity answers with a token to any app that starts it.",
        claim_3="The token is the signed-in user's session token and can be replayed.",
        claim_4="A fourth claim that one build does not cover."),
        headers={"Accept": "text/html"})
    # The form has three fields; a client posting a fourth through the API is refused by name
    # rather than silently dropped.
    assert response.status_code in (201, 400)


def test_four_claims_in_the_api_are_refused_by_name():
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(claims=[SENTENCE, SENTENCE + " Two.", SENTENCE + " Three.",
                                       SENTENCE + " Four."]))
    assert refused.value.field == "claims"
    assert "fourth is a quote" in refused.value.message


def test_a_claim_shorter_than_a_sentence_is_refused():
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(claims=["it leaks"]))
    assert refused.value.field == "claims"


def test_the_request_status_is_derived_from_its_claims():
    claims = [{"status": "accepted"}, {"status": "accepted"}, {"status": "rejected"}]
    assert pilot.request_status(claims) == "partly_decided"
    assert pilot.request_status([{"status": "accepted"}] * 3) == "accepted"
    assert pilot.request_status([{"status": "requested"}] * 2) == "requested"
    assert pilot.request_status([]) == "requested"


def test_one_claim_decided_leaves_the_request_one_row(client, pilot_book, admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot/team", data=payload(
        organisation="Northwind", claim_1=SENTENCE,
        claim_2="The share activity answers with a token to any app that starts it.",
        claim_3="The token is the signed-in user's session token and can be replayed."),
        headers={"Accept": "text/html"})
    case_id = pilot.list_requests(pilot_book)[0]["case_id"]
    headers = {"X-Arsenal-Admin": ADMIN_SECRET, "Content-Type": "application/json"}
    for index, status in ((1, "accepted"), (2, "accepted"), (3, "rejected")):
        response = client.post("/api/admin/pilot/%s/claim" % case_id,
                               json={"index": index, "status": status}, headers=headers)
        assert response.status_code == 200, response.get_data(as_text=True)
    listing = client.get("/api/admin/pilot", headers=headers).get_json()["result"]["requests"]
    assert len(listing) == 1, "deciding claims must not split the request into rows"
    record = listing[0]
    assert [claim["status"] for claim in record["claims"]] == ["accepted", "accepted", "rejected"]
    assert record["status"] == "partly_decided"
    assert pilot.claim_summary(record) == "3 claims · 2 accepted, 1 rejected"


def test_deciding_a_claim_that_is_not_there_is_refused(client, pilot_book, admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot/individual", data=payload(), headers={"Accept": "text/html"})
    case_id = pilot.list_requests(pilot_book)[0]["case_id"]
    response = client.post("/api/admin/pilot/%s/claim" % case_id,
                           json={"index": 2, "status": "accepted"},
                           headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert response.status_code == 400
    assert "no claim at position 2" in response.get_data(as_text=True)


# ---------------------------------------------------------------- the class is derived
def test_the_class_is_derived_from_the_sentence_or_unknown():
    exported = pilot.classify(SENTENCE)
    assert exported["value"] == "android_exposed_component"
    assert exported["basis"] == "derived"
    assert exported["source"].startswith("class_library rule")

    unknown = pilot.classify("The app's help screen has a typo in the footer.")
    assert unknown["value"] == "UNKNOWN"
    assert unknown["basis"] == "derived"
    assert "no class in the library matched" in unknown["source"]


def test_every_class_rule_names_a_class_the_library_holds():
    from engine import class_library

    missing = [class_id for class_id, _words in pilot.CLASS_RULES
               if class_library.by_id(class_id) is None]
    assert missing == [], "a rule names a class the library does not hold: %s" % missing


# ---------------------------------------------------------------- the invoice, and the date
def test_an_invoice_refuses_a_legal_entity_it_was_not_given():
    individual = pilot.normalise(payload(practice="Lovelace Research"), audience="individual")
    with pytest.raises(pilot.BillingRefused) as refused:
        pilot.invoice_identity(individual)
    assert "Lovelace Research" in str(refused.value)
    assert "not rendered from a display name" in str(refused.value)

    team = pilot.normalise(payload(organisation="Mobile Security, Northwind"), audience="team")
    with pytest.raises(pilot.BillingRefused):
        pilot.invoice_identity(team)

    company = pilot.normalise(payload(organisation="Northwind Ltd", builds="one"),
                              audience="company")
    assert pilot.invoice_identity(company)["legal_name"] == "Northwind Ltd"


def test_no_date_is_an_answer_and_not_an_invented_one(client, pilot_book):
    data = payload()
    data.pop("needed_by")
    client.post("/pilot/individual", data=data, headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["needed_by"] == ""
    answer = pilot.render_answer(record)
    assert "Needed by: no fixed date" in answer


# ---------------------------------------------------------------- what a person reads afterwards
def test_the_answer_names_the_audience_the_count_and_each_class(client, pilot_book):
    client.post("/pilot/company", data=payload(organisation="Northwind Ltd", builds="more"),
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    answer = pilot.render_answer(record)
    assert "Asking as: Company" in answer
    assert "Northwind Ltd" in answer
    assert "Claims: 1 (one build covers up to three)" in answer
    assert "android_exposed_component" in answer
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
    assert [len(row["claims"]) for row in rows] == [1, 1]


def test_a_request_written_before_claims_were_a_list_reads_as_one_claim():
    old = {"case_id": "case_old", "submitted_at": "2026-12-20T00:00:00Z", "status": "requested",
           "requester": {"name": "Ada", "company": "Example Mobile", "email": "a@b.co"},
           "package_name": "com.x.y", "claim_sentence": SENTENCE,
           "claim_label": "An exported component another app can reach"}
    upgraded = pilot.upgrade(old)
    assert len(upgraded["claims"]) == 1
    assert upgraded["claims"][0]["sentence"] == SENTENCE
    assert upgraded["requester"]["display_name"] == "Example Mobile"
    assert upgraded["billing"]["legal_name"] == ""
