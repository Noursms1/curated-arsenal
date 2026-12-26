# -*- coding: utf-8 -*-
"""The three forms, what each asks, and one shape in the record.

The three field sets are the owner's, and they are not symmetric on purpose:

- **individual** - a name, an email, and what the person wants it for. Nothing else.
- **team** - the team's own name, the program it is working, and an email. Nothing else.
- **company** - the full case form it already had: the entity that pays, who to invoice, how
  many builds, and the case itself.

What these tests hold: the audience comes from the address and never from a field a visitor
can set; each form asks its own questions and no other form's; the company form's case block
is one block asked once, in one order, in one wording; a request keeps one shape whatever door
it came through; the class of a claim is derived and says so, or UNKNOWN; and an invoice is
refused a legal entity the record does not hold.
"""
from __future__ import annotations

import datetime
import re

import pytest

from engine import pilot

# The company form's case block, in order. It is the only form that asks the case now, so this
# is the list that has to stay identical to itself.
CASE = ("package_name", "claim_1", "claim_2", "claim_3", "evidence_kinds",
        "authorisation_basis", "authorisation_detail", "needed_by", "note")

IDENTITY = ("name", "practice", "organisation", "team", "role", "readers", "approver",
            "billing", "builds", "email", "reason", "program")

# What each form asks, exactly. Nothing extra is allowed on the two short forms.
FORM_FIELDS = {
    "/pilot/individual": {"name", "email", "reason"},
    "/pilot/team": {"team", "program", "email"},
    "/pilot/company": {"organisation", "name", "role", "email", "builds", "billing"},
}

SENTENCE = "Any app can start the exported share activity and it answers with a token."


def payload(**over):
    base = {
        "name": "Ada Lovelace",
        "reason": "I want to check one exported activity in a build I am authorised to test.",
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
    seen = []
    for name in re.findall(r'name="([A-Za-z_0-9]+)"', page):
        if name in ("viewport",):
            continue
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
    assert "<form" not in page
    assert 'type="file"' not in page


@pytest.mark.parametrize("path", sorted(FORM_FIELDS))
def test_each_form_is_served_at_its_own_address(client, path):
    page = client.get(path).get_data(as_text=True)
    assert 'action="%s"' % path in page
    assert 'name="idempotency_key"' in page


@pytest.mark.parametrize("path,expected", sorted(FORM_FIELDS.items()))
def test_each_form_asks_exactly_its_own_fields(client, path, expected):
    page = client.get(path).get_data(as_text=True)
    names = set(fields(page)) - {"idempotency_key"}
    assert {name for name in names if name in IDENTITY} == expected, path
    if path == "/pilot/company":
        assert [name for name in fields(page) if name in CASE] == list(CASE)
    else:
        # The two short forms ask no case question at all: no build, no claim, no evidence.
        assert {name for name in names if name in CASE} == set(), path


def test_the_individual_form_is_three_fields(client):
    page = client.get("/pilot/individual").get_data(as_text=True)
    assert fields(page) == ["idempotency_key", "name", "email", "reason"]
    assert "What do you want it for?" in page
    for absent in ("company", "practice", "package_name", "claim_1", "evidence_kinds",
                   "authorisation_basis", "needed_by"):
        assert 'name="%s"' % absent not in page, absent


def test_the_team_form_is_three_fields(client):
    page = client.get("/pilot/team").get_data(as_text=True)
    assert fields(page) == ["idempotency_key", "team", "program", "email"]
    # The name field is the team's, not a person's: it is what the answer is addressed to.
    assert "Your team's name" in page
    assert "The program you are working on" in page
    assert "Your email" in page


def test_the_company_form_keeps_the_case_block(client):
    page = client.get("/pilot/company").get_data(as_text=True)
    names = fields(page)
    assert [name for name in names if name in CASE] == list(CASE)
    for label in ("The app's package name", "The claim, in one sentence",
                  "Which evidence do you already have?",
                  "What does your right to test this build rest on?",
                  "When do you need the answer? (optional)",
                  "Anything else (optional)"):
        assert label in page, label
    assert "claim_type" not in names


def test_the_warning_stays_above_the_form_and_the_handover_moved_out_of_it(client):
    for path in FORM_FIELDS:
        page = client.get(path).get_data(as_text=True)
        assert page.index("Do not send files yet") < page.index('name="idempotency_key"'), path
        assert "SHA-256" not in page, path


# ---------------------------------------------------------------- what each audience answers
def test_an_individual_registers_with_three_fields(client, pilot_book):
    response = client.post("/pilot/individual",
                           data={"name": "Ada Lovelace", "email": "ada@example.test",
                                 "reason": "I want to check one exported activity in my own app."},
                           headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"
    assert record["reason"].startswith("I want to check")
    # No case was asked, so none is invented.
    assert record["claims"] == []
    assert record["package_name"] == ""
    assert record["requester"]["display_name"] == ""


def test_a_team_registers_with_its_name_the_program_and_an_email(client, pilot_book):
    response = client.post("/pilot/team",
                           data={"team": "Northwind Red Team",
                                 "program": "Acme on HackerOne",
                                 "email": "team@northwind.test"},
                           headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "team"
    assert record["program"] == "Acme on HackerOne"
    # The team's own name fills the display name, which is what the answer prints. No person's
    # name is asked, so `name` stays empty; the team name is not an entity, so no organisation.
    assert record["requester"] == {"name": "", "display_name": "Northwind Red Team",
                                   "email": "team@northwind.test"}
    assert record["organisation"]["name"] == ""
    assert record["billing"]["legal_name"] == ""
    assert record["claims"] == []


def test_a_team_registration_with_no_name_is_refused(client, pilot_book):
    response = client.post("/pilot/team",
                           data={"team": "", "program": "Acme on HackerOne",
                                 "email": "team@northwind.test"},
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "name of the team" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_a_team_registration_with_no_email_is_refused(client, pilot_book):
    response = client.post("/pilot/team",
                           data={"team": "Northwind Red Team", "program": "Acme on HackerOne",
                                 "email": ""},
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "does not look like one" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_a_team_registration_with_no_program_is_refused(client, pilot_book):
    response = client.post("/pilot/team",
                           data={"team": "Northwind Red Team", "program": "",
                                 "email": "team@northwind.test"},
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "Tell us the program" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_an_individual_with_no_reason_is_refused(client, pilot_book):
    response = client.post("/pilot/individual",
                           data={"name": "Ada", "email": "ada@example.test", "reason": ""},
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "what you want to use this for" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_the_company_answer_is_recorded_with_what_it_asked(client, pilot_book):
    client.post("/pilot/company", data=payload(
        organisation="Northwind Ltd", role="Security lead",
        billing="accounts@northwind.test, PO 4471 required", builds="two_or_three",
        claim_1=SENTENCE, claim_2="", claim_3=""),
        headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "company"
    assert record["organisation"] == {
        "kind": "company", "name": "Northwind Ltd", "role": "Security lead", "readers": "",
        "approver": "", "billing": "accounts@northwind.test, PO 4471 required",
        "builds": "two_or_three", "builds_label": "Two or three builds"}
    assert record["billing"]["legal_name"] == "Northwind Ltd"
    assert len(record["claims"]) == 1


def test_a_company_has_to_say_how_many_builds(client, pilot_book):
    response = client.post("/pilot/company", data=payload(organisation="Northwind Ltd"),
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "Choose one of the builds options" in response.get_data(as_text=True)
    assert pilot.list_requests(pilot_book) == []


def test_a_company_still_has_to_describe_its_case(client, pilot_book):
    response = client.post("/pilot/company",
                           data={"organisation": "Northwind Ltd", "name": "Ada",
                                 "email": "ada@example.test", "builds": "one",
                                 "package_name": "com.northwind.tickets",
                                 "evidence_kinds": ["logcat"], "authorisation_basis": "client"},
                           headers={"Accept": "text/html"})
    assert response.status_code == 400
    assert "Write the claim in one sentence" in response.get_data(as_text=True)


# ---------------------------------------------------------------- the audience is the address
def test_the_audience_comes_from_the_address_not_from_the_form(client, pilot_book):
    client.post("/pilot/individual",
                data={"name": "Ada", "email": "ada@example.test",
                      "reason": "One exported activity in our own build, that is all.",
                      "audience": "company", "readers": "everyone", "builds": "more"},
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"
    assert record["organisation"]["readers"] == ""
    assert record["organisation"]["builds"] == ""


def test_a_case_sent_to_a_short_form_is_kept_because_it_was_given(client, pilot_book):
    # The form does not ask for a case, but an API client may send one, and a claim that was
    # given is a fact about the request rather than something to throw away.
    client.post("/pilot/individual",
                data={"name": "Ada", "email": "ada@example.test",
                      "reason": "One exported activity in our own build, that is all.",
                      "package_name": "com.northwind.tickets", "claim_1": SENTENCE},
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["package_name"] == "com.northwind.tickets"
    assert len(record["claims"]) == 1


def test_the_old_address_still_files_a_request(client, pilot_book):
    response = client.post("/pilot", data=payload(), headers={"Accept": "text/html"})
    assert response.status_code == 201
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "individual"


def test_a_page_that_posts_one_claim_sentence_still_files_a_request(client, pilot_book):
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
    tracked = "/pilot/team?audience=company&fbclid=IWAR0abcdefghijklmnop"
    page = client.get(tracked).get_data(as_text=True)
    assert "Request a review as a team" in page
    assert 'action="/pilot/team"' in page
    assert "fbclid" not in page
    client.post(tracked, data={"team": "Northwind Red Team", "program": "Acme",
                               "email": "team@northwind.test"},
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["audience"] == "team"


# ---------------------------------------------------------------- one to three claims
def test_one_request_holds_three_claims_with_the_context_written_once(client, pilot_book):
    client.post("/pilot/company", data=payload(
        organisation="Northwind Ltd", builds="one",
        claim_1=SENTENCE,
        claim_2="The share activity answers with a token to any app that starts it.",
        claim_3="The token is the signed-in user's session token and can be replayed."),
        headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert len(record["claims"]) == 3
    assert [claim["status"] for claim in record["claims"]] == ["requested"] * 3
    assert record["package_name"] == "com.northwind.tickets"
    assert set(record["claims"][0]) == {"sentence", "class", "status"}


def test_four_claims_in_the_api_are_refused_by_name():
    with pytest.raises(pilot.PilotError) as refused:
        pilot.normalise(payload(claims=[SENTENCE, SENTENCE + " Two.", SENTENCE + " Three.",
                                       SENTENCE + " Four."],
                                organisation="Northwind Ltd", builds="one"),
                        audience="company",
                        today=datetime.datetime.utcnow().date())
    assert refused.value.field == "claims"
    assert "fourth is a quote" in refused.value.message


def test_the_request_status_is_derived_from_its_claims():
    assert pilot.request_status([{"status": "accepted"}, {"status": "accepted"},
                                 {"status": "rejected"}]) == "partly_decided"
    assert pilot.request_status([{"status": "accepted"}] * 3) == "accepted"
    assert pilot.request_status([{"status": "requested"}] * 2) == "requested"
    assert pilot.request_status([]) == "requested"


def test_one_claim_decided_leaves_the_request_one_row(client, pilot_book, admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot/company", data=payload(
        organisation="Northwind Ltd", builds="one",
        claim_1=SENTENCE,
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
    assert pilot.claim_summary(record) == "3 claims \u00b7 2 accepted, 1 rejected"


def test_deciding_a_claim_that_is_not_there_is_refused(client, pilot_book, admin_secret):
    from conftest import ADMIN_SECRET

    client.post("/pilot/company", data=payload(organisation="Northwind Ltd", builds="one"),
                headers={"Accept": "text/html"})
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
    individual = pilot.normalise({"name": "Ada", "email": "a@b.co",
                                  "reason": "One exported activity in our own build, thanks."},
                                 audience="individual")
    with pytest.raises(pilot.BillingRefused) as refused:
        pilot.invoice_identity(individual)
    assert "not rendered from a display name" in str(refused.value)

    team = pilot.normalise({"team": "Northwind Red Team", "program": "Acme on HackerOne",
                            "email": "team@northwind.test"}, audience="team")
    with pytest.raises(pilot.BillingRefused):
        pilot.invoice_identity(team)

    company = pilot.normalise(payload(organisation="Northwind Ltd", builds="one"),
                              audience="company",
                              today=datetime.datetime.utcnow().date())
    assert pilot.invoice_identity(company)["legal_name"] == "Northwind Ltd"


def test_no_date_is_an_answer_and_not_an_invented_one(client, pilot_book):
    client.post("/pilot/individual",
                data={"name": "Ada", "email": "ada@example.test",
                      "reason": "One exported activity in our own build, that is all."},
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    assert record["needed_by"] == ""
    assert "Needed by: no fixed date" in pilot.render_answer(record)


# ---------------------------------------------------------------- what a person reads afterwards
def test_the_answer_of_a_registration_says_there_is_no_case_yet(client, pilot_book):
    client.post("/pilot/team", data={"team": "Northwind Red Team",
                                     "program": "Acme on HackerOne",
                                     "email": "team@northwind.test"},
                headers={"Accept": "text/html"})
    record = pilot.list_requests(pilot_book)[0]
    answer = pilot.render_answer(record)
    # The team's name is who the answer is addressed to, so it is not "(no name given)".
    assert "From Northwind Red Team <team@northwind.test>" in answer
    assert "Program: Acme on HackerOne" in answer
    assert "Claims: none yet" in answer
    assert "no build named yet" in answer
    assert "team@northwind.test" in answer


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

    client.post("/pilot/individual",
                data={"name": "Ada", "email": "ada@example.test",
                      "reason": "One exported activity in our own build, that is all."},
                headers={"Accept": "text/html"})
    client.post("/pilot/team", data={"team": "Northwind Red Team", "program": "Acme",
                                     "email": "team@northwind.test"},
                headers={"Accept": "text/html"})
    listing = client.get("/api/admin/pilot",
                         headers={"X-Arsenal-Admin": ADMIN_SECRET}).get_json()
    rows = listing["result"]["requests"]
    assert [row["audience"] for row in rows] == ["team", "individual"]
    assert rows[0]["audience_label"] == "Team"
    assert [len(row["claims"]) for row in rows] == [0, 0]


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
