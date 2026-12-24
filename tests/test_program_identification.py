# -*- coding: utf-8 -*-
"""A program's identification header, recorded before its policy is read.

The failure this closes: a run on api.tumblr.com under `automattic` was refused
with "no profile to read the required headers from", because the only place a
required header could live was a full policy profile and nobody had read
Automattic's policy. Automattic's policy turns out to state no identification
requirement at all - the header the app had latched onto is a scope instruction
telling a researcher how to recognise a Tumblr blog - so the refusal was the app
asserting a requirement nobody had read. A record says only what a program's own
policy states, and the seeded ones are CLEAR and Epic Games, whose policies state
the header in those words.

The record is per program, keyed by the handle, and it is data: nothing here
names a program in code, and a program with neither a record nor a profile still
refuses the run rather than sending it unidentified.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import program_headers, program_profiles  # noqa: E402


def _records(tmp_path, programs):
    path = tmp_path / "program_identification.json"
    path.write_text(json.dumps({"version": 1, "programs": programs}), encoding="utf-8")
    return program_profiles.load_identification(str(path))


# ------------------------------------------------------- the seeded record
@pytest.mark.parametrize("program", ["clear", "epicgames"])
def test_the_record_forms_the_header_the_program_asked_for(program):
    block = program_profiles.required_headers(None, handle=None, program=program)
    assert block["headers"] == {"X-Bug-Bounty": "HackerOne-nsmso1"}
    assert block["problems"] == []


def test_a_program_whose_policy_states_no_header_has_no_record():
    """Automattic: the header the app named was a scope instruction, not a requirement."""
    assert program_profiles.identification_record("automattic") is None
    assert program_profiles.identification_record("tumblr") is None


def test_the_header_forms_even_when_the_request_carries_no_handle():
    """The value is written, not a placeholder: a run with no handle still identifies."""
    for handle in (None, "", "someone-else"):
        block = program_profiles.required_headers(None, handle=handle, program="clear")
        assert block["headers"] == {"X-Bug-Bounty": "HackerOne-nsmso1"}, handle
        assert block["problems"] == [], handle


def test_the_record_is_reached_by_the_names_people_use():
    by_handle = program_profiles.identification_record("epicgames")
    assert by_handle is not None
    assert program_profiles.identification_record("  Epic Games ") is by_handle
    assert program_profiles.identification_record("epic") is by_handle


def test_a_record_is_not_a_profile_and_claims_no_policy_was_read():
    """The distinction the refusal rests on: a record says one thing, a profile says a lot."""
    assert program_profiles.get_profile("clear") is None
    record = program_profiles.identification_record("clear")
    assert "automation" not in record
    assert "request_rate" not in record
    assert "ineligible" not in record
    # So the generic rules keep deciding the policy question, exactly as before.
    assert program_profiles.automation_verdict(None) is None


def test_the_record_carries_only_the_header_it_names():
    for program in ("clear", "epicgames"):
        record = program_profiles.identification_record(program)
        assert list(record["headers"]) == ["X-Bug-Bounty"], program


def test_a_script_can_install_the_recorded_header(monkeypatch):
    captured = {}
    monkeypatch.setattr(program_headers, "install", lambda headers: captured.update(headers) or True)
    assert program_headers.install_for_program("clear") is True
    assert captured == {"X-Bug-Bounty": "HackerOne-nsmso1"}


# ------------------------------------------------- the gate stays shut otherwise
def test_a_program_with_neither_a_record_nor_a_profile_still_refuses():
    block = program_profiles.required_headers(None, handle="someone", program="no-such-program")
    assert block["headers"] == {}
    assert block["problems"], "a program with nothing recorded came back clean"
    assert "no profile" in block["problems"][0]
    assert "no identification header" in block["problems"][0]
    assert block["unknown_program"] is True


def test_a_named_program_with_neither_is_still_a_stop_for_a_script():
    with pytest.raises(ValueError) as raised:
        program_headers.install_for_program("no-such-program-at-all", handle="someone")
    assert "no profile" in str(raised.value)
    assert "no identification header" in str(raised.value)


def test_the_refusal_says_where_the_record_goes():
    """The message is read at the moment a run stops, by whoever has to fix it."""
    block = program_profiles.required_headers(None, handle="someone", program="no-such-program")
    message = block["problems"][0]
    assert "config/program_profiles.json" in message
    assert "config/program_identification.json" in message
    assert "'programs'" in message


def test_a_profile_with_no_required_headers_block_named_no_header():
    """Nour's decision, 24 Dec: absence is a reading, not an unanswerable question.

    This used to refuse, and it refused every program whose policy asks for an
    email alias rather than a header - spacexsi, cloudflare, amazonvrp - so no
    run could start on any program the automation gate allowed. The profile was
    read and it names no header; the run carries none and the record says which
    reading produced that.
    """
    block = program_profiles.required_headers({"handle": "x"}, handle="someone")
    assert block["problems"] == [], block
    assert block["state"] == program_profiles.STATE_POLICY_NAMED_NONE, block
    note = program_profiles.identification_note(block)
    assert note == program_profiles.IDENTIFICATION_NAMED_NONE
    assert "names no identification header" in note


# ------------------------------------------ the mechanism is general, not a case
def test_a_placeholder_in_a_record_renders_like_one_in_a_profile(tmp_path):
    records = _records(tmp_path, {
        "example": {"handle": "example", "headers": {"X-Bug-Bounty": "HackerOne-<username>"}},
    })
    assert program_profiles.identification_record("example", records) is not None
    rendered, problem = program_profiles.render_required_value(
        records["programs"]["example"]["headers"]["X-Bug-Bounty"], "nour", "X-Bug-Bounty")
    assert problem is None
    assert rendered == "HackerOne-nour"


def test_a_record_whose_value_cannot_be_formed_is_a_problem_not_a_silent_send(tmp_path):
    records = _records(tmp_path, {
        "example": {"handle": "example", "headers": {"X-Bug-Bounty": "<token>"}},
    })
    block = program_profiles._render_required_block(records["programs"]["example"], "nour")
    assert block["headers"] == {}
    assert block["problems"], "a header that cannot be formed came back as a header to send"


def test_an_empty_records_file_is_no_record_rather_than_an_error(tmp_path):
    path = tmp_path / "program_identification.json"
    path.write_text(json.dumps({"version": 1, "programs": {}}), encoding="utf-8")
    loaded = program_profiles.load_identification(str(path))
    assert program_profiles.identification_record("clear", loaded) is None


def test_a_records_file_with_no_programs_object_is_an_error(tmp_path):
    path = tmp_path / "program_identification.json"
    path.write_text(json.dumps({"version": 1}), encoding="utf-8")
    with pytest.raises(ValueError):
        program_profiles.load_identification(str(path))


def test_the_shipped_records_file_is_readable_and_keyed_by_handle():
    payload = program_profiles.load_identification()
    for handle, record in payload["programs"].items():
        assert record.get("handle") == handle
        assert record.get("name")
        assert isinstance(record.get("headers"), dict) and record["headers"]


# ------------------------------------- the four states are four sentences
def test_a_policy_that_states_no_requirement_is_not_an_unknown():
    """The distinction the gate exists for: read and silent is not "not established"."""
    block = program_profiles.required_headers(
        {"handle": "x", "required_headers": {"explicitly_none": True, "problems": []}})
    assert block["headers"] == {} and block["problems"] == []
    assert block["state"] == program_profiles.STATE_POLICY_STATES_NONE
    note = program_profiles.identification_note(block)
    assert note == program_profiles.IDENTIFICATION_NOT_REQUIRED
    assert "not established" not in note


def test_a_policy_nobody_has_read_says_identification_was_not_established():
    block = program_profiles.required_headers(None, handle="someone", program="no-such-program")
    assert block["state"] == program_profiles.STATE_POLICY_NOT_READ
    note = program_profiles.identification_note(block)
    assert note == program_profiles.IDENTIFICATION_NOT_ESTABLISHED
    assert "not been read" in note


def test_a_requirement_that_was_sent_and_one_that_was_recorded_read_differently():
    from_profile = program_profiles.required_headers(
        {"handle": "wolt", "required_headers": {"headers": {"X-HackerOne-Research": "<username>"}}},
        handle="nsmso1")
    from_record = program_profiles.required_headers(None, handle=None, program="clear")
    assert from_profile["state"] == program_profiles.STATE_POLICY_REQUIRES
    assert from_record["state"] == program_profiles.STATE_IDENTIFICATION_RECORDED
    assert "policy states an identification requirement" in program_profiles.identification_note(from_profile)
    assert "recorded outside a profile" in program_profiles.identification_note(from_record)


def test_a_policy_that_named_no_header_is_its_own_state():
    """The state is the reading, and it is not the one where nobody checked.

    `policy_read_unanswered` is still what a run whose policy could not be read
    says; a profile that was read and named nothing says `policy_named_none`.
    The two are kept apart so a reader can tell "the policy asked for nothing"
    from "nobody established what it asked for".
    """
    block = program_profiles.required_headers({"handle": "x"}, handle="someone")
    assert block["state"] == program_profiles.STATE_POLICY_NAMED_NONE
    note = program_profiles.identification_note(block)
    assert note == program_profiles.IDENTIFICATION_NAMED_NONE
    assert note != program_profiles.IDENTIFICATION_UNANSWERED
    assert "names no identification header" in note


# ------------------------- the policy read for the run, not a cached reading
def _detail(policy, item, **extra):
    record = {
        "handle": "automattic",
        "name": "Automattic",
        "policy": policy,
        "brief": {"items": [item]},
        "assets": [],
        "exclusions": [],
        "policy_source": "program",
    }
    record.update(extra)
    return record


def test_a_policy_read_for_the_run_that_names_nothing_is_not_an_unknown(monkeypatch):
    """The badge's own reading, taken again at run time, is the gate's answer."""
    import app as A
    from engine import hackerone_api, program_automation

    calls = []

    def fetch(handle, username, token, **kwargs):
        calls.append((handle, kwargs))
        return _detail("Automattic's policy, which says nothing about headers.",
                       {"id": "required_identification", "state": "not_stated", "quotes": []})

    monkeypatch.setattr(hackerone_api, "fetch_program_detail", fetch)
    monkeypatch.setattr(A, "_require_hackerone_credentials", lambda: ("someone", "token"))

    block = A._identification_from_policy("automattic", "hackerone", "nsmso1")
    assert block["state"] == program_profiles.STATE_POLICY_READ_SILENT
    assert block["headers"] == {} and block["problems"] == []
    assert calls and calls[0][1].get("fresh") is True, "the run read the module's cache"
    digest = program_automation.policy_hash(
        program_automation.policy_text(policy="Automattic's policy, which says nothing about headers."))
    assert block["snapshot"]["sha256"] == digest
    note = program_profiles.identification_note(block)
    assert note.startswith("no identification requirement in the program's policy")
    assert digest in note


def test_a_policy_that_names_a_header_refuses_and_says_the_value_needs_a_record(monkeypatch):
    import app as A
    from engine import hackerone_api

    monkeypatch.setattr(
        hackerone_api, "fetch_program_detail",
        lambda *a, **k: _detail(
            "Any traffic must carry X-Bug-Bounty: HackerOne-<username>.",
            {"id": "required_identification", "state": "stated",
             "quote": "X-Bug-Bounty: HackerOne-<username>", "quotes": ["X-Bug-Bounty: HackerOne-<username>"]}))
    monkeypatch.setattr(A, "_require_hackerone_credentials", lambda: ("someone", "token"))

    block = A._identification_from_policy("automattic", "hackerone", None)
    assert block["state"] == program_profiles.STATE_IDENTIFICATION_NAMED_IN_PROSE
    assert block["headers"] == {}
    assert "config/program_identification.json" in block["problems"][0]
    assert block["quotes"] == ["X-Bug-Bounty: HackerOne-<username>"]


def test_a_read_that_fails_refuses_with_its_reason_and_never_falls_back(monkeypatch):
    import app as A
    from engine import hackerone_api

    def boom(*a, **k):
        raise hackerone_api.HackerOneUnavailable("HackerOne could not be reached")

    monkeypatch.setattr(hackerone_api, "fetch_program_detail", boom)
    monkeypatch.setattr(A, "_require_hackerone_credentials", lambda: ("someone", "token"))

    block = A._identification_from_policy("automattic", "hackerone", None)
    assert block["state"] == program_profiles.STATE_POLICY_READ_FAILED
    assert block["headers"] == {}
    assert "could not be reached" in block["problems"][0]
    assert "not established" in program_profiles.identification_note(block)


def test_a_program_that_publishes_no_policy_refuses_rather_than_proceeding(monkeypatch):
    import app as A
    from engine import hackerone_api

    monkeypatch.setattr(hackerone_api, "fetch_program_detail",
                        lambda *a, **k: _detail(None, {"id": "required_identification"}))
    monkeypatch.setattr(A, "_require_hackerone_credentials", lambda: ("someone", "token"))

    block = A._identification_from_policy("automattic", "hackerone", None)
    assert block["state"] == program_profiles.STATE_POLICY_READ_FAILED
    assert "no policy text" in block["problems"][0]


def test_the_refusal_words_the_two_cases_differently():
    """A requirement that could not be formed is not the same as a gap in this run."""
    import app as A

    required = A._identification_denied({
        "headers": {}, "problems": ["the header 'X-Bug-Bounty' names your username"],
        "state": program_profiles.STATE_POLICY_REQUIRES})
    assert "requires a header this run cannot form" in required.message

    unread = A._identification_denied({
        "headers": {}, "problems": ["no profile or record exists for this program"],
        "state": program_profiles.STATE_POLICY_NOT_READ})
    assert "identification was not established" in unread.message
    assert "requires a header" not in unread.message
    assert unread.detail["identification_state"] == program_profiles.STATE_POLICY_NOT_READ


def test_every_identification_state_is_a_different_sentence():
    states = [
        program_profiles.STATE_POLICY_STATES_NONE,
        program_profiles.STATE_POLICY_REQUIRES,
        program_profiles.STATE_IDENTIFICATION_RECORDED,
        program_profiles.STATE_POLICY_NOT_READ,
        program_profiles.STATE_IDENTIFICATION_UNANSWERED,
        program_profiles.STATE_POLICY_READ_SILENT,
        program_profiles.STATE_POLICY_READ_FAILED,
        program_profiles.STATE_IDENTIFICATION_NAMED_IN_PROSE,
    ]
    notes = [program_profiles.identification_note({"state": state, "snapshot": {"sha256": "x"},
                                                   "problems": ["why"]}) for state in states]
    assert len(set(notes)) == len(states), notes


# ---------------------------------------- the recon routes follow the same rule
def test_the_recon_route_refuses_when_nothing_read_the_policy(client, auth):
    """No policy read, no record, no profile: the run does not go out unidentified."""
    from conftest import PROGRAM, SCOPE_HOST

    response = client.post("/api/workflow/recon",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert response.status_code == 403, response.get_data(as_text=True)
    detail = response.get_json()["error"]["detail"]
    # This fixture's program is reached through HackerOne and the test deployment
    # carries no key, so the read was attempted and could not happen: that is a
    # failed read, not an unread program, and the two are different states.
    assert detail["identification_state"] == program_profiles.STATE_POLICY_READ_FAILED
    assert "could not be read for this run" in detail["problems"][0]
    assert "identification was not established" in response.get_json()["error"]["message"]
    assert "requires a header" not in response.get_json()["error"]["message"]


def test_an_engagement_that_carries_a_policy_is_read_like_any_other(monkeypatch):
    """The document the run is authorised by is a policy read for that run."""
    import app as A

    text = "Rules of engagement. Nothing here asks for an identification header."
    monkeypatch.setattr(A, "_policy_from_engagement", lambda program: text)
    block = A._identification_from_policy("test-program", "engagement", None)
    assert block["state"] == program_profiles.STATE_POLICY_READ_SILENT
    assert block["headers"] == {} and block["problems"] == []
    assert block["snapshot"]["sha256"]
    assert "engagement" in block["snapshot"]["source"]
    assert "no identification requirement" in program_profiles.identification_note(block)


def test_an_engagement_that_names_a_header_refuses(monkeypatch):
    import app as A

    text = "All testing traffic must carry X-Bug-Bounty: HackerOne-<username>."
    monkeypatch.setattr(A, "_policy_from_engagement", lambda program: text)
    block = A._identification_from_policy("test-program", "engagement", None)
    assert block["state"] == program_profiles.STATE_IDENTIFICATION_NAMED_IN_PROSE
    assert block["headers"] == {}
    assert "config/program_identification.json" in block["problems"][0]
