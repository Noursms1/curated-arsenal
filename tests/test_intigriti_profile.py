# -*- coding: utf-8 -*-
"""An Intigriti program as a profile the gate and the pipeline already read.

The point of these tests is not that a dict is built: it is that the gate, the
run planner and the header bootstrap consume it without knowing where it came
from, and that a program which forbids automated tooling, or requires a header
the run cannot form, actually stops a run.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine import intigriti_api, intigriti_profile, pipeline, program_profiles
from engine.intigriti_api import parse_program

# The account question, answered for these tests: they are about the policy gate, the
# rate and the headers, and every plan they make carries this decision so the run path
# is not refusing them for a reason the test is not about.
ELIGIBILITY = {
    "reader": "scan_eligibility/1",
    "handle": "acme",
    "verdict": "allowed",
    "reason": "allowed",
    "note": "",
    "unknown": [],
    "evidence": {},
}


@pytest.fixture(autouse=True)
def _eligibility_decision(monkeypatch):
    real = pipeline.plan

    def plan(*args, **kwargs):
        kwargs.setdefault("eligibility", ELIGIBILITY)
        return real(*args, **kwargs)

    monkeypatch.setattr(pipeline, "plan", plan)


FIXTURES = Path(__file__).parent / "fixtures" / "intigriti"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def profile(name="program_detail.json", username="nour"):
    record = parse_program(fixture(name), fetched_at="2026-12-19T10:00:00Z")
    return intigriti_profile.build_profile(record, username=username)


def test_the_profile_carries_an_automation_permission_at_the_stated_rate():
    built = profile()
    assert built["handle"] == "acme"
    assert built["automation"]["state"] == "allowed"
    assert "5 requests per second" in built["automation"]["quote"]
    assert built["request_rate"]["state"] == "stated"
    assert built["request_rate"]["per_second"] == 5
    assert built["request_rate"]["per_minute"] == 300


def test_the_existing_gate_reads_it_as_a_permission():
    verdict = program_profiles.automation_verdict(profile())
    assert verdict["status"] == "allowed"
    assert verdict["state"] == "allowed"
    assert verdict["needs_validation"] is False
    assert program_profiles.stated_rate_per_second(profile()) == 5


def test_a_null_rate_is_not_stated_and_the_gate_stays_unstated():
    built = profile("program_no_rate.json")
    assert built["automation"]["state"] == "not_stated"
    assert program_profiles.automation_verdict(built) is None
    assert program_profiles.stated_rate_per_second(built) is None
    # The prose still exists for the keyword rules to read.
    assert built["intigriti"]["rules_description"]


def test_a_zero_rate_is_a_prohibition():
    verdict = program_profiles.automation_verdict(profile("program_zero_rate.json"))
    assert verdict["status"] == "blocked"
    assert verdict["state"] == "forbidden"
    assert "zero" in (verdict["message"] or "").lower()


def test_a_program_with_no_rules_carries_no_posture():
    built = profile("program_no_rules.json")
    assert program_profiles.automation_verdict(built) is None
    assert built["notes"]


def test_the_username_placeholder_is_filled_in_the_header_and_user_agent():
    built = profile(username="nour")
    headers, problems = intigriti_profile.headers_of(built)
    assert headers == {"X-Bug-Bounty": "Intigriti-nour"}
    assert problems == []
    agent = [item for item in built["identification"] if item["kind"] == "user_agent"][0]
    assert agent["value"] == "Mozilla/5.0 Intigriti-Researcher/nour"
    # What a run sends carries no placeholder; the intigriti block still records
    # the value as the program published it.
    assert "<username>" not in json.dumps(built["required_headers"])
    assert "<username>" not in json.dumps(built["identification"])


def test_without_a_username_the_header_is_a_problem_not_a_literal():
    """A value with an unfilled placeholder is refused, never sent as itself."""
    built = profile(username=None)
    headers, problems = intigriti_profile.headers_of(built)
    assert "X-Bug-Bounty" not in headers
    assert all("<username>" not in value for value in headers.values())
    assert problems and "username" in problems[0]


def test_a_bare_header_name_is_sent_with_the_username():
    """A program can publish the header with no value at all.

    Coca-Cola's VDP publishes "UA-Intigriti" and nothing else. Refusing it made
    the program permanently unrunnable; the documented form of the same
    requirement is "Name: <username>", so the username is the value.
    """
    headers, problems = intigriti_profile.parse_header_pairs("UA-Intigriti", "noursms")
    assert headers == {"UA-Intigriti": "noursms"}
    assert problems == []


def test_a_bare_header_name_without_a_username_is_still_refused():
    headers, problems = intigriti_profile.parse_header_pairs("UA-Intigriti")
    assert headers == {}
    assert problems and "username" in problems[0]


def test_a_part_that_names_no_header_is_still_reported():
    headers, problems = intigriti_profile.parse_header_pairs("just a value")
    assert headers == {}
    assert problems and "does not name a header" in problems[0]


def test_a_bare_header_name_does_not_block_the_gate_and_the_run_says_what_it_sends():
    import copy

    built = profile(username="noursms")
    with_bare = copy.deepcopy(built)
    with_bare["required_headers"] = {
        "headers": {"UA-Intigriti": "noursms"},
        "problems": [],
        "section": built["required_headers"]["section"],
    }
    gate = pipeline.gate_for(with_bare, attestation=ATTESTATION)
    assert gate["status"] == "allowed"
    assert gate["required_headers"] == {"UA-Intigriti": "noursms"}
    planned = pipeline.plan(report(), TOOLS, profile=with_bare, contracts=CONTRACTS,
                              attestation=ATTESTATION)
    assert "UA-Intigriti: noursms" in (planned.get("sentence") or ""), planned.get("sentence")


def test_more_than_one_required_header_is_read():
    headers, problems = intigriti_profile.parse_header_pairs(
        "X-Bug-Bounty: Intigriti-nour\nX-Research: yes"
    )
    assert headers == {"X-Bug-Bounty": "Intigriti-nour", "X-Research": "yes"}
    assert problems == []


def test_a_user_agent_written_with_its_header_name_is_read():
    entry = intigriti_profile._user_agent_value("User-Agent: Intigriti-nour")
    assert entry == "Intigriti-nour"


def test_safe_harbour_false_is_recorded_and_not_treated_as_a_refusal():
    built = profile("program_no_rate.json")
    assert built["safe_harbour"]["value"] is False
    assert program_profiles.automation_verdict(built) is None
    gate = pipeline.gate_for(built, attestation=ATTESTATION)
    assert gate["status"] == "unstated"
    assert gate["safe_harbour"] is False
    assert gate["safe_harbour_note"]


# --- the pipeline ---------------------------------------------------------

# Every profile built from an Intigriti record now carries the code-of-conduct
# question with it: a run with no attestation is refused. These tests are about
# the rate and the headers a profile produces, not about the gate, so they answer
# the question the way a researcher would; the gate's own refusals are asserted
# in tests/test_intigriti_native.py.
ATTESTATION = {
    "directly_discovered": True,
    "tested_on_target": True,
    "understood": True,
    "ai_used": False,
    "ai_disclosure": "",
}

ENTRIES = [
    {
        "tool_id": "xss_reflected",
        "endpoint": "/search",
        "capability": "xss",
        "method": "GET",
        "parameter": "q",
    }
]
TOOLS = [{"id": "xss_reflected", "name": "XSS Reflected", "deprecated": False}]
CONTRACTS = {
    "xss_reflected": {
        "inputs": [
            {"kind": "positional", "name": "target", "required": True, "type": "string"},
            {"kind": "flag", "name": "parameter", "flags": ["--param"], "type": "string"},
        ]
    }
}


def report():
    return {"host": "api.acme.example", "test_plan": {"entries": ENTRIES}}


def test_the_plan_refuses_a_program_that_forbids_automated_testing():
    planned = pipeline.plan(
        report(), TOOLS, profile=profile("program_zero_rate.json"), contracts=CONTRACTS
    )
    assert planned["state"] == "refused"
    assert planned["reason"] == "program_forbidden"
    assert "zero" in planned["sentence"].lower()


def test_the_plan_refuses_when_a_required_header_cannot_be_formed():
    planned = pipeline.plan(
        report(), TOOLS, profile=profile(username=None), contracts=CONTRACTS
    )
    assert planned["state"] == "refused"
    assert planned["reason"] == "program_header_unreadable"


def test_the_program_rate_is_used_when_the_caller_sets_none():
    planned = pipeline.plan(report(), TOOLS, profile=profile(), contracts=CONTRACTS, attestation=ATTESTATION)
    assert planned["limits"]["per_host_per_minute"] == 300
    assert planned["rate"]["source"] == "profile"
    assert planned["rate"]["per_second"] == 5
    assert "the rate the program states" in planned["sentence"]


def test_a_caller_rate_still_wins():
    planned = pipeline.plan(
        report(), TOOLS, profile=profile(), per_host_per_minute=6, contracts=CONTRACTS,
        attestation=ATTESTATION
    )
    assert planned["limits"]["per_host_per_minute"] == 6
    assert planned["rate"]["source"] == "caller"


def test_a_profile_without_a_number_leaves_the_default():
    planned = pipeline.plan(
        report(), TOOLS, profile=profile("program_no_rate.json"), contracts=CONTRACTS
    )
    assert planned["limits"]["per_host_per_minute"] == pipeline.DEFAULT_PER_HOST_PER_MINUTE
    assert planned["rate"]["source"] == "default"


def test_the_plan_carries_the_headers_a_run_must_send():
    planned = pipeline.plan(report(), TOOLS, profile=profile(), contracts=CONTRACTS, attestation=ATTESTATION)
    assert planned["headers"] == {"X-Bug-Bounty": "Intigriti-nour"}
    assert "X-Bug-Bounty" in planned["sentence"]


def test_the_run_hands_the_headers_to_the_runner():
    planned = pipeline.plan(report(), TOOLS, profile=profile(), contracts=CONTRACTS, attestation=ATTESTATION)
    seen = {}

    def fake_runner(script, argv, timeout=None, **kwargs):
        seen["headers"] = kwargs.get("program_headers")
        return {"status": "ok", "stdout": '{"findings": []}', "exit_code": 0}

    # The route hands the pipeline its approval; a run with none refuses every host it
    # names, so the runner would never be called and this test would measure nothing.
    outcome = pipeline.run(planned, approved_hosts=["api.acme.example"],
                           runner_fn=fake_runner, script_for=lambda _id: "/tmp/tool.py")
    assert outcome["state"] == "ran"
    assert seen["headers"] == {"X-Bug-Bounty": "Intigriti-nour"}
    assert outcome["rate"]["source"] == "profile"


# --- the placeholder is not written one way --------------------------------
@pytest.mark.parametrize(
    "form",
    ["X-Bug-Bounty: <username>", "X-Bug-Bounty: {username}", "X-Bug-Bounty: {Username}"],
)
def test_every_spelling_of_the_username_placeholder_is_filled(form):
    """Live programs publish all three, and one spelling is not the others.

    A client that knows only "<username>" refuses "{Username}" as an unfillable
    header, which on those programs is every run.
    """
    program = intigriti_api.Program(
        program_id="guid",
        handle="acme",
        name="Acme",
        domains=(intigriti_api.Domain(identifier="acme.example", type_name="Url"),),
        rules=intigriti_api.RulesOfEngagement(
            version_id="v1",
            description="Automated testing is permitted.",
            requirements=intigriti_api.TestingRequirements(
                automated_tooling=5, request_header=form
            ),
        ),
        fetched_at="2026-12-19T10:00:00Z",
    )
    built = intigriti_profile.build_profile(program, username="nour")
    headers, problems = intigriti_profile.headers_of(built)
    assert problems == []
    assert headers == {"X-Bug-Bounty": "nour"}


def test_an_unfilled_placeholder_is_still_refused():
    program = intigriti_api.Program(
        program_id="guid",
        handle="acme",
        name="Acme",
        domains=(intigriti_api.Domain(identifier="acme.example", type_name="Url"),),
        rules=intigriti_api.RulesOfEngagement(
            version_id="v1",
            description="Automated testing is permitted.",
            requirements=intigriti_api.TestingRequirements(
                automated_tooling=5, request_header="X-Bug-Bounty: {Username}"
            ),
        ),
        fetched_at="2026-12-19T10:00:00Z",
    )
    built = intigriti_profile.build_profile(program, username=None)
    headers, problems = intigriti_profile.headers_of(built)
    assert headers == {}
    assert problems
