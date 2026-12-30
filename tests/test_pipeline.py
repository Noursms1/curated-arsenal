# -*- coding: utf-8 -*-
"""The scan pipeline: the gate first, then a visible plan, then bounded runs.

No test here starts a process or opens a socket. The runner is replaced, the
contracts are replaced, and the clock is replaced, so what is checked is the
decision each step makes.
"""
from __future__ import annotations

import json

import pytest

from engine import pipeline, scan_eligibility

TOOLS = [
    {"id": "xss_stored", "name": "XSS Stored", "category": "Web", "deprecated": False},
    {"id": "idor_test", "name": "IDOR Test", "category": "Web", "deprecated": False},
    {"id": "retired_tool", "name": "Retired", "category": "Web", "deprecated": True},
]

# The approval the route hands the pipeline: `app.py` passes the run's target, read as a
# host. A run with no approval refuses every host it names, so a test that expects a check
# to run has to pass the list the route would pass - and `tests/test_pipeline_scope.py`
# pins the refusal for the run that has none.
APPROVED = ["app.example"]

CONTRACTS = {
    "xss_stored": {
        "inputs": [
            {"kind": "positional", "name": "target", "required": True, "type": "string"},
            {"kind": "flag", "name": "parameter", "flags": ["--param"], "type": "string"},
        ]
    },
    "idor_test": {
        "inputs": [
            {"kind": "positional", "name": "target", "required": True, "type": "string"},
            {"kind": "flag", "name": "resource", "flags": ["--resource"], "required": False,
             "default": "items", "type": "string"},
        ]
    },
}


def _report(entries):
    return {
        "target": "app.example",
        "host": "app.example",
        "apex": "example",
        "test_plan": {"entries": entries},
    }


REAL_TOOL_SHAPE = pipeline.tool_shape


@pytest.fixture(autouse=True)
def _permissive_tool_shape(monkeypatch):
    """These tests are about the cap, the rate and the counts, not the write policy."""
    monkeypatch.setattr(
        pipeline, "tool_shape",
        lambda tool_id, script_for=None: {"writes": False, "counts": True, "reason": None},
    )


def _entry(tool_id="xss_stored", endpoint="/search", parameter="q", method="GET"):
    return {
        "tool_id": tool_id,
        "endpoint": endpoint,
        "parameter": parameter,
        "parameter_in": "query",
        "method": method,
        "capability": "xss",
        "check": "text",
        "why": "a reflected parameter is where a script lands",
    }


# A program whose requirements were read, and which says it requires no header.
# A plan for a program with no profile at all is now refused, so a test that is
# about planning rather than about the gate names this decision explicitly. It is
# not a blanket: every test below still states the program it plans for.
NO_HEADER = {"required_headers": {"headers": {}, "problems": [], "explicitly_none": True}}


ELIGIBILITY = {
    "reader": "scan_eligibility/1",
    "handle": "acme",
    "verdict": "allowed",
    "reason": "allowed",
    "note": "",
    "unknown": [],
    "evidence": {},
}


def _plan(report, tools, **kwargs):
    """pipeline.plan for a program whose header and eligibility questions are answered."""
    kwargs.setdefault("profile", NO_HEADER)
    kwargs.setdefault("eligibility", ELIGIBILITY)
    return pipeline.plan(report, tools, **kwargs)


def _profile(state="forbidden", quote="Automated scanning is not permitted."):
    return {
        "handle": "acme",
        "name": "Acme",
        "automation": {"state": state, "quote": quote, "section": "Rules"},
    }


def test_a_plan_with_no_eligibility_decision_is_refused():
    """The account question is asked beside the policy question, and no answer is unknown."""
    planned = pipeline.plan(_report([_entry()]), TOOLS, contracts=CONTRACTS,
                            detection_only=False, profile=NO_HEADER)
    assert planned["state"] == "refused"
    assert planned["reason"] == "eligibility_not_decided"
    assert planned["checks"] == []
    assert planned["eligibility"] is None
    assert "policy is not evidence" in planned["sentence"]


def test_a_paused_program_is_refused_by_the_decision_the_eligibility_reader_made():
    """The run path does not decide eligibility: it carries the decision and obeys it."""
    paused = scan_eligibility.decision(
        "acme",
        {"state": "open", "submission_state": "paused", "offers_bounties": True},
        {"handle": "acme", "automation": {"state": "allowed",
                                          "quote": "Automated scanning is permitted.",
                                          "section": "Rules"},
         "policy_read": {"at": "2026-12-30T08:00:00Z"}},
        [{"asset_identifier": "app.example", "asset_type": "URL"}],
        verified_at="2026-12-30T08:00:00Z")
    assert paused["verdict"] == "blocked"
    planned = pipeline.plan(_report([_entry()]), TOOLS, contracts=CONTRACTS,
                            detection_only=False, profile=NO_HEADER, eligibility=paused)
    assert planned["state"] == "refused"
    assert planned["reason"] == "program_not_open"
    assert "paused" in planned["sentence"]
    assert planned["checks"] == []


def _decision(profile: dict, record: dict = None) -> dict:
    """A decision from the reader, for a program read two hours ago."""
    import datetime

    moment = (datetime.datetime.now(datetime.timezone.utc)
              - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    profile = dict(profile)
    profile.setdefault("handle", "acme")
    profile.setdefault("name", "Acme")
    profile.setdefault("source", {"url": "https://hackerone.com/acme", "fetched_at": moment,
                                  "retrieved_via": "HackerOne public program record (team.policy)"})
    profile.setdefault("policy_read", {"at": moment, "sha256": "a" * 64})
    return scan_eligibility.decision(
        "acme",
        record or {"handle": "acme", "name": "Acme", "state": "public_mode",
                   "submission_state": "open", "offers_bounties": True},
        profile,
        [{"asset_identifier": "app.example", "asset_type": "URL"}],
        verified_at=moment)


def test_a_silent_policy_is_refused_by_the_same_decision():
    silent = _decision({"automation": {"state": "not_stated", "quote": None,
                                       "section": "Program Rules"}})
    assert silent["verdict"] == "blocked"
    assert silent["reason"] == "automation_not_stated"
    planned = pipeline.plan(_report([_entry()]), TOOLS, contracts=CONTRACTS,
                            detection_only=False, profile=NO_HEADER, eligibility=silent)
    assert planned["state"] == "refused"
    assert planned["reason"] == "automation_not_stated"


def test_a_plan_with_an_allowed_decision_is_ready_and_carries_it():
    planned = _plan(_report([_entry()]), TOOLS, contracts=CONTRACTS, detection_only=False)
    assert planned["state"] == "ready"
    assert planned["eligibility"]["verdict"] == "allowed"


def test_a_hand_built_plan_with_no_eligibility_decision_does_not_run():
    """A caller that builds the plan itself cannot skip the gate by leaving a key out."""
    planned = {"state": "ready", "gate": {"status": "allowed"},
               "limits": {"workers": 1, "max_requests": 1, "check_timeout_seconds": 5},
               "checks": [{"check_id": "c1", "tool_id": "xss_stored", "host": "app.example",
                           "url": "https://app.example/", "endpoint": "/", "argv": []}],
               "class_runs": []}
    result = pipeline.run(planned, approved_hosts=APPROVED, target="app.example",
                          runner_fn=lambda *a, **k: {}, script_for=lambda tool: "/tmp/x.py")
    assert result["state"] == "refused"
    assert result["reason"] == "eligibility_not_decided"
    assert result["attempted"] == 0


def test_a_program_with_no_profile_at_all_is_refused_before_anything_is_planned():
    """The state the system now forbids, covered from the side that matters.

    Absence is not a decision. A program we have not read is not a program that
    requires nothing, so a plan for it is refused and the refusal names the
    program rather than a missing field.
    """
    planned = pipeline.plan(_report([_entry()]), TOOLS, contracts=CONTRACTS,
                            detection_only=False)
    assert planned["gate"]["status"] == "blocked"
    assert planned["gate"].get("reason") == "program_header_unreadable"
    assert "no profile or record exists for this program" in " ".join(
        planned["gate"].get("header_problems") or [])
    assert planned.get("checks") == []


def test_a_profile_that_forbids_automation_refuses_in_its_own_words():
    planned = _plan(_report([_entry()]), TOOLS, profile=_profile(), contracts=CONTRACTS, detection_only=False)
    assert planned["state"] == "refused"
    assert planned["reason"] == "program_forbidden"
    # The profile's sentence, not a paraphrase of it.
    assert "Automated scanning is not permitted." in planned["sentence"]
    assert planned["checks"] == []


def test_the_plan_shows_the_cap_the_workers_and_the_timeout_before_it_runs():
    planned = _plan(
        _report([_entry()]), TOOLS, max_checks=3, workers=2, check_timeout=45,
        per_host_per_minute=6, contracts=CONTRACTS,
    )
    assert planned["state"] == "ready"
    assert planned["limits"] == {
        "max_checks": 3, "workers": 2, "check_timeout_seconds": 45, "per_host_per_minute": 6,
        "max_requests": pipeline.DEFAULT_MAX_REQUESTS,
    }
    assert "the run stops at %d requests" % pipeline.DEFAULT_MAX_REQUESTS in planned["sentence"]
    assert "3 check(s) would run" in planned["sentence"] or "1 check(s) would run" in planned["sentence"]
    # The parameter travels in the URL as well: a tool that tests a parameter
    # needs one to test, and the endpoint alone has none.
    assert planned["checks"][0]["argv"] == ["https://app.example/search?q=1", "--param", "q"]


def test_the_cap_is_counted_and_the_overage_is_named():
    entries = [_entry(endpoint="/p%d" % index, parameter="q") for index in range(5)]
    planned = _plan(_report(entries), TOOLS, max_checks=2, contracts=CONTRACTS, detection_only=False)
    assert planned["planned"] == 2
    assert planned["over_cap"] == 3
    assert "over this run's cap of 2" in planned["sentence"]


def test_a_check_the_contracts_cannot_fill_is_skipped_with_its_reason():
    contracts = {"xss_stored": {"inputs": [
        {"kind": "flag", "name": "target", "flags": ["--url"], "required": True},
        {"kind": "flag", "name": "api_key", "flags": ["--api-key"], "required": True},
    ]}}
    planned = _plan(_report([_entry()]), TOOLS, contracts=contracts)
    assert planned["checks"] == []
    assert planned["skipped"], "the check must be named, not dropped"
    assert "api_key" in planned["skipped"][0]["why_not"]
    assert planned["state"] == "nothing_to_run"


def test_a_tool_that_left_the_catalogue_is_skipped_not_run():
    planned = _plan(_report([_entry(tool_id="retired_tool")]), TOOLS, contracts=CONTRACTS, detection_only=False)
    assert planned["skipped"][0]["why_not"] == "the tool the map names is not in the live catalogue"


def test_build_argv_fills_the_target_the_parameter_and_the_method():
    built = pipeline.build_argv(
        "xss_stored", "https://app.example/search", parameter="q", method="post",
        contracts=CONTRACTS,
    )
    assert built == {"argv": ["https://app.example/search", "--param", "q"], "missing": None}


def test_a_run_merges_findings_and_a_failed_check_becomes_a_diagnostic():
    planned = _plan(
        _report([_entry(), _entry(tool_id="idor_test", endpoint="/item", parameter="id")]),
        TOOLS, contracts=CONTRACTS,
    )
    assert planned["planned"] == 2

    def fake_runner(script, argv, timeout=None, **kwargs):
        if "idor_test" in script:
            return {"status": "error", "exit_code": 1, "stdout": "", "stderr": "boom",
                    "timed_out": False, "duration_ms": 5}
        return {
            "status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 7,
            "stdout": json.dumps({"findings": [
                {"title": "Reflected script in q", "severity": "high", "detail": "q echoed"}
            ]}),
            "stderr": "",
        }

    outcome = pipeline.run(
        planned,
        approved_hosts=APPROVED, target="app.example",
        runner_fn=fake_runner,
        script_for=lambda tool_id: "/fake/%s.py" % tool_id,
        sleeper=lambda seconds: None,
    )
    assert outcome["ran"] == 1
    assert outcome["could_not_run"] == 1
    assert len(outcome["findings"]) == 1
    assert outcome["findings"][0]["severity"] == "high"
    assert outcome["diagnostics"][0]["tool_id"] == "idor_test"
    assert "2 check(s) ran" not in outcome["sentence"]


def test_a_check_whose_script_is_missing_is_not_checked_not_clean():
    planned = _plan(_report([_entry()]), TOOLS, contracts=CONTRACTS, detection_only=False)
    outcome = pipeline.run(
        planned,
        approved_hosts=APPROVED, target="app.example",
        runner_fn=lambda *a, **k: pytest.fail("a missing script must not be run"),
        script_for=lambda tool_id: None,
        sleeper=lambda seconds: None,
    )
    assert outcome["findings"] == []
    assert outcome["diagnostics"][0]["status"] == "not_checked"
    assert "not on this deployment" in outcome["diagnostics"][0]["message"]


def test_checks_against_one_host_are_spaced_by_the_rate():
    entries = [_entry(endpoint="/p%d" % index) for index in range(3)]
    planned = _plan(
        _report(entries), TOOLS, per_host_per_minute=2, workers=1, contracts=CONTRACTS,
    )
    waits = []

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "stdout": json.dumps({"findings": []}), "stderr": "",
                "exit_code": 0, "timed_out": False, "duration_ms": 1}

    pipeline.run(
        planned,
        approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
        script_for=lambda tool_id: "/fake/x.py",
        sleeper=waits.append,
    )
    # Two a minute is one every 30 seconds: the first check waits for nothing,
    # the second about 30 seconds, the third about 60.
    assert len(waits) == 2, waits
    assert 25 <= waits[0] <= 31, waits
    assert 55 <= waits[1] <= 61, waits


def test_a_refused_plan_runs_nothing():
    planned = _plan(_report([_entry()]), TOOLS, profile=_profile(), contracts=CONTRACTS, detection_only=False)
    outcome = pipeline.run(
        planned,
        approved_hosts=APPROVED, runner_fn=lambda *a, **k: pytest.fail("a refused plan must not run"),
        sleeper=lambda seconds: None,
    )
    assert outcome["state"] == "refused"
    assert outcome["findings"] == [] and outcome["attempted"] == 0


def test_the_recon_route_returns_the_plan_before_it_runs(client, auth, monkeypatch):
    """The cap, the concurrency and the checks are visible while nothing has
    been sent: the plan comes back from the same route the run comes from."""
    import app as app_module
    from conftest import PROGRAM, SCOPE_HOST
    from engine import program_profiles

    # This route reads the program's profile, and a program with no profile is
    # now refused. The program here is one whose requirements were read and say
    # it requires no header - the decision, stated, rather than an absence.
    monkeypatch.setattr(program_profiles, "get_profile", lambda program: dict(NO_HEADER))
    report = _report([_entry()])
    report["findings"] = []
    monkeypatch.setattr(app_module.recon, "run", lambda *a, **k: dict(report))
    response = client.post(
        "/api/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "pipeline_plan": True,
              "max_checks": 2, "workers": 1},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]
    planned = body["pipeline"]
    assert planned["state"] in ("ready", "nothing_to_run"), planned
    assert planned["limits"]["max_checks"] == 2
    assert planned["limits"]["workers"] == 1


def test_a_tool_that_counts_says_so_and_the_run_sums_it():
    planned = _plan(_report([_entry()]), TOOLS, contracts=CONTRACTS, detection_only=False)

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 4,
                "stdout": json.dumps({"findings": [], "requests_sent": 7}), "stderr": ""}

    outcome = pipeline.run(planned, approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
                           script_for=lambda tool_id: "/fake/x.py", sleeper=lambda s: None)
    assert outcome["requests"]["sent"] == 7
    assert outcome["requests"]["counted"]["reported"] == 1
    assert "7 request(s) were sent" in outcome["sentence"]


def test_a_connection_only_tool_counts_as_one_and_the_sentence_says_which():
    """A port scan sends connections, not requests, and a cap that reads
    complete when it is not is the lie the audit removed from the tools."""
    tools = TOOLS + [{"id": "port_scanner", "name": "Port Scanner", "category": "Network",
                      "deprecated": False}]
    contracts = dict(CONTRACTS)
    contracts["port_scanner"] = {"inputs": [
        {"kind": "positional", "name": "target", "required": True, "type": "string"}]}
    planned = _plan(_report([_entry(tool_id="port_scanner", parameter=None)]), tools,
                            contracts=contracts)

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 2,
                "stdout": json.dumps({"findings": []}), "stderr": ""}

    outcome = pipeline.run(planned, approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
                           script_for=lambda tool_id: "/fake/x.py", sleeper=lambda s: None)
    assert outcome["requests"]["sent"] == 1
    assert outcome["requests"]["counted"]["one_connection"] == 1
    assert "opens sockets" in outcome["sentence"]


def test_the_request_cap_stops_the_run_and_names_what_was_not_started():
    entries = [_entry(endpoint="/p%d" % index) for index in range(4)]
    planned = _plan(_report(entries), TOOLS, max_requests=5, workers=1,
                            contracts=CONTRACTS, detection_only=False)

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                "stdout": json.dumps({"findings": [], "requests_sent": 3}), "stderr": ""}

    outcome = pipeline.run(planned, approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
                           script_for=lambda tool_id: "/fake/x.py", sleeper=lambda s: None)
    # The first check reports three requests. The next would take the run to six
    # against a cap of five, so it is never started: the cap is paid before a
    # check starts, not discovered after it finishes.
    assert outcome["requests"]["sent"] == 3
    assert outcome["requests"]["left_over_checks"] == 3
    assert "were not started because the cap was reached" in outcome["sentence"]


def test_a_check_that_crosses_the_cap_is_named_with_what_it_sent():
    """A running check cannot be recalled, so the crossing is reported, not hidden."""
    entries = [_entry(endpoint="/p%d" % index) for index in range(2)]
    planned = _plan(_report(entries), TOOLS, max_requests=4, workers=1,
                            contracts=CONTRACTS, detection_only=False)

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                "stdout": json.dumps({"findings": [], "requests_sent": 9}), "stderr": ""}

    outcome = pipeline.run(planned, approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
                           script_for=lambda tool_id: "/fake/x.py", sleeper=lambda s: None)
    assert outcome["requests"]["sent"] == 9
    assert outcome["requests"]["over_cap"] == 5
    assert outcome["requests"]["left_over_checks"] == 1
    assert "the check that crossed it sent 5" in outcome["sentence"]
    assert "were not started because the cap was reached" in outcome["sentence"]


def test_an_input_read_from_stdin_or_a_positional_is_filled_with_the_target():
    """The contract says "stdin-or-positional": the argument is the same either way."""
    contracts = {"archive_fetch": {"inputs": [
        {"kind": "stdin-or-positional", "name": "domain", "required": True, "type": "domain"}]}}
    built = pipeline.build_argv("archive_fetch", "https://in-scope.test/", contracts=contracts)
    assert built["argv"] == ["https://in-scope.test/"]
    assert built["missing"] is None


def test_an_interactive_prompt_is_named_as_the_reason_no_target_can_be_given():
    """A run cannot answer a prompt, and the refusal has to say so."""
    contracts = {"prompting": {"inputs": [
        {"kind": "prompt", "name": "host", "required": True, "type": "string"}]}}
    built = pipeline.build_argv("prompting", "https://in-scope.test/", contracts=contracts)
    assert built["argv"] == []
    assert "interactive prompt" in built["missing"]


def test_a_tool_whose_flags_hold_no_target_says_which_flags_it_takes():
    contracts = {"bucket": {"inputs": [
        {"kind": "flag", "name": "region", "flags": ["--region"], "required": False},
        {"kind": "flag", "name": "self-test", "flags": ["--self-test"], "required": False}]}}
    built = pipeline.build_argv("bucket", "https://in-scope.test/", contracts=contracts)
    assert built["missing"] == ("its only inputs are --region, --self-test, and none of them "
                               "is the target this run has")


def test_only_one_unmeasured_check_is_in_flight_at_a_time():
    """An unmeasured tool's traffic cannot be bounded, so it runs alone.

    A live run sent 12 requests against a cap of 8 because four unmeasured checks
    started together. The cap now buys one unmeasured check at a time.
    """
    import threading

    entries = [_entry(endpoint="/p%d" % index) for index in range(4)]
    planned = _plan(_report(entries), TOOLS, max_requests=8, workers=4,
                            contracts=CONTRACTS, detection_only=False)
    overlap = {"now": 0, "most": 0}
    lock = threading.Lock()

    def fake_runner(script, argv, timeout=None, **kwargs):
        with lock:
            overlap["now"] += 1
            overlap["most"] = max(overlap["most"], overlap["now"])
        try:
            return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                    "stdout": json.dumps({"findings": [], "requests_sent": 9}), "stderr": ""}
        finally:
            with lock:
                overlap["now"] -= 1

    outcome = pipeline.run(planned, approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
                           script_for=lambda tool_id: "/fake/x.py", sleeper=lambda s: None)
    assert overlap["most"] == 1, overlap
    assert outcome["requests"]["sent"] == 9
    assert outcome["requests"]["left_over_checks"] == 3


def test_a_path_on_another_host_is_never_planned(monkeypatch):
    """The gate authorised one target; a CDN path is a different asset."""
    monkeypatch.setattr(pipeline, "tool_shape", REAL_TOOL_SHAPE)
    pipeline._SHAPE_CACHE.clear()
    report = _report([_entry(endpoint="/search")])
    report["test_plan"]["entries"][0]["tool_id"] = "idor_test"
    report["test_plan"]["entries"].append({
        "tool_id": "idor_test", "capability": "idor", "method": "GET",
        "endpoint": "https://cdn.example.net/a.gifv", "parameter": "segment1",
        "value": "https://cdn.example.net/a.gifv",
    })
    planned = _plan(report, TOOLS, contracts=CONTRACTS, max_requests=0,
                            script_for=lambda tool_id: "/fake/x.py")
    urls = [check.get("url") for check in planned["checks"]]
    assert all("cdn.example.net" not in str(url) for url in urls)
    assert any("authorised for" in item["why_not"] for item in planned["skipped"])


def test_a_negative_result_keeps_what_the_tool_said(monkeypatch):
    """A run that finds nothing must say whether the payload was encoded or ignored."""
    monkeypatch.setattr(pipeline, "tool_shape", REAL_TOOL_SHAPE)
    pipeline._SHAPE_CACHE.clear()
    planned = _plan(_report([_entry(endpoint="/search")]), TOOLS,
                            contracts=CONTRACTS, detection_only=False, max_requests=0,
                            script_for=lambda tool_id: "/fake/x.py")

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                "stdout": json.dumps({
                    "status": "completed",
                    "summary": "1 parameter(s) tested, 0 reflected",
                    "requests_sent": 5,
                    "results": {"parameters": [{"parameter": "q", "result": "not_reflected"}]},
                    "findings": [],
                }), "stderr": ""}

    outcome = pipeline.run(planned, approved_hosts=APPROVED, target="app.example", runner_fn=fake_runner,
                           script_for=lambda tool_id: "/fake/x.py", sleeper=lambda s: None)
    said = outcome["results"][0]["tool_said"]
    assert said["summary"] == "1 parameter(s) tested, 0 reflected"
    assert said["results"]["parameters"][0]["result"] == "not_reflected"


def test_a_tool_that_cannot_loop_is_paid_for_as_one_request(monkeypatch):
    """A single request with no loop cannot cost more than one."""
    monkeypatch.setattr(pipeline, "tool_shape", REAL_TOOL_SHAPE)
    pipeline._SHAPE_CACHE.clear()
    import os
    import tempfile

    directory = tempfile.mkdtemp()
    path = os.path.join(directory, "single.py")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("import requests\nrequests.get('http://x/')\n")
    shape = pipeline.tool_shape("single", lambda tool_id: path)
    assert shape["counts"] is True and shape["sends"] == 1

    offline = os.path.join(directory, "offline.py")
    with open(offline, "w", encoding="utf-8") as handle:
        handle.write("print('no network here')\n")
    assert pipeline.tool_shape("offline", lambda tool_id: offline)["sends"] == 0

    looping = os.path.join(directory, "looping.py")
    with open(looping, "w", encoding="utf-8") as handle:
        handle.write("import requests\nfor p in ('a', 'b'):\n    requests.get('http://x/' + p)\n")
    assert pipeline.tool_shape("looping", lambda tool_id: looping)["counts"] is False


def test_a_tool_that_names_write_methods_in_a_list_is_not_detection_only(monkeypatch):
    """The fuzzer's shape: methods named in a list, then sent through one call.

    `methods = ['GET', 'POST', ...]` followed by `requests.request(method, ...)`
    never matches the write-call pattern, and a plan that read it as GET-only
    would send POST, PUT and DELETE to a production host under a rule that says
    detection only. The literal is the signal, wherever it sits.
    """
    monkeypatch.setattr(pipeline, "tool_shape", REAL_TOOL_SHAPE)
    pipeline._SHAPE_CACHE.clear()
    import os
    import tempfile

    directory = tempfile.mkdtemp()
    fuzzer = os.path.join(directory, "fuzzer.py")
    with open(fuzzer, "w", encoding="utf-8") as handle:
        handle.write(
            "import requests\n"
            "methods = ['GET', 'POST', 'PUT', 'DELETE']\n"
            "for m in methods:\n"
            "    requests.request(m, 'http://x/')\n"
        )
    shape = pipeline.tool_shape("fuzzer", lambda tool_id: fuzzer)
    assert shape["writes"] is True
    assert shape["write_signal"] == "write_method_literal"
    assert "POST" in shape["write_evidence"]

    reader = os.path.join(directory, "reader.py")
    with open(reader, "w", encoding="utf-8") as handle:
        handle.write("import requests\nrequests.get('http://x/')\n")
    assert pipeline.tool_shape("reader", lambda tool_id: reader)["writes"] is False


def test_a_named_class_runs_through_the_plan_and_the_run():
    """A class is planned like a check and runs inside the same call.

    The authorization class is the case: three probes, and its verdict lands in
    the run's findings with the other checks' rather than beside the run.
    """
    from engine import authorization

    planned_class = authorization.plan(
        "https://app.example/objects/1",
        {"label": "owner", "headers": {"Cookie": "owner=1"},
         "verified": {"authenticated": True, "url": "https://app.example/me", "status": 200}},
        {"label": "other", "headers": {"Cookie": "other=1"},
         "verified": {"authenticated": True, "url": "https://app.example/me", "status": 200}},
        marker="arsenal-marker",
    )
    planned = _plan(
        _report([_entry()]),
        TOOLS,
        contracts=CONTRACTS,
        detection_only=False,
        classes=[{"class": authorization.CLASS_ID, "planned": planned_class}],
    )
    assert planned["classes"][0]["state"] == "ready"
    assert planned["classes"][0]["requests"] == 3

    def fetch(url, headers):
        cookie = (headers or {}).get("Cookie") or ""
        table = {
            "owner=1": (200, "object 1 arsenal-marker"),
            "other=1": (404, "not found"),
            "": (401, "sign in"),
        }
        status, body = table[cookie]
        return {"status": status, "body": body, "bytes": len(body)}

    def fake_runner(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                "stdout": json.dumps({"status": "completed", "summary": "0", "requests_sent": 1,
                                      "results": {}, "findings": []}), "stderr": ""}

    outcome = pipeline.run(
        planned,
        approved_hosts=APPROVED,
        target="app.example",
        runner_fn=fake_runner,
        script_for=lambda tool_id: "/fake/x.py",
        sleeper=lambda seconds: None,
        class_runs=[{
            "class": authorization.CLASS_ID,
            "planned": planned_class,
            "sessions": {
                "owner": {"label": "owner", "headers": {"Cookie": "owner=1"}},
                "other": {"label": "other", "headers": {"Cookie": "other=1"}},
            },
        }],
        fetch_fn=fetch,
    )
    assert outcome["classes"][0]["state"] == "clean"
    assert outcome["class_requests_sent"] == 3


def test_an_unknown_class_is_refused_in_the_plan():
    planned = _plan(
        _report([_entry()]),
        TOOLS,
        contracts=CONTRACTS,
        detection_only=False,
        classes=[{"class": "no_such_class", "planned": {}}],
    )
    assert planned["classes"][0]["state"] == "refused"
    assert "no such class" in planned["classes"][0]["reason"]
