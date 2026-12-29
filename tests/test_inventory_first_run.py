# -*- coding: utf-8 -*-
"""The first run on amazonvrp: the User-Agent, the exclusions, the estate rate.

Every assertion here is about one of the four things a first run has to get
right before it is allowed to ask Amazon anything:

  * the User-Agent the policy names, rendered from the researcher's handle, on
    the run path itself - and a refusal, not a default, when it cannot be formed;
  * every exclusion the policy states in prose, each one refused with the
    policy's own sentence rather than dropped;
  * one number for the estate's pace, computed from the plan before the first
    request, and a stop on the first rate-limit signal;
  * passive enumeration only: names from transparency and the host indexes, a
    resolution each, and one GET to "/" per resolving host that passed scope.
"""
from __future__ import annotations

import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import estate, inventory, pipeline, program_profiles, program_scope  # noqa: E402
from engine.sources import http, states  # noqa: E402

PROFILE = program_profiles.get_profile("amazonvrp")
POLICY = open(os.path.join(ROOT, "data", "policies", "amazonvrp.md"), encoding="utf-8").read()


def _answer(status=200, headers=None, body="<html><title>Amazon</title></html>", state=None):
    return http.Answer(
        url="https://example.test/",
        state=state or (states.ANSWERED if 200 <= status < 400 else states.BLOCKED),
        status=status,
        headers=headers or {"server": "Server"},
        body=body,
    )


# ------------------------------------------------- the User-Agent, on the run path
def test_the_profile_renders_the_programs_user_agent_from_the_handle():
    """The policy's placeholder is the handle, and the run renders it."""
    block = program_profiles.required_headers(PROFILE, handle="nsmso1")
    assert block["problems"] == [], block
    assert block["headers"] == {"User-Agent": "amazonvrpresearcher_nsmso1"}, block
    assert block["state"] == program_profiles.STATE_POLICY_REQUIRES


def test_a_run_with_no_handle_is_refused_rather_than_sent_under_a_default():
    """A missing User-Agent is a refusal: the policy says it blocks the account."""
    block = program_profiles.required_headers(PROFILE, handle=None)
    assert "User-Agent" not in block["headers"]
    assert block["problems"], "a run with no handle came back clean, so it would send a default UA"
    assert "amazonvrpresearcher" in block["problems"][0]
    gate = pipeline.gate_for(PROFILE, handle=None)
    assert gate["status"] == "blocked"
    assert gate["reason"] == "program_header_unreadable"
    assert "User-Agent" in gate["message"] or "username" in gate["message"]


def test_a_run_with_a_handle_is_not_blocked_by_the_identification_gate():
    gate = pipeline.gate_for(PROFILE, handle="nsmso1")
    assert gate["status"] == "allowed"
    assert gate["required_headers"] == {"User-Agent": "amazonvrpresearcher_nsmso1"}


def _minimal_run(**kwargs):
    """One inventory run with the seams stubbed, for the handle cases."""
    asked = []
    report = inventory.run(
        target="amazon.eg", program="amazonvrp", profile=PROFILE,
        headers={"User-Agent": "amazonvrpresearcher_nsmso1"},
        fetch=lambda url, **kw: asked.append(url) or _answer(200),
        aws_prefixes=["3.5.140.0/22"], sleep=lambda _s: None, **kwargs)
    return report, asked


def test_the_declared_handle_matching_the_deployment_lets_the_run_go():
    """The owner's handle and this deployment's are the same person: the run proceeds."""
    report, asked = _minimal_run(declared_handle="nsmso1", deployment_handle="NSMSO1")
    assert report.get("refused_before_start") is None, report.get("stopped")
    assert report["handle_agreement"]["ok"] is True
    assert asked, "the run made no request at all"


def test_a_declared_handle_that_differs_from_the_deployment_refuses_the_run():
    """Two handles are two people, and the header would name the wrong one."""
    report, asked = _minimal_run(declared_handle="nsmso1", deployment_handle="someoneelse")
    assert report["refused_before_start"] == program_profiles.HANDLE_MISMATCH
    assert asked == [], "a request went out under a handle this deployment does not carry"
    assert "someoneelse" in report["stopped"] and "nsmso1" in report["stopped"]


def test_a_missing_deployment_handle_refuses_the_run():
    """Nothing to compare with is not agreement: it is an unknown identity."""
    report, asked = _minimal_run(declared_handle="nsmso1", deployment_handle="")
    assert report["refused_before_start"] == program_profiles.HANDLE_DEPLOYMENT_MISSING
    assert asked == []


def test_a_run_that_declares_no_handle_refuses_even_with_a_deployment_value(monkeypatch):
    """A header rendered from nothing names nobody, so the absence is a refusal too."""
    monkeypatch.setenv(program_profiles.HANDLE_ENV, "nsmso1")
    report, asked = _minimal_run(declared_handle=None)
    assert report["refused_before_start"] == program_profiles.HANDLE_DECLARED_MISSING
    assert asked == []


def test_a_job_cannot_plant_the_deployments_handle(monkeypatch):
    """The comparison must read the environment, not the job that asked for the run.

    A job that carried `deployment_handle` equal to its own declaration would make
    the check agree with whoever wrote the job while the process it runs in carries
    a different person. The child passes the declaration through and nothing else.
    """
    from engine import inventory_child

    monkeypatch.setenv(program_profiles.HANDLE_ENV, "someoneelse")
    report = inventory_child.run_job({
        "target": "amazon.eg", "program": "amazonvrp", "profile": PROFILE,
        "headers": {"User-Agent": "amazonvrpresearcher_nsmso1"},
        "declared_handle": "nsmso1",
        "deployment_handle": "nsmso1",
        "aws_prefixes": ["3.5.140.0/22"],
        "max_hosts": 1,
    })
    assert report["refused_before_start"] == program_profiles.HANDLE_MISMATCH, report.get("stopped")
    assert report["requests_sent"] == 0
    assert report["handle_agreement"]["deployment"] == "someoneelse", report["handle_agreement"]


def test_no_committed_header_value_still_names_the_old_handle():
    """nsmso was the handle; a stored header that still carries it names the wrong person."""
    rabbit = json.load(open(os.path.join(ROOT, "data", "engagements", "rabbit.json"), encoding="utf-8"))
    assert rabbit["required_headers"]["headers"]["X-Bug-Bounty"] == "nsmso1"
    assert "nsmso1" in rabbit["hard_limits"][0]["rule"]


def test_the_four_standard_non_production_names_are_refused_as_arsenals_own_addition():
    """The policy excluded a class and gave examples with e.g.; these four are that class.

    They are Arsenal's addition rather than the program's words, so the refusal
    names its own sentence and its own rule id, and the policy's eight keep theirs.
    """
    for label in ("staging", "dev", "sandbox", "uat"):
        for host in ("%s.amazon.eg" % label, "%s-www.amazon.eg" % label, "www-%s.amazon.eg" % label):
            refused = program_scope.classify_host(host, "amazon.eg")
            assert refused is not None, "%s was not refused" % host
            assert refused["rule"] == "non_production_environment_conservative", refused
            assert refused["sentence"] == program_scope.SENTENCE_CONSERVATIVE_NON_PRODUCTION


def test_a_host_that_merely_contains_one_of_the_four_is_not_refused():
    """Whole label, head or tail - never a substring, which is the mistake to avoid."""
    for host in ("devonshire.amazon.eg", "concierge.amazon.eg", "www.amazon.eg", "seller.amazon.eg"):
        assert program_scope.classify_host(host, "amazon.eg") is None, host


def test_the_policys_own_eight_still_carry_the_policys_sentence():
    """The app's addition must not take over the program's own rule."""
    refused = program_scope.classify_host("qa.amazon.eg", "amazon.eg")
    assert refused["rule"] == "non_production_environment"
    assert refused["sentence"] == program_scope.SENTENCE_NON_PRODUCTION


# ------------------------------------------------------------ the policy's exclusions
@pytest.mark.parametrize("host,rule,sentence", [
    ("qa.amazon.eg", "non_production_environment", program_scope.SENTENCE_NON_PRODUCTION),
    ("beta.amazon.eg", "non_production_environment", program_scope.SENTENCE_NON_PRODUCTION),
    ("user-aliases.amazon.eg", "non_production_environment", program_scope.SENTENCE_NON_PRODUCTION),
    ("regions.amazon.eg", "non_production_environment", program_scope.SENTENCE_NON_PRODUCTION),
    ("aws-eu.amazon.eg", "aws_in_subdomain", program_scope.SENTENCE_AWS_SUBDOMAIN),
    ("aws.amazon.eg", "aws_in_subdomain", program_scope.SENTENCE_AWS_SUBDOMAIN),
    ("m.amazon.eg.dev", "dot_dev", program_scope.SENTENCE_DOT_DEV),
    ("m.amazon.eg.a2z", "a2z", program_scope.SENTENCE_A2Z),
])
def test_every_named_exclusion_refuses_the_host_with_the_policy_sentence(host, rule, sentence):
    refused = program_scope.classify_host(host, "amazon.eg")
    assert refused is not None, "%s was allowed; the policy names it" % host
    assert refused["state"] == "refused"
    assert refused["rule"] == rule
    assert refused["sentence"] == sentence
    assert refused["asset"] == host


@pytest.mark.parametrize("host", [
    "www.amazon.eg", "amazon.eg", "sellercentral.amazon.eg", "concierge.amazon.eg",
    "devonshire.amazon.eg",
])
def test_a_production_host_is_not_refused(host):
    """Substrings are not labels: `concierge` is not `ci` and `devonshire` is not `dev`."""
    assert program_scope.classify_host(host, "amazon.eg") is None


def test_a_redirect_to_the_identity_provider_is_refused_not_followed():
    refused = program_scope.classify_redirect("https://midway-auth.amazon.com/login?x=1")
    assert refused is not None
    assert refused["rule"] == "midway_auth_redirect"
    assert refused["sentence"] == program_scope.SENTENCE_MIDWAY


def test_a_redirect_into_aws_is_refused():
    for location in ("https://d111.cloudfront.amazonaws.com/", "https://x.s3.aws.amazon.com/y"):
        refused = program_scope.classify_redirect(location)
        assert refused is not None, location
        assert refused["rule"] == "aws_redirect"
        assert refused["sentence"] == program_scope.SENTENCE_AWS_REDIRECT


def test_an_address_in_the_aws_space_is_refused():
    prefixes = ["3.5.140.0/22", "2600:1f00::/24"]
    refused = program_scope.classify_address("m.amazon.eg", ["3.5.143.1"], prefixes)
    assert refused is not None
    assert refused["rule"] == "aws_ip_space"
    assert "3.5.143.1" in refused["detail"]
    assert program_scope.classify_address("www.amazon.eg", ["52.94.1.1"], prefixes) is None


def test_ranges_that_could_not_be_read_refuse_the_host_rather_than_pass_it():
    refused = program_scope.classify_address("www.amazon.eg", ["52.94.1.1"], None)
    assert refused is not None
    assert refused["rule"] == "aws_ip_space_unread"
    assert refused["sentence"] == program_scope.SENTENCE_AWS_SPACE


# --------------------------------------------------------------- the first target list
def test_the_marketplaces_are_the_policys_list_with_amazon_eg_first():
    listed = inventory.targets("amazonvrp")
    assert listed[0]["host"] == "amazon.eg"
    from_policy = set(re.findall(r"\[(amazon\.[a-z.]+)\]", POLICY))
    assert from_policy, "the policy's marketplace list could not be read; this test proves nothing"
    assert {item["host"] for item in listed} == from_policy
    assert len(listed) == len(from_policy)
    assert [item["host"] for item in listed][1:] == sorted(
        [item["host"] for item in listed][1:], key=lambda h: from_policy_index(h, from_policy))


def from_policy_index(host, from_policy):
    order = re.findall(r"\[(amazon\.[a-z.]+)\]", POLICY)
    return order.index(host)


def test_a_program_with_no_marketplace_list_has_no_first_targets():
    assert inventory.targets("slack") == []


# ------------------------------------------------------------------- the estate rate
def test_the_estate_rate_is_one_number_computed_before_the_first_request():
    rate = estate.rate_for(PROFILE, 20)
    assert rate["problems"] == []
    assert rate["planned_requests"] == 20
    assert rate["cap_per_second"] == 5.0
    assert rate["per_second"] == 0.1, "the estate is paced at the breadth floor, not the per-service cap"
    assert rate["interval_seconds"] == 10.0
    assert rate["window_seconds"] == 200.0
    assert "75-host" in rate["basis"]


def test_a_profile_that_states_no_rate_has_no_number_and_the_run_does_not_start():
    rate = estate.rate_for({"handle": "x"}, 10)
    assert rate["problems"]
    assert "no request rate" in rate["problems"][0]


# ------------------------------------------------------------------- the run itself
def _fake_sources(monkeypatch, hosts, addresses):
    monkeypatch.setattr(inventory.ct, "discover", lambda target, timeout=15: {
        "apex": "amazon.eg",
        "hosts": [{"host": host} for host in hosts],
        "count": len(hosts),
        "outcomes": [],
        "state": states.ANSWERED,
        "sentence": "asked",
    })
    monkeypatch.setattr(inventory.dns_intel, "resolve", lambda names, **kw: {
        "hosts": [{"host": name, "addresses": addresses.get(name, [])} for name in names],
        "count": len(names),
        "outcomes": [],
        "state": states.ANSWERED,
        "sentence": "resolved",
    })


def test_the_run_asks_only_the_hosts_that_passed_scope_and_one_root_request_each(monkeypatch):
    hosts = ["www.amazon.eg", "qa.amazon.eg", "aws.amazon.eg", "seller.amazon.eg", "dead.amazon.eg"]
    _fake_sources(monkeypatch, hosts, {
        "www.amazon.eg": ["52.94.1.1"],
        "qa.amazon.eg": ["52.94.1.2"],
        "aws.amazon.eg": ["52.94.1.3"],
        "seller.amazon.eg": ["52.94.1.4"],
    })
    asked = []

    def fetch(url, **kwargs):
        asked.append((url, dict(kwargs.get("headers") or {})))
        return _answer(200)

    report = inventory.run(
        target="amazon.eg", program="amazonvrp", profile=PROFILE,
        headers={"User-Agent": "amazonvrpresearcher_nsmso1"},
        declared_handle="nsmso1", deployment_handle="nsmso1",
        fetch=fetch, aws_prefixes=["3.5.140.0/22"], sleep=lambda _s: None,
    )
    assert [url for url, _headers in asked] == ["https://www.amazon.eg/", "https://seller.amazon.eg/"]
    for _url, headers in asked:
        assert headers == {"User-Agent": "amazonvrpresearcher_nsmso1"}
    states_by_asset = {row["asset"]: row["state"] for row in report["rows"]}
    assert states_by_asset["qa.amazon.eg"] == "refused"
    assert states_by_asset["aws.amazon.eg"] == "refused"
    assert states_by_asset["dead.amazon.eg"] == "no_address"
    assert report["requests_sent"] == 2
    assert report["steps"]["scope"]["refused"] == 2
    assert report["steps"]["rate"]["per_second"] == 0.1


def test_the_first_rate_limit_signal_stops_the_run_and_the_rest_is_not_tested(monkeypatch):
    hosts = ["a.amazon.eg", "b.amazon.eg", "c.amazon.eg"]
    _fake_sources(monkeypatch, hosts, {host: ["52.94.1.1"] for host in hosts})
    asked = []

    def fetch(url, **kwargs):
        asked.append(url)
        if url == "https://b.amazon.eg/":
            return _answer(429, {"retry-after": "60"}, state=states.BLOCKED)
        return _answer(200)

    report = inventory.run(
        target="amazon.eg", program="amazonvrp", profile=PROFILE,
        headers={"User-Agent": "amazonvrpresearcher_nsmso1"},
        declared_handle="nsmso1", deployment_handle="nsmso1",
        fetch=fetch, aws_prefixes=["3.5.140.0/22"], sleep=lambda _s: None,
    )
    assert asked == ["https://a.amazon.eg/", "https://b.amazon.eg/"]
    by_asset = {row["asset"]: row for row in report["rows"]}
    assert by_asset["c.amazon.eg"]["state"] == "not_tested"
    assert "stopped" in report and report["stopped"]
    assert report["requests_sent"] == 2


def test_a_redirect_is_recorded_and_not_followed(monkeypatch):
    _fake_sources(monkeypatch, ["www.amazon.eg"], {"www.amazon.eg": ["52.94.1.1"]})
    calls = []

    def fetch(url, **kwargs):
        calls.append((url, kwargs.get("allow_redirects")))
        return _answer(302, {"location": "https://midway-auth.amazon.com/login"})

    report = inventory.run(
        target="amazon.eg", program="amazonvrp", profile=PROFILE,
        headers={"User-Agent": "amazonvrpresearcher_nsmso1"},
        declared_handle="nsmso1", deployment_handle="nsmso1",
        fetch=fetch, aws_prefixes=["3.5.140.0/22"], sleep=lambda _s: None,
    )
    assert calls == [("https://www.amazon.eg/", False)], "the redirect was followed or a second request was made"
    row = {row["asset"]: row for row in report["rows"]}["www.amazon.eg"]
    assert row["state"] == "refused"
    assert row["rule"] == "midway_auth_redirect"


def test_no_path_is_ever_requested(monkeypatch):
    """The whole permission: one GET to "/" per host, and nothing that adds a path."""
    _fake_sources(monkeypatch, ["www.amazon.eg"], {"www.amazon.eg": ["52.94.1.1"]})
    asked = []
    inventory.run(
        target="amazon.eg", program="amazonvrp", profile=PROFILE,
        headers={"User-Agent": "amazonvrpresearcher_nsmso1"},
        declared_handle="nsmso1", deployment_handle="nsmso1",
        fetch=lambda url, **kw: asked.append(url) or _answer(200),
        aws_prefixes=["3.5.140.0/22"], sleep=lambda _s: None,
    )
    assert asked == ["https://www.amazon.eg/"]
    source = open(os.path.join(ROOT, "engine", "inventory.py"), encoding="utf-8").read()
    assert "confirm_paths" not in source
    assert "route_check" not in source

def test_the_run_itself_refuses_a_missing_user_agent_before_any_request(monkeypatch):
    """Not only the gate: the module that would build the request refuses too."""
    _fake_sources(monkeypatch, ["www.amazon.eg"], {"www.amazon.eg": ["52.94.1.1"]})
    asked = []
    report = inventory.run(
        target="amazon.eg", program="amazonvrp", profile=PROFILE, headers={},
        fetch=lambda url, **kw: asked.append(url) or _answer(200),
        aws_prefixes=["3.5.140.0/22"], sleep=lambda _s: None,
    )
    assert asked == [], "a run with no User-Agent sent a request"
    assert report["refused_before_start"] == "user_agent_absent"
    assert "User-Agent" in report["stopped"]


# ------------------------------------------- the profile entry survives a regeneration
def test_the_amazonvrp_entry_keeps_its_required_headers_block():
    """A regeneration of the profile file must not silently drop the User-Agent.

    The profile is rebuilt from the policy by other work on this repository, and
    a rebuild that writes `identification` but not `required_headers` is exactly
    how this run went out unidentified the first time. This fails on that file,
    not on the module that reads it.
    """
    document = json.load(open(os.path.join(ROOT, "config", "program_profiles.json"), encoding="utf-8"))
    entry = document["programs"]["amazonvrp"]
    assert "required_headers" in entry, (
        "the amazonvrp profile lost its required_headers block: a run would carry no User-Agent")
    assert entry["required_headers"]["headers"] == {"User-Agent": "amazonvrpresearcher_<username>"}
    assert entry["required_headers"]["problems"] == []


# ------------------------------------------------- the route hands the child the UA
def test_the_inventory_route_hands_the_child_the_user_agent_and_the_scope(monkeypatch):
    """The route flag is what makes the run fireable; this is the job it builds."""
    import app as app_module
    from engine import program_scope

    monkeypatch.setattr(program_scope, "load_aws_prefixes",
                        lambda fetch=None, timeout=20: (["3.5.140.0/22"], None))
    seen = {}

    def fake_run_tool(**kwargs):
        seen.update(kwargs)
        return {"status": "ok", "timed_out": False,
                "stdout": json.dumps({"rows": [], "steps": {"discovery": {"state": "answered"}},
                                      "stopped": None})}

    monkeypatch.setattr(app_module.runner, "run_tool", fake_run_tool)

    class _Scope:
        assets = []

    report = app_module._inventory_child_report(
        None, "amazon.eg", "amazonvrp", scope=_Scope(), run_profile=PROFILE,
        run_headers={"User-Agent": "amazonvrpresearcher_nsmso1"}, handle="nsmso1", max_hosts=20)

    assert seen["module"] == "engine.inventory_child"
    assert seen["program_headers"] == {"User-Agent": "amazonvrpresearcher_nsmso1"}
    assert seen["scope_list_name"], "the child was started without naming the list that guards it"
    job = json.loads(seen["stdin_data"])
    assert job["headers"] == {"User-Agent": "amazonvrpresearcher_nsmso1"}
    assert job["aws_prefixes"] == ["3.5.140.0/22"]
    assert job["program"] == "amazonvrp"
    assert report["rows"] == []


def test_the_inventory_route_refuses_when_the_aws_ranges_cannot_be_read(monkeypatch):
    import app as app_module
    from engine import program_scope

    monkeypatch.setattr(program_scope, "load_aws_prefixes",
                        lambda fetch=None, timeout=20: ([], "the ranges could not be read"))
    monkeypatch.setattr(app_module.runner, "run_tool",
                        lambda **kwargs: pytest.fail("a child started with an unevaluated exclusion"))

    with pytest.raises(app_module.ApiDenied) as raised:
        app_module._inventory_child_report(
            None, "amazon.eg", "amazonvrp", scope=None, run_profile=PROFILE,
            run_headers={"User-Agent": "amazonvrpresearcher_nsmso1"}, handle="nsmso1", max_hosts=20)
    assert "AWS" in str(raised.value)
