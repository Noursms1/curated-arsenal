# -*- coding: utf-8 -*-
"""Bugcrowd-native work: the terms as a gate, the taxonomy as the severity, the form's shape.

Four layers, and each test here is about a claim one of them makes:

  * the gate asks what Bugcrowd's binding terms ask - a human reviewed and
    validated the report, and no confidential program information reached a GenAI
    tool - and refuses the answers those terms make impossible. The quotes are
    pinned to the published wording, so an edit that drifts from the source fails
    here rather than in a report;
  * the automation sentence is a runtime obligation, so it is tested as one: the
    watch trips on strain, and the pipeline stops starting checks when it does;
  * the severity is a VRT classification, not a CVSS score: a priority that is
    inherited is found, a null priority is "Varies" and never P5, a deprecated id
    is followed and then verified, and a class the taxonomy does not describe is
    refused rather than forced into the nearest heading;
  * the submission refuses what Bugcrowd's own form and terms would refuse, each
    refusal naming the field and the rule.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from engine import (  # noqa: E402
    bugcrowd_conduct,
    bugcrowd_profile,
    bugcrowd_report,
    bugcrowd_runtime,
    bugcrowd_vrt,
    class_library,
    pipeline,
)

ELIGIBILITY = {
    "reader": "scan_eligibility/1",
    "handle": "acme",
    "verdict": "allowed",
    "reason": "allowed",
    "note": "",
    "unknown": [],
    "evidence": {},
}

SCRIPTS = BASE_DIR / "data" / "scripts"
TOKEN = "Token fixture123:fixture456"

ENGAGEMENT = {
    "id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "attributes": {
        "code": "fixture", "name": "Fixture Engagement", "state": "in_progress",
        "engagement_type": "Bug Bounty", "industry": "Software", "safe_harbor_status": "full",
        "is_demo": True,
    },
}

SCOPE = {
    "engagement_id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "vrt_version": "1.19",
    "last_updated_at": "2026-12-01T09:00:00Z",
    "in_scope": [
        {"id": "t1", "type": "website", "value": "fixture.test", "description": "the app",
         "target_group_name": "Core", "categories": ["Website Testing"]},
        {"id": "t2", "type": "api", "value": "https://api.fixture.test/v1", "target_group_name": "Core"},
        {"id": "t3", "type": "network", "value": "192.0.2.0/24", "target_group_name": "Infra"},
        {"id": "t4", "type": "android", "value": "com.fixture.test", "target_group_name": "Mobile"},
    ],
    "out_of_scope": [
        {"type": "website", "value": "legacy.fixture.test", "reason": "decommissioned"},
        {"type": "network", "value": "198.51.100.0/24", "reason": "third party"},
    ],
    "vrt_exclusions": [
        {"id": "x1",
         "vrt_ids": [{"id": "server_security_misconfiguration.lack_of_security_headers",
                      "version": "1.19"}],
         "exclusion_type": "conditional", "all_targets": True, "notes": "unless chained"},
    ],
}

BRIEF = {
    "version_id": "b1", "published_at": "2026-12-01T09:00:00Z", "name": "Fixture Engagement",
    "safe_harbor_status": "full", "collaboration_enabled": False,
    "description": ("Testing is allowed on the targets listed in the scope. Please keep automated "
                    "tooling under 5 requests per second and stop if the site slows down."),
    "targets_overview": "fixture.test", "additional_information": "Report through Bugcrowd only.",
    "disclosure": {"coordinated_disclosure": True},
    "reward_range": {"p1": {"min_cents": 100000, "max_cents": 500000}},
}

ANSWERS = {"human_reviewed": True, "ai_used": True, "confidentiality_kept": True}


def inventory(**overrides):
    return bugcrowd_report.manifest(ENGAGEMENT, SCOPE, BRIEF, handle="fixture", **overrides)


def finding(**overrides):
    base = {
        "title": "IDOR on /v1/users lets one account read another's record",
        "kind": "authorization_two_account",
        "target": "https://api.fixture.test/v1",
        "endpoint": "https://api.fixture.test/v1/users/1002",
        "details": "Account A requests /v1/users/1002 with its own session and receives B's record.",
        "overview": "A horizontal authorization failure on the public API.",
        "walkthrough": "Create two accounts, sign in as A, request B's record.",
        "impact": "Any authenticated customer reads every other customer's record.",
        "reproduction_steps": ["Create A and B", "Sign in as A", "GET B's record with A's session"],
        "evidence": [{"kind": "response", "label": "A reading B", "excerpt": "HTTP/1.1 200 OK"}],
    }
    base.update(overrides)
    return base


# ------------------------------------------------------------ the quotes
def test_the_quotes_are_the_published_wording():
    """Pinned so a quote that drifts from the binding document fails here.

    The source is the Code of Conduct's "Responsible use of GenAI tools" section
    (page marked Updated Nov 25, 2025) and the Standard Disclosure Terms, both read
    on 2026-12-22.
    """
    assert "manually review and validate" in bugcrowd_conduct.quote("manual_review")
    assert "subject to rejection" in bugcrowd_conduct.quote("manual_review")
    assert "confidential information" in bugcrowd_conduct.quote("confidentiality_of_data")
    assert "confidentiality of all identified findings" in bugcrowd_conduct.quote("confidentiality_of_findings")
    assert "immediately suspend all use of automated tools" in bugcrowd_conduct.quote("automation")
    assert "supersede these terms" in bugcrowd_conduct.quote("brief_supersedes")
    assert bugcrowd_conduct.source_url("manual_review").startswith("https://www.bugcrowd.com/")
    assert bugcrowd_conduct.source_url("automation").endswith("standard-disclosure-terms/")


def test_the_binding_terms_and_the_staff_post_are_kept_apart():
    """The March 2026 post is context, and the config has to say so."""
    config = bugcrowd_conduct.load()
    assert config["sources"]["code_of_conduct"]["binding"] is True
    assert config["sources"]["standard_disclosure_terms"]["binding"] is True
    assert config["sources"]["policy_post_ai_slop"]["binding"] is False
    assert "context" in config["policy_post"]["status"]
    # The number the enforcement runs on is quoted, and it is quoted as context.
    assert "30-day suspension" in config["policy_post"]["quotes"][0]
    volume = config["enforcement"]["unvalidated_volume"]
    assert volume["context_source"] == "policy_post_ai_slop"
    assert "not a term" in volume["context_status"]
    # The binding rule the cap enforces is the code of conduct's, not the post's.
    assert volume["binding_rule"] == "manual_review"


def test_the_brief_supersedes_the_platform_terms_and_the_gate_says_so():
    config = bugcrowd_conduct.load()
    terms = config["standard_disclosure_terms"]
    assert "supersede these terms" in terms["brief_supersedes"]["quote"]
    assert "tighter layer" in terms["brief_supersedes"]["consequence"]


# ---------------------------------------------------------- the taxonomy
def test_the_vendored_taxonomy_is_the_one_the_config_names():
    config = bugcrowd_vrt.load_config()
    assert bugcrowd_vrt.file_hash(config) == config["vrt"]["files"]["taxonomy_sha256"]
    counts = bugcrowd_vrt.counts(config)
    assert counts["categories"] == config["vrt"]["shape"]["categories"]
    assert counts["entries"] == config["vrt"]["shape"]["entries"]
    assert counts["leaf_entries"] == config["vrt"]["shape"]["leaf_entries"]
    assert counts["leaf_priority_counts"]["null"] == config["vrt"]["shape"]["leaf_entries_with_null_priority"]


def test_every_class_in_the_map_names_an_entry_the_taxonomy_carries():
    """The map is checked against the taxonomy, not against memory."""
    mapping = bugcrowd_report.class_map()
    assert mapping["taxonomy_version"] == bugcrowd_vrt.load_config()["vrt"]["version"]
    states = set()
    for kind, row in mapping["classes"].items():
        states.add(row["state"])
        if row["state"] == "unmapped":
            assert row.get("why"), kind
            for candidate in row.get("candidates") or []:
                assert bugcrowd_vrt.resolve(candidate)["found"], (kind, candidate)
            continue
        found = bugcrowd_vrt.resolve(row["vrt_id"])
        assert found["found"], (kind, row["vrt_id"])
        for variant in row.get("variants") or []:
            resolved = bugcrowd_vrt.resolve(variant)
            assert resolved["found"], (kind, variant)
            assert resolved["entry"]["path"].startswith(row["vrt_id"]), (kind, variant)
    assert states == {"mapped", "needs_variant", "unmapped"}


def test_every_class_the_library_reports_has_a_row_in_the_map():
    """A class with no row would be a finding with no path to a severity at all."""
    mapping = bugcrowd_report.class_map()["classes"]
    missing = [row["id"] for row in class_library.CLASSES if row["id"] not in mapping]
    assert missing == []


def test_a_priority_on_an_entry_with_children_is_found():
    """The taxonomy sets a priority on one entry that has children; a leaf-only walk misses it."""
    entry = bugcrowd_vrt.resolve(
        "server_security_misconfiguration.fingerprinting_banner_disclosure")["entry"]
    assert entry["children"], "the fixture entry is expected to have children"
    priority = bugcrowd_vrt.priority_of(entry)
    assert priority["priority"] == 5 and priority["state"] == "stated"


def test_a_null_priority_is_varies_and_never_p5():
    entry = bugcrowd_vrt.resolve(
        "server_security_misconfiguration.unsafe_cross_origin_resource_sharing")["entry"]
    priority = bugcrowd_vrt.priority_of(entry)
    assert priority["priority"] is None
    assert priority["state"] == "varies"
    assert "not P5" in priority["note"]
    assert bugcrowd_report.severity_for_priority(priority["priority"]) is None
    assert bugcrowd_report.severity_for_priority(3) == "p3_moderate"


def test_an_id_that_two_entries_carry_is_not_guessed():
    """A VRT id is unique among siblings only, so a bare id needs the path."""
    idx = bugcrowd_vrt.index()
    duplicated = [key for key, paths in idx.by_id.items() if len(paths) > 1]
    assert duplicated, "the fixture expects at least one id that is not unique"
    result = bugcrowd_vrt.resolve(duplicated[0])
    assert result["found"] is False
    assert "unique only among its siblings" in result["reason"]


def test_a_deprecated_id_is_followed_and_then_verified():
    mapping = bugcrowd_vrt.deprecated_mapping()
    followed = bugcrowd_vrt.follow_deprecated("poor_physical_security")
    assert followed["deprecated"] is True
    # This one maps to the literal "other", which the current taxonomy does not carry.
    assert followed["resolved"] is None
    assert "not an entry to submit" in followed["note"]
    # And at least one maps to an entry that does exist, so following is worth doing.
    resolvable = [old for old in mapping if bugcrowd_vrt.follow_deprecated(old)["resolved"]]
    assert resolvable


def test_a_finding_that_names_its_own_vrt_id_is_taken_at_its_word():
    mapping = bugcrowd_report.map_finding(
        {"kind": "open_redirect",
         "vrt_id": "unvalidated_redirects_and_forwards.open_redirect.get_based"})
    assert mapping["state"] == bugcrowd_vrt.MAPPED
    assert mapping["priority"]["priority"] == 4
    assert mapping["source"] == "finding"


def test_a_class_whose_entry_has_variants_does_not_invent_a_priority():
    mapping = bugcrowd_report.map_finding({"kind": "authorization_two_account"})
    assert mapping["state"] == bugcrowd_vrt.NEEDS_VARIANT
    assert mapping["priority"]["priority"] is None
    assert len(mapping["variants"]) == 5
    priorities = {item["priority"] for item in mapping["variants"]}
    assert priorities == {1, 2, 3, 4, 5}, "the variants are the severity, so they have to differ"


def test_a_variant_the_finding_picks_is_used_and_a_foreign_one_is_refused():
    good = bugcrowd_report.map_finding({
        "kind": "authorization_two_account",
        "vrt_variant": "broken_access_control.idor.modify_view_sensitive_information_iterable_object_identifiers"})
    assert good["state"] == bugcrowd_vrt.MAPPED
    assert good["priority"]["priority"] == 1
    bad = bugcrowd_report.map_finding({
        "kind": "authorization_two_account",
        "vrt_variant": "server_side_injection.sql_injection"})
    assert bad["state"] == bugcrowd_vrt.UNMAPPED
    assert "not one of the entries this class can take" in bad["reason"]


def test_the_two_classes_the_taxonomy_does_not_describe_stay_unmapped():
    for kind in ("android_insecure_build", "android_dangerous_permission"):
        mapping = bugcrowd_report.map_finding({"kind": kind})
        assert mapping["state"] == bugcrowd_vrt.UNMAPPED, kind
        assert mapping["candidates"], kind
        assert mapping["reason"]


def test_a_scope_on_another_taxonomy_version_says_so():
    note = bugcrowd_vrt.version_note("1.14")
    assert note["state"] == "differs"
    assert "1.14" in note["note"] and "1.19" in note["note"]
    assert bugcrowd_vrt.version_note("1.19")["state"] == "same"


# ------------------------------------------------------------- the gate
def test_a_run_with_no_attestation_is_refused_in_the_platforms_own_words():
    result = bugcrowd_conduct.verdict(None)
    assert result["status"] == bugcrowd_conduct.BLOCKED
    assert result["reason"] == bugcrowd_conduct.REASON_REQUIRED
    assert "manually review and validate" in result["message"]


def test_a_report_the_researcher_did_not_review_is_refused():
    result = bugcrowd_conduct.verdict({"human_reviewed": False, "ai_used": False})
    assert result["reason"] == bugcrowd_conduct.REASON_NOT_REVIEWED
    assert "subject to rejection" in result["message"]


def test_an_answer_written_as_a_word_is_not_an_answer():
    result = bugcrowd_conduct.verdict({"human_reviewed": "yes", "ai_used": False})
    assert result["reason"] == bugcrowd_conduct.REASON_UNREADABLE
    assert "was not a boolean" in result["message"]


def test_whether_ai_was_used_has_to_be_answered():
    """The answer decides which of the confidentiality conditions are checked."""
    result = bugcrowd_conduct.verdict({"human_reviewed": True})
    assert result["reason"] == bugcrowd_conduct.REASON_AI_UNSTATED


def test_ai_use_without_the_confidentiality_condition_is_refused():
    blocked = bugcrowd_conduct.verdict({"human_reviewed": True, "ai_used": True})
    assert blocked["reason"] == bugcrowd_conduct.REASON_CONFIDENTIALITY
    assert "confidential information" in blocked["message"]
    allowed = bugcrowd_conduct.verdict(ANSWERS)
    assert allowed["status"] == bugcrowd_conduct.ALLOWED
    assert allowed["human_reviewed"] is True


def test_no_ai_use_needs_no_confidentiality_answer():
    result = bugcrowd_conduct.verdict({"human_reviewed": True, "ai_used": False})
    assert result["status"] == bugcrowd_conduct.ALLOWED


def test_the_gate_only_applies_to_a_bugcrowd_profile():
    assert not bugcrowd_conduct.is_bugcrowd({"handle": "acme"})
    assert not bugcrowd_conduct.is_bugcrowd(None)
    assert bugcrowd_conduct.is_bugcrowd({"handle": "acme", "bugcrowd": {"engagement_id": "x"}})
    assert bugcrowd_conduct.is_bugcrowd(
        {"handle": "acme", "source": {"retrieved_via": "bugcrowd_hacker_api"}})


def test_unvalidated_volume_is_refused_rather_than_warned_about():
    cap = int(bugcrowd_conduct.load()["enforcement"]["unvalidated_volume"]["cap"])
    good = [{"finding_id": "f%d" % index, "attestation": ANSWERS} for index in range(cap)]
    assert bugcrowd_conduct.volume_verdict(good)["status"] == bugcrowd_conduct.ALLOWED
    too_many = [{"finding_id": "f%d" % index, "attestation": ANSWERS} for index in range(cap + 1)]
    refused = bugcrowd_conduct.volume_verdict(too_many)
    assert refused["status"] == bugcrowd_conduct.BLOCKED
    assert refused["reason"] == bugcrowd_conduct.REASON_VOLUME
    assert "30-day suspension" in refused["message"]
    unattested = bugcrowd_conduct.volume_verdict([{"finding_id": "f1", "attestation": {}}])
    assert unattested["status"] == bugcrowd_conduct.BLOCKED
    assert unattested["unattested"][0]["finding"] == "f1"


# ----------------------------------------------------- the profile, the rate
def test_the_briefs_rate_is_read_and_carried_as_its_own_quote():
    profile = bugcrowd_profile.build_profile(ENGAGEMENT, SCOPE, BRIEF)
    assert bugcrowd_profile.rate_per_second(profile) == 5
    assert "5 requests per second" in (profile["request_rate"]["quote"] or "")
    assert pipeline.rate_for(profile, None)["source"] == "profile"


def test_a_brief_that_states_no_rate_leaves_the_repositorys_own():
    profile = bugcrowd_profile.build_profile(
        ENGAGEMENT, SCOPE, dict(BRIEF, description="Be gentle."))
    assert bugcrowd_profile.rate_per_second(profile) is None
    rate = pipeline.rate_for(profile, None)
    assert rate["source"] == "default"
    gaps = bugcrowd_report.manifest(
        ENGAGEMENT, SCOPE, dict(BRIEF, description="Be gentle."))["gaps"]
    assert "rate_not_stated" in [gap["id"] for gap in gaps]


def test_a_brief_that_forbids_automation_refuses_the_run_even_when_attested():
    forbidding = dict(BRIEF, description="Automated tools are not permitted on this program.")
    profile = bugcrowd_profile.build_profile(ENGAGEMENT, SCOPE, forbidding)
    assert profile["automation"]["state"] == "forbidden"
    gate = pipeline.gate_for(profile, attestation=ANSWERS)
    assert gate["status"] == "blocked"
    assert gate["reason"] == bugcrowd_conduct.REASON_BRIEF_FORBIDS
    assert "supersede" in gate["message"]


def test_a_silent_brief_leaves_the_platforms_conditional_posture():
    profile = bugcrowd_profile.build_profile(ENGAGEMENT, SCOPE, BRIEF)
    assert profile["automation"]["state"] == "needs_validation"
    gate = pipeline.gate_for(profile, attestation=ANSWERS)
    assert gate["status"] == "allowed"
    assert gate["conduct"]["status"] == bugcrowd_conduct.ALLOWED


def test_the_pipeline_gate_refuses_a_bugcrowd_run_without_answers():
    profile = bugcrowd_profile.build_profile(ENGAGEMENT, SCOPE, BRIEF)
    gate = pipeline.gate_for(profile)
    assert gate["status"] == "blocked"
    assert gate["reason"] == bugcrowd_conduct.REASON_REQUIRED
    assert gate["conduct"]["answers"] == {}


def test_the_gate_carries_the_stop_condition_as_numbers():
    profile = bugcrowd_profile.build_profile(ENGAGEMENT, SCOPE, BRIEF)
    gate = pipeline.gate_for(profile, attestation=ANSWERS)
    block = gate["bugcrowd"]
    assert block["rate"]["per_host_per_minute"] == 300  # 5/s from the brief
    assert block["rate"]["source"] == "brief"
    assert block["stop_conditions"][0]["id"] == "degradation"
    assert "immediately suspend" in block["quote"]


# ------------------------------------------------------- the stop condition
def _outcome(host, *, timed_out=False, status="ok", stderr="", stdout=""):
    return {"check": {"check_id": "c", "tool_id": "t", "host": host},
            "result": {"status": status, "timed_out": timed_out, "stderr": stderr, "stdout": stdout}}


def test_two_timeouts_on_one_host_suspend_the_run():
    watch = bugcrowd_runtime.AvailabilityWatch(threshold=2)
    assert watch.note("a.test", _outcome("a.test", timed_out=True)) is None
    trip = watch.note("a.test", _outcome("a.test", timed_out=True))
    assert trip is not None
    assert trip["state"] == bugcrowd_runtime.SUSPENDED
    assert trip["signal"] == "timeout"
    assert "immediately suspend" in trip["quote"]


def test_a_connection_failure_counts_and_the_tools_own_500_counts():
    watch = bugcrowd_runtime.AvailabilityWatch(threshold=2)
    for _ in range(2):
        watch.note("a.test", _outcome("a.test", status="error",
                                     stderr="requests.exceptions.ConnectionError: connection refused"))
    assert watch.tripped
    assert watch.trip["signal"] == "connection"
    other = bugcrowd_runtime.AvailabilityWatch(threshold=2)
    for _ in range(2):
        other.note("b.test", _outcome("b.test", stdout='{"diagnostics": [{"message": "HTTP 503"}]}'))
    assert other.tripped
    assert other.trip["signal"] == "status_503"


def test_a_tools_own_error_with_no_connection_shape_does_not_count():
    """A tool that crashed on its own is not evidence about the target."""
    watch = bugcrowd_runtime.AvailabilityWatch(threshold=2)
    watch.note("a.test", _outcome("a.test", status="error", stderr="KeyError: 'host'"))
    watch.note("a.test", _outcome("a.test", status="error", stderr="KeyError: 'host'"))
    assert not watch.tripped
    assert watch.state()["state"] == bugcrowd_runtime.RUNNING


def test_strain_on_different_hosts_does_not_trip():
    watch = bugcrowd_runtime.AvailabilityWatch(threshold=2)
    watch.note("a.test", _outcome("a.test", timed_out=True))
    watch.note("b.test", _outcome("b.test", timed_out=True))
    assert not watch.tripped


def test_the_pipeline_stops_starting_checks_when_the_watch_trips():
    profile = bugcrowd_profile.build_profile(ENGAGEMENT, SCOPE, BRIEF)
    gate = pipeline.gate_for(profile, attestation=ANSWERS)
    checks = [{"check_id": "c%d" % index, "tool_id": "t", "host": "fixture.test",
               "url": "https://fixture.test/", "endpoint": "/", "tool_name": "T", "argv": []}
              for index in range(3)]
    planned = {
        "state": "ready", "gate": gate, "rate": {"per_minute": 300},
        "eligibility": ELIGIBILITY,
        "limits": {"workers": 1, "max_requests": 10, "check_timeout_seconds": 5,
                   "per_host_per_minute": 300},
        "checks": checks, "class_runs": [],
    }
    ran = []

    def fake_runner(script, argv, **kwargs):
        ran.append(1)
        return {"status": "error", "timed_out": True, "error_code": "timeout", "stdout": "",
                "stderr": "timed out", "duration_ms": 5000}

    result = pipeline.run(planned, runner_fn=fake_runner, script_for=lambda tool: "/tmp/x.py",
                          sleeper=lambda seconds: None)
    assert len(ran) == 2, "the third check must not be started"
    assert result["suspended_checks"] == 1
    assert result["runtime"]["state"] == bugcrowd_runtime.SUSPENDED
    assert "strain" in result["sentence"]


def test_a_run_without_a_bugcrowd_gate_carries_no_watch():
    planned = {"state": "ready", "gate": {"status": "allowed"},
               "eligibility": ELIGIBILITY,
               "limits": {"workers": 1, "max_requests": 1, "check_timeout_seconds": 5},
               "checks": [], "class_runs": []}
    result = pipeline.run(planned, runner_fn=lambda *a, **k: {}, script_for=lambda tool: "/tmp/x.py",
                          sleeper=lambda seconds: None)
    assert result["runtime"] is None


# ------------------------------------------------- the scope and the targets
def test_the_inventory_counts_what_the_scope_published():
    inv = inventory()
    assert inv["scope"]["counts"]["in_scope"] == 4
    assert inv["scope"]["counts"]["out_of_scope"] == 2
    assert inv["scope"]["counts"]["vrt_exclusions"] == 1
    assert inv["scope"]["vrt_version_state"] == "same"
    assert inv["engagement"]["code"] == "fixture"


def test_a_target_is_matched_by_its_own_rule():
    rows = inventory()["scope"]["in_scope"]
    assert bugcrowd_report.match_target(rows, "https://api.fixture.test/v1/users/7")["how"].startswith(
        "the target is under the listed URL")
    assert bugcrowd_report.match_target(rows, "fixture.test")["how"].startswith("the host is the listed")
    assert bugcrowd_report.match_target(rows, "192.0.2.44")["how"].startswith("the address is inside")
    sub = bugcrowd_report.match_target(rows, "www.fixture.test")
    assert sub["how"] == "subdomain_of_listed_host"
    assert sub["subdomain_of"]["value"] == "fixture.test"
    assert bugcrowd_report.match_target(rows, "elsewhere.test")["matched"] is False


def test_an_out_of_scope_row_outranks_a_listed_parent():
    rows = inventory()["scope"]["out_of_scope"]
    assert bugcrowd_report.match_out_of_scope(rows, "https://legacy.fixture.test")["value"] == "legacy.fixture.test"
    assert bugcrowd_report.match_out_of_scope(rows, "198.51.100.9")["value"] == "198.51.100.0/24"
    assert bugcrowd_report.match_out_of_scope(rows, "fixture.test") is None


# ----------------------------------------------------------- the submission
def test_a_complete_finding_composes_with_its_vrt_entry():
    result = bugcrowd_report.compose(finding(), inventory(),
                                     conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.READY, result["problems"]
    draft = result["draft"]
    fields = {item["id"]: item for item in draft["fields"]}
    assert fields["technical_severity"]["value"]["vrt_id"] == "broken_access_control.idor"
    assert fields["technical_severity"]["needs_variant"] is True
    assert fields["target"]["target_id"] == "t2"
    assert draft["severity"]["priority"] is None
    assert "not guaranteed" in draft["severity"]["note"]


def test_an_out_of_scope_target_is_refused():
    result = bugcrowd_report.compose(finding(target="https://legacy.fixture.test"), inventory(),
                                     conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.REFUSED
    assert any("out of scope" in item["reason"] for item in result["problems"] if item["blocking"])


def test_a_target_the_brief_does_not_list_is_refused():
    result = bugcrowd_report.compose(finding(target="https://elsewhere.test"), inventory(),
                                     conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.REFUSED
    assert any("only on the systems the brief lists" in item["reason"]
               for item in result["problems"] if item["blocking"])


def test_a_finding_the_taxonomy_does_not_describe_is_refused():
    result = bugcrowd_report.compose(finding(kind="android_insecure_build"), inventory(),
                                     conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.REFUSED
    severity = [item for item in result["problems"] if item["field"] == "technical_severity"]
    assert severity and severity[0]["blocking"]


def test_a_class_on_the_non_qualifying_list_is_refused_unless_chained():
    header = dict(finding(kind="missing_security_header", vrt_class="missing_security_header",
                          vrt_id="server_security_misconfiguration.lack_of_security_headers.x_frame_options"))
    refused = bugcrowd_report.compose(header, inventory(),
                                      conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert refused["state"] == bugcrowd_report.REFUSED
    assert any("do not qualify for a reward" in item["reason"]
               for item in refused["problems"] if item["blocking"])
    chained = bugcrowd_report.compose(dict(header, chained_attack=True), inventory(),
                                      conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert chained["state"] == bugcrowd_report.READY, chained["problems"]


def test_an_engagement_exclusion_is_refused_and_a_conditional_one_is_a_note():
    scope = dict(SCOPE, vrt_exclusions=[
        {"id": "x1", "vrt_ids": [{"id": "broken_access_control.idor", "version": "1.19"}],
         "exclusion_type": "excluded", "all_targets": True}])
    strict = bugcrowd_report.manifest(ENGAGEMENT, scope, BRIEF)
    refused = bugcrowd_report.compose(finding(), strict, conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert refused["state"] == bugcrowd_report.REFUSED
    assert any("excludes" in item["reason"] for item in refused["problems"] if item["blocking"])

    conditional = bugcrowd_report.compose(finding(), inventory(),
                                          conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert conditional["state"] == bugcrowd_report.READY
    notes = [item for item in conditional["problems"] if not item["blocking"]]
    assert any("conditionally" in item["reason"] for item in notes) is False  # idor is not excluded
    header = dict(finding(kind="missing_security_header", vrt_class="missing_security_header",
                          vrt_id="server_security_misconfiguration.lack_of_security_headers.x_frame_options",
                          chained_attack=True))
    result = bugcrowd_report.compose(header, inventory(), conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert any("conditionally" in item["reason"] for item in result["problems"] if not item["blocking"])


def test_the_form_limits_are_the_forms_own():
    long_description = dict(finding(), details="x" * 25001)
    result = bugcrowd_report.compose(long_description, inventory(),
                                     conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.REFUSED
    assert any("25000" in item["reason"] for item in result["problems"] if item["blocking"])


def test_a_report_with_no_proof_of_concept_is_refused():
    result = bugcrowd_report.compose(finding(evidence=[]), inventory(),
                                     conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.REFUSED
    assert any(item["field"] == "attachments" for item in result["problems"] if item["blocking"])


def test_a_proof_of_concept_on_a_public_host_is_refused():
    result = bugcrowd_report.compose(
        finding(evidence=[{"kind": "video", "label": "poc", "excerpt": "https://youtu.be/xyz"}]),
        inventory(), conduct=bugcrowd_conduct.verdict(ANSWERS))
    assert result["state"] == bugcrowd_report.REFUSED
    assert bugcrowd_report.public_poc_hosts("see https://imgur.com/a/1") == ["imgur.com"]


def test_a_report_with_no_review_attestation_is_refused():
    result = bugcrowd_report.compose(finding(), inventory(), conduct=bugcrowd_conduct.verdict(None))
    assert result["state"] == bugcrowd_report.REFUSED
    assert any(item["field"] == "human_review" for item in result["problems"] if item["blocking"])


# --------------------------------------------------------------- the tools
def _write(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def test_the_manifest_tool_reads_three_records_and_writes_the_inventory(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "bugcrowd_scope_manifest.py"),
         _write(tmp_path, "engagement.json", ENGAGEMENT),
         "--scope", _write(tmp_path, "scope.json", SCOPE),
         "--brief", _write(tmp_path, "brief.json", BRIEF),
         "--handle", "fixture", "--target", "https://api.fixture.test/v1/users/1"],
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["requests_sent"] == 0
    assert payload["results"]["scope"]["counts"]["in_scope"] == 4
    assert payload["results"]["target"]["in_scope"] is True


def test_the_submission_tool_refuses_an_unmapped_class_and_prints_the_reason(tmp_path):
    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "bugcrowd_submission.py"),
         _write(tmp_path, "finding.json", finding(kind="android_dangerous_permission")),
         "--scope", _write(tmp_path, "scope.json", SCOPE),
         "--brief", _write(tmp_path, "brief.json", BRIEF),
         "--engagement", _write(tmp_path, "engagement.json", ENGAGEMENT),
         "--conduct", _write(tmp_path, "conduct.json", ANSWERS)],
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["results"]["state"] == bugcrowd_report.REFUSED
    assert "unmapped" in result.stderr
    assert payload["results"]["vrt"][0]["state"] == bugcrowd_vrt.UNMAPPED


# ------------------------------------------------------------ the client
def test_the_token_is_sent_as_the_platform_shows_it():
    from engine import bugcrowd_api

    assert bugcrowd_api.token_header_value(TOKEN) == TOKEN
    assert bugcrowd_api.token_header_value("abc:def") == "Token abc:def"
    with pytest.raises(bugcrowd_api.BugcrowdCredentialsRejected):
        bugcrowd_api.token_header_value("Bearer abc")
    with pytest.raises(bugcrowd_api.BugcrowdCredentialsRejected):
        bugcrowd_api.token_header_value("")


def test_the_platform_is_named_and_a_wrong_one_is_refused():
    from engine import bugcrowd_api

    assert bugcrowd_api.base_url("eu") == "https://hacker-api.eu.bugcrowd.net"
    assert bugcrowd_api.base_url("us") == "https://hacker-api.bugcrowd.com"
    with pytest.raises(bugcrowd_api.BugcrowdError):
        bugcrowd_api.base_url("au")


def test_the_scope_object_matches_only_what_a_host_scan_can_reach():
    from engine import bugcrowd_api

    engagement = bugcrowd_api.parse_engagement(ENGAGEMENT)
    assert engagement is not None
    scope = bugcrowd_api.parse_scope(SCOPE)
    built = bugcrowd_api.scope_from(engagement, scope, BRIEF)
    labels = sorted(asset.label for asset in built.assets)
    assert labels == ["192.0.2.0/24", "api.fixture.test", "fixture.test"]
    assert built.other_assets == {"android": 1}
    assert built.vrt_version == "1.19"
    assert built.rate_per_second == 5


def test_the_client_never_puts_the_token_in_a_fingerprint_it_returns():
    from engine import bugcrowd_api

    digest = bugcrowd_api.fingerprint(TOKEN)
    assert TOKEN not in digest
    assert len(digest) == 16
