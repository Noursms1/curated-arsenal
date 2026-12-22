# -*- coding: utf-8 -*-
"""Intigriti-native work: the code-of-conduct gate, the asset model, the report shape.

Three layers, and each test here is about a claim one of them makes:

  * the gate asks the questions Intigriti's code of conduct asks and refuses only
    the answers the code of conduct makes impossible - a run with no attestation,
    a finding not directly discovered or tested, AI used with nothing said about
    how. The quotes are pinned to the wording the published code of conduct uses,
    so an edit that drifts from the source fails here rather than in a report;
  * the asset model reads the value the API sends rather than the id, because the
    published table and the live API disagree about the spelling (`Url`, `iOS`,
    `IpRange`) and the live API also carries Tier 4 and Tier 5;
  * the submission refuses what could not be a submission: an out-of-scope asset,
    an endpoint outside its asset, a severity that contradicts its own score, no
    evidence, a proof of concept hosted off the platform, an unanswered
    code-of-conduct question.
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

from engine import class_filter, intigriti_conduct, intigriti_report, pipeline  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures" / "intigriti"
SCRIPTS = BASE_DIR / "data" / "scripts"
PAT = "pat-0123456789abcdef"
CREDENTIALS = {"X-Intigriti-Token": PAT, "X-Intigriti-Username": "nour"}

ANSWERS = {
    "directly_discovered": True,
    "tested_on_target": True,
    "understood": True,
    "ai_used": True,
    "ai_disclosure": ("Two test accounts and a hand comparison of the two responses; an assistant "
                      "helped tighten the write-up, and every step was re-run by hand."),
}


def program():
    return json.loads((FIXTURES / "program_detail.json").read_text(encoding="utf-8"))


def finding(**overrides):
    base = {
        "title": "IDOR on /v1/users exposes another customer's record",
        "kind": "authorization_two_account",
        "asset": "https://api.acme.example/v1",
        "endpoint": "https://api.acme.example/v1/users/1002",
        "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "details": "Account A requesting /v1/users/1002 with its own session receives B's record.",
        "impact": "Any authenticated customer reads every other customer's record.",
        "evidence": [{"kind": "response", "label": "A reading B", "excerpt": "HTTP/1.1 200 OK"}],
    }
    base.update(overrides)
    return base


def inventory():
    return intigriti_report.manifest(program(), username="noursms")


# --------------------------------------------------------------- the quotes
def test_the_quotes_are_the_published_wording():
    """Pinned so a quote that drifts from the code of conduct fails here.

    The source is the Community Code of Conduct, "The use of AI", read on
    2026-12-22. These sentences are the ones the gate refuses with, so they have
    to be the platform's own words and not a paraphrase of them.
    """
    assert "directly discovered, tested, and understood" in intigriti_conduct.quote("personal_verification")
    assert "Disclose when and how AI was used" in intigriti_conduct.quote("disclosure")
    assert "invented endpoints" in intigriti_conduct.quote("no_fabrication")
    assert "not replace understanding" in intigriti_conduct.quote("understanding")
    assert "closed without response" in intigriti_conduct.quote("unverified_output")
    assert intigriti_conduct.source_url().startswith("https://kb.intigriti.com/")


def test_the_severity_scale_covers_the_whole_cvss_range_without_a_gap():
    levels = [(item["min"], item["max"], item["id"]) for item in
              intigriti_report.load()["severity_scale"]["levels"]]
    assert [item[2] for item in levels] == ["low", "medium", "high", "critical", "exceptional"]
    assert levels[0][0] == 0.1 and levels[-1][1] == 10.0
    for left, right in zip(levels, levels[1:]):
        assert right[0] - left[1] < 0.11
    assert intigriti_report.severity_for_cvss(9.4)["id"] == "critical"
    assert intigriti_report.severity_for_cvss(9.5)["id"] == "exceptional"
    assert intigriti_report.severity_for_cvss(0.0) is None
    assert intigriti_report.severity_for_cvss(10.1) is None


# ----------------------------------------------------------------- the gate
def test_a_run_with_no_attestation_is_refused_in_the_platforms_own_words():
    result = intigriti_conduct.verdict(None)
    assert result["status"] == intigriti_conduct.BLOCKED
    assert result["reason"] == intigriti_conduct.REASON_REQUIRED
    assert "directly discovered, tested, and understood" in result["message"]


def test_an_answer_written_as_a_word_is_not_an_answer():
    result = intigriti_conduct.verdict({"directly_discovered": "yes"})
    assert result["reason"] == intigriti_conduct.REASON_UNREADABLE
    assert "was not a boolean" in result["message"]


def test_a_finding_the_researcher_did_not_test_is_refused():
    answers = dict(ANSWERS, tested_on_target=False)
    result = intigriti_conduct.verdict(answers)
    assert result["reason"] == intigriti_conduct.REASON_NOT_PERSONAL
    assert "tested_on_target" in result["message"]


def test_ai_with_no_disclosure_is_refused_and_a_disclosure_is_carried():
    blocked = intigriti_conduct.verdict(dict(ANSWERS, ai_disclosure=""))
    assert blocked["reason"] == intigriti_conduct.REASON_DISCLOSURE
    allowed = intigriti_conduct.verdict(ANSWERS)
    assert allowed["status"] == intigriti_conduct.ALLOWED
    assert allowed["disclosure"].startswith("Two test accounts")
    assert intigriti_conduct.disclosure_sentence(allowed).startswith("AI use: Two test accounts")
    none = intigriti_conduct.verdict(dict(ANSWERS, ai_used=False, ai_disclosure=""))
    assert none["status"] == intigriti_conduct.ALLOWED
    assert "none" in intigriti_conduct.disclosure_sentence(none)


def test_the_gate_only_applies_to_an_intigriti_profile():
    assert not intigriti_conduct.is_intigriti({"handle": "acme"})
    assert not intigriti_conduct.is_intigriti(None)
    assert intigriti_conduct.is_intigriti({"handle": "acme", "intigriti": {"program_id": "x"}})
    assert intigriti_conduct.is_intigriti(
        {"handle": "acme", "source": {"retrieved_via": "intigriti_researcher_api"}})


def test_the_pipeline_gate_carries_the_answers_and_refuses_without_them():
    profile = {"handle": "acme", "name": "Acme", "intigriti": {"program_id": "x"},
               "required_headers": {"headers": {}, "problems": [], "explicitly_none": True}}
    refused = pipeline.gate_for(profile)
    assert refused["status"] == "blocked"
    assert refused["reason"] == intigriti_conduct.REASON_REQUIRED
    assert refused["conduct"]["answers"] == {}

    allowed = pipeline.gate_for(profile, attestation=ANSWERS)
    assert allowed["status"] == "unstated"
    assert allowed["conduct"]["status"] == intigriti_conduct.ALLOWED
    assert allowed["conduct"]["answers"]["directly_discovered"] is True
    assert allowed["conduct"]["disclosure"].startswith("Two test accounts")


def test_a_program_that_forbids_automation_outranks_the_attestation():
    profile = {"handle": "acme", "name": "Acme", "intigriti": {"program_id": "x"},
               "automation": {"state": "forbidden", "quote": "No automated tools.", "section": "Rules"},
               "required_headers": {"headers": {}, "problems": [], "explicitly_none": True}}
    gate = pipeline.gate_for(profile, attestation=ANSWERS)
    assert gate["status"] == "blocked"
    assert "Program rules forbid this" in (gate.get("message") or "")
    assert gate["conduct"]["status"] == intigriti_conduct.ALLOWED


def test_a_hackerone_profile_is_untouched_by_the_conduct_gate():
    profile = {"handle": "acme", "required_headers": {"headers": {}, "problems": [],
                                                      "explicitly_none": True}}
    assert pipeline.gate_for(profile).get("conduct") is None


# ------------------------------------------------------------ asset model
def test_the_asset_model_reads_the_value_the_api_sends_not_the_id():
    rows = intigriti_report.assets_of(program())
    kinds = {(row["endpoint"], row["type"]) for row in rows}
    assert ("*.acme.example", "wildcard") in kinds
    assert ("https://api.acme.example/v1", "url") in kinds
    assert ("203.0.113.0/24", "ip_range") in kinds
    assert ("com.acme.app", "android") in kinds
    # The published spelling and the live one are the same row: Url and URL both
    # read as a URL, and the id is only a fallback.
    assert intigriti_report.asset_type({"id": 1, "value": "Url"})["kind"] == "url"
    assert intigriti_report.asset_type({"id": 1, "value": "URL"})["kind"] == "url"
    assert intigriti_report.asset_type({"id": 4, "value": "IpRange"})["kind"] == "ip_range"
    assert intigriti_report.asset_type({"id": 3, "value": "iOS"})["kind"] == "ios"


def test_an_out_of_scope_tier_is_excluded_from_every_scope_decision():
    payload = program()
    payload["domains"]["content"].append({
        "id": "d9", "type": {"id": 1, "value": "Url"},
        "endpoint": "https://legacy.acme.example",
        "tier": {"id": 5, "value": "Out Of Scope"}, "description": "retired"})
    rows = intigriti_report.assets_of(payload)
    match = intigriti_report.match_target(rows, "https://legacy.acme.example/x")
    assert match["matched"] is True
    assert match["in_scope"] is False


def test_a_wildcard_matches_a_subdomain_and_not_the_apex():
    rows = inventory()["assets"]["rows"]
    assert intigriti_report.match_target(rows, "https://shop.acme.example/")["in_scope"] is True
    apex = intigriti_report.match_target(rows, "https://acme.example/")
    assert apex["matched"] is False


def test_a_url_asset_matches_by_host_and_path_prefix():
    rows = inventory()["assets"]["rows"]
    url_row = [row for row in rows if row["type"] == "url"][0]
    assert intigriti_report.match_target([url_row], "https://api.acme.example/v1/users")["matched"]
    # Outside the published path the URL row does not match; the wildcard still
    # does, which is why the report checks the endpoint against the asset it
    # names rather than against the program's whole list.
    assert not intigriti_report.match_target(
        [url_row], "https://api.acme.example/v2/users")["matched"]
    # The URL row wins over the wildcard: it names the host and the path.
    assert intigriti_report.match_target(
        rows, "https://api.acme.example/v1/users")["asset"]["endpoint"].endswith("/v1")


def test_an_ip_range_asset_is_matched_by_membership():
    rows = inventory()["assets"]["rows"]
    inside = intigriti_report.match_target(rows, "203.0.113.7")
    assert inside["in_scope"] is True and inside["asset"]["type"] == "ip_range"
    assert not intigriti_report.match_target(rows, "198.51.100.7")["matched"]


# ---------------------------------------------------------------- manifest
def test_the_manifest_names_the_gaps_a_run_has_to_respect():
    payload = program()
    payload["rulesOfEngagement"]["content"]["testingRequirements"]["automatedTooling"] = None
    gaps = {item["id"]: item for item in intigriti_report.manifest(payload)["gaps"]}
    assert "rate_not_stated" in gaps
    assert "request_header_placeholder" in gaps
    assert gaps["request_header_placeholder"]["formable"] is False
    formed = {item["id"]: item for item in intigriti_report.manifest(payload, username="nour")["gaps"]}
    assert formed["request_header_placeholder"]["formable"] is True


def test_a_zero_rate_is_not_a_permission():
    payload = program()
    payload["rulesOfEngagement"]["content"]["testingRequirements"]["automatedTooling"] = 0
    gaps = {item["id"] for item in intigriti_report.manifest(payload)["gaps"]}
    assert "rate_zero" in gaps


def test_the_manifest_states_what_the_api_does_not_expose():
    limits = {item["id"] for item in inventory()["limits"]}
    assert "no submission endpoint" in limits
    assert "no severity scale, no bounty table, no vulnerability-type list" in limits


# ------------------------------------------------------------------ compose
def test_a_complete_finding_composes_in_the_forms_order():
    composed = intigriti_report.compose(finding(), inventory(),
                                        conduct=intigriti_conduct.verdict(ANSWERS))
    assert composed["state"] == intigriti_report.READY
    ids = [field["id"] for field in composed["draft"]["fields"]]
    assert ids[:5] == ["title", "asset", "endpoint", "vulnerability_type", "cvss"]
    assert ids[-1] == "ai_disclosure"
    assert composed["draft"]["severity"]["id"] == "high"
    assert composed["draft"]["fields"][1]["value"] == "https://api.acme.example/v1"


@pytest.mark.parametrize("overrides, field", [
    ({"asset": "https://legacy.acme.example", "endpoint": "https://legacy.acme.example/x"}, "asset"),
    ({"asset": "https://elsewhere.example", "endpoint": "https://elsewhere.example/x"}, "asset"),
    ({"endpoint": "https://api.acme.example/v2/users/1"}, "endpoint"),
    ({"evidence": []}, "details"),
    ({"severity": "info"}, "severity"),
    ({"severity": "critical"}, "severity"),
    ({"cvss_vector": "CVSS:2.0/AV:N"}, "cvss"),
    ({"details": "PoC video at https://youtu.be/abcdefgh"}, "attachments"),
    ({"impact": ""}, "impact"),
])
def test_a_finding_that_could_not_be_a_submission_is_refused(overrides, field):
    payload = program()
    payload["domains"]["content"].append({
        "id": "d9", "type": {"id": 1, "value": "Url"},
        "endpoint": "https://legacy.acme.example",
        "tier": {"id": 5, "value": "Out Of Scope"}, "description": "retired"})
    composed = intigriti_report.compose(
        finding(**overrides), intigriti_report.manifest(payload),
        conduct=intigriti_conduct.verdict(ANSWERS))
    assert composed["state"] == intigriti_report.REFUSED
    assert field in [item["field"] for item in composed["problems"] if item["blocking"]]


def test_a_run_with_no_attestation_cannot_be_written_up():
    composed = intigriti_report.compose(finding(), inventory(), conduct=intigriti_conduct.verdict(None))
    assert composed["state"] == intigriti_report.REFUSED
    assert "ai_disclosure" in [item["field"] for item in composed["problems"]]


def test_an_informational_finding_has_no_level_on_the_scale():
    composed = intigriti_report.compose(finding(severity="info"), inventory(),
                                        conduct=intigriti_conduct.verdict(ANSWERS))
    reasons = " ".join(item["reason"] for item in composed["problems"])
    assert "no severity on Intigriti's five-level scale" in reasons


# -------------------------------------------------------------------- tools
def _run_tool(name, argv):
    return subprocess.run([sys.executable, str(SCRIPTS / name)] + argv,
                          capture_output=True, text=True, timeout=60)


def test_the_manifest_tool_reads_a_saved_record(tmp_path):
    path = tmp_path / "program.json"
    path.write_text(json.dumps(program()), encoding="utf-8")
    done = _run_tool("intigriti_scope_manifest.py", [str(path), "--username", "nour"])
    assert done.returncode == 0, done.stderr
    payload = json.loads(done.stdout)
    assert payload["status"] == "completed"
    assert payload["results"]["program"]["handle"] == "acme"
    assert payload["results"]["assets"]["count"] == 4
    assert payload["requests_sent"] == 0
    assert payload["files_examined"] >= 1


def test_the_manifest_tool_refuses_a_file_that_is_not_a_program(tmp_path):
    path = tmp_path / "notaprogram.json"
    path.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    done = _run_tool("intigriti_scope_manifest.py", [str(path)])
    assert done.returncode == 2
    assert "no program record" in done.stderr


def test_the_submission_tool_writes_the_draft_and_refuses_without_an_attestation(tmp_path):
    program_path = tmp_path / "program.json"
    program_path.write_text(json.dumps(program()), encoding="utf-8")
    finding_path = tmp_path / "finding.json"
    finding_path.write_text(json.dumps(finding()), encoding="utf-8")
    conduct_path = tmp_path / "conduct.json"
    conduct_path.write_text(json.dumps(ANSWERS), encoding="utf-8")

    ready = _run_tool("intigriti_submission.py", [
        str(finding_path), "--program", str(program_path), "--conduct", str(conduct_path)])
    assert ready.returncode == 0, ready.stderr
    payload = json.loads(ready.stdout)
    assert payload["results"]["state"] == "ready"
    assert payload["results"]["draft"]["fields"][0]["id"] == "title"

    refused = _run_tool("intigriti_submission.py", [
        str(finding_path), "--program", str(program_path), "--conduct", str(tmp_path / "missing.json")])
    assert refused.returncode == 2
    assert "conduct" in refused.stderr


# ------------------------------------------------------------- class filter
def test_a_tool_that_emits_no_findings_is_not_an_unmapped_class():
    decision = class_filter.decide("intigriti_scope_manifest", [])
    assert decision["decision"] == class_filter.PASSES
    assert decision["emits_no_findings"] is True


def test_a_declaration_cannot_both_name_classes_and_emit_none(tmp_path):
    path = tmp_path / "declarations.json"
    path.write_text(json.dumps({"prohibited_actions": [], "tools": {
        "made_up_tool": {"action": "local_file_read",
                         "output_classes": ["exposed_file"],
                         "emits_no_findings": True,
                         "why": "both, which is not a decision"}}}), encoding="utf-8")
    decision = class_filter.decide("made_up_tool", [], declarations=class_filter.load_declarations(str(path)))
    assert decision["decision"] == class_filter.NEEDS_DECISION
    assert "both names output classes" in decision["reason"]


# ------------------------------------------------------------- a tier that can back itself
def _program_with_bands(bands, tier_label="Tier 1", tier_id=4):
    """A record that carries its own tier table, the way a program could publish one."""
    payload = _program_with_an_excluded_asset()
    payload["tiers"] = [{"id": tier_id, "value": tier_label, "severities": bands}]
    for row in payload["domains"]["content"]:
        if row["endpoint"] == "*.acme.example":
            row["tier"] = {"id": tier_id, "value": tier_label}
    return payload


def test_a_tier_label_never_renders_without_its_bands_or_a_statement():
    """A label alone implies a judgement, so the row has to back it or say it cannot.

    The live API carries a tier's id and its label and nothing about what a finding
    on it is worth, and the label is a per-program display index. So every row that
    names a tier carries either that tier's severity bands or a sentence saying the
    program publishes none - never a bare label.
    """
    from engine import intigriti_report

    for payload in (_program_with_an_excluded_asset(),
                    _program_with_bands([{"name": "Critical", "min": 9.0, "max": 10.0},
                                         {"name": "High", "min": 7.0, "max": 8.9}])):
        manifest = intigriti_report.manifest(payload)
        for row in manifest["assets"]["rows"]:
            if not row["tier"]:
                continue
            assert row["tier_bands"] or row["tier_note"], row
            assert row["tier_id"] is not None, ("a label with no id cannot be traced back "
                                               "to the row the program published: %s" % row)
        for tier in manifest["assets"]["tiers"]:
            assert tier["bands"] or tier["note"], tier

    # The row says what is missing, and the tier summary says why in a sentence.
    plain = intigriti_report.manifest(_program_with_an_excluded_asset())
    assert plain["assets"]["rows"][0]["tier_note"] == "no published bands"
    assert "No severity bands are published for this tier" in plain["assets"]["tiers"][0]["note"]


def test_two_programs_with_the_same_tier_label_and_different_bands_render_differently():
    """The same words on two programs are not the same thing, so they cannot read the same.

    One program's "Tier 1" carries one set of severity bands and another's carries
    another; a card that showed only the label would tell a reader that both assets
    are worth the same.
    """
    from engine import intigriti_report

    one = intigriti_report.manifest(_program_with_bands(
        [{"name": "Critical", "min": 9.0, "max": 10.0}, {"name": "High", "min": 7.0, "max": 8.9}]))
    two = intigriti_report.manifest(_program_with_bands(
        [{"name": "Critical", "min": 9.5, "max": 10.0}, {"name": "High", "min": 8.0, "max": 9.4}]))

    row_one = next(row for row in one["assets"]["rows"] if row["tier"] == "Tier 1")
    row_two = next(row for row in two["assets"]["rows"] if row["tier"] == "Tier 1")
    assert row_one["tier"] == row_two["tier"]
    assert row_one["tier_bands"] != row_two["tier_bands"]
    assert row_one["tier_bands"][0] == {"name": "Critical", "min": 9.0, "max": 10.0}

    # And a program with the same label but no table says so instead of borrowing one.
    bare = intigriti_report.manifest(_program_with_an_excluded_asset())
    row_bare = next(row for row in bare["assets"]["rows"] if row["tier"] == "Tier 1")
    assert row_bare["tier_bands"] is None
    assert row_bare["tier_note"]


def test_a_403_from_the_api_reaches_the_page_as_restricted_not_unavailable(client, auth, monkeypatch):
    """The wrong answer was confident: a 403 became "upstream unavailable".

    A 403 is an answer about access - permission, terms not re-accepted, an account
    that is not identity-checked, or a rate limit - and the platform's own web page
    answers a wrong URL with the same status. None of that is "the program is not
    available", so the route answers 403 with restricted: true and the reasons, and
    a caller cannot read it as a verdict about the program.
    """
    from engine import intigriti_api

    def refuse(program_id, pat, timeout=15):
        raise intigriti_api.IntigritiForbidden(intigriti_api.FORBIDDEN_MESSAGE,
                                              reasons=intigriti_api.FORBIDDEN_REASONS)

    monkeypatch.setattr(intigriti_api, "fetch_program", refuse)
    response = client.get("/api/intigriti/programs/acme", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["detail"]["restricted"] is True
    assert error["detail"]["reason"] == "intigriti_forbidden"
    assert error["detail"]["reasons"] == intigriti_api.FORBIDDEN_REASONS
    causes = error["detail"]["causes"]
    assert len(causes) == 4
    # Every cause says what would unlock it, and the one the API does not carry is
    # named as somebody else's finding rather than dressed as an API field.
    assert all(item["unlock"] for item in causes)
    reported = [item for item in causes if item["source"] != "platform"]
    assert len(reported) == 1 and "another agent" in reported[0]["source"]
    assert "identity" in reported[0]["cause"]
    assert "not_a_verdict" in error["detail"]
    assert error["code"] == "unauthorized", "restricted access is a denial, not an outage"


# ------------------------------------------------------------ the card agrees with itself
def _program_with_an_excluded_asset():
    """A program whose record carries one in-scope asset and one Out Of Scope one."""
    return {
        # The shape the researcher API answers with, which is what manifest() reads:
        # an enum is an object with a value, not a bare string.
        "id": "p-visual", "handle": "acme", "name": "Acme Corporation",
        "status": {"id": 2, "value": "Open"}, "type": {"id": 1, "value": "Bug bounty"},
        "confidentialityLevel": {"id": 1, "value": "Public"},
        "webLinks": {"detail": "https://app.intigriti.com/researcher/programs/acme/acme/detail"},
        "domains": {"id": "d-visual", "content": [
            {"id": "1", "endpoint": "*.acme.example", "type": {"id": 7, "value": "Wildcard"},
             "tier": {"id": 4, "value": "Tier 1"}, "description": "", "requiredSkills": []},
            {"id": "2", "endpoint": "https://api.acme.example/v1", "type": {"id": 1, "value": "Url"},
             "tier": {"id": 3, "value": "Tier 2"}, "description": "", "requiredSkills": []},
            {"id": "3", "endpoint": "https://legacy.acme.example", "type": {"id": 1, "value": "Url"},
             "tier": {"id": 5, "value": "Out Of Scope"}, "description": "", "requiredSkills": []},
            {"id": "4", "endpoint": "com.acme.app", "type": {"id": 2, "value": "Android"},
             "tier": {"id": 3, "value": "Tier 2"}, "description": "", "requiredSkills": []},
        ]},
        "rulesOfEngagement": {"id": "r-visual", "content": {
            "description": "Only test accounts you own.",
            "testingRequirements": {"automatedTooling": 2,
                                    "requestHeader": "X-Intigriti-Username: {Username}",
                                    "userAgent": "Mozilla/5.0 Intigriti-Researcher/<username>"},
            "safeHarbour": True}},
    }


def test_the_counts_line_and_the_manifest_agree_on_the_same_payload(client, auth, monkeypatch):
    """The two scope summaries on one card are one claim, so they are read together.

    The card prints the counts line ("22 entries a host scan can match, 8 it
    cannot, 2 excluded, 32 in all") and, under it, the manifest's asset table
    ("32 asset(s): 30 in scope, 2 carrying the Out Of Scope tier"). They disagreed
    in the same screen because each was built from a different split of the same
    record, and the permissive one won: an asset the program excluded still passed
    the scope check. This asserts the two lines against each other on one payload,
    which is the invariant that would have caught it - not each line against its
    own fixture, where both were internally consistent.
    """
    import app as app_module
    from engine import intigriti_api

    record = intigriti_api.parse_program(_program_with_an_excluded_asset(),
                                         fetched_at="2026-12-22T09:00:00Z")
    monkeypatch.setattr(intigriti_api, "fetch_program",
                        lambda program_id, pat, timeout=15: record)

    response = client.get("/api/intigriti/programs/acme", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]

    counts = result["scope"]["counts"]
    assets = result["manifest"]["assets"]
    assert counts["total"] == assets["count"]
    assert counts["excluded"] == assets["out_of_scope"]
    assert counts["matchable"] + sum(counts["unmatchable"].values()) == assets["in_scope"]
    assert counts["excluded"] == 1
    assert "legacy.acme.example" not in result["scope"]["matchable"]


def test_ten_refusals_are_ordered_hardest_first():
    """A wall of red is a generic failure; the reader needs the one that stops them.

    The order is the platform's own severity of consequence: the attestation
    first, because nothing else can be judged until the run may exist; then an
    asset it excludes, which it closes rather than argues; then the score; then
    the evidence; warnings last.
    """
    from engine import intigriti_report

    problems = [
        {"field": "attachments", "blocking": True},
        {"field": "impact", "blocking": False},
        {"field": "details", "blocking": True},
        {"field": "cvss", "blocking": True},
        {"field": "asset", "blocking": True},
        {"field": "ai_disclosure", "blocking": True},
    ]
    ordered = [item["field"] for item in intigriti_report.order_problems(problems)]
    assert ordered == ["ai_disclosure", "asset", "cvss", "details", "attachments", "impact"]

    # The same order comes out of a real compose, where several checks trip at once.
    from engine import intigriti_api

    record = intigriti_api.parse_program(_program_with_an_excluded_asset(),
                                         fetched_at="2026-12-22T09:00:00Z")
    payload = intigriti_report.compose(
        {"title": "", "details": "", "impact": "", "asset": "https://legacy.acme.example",
         "cvss_score": 9.8},
        intigriti_report.manifest_from_record(record, username="nour"),
        conduct={"status": "blocked", "message": "nothing was attested"},
    )
    fields = [item["field"] for item in payload["problems"]]
    assert fields[0] == "ai_disclosure"
    assert fields.index("asset") < len(fields) - 1
    assert payload["state"] == "refused"


# ------------------------------------------------------------------- route
def test_an_intigriti_scan_without_the_answers_is_refused_before_recon_runs(
        client, auth, monkeypatch):
    import app as app_module
    from engine import intigriti_api

    record = intigriti_api.parse_program(program(), fetched_at="2026-12-22T09:00:00Z")
    monkeypatch.setattr(intigriti_api, "fetch_program",
                        lambda program_id, pat, timeout=15: record)
    monkeypatch.setattr(intigriti_api, "fetch_program_scope",
                        lambda reference, pat: intigriti_api.scope_from(record))
    monkeypatch.setattr(app_module.recon, "run",
                        lambda *a, **k: pytest.fail("a run refused by the code of conduct "
                                                    "must not start"))

    response = client.post("/api/recon", json={
        "target": "https://api.acme.example/v1",
        "program": "acme",
        "program_source": "intigriti",
        "program_id": record.program_id,
    }, headers=dict(auth, **CREDENTIALS))

    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["detail"]["reason"] == intigriti_conduct.REASON_REQUIRED
    assert "directly discovered, tested, and understood" in error["message"]
    assert {item["id"] for item in error["detail"]["questions"]} >= {
        "directly_discovered", "tested_on_target", "understood", "ai_used", "ai_disclosure"}


# ------------------------------------------------------- the page's two surfaces
def _stub_program(monkeypatch):
    from engine import intigriti_api

    record = intigriti_api.parse_program(program(), fetched_at="2026-12-22T09:00:00Z")
    monkeypatch.setattr(intigriti_api, "fetch_program",
                        lambda program_id, pat, timeout=15: record)
    return record


def test_the_program_card_carries_the_manifest(client, auth, monkeypatch):
    """The card shows the scope before a program is chosen, and its own limits.

    What it must not do is look complete when the API said little: the manifest
    carries its gaps and the list of things the researcher API does not expose,
    and the card renders those beside the assets.
    """
    _stub_program(monkeypatch)
    response = client.get("/api/intigriti/programs/acme", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200, response.get_data(as_text=True)
    manifest = response.get_json()["result"]["manifest"]
    assert manifest["assets"]["count"] == 4
    assert manifest["assets"]["by_type"]["wildcard"] == 1
    assert manifest["rules"]["automated_tooling_per_second"] == 5
    assert manifest["rules"]["request_header"]
    assert {item["id"] for item in manifest["gaps"]} >= {"request_header_placeholder"}
    assert any(item["id"] == "no submission endpoint" for item in manifest["limits"])


def _draft_body(**overrides):
    body = {
        "program_id": "acme",
        "finding": finding(),
        "ai_use": dict(ANSWERS),
    }
    body.update(overrides)
    return body


def test_the_draft_route_composes_a_ready_submission(client, auth, monkeypatch):
    _stub_program(monkeypatch)
    response = client.post("/api/intigriti/submission", json=_draft_body(),
                           headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["state"] == "ready"
    assert result["draft"]["severity"]["id"] == "high"
    assert [field["id"] for field in result["draft"]["fields"]][:5] == [
        "title", "asset", "endpoint", "vulnerability_type", "cvss"]
    assert result["conduct"]["status"] == intigriti_conduct.ALLOWED
    assert result["conduct"]["disclosure"].startswith("Two test accounts")
    # Nothing is submitted, and the response says so rather than implying it.
    assert "web form" in result["submission"]


@pytest.mark.parametrize("overrides, field, reason", [
    ({"finding": finding(asset="https://elsewhere.example",
                         endpoint="https://elsewhere.example/x")}, "asset", "no in-scope asset"),
    ({"finding": finding(evidence=[])}, "details", "no evidence"),
    ({"finding": finding(severity="info")}, "severity", "five-level scale"),
    ({"ai_use": None}, "ai_disclosure", "not answered"),
])
def test_the_draft_route_returns_each_refusal_with_its_field(client, auth, monkeypatch,
                                                            overrides, field, reason):
    _stub_program(monkeypatch)
    response = client.post("/api/intigriti/submission", json=_draft_body(**overrides),
                           headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["state"] == intigriti_report.REFUSED
    blocking = [item for item in result["problems"] if item["blocking"]]
    assert field in [item["field"] for item in blocking]
    assert any(reason in item["reason"] for item in blocking if item["field"] == field)


def test_the_draft_route_asks_for_a_finding_and_a_program(client, auth, monkeypatch):
    _stub_program(monkeypatch)
    no_finding = client.post("/api/intigriti/submission", json={"program_id": "acme"},
                             headers=dict(auth, **CREDENTIALS))
    assert no_finding.status_code == 400
    assert no_finding.get_json()["error"]["detail"]["reason"] == "finding_required"
    no_program = client.post("/api/intigriti/submission", json={"finding": finding()},
                             headers=dict(auth, **CREDENTIALS))
    assert no_program.status_code == 400
    assert no_program.get_json()["error"]["detail"]["reason"] == "program_required"
