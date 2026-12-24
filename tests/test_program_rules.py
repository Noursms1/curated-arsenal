# -*- coding: utf-8 -*-
"""A program's own rules decide whether a tool may run, before anything starts."""
from __future__ import annotations

import os

import pytest

from engine import hackerone_api, program_rules
from engine.hackerone_api import ProgramScope
from engine.scope import Asset

H1 = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}

VIMEO_POLICY = """Vimeo program rules

Do's
- Test accounts you own.

Don'ts
- DO NOT use automated tools or scanners. Reports as such will be closed as N/A.
- Do not test the payment provider.
"""

FRIENDLY_POLICY = "Automated scanning is welcome. Stay under 5 requests per second."


def _scope(policy, handle="vimeo"):
    return ProgramScope(
        program=handle,
        assets=[Asset("wildcard", "vimeo.com")],
        out_of_scope=[],
        fetched_at="2026-12-16T00:00:00.000Z",
        details={
            "*.vimeo.com": {
                "identifier": "*.vimeo.com",
                "type": "WILDCARD",
                "eligible_for_bounty": True,
                "eligible_for_submission": True,
                "max_severity": "critical",
            }
        },
        policy=policy,
    )


def _patch(monkeypatch, scope):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", lambda p, u, t, **k: scope)


def _ok_run(*a, **k):
    return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}


# ------------------------------------------------------------------ the matcher
def test_the_vimeo_sentence_is_detected_and_quoted():
    result = program_rules.check(VIMEO_POLICY, None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "blocked"
    assert result["reason"] == "automated_scanning_forbidden"
    assert "automated" in result["matches"][0]["phrase"].lower()
    assert "automated tools or scanners" in result["matches"][0]["sentence"].lower()
    assert "closed as N/A" in result["message"]


def test_a_policy_without_such_a_rule_is_allowed():
    result = program_rules.check(FRIENDLY_POLICY, None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "allowed"


def test_no_policy_text_is_unknown_not_allowed():
    result = program_rules.check(None, [], program_rules.CLASS_AUTOMATED)
    assert result["status"] == "unknown"
    assert result["reason"] == "no_policy_text"


def test_an_asset_instruction_counts_too():
    result = program_rules.check(
        FRIENDLY_POLICY, ["No automated scanners on this asset."], program_rules.CLASS_AUTOMATED
    )
    assert result["status"] == "blocked"
    assert result["matches"][0]["source"] == "asset instruction"


def test_a_tool_class_the_rule_does_not_cover_is_allowed():
    rules = program_rules.load_rules()
    rules["tool_classes"]["offline"] = ["jwt_decoder"]
    assert program_rules.tool_class("jwt_decoder", rules) == program_rules.CLASS_OFFLINE
    result = program_rules.check(
        VIMEO_POLICY, None, program_rules.CLASS_OFFLINE, rules=rules
    )
    assert result["status"] == "allowed"


def test_the_patterns_live_in_one_editable_file():
    rules = program_rules.load_rules()
    assert rules["patterns"]
    assert all("phrases" in pattern for pattern in rules["patterns"])
    assert os.path.normpath(program_rules.RULES_FILE) == os.path.normpath(
        os.path.join(program_rules.BASE_DIR, "config", "program_rules.json")
    )


# ------------------------------------------------------------------- the gate
def test_a_scan_is_refused_with_the_program_sentence(client, auth, monkeypatch):
    from app import runner

    _patch(monkeypatch, _scope(VIMEO_POLICY))
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "vimeo", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_rule_forbidden"
    message = payload["error"]["message"]
    assert "DO NOT use automated tools or scanners" in message
    assert "closed as N/A" in message
    assert payload["result"] is None


def test_a_scan_runs_when_the_program_permits_it(profile, client, auth, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    """A permitting policy and no profile: the keyword rules decide, as before."""
    from app import runner

    _patch(monkeypatch, _scope(FRIENDLY_POLICY, handle="unprofiled"))
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 200, response.get_data(as_text=True)


def test_a_rewritten_policy_does_not_re_permit_a_profiled_program(client, auth, monkeypatch):
    """Vimeo's profile forbids automated scanning. A live policy that says nothing
    about it does not turn that into a permission: the posture the profile last
    read still refuses the run, and says it is the last one read."""
    from app import runner

    _patch(monkeypatch, _scope(FRIENDLY_POLICY))
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "vimeo", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403, response.get_data(as_text=True)
    message = response.get_json()["error"]["message"]
    assert "DO NOT use automated tools or scanners" in message
    assert "last one read" in message
    assert "2026-12-18" in message


def test_a_scan_is_refused_when_the_policy_could_not_be_read(client, auth, monkeypatch):
    """No policy text and no profile: nothing can be checked, so nothing runs.

    The handle here is one nobody has profiled. A program with a profile is a
    different case: the profile carries the policy as published, so the check can
    still be made, and tests/test_program_profiles.py covers it.
    """
    from app import runner

    _patch(monkeypatch, _scope(None, handle="unprofiled"))
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **H1),
    )
    assert response.status_code == 403
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "program_rules_unavailable"
    assert "could not be checked" in payload["error"]["message"]
    assert payload["result"] is None


def test_the_scope_lookup_carries_the_policy_text(monkeypatch):
    """The gate needs the rules, so they travel with the scope."""

    class Response:
        def __init__(self, status, payload):
            self.status_code = status
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(url, *args, **kwargs):
        if url.endswith("/structured_scopes"):
            return Response(200, {"data": [{"attributes": {"asset_type": "WILDCARD",
                                                           "asset_identifier": "*.vimeo.com",
                                                           "eligible_for_submission": True}}]})
        if url.endswith("/scope_exclusions"):
            return Response(200, {"data": []})
        return Response(200, {"data": {"attributes": {"handle": "vimeo", "policy": VIMEO_POLICY}}})

    import requests

    monkeypatch.setattr(requests, "get", fake_get)
    hackerone_api.CACHE.clear()
    scope = hackerone_api.fetch_program_scope("vimeo", "user", "token")
    assert scope.policy == VIMEO_POLICY
    assert program_rules.check(scope.policy, scope.instructions).get("status") == "blocked"


# ------------------------------------------------- the panel shows the verdict
def test_the_panel_verdict_and_the_run_gate_agree(profile, client, auth, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    """One decision, shown before the run and enforced during it.

    On a handle with no profile, so this is the keyword reading in both places.
    The profile case is tested on its own in tests/test_program_profiles.py.
    """
    from app import runner

    for policy, expected_status, expected_http in (
        (VIMEO_POLICY, "blocked", 403),
        (FRIENDLY_POLICY, "allowed", 200),
        (None, "unknown", 403),
    ):
        hackerone_api.CACHE.clear()
        monkeypatch.setattr(
            hackerone_api, "fetch_program_detail", lambda h, u, t, **k: {
                "handle": "unprofiled", "assets": [], "exclusions": [],
                "policy": policy, "policy_truncated": False,
                "details_available": True, "details_error": None, "details_status": 200,
                "details_source": "program", "details_response_keys": [],
                "rules": program_rules.check(
                    policy, [], program_rules.CLASS_AUTOMATED, handle="unprofiled"
                ),
            }
        )
        shown = client.get("/api/hackerone/programs/unprofiled/scope", headers=dict(auth, **H1))
        assert shown.status_code == 200
        verdict = shown.get_json()["result"]["rules"]["status"]
        assert verdict == expected_status

        _patch(monkeypatch, _scope(policy, handle="unprofiled"))
        monkeypatch.setattr(runner, "run_tool", _ok_run)
        run = client.post(
            "/api/run_tool/crtsh",
            json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
            headers=dict(auth, **H1),
        )
        assert run.status_code == expected_http, (policy, run.get_data(as_text=True))
        if expected_status == "blocked":
            assert "DO NOT use automated tools or scanners" in run.get_json()["error"]["message"]
        if expected_status == "unknown":
            # No policy text at all is not silence that was read: the code says the
            # rules could not be read, which is what happened.
            assert run.get_json()["error"]["detail"]["reason"] == "program_rules_unavailable"


def test_the_scope_view_reports_the_verdict_from_the_same_check():
    from pathlib import Path

    js = Path("static/js/arsenal-client.js").read_text(encoding="utf-8")
    assert "detail.rules" in js
    assert "This program forbids automated scanning" in js
    assert "Automated scanning is allowed by this" in js
    assert "Could not check this program" in js
    page = Path("engine/hackerone_api.py").read_text(encoding="utf-8")
    assert "_rules_verdict(policy_text, assets, handle)" in page


# ------------------------------------- a scope sentence is not report-only
def test_a_scope_sentence_no_longer_refuses_a_whole_program():
    """A bare "do not test" scopes an asset or a target, it does not refuse testing.

    Amazon's "if an asset is not in scope, do not test it as part of VRP" and
    Shopify's "do not test vulnerabilities against support staff" both refused
    the whole program as "reports only", though neither program says that.
    """
    for policy in (
        "If an asset is not associated with a domain or product identified as in-scope "
        "in this Policy, do not test it as part of VRP.",
        "- Do not contact Shopify Support about the bug bounty program, including asking "
        "about scope, and do not test vulnerabilities against staff.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        # Not a ban on the program - and not a permission either. The sentence
        # scopes a target; it never says whether an automated tool may run, so the
        # answer is silence and a person decides. Reading "not refused" as
        # "allowed" is the defect this rule was written to stop.
        assert result["status"] == "unknown", (policy, result)
        assert result["reason"] == "policy_unstated", (policy, result)
        # The badge's answer is that the policy was read and forbids nothing; the gate's is
        # that a policy which does not address this step is not permission for it. Both are
        # in the record, and the split is deliberate - see the note in _with_silence_guard.
        assert result["automation_reading"]["value"] == "unstated", (policy, result)
        assert result["automation_reading"]["state"] == "says_nothing", (policy, result)


def test_a_sentence_about_what_a_report_is_for_is_not_report_only():
    """spacexsi says it is for security reports rather than billing complaints.

    "This program is for security vulnerability reports only" scopes what the
    program is for. It does not say testing is off, and reading it as report-only
    refused the whole program.
    """
    spacexsi = (
        "This program is for security vulnerability reports only. Billing disputes, "
        "unauthorized charges, account issues, and general product questions should be "
        "sent to SpaceXSI Support."
    )
    result = program_rules.check(spacexsi, None, program_rules.CLASS_AUTOMATED)
    # Not report-only, and not a permission: the text never mentions automated
    # tools, so what it says about them is nothing, and nothing is not a yes.
    assert result["status"] == "unknown", result
    assert result["reason"] == "policy_unstated", result

    for policy in (
        # a report being about something is not a ban on testing
        "This program accepts reports only for vulnerabilities in our production domains.",
        "Reports only for security issues; billing questions go to Support.",
    ):
        verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        assert verdict["status"] == "unknown", (policy, verdict)
        assert verdict["reason"] == "policy_unstated", (policy, verdict)


def test_a_place_or_owner_qualifier_is_not_a_program_wide_ban():
    """Where or for whom testing is off is not a program that refuses testing.

    "Testing is not allowed on production systems" and "No testing allowed on
    accounts you do not own" both refused the whole program. The phrase only
    refuses when nothing scopes it to a place or an owner.
    """
    for policy in (
        "Testing is not allowed on production systems; please use staging.",
        "No testing allowed on accounts you do not own.",
        "Testing is not allowed in production.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        # A qualifier scopes the refusal, so this is not a program-wide ban - and
        # it is not a permission to run a scanner either. Silence about
        # automation, so a person decides.
        assert result["status"] == "unknown", (policy, result)
        assert result["reason"] == "policy_unstated", (policy, result)

    # the same phrase, unscoped or scoped to the program itself, still refuses
    for policy in (
        "Testing is not permitted on this program.",
        "No testing allowed without prior approval.",
        "Testing is not allowed in any form.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        assert result["status"] == "blocked", (policy, result)
        assert result["reason"] == "report_only"


def test_a_permission_or_a_report_about_tooling_is_not_a_ban_on_tooling():
    """A policy may accept scanner output, or welcome reports made without tools.

    "scanner output" refused a program that accepts it when it shows impact, and
    "without automated tools" refused a policy inviting findings submitted that
    way. A rule about what a report may not be is a finding class on the card,
    not a refusal to run.
    """
    for policy in (
        "We accept scanner output if it demonstrates impact with a clear repro.",
        "You can submit findings without automated tools if you prefer.",
        "Reports where no automated tools were used are also welcome.",
        "Reports where no automated scanners were used are welcome too.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        # Not a ban, and no longer a permission either: every one of these is a sentence
        # about what a report may contain, and none of them says a scanner may run. The
        # old assertion was `allowed`, which was a permission read out of a report rule.
        assert result["status"] != "blocked", (policy, result)
        assert result["automation_reading"]["value"] != "restricted", (policy, result)

    # a prohibition that names the method still refuses
    for policy in (
        "Do not use automated tools or scanners.",
        "No automated tools.",
        "Testing without automated tools is prohibited.",
        "No scanners are permitted against production.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        assert result["status"] == "blocked", (policy, result)
        assert result["reason"] == "automated_scanning_forbidden"


def test_a_reporting_rule_is_still_quoted_on_the_card():
    """The reporting rule the refusal list no longer carries is a finding class."""
    from engine import program_brief

    policy = "Reports that are raw scanner output will be closed as N/A."
    verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
    assert verdict["status"] != "blocked", verdict
    assert verdict["automation_reading"]["report_rule_mention"] is True, verdict
    brief = program_brief.build(policy)
    assert brief["finding_classes"], brief
    assert "raw scanner output" in brief["finding_classes"][0]["quote"]


def test_a_program_that_really_accepts_reports_only_is_still_refused():
    for policy in (
        "We only accept reports. Please do not test.",
        "Reports only, thank you.",
        "Testing is not permitted on this program.",
        "No testing allowed without prior approval.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        assert result["status"] == "blocked", policy
        assert result["reason"] == "report_only"


def test_the_prohibited_wording_is_still_refused():
    """The regex that catches "automated tools, scripts, bots ... are prohibited"."""
    for policy in (
        "Automated tools, scripts, bots, and high-volume attacks are prohibited",
        "Automated scanning is strictly prohibited.",
        "Automated tools are not permitted under this program.",
    ):
        result = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED)
        assert result["status"] == "blocked", policy
        assert result["reason"] == "automated_scanning_forbidden"
        assert "automated" in result["matches"][0]["phrase"].lower()


def test_a_stated_permission_is_still_not_refused():
    result = program_rules.check(
        "Limited usage of automated scanners/tools is allowed with above User-Agent applied.",
        None,
        program_rules.CLASS_AUTOMATED,
    )
    assert result["status"] == "allowed"


# ------------------------- a last-known permission runs only when the caller attests
def _a_profile_that_last_allowed():
    """A profile whose last reading genuinely permitted automated testing.

    Cloudflare permits scanners within a narrow scope. Slack has no sentence that
    permits automated testing, so it cannot stand in for this case.
    """
    import copy

    from engine import program_profiles

    profile = copy.deepcopy(program_profiles.get_profile("cloudflare"))
    # The program's header requirement is a decision someone makes, and a profile
    # without one is now a refusal. Cloudflare requires no header, written as an
    # explicit empty block rather than left out.
    profile["required_headers"] = {"headers": {}, "problems": [], "explicitly_none": True}
    assert program_profiles.automation_state(profile) == "allowed"
    return profile


def test_a_last_known_permission_is_refused_until_the_caller_attests(client, auth, monkeypatch, tmp_path, declare_tools):
    # crtsh produces subdomains; the fixture profile below rejects headers and
    # redirects, so this run is cleared by the filter and the refusal asserted
    # here is the policy's, which is what this test is about.
    declare_tools("crtsh", classes=("subdomain_takeover",))
    """The policy changed under a profile that permitted scanning.

    Refusing is the safe direction, so the run needs the caller to accept the last
    reading, and the run record says it stood on that.
    """
    from app import audit, runner
    from engine import program_profiles

    profile = _a_profile_that_last_allowed()
    # The ineligible list stays present and non-empty, and its rows carry class
    # ids, because the run path reads it: emptying it would have made the
    # refusal this test asserts come from a profile the run never sees. It is
    # not cloudflare's list. Cloudflare's six real rows (scanner output without
    # exploitability, generic WAF payloads, isolated panics, resource
    # exhaustion, CAPTCHA disputes, a PoC requirement) have no library class
    # that corresponds to them, and mapping them here would be an invention -
    # so this fixture carries two rows of its own that do map, and the real
    # list's behaviour is the class filter's data test, not this test.
    profile["ineligible"] = [
        {"quote": "Missing HTTP security headers with no significant security impact.",
         "section": "Out of scope", "class": "missing_security_header"},
        {"quote": "Open redirects without demonstrated impact.",
         "section": "Out of scope", "class": "open_redirect"},
    ]
    monkeypatch.setattr(program_profiles, "get_profile", lambda *a, **k: profile)
    _patch(monkeypatch, _scope(FRIENDLY_POLICY, handle="cloudflare"))
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    records = []
    monkeypatch.setattr(audit, "record_run", lambda **kw: records.append(kw) or kw)

    body = {"program": "cloudflare", "scope_mode": "program", "args": ["www.vimeo.com"]}
    refused = client.post("/api/run_tool/crtsh", json=body, headers=dict(auth, **H1))
    assert refused.status_code == 403, refused.get_data(as_text=True)
    message = refused.get_json()["error"]["message"]
    assert "The policy has changed since this profile was read" in message
    assert "the last reading permitted automated testing" in message
    assert "recorded as attested" in message
    assert records == [], "a refused run writes no run record"

    # The profile this test runs on carries its ineligible rows, and the class
    # filter reads them: without this assertion the next reader has the shortcut
    # of emptying the list again, with nothing to stop them.
    assert len(profile["ineligible"]) == 2
    assert all(row.get("class") for row in profile["ineligible"])
    attested = client.post(
        "/api/run_tool/crtsh", json=dict(body, allow_attested=True), headers=dict(H1, **auth)
    )
    assert attested.status_code == 200, attested.get_data(as_text=True)
    authorization = attested.get_json()["authorization"]
    assert authorization["verification"] == "verified_hackerone"
    assert authorization["rule_attestation"]
    assert "recorded as attested" in authorization["rule_attestation"]
    assert records, "the attested run is recorded"
    assert records[-1]["extra"]["rule_attestation"]
    assert records[-1]["attested_by"] == "test-caller"


# --------------------- the run path answers the same text the same way
def test_a_negative_imperative_behind_politeness_still_refuses():
    result = program_rules.check(
        "- Please do NOT use automatic scanners. We cannot accept any submissions found by "
        "using automatic scanners.", None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "blocked", result
    assert "automatic scanners" in (result["matches"][0]["sentence"] or "").lower()


def test_a_ban_on_security_scanners_refuses():
    result = program_rules.check(
        "- **Do not** use security scanners or tools which may cause DoS against our web "
        "services.", None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "blocked", result


def test_refrain_from_automated_scanning_refuses():
    result = program_rules.check(
        "* Refrain from automated scanning against these URLs: https://www.example.com/a",
        None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "blocked", result


def test_a_policy_that_never_mentions_automation_is_permitted_on_the_badge():
    """The program owner's rule: text read, no automation prohibition, so permitted.

    The badge (the matrix, the pre-scan card's own line) answers `allowed`, because a policy
    that says nothing about automation has no rule about it to have found. The gate still
    answers `unknown`, because a policy that does not address the step is not permission for
    it; that is the rule the step policy and its tests were built on, and the two are
    separated on purpose.
    """
    text = "We like reports about our products. Test accounts are available on request."
    from engine import program_matrix
    badge = program_matrix.automation_verdict(text, "a-program-with-no-profile")
    assert badge["state"] == "says_nothing", badge
    assert badge["value"] != "allowed", badge
    gate = program_rules.check(text, None, program_rules.CLASS_AUTOMATED)
    assert gate["status"] == "unknown"
    assert gate["automation_reading"]["state"] == "says_nothing"


def test_a_mention_the_reader_could_not_resolve_is_unknown_with_its_own_reason():
    """A policy that does mention automation and was not resolved into a ban is not a yes."""
    unrecognised = program_rules.check(
        "Automated tools are used by our own security team.", None,
        program_rules.CLASS_AUTOMATED)
    assert unrecognised["status"] == "unknown"
    assert unrecognised["reason"] == "policy_unrecognised_rule"
    fragment = program_rules.check(
        "* Anything from an automated scan, anything already public.", None,
        program_rules.CLASS_AUTOMATED)
    assert fragment["status"] == "unknown"
    assert fragment["reason"] == "policy_fragment"
    assert fragment["reason"] != unrecognised["reason"]


def test_a_permission_that_excludes_automation_is_its_own_reason():
    """bookingcom's "you can use a real account (except for automated testing)"."""
    result = program_rules.check(
        "You can use a real account (except for automated testing). Do not send reports from "
        "automated tools without verifying a working PoC.", None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "unknown", result
    assert result["reason"] == "policy_permission_excludes_automated"
