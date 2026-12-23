# -*- coding: utf-8 -*-
"""The ineligible-class filter: four cases, and an override that is not a whitelist."""
from __future__ import annotations

from engine import class_filter

REJECTED = [
    {"class": "missing_security_header", "row": 4,
     "quote": "Missing security headers without a demonstrated impact are not eligible."},
    {"class": "open_redirect", "row": 7,
     "quote": "Open redirects on their own are not eligible."},
]

DECLARED = {
    "tools": {
        "header_scanner": {"output_classes": ["missing_security_header"]},
        "mixed_scanner": {"output_classes": ["missing_security_header", "exposed_file"]},
        "brute_forcer": {"output_classes": ["exposed_file"], "action": "brute_force"},
        "clean_scanner": {"output_classes": ["exposed_file"]},
        "strange_scanner": {"output_classes": ["not_a_known_class"]},
        "empty_declaration": {"output_classes": []},
    },
    "prohibited_actions": ["brute_force", "account_creation"],
}

GOOD_OVERRIDE = {
    "class": "missing_security_header",
    "presumed_impact": "a clickjackable payout action on the merchant console",
    "asset": "merchant.grab.example",
    "evidence_required": "the action performed inside a frame with the payout confirmed",
    "scope": {"run_id": "run-1", "tool_id": "header_scanner", "asset": "merchant.grab.example"},
    "expires_with_run": True,
    "class_row": 4,
}


def test_case_1_a_tool_whose_only_output_is_rejected_is_filtered_with_its_quote():
    decision = class_filter.decide("header_scanner", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.FILTERED
    assert "Missing security headers" in decision["quote"]


def test_case_2_mixed_output_passes_and_the_rejected_part_is_suppressed_and_recorded():
    decision = class_filter.decide("mixed_scanner", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.PARTIAL
    assert decision["suppressed"] == ["missing_security_header"]
    assert "exposed_file" in decision["classes"]


def test_case_3_an_unmapped_class_waits_for_a_decision_rather_than_passing():
    unknown = class_filter.decide("strange_scanner", REJECTED, DECLARED)
    assert unknown["decision"] == class_filter.NEEDS_DECISION
    assert "not_a_known_class" in unknown["reason"]

    undeclared = class_filter.decide("nobody_declared_me", REJECTED, DECLARED)
    assert undeclared["decision"] == class_filter.NEEDS_DECISION
    assert "no output classes are declared" in undeclared["reason"]

    empty = class_filter.decide("empty_declaration", REJECTED, DECLARED)
    assert empty["decision"] == class_filter.NEEDS_DECISION


def test_case_4_a_prohibited_action_is_filtered_even_with_a_clean_output_class():
    decision = class_filter.decide("brute_forcer", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.FILTERED
    assert "brute_force" in decision["reason"]


def test_a_clean_tool_passes_with_no_quote():
    decision = class_filter.decide("clean_scanner", REJECTED, DECLARED)
    assert decision["decision"] == class_filter.PASSES
    assert decision["quote"] is None


def test_an_override_with_every_field_passes_the_class_it_names():
    decision = class_filter.decide("header_scanner", REJECTED, DECLARED, override=GOOD_OVERRIDE)
    assert decision["decision"] == class_filter.PASSES
    assert decision["override"]["ok"] is True
    assert decision["override"]["class_row"] == 4


def test_an_override_missing_a_field_is_refused():
    for field in ("presumed_impact", "asset", "evidence_required", "class_row"):
        broken = dict(GOOD_OVERRIDE)
        broken.pop(field)
        honoured = class_filter.check_override(broken, "header_scanner", "missing_security_header")
        assert not honoured["ok"], field
        assert any(field in problem for problem in honoured["problems"]), field


def test_an_override_that_does_not_expire_is_a_whitelist_and_is_refused():
    broken = dict(GOOD_OVERRIDE, expires_with_run=False)
    honoured = class_filter.check_override(broken, "header_scanner", "missing_security_header")
    assert not honoured["ok"]
    assert any("whitelist" in problem for problem in honoured["problems"])


def test_an_override_for_another_tool_or_class_is_refused():
    other_tool = dict(GOOD_OVERRIDE, scope=dict(GOOD_OVERRIDE["scope"], tool_id="clean_scanner"))
    assert not class_filter.check_override(other_tool, "header_scanner",
                                           "missing_security_header")["ok"]
    other_class = dict(GOOD_OVERRIDE, **{"class": "open_redirect"})
    assert not class_filter.check_override(other_class, "header_scanner",
                                           "missing_security_header")["ok"]


def test_a_refused_override_does_not_silently_pass_the_run():
    decision = class_filter.decide("header_scanner", REJECTED, DECLARED,
                                   override={"class": "missing_security_header"})
    assert decision["decision"] == class_filter.FILTERED
    assert decision["override"]["ok"] is False


def test_the_declarations_file_declares_only_the_tool_whose_row_was_answered_for():
    """The catalogue declares no output classes, so the file must not pretend.

    Case 3 is load-bearing precisely because of this: every tool starts there
    until someone writes a declaration and answers for it. Eight rows have been
    answered for, and this asserts the set exactly, so a ninth cannot arrive
    without someone saying here what answered for it.

    What answered for `dex_code` (2026-12-22): it walks one APK's instruction
    stream on disk and sends nothing, so its row is `local_file_read` and its one
    class is `hardcoded_secret`, a credential compiled into the app. Its `why`
    says what it does not claim: a process started, a class loaded at run time or
    a reflection call is a family a review starts from, not a finding, until a
    proof shows it is reachable with data an attacker controls.

    What answered for `surface_map`: it sends read-only requests to an in-scope host
    and records what came back with nobody signed in, so its row can only be the
    missing-authorization class, as a lead the two-account control proves. Its review
    and description say the same thing, and its test holds all three together.

    What answered for the two APK rows (35ee366): each declares
    `local_file_read` - it reads files on disk and sends nothing - and each
    names only classes that exist in `engine/class_library.py`. Their `why`
    also says what they do not claim: routing keys and permission or signer
    moves name no class on their own.
    """
    declarations = class_filter.load_declarations()
    # The three tools the hunt's path uses, and the APK reader the package path
    # uses, have been answered for. Every other tool in the catalogue is still a
    # decision waiting to be made.
    assert sorted(declarations["tools"]) == [
        "apk_deeplink_map",
        "apk_surface",
        "apk_version_diff",
        "bugcrowd_scope_manifest",
        "bugcrowd_submission",
        "dex_code",
        "http_security_header_scanner",
        "intigriti_scope_manifest",
        "intigriti_submission",
        "manual_get_under_guard",
        "manual_get_waypoint_edge_check",
        "surface_map",
    ]
    assert "brute_force" in declarations["prohibited_actions"]
    row = declarations["tools"]["http_security_header_scanner"]
    assert row["action"] == "read"
    # A declaration may only name classes the library knows: a made-up class
    # would read as a pass for every program whose list does not mention it.
    assert row["output_classes"]
    known = class_filter.declared_classes()
    assert set(row["output_classes"]) <= set(known)
    for tool_id in ("crtsh", "nuclei_scan", "tls_analysis", "subdomain_takeover"):
        assert tool_id not in declarations["tools"]
    # The package reader's row names every class it can produce, and a class it
    # cannot produce would be a pass it never earned.
    package_row = declarations["tools"]["apk_surface"]
    assert package_row["action"] == "local_file_read"
    assert set(package_row["output_classes"]) <= set(known)
