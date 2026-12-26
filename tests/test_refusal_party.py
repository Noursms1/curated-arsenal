# -*- coding: utf-8 -*-
"""A refusal carries the party that refused, and the three parties stay distinct."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from engine.refusal import (
    APP_GUARD,
    AUTHORISED_TARGETS,
    PARTIES,
    PROGRAM_SCOPE,
    Refusal,
)
from engine.scope import ScopeDenied

ROOT = Path(__file__).resolve().parents[1]


def test_a_refusal_cannot_be_constructed_without_a_party():
    with pytest.raises(TypeError):
        Refusal("out_of_scope", "Target is explicitly out of scope for this program.")


def test_a_party_that_is_not_one_of_the_three_is_refused():
    with pytest.raises(ValueError):
        Refusal("out_of_scope", "not in scope", party="refused")


def test_the_three_parties_are_three_and_not_one_word():
    assert PARTIES == (PROGRAM_SCOPE, APP_GUARD, AUTHORISED_TARGETS)
    assert len(set(PARTIES)) == 3


def test_a_refusal_says_which_party_refused_and_what_that_party_is():
    refusal = Refusal("out_of_scope", "Target is not in scope.", party=PROGRAM_SCOPE,
                      http_status=403)

    payload = refusal.as_dict()

    assert payload["party"] == PROGRAM_SCOPE
    assert payload["party_label"] == "the program's scope"
    assert payload["http_status"] == 403
    assert payload["code"] == "out_of_scope"


def test_a_scope_denial_requires_its_party_and_carries_it():
    with pytest.raises(TypeError):
        ScopeDenied("out_of_scope", "Target is explicitly out of scope for this program.")

    denied = ScopeDenied("out_of_scope", "Target is explicitly out of scope for this program.",
                         party=PROGRAM_SCOPE)

    assert denied.party == PROGRAM_SCOPE
    assert denied.party_label == "the program's scope"
    assert denied.reason == "out_of_scope"
    assert str(denied) == "Target is explicitly out of scope for this program."


def test_a_scope_denial_can_name_the_run_rather_than_the_program():
    """The type does not assume every scope refusal is the program's."""
    denied = ScopeDenied("not_in_run_scope", "The host is not in this run's targets.",
                         party=AUTHORISED_TARGETS)

    assert denied.party == AUTHORISED_TARGETS
    assert denied.party_label == "this run's authorised targets"


def test_every_scope_denial_raised_in_the_engine_supplies_a_party():
    """A regression guard: a new raise site that forgets the party fails here."""
    missing = []
    for path in sorted((ROOT / "engine").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "ScopeDenied(" not in text:
            continue
        for match in re.finditer(r"ScopeDenied\((?:[^()]|\([^()]*\))*\)", text):
            if text[: match.start()].rstrip().endswith("class"):
                continue  # the class definition, not a raise site
            if "party=" not in match.group(0):
                line = text[: match.start()].count("\n") + 1
                missing.append(f"{path.relative_to(ROOT)}:{line}")
    assert missing == [], "ScopeDenied raised without a party: " + ", ".join(missing)


# --- the same rule for the application's denials -----------------------------

def test_a_scope_denial_cannot_be_built_without_a_party():
    from engine.security import ApiDenied

    with pytest.raises(ValueError):
        ApiDenied("scope_denied", "No stored scope for that program.", 404)


def test_a_guard_denial_cannot_be_built_without_a_party():
    from engine.security import ApiDenied

    with pytest.raises(ValueError):
        ApiDenied("unauthorized", "Missing API key.", 401)


def test_a_malformed_request_is_not_a_partys_decision_and_needs_no_party():
    from engine.security import ApiDenied

    denied = ApiDenied("invalid_request", "Request body must be a JSON object.", 400)

    assert denied.party is None
    assert denied.party_label is None


def test_a_denial_that_names_a_party_carries_it_with_its_label():
    from engine.security import ApiDenied

    denied = ApiDenied("scope_denied", "No stored scope for that program.", 404,
                       party=PROGRAM_SCOPE)

    assert denied.party == PROGRAM_SCOPE
    assert denied.party_label == "the program's scope"


def test_every_party_decision_raised_in_the_engine_names_its_party():
    """A source scan: the codes that carry a party's decision must pass one."""
    from engine.refusal import PARTY_REQUIRED_CODES

    missing = []
    for path in sorted((ROOT / "engine").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "ApiDenied(" not in text:
            continue
        for match in re.finditer(r"ApiDenied\((?:[^()]|\([^()]*\))*\)", text):
            body = match.group(0)
            if not any("'%s'" % code in body or '"%s"' % code in body for code in PARTY_REQUIRED_CODES):
                continue
            if "party=" in body:
                continue
            line = text[: match.start()].count("\n") + 1
            missing.append(f"{path.relative_to(ROOT)}:{line}")
    assert missing == [], "a party decision raised without a party: " + ", ".join(missing)


# --- the access layer's own refusals -----------------------------------------

def test_an_access_error_cannot_be_built_without_a_party_for_a_party_code():
    from engine.access import AccessError

    with pytest.raises(ValueError):
        AccessError("Unknown or revoked API key.", code="unauthorized", http_status=401)


def test_an_access_error_for_a_malformed_request_needs_no_party():
    from engine.access import AccessError

    exc = AccessError("name is required.", reason="name_required")

    assert exc.party is None
    assert exc.party_label is None


def test_an_access_error_can_name_the_guard_even_when_the_code_does_not_require_it():
    from engine.access import AccessError

    exc = AccessError("That caller is suspended.", http_status=409,
                      reason="caller_suspended", party=APP_GUARD)

    assert exc.party == APP_GUARD
    assert exc.party_label == "this application's guard"


def test_every_party_decision_in_the_access_layer_names_its_party():
    """The same source scan, for AccessError's keyword-code raise sites."""
    from engine.refusal import PARTY_REQUIRED_CODES

    text = (ROOT / "engine" / "access.py").read_text(encoding="utf-8")
    missing = []
    for match in re.finditer(r"AccessError\((?:[^()]|\([^()]*\))*\)", text):
        body = match.group(0)
        if not any("'%s'" % code in body or '"%s"' % code in body for code in PARTY_REQUIRED_CODES):
            continue
        if "party=" in body:
            continue
        line = text[: match.start()].count("\n") + 1
        missing.append("engine/access.py:%d" % line)
    assert missing == [], "a party decision raised without a party: " + ", ".join(missing)


def test_no_production_module_raises_a_party_decision_without_one():
    """The scan, over the whole run path rather than engine/ alone.

    app.py raised two party codes without a party until this test existed: the
    rule held inside engine/ and not at the routes, which is where most of the
    guard's refusals are actually built. tests/ is excluded because a bare
    construction there is the thing under test.
    """
    from engine.refusal import PARTY_REQUIRED_CODES

    missing = []
    for path in sorted(ROOT.rglob("*.py")):
        parts = set(path.relative_to(ROOT).parts)
        if parts & {"tests", ".git", "build", "dist", "node_modules"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for name in ("ApiDenied(", "AccessError("):
            if name not in text:
                continue
            for match in re.finditer(re.escape(name) + r"(?:[^()]|\([^()]*\))*\)", text):
                body = match.group(0)
                if not any("'%s'" % code in body or '"%s"' % code in body
                           for code in PARTY_REQUIRED_CODES):
                    continue
                if "party=" in body:
                    continue
                line = text[: match.start()].count("\n") + 1
                missing.append("%s:%d" % (path.relative_to(ROOT), line))
    assert missing == [], "a party decision raised without a party: " + ", ".join(missing)


# --- the strictness, walked rather than exemplified --------------------------

def test_every_party_code_refuses_to_be_built_without_a_party():
    """Not one example per kind: every code in the set, through both types."""
    from engine.access import AccessError
    from engine.refusal import PARTY_REQUIRED_CODES
    from engine.security import ApiDenied

    assert PARTY_REQUIRED_CODES, "an empty set would make this test prove nothing"
    for code in sorted(PARTY_REQUIRED_CODES):
        with pytest.raises(ValueError):
            ApiDenied(code, "message", 403)
        with pytest.raises(ValueError):
            AccessError("message", code=code, http_status=403)


def test_a_party_that_is_not_one_of_the_three_is_refused_on_every_path():
    from engine.access import AccessError
    from engine.refusal import PARTY_REQUIRED_CODES
    from engine.security import ApiDenied

    for code in sorted(PARTY_REQUIRED_CODES | {"invalid_request", "not_configured"}):
        with pytest.raises(ValueError):
            ApiDenied(code, "message", 400, party="refused")
        with pytest.raises(ValueError):
            AccessError("message", code=code, party="refused")


def test_a_party_may_be_named_on_a_code_that_does_not_require_one():
    """A configuration failure owes no party, and may still name one it knows."""
    from engine.access import AccessError

    exc = AccessError("Tool execution is disabled on this deployment.", code="not_configured",
                      http_status=503, party=APP_GUARD)

    assert exc.party == APP_GUARD


def test_every_access_code_converts_to_a_denial_with_the_party_it_had():
    """The conversion, walked over every code the access layer raises.

    The absence of a ValueError proves nothing: a conversion that dropped the
    party, or swapped it, would pass that. So the party is compared for identity
    across every code, including the ones that carry none.
    """
    from app import _access_denied
    from engine.access import AccessError
    from engine.refusal import PARTY_REQUIRED_CODES

    codes = ({"invalid_request", "not_found", "state_conflict"}
             | set(PARTY_REQUIRED_CODES) | {"not_configured"})
    for code in sorted(codes):
        party = APP_GUARD if code in PARTY_REQUIRED_CODES else None
        exc = AccessError("message", code=code, http_status=403, party=party)

        denied = _access_denied(exc)

        assert denied.party == exc.party, "party lost or changed for %r" % code
        assert denied.code == exc.code
        assert denied.http_status == exc.http_status


def test_the_access_layer_raises_only_codes_the_conversion_covers():
    """A code no test walks would be a party that can go missing unobserved."""
    import re as _re

    from engine.refusal import PARTY_REQUIRED_CODES

    text = (ROOT / "engine" / "access.py").read_text(encoding="utf-8")
    codes = set(_re.findall(r'code="([a-z_]+)"', text))
    walked = ({"invalid_request", "not_found", "not_configured", "state_conflict"}
              | set(PARTY_REQUIRED_CODES))
    unvisited = sorted(codes - walked)
    assert unvisited == [], "access codes no conversion test walks: " + ", ".join(unvisited)
