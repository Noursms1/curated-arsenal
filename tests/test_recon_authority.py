"""Declarations are decided one at a time, against the program's scope.

Written before the wiring, because these are the properties the wiring must not
lose: a declaration carries nothing but host and seed, every answer is decided
again, a host outside the program's scope is refused and the run carries on, and
the exchange is bounded.
"""

import sys
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import recon_authority  # noqa: E402
from engine.scope import Asset  # noqa: E402


def _authority(**over):
    kwargs = {
        "assets": [Asset("wildcard", "example.com"), Asset("exact", "api.example.test")],
        "out_of_scope": [Asset("exact", "secret.example.com")],
    }
    kwargs.update(over)
    return recon_authority.Authority(**kwargs)


def test_a_wildcard_admits_a_host_one_label_below_and_not_the_apex():
    auth = _authority()
    assert auth.decide("a.example.com")["allowed"] is True
    assert auth.decide("example.com")["allowed"] is False


def test_an_exact_asset_admits_only_itself():
    auth = _authority()
    assert auth.decide("api.example.test")["allowed"] is True
    assert auth.decide("other.example.test")["allowed"] is False


def test_an_out_of_scope_entry_wins_over_a_wildcard():
    auth = _authority()
    decision = auth.decide("secret.example.com")
    assert decision["allowed"] is False
    assert decision["reason"] == "out_of_scope_entry"
    assert "excludes" in decision["sentence"]


def test_a_discovered_host_outside_the_scope_is_refused_with_its_party_and_the_run_carries_on():
    """Discovery is not authorisation, and one refusal does not end the chain."""
    auth = _authority()
    refused = auth.decide("elsewhere.test", seed="crtsh")
    allowed = auth.decide("a.example.com", seed="crtsh")
    assert refused["allowed"] is False
    assert refused["party"] == "program_scope"
    assert "discovery is not authorisation" in refused["sentence"]
    assert allowed["allowed"] is True
    assert auth.allowed_hosts == ["a.example.com"]
    assert [d["host"] for d in auth.refused] == ["elsewhere.test"]


def test_every_answer_is_decided_again():
    """A child holding a standing yes is the same defect as a standing grant."""
    auth = _authority()
    auth.decide("a.example.com")
    auth.decide("a.example.com")
    assert auth.declarations == 2
    assert len(auth.decisions) == 2


def test_a_declaration_carries_host_and_seed_and_nothing_else():
    auth = _authority()
    answer = auth.answer_line({"host": "a.example.com", "seed": "crtsh",
                               "session": "session-cookie-value"})
    assert answer["allowed"] is False
    assert answer["reason"] == "malformed_declaration"
    assert "session-cookie-value" not in answer["sentence"]


def test_the_exchange_is_bounded_and_says_so():
    auth = _authority(max_declarations=2)
    assert auth.decide("a.example.com")["allowed"] is True
    assert auth.decide("b.example.com")["allowed"] is True
    capped = auth.decide("c.example.com")
    assert capped["allowed"] is False
    assert capped["reason"] == "declaration_cap_reached"
    assert "cap of 2" in capped["sentence"]
    assert auth.allowed_hosts == ["a.example.com", "b.example.com"]


def test_a_malformed_declaration_is_refused_without_quoting_it():
    auth = _authority()
    answer = auth.answer_line({"host": "session-cookie-value", "seed": 3})
    assert answer["allowed"] is False
    assert answer["reason"] == "malformed_declaration"
    assert "session-cookie-value" not in answer["sentence"]
