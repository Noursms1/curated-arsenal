# -*- coding: utf-8 -*-
"""One matcher: the scope check, the ceiling and the guard answer alike.

The defect this closes was not a missing rule in one function. It was two functions
answering the same question - `engine.scope.matches` understood `*.example.com`,
`engine.net_guard._in_scope` read it as a host literally named `*.example.com` - so a
wildcard zone in a program's own scope was refused by the guard and admitted by the
check that had just let the run start. Any rule written in one and forgotten in the
other returns to the same place, so the rule lives in `engine.hostmatch` and every
caller asks it there.

The semantics are the scope check's, unchanged, and each is written out below rather
than left to the reader: the depth of a wildcard, whether it covers the apex, that an
exact entry never implies a subdomain, which patterns are refused where the scope is
read, how a name is normalised, and that a network is for a literal address only.
"""
from __future__ import annotations

import pytest

from engine import hostmatch, net_guard, pipeline, scope


def parse(entry):
    return hostmatch.parse(entry)


# 1. The depth of a wildcard, written out rather than implied.
def test_a_wildcard_covers_subdomains_at_any_depth():
    entries = ["*.example.com"]
    assert hostmatch.matches_any(entries, "a.example.com") is True
    assert hostmatch.matches_any(entries, "a.b.example.com") is True
    assert hostmatch.matches_any(entries, "a.b.c.d.example.com") is True


# 2. The apex: the current rule says no, and the test proves it rather than assuming it.
def test_a_wildcard_does_not_cover_the_apex_itself():
    assert hostmatch.matches_any(["*.example.com"], "example.com") is False
    assert hostmatch.matches_any(["*.example.com"], "sub.example.com") is True


# 3. An exact entry is an exact host, and refusing its subdomain is correct.
def test_an_exact_entry_does_not_authorise_a_subdomain():
    assert hostmatch.matches_any(["example.com"], "example.com") is True
    assert hostmatch.matches_any(["example.com"], "sub.example.com") is False
    assert hostmatch.matches_any(["sub.example.com"], "example.com") is False


# 4. Patterns that are not one of the three shapes are refused where the scope is read.
@pytest.mark.parametrize("pattern", ["*", "*example.com", "foo.*.example.com", "*.", "**.example.com"])
def test_a_star_that_is_not_the_first_label_alone_is_refused_at_scope_entry(pattern):
    with pytest.raises(hostmatch.InvalidEntry):
        hostmatch.parse(pattern)
    with pytest.raises(scope.ScopeError):
        scope.parse_asset(pattern)
    # And it is not silently read as a host that matches nothing.
    assert hostmatch.matches_any([pattern], "example.com") is False


def test_the_three_shapes_are_the_only_shapes():
    assert parse("example.com") == ("exact", "example.com", None)
    assert parse("*.example.com") == ("wildcard", "example.com", None)
    assert parse("10.0.0.0/8") == ("cidr", "10.0.0.0/8", None)
    with pytest.raises(hostmatch.InvalidEntry):
        parse("10.0.0.0/99")


# 5. Normalisation before matching: case, trailing dot, punycode, port separated.
def test_names_are_normalised_before_they_are_compared():
    assert hostmatch.matches_any(["example.com"], "EXAMPLE.COM") is True
    assert hostmatch.matches_any(["example.com."], "example.com") is True
    assert hostmatch.matches_any(["example.com"], "example.com.") is True
    assert hostmatch.matches_any(["*.münchen.de"], "a.münchen.de") is True
    assert hostmatch.matches_any(["*.xn--mnchen-3ya.de"], "a.münchen.de") is True
    # A port on an entry is separated from the name, and has to agree when one is asked.
    assert hostmatch.matches_any(["example.com:443"], "example.com", 443) is True
    assert hostmatch.matches_any(["example.com:443"], "example.com", 8443) is False


# 6. Lookalikes are outside by name.
@pytest.mark.parametrize("host", ["example.com.evil.com", "evil-example.com", "notexample.com",
                                  "example.com.attacker.test"])
def test_a_lookalike_name_is_outside(host):
    assert hostmatch.matches_any(["example.com"], host) is False
    assert hostmatch.matches_any(["*.example.com"], host) is False


# 7. A network is for a literal address, never for a name that resolves into it.
def test_a_network_covers_a_literal_address_only():
    assert hostmatch.matches_any(["10.0.0.0/8"], "10.1.2.3") is True
    assert hostmatch.matches_any(["10.0.0.0/8"], "ten.example.com") is False
    # The name that resolves to a loopback address is not in the loopback network: the
    # resolution can change between the check and the connection, so it is not permission.
    assert hostmatch.matches_any(["127.0.0.0/8"], "localhost") is False
    assert hostmatch.matches_any(["127.0.0.0/8"], "127.0.0.1") is True


# The point of the change: three callers, one answer.
TABLE = [
    ("deep.wild.test", ["*.wild.test"], True),
    ("a.b.wild.test", ["*.wild.test"], True),
    ("wild.test", ["*.wild.test"], False),
    ("notwild.test", ["*.wild.test"], False),
    ("wild.test.evil.test", ["*.wild.test"], False),
    ("evil-wild.test", ["*.wild.test"], False),
    ("sub.example.com", ["example.com"], False),
    ("example.com", ["example.com"], True),
    ("10.1.2.3", ["10.0.0.0/8"], True),
    ("ten.example.com", ["10.0.0.0/8"], False),
    ("EXAMPLE.com.", ["example.com"], True),
]


@pytest.mark.parametrize("host,entries,expected", TABLE)
def test_the_scope_check_the_guard_and_the_matcher_read_one_judgement(host, entries, expected):
    assert hostmatch.matches_any(entries, host) is expected
    assert net_guard._in_scope(host, None, entries) is expected
    assert net_guard._within([host], entries) is expected
    assert any(scope.matches(scope.parse_asset(entry), host) for entry in entries) is expected


@pytest.mark.parametrize("host,entries,expected", TABLE)
def test_the_pipeline_reads_the_same_judgement(host, entries, expected):
    allowed, outside = pipeline.scope_hosts_for(["https://%s/x" % host], entries)
    # The list handed to the child holds the name as the guard will compare it, which is
    # the same normalisation the matcher applied to decide the host was in scope.
    assert (allowed == [hostmatch.normalise(host)]) is expected
    assert (outside == [hostmatch.normalise(host)]) is (not expected)


def test_scope_hosts_for_admits_a_host_under_an_approved_wildcard():
    allowed, outside = pipeline.scope_hosts_for(["https://deep.wild.test/x"], ["*.wild.test"])
    assert allowed == ["deep.wild.test"]
    assert outside == []


def test_scope_hosts_for_still_refuses_a_subdomain_of_an_exact_approval():
    allowed, outside = pipeline.scope_hosts_for(["https://deep.example.com/x"], ["example.com"])
    assert allowed == []
    assert outside == ["deep.example.com"]


def test_the_guard_allows_a_connection_under_a_wildcard_ceiling():
    assert net_guard.classify("deep.wild.test", 443, ["*.wild.test"]) == net_guard.PROGRAM_TARGET
    net_guard._check("deep.wild.test", 443, ["*.wild.test"], [])
    with pytest.raises(net_guard.OutOfScope):
        net_guard._check("deep.evil.test", 443, ["*.wild.test"], [])
    # The apex is still refused, which is the rule the scope check already applied.
    with pytest.raises(net_guard.OutOfScope):
        net_guard._check("wild.test", 443, ["*.wild.test"], [])


def test_every_connection_is_checked_by_the_same_matcher_not_once_per_run():
    """A redirect lands as a second connection, and it is judged on its own."""
    entries = ["*.wild.test"]
    net_guard._check("deep.wild.test", 443, entries, [])
    with pytest.raises(net_guard.OutOfScope):
        net_guard._check("redirected.elsewhere.test", 443, entries, [])
