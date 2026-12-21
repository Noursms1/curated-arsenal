# -*- coding: utf-8 -*-
"""What a qms exclusion would actually do against the `*.grab.com` wildcard.

The requirement "the qms exception beats the wildcard" only means something once it says
which shape of exclusion does the beating. This states the answer against the matcher as
it is at this commit, so the requirement cannot be read as satisfied by accident:

  - an exact exclusion for `qms.grab.com` does NOT beat the wildcard for a host under it;
  - a wildcard exclusion `*.qms.grab.com` does;
  - a bare `qms` entry is a host named qms, not a namespace.

No committed Grab evidence lists a qms exclusion, so none of this is a claim about Grab's
scope. It is a statement about our matcher, which is what the requirement is about.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import scope  # noqa: E402

HOST = "gdcappt.qms.grab.com"


def test_the_wildcard_covers_a_multi_label_host_under_grab_com():
    wildcard = scope.parse_asset({"type": "wildcard", "value": "*.grab.com"})
    assert scope.matches(wildcard, HOST)


def test_an_exact_qms_exclusion_does_not_beat_the_wildcard_for_a_subdomain():
    """engagements checks out_of_scope first, so 'beats' means first_match over the
    exclusions is not None. An exact entry is equality, so it covers qms.grab.com itself
    and nothing beneath it."""
    exact = [scope.Asset("exact", "qms.grab.com")]
    assert scope.first_match(exact, HOST) is None, (
        "an exact exclusion started matching subdomains; the written rule is equality")
    assert scope.first_match(exact, "qms.grab.com") is not None


def test_a_wildcard_qms_exclusion_does_beat_the_wildcard():
    wildcard_exclusion = [scope.Asset("wildcard", "qms.grab.com")]
    assert scope.first_match(wildcard_exclusion, HOST) is not None


def test_a_bare_qms_entry_is_a_host_not_a_namespace():
    bare = [scope.Asset("exact", "qms")]
    assert scope.first_match(bare, HOST) is None
    assert scope.first_match(bare, "qms") is not None


def test_the_asset_kinds_are_the_three_written_ones():
    assert scope.ASSET_KINDS == ("exact", "wildcard", "cidr")
    for kind in ("exclude", "except", "not"):
        try:
            scope.parse_asset({"type": kind, "value": "qms.grab.com"})
        except scope.ScopeError:
            continue
        raise AssertionError("%r parsed as an asset kind; exclusions live in their own list" % kind)
