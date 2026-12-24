# -*- coding: utf-8 -*-
"""A named program with no profile is a stop, not a silent no-op.

The failure this closes: `install_for_program("grab")` returned False because
config/program_profiles.json has no grab profile, and `required_headers(None)` returned
`{"headers": {}, "problems": []}`. A run wired to that would look guarded and carry no
identification header at all - the original mistake one layer down.
"""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import program_headers, program_profiles  # noqa: E402


def test_a_named_program_with_no_profile_raises():
    with pytest.raises(ValueError) as raised:
        program_headers.install_for_program("a-program-with-no-profile-at-all", handle="someone")
    assert "no profile" in str(raised.value)
    assert "no identification header" in str(raised.value)


def test_an_empty_profile_is_reported_as_a_problem_not_a_clean_empty():
    block = program_profiles.required_headers(None, handle="someone")
    assert block["headers"] == {}
    assert block["problems"], "an empty profile came back clean, which reads as 'nothing required'"
    assert "no profile" in block["problems"][0]


def test_a_profile_without_a_required_headers_block_names_no_header():
    """A profile that was read and carries no block is a reading, not a gap.

    It used to refuse, and it refused every program whose policy asks for an
    email alias rather than a header - spacexsi, cloudflare, amazonvrp - so no
    run could start on any program the automation gate allowed. Absence here
    means the policy named no header: the run proceeds, sends none, and the
    record says policy_named_none so it stays distinguishable from a policy
    nobody read, which still refuses (the test above).
    """
    block = program_profiles.required_headers({"handle": "x"}, handle="someone")
    assert block["problems"] == [], "a profile with no required_headers block is the policy naming none"
    assert block["headers"] == {}
    assert block["state"] == program_profiles.STATE_POLICY_NAMED_NONE
    assert program_profiles.identification_note(block) == program_profiles.IDENTIFICATION_NAMED_NONE
