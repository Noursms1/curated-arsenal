"""Controls for the findings container.

The two failures these guard: a tool's own error text counted as a finding, and a
marker that cannot be reproduced because nothing recorded what produced it.
"""

import pytest

from engine import container


def test_a_row_with_no_kind_is_not_a_finding():
    rows = container.normalise_rows([{"title": "no target given"}])
    assert rows[0]["kind"] == "not_result"


def test_an_unknown_or_wrong_case_kind_is_not_a_finding():
    for value in ("Finding", "FINDING", "bogus", "", None, 1):
        assert container.normalise_kind(value) == "not_result"


def test_a_non_dict_row_becomes_a_diagnostic_string_never_a_finding():
    rows = container.normalise_rows(["connection refused", 42, None])
    assert [row["kind"] for row in rows] == ["diagnostic"] * 3
    assert rows[0]["diagnostic"] == "connection refused"


def test_the_boundary_does_not_require_evidence():
    """At the boundary the pair does not exist yet, so nothing may be demoted there."""
    rows = container.normalise_rows([{"kind": "finding", "title": "x"}])
    assert rows[0]["kind"] == "finding"


def test_promotion_needs_the_kind_and_the_proof():
    bare = {"kind": "finding", "title": "x"}
    assert container.is_promotable(bare) is False
    with_evidence = {"kind": "finding", "title": "x", "evidence": [{"excerpt": "y"}]}
    assert container.is_promotable(with_evidence) is True
    with_ref = {"kind": "finding", "title": "x", "request_ref": "pp_a_b"}
    assert container.is_promotable(with_ref) is True
    not_a_finding = {"kind": "not_result", "request_ref": "pp_a_b"}
    assert container.is_promotable(not_a_finding) is False


def test_split_keeps_the_demoted_row_and_says_why():
    out = container.split([{"kind": "finding", "title": "x"},
                           {"kind": "finding", "title": "y", "evidence": [{"excerpt": "z"}]}])
    assert len(out["findings"]) == 1
    assert out["diagnostics"][0]["demoted"] == "no_request_or_evidence"


def test_a_pair_id_is_stable_across_row_order():
    """A pair's identity follows the finding, not its position in the list."""
    row = {"fingerprint": "missing_security_header:example.test"}
    first = container.pair_id("scan_1", row)
    same = container.pair_id("scan_1", dict(row, row_index=7))
    assert first == same
    assert first.startswith("pp_scan_1_")


def test_two_runs_cannot_share_a_scan_id():
    with pytest.raises(container.ScanIdCollision):
        container.assert_unique_scan_id("scan_1", ["scan_1"])
    assert container.assert_unique_scan_id("scan_2", ["scan_1"]) == "scan_2"


def test_a_pair_starts_unverified_and_needs_a_matching_replay():
    pair = container.new_pair(
        "scan_1", {"fingerprint": "f1"}, tool_id="t", tool_version="1",
        request_bytes=b"GET / HTTP/1.1\r\n\r\n", response_bytes=b"HTTP/1.1 200 OK\r\n\r\n",
        response_status=200, assertion_field="body")
    assert pair["state"] == "unverified"
    pair["assertion"]["observed"] = "marker-abc"

    mismatch = container.attach_replay(pair, {"status": 200, "body": "marker-xyz"})
    assert mismatch["state"] == "failed"

    match = container.attach_replay(pair, {"status": 200, "body": "marker-abc"})
    assert match["state"] == "verified"
    assert len(match["replays"]) == 1


def test_an_incomplete_pair_never_verifies():
    pair = container.new_pair("scan_1", {"fingerprint": "f1"}, response_status=200,
                              assertion_field="body")
    pair["assertion"]["observed"] = "marker"
    out = container.attach_replay(pair, {"status": 200, "body": "marker"})
    assert out["state"] == "unverified"
