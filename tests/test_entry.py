"""Stage 1 of the pipeline spec: the entry boundary, and nothing else.

The boundary decides what a row *is*. It does not decide whether the row is worth
promoting - at the boundary the proof has not been attached yet - and it never
requires evidence. Two things it must do: make the safe answer the default, and
leave a mapping bug visible instead of normalising it away.
"""

from engine import container, entry


def test_a_known_kind_is_kept_as_it_is():
    for kind in entry.VALID_KINDS:
        assert entry.normalize_row({"kind": kind})["kind"] == kind


def test_a_missing_kind_becomes_not_result():
    assert entry.normalize_row({"title": "x"})["kind"] == "not_result"


def test_an_unknown_kind_becomes_not_result_and_keeps_the_original():
    """A tool that invented a kind is visible, not silently corrected."""
    row = entry.normalize_row({"kind": "Finding", "title": "x"})
    assert row["kind"] == "not_result"
    assert row["kind_original"] == "Finding"


def test_a_null_kind_gets_no_kind_original():
    row = entry.normalize_row({"kind": None, "title": "x"})
    assert row["kind"] == "not_result"
    assert "kind_original" not in row


def test_a_row_that_is_not_a_dict_is_kept_as_a_sentence():
    row = entry.normalize_row("connection refused")
    assert row["kind"] == "not_result"
    assert "connection refused" in row["summary"]


def test_the_boundary_requires_no_evidence():
    """At the boundary the pair does not exist yet, so nothing may be demoted."""
    assert entry.normalize_row({"kind": "finding"})["kind"] == "finding"


def test_the_container_uses_the_one_boundary():
    """The rule lives in `entry`; the container must not carry a second copy."""
    rows = container.normalise_rows([{"kind": "Exploit"}, {"kind": "finding"}])
    assert rows[0]["kind"] == "not_result"
    assert rows[0]["kind_original"] == "Exploit"
    assert rows[1]["kind"] == "finding"
    assert rows[1]["row_index"] == 1


def test_an_unknown_kind_survives_to_the_demoted_diagnostic():
    """A mapping bug stays readable all the way to the row a reader sees."""
    out = container.split([{"kind": "Exploit", "title": "x"}])
    assert out["findings"] == []
    assert out["diagnostics"][0]["kind_original"] == "Exploit"
