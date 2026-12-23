"""The benchmark report check: what it compares, and what it refuses.

The check measures, which is slow, so these tests do not run it. They pin the two
decisions that make the comparison mean something: which rows are the live document's,
and which differences are a difference.
"""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "hunt-scripts", "benchmark_report.py")


def _module():
    spec = importlib.util.spec_from_file_location("benchmark_report_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


report = _module()


DOCUMENT = """# Benchmark: precision and recall on the controls

| field | value |
| --- | --- |
| project | `curated-arsenal` |
| commit | `aaaaaaa` |
| measured | 2026-12-22 |

## The measurement this replaces

```markdown
| field | value |
| --- | --- |
| commit | `bbbbbbb` |
| measured | 2026-12-21 |

| true positives | 3 | 9 positives run |
```

## Aggregate

| state | count | denominator |
| --- | --- | --- |
| true positives | 19 | 21 positives run |
| true negatives | 14 | 17 negatives run |

## Per tool

| tool | version | matrix status | sides | positive | negative | notes |
| --- | --- | --- | --- | --- | --- | --- |
| `nmap_probe` | 1.0.0 | green | 1 | true positive | 0 of 1 silent | |

## What this run was

| control | fixture | sha256 |
| --- | --- | --- |
| `access_control` | served | not a file, no hash |
| `apk_surface` | `planted.apk` | `%s` |
""" % ("a" * 64)


def test_the_live_row_wins_over_the_superseded_copy():
    numbers = report.stated(DOCUMENT)
    assert numbers["true positives"] == "19 | 21 positives run"


def test_provenance_is_not_compared():
    numbers = report.stated(DOCUMENT)
    assert "commit" not in numbers
    assert "measured" not in numbers
    assert "project" not in numbers


def test_a_tool_row_and_a_fixture_hash_are_not_the_same_row():
    numbers = report.stated(DOCUMENT)
    assert numbers["tool nmap_probe"].startswith("1.0.0 | green | 1 | true positive")
    assert numbers["fixture apk_surface"] == "`%s`" % ("a" * 64)
    assert numbers["fixture access_control"] == "not a file, no hash"


def test_the_same_numbers_are_no_difference():
    measured = report.stated(DOCUMENT)
    documented = report.stated(DOCUMENT)
    assert report.differences(measured, documented) == []


def test_a_moved_number_is_a_difference_that_names_the_row():
    measured = report.stated(DOCUMENT.replace("| true positives | 19 |", "| true positives | 15 |"))
    documented = report.stated(DOCUMENT)
    moved = report.differences(measured, documented)
    assert len(moved) == 1
    assert "true positives" in moved[0]
    assert "19 | 21 positives run" in moved[0]
    assert "15 | 21 positives run" in moved[0]


def test_a_row_only_one_side_states_is_a_difference():
    measured = report.stated(DOCUMENT + "\n| coverage | 100.0% | 21 of 21 |\n")
    documented = report.stated(DOCUMENT)
    moved = report.differences(measured, documented)
    assert len(moved) == 1
    assert "coverage" in moved[0]
    assert "(no such row)" in moved[0]


def test_a_quoted_copy_is_not_read_as_the_document():
    quoted = ("```markdown\n| positives | 16 |\n| true positives | 3 | 9 positives run |\n```\n")
    document = DOCUMENT.replace("## The measurement this replaces", quoted + "\n## The measurement this replaces")
    numbers = report.stated(document)
    assert numbers.get("positives") is None
    assert numbers["true positives"] == "19 | 21 positives run"


def test_an_unclosed_fence_is_refused_rather_than_guessed_at():
    broken = DOCUMENT.replace("```\n", "", 1)
    try:
        report.stated(broken)
    except ValueError as exc:
        assert "never closed" in str(exc)
    else:
        raise AssertionError("an unclosed fence was parsed as if the file were readable")


def test_the_render_fences_a_quote_longer_than_the_quote_s_own_fences():
    quoted = "text\n```python\ncode\n```\n"
    assert report.benchmark.fence_for(quoted) == "````"
    assert report.benchmark.fence_for("no code here") == "```"
