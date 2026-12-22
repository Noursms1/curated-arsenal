# -*- coding: utf-8 -*-
"""A kept run belongs to the caller that made it, and to nobody else."""
from __future__ import annotations

import json

import pytest

from engine import history


class _Store:
    kind = "memory"

    def __init__(self):
        self.doc = None

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


OWNER_A = {"id": "key:caller-a", "label": "caller-a"}
OWNER_B = {"id": "key:caller-b", "label": "caller-b"}


def _run(at, owner, target="in-scope.test", program="test-program"):
    return history.make_run(program=program, target=target, route="run_tool",
                            findings=[], tools=[], at=at, owner=owner)


def _book():
    return history.History(_Store())


def test_a_run_carries_the_caller_that_made_it():
    run = _run("2026-12-22T10:00:00Z", OWNER_A)
    assert history.owner_of(run) == OWNER_A


def test_a_run_made_with_no_caller_carries_no_owner():
    assert history.owner_of(_run("2026-12-22T10:00:00Z", None)) is None


def test_a_caller_reads_its_own_runs_and_not_another_callers():
    book = _book()
    book.append(_run("2026-12-22T10:00:00Z", OWNER_A))
    book.append(_run("2026-12-22T11:00:00Z", OWNER_B))
    assert [row["at"] for row in book.runs(owner=OWNER_A)] == ["2026-12-22T10:00:00Z"]
    assert [row["at"] for row in book.runs(owner=OWNER_B)] == ["2026-12-22T11:00:00Z"]


def test_the_admin_view_reads_every_callers_runs():
    book = _book()
    book.append(_run("2026-12-22T10:00:00Z", OWNER_A))
    book.append(_run("2026-12-22T11:00:00Z", OWNER_B))
    assert len(book.runs()) == 2


def test_a_run_kept_before_owners_existed_is_not_a_callers_to_read():
    book = _book()
    book.append(_run("2026-12-22T09:00:00Z", None))
    assert book.runs(owner=OWNER_A) == []
    assert len(book.runs()) == 1


def test_one_callers_run_is_not_found_by_another():
    book = _book()
    run = book.append(_run("2026-12-22T10:00:00Z", OWNER_A))
    assert book.run(run["run_id"], owner=OWNER_A)["run_id"] == run["run_id"]
    assert book.run(run["run_id"], owner=OWNER_B) is None
    assert book.run(run["run_id"])["run_id"] == run["run_id"]


def test_targets_are_filtered_the_same_way_runs_are():
    book = _book()
    book.append(_run("2026-12-22T10:00:00Z", OWNER_A, target="a.test"))
    book.append(_run("2026-12-22T11:00:00Z", OWNER_B, target="b.test"))
    assert [row["target"] for row in book.targets(owner=OWNER_A)] == ["a.test"]
    assert [row["target"] for row in book.targets()] == ["b.test", "a.test"]
    assert book.targets(owner=OWNER_A)[0]["owner"] == "caller-a"


def test_the_diff_is_read_from_the_callers_own_runs():
    book = _book()
    book.append(_run("2026-12-22T10:00:00Z", OWNER_A))
    book.append(_run("2026-12-22T11:00:00Z", OWNER_B))
    own = book.latest_with_diff("test-program", "in-scope.test", owner=OWNER_A)
    assert own["run"]["at"] == "2026-12-22T10:00:00Z"
    assert own["previous"] is None


def test_claiming_hands_the_unowned_runs_to_one_caller_and_leaves_the_rest():
    book = _book()
    unowned = book.append(_run("2026-12-22T09:00:00Z", None))
    other = book.append(_run("2026-12-22T10:00:00Z", OWNER_B))
    moved = book.claim_unowned(OWNER_A)
    assert moved["runs_claimed"] == 1
    assert history.owner_of(book.run(unowned["run_id"])) == OWNER_A
    assert history.owner_of(book.run(other["run_id"])) == OWNER_B
    assert len(book.runs(owner=OWNER_A)) == 1


def test_claiming_twice_is_safe_and_the_second_call_says_nothing_to_move():
    book = _book()
    book.append(_run("2026-12-22T09:00:00Z", None))
    first = book.claim_unowned(OWNER_A)
    assert first["runs_claimed"] == 1 and "Moved 1 run" in first["sentence"]
    second = book.claim_unowned(OWNER_A)
    assert second["runs_claimed"] == 0
    assert second["sentence"].startswith("Nothing to move")
    assert len(book.runs(owner=OWNER_A)) == 1


def test_a_claim_needs_a_label():
    with pytest.raises(history.HistoryError):
        _book().claim_unowned({"id": "key:"})
