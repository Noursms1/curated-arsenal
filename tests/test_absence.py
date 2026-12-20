"""Controls for the four places where two absences used to compare as a match.

`None == None` is a pass in Python, and a comparison written with `.get()` on both
sides cannot tell "absent" from "present and null". Each site here used to turn an
unknown into a positive result: a pair verified on nothing, a replay marked failed
for a value it never carried, a run record overwriting an unrelated run, and a scan
summary folding two different diagnostics into one.

The rule behind all four: an absent value on either side is never a match, and a
comparison that cannot be evaluated is an unknown with a reason, never a negative.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import container, history
from engine.access import FileStateStore


class _Store(FileStateStore):
    """A store that keeps the document in memory, so a test writes nothing."""

    kind = "memory"

    def __init__(self):
        self.doc = None
        self.path = ":memory:"

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


def _pair(**overrides):
    pair = {
        "pair_id": "pp_x",
        "scan_id": "scan_1",
        "request": {"raw": "R0VUIC8gSFRUUC8xLjE="},
        "response": {"raw": "SFRUUC8xLjEgMjAwIE9L", "status": 200},
        "assertion": {"field": "status_code", "observed": 200},
        "replays": [],
        "state": "unverified",
    }
    pair.update(overrides)
    return pair


def test_two_absent_statuses_are_not_a_match():
    """The case that let a pair go `verified` on nothing at all."""
    pair = _pair(response={"raw": "eA==", "status": None},
                 assertion={"field": "status_code", "observed": None})
    assert container.replay_matches(pair, {"status": None}) is False
    out = container.attach_replay(pair, {"status": None})
    assert out["state"] != "verified"
    assert out["replays"] == []
    assert out["assertion_not_reextractable"] == "value_absent_from_replay"


def test_an_unobserved_assertion_never_matches_even_when_the_replay_agrees():
    pair = _pair(assertion={"field": "status_code", "observed": None})
    assert container.replay_matches(pair, {"status": 200, "status_code": 200}) is False


def test_a_field_the_replay_cannot_carry_is_not_a_failed_replay():
    """An unknown is not a negative: the pair stays unverified and says why."""
    pair = _pair(assertion={"field": "response.body.user_id", "observed": 42})
    out = container.attach_replay(pair, {"status": 200})
    assert out["state"] == "unverified"
    assert out["replays"] == []
    assert out["assertion_not_reextractable"] == "value_absent_from_replay"


def test_no_assertion_field_is_its_own_reason():
    pair = _pair(assertion={"field": "", "observed": 200})
    out = container.attach_replay(pair, {"status": 200})
    assert out["replays"] == []
    assert out["assertion_not_reextractable"] == "no_assertion_field"
    assert out["state"] == "unverified"


def test_a_real_match_still_verifies_and_a_real_mismatch_still_fails():
    pair = _pair()
    matched = container.attach_replay(pair, {"status": 200, "status_code": 200})
    assert matched["state"] == "verified"
    assert matched["replays"][0]["matched"] is True

    mismatched = container.attach_replay(pair, {"status": 200, "status_code": 500})
    assert mismatched["state"] == "failed"
    assert mismatched["replays"][0]["matched"] is False


def test_an_entry_with_no_run_id_is_appended_not_used_to_replace_a_run():
    book = history.History(_Store())
    first = book.record(program="test-program", target="https://a.example.test",
                        route="run_tool", findings=[{"title": "one"}], tools=[],
                        at="2026-12-20T10:00:00Z")
    before = len(book._load()["runs"])
    nameless = {key: value for key, value in first.items() if key != "run_id"}
    out = book.replace(nameless)
    runs = book._load()["runs"]
    # Nothing was overwritten: the store grew, and the original run is intact.
    assert len(runs) == before + 1
    assert out["run_id"]
    assert any(row.get("run_id") == first["run_id"] for row in runs)


def test_a_replace_with_its_own_id_still_replaces_in_place():
    book = history.History(_Store())
    first = book.record(program="test-program", target="https://a.example.test",
                        route="run_tool", findings=[{"title": "one"}], tools=[],
                        at="2026-12-20T10:00:00Z")
    updated = dict(first, status="partial")
    book.replace(updated)
    runs = book._load()["runs"]
    assert len(runs) == 1
    assert runs[0]["status"] == "partial"


def test_two_diagnostics_with_no_message_are_not_one_diagnostic():
    """The dedupe in `_decorate_result`, exercised without a Flask app."""
    import app as application

    result = {
        "results": [
            {"tool_id": "a", "diagnostics": [{"check": "dns"}]},
            {"tool_id": "b", "diagnostics": [{"check": "tls"}]},
        ]
    }
    decorated = application._decorate_result(result, "the scan")
    assert len(decorated["diagnostics"]) == 2


def test_the_same_message_from_one_tool_is_still_one_diagnostic():
    import app as application

    result = {
        "results": [
            {"tool_id": "a", "diagnostics": [{"check": "dns", "message": "no answer"}]},
            {"tool_id": "a", "diagnostics": [{"check": "dns", "message": "no answer"}]},
        ]
    }
    decorated = application._decorate_result(result, "the scan")
    assert len(decorated["diagnostics"]) == 1
