# -*- coding: utf-8 -*-
"""The asset ledger: one row per discovered asset, written before the step it allows.

Six properties, each one a thing that would make the ledger useless if it were
lost:

  * the row exists before the step it authorises - the declaration's answer is
    written to the store before the child's request can go out, and the app's own
    scope check is written before the tool starts;
  * first seen means first ever for that program, not first in this run;
  * a decided verdict is never overwritten by a later `not_decided` observation;
  * the run's refusals are paged, not cut at a fixed number and forgotten;
  * two writers cannot erase each other: the document is one value that every
    write rewrites whole, so each write is a compare-and-set on the store's
    revision, re-applied against the document as it now is when it loses, bounded,
    and refused with a named reason rather than written over the newest;
  * a host the ledger could not hold is named in the ledger itself, and an allow
    whose row could not be written stops the step instead of running unrecorded.
"""
from __future__ import annotations

import json
import os
import sys
import threading

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import asset_ledger, recon_authority, recon_declare  # noqa: E402
from engine.access import FileStateStore  # noqa: E402
from engine.scope import Asset  # noqa: E402

PROGRAM = "acme"
ALLOWED_HOST = "www.acme.test"
EXCLUDED_HOST = "no.acme.test"
OUTSIDE_HOST = "elsewhere.test"


@pytest.fixture
def ledger(tmp_path):
    return FileStateStore(str(tmp_path / "state.json"))


def authority(ledger_store, program=PROGRAM):
    return recon_authority.Authority(
        assets=[Asset("wildcard", "acme.test")],
        out_of_scope=[Asset("exact", EXCLUDED_HOST)],
        program=program,
        ledger=ledger_store,
    )


# -- the row is written before the step ------------------------------------


def test_a_declaration_writes_its_row_before_the_answer_is_returned(ledger):
    """The child cannot send until this answer is on the pipe, so the row is first."""
    decision = authority(ledger).answer_line({"host": ALLOWED_HOST, "seed": "crt"})
    assert decision["allowed"] is True
    rows = asset_ledger.rows(ledger, PROGRAM)
    assert [row["host"] for row in rows] == [ALLOWED_HOST]
    assert rows[0]["verdict"] == asset_ledger.ALLOWED
    assert rows[0]["sources"] == ["crt"]
    assert rows[0]["first_seen"]


def test_a_refused_declaration_keeps_the_sentence_that_refused_it(ledger):
    decision = authority(ledger).answer_line({"host": EXCLUDED_HOST, "seed": "crt"})
    assert decision["allowed"] is False
    row = asset_ledger.rows(ledger, PROGRAM)[0]
    assert row["verdict"] == asset_ledger.REFUSED
    assert "excludes it" in (row["sentence"] or "")
    assert row["reason"] == "out_of_scope_entry"


def test_the_app_records_the_verdict_before_the_tool_starts(client, auth, monkeypatch,
                                                            declare_the_catalogue,
                                                            policy_read_named_nothing):
    """The route authorises, then starts the tool: the row is between the two."""
    from app import runner as app_runner
    from conftest import PROGRAM as APP_PROGRAM, SCOPE_HOST

    declare_the_catalogue()
    seen = {}

    def fake_run(*args, **kwargs):
        page = asset_ledger.program_page(asset_ledger.store_from_env(), APP_PROGRAM)
        seen["rows"] = page["rows"]
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "",
                "duration_ms": 1}

    monkeypatch.setattr(app_runner, "run_tool", fake_run)
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"program": APP_PROGRAM, "scope_mode": "program",
                                 "args": ["https://" + SCOPE_HOST]},
                           headers=headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert seen.get("rows"), "no row was in the ledger when the tool started"
    row = [item for item in seen["rows"] if item["host"] == SCOPE_HOST]
    assert row, seen["rows"]
    assert row[0]["verdict"] == asset_ledger.ALLOWED


# -- the row survives the run ----------------------------------------------


def test_first_seen_is_the_first_run_and_not_the_last(ledger):
    asset_ledger.record(ledger, PROGRAM, ALLOWED_HOST, sources=["crt"],
                        verdict=asset_ledger.ALLOWED,
                        at="2026-03-01T00:00:00.000Z")
    asset_ledger.record(ledger, PROGRAM, ALLOWED_HOST, sources=["wayback"],
                        at="2026-04-01T00:00:00.000Z")
    row = asset_ledger.rows(ledger, PROGRAM)[0]
    assert row["first_seen"] == "2026-03-01T00:00:00.000Z"
    assert row["last_seen"] == "2026-04-01T00:00:00.000Z"
    assert row["sources"] == ["crt", "wayback"]


def test_a_decided_verdict_is_not_downgraded_by_a_later_discovery(ledger):
    asset_ledger.record(ledger, PROGRAM, ALLOWED_HOST, verdict=asset_ledger.ALLOWED)
    asset_ledger.record_discovered(
        ledger, PROGRAM,
        {"steps": {"subdomains": {"hosts": [
            {"host": ALLOWED_HOST, "sources": ["crtsh", "urlscan"]},
            {"host": OUTSIDE_HOST, "sources": ["rapiddns"]},
        ]}}})
    rows = {row["host"]: row for row in asset_ledger.rows(ledger, PROGRAM)}
    assert rows[ALLOWED_HOST]["verdict"] == asset_ledger.ALLOWED
    assert rows[OUTSIDE_HOST]["verdict"] == asset_ledger.NOT_DECIDED
    assert rows[OUTSIDE_HOST]["sources"] == ["rapiddns"]


def test_the_hosts_a_run_discovered_are_all_recorded(ledger):
    report = {"steps": {"subdomains": {"hosts": [
        {"host": "a.acme.test", "sources": ["crt"]},
        {"host": "b.acme.test", "sources": ["crt", "wayback"]},
        {"host": "c.acme.test", "sources": []},
    ]}}}
    outcome = asset_ledger.record_discovered(ledger, PROGRAM, report)
    assert outcome["written"] == 3
    assert asset_ledger.program_page(ledger, PROGRAM)["total"] == 3


# -- refusals are paged, not cut -------------------------------------------


class _RefusingDeclarer:
    def declare(self, host, seed=""):
        return {"host": host, "seed": seed, "allowed": False, "party": "program_scope",
                "reason": "not_in_program_scope", "sentence": "no request was made"}


class _Guard:
    def clear_scope(self):
        pass

    def set_scope(self, entries):
        pass


def test_the_runs_refusals_are_paged_and_none_are_dropped():
    fetcher = recon_declare.DeclaringFetch(_RefusingDeclarer(), guard=_Guard())
    for index in range(120):
        fetcher.ask_then_fetch("https://host%d.acme.test/" % index)
    ledger_page = fetcher.ledger()
    assert ledger_page["refusals_total"] == 120
    assert len(ledger_page["refused"]) == recon_declare.DEFAULT_REFUSAL_PAGE
    assert ledger_page["next_cursor"] == "50"
    second = fetcher.refusals_page(cursor=ledger_page["next_cursor"])
    assert len(second["refused"]) == 50
    third = fetcher.refusals_page(cursor=second["next_cursor"])
    assert len(third["refused"]) == 20
    assert third["next_cursor"] is None
    seen = {item["host"] for item in ledger_page["refused"] + second["refused"] + third["refused"]}
    assert len(seen) == 120


# -- where the rows live ---------------------------------------------------


def test_the_ledger_is_the_deployments_state_store_under_its_own_key(monkeypatch, tmp_path):
    from engine import access

    monkeypatch.setenv("ARSENAL_STATE_PATH", str(tmp_path / "state.json"))
    base = access.state_store_from_env()
    store = asset_ledger.store_from_env()
    assert store.kind == base.kind
    if store.kind == "file":
        assert store.path != base.path
        assert store.path.endswith(".assets.json")
    else:
        assert store.prefix != base.prefix
        assert store.prefix.endswith(":assets")


# -- two writers, one document ---------------------------------------------


def _race(*stores):
    """Let every writer read before any of them writes.

    The hook is on the read, which every write makes: without it one writer could
    finish before the other started and the test would prove nothing.
    """
    barrier = threading.Barrier(len(stores), timeout=5)
    for store in stores:
        state = {"waited": False}

        def hook(name, store=store, state=state):
            original = getattr(store, name)

            def hooked(*args, **kwargs):
                result = original(*args, **kwargs)
                if not state["waited"]:
                    state["waited"] = True
                    barrier.wait(timeout=5)
                return result

            setattr(store, name, hooked)

        # Both read paths are hooked, so the barrier engages whichever one the
        # writer uses: an implementation that reads without a revision has no
        # `load_with_revision` call to synchronise on, and a test that only hooks
        # that one would let it finish before the other writer started.
        hook("load_with_revision")
        hook("load_doc")


def _run_both(first_call, second_call):
    errors = []

    def run(call):
        try:
            call()
        except BaseException as error:  # noqa: BLE001 - re-raised on the test thread
            errors.append(error)

    threads = [threading.Thread(target=run, args=(first_call,)),
               threading.Thread(target=run, args=(second_call,))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    if errors:
        raise errors[0]


def test_two_writers_recording_different_hosts_both_survive(tmp_path):
    """Two rows written at once are two rows, not one row and a lost write."""
    path = tmp_path / "state.json"
    first, second = FileStateStore(str(path)), FileStateStore(str(path))
    _race(first, second)

    _run_both(
        lambda: asset_ledger.record(first, PROGRAM, "a.acme.test",
                                    verdict=asset_ledger.ALLOWED),
        lambda: asset_ledger.record(second, PROGRAM, "b.acme.test",
                                    verdict=asset_ledger.ALLOWED),
    )

    hosts = {row["host"] for row in asset_ledger.rows(FileStateStore(str(path)), PROGRAM)}
    assert hosts == {"a.acme.test", "b.acme.test"}


def test_two_writes_for_one_host_keep_every_source_and_the_earliest_first_seen(tmp_path):
    """Neither write erases the other's source, and the verdict keeps its own time."""
    path = tmp_path / "state.json"
    first, second = FileStateStore(str(path)), FileStateStore(str(path))
    _race(first, second)

    _run_both(
        lambda: asset_ledger.record(first, PROGRAM, ALLOWED_HOST, sources=["crt"],
                                    verdict=asset_ledger.NOT_DECIDED,
                                    at="2026-03-01T00:00:00.000Z"),
        lambda: asset_ledger.record(second, PROGRAM, ALLOWED_HOST, sources=["wayback"],
                                    verdict=asset_ledger.REFUSED,
                                    sentence="the program excludes it",
                                    reason="out_of_scope_entry",
                                    at="2026-04-01T00:00:00.000Z"),
    )

    row = asset_ledger.rows(FileStateStore(str(path)), PROGRAM)[0]
    assert sorted(row["sources"]) == ["crt", "wayback"], row["sources"]
    assert row["first_seen"] == "2026-03-01T00:00:00.000Z"
    assert row["last_seen"] == "2026-04-01T00:00:00.000Z"
    assert row["verdict"] == asset_ledger.REFUSED
    assert row["decided_at"] == "2026-04-01T00:00:00.000Z"
    assert row["sentence"] == "the program excludes it"


def test_the_loser_re_applies_its_row_to_the_document_as_it_now_is(tmp_path):
    """The proof that the retry re-reads: the other writer's row is in the saved document."""
    path = tmp_path / "state.json"
    other = FileStateStore(str(path))
    seen = []

    class Interfering(FileStateStore):
        def compare_and_set(self, doc, expected):
            seen.append(sorted(doc["hosts"]))
            if len(seen) == 1:
                asset_ledger.record(other, PROGRAM, "other.acme.test",
                                    verdict=asset_ledger.ALLOWED)
                return False
            return super().compare_and_set(doc, expected)

    asset_ledger.record(Interfering(str(path)), PROGRAM, "mine.acme.test",
                        verdict=asset_ledger.ALLOWED)

    assert seen[0] == ["mine.acme.test"]
    assert seen[1] == ["mine.acme.test", "other.acme.test"], \
        "the retry did not re-read: it resent the document it had already built"
    hosts = {row["host"] for row in asset_ledger.rows(FileStateStore(str(path)), PROGRAM)}
    assert hosts == {"mine.acme.test", "other.acme.test"}


def test_a_writer_that_keeps_losing_is_refused_with_a_named_reason_and_writes_nothing(tmp_path):
    path = tmp_path / "state.json"
    asset_ledger.record(FileStateStore(str(path)), PROGRAM, ALLOWED_HOST,
                        verdict=asset_ledger.ALLOWED)
    before = path.read_bytes()

    attempts = []

    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            attempts.append(int(expected or 0))
            return False

    with pytest.raises(asset_ledger.LedgerError) as refused:
        asset_ledger.record(Losing(str(path)), PROGRAM, "new.acme.test",
                            verdict=asset_ledger.ALLOWED)

    assert refused.value.reason == asset_ledger.CONFLICT
    assert "try this one again" in str(refused.value)
    assert len(attempts) == asset_ledger.MAX_WRITE_ATTEMPTS, attempts
    assert path.read_bytes() == before, "a refused write changed the document"


# -- the caps are inside the write, and a refusal is kept -------------------


def test_the_host_cap_is_enforced_inside_the_write_and_the_refusal_is_kept(tmp_path,
                                                                         monkeypatch):
    monkeypatch.setattr(asset_ledger, "MAX_HOSTS", 2)
    path = tmp_path / "state.json"
    store = FileStateStore(str(path))
    asset_ledger.record(store, PROGRAM, "a.acme.test", verdict=asset_ledger.ALLOWED)
    asset_ledger.record(store, PROGRAM, "b.acme.test", verdict=asset_ledger.ALLOWED)

    with pytest.raises(asset_ledger.LedgerError) as refused:
        asset_ledger.record(store, PROGRAM, "c.acme.test", verdict=asset_ledger.ALLOWED)

    assert refused.value.reason == asset_ledger.FULL_HOSTS
    document = json.loads(path.read_text(encoding="utf-8"))
    assert sorted(document["hosts"]) == ["a.acme.test", "b.acme.test"]
    assert document["not_written_total"] == 1
    assert document["not_written"][-1]["host"] == "c.acme.test"
    assert document["not_written"][-1]["reason"] == asset_ledger.FULL_HOSTS
    # The gap is readable from the ledger, not only from the caller's report.
    assert asset_ledger.not_written(store, PROGRAM)["hosts"][0]["host"] == "c.acme.test"
    assert asset_ledger.program_page(store, PROGRAM)["not_written_total"] == 1


def test_two_writers_racing_for_the_last_slot_do_not_both_get_in(tmp_path, monkeypatch):
    """The cap is checked against the document as read, so a race cannot walk past it."""
    monkeypatch.setattr(asset_ledger, "MAX_HOSTS", 2)
    path = tmp_path / "state.json"
    asset_ledger.record(FileStateStore(str(path)), PROGRAM, "a.acme.test")

    first, second = FileStateStore(str(path)), FileStateStore(str(path))
    _race(first, second)

    reasons = []

    def write(store, host):
        try:
            asset_ledger.record(store, PROGRAM, host)
        except asset_ledger.LedgerError as exc:
            reasons.append(exc.reason)

    _run_both(lambda: write(first, "b.acme.test"), lambda: write(second, "c.acme.test"))

    document = json.loads(path.read_text(encoding="utf-8"))
    assert len(document["hosts"]) == 2, document["hosts"]
    assert reasons == [asset_ledger.FULL_HOSTS], reasons
    assert document["not_written_total"] == 1
    assert document["not_written"][-1]["host"] not in document["hosts"]


def test_the_byte_cap_is_enforced_inside_the_write_and_the_refusal_is_kept(tmp_path,
                                                                         monkeypatch):
    path = tmp_path / "state.json"
    store = FileStateStore(str(path))
    asset_ledger.record(store, PROGRAM, "a.acme.test", verdict=asset_ledger.ALLOWED)
    document = json.loads(path.read_text(encoding="utf-8"))
    ceiling = len(json.dumps(document, ensure_ascii=False).encode("utf-8"))
    monkeypatch.setattr(asset_ledger, "MAX_BYTES", ceiling + 400)

    long_host = ("h" * 100) + ".acme.test"
    with pytest.raises(asset_ledger.LedgerError) as refused:
        asset_ledger.record(store, PROGRAM, long_host, verdict=asset_ledger.ALLOWED)

    assert refused.value.reason == asset_ledger.FULL_BYTES
    after = json.loads(path.read_text(encoding="utf-8"))
    assert long_host not in after["hosts"]
    assert after["not_written_total"] == 1
    assert after["not_written"][-1]["host"] == long_host


def test_a_refusal_too_big_to_name_still_counts(tmp_path, monkeypatch):
    """The count is unbounded and the names are bounded: the gap outlives the name.

    A host name too long to keep inside the byte the ledger has left is dropped
    from the record of names, and the refusal still shows up in the count - the
    ledger says it is missing a host even when it cannot say which.
    """
    path = tmp_path / "state.json"
    store = FileStateStore(str(path))
    asset_ledger.record(store, PROGRAM, "a.acme.test", verdict=asset_ledger.ALLOWED)
    document = json.loads(path.read_text(encoding="utf-8"))
    ceiling = len(json.dumps(document, ensure_ascii=False).encode("utf-8"))
    monkeypatch.setattr(asset_ledger, "MAX_BYTES", ceiling + 400)

    with pytest.raises(asset_ledger.LedgerError):
        asset_ledger.record(store, PROGRAM, ("h" * 600) + ".acme.test")

    after = json.loads(path.read_text(encoding="utf-8"))
    assert after["not_written_total"] == 1
    assert after["not_written"] == []
    assert asset_ledger.program_page(store, PROGRAM)["not_written_total"] == 1


def test_a_ledger_already_past_its_cap_refuses_and_says_it_cannot_record_that(
        tmp_path, monkeypatch):
    """A cap lowered under a document that already exceeds it: nothing is written."""
    path = tmp_path / "state.json"
    store = FileStateStore(str(path))
    asset_ledger.record(store, PROGRAM, "a.acme.test", verdict=asset_ledger.ALLOWED)
    document = json.loads(path.read_text(encoding="utf-8"))
    monkeypatch.setattr(asset_ledger, "MAX_BYTES",
                        len(json.dumps(document, ensure_ascii=False).encode("utf-8")) - 50)
    before = path.read_bytes()

    with pytest.raises(asset_ledger.LedgerError) as refused:
        asset_ledger.record(store, PROGRAM, "b.acme.test")

    assert refused.value.reason == asset_ledger.FULL_BYTES
    assert "cannot record that it refused one" in str(refused.value)
    assert path.read_bytes() == before


# -- an allow without a row does not go out --------------------------------


class _Unwritable(FileStateStore):
    """A store whose swap never lands, the way a losing writer's never does."""

    def compare_and_set(self, doc, expected):
        return False


def test_an_allow_whose_row_cannot_be_written_is_refused_rather_than_answered(tmp_path):
    auth = authority(_Unwritable(str(tmp_path / "state.json")))
    decision = auth.answer_line({"host": ALLOWED_HOST, "seed": "crt"})

    assert decision["allowed"] is False
    assert decision["reason"] == "ledger_unavailable"
    assert "asset ledger could not record" in decision["sentence"]
    assert auth.allowed_hosts == [], "an allow went out with no row behind it"
    assert auth.rows_unwritten == 1
    assert auth.ledger_error


def test_a_refusal_whose_row_cannot_be_written_still_refuses(tmp_path):
    """The refusal is the answer; the record of it is not, so the run carries on."""
    auth = authority(_Unwritable(str(tmp_path / "state.json")))
    decision = auth.answer_line({"host": EXCLUDED_HOST, "seed": "crt"})

    assert decision["allowed"] is False
    assert decision["reason"] == "out_of_scope_entry"
    assert "excludes it" in decision["sentence"]
    assert auth.ledger_error


def test_the_app_does_not_start_a_tool_when_the_allow_row_cannot_be_written(
        client, auth, declare_the_catalogue, policy_read_named_nothing, monkeypatch, tmp_path):
    from app import runner as app_runner
    from conftest import PROGRAM as APP_PROGRAM, SCOPE_HOST

    declare_the_catalogue()
    started = []

    def fake_run(*args, **kwargs):
        started.append(kwargs)
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "",
                "duration_ms": 1}

    monkeypatch.setattr(app_runner, "run_tool", fake_run)
    monkeypatch.setattr(asset_ledger, "store_from_env",
                        lambda: _Unwritable(str(tmp_path / "ledger.json")))
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"program": APP_PROGRAM, "scope_mode": "program",
                                 "args": ["https://" + SCOPE_HOST]},
                           headers=headers)

    assert response.status_code == 503, response.get_data(as_text=True)
    payload = response.get_json()
    assert payload["error"]["code"] == "not_configured"
    assert payload["error"]["detail"]["reason"] == "asset_ledger_unavailable"
    assert started == [], "the tool ran with no row saying it was authorised"


# -- the store's own write order -------------------------------------------


def test_the_document_is_written_before_the_revision_moves(tmp_path):
    """A reader takes the revision before the document, so the document goes first.

    If the revision moved first, a reader landing between the two writes would see a
    new revision beside the old document, its swap would be accepted against a
    document it never saw, and the write that had already landed would be lost with
    no error on either call. This is what a 2-writer stress run found: rows missing,
    nothing raised.
    """
    path = tmp_path / "state.json"
    asset_ledger.record(FileStateStore(str(path)), PROGRAM, "a.acme.test")
    store = FileStateStore(str(path))
    document, revision = store.load_with_revision()
    document["hosts"]["b.acme.test"] = {
        "host": "b.acme.test", "sources": [], "first_seen": "2026-12-27T00:00:00.000Z",
        "last_seen": "2026-12-27T00:00:00.000Z", "verdict": asset_ledger.NOT_DECIDED,
        "sentence": None, "reason": None, "decided_at": None, "run_count": 0,
        "last_run": None,
    }
    seen = {}

    class Watching(FileStateStore):
        def save_doc(self, doc):
            super().save_doc(doc)
            fresh, now = FileStateStore(self.path).load_with_revision()
            seen["reader_sees"] = (now, sorted(fresh["hosts"]))

    watching = Watching(str(path))
    assert watching.compare_and_set(document, revision) is True
    assert seen["reader_sees"] == (revision, ["a.acme.test", "b.acme.test"]), \
        "a reader landing at the document write saw a revision that had already moved"


def test_two_writers_writing_twenty_five_hosts_each_lose_nothing(tmp_path):
    """The stress case: fifty writes, and every one is either a row or a named refusal.

    Contention is allowed to refuse a write - that is what a bounded retry is for, and
    a refusal is what keeps the failure visible. What it is never allowed to do is lose
    one quietly. On a fast machine this run has no refusals at all; on a slower one it
    has several, and either is correct as long as the arithmetic closes: rows plus
    refusals equals writes, and every refusal says `state_conflict`.
    """
    path = tmp_path / "state.json"
    first, second = FileStateStore(str(path)), FileStateStore(str(path))
    refused = []

    def write(store, tag):
        for index in range(25):
            try:
                asset_ledger.record(store, PROGRAM, "%s-%02d.acme.test" % (tag, index),
                                    verdict=asset_ledger.ALLOWED)
            except asset_ledger.LedgerError as exc:
                refused.append((("%s-%02d.acme.test" % (tag, index)), exc.reason))

    _run_both(lambda: write(first, "a"), lambda: write(second, "b"))

    page = asset_ledger.program_page(FileStateStore(str(path)), PROGRAM)
    assert {reason for _host, reason in refused} <= {asset_ledger.CONFLICT}, refused
    assert page["total"] + len(refused) == 50, \
        "%d rows and %d refusals out of 50 writes: a write was lost with no refusal" \
        % (page["total"], len(refused))
    recorded = {row["host"] for row in page["rows"]}
    for host, _reason in refused:
        assert host not in recorded, "%s was refused and written" % host


# -- the retry waits, and the wait is bounded ------------------------------


def test_the_pause_is_drawn_from_the_top_half_of_the_ceiling_and_clipped_to_the_room(monkeypatch):
    """The draw's own bounds, asserted - not a sample of them.

    The old test asserted a floor on an elapsed time, and `uniform(0, ceiling)`
    met that floor only by luck: two draws summed below the base one run in four.
    A test that passes on a sample is what let that through, so this one pins the
    draw and the sleep and reads the bounds themselves.

    Two cases. With room to spare, the wait is the draw, and the draw comes from
    [ceiling/2, ceiling] - the floor the caller is promised. With room narrower
    than the floor, the wait is the room: the clip comes after the draw and the
    ceiling wins, so the floor holds only when the remaining room allows it.
    """
    import types

    drawn = []
    slept = []

    def fake_uniform(low, high):
        drawn.append((low, high))
        return high

    monkeypatch.setattr(asset_ledger, "random", types.SimpleNamespace(uniform=fake_uniform))
    monkeypatch.setattr(asset_ledger, "time", types.SimpleNamespace(sleep=slept.append))
    monkeypatch.setattr(asset_ledger, "RETRY_BACKOFF_TOTAL_SECONDS", 0.40)

    # Room to spare: the first retry's ceiling is 0.05, so the draw is [0.025, 0.05].
    pause = asset_ledger._wait_before_retry(1, 0.0)
    assert drawn[-1] == (0.025, 0.05), drawn[-1]
    assert pause == 0.05 and slept[-1] == 0.05, (pause, slept[-1])

    # The second retry's ceiling is 0.10, so the draw is [0.05, 0.10], still inside the room.
    pause = asset_ledger._wait_before_retry(2, 0.05)
    assert drawn[-1] == (0.05, 0.10), drawn[-1]
    assert pause == 0.10 and slept[-1] == 0.10, (pause, slept[-1])

    # A room narrower than the floor: 0.01 left, so the wait is the room and the
    # floor is not promised - the ceiling wins the clip.
    pause = asset_ledger._wait_before_retry(1, 0.39)
    assert drawn[-1] == (0.025, 0.05), drawn[-1]
    assert pause == pytest.approx(0.01) and slept[-1] == pytest.approx(0.01), (pause, slept[-1])


def test_a_losing_writer_waits_and_never_passes_the_cap(tmp_path, monkeypatch):
    """End to end, the two promises that do not depend on the draw's value.

    The floor itself is asserted above, on the draw. Here the claim is the other
    half: a losing writer pauses, and the whole wait stays under the cap.
    """
    import time as _time

    path = tmp_path / "state.json"
    asset_ledger.record(FileStateStore(str(path)), PROGRAM, ALLOWED_HOST,
                        verdict=asset_ledger.ALLOWED)

    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            return False

    monkeypatch.setattr(asset_ledger, "RETRY_BACKOFF_TOTAL_SECONDS", 0.30)
    started = _time.time()
    with pytest.raises(asset_ledger.LedgerError) as refused:
        asset_ledger.record(Losing(str(path)), PROGRAM, "new.acme.test")
    elapsed = _time.time() - started

    assert refused.value.reason == asset_ledger.CONFLICT
    # Two draws from [0.025, 0.05] and [0.05, 0.10] sum to at least 0.075, so a
    # pause happened; the cap plus a scheduling allowance bounds the other side.
    assert elapsed >= 0.075, "a losing writer did not pause: %.3fs" % elapsed
    assert elapsed <= 0.30 + 0.25, "the wait ran past its cap: %.3fs" % elapsed


def test_the_pause_is_off_when_the_cap_is_zero(tmp_path, monkeypatch):
    """A deployment that wants the old behaviour sets the cap to zero and gets it."""
    import time as _time

    path = tmp_path / "state.json"
    asset_ledger.record(FileStateStore(str(path)), PROGRAM, ALLOWED_HOST,
                        verdict=asset_ledger.ALLOWED)

    class Losing(FileStateStore):
        def compare_and_set(self, doc, expected):
            return False

    monkeypatch.setattr(asset_ledger, "RETRY_BACKOFF_TOTAL_SECONDS", 0.0)
    started = _time.time()
    with pytest.raises(asset_ledger.LedgerError):
        asset_ledger.record(Losing(str(path)), PROGRAM, "new.acme.test")
    assert _time.time() - started < 0.05
