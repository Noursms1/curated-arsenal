"""Counts that name what they counted, and runs that reach a terminal state.

Two rules these tests hold. A number is not a count unless it says what it
counted, over what, and whether it was complete - so "0 findings" cannot be read
as a clean target when it may mean nothing ran. And a run that started must
reach a terminal state that is not a verdict: `run_died` is a statement about our
own infrastructure, never `cannot_determine`, which is a statement about the
target.
"""

import pytest

from engine import access, counts, history


def _book(tmp_path):
    return history.History(access.FileStateStore(str(tmp_path / "state.json")))


def _run(**kwargs):
    base = dict(program="acme", target="app.example.com", route="smart_scan",
                at="2026-12-21T12:00:00Z")
    base.update(kwargs)
    return history.make_run(**base)


def test_a_count_without_a_population_does_not_pass_as_a_total():
    with pytest.raises(counts.CountError) as refused:
        counts.require_named({"value": 0}, where="findings")

    # A dict with a value and no population at all is not a count; one that names
    # the population unknown is a count that cannot be read as a total.
    assert refused.value.code == "population_unknown"
    with pytest.raises(counts.CountError) as not_a_count:
        counts.require_named(0, where="findings")
    assert not_a_count.value.code == "not_a_count"

    unnamed = counts.counter("findings", 0, population=None)
    assert unnamed["population"] == counts.UNKNOWN_POPULATION
    with pytest.raises(counts.CountError) as refused:
        counts.require_named(unnamed, where="findings")
    assert refused.value.code == "population_unknown"


def test_a_sampled_count_says_it_is_sampled_and_how_many_it_drew_from():
    sampled = counts.counter("hosts_scanned", 40, population="in-scope hosts",
                             window="last 7 days", complete=False, sampled_from=112)

    assert sampled["completeness"] == counts.SAMPLED
    assert sampled["sampled_from"] == 112
    assert sampled["population"] == "in-scope hosts"
    assert sampled["window"] == "last 7 days"


def test_a_sampled_count_without_a_sample_size_is_refused():
    with pytest.raises(counts.CountError) as refused:
        counts.counter("hosts", 4, population="hosts", complete=False)

    assert refused.value.code == "sample_size_required"


def test_counts_of_different_populations_are_not_added_up_as_a_total():
    a = counts.counter("findings", 2, population="findings in this run", window="run 1")
    b = counts.counter("findings", 3, population="findings in the last 7 days", window="7d")

    total = counts.total_of([a, b], name="findings")

    assert total["value"] == 5
    assert total["population"] == counts.UNKNOWN_POPULATION
    assert "not added" in total["note"]


def test_every_count_the_record_carries_names_its_population():
    run = _run(tools=[{"tool_id": "a", "status": "ok"},
                      {"tool_id": "b", "status": "not_checked"}])

    counters = run["counters"]

    assert counters["findings"]["population"] == "findings in this run"
    assert counters["tools_run"]["value"] == 2
    assert counters["checks_run"]["value"] == 1
    assert counters["checks_not_run"]["value"] == 1
    for block in counters.values():
        counts.require_named(block, where=block["name"])
        assert block["window"] == "2026-12-21T12:00:00Z"


def test_the_findings_count_in_the_record_says_what_it_counted():
    run = _run(findings=[{"title": "x", "severity": "high"}])

    assert run["counts"]["total"] == 1
    assert run["counts"]["population"] == "findings in this run"
    assert run["counts"]["completeness"] == counts.COMPLETE


def test_a_run_whose_process_dies_reaches_a_terminal_state_and_is_not_cannot_determine(tmp_path):
    book = _book(tmp_path)
    started = book.start(program="acme", target="app.example.com", route="smart_scan",
                         at="2026-12-21T12:00:00Z", started_at="2026-12-21T12:00:00Z")

    closed = book.reconcile(now="2026-12-21T12:05:00Z", stale_seconds=60)

    assert [row["run_id"] for row in closed] == [started["run_id"]]
    died = book.runs(limit=1)[0]
    assert died["state"] == "run_died"
    assert died["verdict"] is None
    assert died["verdict_reason"] == "run_died_before_verdict"
    assert died["verdict"] != "cannot_determine"
    assert died["termination"]["reason"] == "process_gone"


def test_a_run_left_open_by_a_crash_is_reconciled_at_startup(tmp_path):
    book = _book(tmp_path)
    book.start(program="acme", target="app.example.com", route="smart_scan",
               at="2026-12-21T12:00:00Z", started_at="2026-12-21T12:00:00Z")

    assert book.runs(limit=1)[0]["state"] == "running"

    book.reconcile(now="2026-12-21T12:00:30Z", stale_seconds=600)

    assert book.runs(limit=1)[0]["state"] == "running"

    book.reconcile(now="2026-12-21T13:00:00Z", stale_seconds=600)

    assert book.runs(limit=1)[0]["state"] == "run_died"


def test_a_run_that_finished_is_not_touched_by_reconciliation(tmp_path):
    book = _book(tmp_path)
    kept = book.record(program="acme", target="app.example.com", route="smart_scan",
                       at="2026-12-21T12:00:00Z")

    closed = book.reconcile(now="2026-12-21T18:00:00Z", stale_seconds=60)

    assert closed == []
    assert book.runs(limit=1)[0]["state"] == "finished"
    assert book.runs(limit=1)[0]["run_id"] == kept["run_id"]


def test_an_aborted_run_cannot_be_read_as_clean(tmp_path):
    book = _book(tmp_path)
    started = book.start(program="acme", target="app.example.com", route="smart_scan",
                         at="2026-12-21T12:00:00Z", started_at="2026-12-21T12:00:00Z")
    book.finish(started["run_id"], status="aborted", termination={"exit_code": None,
                                                                  "reason": "aborted_by_operator"})

    aborted = book.runs(limit=1)[0]

    assert aborted["state"] == "finished"
    assert history.is_clean(aborted) is False
    assert history.is_clean(_run()) is True


def test_a_run_that_died_is_not_clean_even_with_no_findings(tmp_path):
    book = _book(tmp_path)
    book.start(program="acme", target="app.example.com", route="smart_scan",
               at="2026-12-21T12:00:00Z", started_at="2026-12-21T12:00:00Z")
    book.reconcile(now="2026-12-21T12:10:00Z", stale_seconds=60)

    died = book.runs(limit=1)[0]

    assert died["counts"]["total"] == 0
    assert history.is_clean(died) is False


def test_the_app_reconciles_an_orphaned_run_before_it_serves_a_request(client, tmp_path):
    """The hook is wired, not merely written: a run left open is closed at startup."""
    import app as app_module

    app_module._STARTUP.update(reconciled=False, result=None)
    book = history.History()
    orphan = book.start(program="acme", target="app.example.com", route="smart_scan",
                        at="2026-12-21T12:00:00Z", started_at="2026-12-21T12:00:00Z")
    kept = book.record(program="acme", target="app.example.com", route="smart_scan",
                       at="2026-12-21T11:00:00Z")

    response = client.get("/api/health")

    assert response.status_code == 200
    rows = {row["run_id"]: row for row in history.History().runs(limit=10)}
    assert rows[orphan["run_id"]]["state"] == "run_died"
    assert rows[orphan["run_id"]]["verdict_reason"] == "run_died_before_verdict"
    assert rows[kept["run_id"]]["state"] == "finished"
    assert app_module._STARTUP["reconciled"] is True


def test_the_startup_reconciliation_runs_once_and_survives_a_broken_store(monkeypatch):
    import app as app_module

    app_module._STARTUP.update(reconciled=False, result=None)
    calls = []

    class Broken:
        def reconcile(self, **kwargs):
            calls.append(kwargs)
            raise history.HistoryError("the store is unreadable")

    monkeypatch.setattr(app_module, "history_book", lambda: Broken())

    first = app_module.reconcile_orphaned_runs()
    second = app_module.reconcile_orphaned_runs()

    assert first["error"] and "unreadable" in first["error"]
    assert second == first
    assert len(calls) == 1
