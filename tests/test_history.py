# -*- coding: utf-8 -*-
"""Run history: what a target looked like last time, and what changed since."""
from __future__ import annotations

import json

import pytest

from engine import findings, history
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


def _finding(title, severity="medium", kind=None, target="in-scope.test"):
    return findings.make_finding(
        title=title, target=target, severity=severity,
        tool={"id": "crtsh", "version": "1.0"}, kind=kind or title,
        evidence_items=[findings.evidence("output", "seen", title)],
    )


def _run(at, items, program="test-program", target="in-scope.test"):
    return history.make_run(program=program, target=target, route="smart_scan",
                            findings=items, at=at,
                            tools=[{"id": "crtsh", "version": "1.0", "status": "ok"}])


def test_a_run_keeps_the_program_target_tools_and_findings():
    run = _run("2026-12-18T10:00:00Z", [_finding("Missing HSTS", "low")])
    assert run["program"] == "test-program"
    assert run["target"] == "in-scope.test"
    assert run["tools"][0]["id"] == "crtsh"
    assert run["findings"][0]["title"] == "Missing HSTS"
    # The count now carries what it counted and over what, so a zero cannot be
    # read as a clean target when it may mean nothing ran.
    assert run["counts"]["total"] == 1
    assert run["counts"]["by_severity"] == {
        "critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0}
    assert run["counts"]["population"] == "findings in this run"
    assert run["run_id"].startswith("r_")


def test_the_same_run_at_the_same_moment_has_one_id():
    assert _run("2026-12-18T10:00:00Z", [_finding("A")])["run_id"] == \
        _run("2026-12-18T10:00:00Z", [_finding("A")])["run_id"]
    assert _run("2026-12-18T10:00:00Z", [_finding("A")])["run_id"] != \
        _run("2026-12-18T11:00:00Z", [_finding("A")])["run_id"]


def test_history_is_newest_first_and_narrowed_by_target():
    store = _Store()
    book = history.History(store)
    book.append(_run("2026-12-18T10:00:00Z", [_finding("A")]))
    book.append(_run("2026-12-18T12:00:00Z", [_finding("B")]))
    book.append(_run("2026-12-18T11:00:00Z", [_finding("C")], target="other.test"))
    rows = book.runs(program="test-program", target="in-scope.test")
    assert [row["at"] for row in rows] == ["2026-12-18T12:00:00Z", "2026-12-18T10:00:00Z"]
    # Newest activity first: in-scope.test ran at 12:00, other.test at 11:00.
    assert [item["target"] for item in book.targets()] == ["in-scope.test", "other.test"]
    assert book.targets()[0]["run_count"] == 2
    assert book.run(rows[0]["run_id"])["at"] == "2026-12-18T12:00:00Z"


def test_the_diff_says_new_gone_and_unchanged():
    first = _run("2026-12-18T10:00:00Z", [_finding("Stays"), _finding("Disappears")])
    second = _run("2026-12-18T12:00:00Z", [_finding("Stays"), _finding("Appears")])
    delta = history.diff(first, second)
    assert delta["has_previous"] is True
    assert [item["title"] for item in delta["new"]] == ["Appears"]
    assert [item["title"] for item in delta["gone"]] == ["Disappears"]
    assert [item["title"] for item in delta["unchanged"]] == ["Stays"]


def test_a_first_run_is_not_a_clean_baseline():
    delta = history.diff(None, _run("2026-12-18T10:00:00Z", [_finding("A")]))
    assert delta["has_previous"] is False
    assert [item["title"] for item in delta["new"]] == ["A"]
    assert delta["gone"] == [] and delta["unchanged"] == []


def test_latest_with_diff_reads_the_last_two_runs():
    book = history.History(_Store())
    book.append(_run("2026-12-18T10:00:00Z", [_finding("Stays"), _finding("Disappears")]))
    book.append(_run("2026-12-18T12:00:00Z", [_finding("Stays")]))
    latest = book.latest_with_diff("test-program", "in-scope.test")
    assert latest["run"]["at"] == "2026-12-18T12:00:00Z"
    assert latest["previous"]["at"] == "2026-12-18T10:00:00Z"
    assert [item["title"] for item in latest["diff"]["gone"]] == ["Disappears"]
    assert [item["title"] for item in latest["diff"]["unchanged"]] == ["Stays"]


def test_a_target_with_no_history_says_so():
    latest = history.History(_Store()).latest_with_diff("test-program", "nothing.test")
    assert latest["run"] is None
    assert latest["diff"]["has_previous"] is False
    assert latest["diff"]["new"] == []


def test_an_export_is_a_report_document():
    run = _run("2026-12-18T10:00:00Z",
               [_finding("Missing HSTS", "low"), _finding("Open S3 bucket", "high")])
    run["scope"] = {"value": "*.in-scope.test", "type": "wildcard", "verification": "verified"}
    document = history.export_markdown(run)
    assert document.startswith("# Run report: in-scope.test")
    assert "- Program: test-program" in document
    assert "- Scope asset: *.in-scope.test (wildcard, verified)" in document
    assert "- Tools: crtsh 1.0" in document
    # Worst finding first, and each is a full report block.
    assert document.index("## Open S3 bucket") < document.index("## Missing HSTS")
    assert "### Steps to reproduce" in document


def test_an_empty_run_exports_a_plain_sentence():
    document = history.export_markdown(_run("2026-12-18T10:00:00Z", []))
    assert "No findings: the tools ran and reported nothing to submit." in document


def test_history_survives_a_round_trip_through_the_store():
    store = _Store()
    book = history.History(store)
    book.append(_run("2026-12-18T10:00:00Z", [_finding("A")]))
    again = history.History(store)
    assert again.runs()[0]["findings"][0]["title"] == "A"


def test_the_oldest_runs_fall_off(monkeypatch):
    monkeypatch.setattr(history, "MAX_RUNS", 3)
    book = history.History(_Store())
    for hour in range(5):
        book.append(_run("2026-12-18T1%d:00:00Z" % hour, [_finding("A")]))
    assert len(book.runs(limit=10)) == 3
    assert book.runs(limit=1)[0]["at"] == "2026-12-18T14:00:00Z"


# --------------------------------------------------------------- the routes
def _scan(client, auth, monkeypatch, titles):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": title, "severity": "medium", "detail": title,
                     "kind": title} for title in titles]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.get_json()["result"]


def test_a_scan_is_kept_and_the_next_one_is_compared(client, auth, monkeypatch):
    from conftest import PROGRAM, SCOPE_HOST

    _scan(client, auth, monkeypatch, ["Stays", "Disappears"])
    _scan(client, auth, monkeypatch, ["Stays", "Appears"])

    listing = client.get("/api/history", headers=auth)
    assert listing.status_code == 200, listing.get_data(as_text=True)
    targets = listing.get_json()["result"]["targets"]
    assert targets[0]["target"] == SCOPE_HOST
    assert targets[0]["run_count"] == 2

    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth)
    assert detail.status_code == 200, detail.get_data(as_text=True)
    body = detail.get_json()["result"]
    assert body["run"]["findings"]
    assert [item["title"] for item in body["diff"]["new"]] == ["Appears"]
    assert [item["title"] for item in body["diff"]["gone"]] == ["Disappears"]
    assert [item["title"] for item in body["diff"]["unchanged"]] == ["Stays"]
    assert len(body["history"]) == 2


def test_a_run_can_be_fetched_and_exported(client, auth, monkeypatch):
    from conftest import PROGRAM, SCOPE_HOST

    _scan(client, auth, monkeypatch, ["Open S3 bucket"])
    listing = client.get("/api/history", headers=auth).get_json()["result"]["targets"]
    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth).get_json()["result"]
    run_id = detail["run"]["run_id"]

    fetched = client.get("/api/history/run/%s" % run_id, headers=auth)
    assert fetched.status_code == 200
    assert fetched.get_json()["result"]["run"]["run_id"] == run_id

    exported = client.get("/api/history/run/%s/export" % run_id, headers=auth)
    assert exported.status_code == 200
    document = exported.get_json()["result"]["document"]
    assert document.startswith("# Run report: %s" % SCOPE_HOST)
    assert "## Open S3 bucket" in document

    download = client.get("/api/history/run/%s/export" % run_id,
                          query_string={"download": "1"}, headers=auth)
    assert download.status_code == 200
    assert download.mimetype == "text/markdown"
    assert download.get_data(as_text=True).startswith("# Run report")


def test_history_needs_the_same_key_as_everything_else(client):
    assert client.get("/api/history").status_code in (401, 403)
    assert client.get("/api/history/run/r_missing").status_code in (401, 403)


def test_the_run_cap_keeps_the_newest(monkeypatch):
    monkeypatch.setattr(history, "MAX_RUNS", 3)
    book = history.History(_Store())
    for hour in range(5):
        book.append(_run("2026-12-18T1%d:00:00Z" % hour, [_finding("A")]))
    assert [row["at"] for row in book.runs(limit=10)] == [
        "2026-12-18T14:00:00Z", "2026-12-18T13:00:00Z", "2026-12-18T12:00:00Z"]
    assert book.storage()["pruned_runs"] == 2


def test_the_byte_budget_prunes_oldest_first(monkeypatch):
    monkeypatch.setattr(history, "MAX_RUNS", 200)
    monkeypatch.setattr(history, "MAX_BYTES", 6000)
    book = history.History(_Store())
    for hour in range(6):
        book.append(_run("2026-12-18T1%d:00:00Z" % hour,
                         [_finding("Finding %d" % index) for index in range(4)]))
    storage = book.storage()
    assert storage["bytes"] <= 6000
    assert storage["runs_kept"] < 6
    assert storage["pruned_runs"] >= 1
    kept = book.runs(limit=10)
    assert kept[0]["at"] == "2026-12-18T15:00:00Z"


def test_one_oversized_run_is_still_kept(monkeypatch):
    monkeypatch.setattr(history, "MAX_BYTES", 500)
    book = history.History(_Store())
    book.append(_run("2026-12-18T10:00:00Z", [_finding("Big one")]))
    assert len(book.runs()) == 1
    assert book.storage()["bytes"] > 500


def test_the_listing_reports_the_budget_and_what_was_dropped(client, auth, monkeypatch):
    _scan(client, auth, monkeypatch, ["One"])
    body = client.get("/api/history", headers=auth).get_json()["result"]
    storage = body["storage"]
    assert storage["max_runs"] == history.MAX_RUNS == 200
    assert storage["max_bytes"] == history.MAX_BYTES == 4 * 1024 * 1024
    assert storage["runs_kept"] == 1
    assert storage["bytes"] > 0
    assert storage["pruned_runs"] == 0


# ------------------------------------------------- the route check, kept
def _checks(**overrides):
    summary = {
        "state": "checked",
        "reason": None,
        "attempted": 10,
        "cap": 10,
        "over_cap": 45,
        "delay_seconds": 1.0,
        "attested": False,
        "answered": 7,
        "redirected": 1,
        "refused": 1,
        "rejected": 0,
        "not_found": 1,
        "could_not_ask": 0,
        "results": [{"endpoint": "/pricing", "status": 200}],
        "posture": {"status": "allowed"},
    }
    summary.update(overrides)
    return summary


def test_a_run_keeps_the_route_counts_but_not_every_path():
    run = history.make_run(
        program="slack", target="slack.com", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z", route_checks=_checks(),
    )
    kept = run["route_checks"]
    assert kept["attempted"] == 10
    assert kept["confirmed"] == 9
    assert kept["not_found"] == 1
    assert kept["posture"] == "allowed"
    assert "results" not in kept


def test_context_is_kept_beside_the_findings_and_exported():
    """Context facts are not findings: the counts stay about findings, and the
    report still shows the substance in its own section."""
    context = [{
        "title": "2 host(s) discovered under slack.com",
        "summary": "2 hosts under slack.com",
        "severity": None,
        "context": True,
        "evidence": [{"kind": "output", "label": "hosts", "excerpt": "a.slack.com, b.slack.com"}],
    }]
    run = history.make_run(
        program="slack", target="slack.com", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z", context=context,
    )
    assert run["context"][0]["title"] == context[0]["title"]
    assert run["counts"]["total"] == 0, "context must not be counted as a finding"
    document = history.export_markdown(run)
    assert "## Context" in document
    assert "2 host(s) discovered under slack.com" in document
    assert "a.slack.com, b.slack.com" in document
    assert "not findings" in document


def test_a_run_without_context_carries_no_block():
    run = history.make_run(
        program="slack", target="slack.com", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z",
    )
    assert "context" not in run


def test_a_run_without_a_route_check_carries_no_block():
    run = history.make_run(
        program="slack", target="slack.com", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z",
    )
    assert "route_checks" not in run


def test_the_exported_report_says_what_the_routes_did():
    run = history.make_run(
        program="slack", target="slack.com", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z", route_checks=_checks(),
    )
    text = history.export_markdown(run)
    assert "- Routes: 10 asked, 9 confirmed (7 answered, 1 redirected, 1 refused), 1 came back 404, 45 over the cap" in text


def test_the_exported_report_says_when_no_route_was_asked():
    run = history.make_run(
        program="strictco", target="strictco.test", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z",
        route_checks={"state": "not_checked", "reason": "program_forbidden", "attempted": 0},
    )
    text = history.export_markdown(run)
    assert "- Routes: none asked (program_forbidden)" in text


def test_an_attested_run_says_so_in_its_record():
    run = history.make_run(
        program="unread", target="unread.test", route="workflow",
        findings=[], at="2026-12-18T10:00:00Z",
        route_checks=_checks(attested=True, posture="unknown"),
    )
    assert run["route_checks"]["attested"] is True
    assert run["route_checks"]["posture"] == "unknown"


# ------------------------------------------------------- single tool runs
def test_a_single_tool_run_is_kept_for_its_target(profile, client, auth, monkeypatch):
    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": "Missing Content-Security-Policy header",
                     "severity": "medium", "kind": "missing-header",
                     "detail": "content-security-policy"}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/run_tool/http_security_header_scanner",
                           json={"args": [SCOPE_HOST], "program": PROGRAM,
                                 "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)

    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth).get_json()["result"]
    run = detail["run"]
    assert run["route"] == "run_tool"
    assert run["target"] == SCOPE_HOST
    assert run["tools"][0]["id"] == "http_security_header_scanner"
    assert run["tools"][0]["version"]
    assert run["counts"]["total"] == 1


def test_a_run_with_no_target_and_no_findings_is_counted_not_kept(client, auth, monkeypatch):
    from app import runner
    from engine import history as history_module

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": []})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    client.post("/api/run_tool/cidr_subnet_calculator",
                json={"args": ["10.0.0.0/8"]}, headers=auth)
    storage = history_module.History().storage()
    assert storage["skipped_runs"] >= 1
    assert storage["runs_kept"] == 0


def test_a_second_run_that_would_collide_is_kept_not_replaced(tmp_path):
    """Two runs can share an id; the second must not overwrite the first."""
    from engine import history as history_module

    book = history_module.History(_Store())
    entry = history_module.make_run(program="p", target="https://example.test/",
                                    route="run_tool", at="2026-12-20T12:00:00Z",
                                    findings=[{"id": "f1", "fingerprint": "x", "severity": "low"}])
    first = book.append(dict(entry))
    second = book.append(dict(entry))
    assert first["run_id"] != second["run_id"]
    assert second["run_id"].startswith(first["run_id"] + "-")
    assert len(book._load()["runs"]) == 2


def test_the_target_is_compared_as_a_host_and_the_raw_string_is_kept(tmp_path):
    """Two spellings of one target are one target, and the original is not lost."""
    from engine import history as history_module

    book = history_module.History(_Store())
    book.append(history_module.make_run(program="p", target="https://example.test/",
                                        route="run_tool", at="2026-12-20T12:00:00Z",
                                        findings=[{"id": "f1", "fingerprint": "x", "severity": "low"}]))
    rows = book.runs(program="p", target="example.test")
    assert len(rows) == 1
    assert rows[0]["target"] == "example.test"
    assert rows[0]["target_raw"] == "https://example.test/"


def test_activity_by_owner_counts_the_programs_and_the_last_run():
    """The admin's ten-second read: which programs, how many runs, when last.

    Read out of the runs already kept, so nothing new is stored for it.
    """
    book = history.History(store=_Store())
    owner = {"id": "cal_ada", "label": "ada"}
    for at, program in (("2026-12-18T10:00:00Z", "acme"),
                        ("2026-12-19T10:00:00Z", "acme"),
                        ("2026-12-20T10:00:00Z", "beta")):
        book.append(history.make_run(program=program, target="in-scope.test",
                                     route="smart_scan", at=at, owner=owner))
    # A run with no owner belongs to nobody and is counted against nobody.
    book.append(history.make_run(program="acme", target="in-scope.test",
                                 route="smart_scan", at="2026-12-21T10:00:00Z"))

    activity = book.activity_by_owner()
    for key in ("ada", "cal_ada"):
        assert activity[key]["runs"] == 3
        assert activity[key]["last_at"] == "2026-12-20T10:00:00Z"
        assert activity[key]["programs"] == [{"program": "acme", "runs": 2},
                                             {"program": "beta", "runs": 1}]
    assert len(activity) == 2


def test_activity_by_owner_says_nothing_when_nothing_was_run():
    assert history.History(store=_Store()).activity_by_owner() == {}
