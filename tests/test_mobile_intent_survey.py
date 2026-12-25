# -*- coding: utf-8 -*-
"""The survey's own logic, with no device anywhere near it.

Two rules decide whether the survey is worth running, and both are tested here
against canned responses rather than an emulator: the ranking has to put the
component that handed back data above the component that merely answered, and a
crash has to stop the survey at the component that caused it.

The crash test carries its own control. The same fixture with the crash removed
must survey every component, so a survey that stopped early because the loop was
wrong cannot pass as a survey that stopped for the crash. A stop rule that cannot
be shown to fire is not a rule.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import mobile_intent_survey as survey  # noqa: E402


DUMP = {
    "op": "list",
    "target": "com.example.target",
    "package": {"versionName": "1.0", "versionCode": 1, "targetSdk": 28, "debuggable": False},
    "components": [
        {"kind": "activity", "name": "com.example.target.Main", "exported": True,
         "permission": None, "enabled": True, "launchMode": 0},
        {"kind": "activity", "name": "com.example.target.Hidden", "exported": False,
         "permission": None, "enabled": True, "launchMode": 0},
        {"kind": "activity", "name": "com.example.target.Off", "exported": True,
         "permission": None, "enabled": False, "launchMode": 0},
        {"kind": "service", "name": "com.example.target.Sync", "exported": True,
         "permission": None, "enabled": True},
        {"kind": "service", "name": "com.example.target.Guarded", "exported": True,
         "permission": "com.example.target.BIND", "enabled": True},
        {"kind": "provider", "name": "com.example.target.Store", "exported": True,
         "permission": None, "enabled": True, "authority": "com.example.target.store"},
        {"kind": "receiver", "name": "com.example.target.Push", "exported": True,
         "permission": None, "enabled": True},
    ],
}


def components():
    return survey.exported_only(survey.normalise_components(DUMP))


def response(outcome, detail="", data_back=None, op="send"):
    return {"op": op, "outcome": outcome, "detail": detail, "data_back": data_back}


def drive(responses, crash_at=None, max_components=120):
    """Run the survey over the fixture with canned responses, in the real order."""
    sent = []
    queue = dict(responses)

    def send(component, intent):
        sent.append(component["name"])
        return queue.get(component["name"], response("not_found"))

    def observe():
        if crash_at and sent and sent[-1] == crash_at:
            return {"alive": False, "crash_lines": ["FATAL EXCEPTION: main"], "foreground": ""}
        return {"alive": True, "crash_lines": [], "foreground": "com.example.target/.Main"}

    result = survey.run_survey(components(), send, observe, max_components=max_components)
    return result, sent


def test_only_enabled_exported_components_are_surveyed():
    names = [c["name"] for c in components()]
    assert "com.example.target.Hidden" not in names, "an unexported component is not the surface"
    assert "com.example.target.Off" not in names, "a disabled component cannot be reached"
    assert len(names) == 5


def test_components_are_ordered_providers_first_and_receivers_last():
    order = [c["kind"] for c in survey.order_components(components())]
    assert order[0] == "provider"
    assert order[-1] == "receiver"
    assert order.index("service") < order.index("activity")


def test_the_intent_is_the_barest_well_formed_one():
    for component in components():
        intent = survey.build_intent(component)
        assert intent["component"] == component["name"]
        assert intent["action"] is None, "no action is invented for %s" % component["name"]
        assert intent["extras"] == {}, "no extra is invented for %s" % component["name"]
        if component["kind"] == "provider":
            assert intent["data"] == "content://com.example.target.store"
        else:
            assert intent["data"] is None


def test_a_provider_without_an_authority_is_not_sent_a_made_up_uri():
    assert survey.build_intent({"kind": "provider", "name": "x", "authority": None}) is None


def test_probe_mode_takes_the_caller_intent_and_keeps_the_rest_minimal():
    component = components()[0]
    intent = survey.probe_intent(component, action="android.intent.action.VIEW",
                                 data="content://x/1", extras={"id": "1"})
    assert intent["action"] == "android.intent.action.VIEW"
    assert intent["data"] == "content://x/1"
    assert intent["extras"] == {"id": "1"}


def test_the_ranking_orders_by_what_came_back_not_by_whether_it_answered():
    records = [
        {"component": "com.example.target.Main", "kind": "activity", "outcome": "started",
         "response": response("started"), "foreground_after": "com.example.target/.Main"},
        {"component": "com.example.target.Push", "kind": "receiver", "outcome": "sent",
         "response": response("sent")},
        {"component": "com.example.target.Sync", "kind": "service", "outcome": "bound",
         "response": response("bound", "android.os.IBinder")},
        {"component": "com.example.target.Store", "kind": "provider", "outcome": "queried",
         "response": response("queried", data_back={
             "columns": ["_id", "email", "phone", "token"],
             "row_count": 12, "rows_read": 3,
             "columns_with_values": ["email", "phone", "token"]})},
        {"component": "com.example.target.Guarded", "kind": "service", "outcome": "refused",
         "response": response("refused", "SecurityException: Permission Denial")},
    ]
    ranked = survey.rank(records)
    assert ranked[0]["component"] == "com.example.target.Store"
    assert "email" in ranked[0]["reason"]
    assert "12 row(s)" in ranked[0]["reason"]
    assert ranked[1]["component"] == "com.example.target.Sync"
    assert ranked[-1]["component"] == "com.example.target.Guarded", \
        "a refusal is recorded but is not a candidate"
    assert [r["score"] for r in ranked] == sorted((r["score"] for r in ranked), reverse=True)


def test_a_sensitive_column_name_with_no_rows_still_outranks_a_bare_activity():
    thin = {"component": "p", "kind": "provider", "outcome": "queried",
            "response": response("queried", data_back={
                "columns": ["_id", "session_token"], "row_count": 0,
                "rows_read": 0, "columns_with_values": []})}
    activity = {"component": "a", "kind": "activity", "outcome": "started",
                "response": response("started"), "foreground_after": "a/.Main"}
    ranked = survey.rank([activity, thin])
    assert ranked[0]["component"] == "p"


def test_generic_column_names_are_not_treated_as_sensitive():
    assert survey.sensitive_names(["_id", "id", "name", "status", "count"]) == []
    assert survey.sensitive_names(["email", "session_token", "lat"]) == ["email", "session_token", "lat"]


def test_an_activity_that_bounced_elsewhere_scores_below_one_that_stayed():
    reached = {"component": "a", "kind": "activity", "outcome": "started",
               "response": response("started"), "foreground_after": "pkg/.a"}
    bounced = {"component": "b", "kind": "activity", "outcome": "started",
               "response": response("started"), "foreground_after": "pkg/.Login"}
    ranked = survey.rank([bounced, reached])
    assert ranked[0]["component"] == "a"


def test_a_crash_stops_the_survey_and_names_the_component():
    responses = {
        "com.example.target.Store": response("queried", data_back={
            "columns": ["_id", "email"], "row_count": 2, "rows_read": 2,
            "columns_with_values": ["email"]}),
        "com.example.target.Sync": response("bound", "android.os.IBinder"),
    }
    result, sent = drive(responses, crash_at="com.example.target.Sync")
    assert result["stopped_on_crash"] == "com.example.target.Sync"
    assert result["class_closed"] == "crash_only"
    assert sent[-1] == "com.example.target.Sync"
    assert "com.example.target.Push" not in sent, "nothing is sent after the crash"
    assert len(sent) == 3
    assert result["records"][-1]["outcome"] == "crash"
    assert result["records"][-1]["crash_lines"]


def test_the_same_fixture_without_the_crash_surveys_every_component():
    """The control for the stop rule: the crash is what stopped it, not the loop."""
    result, sent = drive({})
    assert result["stopped_on_crash"] is None
    assert result["class_closed"] is None
    assert len(sent) == 5
    assert len(result["records"]) == 5


def test_a_process_that_died_without_a_crash_line_is_still_a_crash():
    sent = []

    def send(component, intent):
        sent.append(component["name"])
        return response("started")

    def observe():
        return {"alive": not sent or sent[-1] != "com.example.target.Main",
                "crash_lines": [], "foreground": ""}

    result = survey.run_survey(components(), send, observe)
    assert result["stopped_on_crash"] == "com.example.target.Main"
    assert result["records"][-1]["outcome"] == "crash"


def test_the_cap_is_recorded_rather_than_silently_applied():
    result, sent = drive({}, max_components=2)
    assert len(sent) == 2
    assert result["skipped_for_cap"], "a component not surveyed is named, not dropped"
    assert result["max_components"] == 2


def test_an_unknown_outcome_is_an_error_not_a_result():
    assert survey.classify({"op": "send", "outcome": "exploded"})[0] == "harness_error"
    assert survey.classify({"op": "error", "detail": "boom"}) == ("harness_error", "boom")
    assert survey.classify(None)[0] == "harness_error"


def test_outbound_attempts_are_read_from_the_target_and_not_from_noise():
    logtext = (
        "12-22 02:31:10.100  5415  5457 E GrabNet: Unable to resolve host \"api.grab.com\"\n"
        "12-22 02:31:10.200  1234  1234 E Other: Unable to resolve host \"x\"\n"
        "12-22 02:31:11.000  5415  5415 I GrabUi: rendering\n"
    )
    hits = survey.outbound_attempts(logtext, {"5415"})
    assert len(hits) == 1
    assert "api.grab.com" in hits[0]
    assert survey.outbound_attempts(logtext, set()) and len(survey.outbound_attempts(logtext, set())) == 2


def test_the_summary_counts_reachability_separately_from_refusal():
    result, _ = drive({
        "com.example.target.Store": response("queried", data_back={
            "columns": ["_id"], "row_count": 0, "rows_read": 0, "columns_with_values": []}),
        "com.example.target.Guarded": response("refused", "SecurityException"),
    })
    summary = survey.summarise(result["records"])
    assert summary["components_surveyed"] == 5
    assert summary["reachable"] == 1
    assert summary["refused"] == 1
    assert summary["by_outcome"]["not_found"] == 3


# --- marker tracing --------------------------------------------------------
#
# "The component reads the extra" is an observation. "The value I sent came back
# out somewhere else" is a demonstrated flow, and it is what a report cites. These
# tests hold the tracing to that: a marker is found where it is, nothing is
# reported where it is not, and a component whose marker travelled outranks the
# same component when it did not.


def test_a_marker_is_unique_per_component_and_run():
    first = survey.marker_for(0, "aaaaaa")
    second = survey.marker_for(1, "aaaaaa")
    other_run = survey.marker_for(0, "bbbbbb")
    assert first != second, "two components must not share a marker"
    assert first != other_run, "two runs must not share a marker"
    assert first.startswith("PCTMARK-")


def test_every_non_provider_intent_carries_the_marker_and_a_provider_does_not():
    marker = survey.marker_for(3, "abcdef")
    for component in components():
        intent = survey.build_intent(component, marker=marker)
        if component["kind"] == "provider":
            assert intent["extras"] == {}, "a provider takes no extras to mark"
            assert intent["marker"] is None
        else:
            assert intent["extras"] == {"pct_marker": marker}
            assert intent["marker"] == marker


def test_the_marker_is_found_in_each_place_it_appears_with_its_evidence():
    marker = "PCTMARK-07-deadbe"
    hits = survey.find_marker(
        marker,
        response={"data_back": {"code": -1, "extras": {"pct_marker": marker}}},
        logtext="12-22 02:31:10.100  5415  5457 I GrabX: got %s\n" % marker,
        dump_text='intent={dat=content://x/1?pct_marker=%s cmp=x/.B}\n' % marker,
        file_paths=["/sdcard/Android/data/com.example.target/files/x.json"],
    )
    where = sorted(h["where"] for h in hits)
    assert where == ["file", "logcat", "result", "system_dump"]
    for hit in hits:
        assert hit["evidence"], "a hit without its evidence is not evidence"


def test_a_marker_that_never_came_back_is_a_clean_negative():
    marker = "PCTMARK-08-clean0"
    assert survey.find_marker(marker, response={"outcome": "started"},
                              logtext="nothing here", dump_text="", file_paths=[]) == []


def test_a_marker_hit_lifts_the_component_above_the_same_one_without_it():
    base = {"component": "x", "kind": "activity", "outcome": "started",
            "response": response("started"), "foreground_after": "x/.Main"}
    with_hit = dict(base, marker="PCTMARK-01-aaaaaa",
                    marker_hits=[{"where": "system_dump", "evidence": "intent={...}"}])
    ranked = survey.rank([base, with_hit])
    assert ranked[0]["component"] == "x"
    assert "marker came back out" in ranked[0]["reason"]
    assert "marker came back out" not in ranked[1]["reason"]


def test_the_survey_records_the_marker_it_sent_and_the_trace_it_got():
    seen = {}

    def send(component, intent):
        seen[component["name"]] = dict(intent)
        return response("sent")

    def trace(marker, resp):
        return [{"where": "logcat", "evidence": "saw " + marker}] if marker else []

    result = survey.run_survey(components(), send, lambda: {"alive": True, "crash_lines": []},
                               marker=True, marker_salt="abc123", trace=trace)
    assert result["marker_salt"] == "abc123"
    for record in result["records"]:
        if record["kind"] == "provider":
            assert record["marker"] is None, "a provider has nothing to carry a marker"
            assert record["marker_hits"] == []
            assert record["clean_negative"] is False
            continue
        assert record["marker"], "every intent that can carry a marker names it"
        assert record["marker_hits"], "the trace is recorded per component"
        assert record["clean_negative"] is False


def test_each_shell_view_keeps_its_own_name_when_flattened():
    """A hit has to say which view carried it, or the evidence is unattributable."""
    text = survey.flatten_views({
        "activities": "intent={act=X cmp=a/.B} has PCTMARK-01-aa\n\n",
        "intents": "no marker here",
    })
    assert "[activities] intent=" in text
    hits = survey.find_marker("PCTMARK-01-aa", {"outcome": "started"}, "", text, [])
    assert [h["where"] for h in hits] == ["system_dump"]
    assert hits[0]["evidence"].startswith("[activities]")


def test_three_wedged_components_stop_the_survey_without_closing_the_crash_class():
    """A harness that cannot answer is not a target that crashed, and must not read as one."""
    def send(component, intent):
        return {"op": "send", "outcome": "harness_error",
                "detail": "the harness did not answer: am start did not return within 60s",
                "component": component["name"], "kind": component["kind"], "intent": intent}

    result = survey.run_survey(components(), send, lambda: {"alive": True, "crash_lines": []})
    assert result["stopped_on_crash"] is None
    assert result["class_closed"] is None, "a wedged harness must not report the crash class closed"
    assert str(result["stopped_on"]).startswith("harness_error:")
    assert len(result["records"]) == 3, "three in a row is enough to stop"


def test_the_harness_echoing_its_own_intent_is_not_a_flow():
    """The most convincing wrong answer: the marker "found" in the harness's own log."""
    marker = "PCTMARK-03-abcdef"
    echo = ('12-22 03:20:14.884  5921  6338 I PctIntentHarness: HARNESS_RESULT '
            '{"op":"send","component":"x","intent":{"extras":{"pct_marker":"%s"}}}' % marker)
    carried = ('12-22 03:20:15.100  6156  6156 I GrabCore: forwarding %s to the next screen'
               % marker)
    hits = survey.find_marker(marker, {"outcome": "started"}, echo + "\n" + carried + "\n", "", [])
    assert len(hits) == 1, "only the line that is not the harness's own echo counts"
    assert "GrabCore" in hits[0]["evidence"]


def _probe_record(**overrides):
    """A probe record, in the shape probe_device writes, with the fields a run had."""
    record = {
        "record_type": "probe",
        "kind": "dry_run",
        "component": "com.northwind.tickets.share.ShareReceiverActivity",
        "exported": True,
        "enabled": True,
        "permission": None,
        "intent": {"action": "android.intent.action.SEND"},
        "outcome": "started_with_result",
        "detail": "the activity returned a result",
        "response": {"result_code": 1},
        "marker": "pct-abc123",
        "marker_hits": [],
        "clean_negative": True,
        "network": {"mode": "loopback", "verified": True},
        "caller": {"target_package": "com.northwind.tickets", "target_uid": "10167"},
        "device": {"api": "30", "release": "11", "fingerprint": "emulator/x/y:11/RSR1/1:userdebug/test-keys"},
    }
    record.update(overrides)
    return record


def test_a_probe_run_renders_its_own_subject_instead_of_none():
    """The page a reader meets the evidence on has to agree with the record.

    The survey table was written for a survey: on a probe record every key it read was
    absent, so a run that started the component and got a result printed
    `None (versionCode ?)`, `exported components None of None declared`, `surveyed None`
    and `markers sent: 0`.
    """
    markdown = survey.render_markdown(_probe_record())
    assert "None" not in markdown, markdown
    assert "com.northwind.tickets" in markdown
    assert "com.northwind.tickets.share.ShareReceiverActivity" in markdown
    assert "api 30 / 11" in markdown
    assert "emulator/x/y:11/RSR1/1:userdebug/test-keys" in markdown
    assert "the component the probe addressed is exported" in markdown
    assert "yes (outcome: started_with_result)" in markdown
    assert "markers sent: 1, came back out: no, clean negatives: 1" in markdown


def test_a_probe_cell_nobody_measured_says_so_in_words():
    markdown = survey.render_markdown(_probe_record(marker=None, outcome=None,
                                                    marker_hits=[]))
    assert "None" not in markdown, markdown
    assert "not measured in probe mode" in markdown
    assert "versionCode not measured in probe mode" in markdown
    assert "markers sent: 0, came back out: no, clean negatives: 0" in markdown


def test_a_survey_run_still_renders_the_survey_table():
    """The probe path must not swallow the survey's own table."""
    report = {
        "target": "com.example",
        "package": {"versionName": "1.2", "versionCode": "12"},
        "device": {"api": "30", "release": "11", "abi": "arm64-v8a", "qemu": "1"},
        "network": {"mode": "loopback", "verified": True},
        "exported_components": 4,
        "declared_components": 9,
        "surveyed": 4,
        "summary": {"reachable": 2, "refused": 1},
        "records": [],
    }
    markdown = survey.render_markdown(report)
    assert "### Exported surface survey: `com.example`" in markdown
    assert "| exported components | 4 of 9 declared |" in markdown
    assert "| surveyed | 4 |" in markdown
    assert "| reachable | 2 |" in markdown


def test_a_probe_page_names_every_field_it_did_not_measure():
    """Absence of a measurement is not a verdict, and it is not a None either.

    A record that carries no network block, or a network block with no `verified`, used
    to print `mode None` and `egress blocked: NO` - the second of which is a claim about
    the run that nobody made. Each absent optional field says so in words.
    """
    for label, overrides in (
            ("no network block at all", {"network": None}),
            ("no mode", {"network": {"verified": True}}),
            ("no verification", {"network": {"mode": "loopback"}}),
            ("no device block", {"device": {}}),
            ("no caller block", {"caller": {}})):
        markdown = survey.render_markdown(_probe_record(**overrides))
        assert "None" not in markdown, (label, markdown)
        assert "egress blocked: NO" not in markdown, label
        assert "not measured in probe mode" in markdown, label


def test_a_marker_seen_twice_is_one_marker_that_came_back():
    """One marker sent, came back once, with the hit lines beside it as detail."""
    record = _probe_record(marker_hits=[
        {"where": "logcat", "evidence": "pct-abc123"},
        {"where": "response", "evidence": "pct-abc123"},
    ])
    markdown = survey.render_markdown(record)
    assert "markers sent: 1, came back out: yes (2 hit lines), clean negatives: 0" in markdown


def test_the_device_cell_reports_what_the_record_carries():
    """abi and qemu are named as unmeasured only when the record does not carry them."""
    with_extras = _probe_record(device={"api": "30", "release": "11",
                                        "fingerprint": "emulator/x/y",
                                        "abi": "arm64-v8a", "qemu": "1"})
    markdown = survey.render_markdown(with_extras)
    assert "abi arm64-v8a" in markdown
    assert "ro.kernel.qemu=1" in markdown
    assert "not measured in probe mode" not in markdown.split("| device |")[1].split("|")[0]

    without = survey.render_markdown(_probe_record())
    device_cell = without.split("| device |")[1].split("|")[0]
    assert "abi and ro.kernel.qemu not measured in probe mode" in device_cell


def test_surveyed_is_not_a_constant_when_no_component_was_named():
    markdown = survey.render_markdown(_probe_record(component=""))
    assert "| surveyed | not measured in probe mode |" in markdown
    assert "None" not in markdown
