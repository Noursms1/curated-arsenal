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


# --- the declared surface ---------------------------------------------------
#
# The run used to send one intent a person typed. These tests hold the reader
# that replaces the typing: what the manifest declares, read from the delivered
# build, is the list of intents the probe sends, and a link the device will not
# let an unprivileged app send is a recorded result rather than a missing row.

SAMPLE_APK = os.path.join(ROOT, "cases", "proof-pack-sample", "sample.apk")
SAMPLE_COMPONENT = "com.northwind.tickets.share.ShareReceiverActivity"


def test_the_declared_link_is_read_from_the_build_rather_than_typed():
    declared = survey.declared_intents(SAMPLE_APK, "com.northwind.tickets", SAMPLE_COMPONENT)
    assert declared["total"] == 1
    link = declared["links"][0]
    assert link["action"] == "android.intent.action.SEND"
    assert link["data"] == "northwind://share"
    assert link["component"] == SAMPLE_COMPONENT
    assert declared["apk"]["sha256"], "the record names the build the declaration was read from"


def test_a_component_that_declares_no_filter_declares_nothing():
    """The sample's service is exported=false and carries no filter: no links, not one blank."""
    declared = survey.declared_intents(
        SAMPLE_APK, None, "com.northwind.tickets.internal.SyncService")
    assert declared["total"] == 0
    assert declared["links"] == []


def test_the_cap_is_named_and_what_it_dropped_is_kept():
    declared = survey.declared_intents(SAMPLE_APK, None, "ShareReceiverActivity", max_links=0)
    assert declared["links"] == []
    assert declared["total"] == 1
    assert declared["beyond_cap"][0]["data"] == "northwind://share", \
        "a link past the cap is listed, not dropped"


def test_a_link_the_run_did_not_send_is_a_result_and_never_a_pass():
    link = {"component": SAMPLE_COMPONENT, "kind": "activity", "filter": 0,
            "action": "android.intent.action.SEND", "data": "northwind://share",
            "categories": []}
    record = survey.not_attempted(link, "the component is not exported")
    assert record["outcome"] == survey.NOT_ATTEMPTED
    assert record["detail"] == "the component is not exported"
    assert record["marker_hits"] == []
    assert survey.NOT_ATTEMPTED not in survey.REACHABLE, \
        "an unsent link must not be countable as reachable"


def test_the_filesystem_record_says_what_changed_and_what_could_not_be_read():
    change = survey.filesystem_change(2, 5, ["/sdcard/Android/data/p/files/a"], "p", "/data/local/tmp/r")
    assert change["delta"] == 3
    assert change["touched"] == ["/sdcard/Android/data/p/files/a"]
    assert change["private_dir"] is None or "run-as" in change["private_dir"]
    unreadable = survey.filesystem_change(None, None, [], "p", None)
    assert unreadable["delta"] is None, "an unreadable directory is not a zero"


def test_the_target_log_keeps_the_targets_own_lines():
    log = ("12-22 13:16:12.501  1333  1333 I System: something\n"
           "12-22 13:16:12.502  9001  9001 I App: what the app did\n")
    assert survey.target_lines(log, ["9001"]) == [log.splitlines()[1]]
    assert survey.target_lines(log, []) == [], "no process, no attribution"


def test_outbound_attempts_are_not_attributed_when_the_target_was_not_running():
    log = "12-22 13:16:12.600  1333  1333 E Foo: Unable to resolve host grab.com"
    assert survey.target_attempts(log, []) == [], \
        "the device's own noise is not the app's attempt"
    assert survey.target_attempts(log, ["1333"]), "but it is an attempt once the pid is the target's"


# --- the screen a declared link reached -------------------------------------
#
# A declared link can answer with a value and put a screen in front of the user.
# The two are only worth something together, so the screen is captured inside the
# same record that carries the answer, and a capture that did not happen is an
# entry saying so rather than a record with nothing in it.


class FakeDevice(object):
    """Just enough device for the capture path: no adb, no emulator, no waiting."""

    def __init__(self, writes=True, raises=False):
        self.writes = writes
        self.raises = raises
        self.observed = 0

    def clear_logs(self):
        pass

    def observe(self, package):
        self.observed += 1
        return {"alive": True, "crash_lines": [], "foreground": "com.example.target/.Main"}

    def logcat(self):
        return "12-22 13:16:12.502  9001  9001 I App: started\n"

    def pidof(self, package):
        return "9001"

    def shell(self, command, timeout=None):
        return 0, ""

    def shell_text(self, command, timeout=None):
        return ""

    def screenshot(self, path):
        if self.raises:
            raise OSError("adb went away")
        if not self.writes:
            return False
        with open(path, "wb") as handle:
            handle.write(b"\x89PNG\r\n\x1a\nfake")
        return True


def test_a_capture_that_wrote_bytes_points_at_the_artifact_and_records_its_size(tmp_path):
    shot = survey.capture_screen(FakeDevice(), str(tmp_path), "declared-00", "01-after-send",
                                 artifact="proof-pack-sample-run")
    assert shot["captured"] is True
    assert shot["artifact"] == "proof-pack-sample-run"
    assert shot["artifact_path"] == os.path.join("evidence", "screens",
                                                 "declared-00-01-after-send.png")
    assert shot["bytes"] > 0
    assert "path" not in shot, "a runner path reads as something a reader could open"
    assert os.path.isfile(os.path.join(str(tmp_path), shot["artifact_path"]))


def test_a_capture_that_wrote_nothing_is_recorded_as_not_captured(tmp_path):
    shot = survey.capture_screen(FakeDevice(writes=False), str(tmp_path), "declared-00", "02-after-2s")
    assert shot["captured"] is False
    assert "path" not in shot, "a path only goes in when the file was written"
    assert shot["reason"] == "screencap wrote no bytes"


def test_a_capture_that_raised_is_recorded_as_not_captured(tmp_path):
    shot = survey.capture_screen(FakeDevice(raises=True), str(tmp_path), "declared-01", "01-after-send")
    assert shot["captured"] is False
    assert "OSError" in shot["reason"]


def _probe(tmp_path, screenshots, monkeypatch):
    import types
    monkeypatch.setattr(survey, "send_intent", lambda device, harness, intent, target: {
        "op": "send", "outcome": "started_with_result",
        "data_back": {"code": -1, "extras": {"token": "NW-DEMO-TOKEN-0001", "account": "none"}}})
    monkeypatch.setattr(survey.time, "sleep", lambda seconds: None)
    args = types.SimpleNamespace(target="com.example.target", harness_package="com.pct.intentharness")
    component = {"name": "com.example.target.Share", "kind": "activity", "exported": True}
    intent = {"kind": "activity", "component": component["name"],
              "action": "android.intent.action.SEND", "data": "example://share",
              "extras": {}, "marker": None}
    network = {"mode": "offline", "verified": True, "evidence": [], "probes": []}
    return survey.probe_once(FakeDevice(), args, component, intent, None, network,
                             out_dir=str(tmp_path), label="declared-00",
                             screenshots=screenshots,
                             screen_artifact="proof-pack-sample-run")


def test_the_screen_lives_in_the_same_record_as_the_answer(tmp_path, monkeypatch):
    record = _probe(tmp_path, True, monkeypatch)
    token = record["response"]["data_back"]["extras"]["token"]
    assert token == "NW-DEMO-TOKEN-0001"
    assert [shot["at"] for shot in record["screenshots"]] == ["01-after-send", "02-after-2s"]
    assert all(shot["captured"] for shot in record["screenshots"]), \
        "the screen and the value it produced are one record, and both captures are in it"
    assert all(shot["artifact"] == "proof-pack-sample-run" for shot in record["screenshots"])


def test_the_callers_own_probe_keeps_its_shape(tmp_path, monkeypatch):
    record = _probe(tmp_path, False, monkeypatch)
    assert "screenshots" not in record, \
        "the hand-named intent's record is the one the pack reads and it does not change"


def test_a_capture_past_the_run_budget_is_recorded_as_not_taken(tmp_path):
    """A screen the run will not keep must not be named in the record."""
    budget = [survey.SCREEN_BUDGET_BYTES]
    shot = survey.capture_screen(FakeDevice(), str(tmp_path), "declared-09", "01-after-send",
                                 budget=budget)
    assert shot["captured"] is False
    assert "path" not in shot
    assert "budget" in shot["reason"]
    assert budget[0] == survey.SCREEN_BUDGET_BYTES, "a refused capture charges nothing"
    assert not os.path.isdir(os.path.join(str(tmp_path), "evidence", "screens", "x"))


def test_a_capture_charges_its_own_bytes_against_the_budget(tmp_path):
    budget = [0]
    shot = survey.capture_screen(FakeDevice(), str(tmp_path), "declared-00", "01-after-send",
                                 budget=budget)
    assert shot["captured"] is True
    assert budget[0] == shot["bytes"] > 0


def test_the_record_says_where_the_pictures_are_and_what_happens_when_they_are_gone():
    """A pointer a reader cannot follow is a missing file; the record says where it goes."""
    block = survey.screens_block("proof-pack-sample-run")
    assert block["artifact"] == "proof-pack-sample-run"
    assert block["in_repository"] is False
    assert "source.run" in block["where"]
    assert "deletes" in block["expiry"] and "nothing" in block["expiry"]
    assert "no verdict" in block["stands_without_it"]


def test_a_capture_carries_the_hash_of_the_file_it_wrote(tmp_path):
    """A size cannot prove a copy is the same image; a hash can."""
    import hashlib
    shot = survey.capture_screen(FakeDevice(), str(tmp_path), "declared-00", "01-after-send",
                                 artifact="proof-pack-sample-run")
    body = open(os.path.join(str(tmp_path), shot["artifact_path"]), "rb").read()
    assert shot["sha256"] == hashlib.sha256(body).hexdigest()


def test_the_screens_block_records_the_expiry_or_says_it_was_not_read():
    assert survey.screens_block("a", "2027-03-23")["expires_on"] == "2027-03-23"
    unknown = survey.screens_block("a")["expires_on"]
    assert "unknown" in unknown and "not read" in unknown
