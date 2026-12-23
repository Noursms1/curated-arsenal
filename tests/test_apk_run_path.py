# -*- coding: utf-8 -*-
"""The APK path, end to end: a package goes in, a checked report comes out.

What is being proved here, in the order the path takes:

  * the evidence mode. A tool that reads a file sends nothing, so its verdict
    cannot come from a traffic count. It comes from the files and bytes the
    contract's read counter measured, and the four ways that count can fail to
    be evidence are each refused: no counter, a typed number, a measured zero,
    and half a count.
  * the upload. A package goes in through the run route, is written into the
    sandbox a chunk at a time, is refused by its bytes and by the cap, and its
    hash travels with the result and into the run record.
  * the gate. The tool is a local file reader, the program's own rule is asked
    about that class, and a program that rejects a class the package produces
    suppresses that part or refuses the run.
  * the control. The container the check is pointed at carries planted
    credentials, and the same builder writes it, so the committed fixture cannot
    rot into a file that proves nothing.

The container is the one `tests/re_fixtures.py` writes: every member, every DEX
table and every planted literal is known because the builder put it there.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import re_fixtures  # noqa: E402
from conftest import PROGRAM  # noqa: E402
from engine import (artefacts, class_filter, controls, history, program_rules,  # noqa: E402
                    runner, verdict)

import app as app_module  # noqa: E402

FIXTURE = os.path.join(ROOT, "tests", "fixtures", "apk_surface", "planted.apk")
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "verdict_control")

CLEAN_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.clean">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:debuggable="false" android:allowBackup="false">
<activity android:name=".Main" android:exported="false"/>
</application></manifest>"""


def planted() -> bytes:
    with open(FIXTURE, "rb") as handle:
        return handle.read()


def clean_container() -> bytes:
    """An APK with nothing in it to find: no planted literal, a closed manifest."""
    dex = re_fixtures.build_dex(
        ["com.example.clean.Main", "hello"],
        ["Lcom/example/clean/Main;"],
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", CLEAN_MANIFEST.encode("utf-8"))
        archive.writestr("classes.dex", dex)
    return buffer.getvalue()


# --------------------------------------------------------------------------
# The evidence mode
# --------------------------------------------------------------------------
def _payload_for(name):
    """One verdict fixture through the real runner and the app's payload builder."""
    script = os.path.join(FIXTURES, "%s.py" % name)
    run = runner.run_tool(script, [])
    tool = {"id": name, "version": "1.0.0",
            "file_path": os.path.relpath(script, ROOT)}
    with app_module.app.app_context():
        return app_module._tool_payload(tool, run, scan_id="scan_reads")


def test_a_file_that_was_read_and_held_nothing_reports_the_scope_it_read():
    """This assertion used to be on `clean-checked`, and the word moved.

    The old name read as a property of the file; the run only ever read one
    input, in one class of check, at one time, and the block now carries those
    three limits beside the word.
    """
    payload = _payload_for("reads_real")
    block = payload["verdict"]
    assert block["verdict"] == verdict.NO_FINDING_IN_CHECKED_SCOPE, block
    assert block["billable"] is True
    assert block["reason"] == "no_finding_in_checked_scope"
    assert block["evidence"]["field"] == "bytes_examined"
    assert block["evidence"]["value"] == payload["bytes_examined"] > 0
    assert block["evidence"]["files"] == 1
    # The rule names the run's finish time, not its start: a run that straddles a second
    # boundary made this assertion fail on one interpreter and pass on the other, which is a
    # test about the clock rather than about the scope. Assert the field the rule uses.
    assert block["limits"] == {"surface": "reads_real_input.bin",
                               "check_class": verdict.CHECK_CLASS_READS,
                               "at": payload["finished_at"]}
    assert "read 1 file" in block["sentence"]
    assert "reads_real_input.bin" in block["sentence"]


def test_the_counter_counts_reads_and_not_writes():
    """The fixture writes its input after the counter is installed."""
    payload = _payload_for("reads_real")
    written = len(b"a file this check reads, and nothing in it" * 40)
    assert payload["bytes_examined"] == written, payload["bytes_examined"]


def test_a_read_count_the_tool_typed_itself_is_not_checked():
    assert verdict.keeps_the_count(os.path.join(FIXTURES, "reads_typed.py"),
                                   verdict.READ_EVIDENCE_PRODUCERS) is False
    assert verdict.keeps_the_count(os.path.join(FIXTURES, "reads_real.py"),
                                   verdict.READ_EVIDENCE_PRODUCERS) is True
    block = _payload_for("reads_typed")["verdict"]
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["reason"] == "producer_missing"


def test_a_measured_zero_file_is_not_a_result_in_any_scope():
    block = _payload_for("reads_zero")["verdict"]
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["reason"] == "evidence_zero"
    assert block["evidence"] == {"field": "bytes_examined", "value": 0, "files": 0}


def test_half_a_reading_is_not_evidence():
    block = _payload_for("reads_half")["verdict"]
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["reason"] == "reads_incomplete"


def test_a_traffic_count_still_decides_when_a_tool_has_one():
    """The read mode never overrides the mode the tool actually kept."""
    block = verdict.decide(
        {"status": "completed", "findings": [], "requests_sent": 2,
         "files_examined": 1, "bytes_examined": 10,
         "started_at": "2026-12-22T10:00:00Z"},
        script_path=os.path.join(FIXTURES, "counts_real.py"),
        surface="api.example.test",
    )
    assert block["verdict"] == verdict.NO_FINDING_IN_CHECKED_SCOPE
    assert block["evidence"] == {"field": "requests_sent", "value": 2}
    assert block["limits"]["surface"] == "api.example.test"


# --------------------------------------------------------------------------
# The control
# --------------------------------------------------------------------------
def test_the_committed_control_is_the_container_the_builder_writes():
    blob, truth = re_fixtures.build_apk(planted=True)
    assert planted() == blob, "the control fixture has drifted from tests/re_fixtures.py"
    assert truth["planted"], "the builder plants nothing, so the control proves nothing"


def test_the_check_fires_on_its_own_control():
    result = controls.verify("apk_surface")
    assert result["state"] == controls.PROVEN, result
    assert result["fired"] is True


def test_the_check_stays_silent_on_a_container_with_nothing_in_it():
    """The other side of the control, which no HTTP twin can serve for a file."""
    path = os.path.join(runner.work_dir(), "clean.apk")
    with open(path, "wb") as handle:
        handle.write(clean_container())
    run = runner.run_tool(os.path.join(ROOT, "data", "scripts", "apk_surface.py"),
                          ["--apk", path, "--json"], timeout=120)
    body = json.loads(run["stdout"])
    assert body["status"] == "completed", body
    assert body["findings"] == [], body["findings"]
    assert body["files_examined"] == 1
    assert body["bytes_examined"] >= os.path.getsize(path)


# --------------------------------------------------------------------------
# The route
# --------------------------------------------------------------------------
@pytest.fixture
def policy_allows(monkeypatch):
    """The program's own rule, allowed, and the class asked about is recorded."""
    asked = {}

    def allowed(scope, allow_attested=False, handle=None, tool_class=None):
        asked["tool_class"] = tool_class
        return {"status": "allowed", "decided_by": "rules", "profile": handle}

    monkeypatch.setattr(app_module, "_program_policy", allowed)
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: None)
    return asked


def _post(client, auth, data, filename="app.apk", args=None, **fields):
    form = {
        "args": json.dumps(args or ["--apk", app_module.PACKAGE_FIELD, "--json"]),
        "program": PROGRAM,
    }
    form.update(fields)
    body = dict(form)
    body["file"] = (io.BytesIO(data), filename)
    return client.post("/api/run_tool/apk_surface", data=body, headers=auth,
                       content_type="multipart/form-data")


def test_the_tool_is_a_local_file_reader():
    assert program_rules.tool_class("apk_surface") == program_rules.CLASS_OFFLINE


def test_a_package_goes_in_and_a_checked_report_comes_out(client, auth, policy_allows):
    blob = planted()
    response = _post(client, auth, blob)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]

    assert body["package"]["sha256"] == hashlib.sha256(blob).hexdigest()
    assert body["package"]["size"] == len(blob)
    assert body["files_examined"] == 1
    assert body["bytes_examined"] >= len(blob)
    assert body["verdict"]["verdict"] == "found"
    assert body["verdict"]["billable"] is True
    assert body["findings"], "the planted container produced no finding"
    assert body["class_filter"]["decision"] == class_filter.PASSES
    assert body["run_id"], "the run was not kept"
    assert "no request sent" in body["evidence_source"]


def test_the_policy_gate_is_asked_about_a_local_file_reader(client, auth, policy_allows):
    response = _post(client, auth, planted())
    assert response.status_code == 200, response.get_data(as_text=True)
    assert policy_allows["tool_class"] == program_rules.CLASS_OFFLINE


def test_the_record_carries_the_hash_the_report_is_about(client, auth, policy_allows):
    blob = planted()
    body = _post(client, auth, blob).get_json()["result"]
    kept = history.History().run(body["run_id"])
    assert kept is not None, "the run is not in the history"
    assert kept["artefact"]["sha256"] == hashlib.sha256(blob).hexdigest()
    assert kept["artefact"]["size"] == len(blob)
    assert kept["artefact"]["authenticity"] == "hunter_upload"
    assert kept["tools"][0]["verdict"] == "found"


def test_a_clean_container_reports_no_finding_in_the_scope_it_read(client, auth,
                                                                  policy_allows):
    blob = clean_container()
    response = _post(client, auth, blob)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]
    assert body["findings"] == [], body["findings"]
    assert body["verdict"]["verdict"] == "no_finding_in_checked_scope", body["verdict"]
    assert body["verdict"]["evidence"]["field"] == "bytes_examined"
    assert body["verdict"]["evidence"]["value"] >= len(blob)
    # The word is about the file that was read, so the block names the file.
    assert body["verdict"]["limits"]["surface"] == "app.apk", body["verdict"]


def test_a_package_over_the_cap_is_refused_before_it_is_read(client, auth, policy_allows,
                                                             monkeypatch, tmp_path):
    monkeypatch.setenv(app_module.PACKAGE_MAX_ENV, "1024")
    response = _post(client, auth, planted())
    assert response.status_code == 413, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "package_too_large"
    assert error["detail"]["cap_bytes"] == 1024
    left = os.listdir(os.path.join(runner.work_dir(), "packages"))
    assert left == [], "a refused upload left %r behind" % (left,)


def test_a_package_bigger_than_the_artefact_intake_cap_is_accepted(client, auth,
                                                                   policy_allows):
    """The intake cap for a file to examine is 4 MiB; a package is not that.

    PayPal's and Coinbase's builds run 60-100 MB, so a cap at the intake's own
    number refused the packages this path exists for. This package is 6 MiB: over
    the intake cap, under the deployment's own.
    """
    dex = re_fixtures.build_dex(["com.example.clean.Main"], ["Lcom/example/clean/Main;"])
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", CLEAN_MANIFEST.encode("utf-8"))
        archive.writestr("classes.dex", dex)
        archive.writestr(zipfile.ZipInfo("assets/pad.bin"),
                         b"\x00" * (6 * 1024 * 1024),
                         compress_type=zipfile.ZIP_STORED)
    blob = buffer.getvalue()
    assert len(blob) > artefacts.MAX_ARTEFACT_BYTES

    response = _post(client, auth, blob)
    assert response.status_code == 200, response.get_data(as_text=True)
    package = response.get_json()["result"]["package"]
    assert package["size"] == len(blob)
    assert package["sha256"] == hashlib.sha256(blob).hexdigest()


def test_a_refused_package_is_told_which_number_to_raise(client, auth, policy_allows,
                                                         monkeypatch):
    monkeypatch.setenv(app_module.PACKAGE_MAX_ENV, "1024")
    response = _post(client, auth, planted())
    assert response.status_code == 413, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["detail"]["cap_env"] == app_module.PACKAGE_MAX_ENV
    assert error["detail"]["cap_mib"] == round(1024 / (1024.0 * 1024.0), 2)
    assert app_module.PACKAGE_MAX_ENV in error["message"]
    assert "apk_surface.py --apk" in error["message"]


def test_a_upload_that_is_not_a_zip_is_refused_by_its_bytes(client, auth, policy_allows):
    response = _post(client, auth, b"MZ\x90\x00" + b"\x00" * 64, filename="app.apk")
    assert response.status_code == 415, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "unsupported_type"


def test_a_package_no_argument_asks_for_is_refused(client, auth, policy_allows):
    response = _post(client, auth, planted(), args=["--json"])
    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "package_argument_required"


def test_a_package_run_with_no_program_is_refused(client, auth):
    form = {"args": json.dumps(["--apk", app_module.PACKAGE_FIELD, "--json"])}
    body = dict(form)
    body["file"] = (io.BytesIO(planted()), "app.apk")
    response = client.post("/api/run_tool/apk_surface", data=body, headers=auth,
                           content_type="multipart/form-data")
    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["error"]["detail"]["reason"] == "program_required"


def _profile_rejecting(*classes):
    return {"required_headers": {"headers": {}, "problems": [], "explicitly_none": True},
            "ineligible": [{"class": name, "quote": "we do not accept %s" % name}
                           for name in classes]}


def test_a_program_that_rejects_one_class_keeps_the_rest(client, auth, policy_allows,
                                                         monkeypatch):
    monkeypatch.setattr(app_module, "_program_profile",
                        lambda body, program: (_profile_rejecting("hardcoded_secret"), None))
    response = _post(client, auth, planted())
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]
    assert body["class_filter"]["decision"] == class_filter.PARTIAL
    assert body["class_filter"]["suppressed"] == ["hardcoded_secret"]


def test_a_program_that_rejects_every_declared_class_refuses_the_run(client, auth,
                                                                     policy_allows,
                                                                     monkeypatch):
    monkeypatch.setattr(
        app_module, "_program_profile",
        lambda body, program: (_profile_rejecting(
            "hardcoded_secret", "android_exposed_component",
            "android_insecure_build", "android_dangerous_permission"), None))
    response = _post(client, auth, planted())
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["detail"]["reason"] == "class_filtered"



# --------------------------------------------------------------------------
# What a reader receives
# --------------------------------------------------------------------------
def wide_container(classes=300, strings=300, members=80) -> bytes:
    """A package whose tables are bigger than the report prints of them.

    The point is the shape of the answer, not the size on disk: a real package
    carries tens of thousands of classes and the runner keeps 128 KiB of output,
    so the report has to print a sample and name the file that holds the rest.
    """
    names = ["Lcom/example/wide/C%04d;" % index for index in range(classes)]
    pool = ["com/example/wide/C%04d" % index for index in range(classes)]
    pool += ["string-%05d-%s" % (index, "x" * 40) for index in range(strings)]
    dex = re_fixtures.build_dex(pool, names)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", CLEAN_MANIFEST.encode("utf-8"))
        archive.writestr("classes.dex", dex)
        for index in range(members):
            archive.writestr("res/raw/member%03d.bin" % index, b"m" * 64)
    return buffer.getvalue()


def test_a_wide_report_fits_the_runner_and_says_what_it_left_out():
    blob = wide_container()
    path = os.path.join(runner.work_dir(), "wide.apk")
    with open(path, "wb") as handle:
        handle.write(blob)
    run = runner.run_tool(os.path.join(ROOT, "data", "scripts", "apk_surface.py"),
                          ["--apk", path, "--json"], timeout=120)
    assert run["status"] == "ok", run
    assert run["stdout_truncated"] is False, "the report is still larger than the runner keeps"
    assert len(run["stdout"].encode("utf-8")) < runner.MAX_OUTPUT_BYTES

    body = json.loads(run["stdout"])
    results = body["results"]
    report = results["report"]
    assert report["complete"] is True
    assert report["sampled"]["classes_per_dex"] == 60
    assert len(results["classes"]["classes.dex"]) == 60
    assert results["class_counts"]["classes.dex"] == 300
    assert len(results["entries"]) == 50
    # 80 members written by the builder, plus the manifest and the DEX.
    assert results["entry_counts"]["entries"] == 82

    full = report["full_document"]
    assert full["name"].startswith("apk_surface-full-")
    assert full["size"] > len(run["stdout"])
    with open(full["path"], "rb") as handle:
        raw = handle.read()
    assert hashlib.sha256(raw).hexdigest() == full["sha256"]
    document = json.loads(raw)
    assert len(document["classes"]["classes.dex"]) == 300
    assert len(document["entries"]) == 82


def test_a_report_that_wrote_no_full_document_says_so():
    path = os.path.join(runner.work_dir(), "nofull.apk")
    with open(path, "wb") as handle:
        handle.write(planted())
    run = runner.run_tool(os.path.join(ROOT, "data", "scripts", "apk_surface.py"),
                          ["--apk", path, "--json", "--no-full-document"], timeout=120)
    body = json.loads(run["stdout"])
    report = body["results"]["report"]
    assert report["full_document"] is None
    assert "--no-full-document" in report["note"]


EXPORTED_MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.exported">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
<application android:debuggable="false" android:allowBackup="false">
<activity android:name=".Main" android:exported="false"/>
<activity android:name="com.example.exported.IntentForwardingActivity" android:exported="true">
<intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>
</activity>
<activity android:name="com.example.exported.GuardedActivity"
          android:exported="true"
          android:permission="com.example.exported.permission.INTERNAL"/>
<provider android:name="com.example.exported.DataProvider" android:exported="true"
          android:authorities="com.example.exported.data"/>
</application></manifest>"""


def test_every_exported_component_is_named_with_what_guards_it():
    dex = re_fixtures.build_dex(["com.example.exported.Main"], ["Lcom/example/exported/Main;"])
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", EXPORTED_MANIFEST.encode("utf-8"))
        archive.writestr("classes.dex", dex)
    path = os.path.join(runner.work_dir(), "exported.apk")
    with open(path, "wb") as handle:
        handle.write(buffer.getvalue())
    run = runner.run_tool(os.path.join(ROOT, "data", "scripts", "apk_surface.py"),
                          ["--apk", path, "--json"], timeout=120)
    body = json.loads(run["stdout"])
    exported = [finding for finding in body["findings"]
                if finding["kind"] == "android_exported"]
    titles = " | ".join(finding["title"] for finding in exported)
    assert "IntentForwardingActivity" in titles, titles
    assert "GuardedActivity" in titles, titles
    assert "DataProvider" in titles, titles
    assert "Main" not in titles, "an unexported component is not a finding"
    unguarded = next(f for f in exported if "IntentForwardingActivity" in f["title"])
    assert "no permission guards it" in unguarded["detail"]
    assert "android.intent.action.VIEW" in unguarded["detail"]
    guarded = next(f for f in exported if "GuardedActivity" in f["title"])
    assert "guarded by com.example.exported.permission.INTERNAL" in guarded["detail"]
    provider = next(f for f in exported if "DataProvider" in f["title"])
    assert "com.example.exported.data" in provider["detail"]

def test_a_tool_with_no_declaration_is_a_question_rather_than_a_pass():
    """The row this path added is load-bearing: without it the run waits."""
    decision = class_filter.decide("apk_surface", [])
    assert decision["decision"] == class_filter.PASSES
    assert decision["classes"] == ["hardcoded_secret", "android_exposed_component",
                                   "android_insecure_build", "android_dangerous_permission"]
    declarations = class_filter.load_declarations()
    assert "apk_surface" not in {
        tool for tool, row in declarations["tools"].items()
        if not row.get("output_classes")}
    undeclared = class_filter.decide("a_tool_with_no_row", [])
    assert undeclared["decision"] == class_filter.NEEDS_DECISION
