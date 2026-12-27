# -*- coding: utf-8 -*-
"""The nuclei wrapper: its own eight tests, its registration, and the gate.

The wrapper came from `Noursms1/ptc-webapp` with eight tests that were green in
that repository's CI. They are ported here unchanged in what they assert, and
they run in this suite rather than being trusted from another repository's badge.

What is added around them is the part that makes it a tool in this catalogue
rather than a script beside it:

  * it is a canonical registry entry, its limits are in the description a caller
    reads first, and it has a review that says what it was checked against;
  * the policy gate refuses it on a program whose own words forbid automated
    tools, through the same end-to-end path an old tool meets - and does not
    refuse it on a program that permits them, because a gate that refuses
    everything proves nothing;
  * the suggestion panel no longer leads with it for any target type, still
    offers it in the full list for a host, and never offers it for a local file
    or for an app artefact;
  * run for real, through `engine.runner`, against a local target and a local
    template, a match arrives with the exchange that made it and the container
    attaches a pair to it.

The real runs are skipped when this host has no nuclei binary. The rest do not
need one.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import container, runner, scan_planner  # noqa: E402
from engine import findings as findings_model  # noqa: E402

SCRIPT = os.path.join(BASE_DIR, "data", "scripts", "nuclei_scan.py")
TOOLS = {tool["id"]: tool for tool in json.loads(
    open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8").read())["tools"]}

MARKER = "ARSENAL-LOCAL-MARKER"
TEMPLATE = """id: arsenal-local-marker

info:
  name: Arsenal Local Marker
  author: arsenal
  severity: medium
  description: A marker served by the local target, used to prove the wrapper reads a real match.
  tags: arsenal,local

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        part: body
        words:
          - "%s"
""" % MARKER
ABSENT_TEMPLATE = TEMPLATE.replace("arsenal-local-marker", "arsenal-local-absent") \
                           .replace(MARKER, "THIS-STRING-IS-NOT-SERVED") \
                           .replace("medium", "low")


def _module():
    """The tool loaded as a module, the way a harness loads it."""
    spec = importlib.util.spec_from_file_location("nuclei_scan_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ns = _module()


def nuclei_binary():
    """The binary this host has, if it has one."""
    found = os.environ.get("ARSENAL_NUCLEI_BINARY") or shutil.which("nuclei")
    return found if found and os.path.isfile(found) else None


needs_nuclei = pytest.mark.skipif(
    nuclei_binary() is None,
    reason="no nuclei binary on this host: the real runs are skipped, the rest are not",
)


# --------------------------------------------------------------------------
# The eight tests the wrapper arrived with
# --------------------------------------------------------------------------
class TestBinary(unittest.TestCase):
    def test_available_and_version(self):
        with mock.patch("shutil.which", return_value="/x/nuclei"):
            self.assertTrue(ns.nuclei_available())
        fake = mock.Mock(stdout="Nuclei Engine Version: v3\n", stderr="")
        with mock.patch("shutil.which", return_value="/x/nuclei"), \
                mock.patch("subprocess.run", return_value=fake):
            self.assertIn("Nuclei", ns.nuclei_version())


class TestTargets(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(ns._normalize_target("example.com"), "https://example.com")
        self.assertEqual(len(ns._normalize_targets(
            ["example.com", "https://example.com", "http://example.com"])), 2)
        self.assertIsNone(ns._normalize_target(""))


class TestParsing(unittest.TestCase):
    def test_parse_sort_dedup(self):
        lines = [
            json.dumps({"template-id": "low", "info": {"severity": "low"}, "host": "x",
                        "matched-at": "a"}),
            json.dumps({"template-id": "critical", "info": {"severity": "critical"},
                        "host": "x", "matched-at": "b"}),
            json.dumps({"template-id": "low", "info": {"severity": "low"}, "host": "x",
                        "matched-at": "a"}),
        ]
        result = ns._parse_nuclei_jsonl("\n".join(lines))
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["severity"], "critical")

    def test_invalid_unknown(self):
        self.assertEqual(ns._parse_nuclei_jsonl("bad\nnull"), [])
        result = ns._parse_nuclei_jsonl(
            json.dumps({"template-id": "x", "info": {"severity": "weird"}, "host": "h"}))
        self.assertEqual(result[0]["severity"], "unknown")


class TestCommand(unittest.TestCase):
    def test_options(self):
        command = ns._build_cmd("/x/nuclei", "/tmp/t", severity=["high", "critical"],
                                tags=["cve", "rce"], rate_limit=100)
        self.assertIn("-no-interactsh", command)
        self.assertEqual(command[command.index("-severity") + 1], "high,critical")
        self.assertEqual(command[command.index("-tags") + 1], "cve,rce")


class TestRunner(unittest.TestCase):
    def test_unavailable_and_empty(self):
        with mock.patch.object(ns, "nuclei_available", return_value=False):
            self.assertFalse(ns.run_nuclei(["example.com"])["available"])
        with mock.patch.object(ns, "nuclei_available", return_value=True), \
                mock.patch.object(ns, "nuclei_version", return_value="v3"):
            self.assertTrue(ns.run_nuclei([])["errors"])

    def test_success(self):
        output = json.dumps({"template-id": "test", "info": {"severity": "medium"},
                             "host": "example.com",
                             "matched-at": "https://example.com"}) + "\n"
        process = mock.Mock()
        process.communicate.return_value = (output, "")
        # The wrapper refuses to run without a template set, and left to itself
        # it would download one. The eight tests are about parsing and argv, so
        # the set is supplied rather than fetched.
        with mock.patch.object(ns, "nuclei_available", return_value=True), \
                mock.patch.object(ns, "nuclei_path", return_value="/x/nuclei"), \
                mock.patch.object(ns, "nuclei_version", return_value="v3"), \
                mock.patch.object(ns, "_templates_dir", return_value="/x/templates"), \
                mock.patch("subprocess.Popen", return_value=process):
            result = ns.run_nuclei(["example.com"])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["severity_counts"], {"medium": 1})


class TestEntry(unittest.TestCase):
    def test_params(self):
        with mock.patch.object(ns, "run_nuclei", return_value={"count": 0}) as runner_mock:
            ns.scan_with_nuclei(None, {"targets": ["x"], "severity": "high",
                                       "rate_limit": 100})
        self.assertEqual(runner_mock.call_args.kwargs["severity"], "high")
        self.assertEqual(runner_mock.call_args.kwargs["rate_limit"], 100)


# --------------------------------------------------------------------------
# What a target may not be
# --------------------------------------------------------------------------
def test_a_newline_in_a_target_is_refused_not_written_into_the_list():
    """The list file is line-delimited: a newline is a second target nobody asked for."""
    assert ns._normalize_target("example.com\nattacker.test") is None
    assert ns._normalize_target("example.com -t /etc/passwd") is None
    assert ns._normalize_target("example.com\x00") is None


def test_a_target_that_is_not_http_is_refused():
    assert ns._normalize_target("file:///etc/passwd") is None
    assert ns._normalize_target("gopher://example.com") is None


def test_the_timeout_cannot_be_raised_past_the_runner_ceiling():
    with pytest.raises(SystemExit):
        ns.main(["example.com", "--timeout", str(ns.MAX_TIMEOUT + 1)])


def test_the_templates_path_must_stay_in_the_sandbox(tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    assert ns._inside(str(outside), str(tmp_path / "sandbox")) is False
    assert ns._inside("templates", os.getcwd()) is True


# --------------------------------------------------------------------------
# Registered, with its limits where a caller meets them
# --------------------------------------------------------------------------
LIMITS = ["cannot say what those templates cover", "one plain request per target",
          "template author's claim", "interactsh is off", "not checked"]


def test_it_is_registered_as_a_canonical_tool_with_a_file_and_a_review():
    assert "nuclei_scan" in TOOLS
    record = TOOLS["nuclei_scan"]
    assert record["merge_status"] == "canonical"
    assert record["function_group"] == "web_scanning"
    assert os.path.isfile(os.path.join(BASE_DIR, record["file_path"]))
    assert os.path.isfile(os.path.join(BASE_DIR, record["review_path"]))
    assert record["verification"]["status"] in ("works", "untested", "needs_network",
                                                "needs_credential", "broken")
    assert record["verification"]["evidence"]


def test_it_declares_its_limits_in_the_description_a_caller_reads_first():
    description = TOOLS["nuclei_scan"]["description"]
    for phrase in LIMITS:
        assert phrase in description, "the description does not declare %r" % phrase


def test_the_review_says_what_it_was_checked_against():
    text = open(os.path.join(BASE_DIR, TOOLS["nuclei_scan"]["review_path"]),
                encoding="utf-8").read()
    assert "Declared limits" in text
    assert "Where it can mislead" in text
    assert "What it was checked against" in text


def test_it_has_a_smoke_spec_that_points_nowhere_third_party():
    spec = json.load(open(os.path.join(BASE_DIR, "data", "tool_tests.json"),
                          encoding="utf-8"))["tools"]["nuclei_scan"]
    assert spec["argv"] == ["{target}"]
    if spec.get("status") == "untested":
        assert spec.get("reason")


def test_no_leading_suggestion_names_the_template_scan():
    """First in this list is the recommendation the panel opens with.

    Nour's ruling, 27 Dec 2026: a template sweep was leading the panel for url
    and domain, and leading reads as the app's advice even though nothing runs
    unless the caller picks it. It comes out of the list entirely rather than
    moving down it, for every target type, so a later ordering cannot put it
    back at the front without this failing.
    """
    for kind, leading in scan_planner.LEADING_TOOLS.items():
        assert "nuclei_scan" not in leading, kind


def test_the_template_scan_is_still_in_the_catalogue_and_still_offered():
    """Absence from the recommendation list, not removal from the product."""
    tools = [tool for tool in TOOLS.values() if not tool.get("deprecated")]
    assert "nuclei_scan" in {tool["id"] for tool in tools}
    for target in ("https://www.example.com", "example.com"):
        # The panel shows eight by default and registry order fills the rest;
        # asked for the whole list, the tool is still offered for a host.
        ids = [item["tool"]["id"] for item in
               scan_planner.suggest_tools(target, tools, limit=200)["candidates"]]
        assert "nuclei_scan" in ids, target


def test_the_plan_never_names_it_for_an_artefact():
    """A template scan speaks HTTP. An APK, an IPA or a local file is not a host."""
    tools = [tool for tool in TOOLS.values() if not tool.get("deprecated")]
    # A bare "app.ipa" is spelled exactly like a hostname, and the panel reads it
    # as one; the artefact cases that can be told apart are paths, which is what a
    # caller actually hands over.
    for target in ("/tmp/app.apk", "/tmp/libnative.so", "/downloads/app.ipa",
                   "not a target at all"):
        ids = [item["tool"]["id"] for item in
               scan_planner.suggest_tools(target, tools)["candidates"]]
        assert "nuclei_scan" not in ids, target


def test_a_source_code_program_is_offered_its_build_tools():
    tools = [tool for tool in TOOLS.values() if not tool.get("deprecated")]
    plan = scan_planner.suggest_tools("https://www.example.com", tools,
                                      asset_types=["sourceCode", "androidapk"])
    ids = [item["tool"]["id"] for item in plan["candidates"]]
    # The build tools are offered for the assets, which is what they can read.
    assert "android_manifest_audit" in ids
    # The template scan leads nothing, for this program or any other.
    assert "nuclei_scan" not in scan_planner.LEADING_TOOLS.get("url", ())


# --------------------------------------------------------------------------
# The gate
# --------------------------------------------------------------------------
POLICY_FORBIDS = ("Do's\n- Test accounts you own.\n\nDon'ts\n"
                  "- DO NOT use automated tools or scanners. Reports as such will be "
                  "closed as N/A.\n- A template engine pointed at us is a template "
                  "engine pointed at us; ask first.\n")
# The last sentence is this test's own, and it appears in no stored profile. A
# refusal that quotes it can only have come from the policy text this test
# handed the gate, which is what makes the assertion below mean something.
LIVE_ONLY_SENTENCE = "ask first"
POLICY_ALLOWS = ("Testing rules\n- Automated scanning of the in-scope assets is permitted, "
                 "at a rate that does not degrade the service.\n")
# A program with no stored profile and no stored engagement: the only policy the
# gate can find is the one this test returns, so a fallback to a recorded posture
# has nothing to fall back to and the run is refused. That is what makes the
# permitted case fail loudly if the live policy stops being read.
LIVE_PROGRAM = "acme-live-policy"
LIVE_HOST = "www.acme-live-policy.test"


def _scope(policy):
    """What HackerOne returns, with the policy in the field the gate reads.

    `policy` is a declared field of ProgramScope. Passing it inside `details`
    looked right and was not: the gate reads `scope.policy`, found None, and fell
    back to a recorded posture - which is how an earlier version of these tests
    passed while reading a stored profile instead of the policy under test.
    """
    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    return ProgramScope(program=LIVE_PROGRAM,
                        assets=[Asset("wildcard", "acme-live-policy.test")],
                        out_of_scope=[], fetched_at="2026-12-21T00:00:00.000Z",
                        policy=policy)


def test_the_gate_refuses_it_on_a_program_that_forbids_automated_tools(client, auth,
                                                                      monkeypatch):
    """Registered is not governed. The refusal has to quote the program's own sentence."""
    from app import runner as app_runner
    from engine import hackerone_api, program_rules

    monkeypatch.setattr(hackerone_api, "fetch_program_scope",
                        lambda p, u, t, **k: _scope(POLICY_FORBIDS))
    monkeypatch.setattr(app_runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1})

    assert program_rules.tool_class("nuclei_scan") == program_rules.CLASS_AUTOMATED
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/run_tool/nuclei_scan",
                           json={"program": LIVE_PROGRAM, "scope_mode": "program",
                                 "args": ["https://" + LIVE_HOST]},
                           headers=headers)
    assert response.status_code == 403, response.get_data(as_text=True)
    detail = response.get_json()["error"]
    assert detail["detail"]["reason"] == "program_rule_forbidden"
    assert "DO NOT use automated tools or scanners" in detail["message"]
    # Where the refusal came from, asserted rather than assumed: "(policy)" is the
    # live text this test supplied, and the sentence about a posture "the last one
    # read" is the stored-profile fallback. An earlier version of this test passed
    # on vimeo's stored profile, which would have hidden a gate reading the wrong
    # source.
    assert "(policy)" in detail["message"], detail["message"]
    assert "posture shown is the last one read" not in detail["message"]


def test_the_same_tool_is_not_refused_on_a_program_that_permits_it(profile, client, auth,
                                                                  monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    """A gate that refuses everything would pass the test above and be useless."""
    from app import runner as app_runner
    from engine import hackerone_api

    monkeypatch.setattr(hackerone_api, "fetch_program_scope",
                        lambda p, u, t, **k: _scope(POLICY_ALLOWS))
    monkeypatch.setattr(app_runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stdout": json.dumps(
            {"tool": "nuclei_scan", "status": "completed", "findings": [],
             "diagnostics": [], "results": {}}),
        "stderr": "", "duration_ms": 1})

    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/run_tool/nuclei_scan",
                           json={"program": LIVE_PROGRAM, "scope_mode": "program",
                                 "args": ["https://" + LIVE_HOST]},
                           headers=headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["result"]["tool_id"] == "nuclei_scan"


def test_the_panel_does_not_offer_it_even_where_the_gate_would_allow_it(client, auth,
                                                                      monkeypatch):
    """Absence from the panel is the ruling, not a side effect of a policy.

    The panel asks the gate for every candidate it shows, so on a program that
    permits automated testing it would offer a runnable template scan if the
    scan were still among its eight. It is not: Nour's ruling took it out of the
    leading list and registry order fills the rest. The run by id is still
    allowed, which `test_the_same_tool_is_not_refused_on_a_program_that_permits_it`
    asserts through the same gate.
    """
    from engine import hackerone_api

    monkeypatch.setattr(hackerone_api, "fetch_program_scope",
                        lambda p, u, t, **k: _scope(POLICY_ALLOWS))
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/tool_suggestions",
                           json={"target": "https://" + LIVE_HOST,
                                 "program": LIVE_PROGRAM, "scope_mode": "program"},
                           headers=headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    candidates = {item["id"]: item for item in response.get_json()["result"]["candidates"]}
    assert "nuclei_scan" not in candidates


def test_the_panel_refuses_it_when_the_caller_supplies_it(client, auth, monkeypatch):
    """The other state: the scan reaches the panel, and the panel still refuses it.

    The panel no longer lists it among its eight, so this is the case a caller
    reaches by asking for it by name. There is no request field that adds a tool
    to the panel, and adding one to make a test possible would be a product
    surface invented for the test's sake. So the candidate is supplied here, one
    entry appended by id rather than by position, and everything after it - the
    gate, the verdict, the tick, the sentence - is the panel's own code.

    Qodo's note on the earlier version of this file, and Nour's ruling on it: the
    coverage is a coverage fix, not a reversal. Both states are pinned, this one
    and the absence above.
    """
    from engine import hackerone_api, scan_planner

    monkeypatch.setattr(hackerone_api, "fetch_program_scope",
                        lambda p, u, t, **k: _scope(POLICY_FORBIDS))

    real_suggest = scan_planner.suggest_tools

    def supplied(*args, **kwargs):
        plan = real_suggest(*args, **kwargs)
        tools = list(kwargs.get("tools") or (args[1] if len(args) > 1 else ()))
        tool = next((item for item in tools if item.get("id") == "nuclei_scan"), None)
        if tool is not None and all(item["tool"].get("id") != "nuclei_scan"
                                    for item in plan["candidates"]):
            plan["candidates"].append({
                "tool": tool,
                "argv": ["https://" + LIVE_HOST],
                "reason": "supplied by the caller for this check",
                "origin": "target",
            })
        return plan

    monkeypatch.setattr(scan_planner, "suggest_tools", supplied)
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/tool_suggestions",
                           json={"target": "https://" + LIVE_HOST,
                                 "program": LIVE_PROGRAM, "scope_mode": "program"},
                           headers=headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    candidates = {item["id"]: item for item in response.get_json()["result"]["candidates"]}
    assert "nuclei_scan" in candidates
    assert candidates["nuclei_scan"]["runnable"] is False
    assert candidates["nuclei_scan"]["ticked"] is False
    assert "DO NOT use automated tools" in (candidates["nuclei_scan"]["refused_reason"] or "")


# --------------------------------------------------------------------------
# Through the runner, for real
# --------------------------------------------------------------------------
class _Marker(BaseHTTPRequestHandler):
    # Every request this page saw, in order, with its headers: the only way to
    # tell a flag that was built from a header that was sent.
    seen = []

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Marker.seen.append(dict(self.headers))
        body = ("<html><body>%s\n</body></html>\n" % MARKER).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def marker_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Marker)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _Slow(BaseHTTPRequestHandler):
    """Answers only when the test releases it, which is always after the timeout.

    A fixed sleep is a bet on how loaded the machine is: five seconds behind a
    two-second assertion passes on a quiet box and fails on a busy one, and it also
    makes every run wait five seconds in teardown. The test controls the release
    instead, so "slower than the tool's wall clock" is a fact rather than a hope.
    """

    release = threading.Event()

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Slow.release.wait(timeout=30)
        body = b"<html><body>late</body></html>\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def slow_server():
    _Slow.release = threading.Event()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        _Slow.release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


@pytest.fixture
def closed_port():
    """A port that refuses connections for the whole test.

    Bound and never listened on: the kernel answers a connection with a reset, which
    is the "refused" this test is about, and holding the socket means nothing else
    can take the port in between. The old helper bound a port, released it, and then
    asserted against whatever happened to own it next.
    """
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        yield probe.getsockname()[1]


def _run(argv, binary=None, timeout=90, program_headers=None):
    """Start the tool the way the app does, with the binary's directory on PATH."""
    extra = {}
    if binary:
        extra["PATH"] = os.path.dirname(binary) + ":/usr/local/bin:/usr/bin:/bin"
    return runner.run_tool(SCRIPT, argv, timeout=timeout, extra_env=extra,
                           program_headers=program_headers)


def _sandbox_template(name, body):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    return name


@needs_nuclei
def test_a_match_arrives_with_its_exchange_and_the_container_pairs_it(marker_server):
    """The whole chain: runner, tool, nuclei, the local page, the report, the pair."""
    template = _sandbox_template("marker.yaml", TEMPLATE)
    result = _run([marker_server, "--templates", template, "--timeout", "60"],
                  binary=nuclei_binary())
    assert result["timed_out"] is False
    payload = json.loads(result["stdout"])
    assert payload["status"] == "completed", payload.get("diagnostics")
    assert payload["results"]["templates_loaded"] == 1
    assert payload["results"]["nuclei_errors"] == 0
    assert len(payload["findings"]) == 1

    finding = payload["findings"][0]
    assert finding["severity"] == "medium"
    assert finding["confidence"] == "tentative"
    kinds = [item["kind"] for item in finding["evidence"]]
    assert "request" in kinds and "response" in kinds
    request = next(item for item in finding["evidence"] if item["kind"] == "request")
    response = next(item for item in finding["evidence"] if item["kind"] == "response")
    assert request["excerpt"].startswith("GET ")
    assert response["excerpt"].startswith("HTTP/")

    rows = findings_model.from_tool_output({"id": "nuclei_scan", "version": "1.0.0"},
                                           marker_server, payload,
                                           seen_at="2026-12-21T00:00:00Z")
    rows = container.attach_pairs(rows, scan_id="scan-1", tool_id="nuclei_scan",
                                 tool_version="1.0.0",
                                 captured_at="2026-12-21T00:00:00Z")
    parts = container.split(rows)
    assert len(parts["findings"]) == 1, parts["diagnostics"]
    assert parts["findings"][0]["pair"], "the exchange did not become a pair"


@needs_nuclei
def test_the_header_a_program_requires_reaches_nuclei_itself(marker_server):
    """nuclei is a Go binary, so the runner's http.client patch never reaches it.

    The requirement travels in the environment the runner already gives the tool
    and becomes -H here. This tool's own probe is Python and would carry the
    header either way, so the assertion is on the request nuclei made: the one
    whose User-Agent is not the probe's.
    """
    template = _sandbox_template("marker.yaml", TEMPLATE)
    _Marker.seen.clear()
    result = _run([marker_server, "--templates", template, "--timeout", "60"],
                  binary=nuclei_binary(),
                  program_headers={"X-Bug-Bounty": "HackerOne-nour"})
    assert result["exit_code"] == 0, result["stderr"][:400]
    probe_ua = _module()._PROBE_UA
    from_nuclei = [seen for seen in _Marker.seen if seen.get("User-Agent") != probe_ua]
    assert from_nuclei, "nuclei made no request of its own: %r" % (_Marker.seen,)
    carrying = [seen for seen in from_nuclei if seen.get("X-Bug-Bounty")]
    assert carrying, ("nuclei's own request carried no program header: %r"
                      % (from_nuclei,))
    assert carrying[0]["X-Bug-Bounty"] == "HackerOne-nour"
    payload = json.loads(result["stdout"])
    assert payload["results"]["headers_sent"] == {"X-Bug-Bounty": "HackerOne-nour"}


def test_the_command_carries_each_required_header_and_refuses_a_broken_one():
    module = _module()
    command = module._build_cmd("nuclei", "/tmp/t.txt", headers={
        "X-Bug-Bounty": "HackerOne-nour", "User-Agent": "Arsenal/nour"})
    pairs = [command[i + 1] for i, token in enumerate(command) if token == "-H"]
    assert "X-Bug-Bounty: HackerOne-nour" in pairs
    assert "User-Agent: Arsenal/nour" in pairs
    # A value with a newline in it would end the header and start another.
    args, refused = module._header_args({"X-Bad": "a\r\nX-Injected: 1"})
    assert args == [] and refused == ["X-Bad"]
    # Nothing required, nothing added: a run with no program sends no header.
    assert module._header_args({}) == ([], [])
    assert "-H" not in module._build_cmd("nuclei", "/tmp/t.txt")


def test_the_hackerone_handle_becomes_its_own_header():
    module = _module()
    assert module._required_headers({"ARSENAL_HACKERONE_HANDLE": "nour"}) == {"HackerOne": "nour"}
    # The block a program requires is read as JSON, and a block already naming
    # the HackerOne header is not given a second value.
    both = module._required_headers({
        "ARSENAL_PROGRAM_HEADERS": '{"X-Bug-Bounty": "HackerOne-nour", "HackerOne": "nour"}',
        "ARSENAL_HACKERONE_HANDLE": "nour",
    })
    assert both == {"X-Bug-Bounty": "HackerOne-nour", "HackerOne": "nour"}


@needs_nuclei
def test_a_template_that_does_not_match_is_a_run_that_happened(marker_server):
    """No findings is a result here, because the run says it sent requests and saw no error."""
    template = _sandbox_template("absent.yaml", ABSENT_TEMPLATE)
    result = _run([marker_server, "--templates", template, "--timeout", "60"],
                  binary=nuclei_binary())
    payload = json.loads(result["stdout"])
    assert payload["status"] == "completed", payload.get("diagnostics")
    assert payload["findings"] == []
    assert payload["results"]["requests_sent"] >= 1
    assert payload["results"]["templates_loaded"] == 1


def test_a_target_that_answers_nothing_is_not_checked_never_clean(closed_port):
    """A host that refuses every connection produces no match and no error.

    Reporting that as "no findings" is the one lie this tool must not tell, and it
    is what the original wrapper did.
    """
    result = _run(["http://127.0.0.1:%d" % closed_port, "--timeout", "20"],
                  binary=nuclei_binary())
    payload = json.loads(result["stdout"])
    assert payload["status"] == "not_checked"
    assert payload["findings"] == []
    assert "answered" in payload["error"]
    assert payload["results"]["probe"][0]["answered"] is False


def test_a_host_without_the_binary_says_so_rather_than_finding_nothing(marker_server):
    """No binary is a check that did not run, not a host without the issue."""
    result = _run([marker_server, "--timeout", "20"])
    payload = json.loads(result["stdout"])
    assert payload["status"] == "not_checked"
    assert "nuclei binary is not installed" in payload["error"]


@needs_nuclei
def test_the_child_is_stopped_when_the_wall_clock_runs_out(slow_server):
    """A run cut short reports what it did not do, and leaves nothing behind."""
    template = _sandbox_template("marker.yaml", TEMPLATE)
    result = _run([slow_server, "--templates", template, "--timeout", "2",
                   "--timeout-per-request", "30"], binary=nuclei_binary(), timeout=60)
    payload = json.loads(result["stdout"])
    assert payload["results"]["timed_out"] is True, payload["results"]
    assert payload["status"] == "not_checked"
    assert "stopped" in payload["error"]
    assert payload["findings"] == []
